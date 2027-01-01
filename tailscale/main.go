// ssh-tool-tailscale: sidecar that joins a Tailscale tailnet as an
// embedded userspace node (tsnet) and exposes it to ssh-tool through a
// loopback SOCKS5 proxy.
//
// Why a separate binary: like the NetBird plugin, the Tailscale client pulls
// a large dependency tree that only Tailscale users need, kept out of
// the main app. tsnet runs entirely in userspace (no TUN device, no
// admin), so the same spawn / SOCKS5 / stdin-close-to-stop contract as
// the NetBird helper applies. The app is provider-agnostic
// (internal/tunnelhelper); this binary just has to speak the protocol.
//
// Protocol (line-delimited JSON on stdout), identical to the NetBird plugin:
//
//	{"event":"ready","socks":"127.0.0.1:PORT","protocol":1}  node up, proxy listening
//	{"event":"status","peers":N}                 every 15s
//	{"event":"error","error":"..."}              fatal startup problem
//	{"event":"open_url","url":"..."}             login page (--login browser)
//	{"event":"login","expires":N}                sign-in state (--login browser)
//
// The auth key arrives via the SSHTOOL_TS_AUTHKEY environment variable,
// never argv (argv is world-readable in the process list). After the
// first successful registration the state dir carries node credentials
// and the key may be absent. With --login browser no key is needed at all
// (login.go).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"tailscale.com/envknob"
	"tailscale.com/tsnet"
)

// tsnetDialer adapts tsnet.Server (which exposes Dial, not DialContext)
// to the dialer interface serveSocks needs. The signatures are
// otherwise identical.
type tsnetDialer struct{ srv *tsnet.Server }

func (d tsnetDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.srv.Dial(ctx, network, address)
}

var emitMu sync.Mutex

func emit(v any) {
	b, _ := json.Marshal(v)
	emitMu.Lock()
	defer emitMu.Unlock()
	_, _ = os.Stdout.Write(append(b, '\n'))
}

func fatal(format string, args ...any) {
	emit(map[string]string{"event": "error", "error": fmt.Sprintf(format, args...)})
	os.Exit(1)
}

// version is stamped at build time via -X main.version=<helper tag>.
// The app compares it against the newest helper release to flag updates.
// "dev" for un-stamped builds.
var version = "dev"

// protocolVersion is the helper wire-protocol version, announced in the
// ready event. Must match a version the app speaks (tunnelhelper.go
// minProtocol/maxProtocol). Bump only on a breaking protocol change;
// kept in lockstep with the NetBird plugin so one app protocol range covers
// every helper.
const protocolVersion = 1

// tailscaleControl reports whether the control server is Tailscale's own.
func tailscaleControl(server string) bool {
	if server == "" {
		return true
	}
	u, err := url.Parse(server)
	if err != nil {
		return false
	}
	h := strings.ToLower(u.Hostname())
	return h == "tailscale.com" || strings.HasSuffix(h, ".tailscale.com")
}

// logLine logs without the login page's address: whoever opens it can finish
// the sign-in, so it goes to the app only.
func logLine(format string, args ...any) {
	line := fmt.Sprintf(format, args...)
	if before, _, ok := strings.Cut(line, "AuthURL is "); ok {
		line = before + "got the login page"
	}
	log.Print(line)
}

func main() {
	controlURL := flag.String("control", "", "control server URL (empty = Tailscale's; set for Headscale/self-hosted)")
	hostname := flag.String("hostname", "ssh-tool", "hostname this node registers under in the tailnet")
	stateDir := flag.String("state-dir", "", "directory for tailscale node state (required)")
	login := flag.String("login", "key", "how this node signs in: key (auth key) or browser")
	logout := flag.Bool("logout", false, "sign this node out of the tailnet and exit")
	showVersion := flag.Bool("version", false, "print helper version and exit")
	flag.Parse()

	// --version prints one line and exits, so the app can read the
	// installed helper's version without a full connect.
	if *showVersion {
		fmt.Println(version)
		return
	}
	if *stateDir == "" {
		fatal("--state-dir is required")
	}
	if *login != "key" && *login != "browser" {
		fatal("--login must be key or browser")
	}
	browser := *login == "browser"
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		fatal("state dir: %v", err)
	}

	authKey := os.Getenv("SSHTOOL_TS_AUTHKEY")
	// After the first registration the state dir holds node creds, so a
	// blank key on a re-run is fine - tsnet reuses the stored identity.
	// A brand-new state dir with no key can't register; tsnet will block
	// on Up until it times out, surfaced as a startup error below.

	// tsnet logs verbosely; keep our protocol stream (stdout) clean by
	// sending everything to stderr, which the app forwards into its log.
	log.SetOutput(os.Stderr)

	if browser || *logout {
		// The client uploads its log to Tailscale, the login page's address
		// with it. That is not for them when the server is somebody's own
		// Headscale. Their own networks keep the upload: one that requires
		// it turns a node without it off.
		if !tailscaleControl(*controlURL) {
			envknob.SetNoLogsNoSupport()
		}
		// tsnet falls back to these, and a machine with one set would join by
		// it with nobody signing in.
		for _, k := range []string{"TS_AUTHKEY", "TS_AUTH_KEY", "TS_CLIENT_SECRET", "TS_CLIENT_ID", "TS_ID_TOKEN", "TS_AUDIENCE"} {
			_ = os.Unsetenv(k)
		}
		authKey = ""
	}
	srv := &tsnet.Server{
		Dir:       *stateDir,
		Hostname:  *hostname,
		AuthKey:   authKey,
		Ephemeral: false, // multi-machine sync: a stable node per machine
		Logf:      logLine,
		UserLogf: func(format string, args ...any) {
			if !strings.HasPrefix(format, "To start this tsnet server") {
				logLine(format, args...)
			}
		},
	}
	if *controlURL != "" {
		srv.ControlURL = *controlURL // self-hosted Headscale / custom control
	}

	if *logout { // runs without a stdin to follow
		err := signOut(srv)
		_ = srv.Close()
		if err != nil {
			fatal("tailscale sign-out: %v", err)
		}
		return
	}

	app := followParent(os.Stdin, func() { os.Exit(0) })
	var sign *signIn
	if browser {
		lc, err := srv.LocalClient()
		if err != nil {
			_ = srv.Close()
			fatal("tailscale start: %v", err)
		}
		sign = &signIn{lc: lc, emit: emit}
		if err := sign.up(srv); err != nil {
			_ = srv.Close()
			fatal("tailscale sign-in: %v", err)
		}
	}

	// Up blocks until the node is registered and has a usable netmap, or
	// the context expires. A first-time registration with a bad/missing
	// key fails here with a clear error rather than hanging forever.
	startCtx, cancel := context.WithTimeout(context.Background(), startTimeout)
	if _, err := srv.Up(startCtx); err != nil {
		cancel()
		_ = srv.Close()
		fatal("tailscale up: %v", err)
	}
	cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = srv.Close()
		fatal("socks listen: %v", err)
	}
	// srv.Dial dials INTO the tailnet, resolving MagicDNS names inside
	// the overlay - the same role NetBird's embed dialer plays. tsnet
	// spells it Dial (not DialContext), so wrap it to the dialer
	// interface the shared SOCKS server expects.
	go serveSocks(ln, tsnetDialer{srv})

	emit(map[string]any{"event": "ready", "socks": ln.Addr().String(), "protocol": protocolVersion})

	watchCtx, stopWatch := context.WithCancel(context.Background())
	defer stopWatch()
	if sign != nil {
		sign.expired = func() {
			_ = ln.Close()
			emit(map[string]any{"event": "login", "expired": true})
			fatal("the Tailscale sign-in of this computer has expired - connect again to sign in")
		}
		sign.report(context.Background())
		go sign.watch(watchCtx)
	}

	// Status heartbeat: connected peer count via the local client.
	go func() {
		lc, err := srv.LocalClient()
		if err != nil {
			return // no local client -> just skip status, ready already sent
		}
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for range t.C {
			peers := 0
			if st, err := lc.Status(context.Background()); err == nil {
				for _, p := range st.Peer {
					if p.Online {
						peers++
					}
				}
			}
			emit(map[string]any{"event": "status", "peers": peers})
			if sign != nil {
				sign.report(context.Background())
			}
		}
	}()

	// Parent closes our stdin (or dies, which closes it) -> graceful
	// shutdown. Same single shutdown path as the NetBird plugin.
	app.serve(func(cmd, id string) {
		if cmd == "login" && sign != nil {
			go sign.renew(watchCtx, id)
		}
	})

	stopWatch() // an open watch holds Close up for seconds
	_ = srv.Close()
}

// readCommands reads JSON command lines until EOF.
func readCommands(r io.Reader, handle func(cmd, id string)) {
	sc := bufio.NewScanner(r)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		var c struct {
			Cmd string `json:"cmd"`
			ID  string `json:"id"`
		}
		if json.Unmarshal(sc.Bytes(), &c) == nil && c.Cmd != "" {
			handle(c.Cmd, c.ID)
		}
	}
	// A line past the limit ends the scan, not the parent: wait for EOF.
	_, _ = io.Copy(io.Discard, r)
}
