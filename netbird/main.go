// ssh-tool-netbird: sidecar that joins a NetBird network as an
// embedded userspace peer and exposes it to ssh-tool through a
// loopback SOCKS5 proxy.
//
// Why a separate binary: netbirdio/netbird requires seven go.mod
// replace directives (its own wireguard-go fork among them) that
// would otherwise contaminate the main application's dependency
// tree, and it adds tens of MB that only NetBird users need. The
// main app spawns this helper per profile, dials through the SOCKS5
// port, and closes stdin to shut it down.
//
// Protocol (line-delimited JSON on stdout):
//
//	{"event":"ready","socks":"127.0.0.1:PORT","protocol":1}  peer up, proxy listening
//	{"event":"status","peers":N}                 every 15s
//	{"event":"info","info":{...}}                addresses, routes, DNS domains (dns.go); at start and on change
//	{"event":"peers","list":[...]}               the network map's peers (peers.go); at start and on change
//	{"event":"error","error":"..."}              fatal startup problem
//	{"event":"open_url","url":"..."}             login page: NetBird SSH (sshjwt.go) or --login browser (signin.go)
//	{"event":"identity","key":"..."}             this machine's private key, for the app to keep (--login browser)
//	{"event":"login","expires":N}                the sign-in's deadline; also answers the login command (or "error")
//	{"event":"ssh_token","id":"..","token":".."} answer to the ssh_token command (or "error")
//
// Commands (JSON lines on stdin):
//
//	{"cmd":"ssh_token","id":".."}                a JWT for NetBird SSH (sshjwt.go)
//	{"cmd":"login","id":".."}                    sign in again while the tunnel runs (signin.go)
//
// The setup key arrives via the SSHTOOL_NB_SETUP_KEY environment
// variable, never argv (argv is world-readable in the process list).
// The config is in memory (see the ConfigPath note in main), so every
// start registers this machine as a new peer: a reusable key (with
// ephemeral peers, so the old ones are removed) is what this expects.
// With --login browser the machine is one lasting peer instead: its key
// comes back from the app in SSHTOOL_NB_IDENTITY.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	nbnetworkmap "github.com/netbirdio/netbird/shared/management/networkmap"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// emitMu keeps events whole: they are written from several goroutines
// (heartbeat, ssh_token), and a line longer than the pipe's atomic write
// size could otherwise interleave with another.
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

// version is stamped at build time via -X main.version=<release tag>.
// The app uses it to tell whether an installed helper is older than the
// running app and should be re-downloaded. "dev" for un-stamped builds.
var version = "dev"

// protocolVersion is the helper wire-protocol version, announced in the
// ready event. The app rejects a helper outside the range it speaks. See
// the app's internal/tunnelhelper (minProtocol/maxProtocol) and PROTOCOL.md.
// Bump only on a breaking protocol change.
const protocolVersion = 1

func main() {
	management := flag.String("management", "", "management URL (empty = netbird.io cloud)")
	device := flag.String("device", "ssh-tool", "device name this peer registers under")
	stateDir := flag.String("state-dir", "", "directory for netbird config + state (required)")
	logLevel := flag.String("log-level", "warn", "netbird client log level")
	login := flag.String("login", "key", "how this machine signs in: key (setup key) or browser")
	logout := flag.Bool("logout", false, "sign this machine (SSHTOOL_NB_IDENTITY) out of the account and exit")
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
	if err := os.MkdirAll(*stateDir, 0o700); err != nil {
		fatal("state dir: %v", err)
	}

	if *login != "key" && *login != "browser" {
		fatal("--login must be key or browser")
	}
	browser := *login == "browser"
	setupKey := os.Getenv("SSHTOOL_NB_SETUP_KEY")
	identity := os.Getenv("SSHTOOL_NB_IDENTITY")
	var app *parent
	if !*logout { // that one runs without a stdin to follow
		app = followParent(os.Stdin, func() { os.Exit(0) })
	}
	if setupKey == "" && !browser && !*logout {
		fatal("no setup key (SSHTOOL_NB_SETUP_KEY) provided")
	}
	if *logout && identity == "" {
		fatal("no identity (SSHTOOL_NB_IDENTITY) to sign out")
	}

	// The netbird client logs through logrus to stderr; keep our
	// protocol stream (stdout) clean.
	log.SetOutput(os.Stderr)

	// Force userspace / netstack mode explicitly, BEFORE embed.New.
	// embed.New sets these itself, but belt-and-suspenders: on Windows
	// the client was still trying to create a real wt0 adapter (needs
	// admin, binds udp 51820, panics on teardown). Setting the env up
	// front guarantees netstack.IsEnabled() is true no matter the
	// ordering inside the engine's startup goroutines.
	_ = os.Setenv("NB_USE_NETSTACK_MODE", "true")
	_ = os.Setenv("NB_NETSTACK_SKIP_PROXY", "true")

	// IMPORTANT: do NOT set ConfigPath. embed.New only takes the pure
	// userspace / netstack path when ConfigPath is empty (in-memory
	// config). With a ConfigPath it goes through the file-based
	// profile manager, which on Windows tries to create a real wt0
	// adapter and bind udp 51820 - needs admin, collides with a real
	// NetBird install, and panics in the embedded netstack tun on
	// teardown. StatePath is fine (device/DNS state only). This is
	// how the remote-tool agent runs embed too.
	//
	// WireguardPort=0 (random) is REQUIRED: the netstack device still
	// binds a real UDP socket for the WireGuard transport, and the
	// default is 51820. On a machine that also runs the real NetBird
	// client (or a second helper), 51820 is already taken - the bind
	// fails, the engine tears the half-built device down, and the
	// embedded netstack tun panics on the double-close. A random port
	// sidesteps the collision entirely. This - not netstack mode - was
	// the "wt0 / bind 51820 / panic" crash on Windows.
	randomPort := 0
	newClient := func(setupKey, privateKey string) (*embed.Client, error) {
		return embed.New(embed.Options{
			DeviceName:    *device,
			SetupKey:      setupKey,
			PrivateKey:    privateKey,
			ManagementURL: *management,
			StatePath:     filepath.Join(*stateDir, "state.json"),
			WireguardPort: &randomPort,
			LogOutput:     os.Stderr,
			LogLevel:      *logLevel,
		})
	}
	byKey := func(k string) (*embed.Client, error) { return newClient("", k) }
	var client *embed.Client
	var err error
	switch {
	case *logout:
		if client, err = byKey(identity); err == nil {
			err = signOut(context.Background(), client)
		}
		if errors.Is(err, errRoleMayNot) {
			emit(map[string]any{"event": "error", "error": err.Error(), "final": true})
			os.Exit(1)
		}
		if err != nil {
			fatal("netbird sign-out: %v", err)
		}
		return
	case browser:
		if client, err = signedInClient(context.Background(), byKey, identity, *device); err != nil {
			fatal("netbird sign-in: %v", err)
		}
	default:
		if client, err = newClient(setupKey, ""); err != nil {
			fatal("netbird client: %v", err)
		}
	}

	startCtx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	if err := client.Start(startCtx); err != nil {
		cancel()
		fatal("netbird start: %v", err)
	}
	cancel()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		fatal("socks listen: %v", err)
	}
	readyAt = time.Now()
	go serveSocks(ln, client)

	emit(map[string]any{"event": "ready", "socks": ln.Addr().String(), "protocol": protocolVersion})

	// The tunnel's addresses, routes and DNS domains, from the latest
	// network map: sent now and whenever they change.
	// The peers it lists go out the same way, for the app's NetBird
	// peers folder. Returns the connected peer count for the heartbeat.
	lastInfo, lastPeers := "", ""
	sendInfo := func() int {
		status := map[string]connState{}
		connected := 0
		if st, err := client.Status(); err == nil {
			for _, p := range st.Peers {
				c := p.ConnStatus.String() == "Connected"
				if c {
					connected++
				}
				status[p.PubKey] = connState{IP: p.IP, IPv6: p.IPv6, FQDN: p.FQDN, Connected: c}
			}
		}
		sr, err := client.GetLatestSyncResponse()
		if err != nil || sr == nil {
			return connected
		}
		nm := networkMapOf(client, sr)
		info, groups := tunnelInfo(sr.GetPeerConfig(), nm)
		overlayDNS.Lock()
		overlayDNS.groups = groups
		overlayDNS.Unlock()
		if j := infoJSON(info); j != lastInfo {
			lastInfo = j
			emit(map[string]any{"event": "info", "info": info})
		}
		if peersComplete(nm) {
			peers := peersOf(nm, status)
			if j := peersJSON(peers); j != lastPeers {
				lastPeers = j
				emit(map[string]any{"event": "peers", "list": peers})
			}
		}
		return connected
	}
	sendInfo()

	var sess *session
	if browser {
		sess = &session{client: client, device: *device}
		go func() {
			for {
				if err := sess.check(); err != nil {
					_ = ln.Close()
					if errors.Is(err, errSignInExpired) {
						emit(map[string]any{"event": "login", "expired": true})
					}
					fatal("%v", err)
				}
				time.Sleep(3 * time.Second)
			}
		}()
	}

	// Status heartbeat: connected peer count. Also proves liveness.
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for range t.C {
			emit(map[string]any{"event": "status", "peers": sendInfo()})
		}
	}()

	// Commands arrive as JSON lines on stdin (ssh_token). The parent
	// closes stdin (or dies, which closes it too) -> graceful shutdown.
	// This is the only shutdown path besides signals, and it works
	// identically on Windows and Unix.
	app.serve(func(cmd, id string) {
		switch cmd {
		case "ssh_token":
			go handleSSHToken(client, id)
		case "login":
			if sess != nil {
				go sess.renew(context.Background(), id)
			}
		}
	})

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer stopCancel()
	_ = client.Stop(stopCtx)
}

// networkMapOf is the network map of a sync response. A peer on the
// components format (NetBird 0.82 management with a capable client) gets
// an envelope instead of the map; the engine expands it for itself but
// stores the response as it came, so it is expanded here the same way
// (EnvelopeToNetworkMap with this peer's key and DNS domain).
func networkMapOf(client *embed.Client, sr *mgmProto.SyncResponse) *mgmProto.NetworkMap {
	if nm := sr.GetNetworkMap(); nm != nil {
		return nm
	}
	env := sr.GetNetworkMapEnvelope()
	if env == nil {
		return nil
	}
	cfg, err := client.GetConfig()
	if err != nil {
		return nil
	}
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return nil
	}
	domain := ""
	if f := sr.GetPeerConfig().GetFqdn(); strings.Contains(f, ".") {
		domain = f[strings.Index(f, ".")+1:]
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := nbnetworkmap.EnvelopeToNetworkMap(ctx, env, key.PublicKey().String(), domain, true)
	if err != nil {
		log.Printf("netbird: cannot expand the network map: %v", err)
		return nil
	}
	return res.NetworkMap
}

// readCommands reads JSON command lines until EOF (or a read error). A line
// longer than the buffer is skipped through its newline, not taken for the
// end of input.
func readCommands(r io.Reader, handle func(cmd, id string)) {
	br := bufio.NewReaderSize(r, 64<<10)
	for {
		line, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = br.ReadSlice('\n')
			}
			if err != nil {
				return
			}
			continue
		}
		if len(line) > 0 {
			var c struct {
				Cmd string `json:"cmd"`
				ID  string `json:"id"`
			}
			if json.Unmarshal(line, &c) == nil && c.Cmd != "" {
				handle(c.Cmd, c.ID)
			}
		}
		if err != nil {
			return
		}
	}
}
