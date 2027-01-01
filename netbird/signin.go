package main

// Browser sign-in of this machine (--login browser).
//
// Instead of a setup key the peer registers with a token from the account's
// identity provider, the way NetBird's own client does. The embedded client
// takes one credential only, and a token would be needed at every start, so
// the sign-in is done here through the management client: the machine's own
// key is registered with the token, and the tunnel starts with that key
// alone. The token is used once and never stored.
//
// The key is the app's to keep (identity event, SSHTOOL_NB_IDENTITY): this
// process never writes it to disk.

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	"github.com/netbirdio/netbird/client/system"
	mgmclient "github.com/netbirdio/netbird/shared/management/client"
	"github.com/netbirdio/netbird/shared/management/client/common"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Phrases of the management server's refusals (shared/management/status):
// their gRPC code is PermissionDenied for all of them.
const (
	msgLoginExpired = "login has expired"
	msgBlocked      = "user is blocked"
	msgOtherOwner   = "already registered by a different User"
)

// managementTimeout bounds the management calls of one sign-in step.
const managementTimeout = 30 * time.Second

var errSignInExpired = errors.New("the NetBird sign-in of this computer has expired - connect again to sign in")

// machineLogin is the browser login that registers or renews a machine. It
// asks the identity provider what management says to ask, so that a session
// left in the browser does not sign in without a word.
var machineLogin = loginKind{
	title: "NetBird",
	done:  "ssh-tool finishes signing this computer in.",
	extra: func(p *mgmProto.ProviderConfig, q url.Values) {
		if p.GetDisablePromptLogin() {
			return
		}
		switch common.LoginFlag(p.GetLoginFlag()) {
		case common.LoginFlagPromptLogin:
			q.Set("prompt", "login")
		case common.LoginFlagMaxAge0:
			q.Set("max_age", "0")
		}
	},
}

// renewLogin is machineLogin for a session that still runs: always asks who
// signs in, the renewal is refused for any other user.
var renewLogin = loginKind{
	title: "NetBird",
	done:  "ssh-tool renews the sign-in of this computer.",
	extra: func(p *mgmProto.ProviderConfig, q url.Values) {
		if !p.GetDisablePromptLogin() {
			q.Set("prompt", "login")
		}
	},
}

// isDenied reports a refusal of management containing phrase ("" = any).
func isDenied(err error, phrase string) bool {
	s, ok := status.FromError(err)
	return ok && s.Code() == codes.PermissionDenied && strings.Contains(s.Message(), phrase)
}

// serverText is a management error without the gRPC wrapping.
func serverText(err error) string {
	if s, ok := status.FromError(err); ok {
		return s.Message()
	}
	return err.Error()
}

// ownerError words a refused registration or renewal. Another user's sign-in
// cannot take over this machine's peer, and its token is spent by the try
// (management takes each one once), so the way on is a sign-out first.
func ownerError(err error) error {
	if isDenied(err, msgOtherOwner) {
		return errors.New("this computer is signed in to NetBird as another user - sign out of the profile first, then sign in again")
	}
	return errors.New(serverText(err))
}

func machineInfo(ctx context.Context, device string) *system.Info {
	//nolint:staticcheck // the key's type is upstream's
	return system.GetInfo(context.WithValue(ctx, system.DeviceNameCtxKey, device))
}

// signedInClient returns a client whose key is registered, signing in
// through the browser when it is not (or its login expired). newClient makes
// one for a private key; identity is the saved key, "" on a machine that
// never signed in.
func signedInClient(ctx context.Context, newClient func(key string) (*embed.Client, error), identity, device string) (*embed.Client, error) {
	isNew := identity == ""
	if isNew {
		k, err := wgtypes.GeneratePrivateKey()
		if err != nil {
			return nil, err
		}
		identity = k.String()
	}
	client, err := newClient(identity)
	if err != nil {
		return nil, err
	}
	if !isNew {
		err := withManagement(ctx, client, func(mc *mgmclient.GrpcClient) error {
			_, err := mc.Login(machineInfo(ctx, device), nil, nil)
			return err
		})
		if err == nil {
			return client, nil
		}
		if !isDenied(err, "") || isDenied(err, msgBlocked) {
			return nil, errors.New(serverText(err))
		}
	}

	jwt, err := browserToken(ctx, client, false, machineLogin)
	if err != nil {
		return nil, err
	}
	if isNew {
		// Before it is registered: ended right after, this process would
		// leave a peer nobody has the key of.
		emit(map[string]any{"event": "identity", "key": identity})
	}
	err = withManagement(ctx, client, func(mc *mgmclient.GrpcClient) error {
		_, err := mc.Register("", jwt, machineInfo(ctx, device), nil, nil)
		return err
	})
	if err != nil {
		return nil, ownerError(err)
	}
	emit(map[string]any{"event": "login", "expires": 0})
	return client, nil
}

// withManagement runs fn on a management connection of its own.
func withManagement(ctx context.Context, client *embed.Client, fn func(mc *mgmclient.GrpcClient) error) error {
	mctx, cancel := context.WithTimeout(ctx, managementTimeout)
	defer cancel()
	mc, err := managementOf(mctx, client)
	if err != nil {
		return err
	}
	defer mc.Close()
	return fn(mc)
}

// browserToken runs the browser login and returns the token management takes.
func browserToken(ctx context.Context, client *embed.Client, extend bool, kind loginKind) (string, error) {
	var p *mgmProto.ProviderConfig
	if err := withManagement(ctx, client, func(mc *mgmclient.GrpcClient) (err error) {
		p, err = pkceSettings(mc, extend)
		return err
	}); err != nil {
		return "", fmt.Errorf("browser sign-in: %w", err)
	}
	ln, redirect, err := waitCallbackListener(ctx, p.GetRedirectURLs())
	if err != nil {
		return "", err
	}
	tr, err := pkceLoginOn(ctx, p, openURL, ln, redirect, kind)
	if err != nil {
		return "", err
	}
	jwt := tr.AccessToken
	if p.GetUseIDToken() {
		jwt = tr.IDToken
	}
	if jwt == "" {
		return "", errors.New("the identity provider returned no usable token")
	}
	return jwt, nil
}

// callbackHeader marks the answers of a login callback listener of ours.
const callbackHeader = "X-Ssh-Tool-Login"

// portGrace is how long a port held by some other program may take to come
// free.
const portGrace = 3 * time.Second

// waitCallbackListener is callbackListener that waits while another login of
// ours holds the port: the redirect URLs are the account's, so two profiles
// signing in at once need the same one. Another program's port is an error
// soon, for it may never come free.
func waitCallbackListener(ctx context.Context, redirects []string) (net.Listener, string, error) {
	wctx, cancel := context.WithTimeout(ctx, sshLoginTimeout)
	defer cancel()
	start := time.Now()
	for {
		ln, redirect, err := callbackListener(redirects)
		if err == nil || !portTaken(err) {
			return ln, redirect, err
		}
		if ourLoginOn(wctx, redirects) {
			start = time.Now()
		} else if time.Since(start) > portGrace {
			return nil, "", err
		}
		select {
		case <-wctx.Done():
			return nil, "", err
		case <-time.After(time.Second):
		}
	}
}

// ourLoginOn asks the callback ports whether one of our logins has them.
func ourLoginOn(ctx context.Context, redirects []string) bool {
	c := &http.Client{
		Timeout:       time.Second,
		Transport:     &http.Transport{DisableKeepAlives: true}, // no proxy: it is this machine
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	for _, r := range redirects {
		u, err := url.Parse(r)
		if err != nil || u.Port() == "" || u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1" && u.Hostname() != "::1" {
			continue
		}
		host := "127.0.0.1" // as callbackListener binds
		if u.Hostname() == "::1" {
			host = "::1"
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, "http://"+net.JoinHostPort(host, u.Port())+"/", nil)
		if err != nil {
			continue
		}
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.Header.Get(callbackHeader) != "" {
			return true
		}
	}
	return false
}

func portTaken(err error) bool {
	// 10048 is WSAEADDRINUSE, which Go does not map to EADDRINUSE.
	var errno syscall.Errno
	return errors.Is(err, syscall.EADDRINUSE) || errors.As(err, &errno) && errno == 10048
}

// session follows the sign-in of a running peer.
type session struct {
	client *embed.Client
	device string

	mu       sync.Mutex
	renewing bool
	renewed  bool
	ended    bool  // the session ran out while a renewal was open
	synced   int64 // deadline in the last network map
	expires  int64 // deadline in force, unix seconds, 0 = none
	reported bool
}

// check reports a changed deadline to the app. It returns errSignInExpired
// once management has ended the session: the engine is down for good then.
func (s *session) check() error {
	sr, err := s.client.GetLatestSyncResponse()
	if err != nil {
		if st, serr := s.client.Status(); serr == nil && st.ManagementState.Error != nil && isDenied(st.ManagementState.Error, "") {
			if isDenied(st.ManagementState.Error, msgLoginExpired) {
				return s.sessionEnded()
			}
			return errors.New(serverText(st.ManagementState.Error))
		}
		return nil // restarting, or no map yet
	}
	t := sr.GetSessionExpiresAt()
	if t == nil {
		return nil // this map says nothing about it: what was known stays
	}
	at := max(t.AsTime().Unix(), 0) // the zero time: it does not end
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.reported && at == s.synced {
		return nil
	}
	if !s.reported && s.renewed && at != 0 {
		// Renewed before the first report: the map still has the old end.
		s.synced, s.reported = at, true
		return nil
	}
	// A renewal is answered directly and may never show up in the map, so
	// only a deadline that is new here replaces the one in force.
	s.synced, s.expires, s.reported = at, at, true
	emit(map[string]any{"event": "login", "expires": at})
	return nil
}

// errEndedBefore: a renewal that went through too late for its tunnel.
var errEndedBefore = errors.New("this computer is signed in again, but the tunnel had ended before that - connect again")

// sessionEnded is the error to stop with once management ended the session,
// nil while a renewal is still open in the browser: stopping would throw the
// user's login away. The tunnel is down either way; after a renewal that went
// through the next start needs no page.
func (s *session) sessionEnded() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.renewing {
		s.ended = true
		return nil
	}
	if s.ended && s.renewed {
		return errEndedBefore
	}
	return errSignInExpired
}

// renew answers one login command: a new sign-in that leaves the tunnel up.
// Never fatal.
func (s *session) renew(ctx context.Context, id string) {
	s.mu.Lock()
	if s.renewing {
		s.mu.Unlock()
		emit(map[string]any{"event": "login", "id": id, "error": "a sign-in is already open in the browser"})
		return
	}
	s.renewing, s.renewed = true, false
	s.mu.Unlock()
	at, err := s.extend(ctx)
	// The answer goes out under the lock: check ends the process once it sees
	// that the renewal is over, and must not be first.
	s.mu.Lock()
	defer s.mu.Unlock()
	s.renewing = false
	if err != nil {
		emit(map[string]any{"event": "login", "id": id, "error": err.Error()})
		return
	}
	s.expires, s.renewed = at, true
	if s.ended {
		// Signed in, but the tunnel was over before: check stops it now.
		emit(map[string]any{"event": "login", "expires": at})
		emit(map[string]any{"event": "login", "id": id, "error": errEndedBefore.Error()})
		return
	}
	emit(map[string]any{"event": "login", "id": id, "expires": at})
}

func (s *session) extend(ctx context.Context) (int64, error) {
	jwt, err := browserToken(ctx, s.client, true, renewLogin)
	if err != nil {
		return 0, err
	}
	var at int64
	err = withManagement(ctx, s.client, func(mc *mgmclient.GrpcClient) error {
		r, err := mc.ExtendAuthSession(machineInfo(ctx, s.device), jwt)
		if err != nil {
			return ownerError(err)
		}
		if t := r.GetSessionExpiresAt(); t != nil {
			at = max(t.AsTime().Unix(), 0)
		}
		return nil
	})
	return at, err
}

// errRoleMayNot is a sign-out that will not work later either.
var errRoleMayNot = errors.New("the account's role may not remove devices, an administrator has to")

// signOut removes this machine's peer from the account (--logout).
func signOut(ctx context.Context, client *embed.Client) error {
	err := withManagement(ctx, client, func(mc *mgmclient.GrpcClient) error { return mc.Logout() })
	// The client wraps it with %w, which status.FromError looks through.
	if s, ok := status.FromError(err); ok && s.Code() == codes.NotFound {
		return nil // gone already (removed in the dashboard)
	}
	// That text alone: other refusals (the server could not look the role up,
	// the user is blocked) may pass.
	if isDenied(err, "") && strings.HasSuffix(serverText(err), "= permission denied") {
		// Management deletes the peer with its owner's rights.
		return errRoleMayNot
	}
	if err != nil {
		return errors.New(serverText(err))
	}
	return nil
}
