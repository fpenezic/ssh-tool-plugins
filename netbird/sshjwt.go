package main

// NetBird SSH JWT login for the app (the ssh_token command).
//
// A NetBird SSH server without --disable-ssh-auth takes a JWT from the
// account's IdP as the SSH password, and refuses one issued more than
// maxTokenAge (10 minutes by default) ago. NetBird's own client gets it
// with the daemon's OAuth flow, which lives in an internal package; this
// is the same PKCE flow written out: the flow's settings (client id,
// endpoints, redirect URLs) come from management, asked with this peer's
// key, the login page opens in the user's browser (open_url event), and
// the code comes back to a loopback listener on one of the redirect URLs.
//
// The tokens stay in memory. A later request reuses a token still young
// enough, else uses the refresh token for a fresh one (no browser), else
// runs the login again.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/netbirdio/netbird/client/embed"
	mgmclient "github.com/netbirdio/netbird/shared/management/client"
	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"golang.zx2c4.com/wireguard/wgctrl/wgtypes"
)

// sshTokenReuse is how old a cached token may be and still be handed out:
// well inside the server's default 10 minute limit, with room for the
// connect that uses it.
const sshTokenReuse = 5 * time.Minute

// sshLoginTimeout bounds one browser login.
const sshLoginTimeout = 5 * time.Minute

type sshTokens struct {
	mu       sync.Mutex
	provider *mgmProto.ProviderConfig
	jwt      string
	issued   time.Time
	expires  time.Time // zero = the token says nothing
	refresh  string
	// inflight is the request being answered now: concurrent ones wait
	// for its result (a failure included) instead of queueing a login each.
	inflight *tokenCall
}

type tokenCall struct {
	done chan struct{}
	jwt  string
	err  error
}

var sshJWT sshTokens

// fresh reports whether the cached token can be handed out: young enough
// for the server's age limit and not about to expire.
func (s *sshTokens) fresh(now time.Time) bool {
	if s.jwt == "" || now.Sub(s.issued) >= sshTokenReuse {
		return false
	}
	return s.expires.IsZero() || s.expires.Sub(now) > time.Minute
}

// token returns a JWT for NetBird SSH, logging in when it must. One login
// at a time: a request arriving during one gets its result.
func (s *sshTokens) token(ctx context.Context, client *embed.Client) (string, error) {
	s.mu.Lock()
	if s.fresh(time.Now()) {
		jwt := s.jwt
		s.mu.Unlock()
		return jwt, nil
	}
	if c := s.inflight; c != nil {
		s.mu.Unlock()
		select {
		case <-c.done:
			return c.jwt, c.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	c := &tokenCall{done: make(chan struct{})}
	s.inflight = c
	s.mu.Unlock()

	c.jwt, c.err = s.obtain(ctx, client)

	s.mu.Lock()
	s.inflight = nil
	s.mu.Unlock()
	close(c.done)
	return c.jwt, c.err
}

// obtain refreshes or logs in. The cache fields are touched under s.mu;
// the slow parts (management, token endpoint, browser) run without it.
func (s *sshTokens) obtain(ctx context.Context, client *embed.Client) (string, error) {
	s.mu.Lock()
	provider, refresh := s.provider, s.refresh
	s.mu.Unlock()
	if provider == nil {
		p, err := pkceProvider(ctx, client)
		if err != nil {
			return "", err
		}
		provider = p
		s.mu.Lock()
		s.provider = p
		s.mu.Unlock()
	}
	if refresh != "" {
		tr, err := tokenRequest(ctx, provider, url.Values{
			"grant_type":    {"refresh_token"},
			"refresh_token": {refresh},
		})
		switch {
		case err == nil:
			if jwt, err := s.take(tr); err == nil {
				return jwt, nil
			}
			// Accepted, but no usable token in the answer (OIDC lets a
			// refresh leave out the ID token): the refresh token is still
			// good, so it stays; this time the browser login provides one.
		case !refreshRejected(err):
			// The identity provider is unreachable or failing: a browser
			// login would fail the same way. Keep the refresh token for
			// the next try.
			return "", fmt.Errorf("renew the NetBird SSH login: %w", err)
		default:
			s.mu.Lock()
			s.refresh = "" // expired or revoked: log in again
			s.mu.Unlock()
		}
	}
	tr, err := pkceLogin(ctx, provider, openURL)
	if err != nil {
		return "", err
	}
	return s.take(tr)
}

// take stores a token response: the ID token when the provider says so
// (NetBird's UseIDToken), else the access token.
func (s *sshTokens) take(tr *tokenResponse) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	jwt := tr.AccessToken
	if s.provider.GetUseIDToken() {
		jwt = tr.IDToken
	}
	if jwt == "" {
		return "", errors.New("the identity provider returned no usable token")
	}
	s.jwt = jwt
	s.issued, s.expires = jwtTimes(jwt)
	if tr.RefreshToken != "" {
		s.refresh = tr.RefreshToken
	}
	return jwt, nil
}

// jwtTimes reads the token's iat (what the SSH server measures the age
// from; now when unreadable) and exp (zero when absent).
func jwtTimes(jwt string) (issued, expires time.Time) {
	issued = time.Now()
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return issued, time.Time{}
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return issued, time.Time{}
	}
	var c struct {
		Iat float64 `json:"iat"`
		Exp float64 `json:"exp"`
	}
	if json.Unmarshal(b, &c) != nil {
		return issued, time.Time{}
	}
	if c.Iat > 0 {
		issued = time.Unix(int64(c.Iat), 0)
	}
	if c.Exp > 0 {
		expires = time.Unix(int64(c.Exp), 0)
	}
	return issued, expires
}

// pkceProvider asks management for the account's PKCE flow settings.
func pkceProvider(ctx context.Context, client *embed.Client) (*mgmProto.ProviderConfig, error) {
	mctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	mc, err := managementOf(mctx, client)
	if err != nil {
		return nil, err
	}
	defer mc.Close()
	p, err := pkceSettings(mc, false)
	if err != nil {
		return nil, fmt.Errorf("NetBird SSH login: %w", err)
	}
	return p, nil
}

// managementOf opens a management connection as this client's peer, its
// auth key included. The caller closes it; ctx bounds its whole life.
func managementOf(ctx context.Context, client *embed.Client) (*mgmclient.GrpcClient, error) {
	cfg, err := client.GetConfig()
	if err != nil {
		return nil, fmt.Errorf("netbird config: %w", err)
	}
	key, err := wgtypes.ParseKey(cfg.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("peer key: %w", err)
	}
	if cfg.ManagementURL == nil {
		return nil, errors.New("no management URL")
	}
	mc, err := mgmclient.NewClient(ctx, cfg.ManagementURL.Host, key, cfg.ManagementURL.Scheme == "https", cfg.ManagementAuthKeyOption())
	if err != nil {
		return nil, fmt.Errorf("management: %w", err)
	}
	return mc, nil
}

// pkceSettings asks for the account's PKCE flow. extend marks the renewal
// of a peer's running session.
func pkceSettings(mc *mgmclient.GrpcClient, extend bool) (*mgmProto.ProviderConfig, error) {
	flow, err := mc.GetPKCEAuthorizationFlow(extend)
	if err != nil {
		return nil, fmt.Errorf("not available on this management server (no PKCE flow): %w", err)
	}
	p := flow.GetProviderConfig()
	if p == nil || p.GetClientID() == "" || p.GetAuthorizationEndpoint() == "" || p.GetTokenEndpoint() == "" || len(p.GetRedirectURLs()) == 0 {
		return nil, errors.New("the management server sent an incomplete PKCE login configuration")
	}
	return p, nil
}

// tokenError is an error answer from the token endpoint.
type tokenError struct {
	Status int    // HTTP status
	Code   string // OAuth error code, "" when the body had none
	Desc   string
}

func (e *tokenError) Error() string {
	switch {
	case e.Code != "" && e.Desc != "":
		return fmt.Sprintf("token endpoint: %s (%s)", e.Code, e.Desc)
	case e.Code != "":
		return "token endpoint: " + e.Code
	default:
		return fmt.Sprintf("token endpoint: HTTP %d", e.Status)
	}
}

// refreshRejected reports whether a refresh failed because the identity
// provider refused the refresh token itself (RFC 6749 5.2), as opposed to
// a network error or a server failure worth retrying later.
func refreshRejected(err error) bool {
	var te *tokenError
	if !errors.As(err, &te) {
		return false
	}
	switch te.Code {
	case "invalid_grant", "invalid_client", "unauthorized_client", "invalid_request", "invalid_scope":
		return true
	}
	return te.Status == http.StatusBadRequest || te.Status == http.StatusUnauthorized
}

type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	IDToken      string `json:"id_token"`
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
	ErrorDesc    string `json:"error_description"`
}

// tokenRequest posts to the provider's token endpoint.
func tokenRequest(ctx context.Context, p *mgmProto.ProviderConfig, form url.Values) (*tokenResponse, error) {
	form.Set("client_id", p.GetClientID())
	if p.GetClientSecret() != "" {
		form.Set("client_secret", p.GetClientSecret())
	}
	rctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(rctx, http.MethodPost, p.GetTokenEndpoint(), strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("token endpoint: %w", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		if resp.StatusCode != http.StatusOK {
			return nil, &tokenError{Status: resp.StatusCode}
		}
		return nil, fmt.Errorf("token endpoint: HTTP %d, unreadable answer", resp.StatusCode)
	}
	if tr.Error != "" || resp.StatusCode != http.StatusOK {
		return nil, &tokenError{Status: resp.StatusCode, Code: tr.Error, Desc: tr.ErrorDesc}
	}
	return &tr, nil
}

func randomString(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// callbackListener binds the loopback port of the first redirect URL it
// can: the IdP only sends the code back to a registered one.
func callbackListener(redirects []string) (net.Listener, string, error) {
	var lastErr error
	for _, r := range redirects {
		u, err := url.Parse(r)
		if err != nil || u.Port() == "" {
			continue
		}
		host := u.Hostname()
		if host != "localhost" && host != "127.0.0.1" && host != "::1" {
			continue // only a loopback redirect can reach this process
		}
		addr := "127.0.0.1"
		if host == "::1" {
			addr = "::1"
		}
		ln, err := net.Listen("tcp", net.JoinHostPort(addr, u.Port()))
		if err != nil {
			lastErr = err
			continue
		}
		return ln, r, nil
	}
	if lastErr != nil {
		return nil, "", fmt.Errorf("no free login callback port (%w)", lastErr)
	}
	return nil, "", errors.New("the PKCE login has no loopback redirect URL")
}

// loginKind is what a browser login is for: the words on its page and in its
// errors, and what the identity provider is asked besides the code.
type loginKind struct {
	title string // "NetBird SSH"
	done  string // the sentence shown after a success
	extra func(p *mgmProto.ProviderConfig, q url.Values)
}

var sshLogin = loginKind{title: "NetBird SSH", done: "ssh-tool finishes connecting."}

// openURL hands a login page to the app (open_url event).
func openURL(u string) { emit(map[string]any{"event": "open_url", "url": u}) }

// pkceLogin runs the browser login (open shows the page) and exchanges the
// code.
func pkceLogin(ctx context.Context, p *mgmProto.ProviderConfig, open func(string)) (*tokenResponse, error) {
	// One limit for the wait for the port and the login: the app waits as long.
	ctx, cancel := context.WithTimeout(ctx, sshLoginTimeout)
	defer cancel()
	ln, redirect, err := waitCallbackListener(ctx, p.GetRedirectURLs())
	if err != nil {
		return nil, err
	}
	return pkceLoginOn(ctx, p, open, ln, redirect, sshLogin)
}

// pkceLoginOn is pkceLogin on a bound callback listener (closed when it
// returns) and its redirect URL.
func pkceLoginOn(ctx context.Context, p *mgmProto.ProviderConfig, open func(string), ln net.Listener, redirect string, kind loginKind) (*tokenResponse, error) {
	verifier := randomString(48)
	sum := sha256.Sum256([]byte(verifier))
	state := randomString(24)

	q := url.Values{
		"response_type":         {"code"},
		"client_id":             {p.GetClientID()},
		"redirect_uri":          {redirect},
		"scope":                 {p.GetScope()},
		"state":                 {state},
		"code_challenge":        {base64.RawURLEncoding.EncodeToString(sum[:])},
		"code_challenge_method": {"S256"},
	}
	if p.GetAudience() != "" {
		q.Set("audience", p.GetAudience())
	}
	if kind.extra != nil {
		kind.extra(p, q)
	}
	authURL := p.GetAuthorizationEndpoint()
	if strings.Contains(authURL, "?") {
		authURL += "&" + q.Encode()
	} else {
		authURL += "?" + q.Encode()
	}

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	srv := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set(callbackHeader, "1")
			qs := r.URL.Query()
			var res result
			switch {
			case subtle.ConstantTimeCompare([]byte(qs.Get("state")), []byte(state)) != 1:
				// Not ours (an error response carries the state too):
				// keep waiting for the real callback.
				http.Error(w, "unexpected login callback", http.StatusBadRequest)
				return
			case qs.Get("error") != "":
				res.err = fmt.Errorf("login refused: %s %s", qs.Get("error"), qs.Get("error_description"))
			case qs.Get("code") == "":
				res.err = errors.New("login callback without a code")
			default:
				res.code = qs.Get("code")
			}
			writeLoginPage(w, res.err == nil, kind)
			select {
			case done <- res:
			default:
			}
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	open(authURL)

	wctx, cancel := context.WithTimeout(ctx, sshLoginTimeout)
	defer cancel()
	var res result
	select {
	case <-wctx.Done():
		return nil, fmt.Errorf("%s login timed out (no answer from the browser)", kind.title)
	case res = <-done:
	}
	if res.err != nil {
		return nil, res.err
	}
	return tokenRequest(ctx, p, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {res.code},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	})
}

// handleSSHToken answers one ssh_token command. Never fatal: an error goes
// back in the event, the tunnel stays up.
func handleSSHToken(client *embed.Client, id string) {
	tok, err := sshJWT.token(context.Background(), client)
	ev := map[string]any{"event": "ssh_token", "id": id}
	if err != nil {
		ev["error"] = err.Error()
	} else {
		ev["token"] = tok
	}
	emit(ev)
}

// loginPage is what the browser shows after the IdP's redirect, in
// ssh-tool's sign-in page look (Catppuccin Mocha, Latte when the system is
// light). No external resources. After a success it tries to close itself;
// browsers allow that only for tabs a script opened, so the text says to
// close it.
const loginPage = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>%[1]s - %[7]s</title>
<style>
:root{--bg:#11111b;--card:#1e1e2e;--line:#313244;--text:#cdd6f4;--muted:#a6adc8;--accent:%[2]s;--on:#1e1e2e;color-scheme:dark}
@media (prefers-color-scheme: light){:root{--bg:#e6e9ef;--card:#eff1f5;--line:#ccd0da;--text:#4c4f69;--muted:#6c6f85;--accent:%[3]s;--on:#fff;color-scheme:light}}
*{box-sizing:border-box}
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px 16px;background:var(--bg);color:var(--text);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{width:100%%;max-width:400px;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:32px}
.brand{display:flex;align-items:center;gap:14px;margin-bottom:16px}
.mark{width:48px;height:48px;border-radius:12px;background:var(--accent);color:var(--on);display:flex;align-items:center;justify-content:center;flex:none}
h1{font-size:20px;margin:0;font-weight:800}
.sub{margin:2px 0 0;color:var(--muted);font-size:14px}
p.msg{margin:0;color:var(--muted)}
</style></head><body><main>
<div class="brand"><span class="mark" aria-hidden="true">%[4]s</span><div><h1>%[7]s</h1><p class="sub">%[1]s</p></div></div>
<p class="msg">%[5]s</p>
</main>%[6]s</body></html>`

func writeLoginPage(w http.ResponseWriter, ok bool, kind loginKind) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	title, dark, light := "Login failed", "#f38ba8", "#d20f39"
	mark := `<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round"><path d="M6 6l12 12M18 6L6 18"/></svg>`
	msg, script := "The login was not completed. You can close this tab; ssh-tool shows what happened.", ""
	if ok {
		title, dark, light = "Logged in", "#a6e3a1", "#40a02b"
		mark = `<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>`
		msg = kind.done + " This tab closes by itself in a moment; if it stays open, close it."
		script = `<script>setTimeout(function(){window.close()},2500)</script>`
	}
	_, _ = fmt.Fprintf(w, loginPage, title, dark, light, mark, msg, script, kind.title)
}
