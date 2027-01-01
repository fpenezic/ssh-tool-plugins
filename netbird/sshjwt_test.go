package main

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func fakeJWT(iat int64) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(`{"iat":`+strconv.FormatInt(iat, 10)+`}`)) + ".sig"
}

func TestJWTIssuedAt(t *testing.T) {
	if got, exp := jwtTimes(fakeJWT(1700000000)); got.Unix() != 1700000000 || !exp.IsZero() {
		t.Fatalf("iat = %v exp = %v", got, exp)
	}
	if got, _ := jwtTimes("not.a.jwt"); time.Since(got) > time.Minute {
		t.Fatalf("unreadable token should count as issued now, got %v", got)
	}
	// Young but about to expire: not reused.
	s := sshTokens{jwt: "x", issued: time.Now(), expires: time.Now().Add(30 * time.Second)}
	if s.fresh(time.Now()) {
		t.Fatal("a token expiring in 30 s must not be reused")
	}
	s.expires = time.Now().Add(time.Hour)
	if !s.fresh(time.Now()) {
		t.Fatal("a young token with a long expiry should be reused")
	}
}

// A whole PKCE login against a fake IdP: the "browser" follows the auth URL
// straight to the redirect with the state and a code; the token endpoint
// checks the verifier is sent.
func TestPKCELogin(t *testing.T) {
	jwt := fakeJWT(time.Now().Unix())
	// A callback listener of the test's own on a free port.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	cb := "http://" + ln.Addr().String() + "/"
	redirect := "http://localhost:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) + "/"
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "c0de" || r.Form.Get("code_verifier") == "" || r.Form.Get("client_id") != "cid" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
			return
		}
		_, _ = w.Write([]byte(`{"access_token":"at","id_token":"` + jwt + `","refresh_token":"rt"}`))
	}))
	defer idp.Close()
	p := &mgmProto.ProviderConfig{
		ClientID:              "cid",
		AuthorizationEndpoint: idp.URL + "/authorize",
		TokenEndpoint:         idp.URL + "/token",
		RedirectURLs:          []string{"https://example.com/cb", redirect},
		Scope:                 "openid",
		UseIDToken:            true,
	}
	browser := func(auth string) {
		u, err := url.Parse(auth)
		if err != nil {
			t.Error(err)
			return
		}
		q := u.Query()
		if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != redirect {
			t.Errorf("auth URL = %s", auth)
		}
		go func() {
			// Stray callbacks with the wrong state are ignored, an error
			// response among them.
			for _, stray := range []string{"?state=bogus&code=x", "?error=access_denied", "?state=bogus&error=access_denied"} {
				if resp, err := http.Get(cb + stray); err == nil {
					resp.Body.Close()
				}
			}
			if resp, err := http.Get(cb + "?state=" + url.QueryEscape(q.Get("state")) + "&code=c0de"); err == nil {
				resp.Body.Close()
			}
		}()
	}
	tr, err := pkceLoginOn(context.Background(), p, browser, ln, redirect, sshLogin)
	if err != nil {
		t.Fatal(err)
	}
	var s sshTokens
	s.provider = p
	if got, err := s.take(tr); err != nil || got != jwt || s.jwt != jwt || s.refresh != "rt" {
		t.Fatalf("take: %v jwt=%q refresh=%q", err, s.jwt, s.refresh)
	}
	// A young token is reused without asking anyone.
	if got, err := s.token(context.Background(), nil); err != nil || got != jwt {
		t.Fatalf("reuse: %q %v", got, err)
	}
}

func TestRefreshRejected(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{&tokenError{Status: 400, Code: "invalid_grant"}, true},
		{&tokenError{Status: 401}, true},
		{&tokenError{Status: 503}, false},
		{&tokenError{Status: 500, Code: "server_error"}, false},
		{context.DeadlineExceeded, false},
	}
	for _, c := range cases {
		if got := refreshRejected(c.err); got != c.want {
			t.Errorf("%v: got %v", c.err, got)
		}
	}
}

// A refresh that fails for a transient reason keeps the refresh token and
// does not start a browser login.
func TestTransientRefreshKeepsToken(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer idp.Close()
	s := sshTokens{
		provider: &mgmProto.ProviderConfig{ClientID: "cid", TokenEndpoint: idp.URL, AuthorizationEndpoint: idp.URL, RedirectURLs: []string{"http://localhost:1/"}},
		refresh:  "rt",
	}
	if _, err := s.obtain(context.Background(), nil); err == nil || !strings.Contains(err.Error(), "renew") {
		t.Fatalf("obtain = %v", err)
	}
	if s.refresh != "rt" {
		t.Fatal("a transient failure must keep the refresh token")
	}
}

// A refresh accepted without an ID token keeps the refresh token.
func TestRefreshWithoutIDTokenKeepsToken(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"access_token":"at","refresh_token":""}`))
	}))
	defer idp.Close()
	s := sshTokens{
		provider: &mgmProto.ProviderConfig{ClientID: "cid", TokenEndpoint: idp.URL, AuthorizationEndpoint: idp.URL, UseIDToken: true, RedirectURLs: []string{"https://example.com/only-remote"}},
		refresh:  "rt",
	}
	// The browser login cannot start (no loopback redirect): the error
	// comes from there, after the refresh, and the token must survive it.
	if _, err := s.obtain(context.Background(), nil); err == nil {
		t.Fatal("obtain should fail without a loopback redirect")
	}
	if s.refresh != "rt" {
		t.Fatal("an accepted refresh without an ID token must keep the refresh token")
	}
}

func TestLoginPage(t *testing.T) {
	for _, ok := range []bool{true, false} {
		rec := httptest.NewRecorder()
		writeLoginPage(rec, ok, sshLogin)
		b := rec.Body.String()
		if strings.Contains(b, "%!") || !strings.Contains(b, "<h1>NetBird SSH</h1>") || strings.Contains(b, "window.close()") != ok {
			t.Fatalf("ok=%v page = %s", ok, b)
		}
	}
}
