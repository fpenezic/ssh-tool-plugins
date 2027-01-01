package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestOwnerError(t *testing.T) {
	other := status.Error(codes.PermissionDenied, "peer is already registered by a different User or a Setup Key")
	if got := ownerError(other).Error(); !strings.Contains(got, "another user") {
		t.Errorf("other owner: %q", got)
	}
	if got := ownerError(status.Error(codes.PermissionDenied, "user is blocked")).Error(); got != "user is blocked" {
		t.Errorf("blocked: %q", got)
	}
	if got := ownerError(errors.New("no route")).Error(); got != "no route" {
		t.Errorf("plain: %q", got)
	}
}

func TestIsDenied(t *testing.T) {
	expired := status.Error(codes.PermissionDenied, "peer login has expired, please log in once more")
	if !isDenied(expired, msgLoginExpired) || !isDenied(expired, "") || isDenied(expired, msgBlocked) {
		t.Error("expired login not told apart")
	}
	if isDenied(status.Error(codes.Unavailable, msgLoginExpired), "") || isDenied(errors.New(msgLoginExpired), "") {
		t.Error("only a PermissionDenied is a refusal")
	}
}

func TestLoginKindsAsk(t *testing.T) {
	for _, c := range []struct {
		name    string
		kind    loginKind
		flag    uint32
		disable bool
		want    string
	}{
		{"prompt", machineLogin, 0, false, "prompt=login"},
		{"max age", machineLogin, 1, false, "max_age=0"},
		{"none", machineLogin, 2, false, ""},
		{"disabled", machineLogin, 0, true, ""},
		{"renewal always asks", renewLogin, 2, false, "prompt=login"},
		{"renewal, disabled", renewLogin, 0, true, ""},
	} {
		q := url.Values{}
		c.kind.extra(&mgmProto.ProviderConfig{LoginFlag: c.flag, DisablePromptLogin: c.disable}, q)
		if q.Encode() != c.want {
			t.Errorf("%s: %q, want %q", c.name, q.Encode(), c.want)
		}
	}
}

// A second sign-in waits for the callback port as long as one of ours has it,
// and not for another program's.
func TestCallbackPortOfOurs(t *testing.T) {
	for _, ours := range []bool{true, false} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			if ours {
				w.Header().Set(callbackHeader, "1")
			}
			w.WriteHeader(http.StatusBadRequest)
		}))
		u, _ := url.Parse(srv.URL)
		if got := ourLoginOn(context.Background(), []string{"http://localhost:" + u.Port() + "/"}); got != ours {
			t.Errorf("ours %v, got %v", ours, got)
		}
		srv.Close()
	}
}

// A second sign-in waits for the callback port instead of failing.
func TestWaitCallbackListener(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	redirect := fmt.Sprintf("http://localhost:%d/", busy.Addr().(*net.TCPAddr).Port)
	time.AfterFunc(300*time.Millisecond, func() { busy.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ln, got, err := waitCallbackListener(ctx, []string{redirect})
	if err != nil || got != redirect {
		t.Fatalf("got %q, %v", got, err)
	}
	ln.Close()
	if _, _, err := waitCallbackListener(ctx, []string{"https://app.example.com/cb"}); err == nil {
		t.Error("no loopback redirect must fail at once")
	}
}

// A session that runs out while the renewal is open waits for it.
func TestSessionEndedDuringRenewal(t *testing.T) {
	s := &session{}
	if !errors.Is(s.sessionEnded(), errSignInExpired) {
		t.Error("nobody renews: it has expired")
	}
	s.renewing = true
	if err := s.sessionEnded(); err != nil {
		t.Errorf("ended under the user: %v", err)
	}
	s.renewing = false
	if !errors.Is(s.sessionEnded(), errSignInExpired) {
		t.Error("the renewal failed: it has expired")
	}
	s.renewed = true
	if err := s.sessionEnded(); err == nil || errors.Is(err, errSignInExpired) {
		t.Errorf("renewed, but the tunnel is gone: %v", err)
	}
}
