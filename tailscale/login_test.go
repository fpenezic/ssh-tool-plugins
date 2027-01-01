package main

import (
	"strings"
	"testing"

	"tailscale.com/ipn"
)

func TestUpTimeout(t *testing.T) {
	for _, c := range []struct {
		state ipn.State
		page  bool
		want  string
	}{
		{ipn.NeedsLogin, true, "timed out"},
		{ipn.NeedsLogin, false, "no login page"},
		{ipn.NeedsMachineAuth, true, "administrator"},
		{ipn.Starting, false, "did not come up"},
	} {
		if got := upTimeout(c.state, c.page).Error(); !strings.Contains(got, c.want) {
			t.Errorf("%v/%v: %q, want %q", c.state, c.page, got, c.want)
		}
	}
}

func TestReadCommands(t *testing.T) {
	var got []string
	readCommands(strings.NewReader("{\"cmd\":\"login\",\"id\":\"4\"}\nnot json\n{\"id\":\"5\"}\n{\"cmd\":\"x\"}\n"),
		func(cmd, id string) { got = append(got, cmd+":"+id) })
	if strings.Join(got, " ") != "login:4 x:" {
		t.Errorf("got %q", got)
	}
}

func TestTailscaleControl(t *testing.T) {
	for server, want := range map[string]bool{
		"":                                   true,
		"https://controlplane.tailscale.com": true,
		"https://hs.example.com":             false,
		"https://tailscale.com.example.com":  false,
		"https://nottailscale.com":           false,
	} {
		if got := tailscaleControl(server); got != want {
			t.Errorf("%q: %v", server, got)
		}
	}
}

func TestNoRenewalSince(t *testing.T) {
	s := &signIn{}
	if quiet := s.noRenewalSince(); !quiet() {
		t.Error("none at all")
	}
	quiet := s.noRenewalSince()
	s.renewals, s.renewal = 1, 1
	if quiet() {
		t.Error("one is open")
	}
	during := s.noRenewalSince()
	s.renewal = 0
	if quiet() || during() {
		t.Error("one went through meanwhile")
	}
	if later := s.noRenewalSince(); !later() {
		t.Error("an old one does not count")
	}
}
