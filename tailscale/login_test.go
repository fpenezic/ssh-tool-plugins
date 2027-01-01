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
