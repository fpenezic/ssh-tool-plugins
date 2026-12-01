package main

import (
	"strings"
	"testing"
)

func TestReadCommands(t *testing.T) {
	in := `{"cmd":"ssh_token","id":"1"}` + "\n" +
		`{"cmd":"x","pad":"` + strings.Repeat("a", 100<<10) + `"}` + "\n" +
		"not json\n" +
		`{"cmd":"ssh_token","id":"2"}`
	var got []string
	readCommands(strings.NewReader(in), func(cmd, id string) { got = append(got, cmd+":"+id) })
	if strings.Join(got, ",") != "ssh_token:1,ssh_token:2" {
		t.Fatalf("commands = %v", got)
	}
}
