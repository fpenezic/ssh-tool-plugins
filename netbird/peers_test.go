package main

import (
	"reflect"
	"testing"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

func TestPeersOf(t *testing.T) {
	nm := &mgmProto.NetworkMap{
		RemotePeers: []*mgmProto.RemotePeerConfig{
			{
				WgPubKey:     "kweb",
				AllowedIps:   []string{"10.20.0.0/16", "100.90.1.7/32", "fd00::7/128"},
				Fqdn:         "web.nb.example.com.",
				AgentVersion: "0.84.0",
				SshConfig:    &mgmProto.SSHConfig{SshPubKey: []byte("ssh-ed25519 AAAA host\n")},
			},
			// Only the engine status knows this one's address.
			{WgPubKey: "kdb", Fqdn: "db.nb.example.com", SshConfig: &mgmProto.SSHConfig{SshPubKey: []byte("ssh-ed25519 BBBB")}},
			{WgPubKey: "knil"},
			nil,
		},
		OfflinePeers: []*mgmProto.RemotePeerConfig{
			{WgPubKey: "kold", AllowedIps: []string{"100.90.1.9/32"}, Fqdn: "archive.nb.example.com"},
		},
	}
	status := map[string]connState{
		"kweb": {Connected: true},
		"kdb":  {IP: "100.90.1.8", Connected: false},
	}
	got := peersOf(nm, status)
	want := []peer{
		{Name: "archive", FQDN: "archive.nb.example.com", IP: "100.90.1.9"},
		{Name: "db", FQDN: "db.nb.example.com", IP: "100.90.1.8", Online: true, SSHHostKey: "ssh-ed25519 BBBB"},
		{Name: "web", FQDN: "web.nb.example.com", IP: "100.90.1.7", IPv6: "fd00::7", Online: true, Connected: true, SSHHostKey: "ssh-ed25519 AAAA host", Version: "0.84.0"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("peersOf:\n got %+v\nwant %+v", got, want)
	}
	if peersJSON(peersOf(nil, nil)) != "[]" {
		t.Fatalf("nil map should give an empty list")
	}
}
