package main

import (
	"encoding/json"
	"net"
	"sort"
	"strings"

	mgmProto "github.com/netbirdio/netbird/shared/management/proto"
)

// peer is one entry of the peers event: a NetBird peer this one may
// reach, as the network map lists it. The app shows the list as a
// dynamic folder, so it is the list a user can connect to, not only the
// peers with an open WireGuard session right now.
type peer struct {
	// ID is the peer's WireGuard public key: stable across a rename
	// (which changes the FQDN), new only when the peer registers again.
	ID        string `json:"id,omitempty"`
	Name      string `json:"name"`
	FQDN      string `json:"fqdn,omitempty"`
	IP        string `json:"ip,omitempty"`
	IPv6      string `json:"ipv6,omitempty"`
	Online    bool   `json:"online"`
	Connected bool   `json:"connected"`
	// SSHHostKey is the host key of the peer's NetBird SSH server
	// (authorized_keys line), as management publishes it, so the app can
	// trust that server without asking. Management sends it for every
	// peer that has one, whether or not the server is turned on there
	// (remote peers' SSHConfig carries no sshEnabled), so it does not
	// say NetBird SSH is on.
	SSHHostKey string `json:"ssh_host_key,omitempty"`
	Version    string `json:"version,omitempty"`
}

// connState is what the engine's status says about one peer, keyed by
// its WireGuard public key (peer.State lives in a NetBird internal
// package, so main copies the fields it needs).
type connState struct {
	IP, IPv6, FQDN string
	Connected      bool
}

// peersComplete reports whether the map carries the peer list: an update
// with no remote peers and RemotePeersIsEmpty unset left the list out
// (protobuf cannot tell an omitted list from an empty one, hence the flag),
// and reporting it as empty would drop every peer from the app's folder.
func peersComplete(nm *mgmProto.NetworkMap) bool {
	return nm != nil && (len(nm.GetRemotePeers()) > 0 || len(nm.GetOfflinePeers()) > 0 || nm.GetRemotePeersIsEmpty())
}

// peersOf builds the peers list from the network map (online and
// offline peers) and the engine's per-peer status. Sorted by name, so
// an unchanged network gives the same JSON.
func peersOf(nm *mgmProto.NetworkMap, status map[string]connState) []peer {
	out := []peer{}
	if nm == nil {
		return out
	}
	add := func(list []*mgmProto.RemotePeerConfig, online bool) {
		for _, rp := range list {
			if rp == nil {
				continue
			}
			p := peer{ID: rp.GetWgPubKey(), FQDN: strings.TrimSuffix(rp.GetFqdn(), "."), Online: online, Version: rp.GetAgentVersion()}
			for _, a := range rp.GetAllowedIps() {
				ip, _, err := net.ParseCIDR(a)
				if err != nil {
					continue
				}
				// The first /32 and /128 are the peer's own overlay
				// addresses; wider prefixes are routes behind it.
				if ip.To4() != nil && p.IP == "" && strings.HasSuffix(a, "/32") {
					p.IP = ip.String()
				} else if ip.To4() == nil && p.IPv6 == "" && strings.HasSuffix(a, "/128") {
					p.IPv6 = ip.String()
				}
			}
			if st, ok := status[rp.GetWgPubKey()]; ok {
				p.Connected = st.Connected
				if p.IP == "" {
					p.IP = st.IP
				}
				if p.IPv6 == "" {
					p.IPv6 = st.IPv6
				}
				if p.FQDN == "" {
					p.FQDN = strings.TrimSuffix(st.FQDN, ".")
				}
			}
			p.SSHHostKey = strings.TrimSpace(string(rp.GetSshConfig().GetSshPubKey()))
			p.Name = p.FQDN
			if i := strings.IndexByte(p.Name, '.'); i > 0 {
				p.Name = p.Name[:i]
			}
			if p.Name == "" {
				p.Name = p.IP
			}
			if p.Name == "" {
				continue
			}
			out = append(out, p)
		}
	}
	add(nm.GetRemotePeers(), true)
	add(nm.GetOfflinePeers(), false)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].IP < out[j].IP
	})
	return out
}

func peersJSON(p []peer) string {
	b, _ := json.Marshal(p)
	return string(b)
}
