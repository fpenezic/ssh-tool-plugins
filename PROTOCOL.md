# Helper protocol (version 1)

How ssh-tool talks to a plugin process. Everything is line-delimited
JSON: events on the helper's stdout, commands on its stdin. stderr is
free-form log text the app copies into its own log.

## Start

The app runs the helper with plugin-specific flags (`--help` lists them)
and passes secrets through the environment, never argv (argv is visible
in the process list):

| Plugin | Variable | Meaning |
| --- | --- | --- |
| netbird | `SSHTOOL_NB_SETUP_KEY` | setup key, first registration only |
| netbird | `SSHTOOL_NB_IDENTITY` | this machine's key from an earlier `identity` event (`--login browser`, `--logout`) |
| tailscale | `SSHTOOL_TS_AUTHKEY` | auth key, first registration only |
| openconnect | `SSHTOOL_OC_CERT`, `SSHTOOL_OC_KEY` | client certificate chain and key, PEM |
| openconnect | `SSHTOOL_OC_KEY_PASSWORD` | password of an encrypted key (optional) |
| openconnect | `SSHTOOL_OC_SESSION` | `1` = report the session cookie (`session` event); AnyConnect only |
| openconnect | `SSHTOOL_OC_COOKIE` | session cookie from an earlier, detached run to resume with |
| openconnect | `SSHTOOL_OC_DEBUG` | `1` = the VPN engine's debug log on stderr |
| openvpn | `SSHTOOL_OVPN_CONFIG` | the .ovpn configuration, every file inline |
| checkpoint | `SSHTOOL_CP_DEBUG` | `1` = log the login and tunnel exchange on stderr |

`--login browser` (netbird, tailscale) signs the machine in through the browser instead of a key: the login page comes as an `open_url` event before `ready`, only when a sign-in is needed (a new machine, or one whose sign-in expired). The helper allows five minutes for the page, and NetBird's waits up to five more before it while another sign-in of ours holds the callback port, so the app's own start timeout must be longer than both (the app uses 13 minutes). `--logout` (same plugins) removes this machine from the network and exits: 0 when done, an `error` event and 1 otherwise (`"final":true` when trying again later cannot help). Helpers before netbird-v1.13 and tailscale-v1.10 do not know either flag.

`--version` prints the release tag the binary was built from and exits.
`--check` (openvpn) validates `SSHTOOL_OVPN_CONFIG` and prints one
`{"event":"check","remotes":[..],"auth_user_pass":..,"static_challenge":"..",
"client_cert":..,"tls_wrap":"..","warnings":[..]}` line, or an `error`.

## Events (stdout)

```json
{"event":"ready","socks":"127.0.0.1:PORT","protocol":1}
```
The network is up and the SOCKS5 proxy listens. `protocol` is this
document's version; the app refuses a helper outside the range it speaks.

```json
{"event":"status","peers":3,"transport":"dtls"}
```
Heartbeat, about every 15 s. Fields are optional per plugin.

```json
{"event":"info","info":{"addresses":["10.0.0.5/32"],"routes":[...],"dns":[...],"mtu":1340,"transport":"dtls"}}
```
Tunnel details for the app's Details view; sent at start and whenever they change (openconnect, openvpn, checkpoint, netbird). The app also remembers `routes`, `search_domains` (the DNS search domains) and `split_dns` (domains resolved through the tunnel), and its app proxy routes names in those domains through the tunnel. A report with a `routes` field, an empty list included, is taken as the whole description (routes and domain lists it does not carry are cleared); one without the field changes only what it carries. The NetBird helper always sends the field. NetBird reports the peer's NetBird domain and its nameserver groups' match domains (search domains for the groups with search on).

```json
{"event":"peers","list":[{"id":"<wireguard public key>","name":"web","fqdn":"web.nb.example.com","ip":"100.90.1.7","ipv6":"fd00::7","online":true,"connected":true,"ssh_host_key":"ssh-ed25519 AAAA...","version":"0.84.0"}]}
```
The peers this one may reach, for the app's peers folder (netbird); sent at start and whenever the list changes, always the whole list (an update that leaves the peer list out sends nothing). `id` is the peer's WireGuard public key: it survives a rename, which changes `fqdn` (`list`, not `peers`: the status event uses that name for a count). `online` means the management server lists the peer as online, `connected` that a tunnel to it is open now. `ssh_host_key` is the host key of the peer's NetBird SSH server as management publishes it; it is sent whether or not that server is turned on (management does not say), so it only lets the app trust that server without asking. Optional fields may be missing.

```json
{"event":"auth","id":"1","banner":"..","message":"..","error":"..",
 "fields":[{"key":"main:username:1","name":"username","label":"Username:","kind":"text","value":"","options":[]}]}
```
A login form to answer (openconnect, openvpn, checkpoint). The OpenVPN
and Check Point plugins ask with fields named `username`, `password` and
`response` (the answer to a static or dynamic challenge, or to a further
Check Point login factor; usually a one-time code). `kind` is `text`, `password` or
`select` (with `options`). `error` is set when the gateway rejected the
previous answer. The app answers with an `auth` command, or `cancel`.

```json
{"event":"session","cookie":".."}
```
The session cookie, sent once the tunnel is up and again if a later
login replaces it (openconnect, with `SSHTOOL_OC_SESSION=1`). A bearer
credential for the gateway session: the app keeps it in memory only and
passes it back in `SSHTOOL_OC_COOKIE`. A cookie the gateway no longer
knows makes the helper fall back to a normal login (`auth` events).

```json
{"event":"error","error":"..","cert_pin":"pin-sha256:..","cert_subject":"CN=..","cert_changed":false}
```
Fatal; the helper exits after it. The `cert_*` fields mean the gateway
certificate is not trusted: the app may ask the user and restart the
helper with that pin accepted. `"unreachable": true` (openconnect) means
the gateway did not answer at all (no TLS answer within 10 seconds), so
the app may start the helper again with the profile's next gateway; any
other error, a rejected login above all, is not retried elsewhere.

```json
{"event":"open_url","url":"https://.."}
```
A login page for the user's browser (openvpn: the server holds the login
open until it is done there; netbird: the NetBird SSH login an `ssh_token`
command started; netbird, tailscale: the sign-in of `--login browser`). Only
http(s).

```json
{"event":"identity","key":".."}
```
The machine's new private key (netbird, `--login browser`), sent right before it is registered: until a `login` event or `ready` it is not known that it was. Secret: the app stores it encrypted for this machine only, never synced, and passes it back in `SSHTOOL_NB_IDENTITY`. The helper does not write it to disk. Tailscale keeps its identity in the state dir instead.

```json
{"event":"login","expires":1798922484}
{"event":"login","id":"9","expires":1798922488}
{"event":"login","id":"9","error":".."}
{"event":"login","expired":true}
```
The sign-in of `--login browser`: when it ends (unix seconds, 0 = it does not), sent once the tunnel is up and whenever it changes. One with 0 comes before `ready`, as soon as the user is done in the browser: the machine is a device of the network from then on, even if the start fails. With an `id` it answers a `login` command; an `error` there is not fatal. `expired` comes right before the fatal `error` of a tunnel whose sign-in ran out.

```json
{"event":"ssh_token","id":"7","token":"eyJ..."}
{"event":"ssh_token","id":"7","error":".."}
```
The answer to an `ssh_token` command (netbird): a JWT for a NetBird SSH server that requires one, sent as the SSH password. Secret: the app keeps it in memory only. The helper gets it with the account's PKCE login (settings from management, page shown through `open_url`, code back on a loopback redirect URL), reuses a token for a few minutes and refreshes it without the browser while it can. An `error` here is not fatal: the tunnel stays up.

## Commands (stdin)

```json
{"cmd":"auth","id":"1","values":{"main:username:1":"alice"}}
{"cmd":"cancel"}
{"cmd":"detach"}
{"cmd":"ssh_token","id":"7"}
{"cmd":"login","id":"9"}
```

`login` (netbird, tailscale with `--login browser`) signs in again while the tunnel stays up, to push its end further: `open_url`, then a `login` event with the same `id`.

`ssh_token` (netbird) asks for a NetBird SSH JWT; the answer is an `ssh_token` event with the same `id`. A helper that does not know it ignores it, so the app gives up after its own timeout.

`detach` (openconnect) exits without ending the session at the gateway,
so it can be resumed with the cookie; closing stdin logs out. A helper
that does not know `detach` ignores it, and the app falls back to
closing stdin.

Closing stdin (EOF) shuts the helper down cleanly.

## Compatibility

Additions (new events, new optional fields, new commands) keep the
version at 1; a reader ignores what it does not know. A change that an
older app would misread bumps the version, and the release tag major with
it.
