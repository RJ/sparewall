# Operations

## Changing the configuration

| Task | Command |
| --- | --- |
| Show the document or a part of it | `sparewall get [path] [-o json\|yaml]` |
| Set values (one change, one confirm window) | `sparewall set networks.users.mtu=1400 dhcp.users.lease_time=7200` |
| Remove a key or map entry | `sparewall unset vpn.roadwarrior.peers.old-laptop` |
| Merge a fragment | `sparewall merge -f add-guest-vlan.yaml` |
| Replace the whole document | `sparewall apply -f site.yaml` |
| RFC 6902 operations | `sparewall patch --type json -f ops.json` |
| Preview | `sparewall diff -f fragment.yaml` or any change with `--dry-run` |
| Edit in `$EDITOR` | `sparewall edit [path]` |

Keys containing dots or `->` are quoted: `policy.'wan->self'.rules`.
Values are typed by the schema, so `vlan=20` is a number. Every change
carries the generation it was based on; if someone changed the
configuration in between, you get a conflict (exit code 4) instead of
overwriting their change.

Over SSH, changes get a 120-second confirm window by default; set
`--confirm 0` to apply without one, or `--no-prompt` to confirm later with
`sparewall confirm`.

## Generations

```shell
sparewall history            # newest first, with author and summary
sparewall rollback           # back to the previous generation
sparewall rollback 12        # to a specific one
sparewall export > site.yaml # canonical form, for git
```

A rollback is a new generation with the old document ("rollback to
generation 12" in `history`); the generation it replaced stays in history,
so a rollback can itself be rolled back. In a pair it reaches the peer like
any change, so it needs the peer reachable (or `--allow-diverge`). The
exception is a change still waiting for confirmation: `rollback` just
discards it, with or without the peer, since it was never pushed.

### A generation the node cannot read

If the coordinator cannot read the active generation's document at boot,
it runs the newest generation in its history that it can read, instead of
stopping. That happens to a document from a newer release after
`bootc rollback` (it says which schema revision it needs), or to a damaged
file. If no generation is readable, it runs the bootstrap configuration:
only the management port comes up, with SSH and HTTPS, forwarding is
dropped and the providers stop.

Either way health reports `generation` **failed**, naming the generation,
why it cannot be read and what runs instead, so in a pair the peer keeps
or takes the gateway addresses. The node stays in this state until you run
`sparewall rollback` to a generation it can read, or apply a whole document
with `sparewall apply -f`. `sparewall set` and other partial changes are
refused, since there is no document to change. A change left unconfirmed
reverts to what ran before it. Backups still work: the bundle keeps the
unreadable generation's files as they are.

### Schema revisions

A document's `schema` is the oldest schema revision that reads it: each
field names the revision that added it, and the coordinator records the
newest revision among the fields a change uses. You never need to set it;
any revision up to the newest the release reads is accepted. A document
that uses nothing new stays readable by older releases, so rolling a node
back to one of them keeps its configuration.

| Revision | Added | First read by |
| --- | --- | --- |
| 1 | Everything up to 0.2.0 | 0.2.0 |
| 2 | `management.web` | 0.3.2 (0.3.0 and 0.3.1 read the field but only `schema: 1`) |
| 3 | `updates.check`, `updates.window_minutes`, `networks.<name>.vmac`, `backup.retention`, `management.sources`; the value `updates.mode: windowed` | 0.4.0 |
| 4 | `logging.remote.ca`, `logging.remote.certificate`, `metrics.retention`, `metrics.retention_size`, `vpn.<name>.peers.<peer>.keepalive`, `vpn_clients`; the values `logging.remote.provider: syslog` and `metrics.mode: local` | 0.5.0 |
| 5 | `networks.<name>.ipv6`, `objects.<name>.suffixes`; the value `objects.<name>.type: ipv6`; an IPv6 address in a rule's `src` or `dst` or in `management.sources` | 0.6.0 |
| 6 | Hosts by suffix (`objects.<name>.suffixes`) on a network whose `ipv6.mode` is `delegated`; an IPv6 address or `ipv6` object in `management.sources` | 0.7.0 |
| 7 | `dns.intercept`, `dns.filters`, `dns.dynamic`, `provider_options` | 0.8.0 |
| 8 | `dns.tls_forwarders`, `dns.tls_ca`, `ntp.nts`, `ntp.nts_ca`, `blocklists` | 0.9.0 |
| 9 | `devices` | 0.10.0 |
| 10 | `timezone`, `schedules`; `cake`'s `upload`, `download`, `overhead`, `fairness` and `diffserv`; a rule's `schedule` and `priority`; a device's `cap` and a network's `device_cap` | 0.11.0 |
| 11 | `cluster.sync_post_quantum` | 0.12.0 |
| 12 | `objects.<name>.resolved`; `management.listen` | the next release |

In a pair, a change, rollback included, that needs a newer revision than
the peer reads is refused until the peer is upgraded: each node reports
the newest revision it reads, and one that does not say (0.3.1 or older)
reads revision 1. What the peer last said holds while it is out of
reach, and across a restart, so a change with `--allow-diverge` during
a cut sync link is checked against it. If the peer is rolled back
meanwhile, it refuses a generation it cannot read when one reaches it
(as `sync --from`), so nothing runs that cannot be read. Until a peer
has answered once (a new pairing), a change that needs more than
revision 1 waits for it; a new pairing itself is not checked this way:
each node checks its own apply.

## Secrets and tokens

Secrets never appear in the document; it refers to them as
`secret:<name>`.

```shell
sparewall secret set dns-tsig          # reads the value from stdin, or a prompt
sparewall secret list                  # names and versions only
sparewall token create prometheus --role monitor --expires 90d
sparewall token list
sparewall token revoke prometheus
```

On a pair, cluster secrets follow the pair: a new version set on either
node reaches the other. A delete does too: `sparewall secret delete`
leaves a record at the next version, so the peer deletes its copy rather
than sending it back, and a secret set again after a delete continues
from that version, so a rotation done as delete-then-set holds on both
nodes (#442). Until both nodes run 0.10.0, a delete reaches only the node
it was made on.

A secret cannot be read back, so `secret set` helps you check what you
stored. At a prompt it asks twice (`--no-confirm` asks once). It warns
about a carriage return or whitespace at either end of the value, which
usually come with a paste. It also reports the stored length:

```console
$ sparewall secret set backup-password --fingerprint
Value for backup-password:
Value for backup-password again:
Stored backup-password (version 2, cluster): 32 bytes, fingerprint 9f3a1c0d.
```

To compare the fingerprint with the copy in your password manager:

```shell
printf %s "$value" | sha256sum | cut -c1-8
```

`--fingerprint` is opt-in: it narrows the search for a weak value, so
use it for keys and long random passwords only.

Roles: `monitor` (health and metrics), `viewer`, `operator` (change,
confirm, roll back, sync) and `admin`.

### The admin console password

`admin` has no password by default: SSH takes keys only, and root is
locked. For a break-glass login at the console, give it one:

```shell
sparewall passwd           # asks twice; only the hash leaves your machine
sparewall passwd --lock    # back to keys only
```

The hash is the `admin-password` cluster secret: both nodes of a pair
set it (a node that was down catches up when it rejoins), the encrypted
backup carries it, and a restore or reinstall sets it again. Log in as
`admin` on the console, then `sudo` as usual.

Password logins over SSH stay off unless the document opts in, which is
applied and confirmed like any change (and warned about by `validate`):

```yaml
management:
  network: mgmt
  ssh:
    password: true    # keys still work
```

The firewall still limits SSH to what the policy allows (the
anti-lockout rule opens it on the management network only).

### Restricting management listeners

By default SSH and HTTPS listen on all addresses. The firewall controls
which clients can connect. To additionally restrict the local addresses
that answer, name the networks for each service separately:

```yaml
management:
  network: mgmt
  listen:
    ssh: [mgmt]
    https: [mgmt, monitoring]
```

Each supplied list must be nonempty, include the management network and
name only networks with static IPv4 addresses for every node and either
static IPv6 or no IPv6. The sockets use this node's own addresses, never
floating VIPs, extra VIPs or link-local addresses. Both loopbacks remain
available for local clients (`::1` only where IPv6 is turned on). On a pair, use each node's own IPv4 address,
not the gateway or an IPv6 link-local address. Omit a service to keep its
normal binding. Bootstrap is unchanged.

This does not add firewall permissions: `monitoring` still needs a policy
to `self`. Binding a destination address is not filtering the incoming
interface. Keep the anti-lockout rule and use `management.sources` to
restrict clients. HTTPS covers health, metrics and, when `management.web`
is enabled, the UI and API. Use the default wildcard `--https` endpoint
with a listener list, not a fixed address. `--https off` still disables it.

Apply with a confirm window. Open a **new** SSH session to the node's
management address and check HTTPS before confirming. An existing session
can survive removal of the address on which it was accepted.

An apply whose HTTPS addresses can't be bound fails and is undone. When
sparewalld starts and can't bind them (another program has the port, say),
it logs `health endpoints unavailable` and tries again, first after 5
seconds and then up to once a minute, binding whatever is live by then. It
never falls back to listening on every address. Until it succeeds, nothing
answers on HTTPS, loopback included.

### Your SSH client

The node's sshd offers a post-quantum key exchange first
(`mlkem768x25519-sha256`), so a recording of an admin session today
stays safe from a future quantum computer. An SSH client gets it from
OpenSSH 9.9 on; an older one falls back to X25519 alone, which works
but doesn't have that protection. To check, connect with
`ssh -v admin@fw1 true` and look for `kex: algorithm:` in the output.
The same goes for the `sparewall` CLI on your machine, which talks to
the node through your own `ssh`. What else is and isn't post-quantum is
in [design.md](design.md#cryptography).

### Tokens for scripts

As root (`sudo sparewall`, or over SSH with `sudo sparewall bridge`),
every command acts with full rights and needs no token. A token lets a
script or another user act with a role instead, without root: with
`SPAREWALL_TOKEN` set, the CLI uses the restricted socket
(`/run/sparewall-api/org.sparewall.Api`), which any local user may
reach, and every call there is checked against the token's role.

```shell
sudo sparewall token create ci --role operator --expires 90d -q > ci.token
SPAREWALL_TOKEN=$(cat ci.token) sparewall set networks.users.mtu=1400
```

| Role | May |
| --- | --- |
| `monitor` | Health (and over HTTPS, verbose health and `/metrics`) |
| `viewer` | Also read the configuration, history, status and events; validate; check for upgrades |
| `operator` | Also apply, confirm, roll back, sync and fail over |
| `admin` | Also secrets, tokens, backups, VPN client configurations, upgrades, acknowledging health checks, and turning `management.anti_lockout` off |

A refused call exits with code 6. Changes made with a token are
recorded as `token <name>` in the history and in the journal. Revoking
a token, or its expiry, takes effect at once, also on connections
already bound to it. From another machine, point a context's
`remote_command` at the restricted socket and keep the token on your
side: `sparewall bridge --socket /run/sparewall-api/org.sparewall.Api`
runs without `sudo`.

**In a pair,** a token follows the pair, like a user: one made on
either node works on both, so a scraper or script that uses a gateway
address keeps working after a fail over, and revoking it on either node
revokes it on both. Only its hash, name, role and expiry are shared,
never the token itself. Each node keeps its own last use, so `token
list` on a node shows when that node last saw it. Browser sessions stay
with the node that signed the user in.

Tokens made by an earlier release were each node's own. After the
upgrade, each node shares its tokens with the pair at start. If the
pair already has another token by the same name, the node keeps its own
under `<name>-<node>` (or `<name>-<node>-2`, and so on), and logs a
warning, so both tokens keep working.

- **During a rolling upgrade,** until both nodes run this release, a
  token made or revoked on one node isn't applied on the other: the
  older node keeps its own tokens as they were. Revoke a token on both
  nodes if it can't wait, or make and revoke tokens once both nodes
  are upgraded.
- **Secrets named `token.<name>`:** a token's shared record is the
  cluster secret `token.<name>`. An ordinary secret made with such a
  name before is left alone, and a token can't take its name.

### Users

People log in to the web UI as named users, each with one of the roles
above. A `monitor` user can't sign in: the UI needs `viewer` at least.
`admin` is built in, and its password is the console password
(`sparewall passwd`). The others:

```shell
sparewall user add alice --role operator   # asks for the password
sparewall user list
sparewall user role alice viewer
sparewall user passwd alice                # or --lock
sparewall user remove alice
```

Only the password's SHA-512 crypt hash leaves your machine. Users are
cluster secrets, so the peer and the encrypted backup have them too. A
login opens a session of 12 hours on the node that took it. Changing a
user's password or role, or removing it, ends its sessions at once.
After five failed logins, a user's logins are refused for 15 minutes
(attempts made at once count before any is checked). Attempts with
names that are not users are counted apart, so they cannot lock a user
out.

### The web UI and HTTP API

A node serves neither until the document turns them on:

```shell
sparewall set management.web=true
```

They share the HTTPS port with the health endpoints, so they are
reached where those are, on the management network, with the same
certificate (the `mgmt` one from `tls.certificates`, or the node's
self-signed one). The coordinator keeps the port and passes every
other path to `sparewall-httpd`, a sandboxed service that runs only
while `management.web` is on and holds no authority of its own: each
call is made with the caller's token or session, under that role.

The port is for management, not a public web server. It serves at most
256 connections at once. Past that, 16 more are kept for the health
endpoints alone (anything else gets 503), so probes are answered even
while long-lived streams hold the rest; beyond those, a new connection
waits until another closes. A client has 10 s to finish the TLS handshake and 15 s to send
each request's headers. `sparewall token list` shows a token's last use
to the minute: it is saved at most once a minute, so a scraper's
requests don't each write to disk.

Scripts call the API with a token:

```shell
curl -X POST -H "Authorization: Bearer $TOKEN" \
    https://fw1.example.net/call/org.sparewall.Firewall.Status
```

`/openapi.json` describes every call, and the web UI's **API** page
shows it, role by role, with a `curl` example for the node;
[docs/api](api/README.md) has the
conventions, errors and statuses. Turning `management.web` off stops the
service, and SSH, the console and the anti-lockout rule never depend on
it.

People open `https://<node>/` and sign in as one of the users above.
The UI has these pages:

- **Status:** the node's status and health, updated as they change. A check that stays degraded until someone has seen it (`selinux`, and `upgrade` after a failed scheduled upgrade) has an Acknowledge button for admins, as `sparewall health ack` does: it shows what is acknowledged, and records who did. It applies to the node serving the page. A Backups card shows the schedule, the repository and the last run (the `backup` check), with a link to the backup's logs when it failed; an admin can back up now and see the bundle, its digest, the snapshot and the secrets sealed in it. Restoring stays on the console (`sparewall restore`). The Logs page takes a unit (`/logs?unit=sparewall-backup.service`). On a pair, a Pair card shows both nodes' generations and the sync state. An operator can hand the gateway to the peer from the master, as `sparewall failover` does: offered while the pair is in sync and the peer reachable, and otherwise saying why not. When the pair has diverged, an operator can end it by keeping either node's configuration, as `sparewall sync` does.
- **History:** the generations, from which an operator can roll back. Any generation, and on the Configuration page the running one, can be exported as YAML or JSON: the file `sparewall export` writes, byte for byte, named `sparewall-<node>-gen<N>.yaml` (or `.json`), with secrets by reference only.
- **Configuration:** a form built from the document's schema. It shows
  one section at a time (`/config/<section>`, so a section can be
  bookmarked), chosen from a sidebar grouped into Network, Firewall,
  Services, VPN and System. A search finds any setting by its name, its
  path or words in its description.
  - An operator edits the form, then reviews what the change does. The
    review is the node's own dry run: the changed paths, the subsystems
    the change touches, and any warnings.
  - The operator then applies the change, with a window to confirm it
    in: two minutes unless changed.
- **Zone policy:** every pair of zones as a matrix, from each row to
  each column.
  - Each cell shows the pair's action, NAT, logging and number of
    rules.
  - A pair without a policy shows its default: dropped, except what the
    firewall itself sends.
  - Selecting a pair edits its policy. Edits to several pairs are
    reviewed and applied together.
- **Devices:** the document's devices (#365), each with what
  identifies it and the addresses the firewall matches it by now, as
  `sparewall devices` lists them, and whether a set is full.
  - Below them, what the node sees on its inside networks (DHCP leases,
    reservations, the neighbour table), as `sparewall devices
    --discovered` lists it. An operator adds one as a device without
    typing anything: the name comes from its hostname, and it is matched
    by its reservation, or else its MAC.
  - A MAC no device names, whose hostname is a device's name, is
    probably that device after its MAC changed (a phone's random MAC
    reset): one button adds the MAC to it.
  - Edits are reviewed and applied together, as in the editor.
- **VPN:** each instance's peers. An admin can read a peer's WireGuard configuration, as `sparewall vpn client-config` prints it, on any of the instance's ports: shown only when asked (each read is logged with who asked), offered as a `.conf` file and, for a remote-access peer, a QR code drawn in the browser.
- **Users, API tokens and Secrets:** for admins. Secrets lists each secret's name, version and the settings that reference it, never its value. It adds, replaces and deletes secrets (a delete names the settings still using one), and sets and checks the backup password, as `sparewall backup --check-password` does. A value is typed twice, hidden. Credentials of several `KEY=value` lines go in a textarea, shown as you type (Shift+Enter in the hidden value switches to it), or are read from a file, unseen. The dialog says which lines a setting expects.
  - A new password is hashed in the browser, as `sparewall user passwd`
    hashes it on your machine, so only the hash reaches the node.
  - A new token is shown only once.

While a change waits for confirmation, every page shows how long is
left, with Confirm and Revert now. Each page offers only what the
user's role allows, and the node checks every call regardless. The UI
loads nothing from outside the node.

## IPv6 on the WAN

A node's WAN takes IPv6 from the upstream (#213). A pair's follows the
master: see [Running an HA pair](pairing.md#ipv6).

```shell
sparewall set networks.wan.ipv6.mode=dhcpv6     # or ra, or static
```

- **`dhcpv6`:** the upstream's router advertisements give the default
  route, and an address by SLAAC when they carry a prefix. The DHCPv6
  client starts on the first advertisement, whatever its M flag says, and
  asks for an address and a delegated prefix of `prefix_length` (default
  56; the ISP may grant another). Its DUID is the WAN's MAC address
  (DUID-LL), so the node keeps its lease and prefix across a reboot or a
  reinstall on the same NIC.
- **`ra`:** an address by SLAAC only, and no delegated prefix.
- **`static`:** the link's `prefix`, the node's address in it, and the
  upstream router:

  ```yaml
  ipv6:
    mode: static
    prefix: "2001:db8:ffff::/64"
    addresses: { fw1: "2001:db8:ffff::2" }
    gateway: fe80::1
  ```

- **The firewall:** the WAN accepts router advertisements (in `dhcpv6`
  and `ra` modes) and DHCPv6 replies, to the node only; everything else
  from the WAN zone is its policies', for IPv6 as for IPv4. A dynamic
  `ipv6` object on the WAN holds the node's IPv6 address (`source:
  address`) or the link's prefix from the router advertisements
  (`source: prefix`; empty when they carry none), as an IPv4 WAN's holds
  its subnet. The delegated prefix is not the WAN's: it is the inside
  networks', whose own prefix objects hold their /64s.
- **Forwarding** stays off until an inside network has IPv6: a WAN alone
  gives the node itself IPv6, and routes nothing.
- **What it has:** `networkctl status wan0` shows the addresses, the
  DHCPv6 lease and the delegated prefix.

## IPv6 on inside networks

Each inside network with `ipv6` gets a /64 and advertises it (#214). In
a pair the gateway is `fe80::1` on the master, and the nodes take no
address in the /64: see [Running an HA pair](pairing.md#ipv6).

```yaml
networks:
  lan:
    ipv6: { mode: delegated, subnet_id: 1 }   # a /64 of the WAN's delegated prefix
  lab:
    ipv6: { mode: static, prefix: "2001:db8:0:2::/64" }
```

- **Addresses:** a standalone node is `::1` in the /64; hosts configure
  themselves by SLAAC from its router advertisements. DHCPv6 on inside
  networks is a later feature (#217).
- **A new delegated prefix** renumbers the network by itself: the node
  takes `::1` in the new /64 and advertises it. networkd would simply
  stop advertising the old one (systemd #29651), leaving hosts to prefer
  their old address for up to 30 minutes, so the node goes on
  advertising it as deprecated (a preferred lifetime of 0) while it is
  still valid, for at most 2 hours (#232). Hosts keep their address
  there for existing connections, but pick the new one for new ones. The
  last prefix in use is kept across a reboot, so a node that comes back
  with another deprecates the old one too.
- **DNS:** where DHCPv4 hands out the node as the resolver (`dns` serves
  the network, and `dhcp.<network>.options.dns` names no other servers),
  its advertisements name it too, with DHCP's search domain: on a static network by its
  address there, on a delegated one by its link-local address, which a
  new prefix does not change. Unbound then also answers over IPv6, on
  every address of the node, and the firewall drops IPv6 to its DNS port
  from every interface but the served networks', whatever a policy to
  `self` accepts (`service:dns-served-only`). Where DHCPv4 names other servers (a
  directory's, say), the advertisements name none, and dual-stack
  clients keep asking those over IPv4, AAAA records included.
  `ipv6.dns` names the resolvers outright, in place of all that, for
  servers that have IPv6 addresses or for IPv6-only clients; an empty
  list names none:

  ```yaml
  networks:
    lan:
      ipv6: { mode: delegated, subnet_id: 1, dns: ["2001:db8:0:5::53", "2001:db8:0:5::54"] }
  ```

  Each is a fixed, routable address (not link-local). Clients reach
  those servers through the policies, as any other host; nothing on the
  node opens for them.
- **Forwarding** is on once an inside network has IPv6. A network routed
  through a [VPN client](#vpn-clients-leaving-through-a-provider) gets no
  IPv6 beyond the node while the client's kill switch is on: the tunnel
  is IPv4 only. What crosses
  between zones is the policies', for IPv6 as for IPv4, without NAT.
- **Objects:** a dynamic `ipv6` object on an inside network holds its
  /64 (`source: prefix`) or the node's address (`source: address`).
  Hosts by suffix (`suffixes`) follow the network's prefix. In a static
  one they are part of the ruleset. In a delegated one the coordinator
  keeps them at each /64 a rule should still reach: the node's prefix,
  in a pair the old master's after a failover while it is valid, and a
  withdrawn /64 while it is announced as deprecated, so connections to
  a renumbered host are not cut by the policy. `nft list set inet
  sparewall <object>` shows what it holds. The host configures its own
  address with that suffix, such as a static token.
  [Schema revision](#schema-revisions) 6 (0.7.0) reads hosts by suffix in
  a delegated prefix; 0.6 refused them.
- **Management over IPv6** (#246): where the management network has
  IPv6, the anti-lockout rule admits SSH and HTTPS over it too. A
  standalone node is `::1` in the network's /64 there, and at its
  link-local address; a pair's nodes take no global address on an inside
  network, so each is reached at its own link-local address
  (`ssh admin@fe80::…%<interface>`), not at the gateway's `fe80::1`,
  which moves between them. `management.sources` takes IPv6 addresses
  and `ipv6` objects beside IPv4 ones, and admits each family from the
  sources it names: sources of one family only close the node to the
  other, and with no sources at all both are open (on a node with no
  IPv6 anywhere, by link-local address, as before 0.6). IPv6 sources while
  the management network has no IPv6 match nothing, which validation
  warns of, and refuses when there are no IPv4 sources beside them. sshd
  and the HTTPS listener take both families; the node's self-signed
  certificate names the node, not its addresses, for either. Schema
  revision 6 (0.7.0) reads IPv6 in `management.sources`; 0.6 refused it.

### Checking IPv6

`sparewall status` lists each network with IPv6, as networkd has it now:

```text
ipv6:
  lan        lan0 delegated; advertises 2001:db8:100:1::/64
  wan        wan0 dhcpv6; 2001:db8:ffff::100/128; delegated 2001:db8:100::/56 (preferred 30m, valid 1h); default via fe80::1
```

The status API's `ipv6` holds the same, with lifetimes in seconds left,
and the web UI's status page shows it in an IPv6 card. The web UI's
editor shows a network's `ipv6` fields only for the mode, and the kind
of network (WAN or inside), they apply to.
Health's `ipv6` check is degraded while a WAN with IPv6 has no IPv6
default route, or a `dhcpv6` WAN has no delegated prefix for the
`delegated` networks. On `/metrics`, `sparewall_ipv6_default_route` is 1
while a WAN has its default route, and
`sparewall_ipv6_delegated_prefix_valid_seconds` and
`…_preferred_seconds` count down the delegated prefix's lifetimes: alert
when the valid lifetime runs low, as the ISP has stopped renewing it.

## Time zone

A node runs on UTC unless the document names its time zone. `timezone` takes an IANA name, as tzdata has it:

```yaml
timezone: America/Chicago
```

- **What follows it:** the journal's times, the update `window`, and [schedules](#schedules). On a pair, both nodes take it from the document.
- **Daylight saving time:** handled by the zone, so `America/Chicago` is on CST in winter and CDT in summer. A zone such as `Etc/GMT+6` stays on one offset all year.
- **Validation:** a name the node's tzdata doesn't know is refused. Without `timezone`, or once it's removed, the node goes back to UTC.
- **If it can't be set:** the change still applies, and sparewalld logs why. Schedules don't depend on it: they're worked out in the document's zone either way.

## Authenticated time (NTS)

The firewall's clock comes from `ntp.servers`, or Fedora's pool by default, over plain NTP, which anyone on the way can answer. A wrong clock breaks more than log timestamps: certificates' validity, scheduled upgrades and DHCP leases follow it, and so does the time the firewall serves to `ntp.serve`. With `ntp.nts`, chrony uses Network Time Security (RFC 8915) with every server: a TLS key exchange on TCP 4460, each server's certificate verified against its name, and then authenticated NTP.

```yaml
ntp:
  servers: [time.cloudflare.com, nts.netnod.se, ptbtime1.ptb.de]
  nts: true
```

- **Servers:** NTS needs servers that offer it, by host name, as their certificates are for names. Fedora's default pool doesn't, so `ntp.servers` must be given, and addresses are refused. Public NTS servers include Cloudflare's (`time.cloudflare.com`), Netnod's (`nts.netnod.se`) and PTB's (`ptbtime1.ptb.de`). Pick a few from more than one operator.
- **No fallback:** chrony takes time only from a server that authenticated, never falling back to plain NTP. The `ntp-nts` health check is degraded while no server is sending authenticated time, and names each server and its state.
- **The clock at boot:** a node whose clock is far off couldn't check a certificate's dates, so chrony skips that check for its first key exchange (its `nocerttimecheck` default of 1). That's the usual trade-off: the first exchange still verifies the certificate's chain and name.
- **A private NTS server:** one with a certificate from your own CA. `ntp.nts_ca` takes the CA's PEM, trusted besides the system's trust store.
- **The firewall:** the node's own traffic out is never blocked, so nothing has to open TCP 4460 or UDP 123 for it.

## Forwarding over TLS

By default the firewall's resolver resolves names itself, from the root down, and `dns.forwarders` sends its queries to other servers instead, in plain DNS. Anyone on the way, the ISP for example, can read those queries and change the answers. DNSSEC catches changed answers only for signed zones. `dns.tls_forwarders` forwards over TLS (DNS over TLS, port 853) instead. Each forwarder's certificate is verified against its name, so the queries can be neither read nor answered by anyone else:

```yaml
dns:
  enabled: true
  tls_forwarders:
    quad9: { addresses: [9.9.9.9, 149.112.112.112], name: dns.quad9.net }
    cloudflare: { addresses: [1.1.1.1, 1.0.0.1], name: cloudflare-dns.com }
```

- **The name** is the host name the forwarder's certificate is for, which its operator publishes beside its addresses. A forwarder whose certificate doesn't match it isn't used.
- **No fallback:** if no forwarder can be reached over TLS, names don't resolve. The firewall never falls back to plain DNS, which anyone on the way could then read. The `dns-tls` health check is degraded while no forwarder answers, and says why for each one: a timeout, or a certificate that doesn't verify.
- **A private resolver:** one with a certificate from your own CA, on another port too if need be:

  ```yaml
  dns:
    tls_forwarders:
      office: { addresses: [10.20.0.53], name: dns.office.example, port: 8853 }
    tls_ca: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
  ```

  `tls_ca` is trusted for every TLS forwarder, besides the system's trust store.
- **Not both:** `dns.forwarders` and `dns.tls_forwarders` can't be used at once, and `provider_options.unbound` may not forward the root beside them, or change which certificates they're verified against (`tls-cert-bundle`, `tls-system-cert`).
- **IPv4 forwarders only,** as for `dns.forwarders`. DNS over HTTPS upstream isn't available: Unbound can't forward over it.

## DNS interception

A network's DHCP tells clients which resolver to use, but a client can ignore it and ask any server, for example `8.8.8.8`. With `dns.intercept`, the firewall answers instead, or sends the query to a resolver you choose, whichever server the client asked:

```yaml
dns:
  enabled: true
  intercept:
    users: {}                    # the firewall's own resolver
    guests: { to: 192.0.2.53 }   # a resolver of your own, e.g. a Pi-hole
```

- **Without `to`,** queries go to the firewall's resolver at the network's gateway address, so the firewall must serve DNS on that network (`dns.networks`, or every DHCP network by default). Over IPv6 they go to the firewall too.
- **With `to`,** queries go to that address, which must be on one of the networks. They pass whatever the zone policy says, since you chose the resolver. Queries the resolver sends itself are left alone, so it can still reach its upstream. If it's on the intercepted network itself, the firewall stands in as the source, so the answers come back the way the client expects. Queries over IPv6 are refused, so clients ask over IPv4.
- **DNS over TLS** (and QUIC) on port 853 is refused by default, so clients fall back to plain DNS. Keep it with `block_dot: false`.
- **DNS over HTTPS** uses port 443 like any web traffic and can't be told apart, so it isn't intercepted. Firefox turns DoH off on networks whose resolver answers `use-application-dns.net` with NXDOMAIN.
- **Counting:** each network's rewritten queries are counted on `/metrics`, in `sparewall_rule_packets_total{rule="dns-intercept:<network>"}`.

Queries already under way when interception starts, which the firewall would otherwise let carry on, are refused, so clients ask again and are redirected. In a pair, the queries go to the gateway address, which moves with the gateway.

## DNS filters

The firewall's resolver can block names for the networks that want it, as Pi-hole does, from the blocklists you choose:

```yaml
dns:
  enabled: true
  filters:
    ads:
      networks: [users, guests]
      lists:
        - https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
      allow: [cdn.example.com]
    kids:
      networks: [kids]
      block: [games.example]
      refresh: 12h
```

- **What's blocked:** a blocked name gets NXDOMAIN, and so do its subdomains. Names in `allow` resolve, with their subdomains, whatever the lists say; names in `block` don't, whatever they say.
- **Lists:** hosts files, plain lists with one name per line, and adblock-style `||name^` lines are all read. Comments and anything that isn't a name are skipped. Each node fetches its lists when the filter is applied, and again every `refresh` (default `24h`, at least `1h`). It keeps the last good copy under `/var/lib/sparewall`, and after a failed fetch tries again later, backing off as blocklists do (below). Prefer `https://`: a list fetched over plain HTTP can be changed by anyone on the way.
- **Which networks:** the firewall's resolver must serve the network, and it filters the queries it answers. Pair this with [DNS interception](#dns-interception), so that clients can't step around it by asking another server. A network in several filters gets all their names.
- **Without a list:** until a list has been fetched, its names aren't blocked. DNS never waits for a list, and a failed fetch never stops it.
- **Limits:** at most a million names per network's set of filters. Health is degraded past that (`dns-filters`), and also when a list hasn't been fetched for three times its `refresh`.
- **IPv6:** a filtered network's queries are told apart by their source address, and a query from a link-local address is the same on every network. So the firewall refuses the IPv6 queries that would escape the filter (`service:dns-filtered-ipv4-only`), and clients ask the IPv4 resolver DHCP gave them, where it applies. On a standalone node's network with a `static` prefix, only link-local queries are refused, as the filter names the prefix. On a delegated network, whose prefix can't be named ahead of time, and on any network of a pair, whose clients ask the gateway's `fe80::1`, every IPv6 query is refused, and the network's advertisements name no resolver. There, an IPv6-only client has no DNS, and `dns.intercept`'s IPv6 queries are refused too. `validate` warns of it.

When a list changes, the resolver reloads, which empties its cache.

### Split horizon

The same filters keep internal names from a less trusted network, such as a DMZ, a guest or an IoT network. Block the internal zone there, with the reverse zones that would name its hosts, and allow the few names that network needs:

```yaml
dns:
  filters:
    dmz-split:
      networks: [dmz]
      block: [corp.example, 10.in-addr.arpa]
      allow: [git.corp.example]
```

- **Forwarded zones too:** the network's view answers before a `forward-zone` (in `provider_options.unbound`) or the cache is asked, so a zone forwarded to an internal server is hidden as well.
- **The answer** is NXDOMAIN, as for any blocked name.
- **Local records:** `dns.domain` names and `dns.records` still resolve on the network, unless you block them.
- **A different upstream per network** isn't possible with one resolver: Unbound's views take local zones, not forward zones (#75).

## Dynamic DNS

On a WAN whose address changes, the firewall can keep public names pointing at it, so the VPN and port forwards can be reached by name:

```yaml
dns:
  enabled: true
  dynamic:
    home:
      names: [vpn.example.org]
      provider: cloudflare
      credentials: secret:ddns-cloudflare
      ipv6: true
```

```sh
printf 'CF_DNS_API_TOKEN=%s\n' "$token" | sparewall secret set ddns-cloudflare
```

- **Providers:**
  - `dyndns2`: the protocol of Dyn, No-IP, and many registrars and DNS hosts. `options.server` is the service's update URL (`https://dynupdate.no-ip.com/nic/update`, for example). The credentials are `DYNDNS2_USERNAME` and `DYNDNS2_PASSWORD`.
  - `cloudflare`: an API token, `CF_DNS_API_TOKEN` (or `CLOUDFLARE_DNS_API_TOKEN`). These are lego's names, so the secret a certificate's `dns-01` challenge uses can serve here too. The zone is found from each name, or set with `options.zone`. Records that don't exist yet are created, with a 60-second TTL and not proxied.
  - `duckdns`: `DUCKDNS_TOKEN` (lego's name too), for names under `duckdns.org`.
- **Scope the credentials:** give the firewall a credential that can change only what it needs. For Cloudflare, that's a token with Zone:DNS:Edit on the one zone. Many DynDNS2 services offer a per-host update key in place of the account password.
- **Which address:** the WAN's gateway address or static address, or the address DHCP gave it. With more than one WAN, `network` names the one to publish. With `ipv6: true`, the names' AAAA records get the WAN's global IPv6 address too.
- **Behind carrier-grade NAT or another router:** the WAN's own address isn't the public one, and health says so. Set `discover` to a service that answers with the address alone, such as `https://api.ipify.org`. The firewall asks it every 5 minutes.
- **When:** the address is read every minute, and at once on a lease change or a handover. A name is updated when its address changes, and an unchanged address is sent again weekly, so the service doesn't drop it. Every hour, Cloudflare's records are read back and the other providers' names are looked up, so a record changed elsewhere is put right.
- **Rate:** at most one update a minute per entry. After a failure, the next try is 5 minutes later, doubling up to an hour. An answer that says retrying can't help, such as bad credentials, an unknown name or `abuse`, stops the entry until its settings or its secret change, across restarts too. The DynDNS2 protocol asks clients to do this. To try a stopped entry again without changing either, delete the state record: `sparewall secret delete ddns-state` clears every stop, and each entry is sent once.
- **Pairs:** only the master sends updates. What was last sent, and which entries are stopped, is a cluster record (`ddns-state`) that both nodes keep, so a node that takes over, or restarts as the master, goes on from what its peer sent and honours a stop its peer was given; the backup's status shows the stop too (#451). The hourly check of each record puts right anything the peer sent that hadn't reached this node.
- **Status:** `sparewall status -o json` (`dynamic_dns`) shows each entry's address, what was last sent and when, and the last error. Each change is an event (`ddns`), and health is degraded (`ddns`) while an entry fails, its address isn't public, or a name resolves elsewhere.

`dns.enabled` turns only the resolver on and off; dynamic DNS works either way.

## Provider options

For a Kea or Unbound setting the document doesn't have, `provider_options` passes settings straight into that daemon's own configuration, in its own terms:

```yaml
provider_options:
  kea:
    option-def:
      - { name: tftp-servers, code: 150, type: ipv4-address, array: true }
    client-classes:
      - name: phones
        test: "substring(option[60].hex,0,7) == 'Polycom'"
        option-data: [{ name: tftp-servers, data: 192.0.2.5 }]
    networks:
      users:
        option-data: [{ name: time-offset, data: "-21600" }]
  unbound:
    server:
      cache-min-ttl: 60
      serve-expired: true
      local-zone: ['"lab.example." static']
    forward-zone:
      - { name: corp.example., forward-addr: [10.1.1.1, 10.1.1.2] }
```

- **Kea:** keys go into Kea's `Dhcp4` object: `client-classes`, `option-def`, global `option-data`, timers and the like. Under `networks.<network>`, keys go into that DHCP network's subnet, and its `option-data` is added to the options the firewall sets there.
- **Unbound:** `server` options are added to its `server:` clause, where one given once replaces the firewall's own default (`prefetch: false`, say), and a list gives an option once per item. `forward-zone` and `stub-zone` are lists of clauses, each with a `name`. This covers forwarding a domain to another site's or a directory's DNS servers. A `forward-zone` for the root (`.`) is refused while `dns.forwarders` forwards it. Values are written as given, so put quotes in the value where Unbound wants them, as for `local-zone` above. Yes and no are `true` and `false`.
- **A directory's zones,** such as Active Directory's: name its DNS servers in a `stub-zone` (they're authoritative for the zone) or a `forward-zone`, with two settings beside it. An AD zone isn't signed, so under a signed public domain DNSSEC validation fails until `domain-insecure` names it. Unbound also answers private reverse zones (`10.in-addr.arpa` and the like) itself unless `unblock-lan-zones` is on, with `insecure-lan-zones` for their DNSSEC:

  ```yaml
  provider_options:
    unbound:
      server:
        domain-insecure: ['"ad.example.com."']
        unblock-lan-zones: true
        insecure-lan-zones: true
      stub-zone:
        - { name: ad.example.com., stub-addr: [10.0.0.10, 10.0.0.11] }
        - { name: 10.in-addr.arpa., stub-addr: [10.0.0.10, 10.0.0.11] }
  ```

  The queries come from the firewall itself, so a policy must let it reach those servers on port 53 if they're on an inside network.
- **Refused:** keys the firewall sets itself, with an error at the key's path that says what to set instead. For Kea, these include its interfaces, control socket, lease database, hooks, loggers, `dhcp-ddns` (DHCP-to-DNS updates, which would send lease names and addresses elsewhere, aren't built), subnets and pools, `valid-lifetime` (`dhcp.lease_time`), and on a network the router, DNS, NTP and domain options (`dhcp.<network>.options`). For Unbound, they include its interfaces (`interface`, its alias `ip-address`, and every `interface-` option), port, access control (every `access-control` option), views, user and file locations, `module-config`, and `include`. Only these two providers take passthrough options.
- **Checked by the daemon:** the rest is checked by Kea's or Unbound's own config test (`kea-dhcp4 -t`, `unbound-checkconf`), in every dry run and apply. A setting either one refuses fails the change with that daemon's message. A setting that is valid but wrong for the site isn't caught, so use `--dry-run` and the review first.
- **Switching providers:** options for a provider the document doesn't use, such as Kea's with DHCP served nowhere, are kept and ignored with a warning, ready for switching back.
- **Pairs:** both nodes render the same options, as the document is shared. Kea's HA stays the firewall's.
- **The web UI** shows each provider's options as JSON, under Services.

## What the WAN can reach

The firewall's input policy is drop, so from the WAN it answers only:

- **What it needs as a client there:** DHCP replies to its own lease, and on an IPv6 WAN, router advertisements and DHCPv6 replies.
- **Its VPNs:** each VPN's listen port, and its extra ports.
- **What a `wan->self` policy opens:** SSH from your admin addresses, for example, or ping.

**SSH and the web UI from the whole internet** are allowed but warned about (#364): `validate`, a dry run and an apply say so, and the web UI lists it before an apply. The warning comes for a `wan->self` rule that accepts TCP 22, or 443 (the web UI, the API and `/metrics`), or every port, from any source, and for a `wan->self` policy that accepts by default. A rule with a `src`, such as your office's addresses or an object, gets no warning, unless the `src` (or an object in it) includes `0.0.0.0/0` or `::/0`: narrowing it is the careful way to do it, or reach the firewall over the VPN instead. Nothing listens on port 80, so a rule opening it is warned about as opening nothing.

**DNS, DHCP and NTP are never open on the WAN,** whatever the policies say. The firewall doesn't serve them there, and a `wan->self` rule that accepts UDP or TCP 53, UDP 67 or UDP 123 is refused when the document is saved. The ruleset drops them from the WAN ahead of the policies too (`infra:wan-services`), as a second layer. A VPN listening on one of those UDP ports keeps it, and `extra_ports` are redirected to the listen port before this drop: WireGuard on port 53 works either way, for clients on networks that let only DNS out.

## Queue management

A WAN's `cake` shapes its uploads and downloads with CAKE, so a full upload or download doesn't fill a buffer at the modem or the ISP and add its delay to everything else (bufferbloat):

```yaml
networks:
  wan:
    cake:
      upload: 38mbit       # a little under the link's own rate
      download: 360mbit    # the same for downloads
      overhead: docsis     # how the link frames packets
      fairness: hosts      # each inside host its share first
      diffserv: diffserv4  # priority tins, by DSCP
```

- **`upload`:** the rate, in bits per second with `k`, `m` or `g` (units of 1000): `38mbit`, `900M`, `1gbit`. Measure the upload without the shaper, at a quiet time, and set about 90% of it: the shaper has to be the narrowest point to control the queue. Then load the link (an upload and a ping at once) and lower it until the ping stays low. `bandwidth` is `upload`'s old name, and still works, but a `cake` can't have both.
- **`download`:** the same for downloads, measured the same way. Downloads arrive already queued at the ISP, so the shaper has to sit below their rate to move the queue here: start at about 90% and lower it if the ping still climbs during a download. A `cake` needs `upload`, `download` or both.
- **`overhead`:** what the link adds to each packet, so the shaper counts what the link carries. `ethernet` (the default: 38 bytes, at least 84) suits fibre and Ethernet hand-offs; `docsis` for cable; `pppoe-ptm` (VDSL2 with PPPoE) or `bridged-ptm` (VDSL2 without); `pppoe-vcmux` or `pppoa-llc` for ADSL; or a number of bytes (-64 to 256). Too little overhead lets the queue build at the modem again on small packets.
- **`fairness`:** `flows` (the default) shares the upload between connections, so a host with many takes more; `hosts` shares it between inside hosts first, then between each host's connections. CAKE finds the inside host behind the source NAT through connection tracking.
- **`diffserv`:** `besteffort` (the default) puts everything in one tin and ignores DSCP; `diffserv3`, `diffserv4` (bulk, best effort, video, voice) and `diffserv8` give packets marked with those DSCP values their own tins.
- **Each option is set,** defaults included, so CAKE doesn't fall back on the kernel's own (which isolates by both hosts, uses three tins, and adds no overhead). networkd reads a rate only with `K`, `M` or `G`, so Sparewall writes it that way, whatever unit the document uses (#329).
- **How downloads are shaped:** the WAN's incoming packets are redirected to an IFB, `swifb`, before the firewall sees them, and CAKE on it shapes in its `ingress` mode, which counts what it drops against the rate. With `fairness: hosts`, CAKE finds the inside host each download is for through connection tracking. sparewalld sets the redirect and the IFB's CAKE, which networkd can't, and checks them every 10 seconds, so a link networkd reconfigures is shaped again within that.
- **Health:** the `shaping` check says the downloads are shaped, and is degraded while the IFB, the redirect or its CAKE is missing; downloads are then unshaped. It never blocks a failover or a scheduled upgrade.
- **Removing** a `cake`, or its `download` or `upload`, removes what it set: sparewalld takes off the CAKE, the redirect and the IFB, which networkd would leave in place. It knows the uploads' CAKE by its handle, `5357:`, and leaves any other root qdisc alone.
- **In a pair,** both nodes shape the same way, on the WAN's own link (under the virtual MAC's), and only the master's carries traffic. Queues hold only a moment's packets, so a failover moves nothing.
- **Metrics:** `/metrics` has each CAKE queue's tins, labelled with the `network`, the `direction` (`upload` on the WAN's link, `download` on `swifb`) and the `tin` (named as priorities in `diffserv3` and `diffserv4`, `tin-0` and up otherwise): `sparewall_cake_sent_bytes_total`, `sparewall_cake_sent_packets_total`, `sparewall_cake_drops_total`, `sparewall_cake_ecn_marks_total`, `sparewall_cake_backlog_bytes`, and the recent delay, `sparewall_cake_peak_delay_seconds` and `sparewall_cake_average_delay_seconds`. Delay that stays high under load means the rate is set above what the link delivers. A capped device's own CAKE adds a `device` label (see [Bandwidth caps](#bandwidth-caps)).
- **CPU:** CAKE costs CPU, and shaping downloads roughly doubles it. A small box may not shape a fast link at its full rate; watch the CPU during a speed test.
- **Priorities:** a policy rule's `priority` (`voice`, `video`, `best-effort`, `bulk`) puts the connections it accepts in that tin of the WAN's CAKE, both ways. It needs `diffserv: diffserv4` on the WAN's `cake`, whose tins the classes are: in another mode a class may land in another tin (`diffserv3` has no video tin), and `validate` warns.

  ```yaml
  policy:
    lan->wan:
      rules:
        calls:  { order: 100, proto: udp, dport: ["3478-3481"], priority: voice, action: accept }
        backup: { order: 110, src: "@nas", priority: bulk, action: accept }
  ```

  The rule marks the connection, not just the packet it sees: the rest of the connection is accepted before any rule, and keeps the mark. Its packets leave the WAN with the priority's DSCP (EF for voice, AF41 video, CS0 best effort, CS1 bulk), and its downloads get the same DSCP as they arrive, before CAKE sees them. A connection no rule gave a priority keeps the DSCP its packets carry. Only on forwarded traffic, and only on a rule that accepts. In a pair, the mark goes to the peer with the connection, so priorities survive a failover.

## Bandwidth caps

A cap holds a device to a download and upload rate, so one tablet or a guest's laptop can't take more than its share. Cap a [device](#devices) by name, or every device on an inside network, each to its own rate:

```yaml
devices:
  kids-tablet: { mac: ["aa:bb:cc:dd:ee:01"], cap: { down: 25mbit, up: 5mbit } }
networks:
  guests:
    device_cap: { down: 10mbit, up: 2mbit }   # each device on the network
```

- **Rates** are written as a `cake`'s are (`25mbit`, `900K`), at least `8kbit`. A cap needs `down`, `up` or both. With the WAN's `cake` setting `download` or `upload`, a cap above it is refused, as it could never be reached.
- **Each its own:** a network's `device_cap` caps each address of its DHCP pool and reservations by itself, not the network as a whole. A named device's own `cap` takes its network's place, wherever it is, both ways: a device with only a `down` cap isn't capped on its uploads.
- **IPv6:** a named device's cap covers the IPv6 addresses it's learned from, as its rules do. On a network with a `device_cap`, a host's IPv6 addresses share its IPv4 address's class, by its MAC: the firewall learns the MAC from the host's IPv4 packets (a reservation's MAC is known from the start), then each IPv6 address that MAC sends from, from its first packet. A host that has sent nothing over IPv4 yet isn't capped over IPv6. Each stays learned an hour after its last packet; when DHCP gives a MAC an address of another class, sparewalld drops what was learned within a minute, and it's learned again in the new class.
- **How:** downloads are held on the inside network's link, uploads on the WAN's, each in an HTB tree that sparewalld builds and checks every 10 seconds (the `shaping` check is degraded while one isn't as built), with a class per capped device or address and a default class for everything else; nft puts each packet in its class. Under contention each class is guaranteed an equal share of the link, and none takes more than its cap. A tree's rate is the WAN's `upload` (uploads) or `download` (downloads), when they're set, so caps and the WAN's shaping compose: downloads pass the WAN's CAKE first, then the device's cap.
- **Priorities still hold** for a named device: its class's queue is CAKE, with the WAN's tins, so its `voice` traffic goes first within its cap. On the WAN, everything uncapped shares a CAKE with the WAN's settings, as without caps. A network's addresses each get a small fq_codel instead, without tins: there may be thousands, and CAKE takes most of a megabyte of memory each.
- **Limits:** at most 4096 capped devices and addresses in all; a `device_cap` on a /19's pool is too many. A network's link holds its caps or a `cake`, not both. The WAN's tree counts each packet's `overhead` bytes, and an ATM link's cells, but HTB has no PTM compensation.
- **Watching it:** the web UI's Devices page shows each capped device's rate against its cap each way, over the last ten seconds or so, and keeps it fresh while the page is open; `sparewall devices` shows the same (`-o json`: `cap_down`, `cap_up`, `rate_down`, `rate_up`, bits per second). A device's downloads on several inside networks add up. With `metrics.mode: local`, the Status page charts each capped device's traffic, and the WAN queue's delay and drops.
- **Metrics:** `/metrics` has each capped class, labelled with the `network` whose link holds it, the `direction`, and the `device`, or, for a network's `device_cap`, the `address` (only once it has carried traffic, so an idle pool adds nothing): `sparewall_cap_bits_per_second` (the cap), `sparewall_cap_sent_bytes_total`, `sparewall_cap_sent_packets_total`, `sparewall_cap_drops_total` (in the class and its queue), `sparewall_cap_overlimits_total` (the times it held a packet back at its cap: rising, the device is at its cap) and `sparewall_cap_backlog_bytes`. A named device's CAKE also reports its tins, with a `device` label. The counters start again when a tree is rebuilt.
- **Traffic between inside networks** counts too: a capped device's downloads are whatever leaves the firewall to it, from the internet or from another network.
- **Removing** the last cap on a link removes its tree, by its handle (`5343:`), as a `cake` is removed. On the WAN, while its `cake` still has an `upload`, the uploads' CAKE goes back in the tree's place, and the `shaping` check is degraded while it's missing.

## Devices

A device is something on your inside networks that rules can name, whatever its addresses are right now: a tablet, a TV, a laptop. A phone or laptop picks its own IPv6 addresses, several at once, and changes them daily, so a rule by address can't follow it. A device is named by its MAC instead, and the firewall learns the addresses it sends from.

```yaml
devices:
  kids-tablet: { mac: ["aa:bb:cc:dd:ee:01"] }
  printer: { reservation: users/printer }    # its MAC, and its IPv4 address
  nas: { addresses: [192.0.2.30, "2001:db8::30"] }
policy:
  kids->wan:
    action: accept
    rules:
      no-tablet: { order: 100, src: "@kids-tablet", action: reject }
```

- **Naming it:** a rule names a device as `@kids-tablet`, as it names an object, in `src` or `dst`, for IPv4 and IPv6 alike. A device and an object can't share a name.
- **What identifies it:** one or more `mac`s, a DHCP `reservation` (`<network>/<name>`: its MAC and its IPv4 address), and fixed `addresses`. A MAC belongs to one device.
- **Learning:** on an inside network the firewall sees the device's frames (a port, a VLAN, a bond), each address the device sends from joins the device's set for an hour after its last packet. The first packet from a new address is learned before any rule looks at it, so a rule matches from the start, both ways: traffic from the device, and replies and downloads to it.
- **Without a MAC to learn from:** a device on a WireGuard network, or behind another router, is matched by its fixed `addresses` only.
- **Limits:** a device learns at most 16 IPv4 and 64 IPv6 addresses at a time, on top of its fixed ones. One that sends from more is counted (`device:<name>:full` in the ruleset's counters) and its extra addresses aren't matched.
- **What it's matched by now:** `sparewall devices` lists each device with its MACs, its fixed addresses, and the addresses it has been seen sending from, and says when a device's set is full.
- **Finding a device to name:** `sparewall devices --discovered` lists what the node sees on its inside networks, by MAC: from DHCP leases (with the hostname the device gave), reservations, and the neighbour table, which also shows devices with static addresses and their IPv6 addresses. Each entry says which device already names it, if one does. `--network` narrows it to one network.
- **After a change is applied, or a failover,** the learned addresses start over (on a pair, each node learns from the packets it routes), and each device is learned again from its next packet. Until then, a `dst` rule for it doesn't match traffic that reaches it first: an allow rule fails closed, and a deny rule fails open, for those few packets.
- **An address that moves:** when DHCP leases an IPv4 address the device was learned from to another device, it leaves the device's set within a minute, so the old device's rules don't follow the address (#456).
- **Not access control against a hostile device:** another device on the same network can send with a device's MAC or address. A per-device rule is no stronger than an address rule, and a device can't be a `management.sources` entry.

## Schedules

A rule can apply only at set times, such as no internet for the children's devices after bedtime. A schedule is a name for one or more spans of local time, in the node's [time zone](#time-zone):

```yaml
timezone: America/Chicago
schedules:
  bedtime:
    - { days: [sun, mon, tue, wed, thu], from: "21:30", to: "07:00" }   # to the next morning
    - { days: [fri, sat], from: "23:00", to: "08:00" }
policy:
  kids->wan:
    action: accept
    rules:
      bedtime: { order: 100, src: "@kids-tablet", schedule: bedtime, action: reject }
```

- **Spans:** `days` are the days a span starts on (`mon` to `sun`), and `from` and `to` are `HH:MM`, 24-hour. A `to` at or before `from` ends the next day, so Thursday's bedtime above ends on Friday at 07:00. Spans that overlap or meet are one. A span can't end when it starts.
- **Daylight saving time:** a span follows the wall clock. On the night the clocks go forward, a time that doesn't exist moves on by the gap (02:30 becomes 03:30), and on the night they go back, a time that comes twice is the first.
- **Which rules:** any rule between two zones the firewall routes between, so not to or from `self`. A rule on a schedule keeps its `order`: while its schedule is off, it's as if it weren't there.
- **Open connections:** a rule that drops or rejects also ends the connections it would have caught that are already open when its schedule starts, so a call or a game stops at bedtime, not at its next connection. Only those: a connection an earlier rule accepted, such as one to a homework site allowed at `order: 50`, keeps going. A rule that accepts lets its connections run on after its schedule ends, as any established connection does.
- **Limits:** at most 16 rules may drop or reject on a schedule. Each marks the connections it would catch with a bit of their conntrack mark. Such a rule can't have a `limit`: what it marks isn't counted against the limit, so it would cut connections the limit lets through.
- **On a pair:** each node switches by its own clock, kept by NTP, and both take the schedules and the time zone from the document. A failover needs nothing moved.
- **Health:** the `schedules` check says whether each schedule in use is on, and until when. It is degraded while the clock isn't synchronised, as the rules then follow a wrong clock. It never blocks a failover or a scheduled upgrade.
- **Status:** `sparewall status` lists each schedule a rule uses, whether it's on, until when (in the node's time zone), and its rules, and the web UI's status page has the same as a Schedules card. In the web UI, `schedules` is under Firewall and `timezone` under System, and a rule's schedule is picked from the document's schedules in the policy editor.
- **The log:** sparewalld logs each start and end (`sparewall logs -u sparewalld -g schedule`).
- **How:** sparewalld opens and shuts each scheduled rule's place in the ruleset at each start and end, in one small transaction, and right after every apply. Nothing else in the ruleset changes. nftables' own time matches aren't used: in the kernel they compare the hour in UTC and the weekday in a fixed offset, so they'd be wrong around midnight and after every clock change.

## Objects that follow host names

Use `resolved` instead of `elements`, `suffixes` or `dynamic` to match
addresses that change. List exact host names, not wildcards:

```yaml
objects:
  updates:
    type: ipv4
    resolved:
      names: [updates.example.org, cdn.example.org]
      refresh: 20m
policy:
  users->wan:
    action: drop
    rules:
      updates: { order: 100, proto: tcp, dport: 443, dst: "@updates", action: accept }
```

- **Address family:** `ipv4` asks for A records and `ipv6` for AAAA. To match both, define a second object with `type: ipv6` and use `dst: ["@updates", "@updates6"]`.
- **Scope:** rules match IP addresses, not host names. Other services on the same address match too. A client may get a different address, even from the same resolver. Each node asks its local Unbound when enabled, otherwise its system resolver. A pair's answers can differ.
- **Refresh:** each node looks up the names every `refresh` (default `1h`, minimum `5m`). DNS TTLs do not expire entries in the firewall. A failed or empty lookup keeps that host's last addresses and retries after 15 minutes or `refresh`, whichever is shorter. Other hosts still update. The node restores cached answers on restart. Until the first successful lookup, a host contributes no addresses, so a rule for it may not match.
- **Health:** `resolved` reports failed lookups and loads, and sets cut to the limit of 4096 addresses per object.

## IP blocklists

The firewall can drop traffic from, or to, the addresses on published blocklists, before any policy sees it:

```yaml
blocklists:
  crowdsec:
    url: https://admin.api.crowdsec.net/v1/integrations/<id>/content
    credentials: secret:crowdsec-blocklist
    refresh: 2h
    direction: [inbound, outbound]
  spamhaus-drop:
    url: https://www.spamhaus.org/drop/drop.txt
```

- **Lists:** one IPv4 or IPv6 address or prefix per line. The first word of a line counts, so Spamhaus' `prefix ; SBL...` lines read, and `#` and `;` comments are skipped. A node fetches its lists every `refresh` (default `24h`, at least `15m`), and keeps the last good copy under `/var/lib/sparewall`. A failed fetch keeps that copy, and a reboot loads the kept copy at once. Applying a change never waits for a list.
  - **What counts as a failed fetch:** an answer that isn't a list (lines but no address in them, such as an error or maintenance page), and a copy that can't be written, back off like a refusal and keep the last copy. A list that comes back empty after having entries is held once; an empty answer again is taken (#446, #447).
  - **Changing a list:** a list whose URL changes keeps filtering with its old copy until the new URL's first fetch, and a copy no list names any more is kept for a day, so a change that's rolled back or not confirmed finds it (#444). Changing a list's URL or its credentials clears its back-off, so a fix takes effect at once. The back-off is kept on disk, so a restart honours a publisher's `Retry-After` (#445).
- **After a failed fetch,** the next try waits 15 minutes, doubling with each failure in a row up to the list's `refresh`, so a list that can't be fetched settles at about its normal schedule. A publisher that refuses the request (`429 Too Many Requests`, `503`) isn't asked again for an hour at first, nor before the `Retry-After` it sends (honoured up to a week). The journal shows the publisher's reply with its `Retry-After` and rate-limit headers, and the next try.
- **In a pair,** each list is fetched once: by the master. The backup takes the master's copy over the sync link, within a minute of each fetch, and its `blocklists` check says so ("fetched 3 min ago by fw1"). A publisher that limits requests per integration, as CrowdSec does, sees one client, and a failover finds the new master's sets already current. A node fetches for itself when it is the master, while it can't reach its peer, or while its peer runs a release that can't hand a copy over (before 0.9.1). The master also takes its peer's copy when that is newer than its own, or it has none, so after a role swap the new master applies the list the old one held while the publisher still refuses it (#432). "Newer" goes by each copy's age, by its own node's clock, so the two nodes' clocks needn't agree (#449). The backup also learns how long the master is waiting after a failure or a refusal (a publisher's `Retry-After`), and keeps that wait as its own, across a restart too, so a node that takes over doesn't ask the publisher before the master would have (#464).
- **The clock:** a copy's fetch time is judged by the node's clock. Until it's synchronised, a node fetches only the lists it has no copy of, and its health doesn't call a list stale, so a node that boots with its clock wrong neither fetches everything at once nor holds old copies. After 10 minutes without a synchronised clock, it goes by the clock as it is. A copy whose fetch time is in the future counts as fetched just now, and once the clock is synchronised its time is set to now. DNS filters' lists go the same way.
- **Direction:** each direction is about who starts a connection.
  - `inbound` (the default) drops connections a listed address starts from the WAN, whether to the firewall or through a port forward.
  - `outbound` drops connections that inside networks start to a listed address, and counts them, which shows a host calling out to one.
  - `[inbound, outbound]` stops every connection with a listed address, whichever side starts it. ICMP errors a listed address sends about other connections, such as a listed router's "time exceeded" on a traceroute, still pass, as replies to those connections.

  With `inbound` alone, inside clients and the node can still reach a listed address and get its replies. With `outbound` alone, a listed address can still reach a port forward and get the server's replies. The drop comes after connection tracking and before port forwarding, and matches every packet from the side that started the connection, so a connection begun before its address was listed stops too.
- **Never dropped:** a list can't cut the site off. Exempt are:
  - `management.sources` (its addresses);
  - the WAN's static gateways, every node's WAN addresses, and the gateway addresses;
  - what a WAN learns its addresses and routes with, whoever sends it: DHCP and DHCPv6 replies, VRRP, and link-local IPv6 (router advertisements, neighbour discovery), so a list can't take a DHCP-learned gateway away;
  - the endpoints of VPN peers and VPN providers given as addresses;
  - each remote-access VPN's own ports on the firewall (`listen_port`, and over IPv4 `extra_ports`), from anywhere, so a laptop or phone on a listed network, such as a hotel's or a shared mobile address, still brings its tunnel up. WireGuard answers only its peers' keys, so a listed address gains nothing there. A UDP port forward from the WAN on the same port keeps the port under the lists;
  - each list's own `allow` entries.

  `outbound` applies to traffic from the inside networks only: not to the node's own, or a pair's sync link.

  Use `allow` for anything else the site depends on, such as an endpoint known by name.
- **Size:** at most 250,000 entries a list, each about a third of a kilobyte of kernel memory (so about 85 MiB at the limit, on each node of a pair). A list is loaded in one step, so it's never half there. Health says when a list is cut short.
- **Visibility:**
  - **Counters:** packets and bytes dropped per list and direction are on `/metrics`, as `sparewall_rule_packets_total{rule="blocklist:<name>:<direction>"}`, and each set's size as well.
  - **Health:** the `blocklists` check lists each list's entries and when it was fetched. It's degraded for a list never fetched once a fetch failed, one not fetched for three times its `refresh`, or one cut at the limit.

### CrowdSec's blocklists

CrowdSec publishes its blocklists for firewalls as a "Raw IP List" integration, which needs no CrowdSec software on the firewall:

1. In the CrowdSec Console (a free account), create a **Raw IP List** integration under Blocklists, and subscribe it to the blocklists you want. The free plan offers a few curated lists, refreshed every 2 hours. The full Community Blocklist goes to security engines that share signals, which this isn't.
2. Note the integration's content URL and its username and password. The password is shown only once.
3. Store the credentials as a secret, then add the list:

   ```shell
   printf 'USERNAME=%s\nPASSWORD=%s\n' "$user" "$password" | sparewall secret set crowdsec-blocklist
   sparewall set 'blocklists.crowdsec.url=https://admin.api.crowdsec.net/v1/integrations/<id>/content' \
       blocklists.crowdsec.credentials=secret:crowdsec-blocklist blocklists.crowdsec.refresh=2h
   ```

In the web UI, step 3 is the Secrets page: add `crowdsec-blocklist` with **Multi-line** on, as `USERNAME=…` and `PASSWORD=…`. Then add the list under Configuration, Firewall, with the secret as its credentials.

The credentials are sent only over HTTPS, and only to the list's own host: a redirect elsewhere goes without them.

The integration's request limit applies to the whole site. A pair fetches the list once, from the master, so it counts as one client. Two standalone firewalls using the same integration would each fetch it: give each its own integration.

Set `refresh` no shorter than how often the list changes, as the CrowdSec Console shows it for your integration: fetching more often only spends the limit. If the publisher starts refusing (`429`), the node backs off on its own, keeps applying the last copy it fetched, and says so in its `blocklists` health check.

## Remote-access VPN

Clients generate their own keys; only public keys go in the document:

```shell
wg genkey | tee laptop.key | wg pubkey
sparewall set "vpn.roadwarrior.peers.laptop.public_key=<public key>" \
              "vpn.roadwarrior.peers.laptop.addresses=[10.99.0.11/32]"
sparewall vpn client-config laptop --qr
```

### More ports, for restrictive networks

Hotel and guest networks often block UDP except to the DNS and HTTPS
ports. `extra_ports` makes the instance answer on those too: they are
redirected to the listen port on the WAN gateway address only, so
nothing else on the WAN interfaces changes, and the clients' traffic is
the same WireGuard on another port.

```shell
sparewall set "vpn.roadwarrior.extra_ports=[53, 443]"
sparewall vpn client-config laptop --port 443
```

Validation refuses a port that a UDP forward from the WAN, DNS or NTP
served on the WAN, or another VPN instance already uses.

### Keeping an existing server key

Clients know the server by its public key, so a VPN moved from another
WireGuard server keeps working for them if Sparewall uses the same
private key. The coordinator generates a key only for an instance that
has none, so store the old one before the first apply that defines the
instance, as the secret named `vpn-<instance>`:

```shell
sparewall secret set vpn-roadwarrior < server.key   # the base64 private key
```

It is a cluster secret: in a pair it reaches the other node through the
sync tunnel. Set it on the node you apply the document to; a generation
pushed to the peer never generates keys. Setting it later replaces the
generated key at once (the interface is recreated), but clients
configured with the generated key then need the new one.

### Preshared keys

Give every peer a WireGuard preshared key. WireGuard's own key exchange
is X25519 alone: someone who records a tunnel's traffic today could
decrypt it once a quantum computer can break X25519. A preshared key is
mixed into each handshake, and a recording of a tunnel with one reveals
nothing, as long as the key itself never crossed a link protected only by
X25519 (#498). Validation warns about each peer without one
(`sparewall config validate`, and the review before an apply).

Like the server key, it is a cluster secret, referenced by name; the
document never holds it:

```shell
sparewall secret set psk-laptop --generate   # a new random key, as wg genpsk makes
sparewall set "vpn.roadwarrior.peers.laptop.preshared_key=secret:psk-laptop"
sparewall vpn client-config laptop --qr      # now includes PresharedKey
```

In the web UI, the VPN page shows which peers have one, and **Add a
preshared key** does all three: a new key, the change that references it
(reviewed and applied as any other), then the peer's configuration under
**Configuration**. The Secrets page's dialog can also generate one.

**Getting it to the device.** The key goes in the peer's configuration,
so hand that over on a channel that is itself safe from a recording:
scan the QR code on screen, or copy it over SSH (OpenSSH negotiates a
post-quantum key exchange). Not by email or chat.

**Existing peers.** Both ends must change together: once the key is
applied, the peer can't complete a handshake until its device has the new
configuration, so each peer is cut off for as long as that takes. Add
keys one peer at a time, with the device at hand.

Changing the secret takes effect at once. While a referenced key is not
set, the apply warns and health is degraded (`vpn`): that peer cannot
complete a handshake. For clients moved from another server, store each
client's existing preshared key the same way.

After a failover, or the gateway's handover during an upgrade, each
client is cut off until it makes a new handshake with the new master. A
client sending traffic recovers after about 16 seconds, or within a few
seconds if its session is more than two minutes old; an idle client
recovers the next time it sends. These are the times the pair test
measures with Linux WireGuard clients; other clients use the same protocol
timers.

The pair syncs the state of connections inside the tunnel, so a TCP
connection survives the outage if its retransmissions and the
application's timeouts outlast it; one with a shorter timeout may give up.
`PersistentKeepalive` in the client config keeps NAT mappings open; it
does not start the recovery timer, so lowering it does not shorten the
outage. A client that cannot wait can reconnect (`wg-quick down`/`up`) to
handshake at once.

## Site-to-site tunnels

A peer with an `endpoint` is another site: the node connects to it as
well as accepting it, and routes the networks behind it through the
tunnel. It is a peer of a `vpn` instance like any other, and the
instance's zone takes policies like any zone:

```yaml
vpn:
  branch:
    listen_port: 51821
    endpoint: hq.example.org          # what the other site connects to
    addresses: [10.98.0.1/30]
    zone: branch
    peers:
      office-b:
        public_key: "<the branch's public key>"
        endpoint: office-b.example.net:51821
        addresses: [10.98.0.2/32, 192.168.20.0/24]   # its tunnel address, and its network
        keepalive: 25
zones:
  branch: {}
policy:
  users->branch: { action: accept }   # no nat: the sites see each other's addresses
  branch->users: { action: accept }
```

- **Routes:** the peer's addresses outside the tunnel's subnet are
  routed through it. Validation refuses one that is, or overlaps, a
  network of this node, a tunnel's subnet or another site's network, and
  the default route (a tunnel for all traffic is a different feature,
  #149).
- **`keepalive`** (seconds) keeps the tunnel up while it is idle, and
  open through NAT on either side. With it, health is degraded
  (`tunnels`) when the peer has had no handshake for three minutes.
- **Endpoint names** are resolved when the interface is created, and
  again whenever the peer has had no handshake for over two minutes, so a
  site on a dynamic address is found again.
- **The other site's configuration:** `sparewall vpn peer-config
  office-b` (the same as `client-config`) prints it, for wg-quick: its
  tunnel address, the port its endpoint names, this node's public key and
  endpoint, and as `AllowedIPs` (which wg-quick routes) the tunnel's
  subnet and this node's networks other than the WAN, or the instance's
  `client_allowed_ips`. Fill in its private key. Between two Sparewall
  nodes, each document lists the other as a peer instead.

In a pair, site-to-site peers need exactly one WAN, with static
addresses, a gateway address and a gateway (not one DHCP lease for the
pair). Only the master sends to a site, from the gateway address:
WireGuard marks its packets, and on the master they leave through a
routing table keepalived fills with routes from that address; on the
backup the table is empty, and the firewall drops what the backup would
send from its own address. After a failover the new master starts the
tunnel itself, without the other site's help, within its `keepalive`
and a handshake. In the pair test, with a 10-second keepalive, the new
master had the tunnel up 8 seconds after the master was lost, and 5
seconds after the gateway moved in a rolling upgrade.
Connections inside the tunnel are synced, as for remote access.

## VPN clients: leaving through a provider

A node can be a WireGuard client of a service it does not run: a VPN
provider, a cloud host, another organisation's hub. The networks it
routes then reach everything but this node's own networks through the
tunnel; the node's own traffic, and every other network's, keep the WAN.

```yaml
vpn_clients:
  egress:
    private_key: secret:provider-key     # as the service issued it
    addresses: [10.64.12.34/32]          # the address it assigned
    zone: egress
    peer:
      public_key: "<the service's public key>"
      endpoint: nl1.provider.example:51820
      keepalive: 25                      # the default
      preshared_key: secret:provider-psk   # if the service issues one
    dns: [10.64.0.1]                     # optional: its resolvers
    route:
      networks: [guests]
      kill_switch: true                  # the default
zones:
  egress: {}
policy:
  guests->egress: { action: accept }
```

```shell
sparewall secret set provider-key < provider.key
```

- **Routing:** the client's tunnel has a routing table of its own,
  with the service as the default route. The routed networks' traffic
  looks up the main table first without its default route, so it still
  reaches this node's other networks and tunnels, then the client's.
- **The service sees one address:** what leaves through the tunnel takes
  the tunnel address, whatever the policy's `nat` says.
- **Kill switch:** the routed networks' traffic to the WAN is dropped,
  so while the tunnel is down it goes nowhere. With `kill_switch: false`
  it may leave through the WAN instead (validation warns).
- **IPv6:** the tunnel carries IPv4 only. A routed network with `ipv6`
  keeps IPv6 to the node and the other inside networks, but with the
  kill switch its IPv6 to the WAN is dropped, so nothing leaves around
  the tunnel; without it, its IPv6 leaves by the WAN. Validation warns
  of either.
- **DNS:** DHCP hands the routed networks the client's `dns`, unless a
  network sets its own servers (`dhcp.<network>.options.dns`). The
  service's resolvers are reached through the tunnel; Unbound on the
  node is not asked.
- **Health:** `tunnels` is degraded when the service has not completed a
  handshake for three minutes, and `vpn` while a referenced key is not
  set. An endpoint named by DNS is resolved again while the tunnel is
  quiet.
- **In a pair** both nodes use the same key and address, so the service
  sees one client. Only the master's tunnel is up: the new master brings
  it up when it takes over, and connections through it carry on if the
  service keeps its translation of the tunnel address (the pair test's
  does: the service saw the new master 3 seconds after the old one went,
  and a TCP connection through the tunnel carried on). A service that
  ties a session to the client's own address may drop them.

## Monitoring

| Endpoint | Purpose |
| --- | --- |
| `/livez` | The coordinator answers |
| `/readyz`, `/healthz` | 200 when ok or degraded, 503 when failed |
| `/readyz?verbose`, `/readyz/<check>` | Detail (needs a token) |
| `/metrics` | Prometheus metrics: the appliance's own and the host's from node\_exporter, which listens only on localhost (needs a token unless `metrics.mode: external`; `off` disables it). With `metrics.mode: local`, loopback needs no token, for the [local Prometheus](#history-a-local-prometheus) |

```shell
curl -k -H "Authorization: Bearer $TOKEN" https://fw1/metrics
```

### History: a local Prometheus

Without an external Prometheus, each node can keep its own history:

```shell
sparewall set metrics.mode=local
sparewall set metrics.retention=30d metrics.retention_size=2GB   # optional
```

- **What it keeps:** what `/metrics` shows (the coordinator's metrics
  and node\_exporter's), every 15 seconds, and Prometheus's own, with
  the node's name as the `instance` label. In a pair each node keeps its
  own; for one view of both, use an external Prometheus.
- **How long:** `metrics.retention` (default `15d`) and
  `metrics.retention_size` (default `1GB`; Prometheus counts in powers
  of 1024) cap it: whichever is reached first, the oldest goes. A change
  to either reloads Prometheus, which keeps what it has.
- **How it runs:** in its own container, `sparewall-prometheus`, as
  `nobody` with no capabilities, its memory capped at 512 MB, and after
  everything else for CPU and disk. It listens on 127.0.0.1:9090 only
  and scrapes `/metrics` over loopback, which needs no token in this
  mode; from the management network `/metrics` needs one, as without a
  `metrics` section.
- **Querying:** `org.sparewall.Metrics.Query` and `QueryRange` take
  PromQL, for any token or session from `monitor` up. Over HTTPS (with
  `management.web` on):

  ```shell
  curl -k -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
    -d '{"query": "rate(node_network_receive_bytes_total{device=\"uplink\"}[5m])"}' \
    https://fw1/call/org.sparewall.Metrics.Query
  ```

  `QueryRange` takes `start` and `end` (RFC 3339 or Unix seconds) and a
  `step` (`1m`). A call answers 400 when the node keeps no history, 422
  for a query Prometheus refuses, and 503 while Prometheus is down.
- **In the web UI:** the status page charts the last hour, day or week
  (#222): traffic in and out by interface, CPU and memory, the
  connection tracking table's use, and the policy rules' hits. A chart
  holds at most eight lines: past that it keeps the busiest seven and
  sums the rest as "Other". Each chart has its values as a table too.
  Without `metrics.mode: local` the page says so instead.
- **Health:** a stopped Prometheus makes `services` degraded, never
  failed: it carries no traffic.
- **Not backed up:** the history (the volume `sparewall-prometheus-data`)
  is not in the backup bundle and does not survive a reinstall. `external`
  or `off` stops Prometheus and keeps the volume, which `local` uses again
  (less what has aged out meanwhile). To delete it, with Prometheus
  stopped: `podman volume rm sparewall-prometheus-data`.

**At login**, the node says how it is: a line with its role, generation
and health, and one line per check that is not ok, with what to do
about it (a pending change to confirm, SELinux denials to acknowledge).
The coordinator rewrites the banner (`/run/motd.d/50-sparewall`) within
seconds of a change and removes it when it stops; each version shows
when it was written.

### What health verifies

Readiness (`/readyz`, the VRRP health check, the applied hash the pair
compares, `sparewall_config_applied`) reflects these checks of the
running system, each repeated on every health request:

| Check | Verifies | Does not verify |
| --- | --- | --- |
| `generation` | A configuration is applied: degraded in bootstrap mode, failed when the active generation cannot be read ([above](#a-generation-the-node-cannot-read)) | |
| `applied` | The last activation of the desired generation succeeded, and the live firewall still matches it | Anything the other checks do not |
| `nft` | The live `inet sparewall` table matches, rule for rule, what was loaded for the generation: chains with their hooks and policies, every rule, static set elements. What traffic changes (counters, quota use, `last` timestamps, element timeouts), handles, and the sets filled at runtime (networkd's, and `objects.<name>.resolved`) are excluded. If the table cannot be read back right after a load, the node fails this check until the next reload | Tables other software owns |
| `links` | Every interface that carries traffic exists and is up (failed otherwise, so VRRP moves the gateway addresses). A trunk shared by the sync VLAN and service networks counts as carrying traffic | Addresses, routes or bond membership on them |
| `replication` | Every replication-only interface (the sync network, and a port carrying nothing else) exists and is up. Losing one is **degraded**, never failed: traffic still flows, so the gateway addresses stay where they are while the pair stops replicating | |
| `services` | Every provider unit the generation needs (Kea, Unbound, keepalived, conntrackd, ulogd, journal-upload or rsyslog, Prometheus, Rosenpass) is active in systemd. A management service down (the web UI, Prometheus, Rosenpass) is degraded, not failed | That a daemon still runs the files installed for it; those passed the daemon's own config test before they were installed |
| `pair`, `tls`, `backup` | Sync tunnel and peer state, certificate validity, the last backup | |
| `sync-pq` | In a pair (unless `cluster.sync_post_quantum` is false), the sync tunnel holds a post-quantum preshared key from Rosenpass, exchanged with the peer in the last 10 minutes; it says how long ago. Degraded, never failed: without a fresh key the tunnel keeps the last one, or WireGuard's own key exchange before the first ([pairing.md](pairing.md#the-sync-tunnels-post-quantum-key)) | |
| `tunnels` | On the node that holds them (standalone, or the master), every site-to-site peer with a `keepalive`, and every VPN client, has had a handshake in the last three minutes. Degraded, never failed | Peers without a keepalive, whose idle tunnels have no handshakes |
| `ipv6` | Once a network has IPv6: each WAN with IPv6 has an IPv6 default route, and a `dhcpv6` WAN has a delegated prefix for the `delegated` networks. Degraded, never failed: IPv4 still flows | That hosts on the inside networks have taken addresses |
| `dns-filters` | Each list a DNS filter names has been fetched within three times its `refresh`, once a fetch has been tried, and no view holds more than a million names. Degraded, never failed: DNS still answers, with the last copy of a list or without it | That a list holds what its publisher means it to |
| `ntp-nts` | With `ntp.nts`, at least one server is sending authenticated time: its last response authenticated, and it has sent valid ones (`chronyc ntpdata`). Asked every 5 minutes and after each change. Degraded, never failed | That the server's time is right |
| `blocklists` | With `blocklists`, each list has been fetched within three times its `refresh` (once a fetch has been tried), and none was cut at the limit of 250,000 entries. Degraded, never failed: the last copy, or none, still applies | That a list holds what its publisher means |
| `resolved` | Each configured name returned addresses of the requested family, none were cut at 4096 per object and the set loaded. Degraded, never failed | That clients received the same addresses |
| `devices` | With `devices`, no device's set is full: one is, at 16 learned IPv4 or 64 IPv6 addresses, and the device's rules miss what it sends from beyond them. Checked each minute. A set that can't be read is noted, not degraded. Degraded, never failed | That a device's MAC is still its own (a phone's random MAC can change: the Devices page shows it) |
| `dhcp` | On a pair with DHCP HA, Kea's HA state is hot-standby. Degraded while this node serves the whole pool (its peer gone on every network), after Kea's HA terminated (the nodes' clocks too far apart), or while Kea has waited or synced for five minutes | That clients get leases: probe from a client network |
| `dns-tls` | With `dns.tls_forwarders`, at least one forwarder address answers a query over TLS, its certificate verified against its name, as the resolver asks it; each that doesn't is named, with why. Asked every 5 minutes and after each change. Degraded, never failed | That the forwarder's answers are right |
| `dns-listen` | With the default resolver, it answers on each IPv4 address it listens on that the node holds: each served network's gateway address, VPN addresses it serves, and loopback. Each is asked, from that address, for `localhost.`, which the resolver answers itself. A pair's standby holds no gateway addresses, so it asks loopback alone. Asked every 5 minutes (every 30 seconds while an address is deaf), after each change, and when the node becomes master or backup, with a few tries over 15 seconds while the resolver restarts. Degraded, never failed | IPv6, and that names resolve upstream |
| `ddns` | On the node that updates them (standalone, or the master), each dynamic DNS entry's last update succeeded, its address is public, and its names resolve to it. Degraded, never failed | That resolvers elsewhere have the new address yet |
| `crypto-policy` | The host's system-wide crypto policy offers a post-quantum (ML-KEM) key exchange to sshd, OpenSSL and GnuTLS (chrony's NTS), as its generated configuration under `/etc/crypto-policies/back-ends` says. Every policy Fedora ships does; the `NO-PQ` subpolicy, or a custom one, may not, and the check names what each library loses ([design.md](design.md#cryptography)). Read every 10 minutes. Degraded, never failed | The provider images' own policies, which the image's tests check |
| `selinux` | SELinux is enforcing, and no denial by the coordinator's domain or on its types has been logged since the last acknowledgement. Degraded, never failed; it stays degraded, across reboots, until `sparewall health ack selinux`, or Acknowledge on the web UI's status page (which records who acknowledged). `sparewall_selinux_denials_total` on `/metrics` counts every denial, for alerting | Denials before sparewalld started, or of other domains on other types |
| `verified-boot` | The node's disk is ready for an image that requires fs-verity ([Verified boot](#verified-boot)): the root filesystem holds it, every ostree object has it, and ostree turns it on for what it writes. Read every 15 seconds from what `sparewall-verity-ready` found at boot. Degraded, never failed: on XFS, or ext4 made without the `verity` feature, it says to rebuild the node; if the step couldn't finish, it says why. Ok, saying it's checking, while the step still runs (a first boot's pass takes minutes) | That the running image requires it |

Any change to the firewall made outside Sparewall (`nft flush`, an extra
rule, a changed policy) fails `nft` and `applied`, so the node reports
**failed**: it leaves the VRRP master role and the pair shows
`apply-failed`. To restore it, reload the generation:
`systemctl restart sparewalld` (or apply any new change).

### Reading the logs

Sparewall's own units log to the journal: the coordinator, the web
gateway and helper jobs, and the providers (Kea, Unbound, keepalived,
conntrackd, ulogd, chrony, Prometheus, node\_exporter, log forwarding).
`sparewall logs` reads them, without SSH, from any `viewer` up, and the
web UI's Logs page shows the same:

```shell
sparewall logs                          # the newest 100, oldest first
sparewall logs -u kea -u unbound -p warning --since -1h
sparewall logs -u sparewalld -g upgrade -n 500
sparewall logs -u selinux               # the coordinator's SELinux denials
sparewall logs -f                       # and new entries as they come
```

- **Units** go by their name or a short one (`kea` for
  `sparewall-kea.service`). `selinux` is the kernel's denials of the
  coordinator's domain, which the `selinux` health check counts. The
  rest of the system journal is not on offer: that stays with SSH.
- **Fields:** each entry shows its structured fields after the message.
  An upgrade's progress is in `F_STEP` and `F_DETAIL`, and a rule hit's
  in `F_RULE` and `F_PACKET`. `-o json` prints the entries whole.
- **Limits:** at most 1000 entries a call (`-n`), a page back at a time
  in the UI, and at most 8 clients following at once. A read that takes
  longer than 10 seconds is refused (503).
- **Over the HTTP API:** `org.sparewall.Diagnostics.Logs` and
  `FollowLogs` (with `?more=true`).

### Neighbours and routes

What the node sees on its networks now, without SSH, from any `viewer`
up, and on the web UI's Network page:

```shell
sparewall neighbours            # ARP and NDP, every network
sparewall neighbours lan        # one network's
sparewall routes wan -4         # every table but the local one
```

Each entry names the network its interface carries. A neighbour that
does not answer (`FAILED`, `INCOMPLETE`) stands out, as do routes that
are not unicast or whose link is down. Over the HTTP API:
`org.sparewall.Diagnostics.Neighbours` and `Routes`.

### Network tools

From any `operator` up, without SSH, and in the Tools section of the web UI's
Network page (`/network/tools`):

```shell
sparewall ping 192.0.2.1 --from lan -n 2      # from the node's own LAN address
sparewall traceroute 192.0.2.1
sparewall lookup nas.home.arpa AAAA --server 192.168.1.1
```

`--from` leaves from the node's own address on that network (in a pair,
its own, not the shared one), or for an IPv6 host from that network's
interface. A ping is at most 10 echoes, a traceroute 20 hops with one
probe each, and a lookup one try through the node's own resolver unless
`--server` names another; a run stops after 30, 60 or 10 seconds and 200
lines, and at most 3 run at once. Over the HTTP API:
`org.sparewall.Diagnostics.Ping`, `Traceroute` and `Lookup`, each
streaming with `?more=true`.

### Packet captures

An `admin` can capture packets on a network, without SSH, as a pcap
file for Wireshark or `tcpdump -r`, from the CLI or the Capture section of
the Network page (`/network/capture`), which offers the file when the
capture ends:

```shell
sparewall capture lan --filter 'icmp and host 192.168.1.20' -w ping.pcap
sparewall capture wan --filter 'udp port 51820' --seconds 120 --max-size 2M -w wg.pcap
sparewall capture lan --seconds 10 -w - | tcpdump -nr -
```

`--filter` takes tcpdump's capture-filter syntax (pcap-filter). A
capture ends after `--seconds` (default 30, at most 300) or at
`--max-size` (default 8M, at most 32M), whichever comes first; at the
size limit, the packet past it is left out, so the file is always whole.
It streams to the caller as it runs, and nothing of it stays on the
node.

One capture runs on a node at a time: a second is refused while it does.
Captures hold other people's traffic, so each is recorded in sparewalld's
journal: who started it, the network, the filter and the limits, then its
size and why it ended.

```shell
journalctl -u sparewalld -g '^capture (started|ended)' -o verbose \
    --output-fields=F_WHO,F_NETWORK,F_FILTER,F_CAPTURE,F_BYTES,F_PACKETS,F_END
```

tcpdump doesn't run in the coordinator. Each capture starts
`sparewall-capture@.service` on its own connection to
`sparewall-capture.socket`, which only root reaches. The service runs
as a dynamic user that holds `CAP_NET_RAW` and nothing else, in its own
SELinux domain (`sparewall_capture_t`), and writes no files. Over the
HTTP API: `org.sparewall.Diagnostics.Capture`, streaming with
`?more=true`, where each reply's `data` is the next part of the pcap, in
base64.

### Logged traffic

`log: true` logs the packets that reach a policy's default action, match
a rule, or are forwarded:

```shell
sparewall set "policy.'guests->users'.log=true"
sparewall set "policy.'users->self'.rules.ssh.log=true"
```

Each hit becomes a journal entry from sparewalld, with the rule
(`guests->users:default`, `users->self:ssh`) and a one-line summary of
the packet as fields:

```shell
journalctl -u sparewalld TARGET=sparewall::rules \
    --output=verbose --output-fields=F_RULE,F_PACKET
journalctl -u sparewalld F_RULE='guests->users:default'   # one rule
```

`F_RECORD` holds ulogd's full JSON record. Hits go to the journal and,
with `logging.remote`, wherever the journal is forwarded.

`sparewall hits` reads them without SSH, from any `viewer` up, and the
web UI's Logged traffic page shows the same (the zone policy dialog
links each logged rule there):

```shell
sparewall hits                                 # the newest 100, oldest first
sparewall hits -r 'users->self:ssh' --since -1d
sparewall hits --pair 'wan->lan' -a 192.0.2.0/24 -p 443
sparewall hits -f                              # and new hits as they come
```

A rule matches exactly (`users->self:ssh`, `guests->users:default`,
`forward:web`). A zone pair, an address or prefix and a port each match
either end of the packet; with any of them, a call looks at up to 5000
hits and the next page goes on from there. Over the HTTP API:
`org.sparewall.Diagnostics.Hits` and `FollowHits`.

### The peer's diagnostics

In a pair, each of these reads the peer's view as well, through the
node you reached, so one management address shows both:

```shell
sparewall logs --node fw2 -u keepalived -f
sparewall hits --node fw2 --pair 'wan->users'
sparewall routes --node fw2
sparewall ping --node fw2 192.0.2.1 --from lan
sparewall capture --node fw2 lan --filter icmp -w fw2.pcap
```

The call is checked against your role on the node you reached, then
runs on the peer over the sync tunnel (the peer's listener serves the
same read-only `org.sparewall.Diagnostics`). A follow streams through the
tunnel and ends, with `PeerUnreachable`, if the tunnel does: a silent
one within about half a minute. Naming this
node is the same as leaving `--node` out, and any other name is refused.
Over the HTTP API, it is the methods' `node` parameter. A peer older than
0.7.0 doesn't serve diagnostics, and the call says so.

### Forwarding logs

`logging.remote` sends the journal, rule hits included, to a collector
off the box. Each node of a pair sends its own.

To a **syslog collector** (rsyslog, syslog-ng, Graylog, a SIEM), with
`provider: syslog`. The node runs rsyslog, which reads the journal and
sends each entry as RFC 5424 syslog. A rule hit's message carries the
rule and the packet (`rule hit rule=guests->users:default tcp
10.1.2.3:51000 -> 10.1.1.5:22 in=guests out=users`).

```yaml
logging:
  remote:
    provider: syslog
    destination: logs.example.org     # host, or host:port
    protocol: tcp                     # udp (the default), tcp or relp
    tls: true
    ca: |                             # optional: a private CA
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
```

| `protocol` | Default port | Delivery |
| --- | --- | --- |
| `udp` | 514 | Fire and forget: a message lost on the way is gone, and nothing is encrypted |
| `tcp` | 514, or 6514 with `tls` (RFC 5425) | Reliable while connected; a message in flight when the connection breaks can be lost |
| `relp` | 2514 | Each message acknowledged by the collector; none lost across a broken connection |

- **TLS:** with `tls: true`, the collector's certificate must be valid
  for the destination's host name, signed by `ca` or by a CA the system
  trusts.
- **Client certificates:** for a collector that requires one, store the
  node's private key and certificate (PEM, in one secret) and name it:

  ```shell
  cat fw-key.pem fw-cert.pem | sparewall secret set log-client
  sparewall set logging.remote.certificate=secret:log-client
  ```

  RELP over TLS always needs one: without it, librelp offers only
  anonymous TLS, which collectors refuse. It is a cluster secret, so a
  pair's nodes share it; the collector then sees the same certificate
  from both. Health's `log-forwarding` check is degraded while the
  secret is missing or holds no key and certificate.
- **While the collector is unreachable,** messages wait in memory and
  then on disk under `/var/lib/rsyslog`, up to 256 MB, and are sent when
  it is back, also across a restart. With the queue full, rsyslog stops
  reading the journal, and later carries on where it stopped: what
  the journal still holds is not lost.
- **The start:** a node forwards from the moment forwarding is turned
  on, not the journal's earlier history.

To a **systemd-journal-remote** collector, with `provider:
journal-upload` (the default), which keeps every journal field:

```yaml
logging:
  remote:
    destination: https://logs.example.org:19532
```

Changing the provider stops the one no longer used.

## Certificates

Each node serves a self-signed certificate on the management network
until a certificate under `tls.certificates` is issued (by preference the
one named `mgmt`). ACME orders use the DNS-01 challenge. In a pair only
the master orders; the certificate reaches the peer as a cluster secret.
Renewal starts at two-thirds of the lifetime, and the `tls` health check
degrades when an order fails or a certificate is within a week of
expiring.

A failed order isn't retried every round, which would soon reach the
CA's limits (Let's Encrypt allows a few certificates a week for the same
names). The next order waits 15 minutes, doubling with each failure in a
row up to a day; after the CA says a limit was reached, an hour at
first, and never before the time the CA gives ("retry after", honoured
up to a week). The wait is kept under `/var/lib/sparewall/acme`, so a
restart honours it. Changing the certificate's settings clears it, and
so does setting a new version of a secret they name (new DNS
credentials are tried at once). The `tls` check says why the last order
failed and when the next one is. A certificate that's issued but can't
be stored (a full or read-only disk) is served and stored again each
round, never ordered again, and a restart that loses it waits out a
back-off before ordering; one stored but unreadable isn't ordered again
either, and the check says so (#450).

With an RFC 2136 server (BIND, Knot, PowerDNS), the coordinator updates
the zone itself:

```yaml
tls:
  certificates:
    mgmt:
      names: [fw.example.org]
      acme:
        directory: https://acme-v02.api.letsencrypt.org/directory
        email: ops@example.org
        dns:
          provider: rfc2136
          credentials: secret:dns-tsig     # hmac-sha256:keyname:base64secret
          options: { server: ns1.example.org, zone: example.org }
```

Any other `provider` is a [lego provider](https://go-acme.github.io/lego/dns/)
code (`gcloud`, `cloudflare`, `route53`...). lego runs the order in its
container. The credentials secret holds the provider's secret variables
as `KEY=value` lines, and `options` its other variables, plus lego's own
(`LEGO_DNS_RESOLVERS`, `LEGO_DNS_PROPAGATION_WAIT`):

```shell
printf 'CLOUDFLARE_DNS_API_TOKEN=%s\n' "$TOKEN" | sparewall secret set cloudflare-dns
sparewall set 'tls.certificates.mgmt.acme.dns={"provider": "cloudflare", "credentials": "secret:cloudflare-dns"}'
```

Scope the credential to the `_acme-challenge` records where the DNS
service allows it, or delegate `_acme-challenge` to a zone of its own: a
leaked credential can otherwise issue certificates for the whole zone.
Each node keeps its own lego account under `/var/lib/sparewall/lego`.

## Backup and restore

A bundle holds the active document, recent generations, the cluster
secrets, DHCP leases and the running image digest. Leases granted after
the backup are not in it, but Kea pings each address before offering
it, so one still in use is skipped (turn this off with
`dhcp.ping_check: false`, or per network, where ICMP echo is filtered). Node private keys are
never included: a rebuilt node of a pair is re-paired with its new sync
key.

The secrets are sealed (Argon2id and ChaCha20-Poly1305) with the
`backup-password` cluster secret, which is also the restic repository
password. **Keep a copy of it outside Sparewall**, in a password manager:
without it a bundle restores everything but the secrets. With no
`backup-password` set, bundles leave the secrets out.

```shell
sparewall secret set backup-password
sparewall set backup.enabled=true \
    backup.repository=rest:https://backup.example.net/fw1 \
    backup.schedule=hourly      # a systemd calendar expression
sparewall backup                # a bundle now, sent to the repository
sparewall backup --check-password        # try your copy (any context)
```

**Check the password before relying on the backups.** After setting it
and writing a bundle, run `sparewall backup --check-password` and paste
the password from your password manager. Through a context (`-c fw1`, or
`--host`) the node answers (admins only): whether it is the stored
`backup-password`, and whether it opens the secrets in the newest bundle
on the node, which may predate a change of the password. Nothing derived
from the stored password comes back, and a wrong one is answered after a
second. On the node itself, `sudo sparewall backup --check-password`
reads the newest bundle directly, which also works with sparewalld
stopped. Neither needs restic or the repository, and neither changes
anything. `--file` checks another bundle, and works on any machine the
bundle is copied to. A wrong password exits non-zero. Get it right before the first backup
reaches the repository: restic initialises the repository with the
password, and changing it later orphans the snapshots already there.

`backup.repository` is any restic repository: SFTP, S3-compatible
storage or a restic REST server (a local path must be under
`/var/lib/sparewall`, which sparewalld can write). The repository is
initialised on first use. Credentials such as `AWS_ACCESS_KEY_ID` and
`AWS_SECRET_ACCESS_KEY` go as `KEY=value` lines in a secret named by
`backup.credentials` (`secret:backup-s3`). Each run sends one snapshot
(host = node name, tag `sparewall`). The node keeps its newest five bundles under
`/var/lib/sparewall/backups`.

**Retention.** After each successful send, the node forgets its own old
snapshots in the repository (`restic forget --host <node> --tag
sparewall`), never its peer's, by restic's keep rules:

```yaml
backup:
  retention:          # the default, when a repository is set:
    hourly: 48        # --keep-hourly
    daily: 30         # --keep-daily
    weekly: 12        # --keep-weekly
    monthly: 24       # --keep-monthly
    # last, yearly: --keep-last, --keep-yearly
```

A snapshot is kept if any rule keeps it, so the default keeps two days at
full resolution and two years at monthly resolution. Rules that keep
nothing are refused; `retention: {enabled: false}` keeps every snapshot,
for a repository pruned elsewhere. In a pair, the master (or a standalone
node) also prunes (`--prune`), which removes the data no snapshot refers
to; the standby only forgets. Both wait up to ten minutes for the other's
repository lock (`--retry-lock`) instead of failing. A retention that
fails leaves the backup itself successful: the `backup-retention` check
turns **degraded**, and
`sparewall_backup_retention_last_success_timestamp_seconds` stops moving.
`retention` is schema revision 3.

A failed backup makes health **degraded**, and
`sparewall_backup_last_success_timestamp_seconds` lets an alert catch
backups that stopped.

To restore on a reinstalled node, before it is configured:

```shell
systemctl stop sparewalld.service sparewalld.socket
sparewall restore --repository rest:https://backup.example.net/fw1   # newest bundle of this node
# or: sparewall restore -f sparewall-fw1-g12-....tar.gz
systemctl start sparewalld.socket sparewalld.service
```

`restore` asks for the backup password (or takes `--password-file`;
`--no-secrets` skips them). The reinstalled node keeps its own install
identity, so a management port with a new MAC address still works.

## Upgrades

Nodes run a signed bootc image and follow a channel, `stable` or
`testing`, of the repository they were installed from:

```shell
sparewall upgrade --check                 # is a newer image available?
sparewall upgrade                         # the document's updates.channel
sparewall upgrade --channel stable        # once, to another channel
sparewall upgrade --image mirror.example:5000/sparewall:stable
```

**Choosing a channel.** Set it in the document, which changes nothing
until the next upgrade and reaches both nodes of a pair:
`sparewall set updates.channel=stable`. Without it, a node follows the
channel it tracks, and a node that tracks a build or a release (one
installed from a release's ISO or disk image, which come from a build tag)
follows `stable`. `--channel` is for one upgrade; the node then tracks
that channel.

**Rebuilds.** Between releases, the current release is rebuilt on newer
Fedora base images when they bring security fixes, or at least monthly:
the same Sparewall source, version `X.Y.Z+rN` (`0.4.0+r2` is the second
rebuild of 0.4.0). It passes the same tests as a release before `stable`
moves to it, and the release's notes list each rebuild and the advisories
it picks up. A node offers it as "a rebuild of 0.4.0", and upgrades to it
as to any image.

**Never backwards by accident.** Images carry their Sparewall version
(`org.sparewall.version`), and `--check` shows it next to the node's own.
A newer version is offered; the same version is offered when the image
differs (a rebuild, such as base image updates); an older one is not, and
`sparewall upgrade` refuses it. Moving to `stable` from a newer `testing`
build therefore waits until `stable` passes it. `--allow-downgrade` moves
to an older release anyway: roll the configuration back to a generation
that release reads first ([a generation the node cannot
read](#a-generation-the-node-cannot-read)). Images from before 0.3.2 carry
no version, so they are compared as before, by digest only, and
`--check` says so.

**Never onto a disk that can't boot it.** An image that requires
[verified boot](#verified-boot) carries the label
`org.sparewall.verified-boot=required`. A node whose disk isn't ready
stops at boot on such an image, and doesn't roll back by itself.
`sparewall upgrade` refuses it unless every node it would install the
image on is ready: in a pair the master asks the standby, before either
node is touched. The standby checks again before it stages. The
refusal names each node that isn't ready, and why: a disk that needs
[Moving to ext4](#moving-to-ext4), objects still without fs-verity, or
a node that hasn't said (one before 0.13.0, or one whose readiness step
hasn't finished). `--check` and the web UI don't offer the image on a
node that isn't ready, and say why. No flag overrides this. Three
things get around it, so avoid them on a node that isn't ready:

- **Running bootc by hand.** `bootc upgrade` and `bootc switch` don't
  check.
- **Skipping 0.13.x.** A node on 0.12.x or earlier has no check, so
  upgrade to 0.13.x first.
- **A mirror that drops image labels.** It hides the label.

On a standalone node this stages the image and reboots (one reboot of
downtime). In a pair the master runs it, whichever node you start it on:

1. The master downloads its own image without applying it, while it still
   has its own WAN. A download that keeps failing stops the upgrade here,
   with nothing changed.
2. The standby is upgraded and rebooted.
3. Once the standby is back on the new image, healthy and in sync, the
   master hands it the gateway addresses (established connections carry
   over through conntrackd), applies the image it downloaded, which needs
   no network, and reboots.

Started on the standby, the command shows the master's progress until the
standby reboots; follow the rest with `sparewall status` or the master's
journal. A failed gate before the handover stops the upgrade and the
master keeps the addresses. After the handover, a failure gives them back
to the master. A downloaded image that was never applied is discarded at
the next reboot. `bootc rollback` and a reboot return a node to its
previous image.

If a run stops with one node on the new image (a failure after the
handover, or a reboot during it), run `sparewall upgrade` again. A master
that already runs the target upgrades only the standby and keeps the
gateway addresses: no handover, no reboot of the master. A standby that
already runs it (a run that stopped after the standby's reboot) isn't
staged again: the master checks it and hands over (#439).

The gate waits for the standby to return on this node's configuration as
it is then, so a change applied during the run doesn't fail it (#440). A
gate that times out says what it was waiting for: the new image, the
standby's health, its role, or the configuration. The roles are checked
again just before the standby is told to reboot, and the standby refuses
if it has become the master: if a failover happened during the download,
nothing is rebooted, and the run says the roles moved (#454).

**A held pair** (`cluster.hold`) has no master: neither node holds the
gateway addresses. `sparewall upgrade` there upgrades the node it is run
on, alone, with no handover; run it on each node. A scheduled window on a
held pair is skipped and recorded on both nodes (#453). Releases before
0.3.2 hand over and reboot the master regardless; with one of those as
master, run `sudo bootc upgrade && sudo systemctl reboot` on the standby
instead, which moves no addresses. The containers signature policy
rejects images from anywhere but `ghcr.io/sparewall`, whose images must
carry a valid signature; to upgrade from a mirror, add it to
`/etc/containers/policy.json` with its own signature requirement.

**Which upgrades are tested.** Before a release, CI upgrades a single
node and a pair from the newest earlier release to it, and a pair from
the newest release of the previous minor series too (for 0.3.2: from
0.3.1, and from 0.2.0), each installed from that release's own disk
image, then rolls one node back with `bootc rollback`. Upgrade from one of
those; from anything older, upgrade through them in turn.

**Checking in the background.** Each node, both nodes of a pair, asks
the registry what its channel offers a few minutes after it starts and
about every 6 hours after that, with the same comparison as
`--check`. It contacts only the registry of the image it would upgrade to
(`ghcr.io` unless the node was installed from a mirror), with `skopeo
inspect`, which reads the image's manifest and labels without downloading
it. The answer is in `sparewall status -o json` (`update`), and in
`/metrics`:

| Metric | Meaning |
| --- | --- |
| `sparewall_update_available{kind}` | 1 when the channel offers a `newer` version, a `rebuild` of this one, or a `different` image whose version cannot be read; 0 with `kind="none"` |
| `sparewall_update_last_check_success_timestamp_seconds` | When a check last succeeded |

When an update is available, `sparewall status` and the login banner
say so in one line ("update: 0.4.1 is available (running 0.4.0); sparewall
upgrade"), which changes neither the health summary nor any exit code,
and `sparewall upgrade --check` shows when the node last checked on its
own. The web UI shows the same on its status page, with a link to
the release notes, and a small update icon beside the node's name on
every page. Its Updates card is always there: the version the node
runs, where it checks, and when it last did and what it found ("Up to
date", what's available, or why the check failed), or that checks are
off. **Check now** (any role but `monitor`) checks the channel at once,
and the node's own answer (status, the login banner, `/metrics`)
follows. The toolbar shows the version beside the node's name, and on
a pair the Pair card says which release each node runs. Admins can start the upgrade there: it runs
what `sparewall upgrade` runs, to the document's channel, after a
confirmation, and the page follows its steps. When the node serving the
page reboots, the page says so, reconnects, and shows how the node came
back. On a pair's standby, which the master upgrades first, the page
then follows the master's part from status until both nodes run the new
image, in sync. Any other dropped connection, or a failed step, is shown
as an error. `--image` and `--allow-downgrade` stay in the CLI. A node
runs one upgrade at a time: a second start, from the CLI, the web UI or a
schedule, is refused while one runs. In a pair, each node reports its own image; if the two run
different images, status and the banner say that too ("images: …"),
which usually means an upgrade stopped halfway: run `sparewall upgrade`
again to finish it.

When what is available changes, and only then, the node logs it once
("0.4.1 is available on ghcr.io/sparewall/sparewall:stable (running
0.4.0)") with `MESSAGE_ID=c8f95979678447529aa9b5914a38a3a0`, and sends
it as an `update` event (`sparewall events`). A failed check is logged
once, when checks start failing, with
`MESSAGE_ID=52e0a9567b834f27aee3019c5703cf13`, and retried about an hour
later; the last answer is kept meanwhile. Select either with
`journalctl MESSAGE_ID=…`, or forward them with the rest of the journal
(`logging.remote`). An available update, or a failing check, never
changes health, so in a pair it never moves the gateway addresses.

To keep a node from contacting the registry on its own, on an air-gapped
site for instance: `sparewall set updates.check=false` (schema revision
3, which 0.3.x cannot read). `sparewall upgrade --check` still asks when
you run it.

**Scheduled upgrades.** With `updates.mode: windowed`, a node upgrades
itself in a maintenance window, through the same sequence as `sparewall
upgrade`:

```yaml
updates:
  channel: stable
  mode: windowed
  window: "Sun *-*-* 03:00"   # a systemd calendar expression: when an upgrade may start
  window_minutes: 60          # how long after that one may still start (default 60)
```

The window is in the node's time zone, UTC unless `timezone` sets it
([Time zone](#time-zone)); systemd
checks the expression when the change is applied, and `sparewall upgrade
--check` shows when the next window opens. In a pair only the master acts,
so the two nodes never start at once, and the rolling sequence (the
standby first, then the handover) runs unchanged. Each window is tried
once: when it opens, the node checks the channel and, if a newer image is
there, starts the upgrade. It skips the window, and records why, unless:

- health is `ok`, counting only the checks that bear on the node's
  fitness (#452). A degraded `blocklists`, `crypto-policy`, `dns-filters`, `devices`,
  `tls`, `ddns`, `backup`, `upgrade`, `selinux`, `services` (degraded
  only for the web UI and metrics units), `reach`, `ntp-nts`, `schedules`, `shaping`,
  `log-forwarding` or `seed` doesn't skip a window: an outside
  service's answer, the peer's fault seen from here, or, for SELinux
  denials, a condition the upgrade may be what fixes. A failed check
  always does;
- no change waits for confirmation, and the pair is not held
  (`cluster.hold`);
- in a pair, the two are in sync;
- no scheduled upgrade has failed since: a failure makes the `upgrade`
  health check degraded and stops scheduled upgrades until someone
  acknowledges it (`sparewall health ack upgrade`) or starts an upgrade by
  hand.

Every attempt, skipped, started, succeeded or failed, is logged with
`MESSAGE_ID=4f0b6f0a8f4c4e1f9c7d2b3a5e6d7c81` and sent as a
`scheduled-upgrade` event; `/metrics` has
`sparewall_scheduled_upgrade_last_attempt_timestamp_seconds`,
`sparewall_scheduled_upgrade_last_result{result}` and
`sparewall_scheduled_upgrade_blocked`. `testing` with a window installs
every passing build of main unattended, and validation warns about it. A
standalone node accepts its one reboot of downtime inside the window.

## Verified boot

Verified boot (#327) will have a node refuse any file of its image that
isn't what was built: fs-verity checks each file of the image as it is
read. A later release's image will require it. 0.13.0 gets nodes ready
for that, and its own image boots with or without it.

A node is ready when its root filesystem can hold fs-verity and every
object ostree keeps for the image has it. At every boot,
`sparewall-verity-ready.service` checks:

- **On ext4 with the `verity` feature** (every node installed from
  0.13.0 or later media), it turns fs-verity on for each object that
  lacks it, and tells ostree to turn it on for every object it writes
  from then on. The first boot after the install, or after the upgrade
  to 0.13.0, does the work: about half a minute in a VM. Later boots
  only check. It waits while an upgrade writes to the repository, and
  never holds up the boot.
- **On XFS** (nodes installed from earlier media), or ext4 made without
  the feature, nothing can hold fs-verity, and nothing is changed. The
  node keeps working, but it can't run an image that requires it.

The `verified-boot` health check says which. It's ok once the node is
ready. It's degraded on a disk that can't be made ready, with a pointer
to [Moving to ext4](#moving-to-ext4), and degraded with the reason
if the step couldn't finish. While the step still runs, it's ok and
says it's checking. The step tries again at the next boot, or now with
`sudo systemctl start sparewall-verity-ready`. The check is advisory:
it doesn't move the gateway addresses. Nor does it hold back an
upgrade, except to an image that requires verified boot ([Never onto a
disk that can't boot it](#upgrades)). `/var/lib/sparewall/verity.json`
has the counts.

### Moving to ext4

To check a node's root filesystem, run `findmnt -no FSTYPE /sysroot`.
No tool converts XFS to ext4 in place, so an XFS node moves by being
installed again from 0.13.0 or later media, which install on ext4
with the `verity` feature.

- **A pair:** rebuild one node at a time beside its peer
  ([pairing.md](pairing.md#rebuilding-one-node)). The peer keeps the
  gateway addresses and hands the new node its configuration and
  secrets, so no backup is needed. Once the first node is back in sync,
  rebuild the other the same way.
- **A standalone node:** back it up, install it again, and restore it
  ([Backup and restore](#backup-and-restore)). Take a bundle with
  `sparewall backup`, and keep it and the backup password somewhere
  other than the node. Install from the new media with the same node
  name, then run `sparewall restore` before applying anything. The node
  is down for the reinstall.

There's no hurry until the release that requires verified boot. An XFS
node upgrades to and runs 0.13.x as before. From 0.13.0 on, `sparewall
upgrade` refuses an image that requires verified boot on a node that
isn't ready, so that release waits until the node is rebuilt. Don't
move such a node to it with `bootc` by hand.

## SELinux

The coordinator runs confined, in the enforcing SELinux domain
`sparewalld_t`. If an action fails with a permission error that file
modes do not explain, look for a denial:

```shell
sudo journalctl -b _TRANSPORT=audit | grep 'avc:.*denied.*sparewalld'
sudo ausearch -m avc -ts boot -c sparewalld   # with auditd
```

To keep the node working while the missing rule is fixed, make only the
coordinator's domain permissive (the rest of the system stays
enforcing), and undo it once an image with the rule is installed:

```shell
echo '(typepermissive sparewalld_t)' > /tmp/sparewalld-permissive.cil
sudo semodule -i /tmp/sparewalld-permissive.cil   # allowed and logged
sudo semodule -r sparewalld-permissive            # enforcing again
```

The module survives reboots and upgrades until it is removed.

Please report the denial lines in an issue: the policy is built from
what the test suites see, and a denial on a real node is a missing rule.

## Settings not built yet

`dhcp.provider: networkd` is rejected with an error at its path. The
document takes it, and validation checks it in full; activating it is
refused. `provider_options` was too, until 0.8.0 built it ([Provider
options](#provider-options)); options from a build before 0.1.0 are
now checked like any others. `ipv6` objects, IPv6 in policies (#212), a node's WAN (#213,
[IPv6 on the WAN](#ipv6-on-the-wan)), inside networks (#214, [IPv6 on
inside networks](#ipv6-on-inside-networks)) and IPv6 in a pair (#215,
[Running an HA pair](pairing.md#ipv6)) are built, and since 0.7.0 hosts
by suffix in a delegated prefix (#245) and IPv6 in `management.sources`
(#246). (`updates.mode: windowed` and `updates.window` were
too, before 0.4.0 built them, and `logging.remote.provider: syslog`,
`metrics.mode: local` and `metrics.retention` before 0.5.0.) Builds
before 0.1.0 accepted them, though nothing acted on them. After
upgrading:

- A node already running a document with one of them keeps running it,
  across reboots: the running configuration is not re-checked.
- Any change, rollback, push or `sync --from` that would run such a
  document is refused until the settings are gone. Remove the ones
  present in one change, which runs exactly as the old document did:

  ```shell
  sparewall unset provider_options
  ```

  For a provider, unset it to use the built-in default (`sparewall unset
  dhcp.provider`, which means Kea), and fix or unset passthrough options
  that are refused. With networkd's DHCP server, nothing
  served DHCP before; Kea starts with an empty lease database. Kea pings
  each address before offering it, so a client still holding an old
  lease is not given away (`dhcp.ping_check`).

  A document with `metrics.mode: local` from such a build is valid from
  0.5.0, and starts the local Prometheus.
- History may keep such generations: a peer catching up stores them
  without running them, then runs the newest one, which must be valid.

## Exit codes

0 ok, 1 error, 2 usage, 3 validation failed, 4 conflict, 5 unreachable
(including a pair peer), 6 permission denied, 7 degraded (`sparewall
health --strict`).

`sparewall health` exits 1 when the node has failed, and 0 when it is ok
or degraded: keepalived's track script runs it, and a degraded node
keeps the gateway addresses. `sparewall health --strict` also exits 7
when degraded (working, but something needs attention), so a script or
monitor can wait for a node, or a pair, to be fully ready: on a pair, it
also exits 7 until the pair is in sync, including while a change is
still being applied.
