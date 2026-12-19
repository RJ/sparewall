// Generated from docs/api/openapi.json by scripts/api-types.mjs; do not edit.
// Regenerate with `npm run api`.

/** The description's named types. */
export interface Schemas {
  /** A whole deployment: one node or an HA pair. */
  "Document": {
    /** Scheduled backups of the node bundle. */
    "backup"?: Schemas["Document.Backup"] | null;
    /** Published IP blocklists, by a name of your own (#379): fetched
     * from a URL, and traffic from (or to) their addresses dropped
     * before the policies, such as CrowdSec's blocklist integration. */
    "blocklists"?: Record<string, Schemas["Document.Blocklist"]>;
    /** Node names and pair-wide settings. */
    "cluster": Schemas["Document.Cluster"];
    /** Devices on the inside networks, by a name of your own (#365):
     * referenced from rules as `@name`, as an object is, and matched by
     * their addresses, which the firewall learns from each device's own
     * packets on an Ethernet inside network, and any fixed ones. */
    "devices"?: Record<string, Schemas["Document.Device"]>;
    /** DHCPv4 service per network. */
    "dhcp"?: Schemas["Document.Dhcp"] | null;
    /** Recursive DNS for the served networks. */
    "dns"?: Schemas["Document.Dns"] | null;
    /** Inbound port forwards (DNAT). */
    "forwards"?: Record<string, Schemas["Document.Forward"]>;
    /** Rule-log defaults and remote forwarding. */
    "logging"?: Schemas["Document.Logging"] | null;
    /** Which network is management, and the anti-lockout switch. */
    "management": Schemas["Document.Management"];
    /** Metrics collection. */
    "metrics"?: Schemas["Document.Metrics"] | null;
    /** Layer-2 segments, keyed by network name (also the interface name). */
    "networks"?: Record<string, Schemas["Document.Network"]>;
    /** Time service. */
    "ntp"?: Schemas["Document.Ntp"] | null;
    /** Named address and port sets, referenced from rules as `@name`. */
    "objects"?: Record<string, Schemas["Document.Object"]>;
    /** Zone-pair policies keyed by `"from->to"`. */
    "policy"?: Record<string, Schemas["Document.Policy"]>;
    /** Per node: port role name to the hardware it is bound to. */
    "ports"?: Record<string, Record<string, Schemas["Document.Port"]>>;
    /** Per-provider passthrough settings, keyed by provider name (#143):
     * set straight in that provider's own configuration, for what the
     * rest of the document doesn't cover. Keys Sparewall sets itself are
     * refused, the provider's config test checks the rest, and options
     * for a provider not in use are ignored with a warning. */
    "provider_options"?: {
      /** Kea's Dhcp4 settings, merged into the rendered Dhcp4 object, as in Kea's own configuration (client-classes, option-def, global option-data, timers). Under networks.<network>, settings merged into that DHCP network's subnet; its option-data is added to Sparewall's own. */
      "kea"?: Record<string, unknown>;
      /** Unbound settings by clause: server (options for its server: clause; a list gives an option more than once), and forward-zone and stub-zone (lists of clauses, each with a name). Values are written as given, so quote them where Unbound wants quotes. */
      "unbound"?: Record<string, unknown>;
      [key: string]: unknown;
    };
    /** Raw nft statements placed at named hook points. */
    "raw"?: Record<string, Schemas["Document.RawEntry"]>;
    /** Named schedules (#331): spans of local time on days of the week,
     * in `timezone`. */
    "schedules"?: Record<string, Array<Schemas["Document.Span"]>>;
    /** The oldest schema revision that reads this document: the newest
     * revision among the fields it uses. Set when the document is
     * applied; a release refuses one newer than it reads. */
    "schema": number;
    /** The node's time zone, an IANA name such as `America/Chicago`
     * (#331): schedules, logs and `updates.window` follow it. Default
     * UTC. On a pair, both nodes take it from here. */
    "timezone"?: string | null;
    /** Certificates. */
    "tls"?: Schemas["Document.Tls"] | null;
    /** OS image update policy. */
    "updates"?: Schemas["Document.Updates"] | null;
    /** Remote-access WireGuard instances. */
    "vpn"?: Record<string, Schemas["Document.Vpn"]>;
    /** WireGuard tunnels this node connects to as a client, of a service
     * it does not run (a VPN provider, a cloud host, another
     * organisation's hub): chosen networks' traffic leaves through the
     * tunnel instead of the WAN (#149). */
    "vpn_clients"?: Record<string, Schemas["Document.VpnClient"]>;
    /** Named groups of networks. `self` is built in and cannot be defined. */
    "zones"?: Record<string, Schemas["Document.Zone"]>;
  };
  "Document.Acme": {
    /** PEM of the CA that signs the directory's TLS certificate, for a
     * private CA (default: the system trust store). */
    "ca"?: string | null;
    /** `dns-01` (default) or `http-01`. */
    "challenge"?: string | null;
    "directory": string;
    "dns"?: Schemas["Document.AcmeDns"] | null;
    /** External Account Binding key ID and secret reference. */
    "eab"?: Schemas["Document.Eab"] | null;
    "email"?: string | null;
  };
  "Document.AcmeDns": {
    /** Secret reference, `secret:<name>`. For `rfc2136`, the TSIG key as
     * `algorithm:name:secret`; for lego, the provider's credentials as
     * `KEY=value` lines. */
    "credentials"?: string | null;
    /** For `rfc2136`, `server` (host[:port]) and `zone`; for lego, the
     * provider's other environment variables (`GCE_PROJECT`), and lego's
     * own (`LEGO_DNS_RESOLVERS`). */
    "options"?: Record<string, string>;
    /** `rfc2136` (built in), or a lego provider code such as `gcloud`,
     * `cloudflare` or `route53` (https://go-acme.github.io/lego/dns/). */
    "provider": string;
  };
  "Document.Action": "accept" | "drop" | "reject";
  "Document.Backup": {
    /** Secret reference for repository credentials (not the password). */
    "credentials"?: string | null;
    "enabled": boolean;
    /** Generations to include. Default 20. */
    "generations"?: number | null;
    /** restic repository URL. */
    "repository"?: string | null;
    /** What the repository keeps of this node's snapshots: after each
     * successful send the node runs `restic forget` on its own snapshots
     * (`--host <node> --tag sparewall`) with these keep rules, restic's own
     * names. Without it, a repository keeps `hourly: 48, daily: 30,
     * weekly: 12, monthly: 24`; `enabled: false` keeps everything (#140). */
    "retention"?: Schemas["Document.Retention"] | null;
    /** systemd calendar expression. Default `hourly`. */
    "schedule"?: string | null;
  };
  /** An IP blocklist (`blocklists.<name>`, #379): one IPv4 or IPv6
   * address or prefix per line, `#` and `;` comments allowed. */
  "Document.Blocklist": {
    /** Addresses or prefixes never dropped, whatever the list says. */
    "allow"?: Array<string>;
    /** `secret:<name>`, Basic Auth credentials as `USERNAME=` and
     * `PASSWORD=` lines, for a list that needs them (CrowdSec's). */
    "credentials"?: string | null;
    /** What's dropped: `inbound`, traffic from the WAN whose source is
     * listed; `outbound`, traffic from inside to a listed destination.
     * Default `[inbound]`. */
    "direction"?: Array<Schemas["Document.BlocklistDirection"]>;
    /** How often it is fetched (`24h`, `2h`, `1d`). Default `24h`; at
     * least `15m`. */
    "refresh"?: string | null;
    /** Where to fetch it: `https://` (or `http://`), e.g. a CrowdSec
     * Raw IP List integration's content URL. */
    "url": string;
  };
  "Document.BlocklistDirection": "inbound" | "outbound";
  "Document.Bond": {
    /** Transmit hash policy, e.g. `layer3+4`. */
    "hash_policy"?: string | null;
    /** LACP rate (802.3ad only). */
    "lacp_rate"?: Schemas["Document.LacpRate"] | null;
    /** Member NICs, each a permanent MAC address or udev path. */
    "members": Array<string>;
    /** Link monitoring interval, e.g. `100ms`. */
    "miimon"?: string | null;
    /** Bonding mode. */
    "mode": Schemas["Document.BondMode"];
    /** Preferred member (active-backup only). */
    "primary"?: string | null;
  };
  "Document.BondMode": "802.3ad" | "active-backup";
  "Document.Cake": {
    /** `upload`'s old name, still accepted. A `cake` has one or the other. */
    "bandwidth"?: string | null;
    /** Priority tins by DSCP: `besteffort` (the default, one tin, DSCP
     * ignored), `diffserv3`, `diffserv4` (bulk, best effort, video,
     * voice) or `diffserv8`. */
    "diffserv"?: Schemas["Document.Diffserv"] | null;
    /** The rate downloads are shaped at, a little under what the link
     * delivers without the shaper, in the same units as `upload`.
     * Downloads go through an IFB (`swifb`) with CAKE in its ingress
     * mode. */
    "download"?: string | null;
    /** What shares the link fairly: `flows` (the default), each
     * connection; or `hosts`, each inside host first, then its
     * connections, so one device's many downloads can't starve the rest. */
    "fairness"?: Schemas["Document.Fairness"] | null;
    /** How the link frames each packet, so the shaper counts what the
     * link carries: `ethernet` (the default), `docsis` (cable),
     * `pppoe-ptm` and `bridged-ptm` (VDSL2), `pppoe-vcmux` and
     * `pppoa-llc` (ADSL), or a number of bytes added to each packet. */
    "overhead"?: Schemas["Document.Overhead"] | null;
    /** The rate uploads are shaped at, a little under what the link
     * manages without the shaper: `40mbit`, `900M`, `1gbit` (bits per
     * second, units of 1000). */
    "upload"?: string | null;
  };
  /** A bandwidth cap (#330): the most a device may download and upload, in
   * the units of `cake`'s rates (`25mbit`). At least one of the two. */
  "Document.Cap": {
    /** What it may download: traffic to it, leaving the firewall on its
     * network. */
    "down"?: string | null;
    /** What it may upload: traffic from it, leaving by the WAN. */
    "up"?: string | null;
  };
  "Document.Certificate": {
    "acme"?: Schemas["Document.Acme"] | null;
    "names": Array<string>;
  };
  /** IPv4 address with prefix length, e.g. 192.0.2.1/24 */
  "Document.Cidr": string;
  "Document.Cluster": {
    /** Connection-tracking sizing, identical on both nodes. */
    "conntrack"?: Schemas["Document.ConntrackSizing"] | null;
    /** Stage beside the gateway this replaces: everything runs, but no
     * gateway address is claimed (VRRP instances held in FAULT, or not
     * installed standalone) and DHCP offers nothing. Set false to cut over. */
    "hold"?: boolean;
    /** One node name (standalone) or two (an HA pair). Each is also that
     * node's hostname: up to 31 lowercase letters, digits and '-',
     * starting with a letter and not ending with '-'. */
    "nodes": Array<string>;
    /** Each node's sync-tunnel WireGuard public key, from `sparewall status`. */
    "sync_keys"?: Record<string, string>;
    /** The network with role `sync` that carries the pair's WireGuard tunnel. */
    "sync_network"?: string | null;
    /** UDP port of the sync tunnel. */
    "sync_port"?: number | null;
    /** Post-quantum protection for the sync tunnel (#497): Rosenpass, on
     * each node, agrees a fresh WireGuard preshared key with the peer
     * every two minutes, on UDP `sync_port` + 1 between the nodes' sync
     * addresses, so a recording of the tunnel can't be decrypted later
     * by a quantum computer. On by default; false runs the tunnel on
     * WireGuard's own key exchange alone. */
    "sync_post_quantum"?: boolean | null;
    /** VRRP settings for a pair. */
    "vrrp"?: Schemas["Document.Vrrp"] | null;
  };
  "Document.ConntrackSizing": {
    /** Hash table buckets (`nf_conntrack_buckets`). */
    "buckets"?: number | null;
    /** `nf_conntrack_max`. */
    "max"?: number | null;
    /** Established-TCP timeout in seconds. Default 86400. */
    "tcp_established_timeout"?: number | null;
  };
  /** A device (#365): what identifies it. At least one of its fields. */
  "Document.Device": {
    /** Fixed IPv4 or IPv6 addresses: for a device with no MAC to learn
     * from (behind another router, across a tunnel), or always its own. */
    "addresses"?: Array<string>;
    /** Its bandwidth cap (#330), in place of its network's `device_cap`. */
    "cap"?: Schemas["Document.Cap"] | null;
    /** Its MAC addresses (`aa:bb:cc:dd:ee:01`): the firewall learns the
     * addresses it sends from on an Ethernet inside network. */
    "mac"?: Array<string>;
    /** A DHCP reservation, `<network>/<name>`: its MAC, learned from, and
     * its IPv4 address, as a fixed one. */
    "reservation"?: string | null;
  };
  /** DHCPv4: service-wide settings plus one entry per served network. */
  "Document.Dhcp": {
    /** HA mode for a pair. Default `hot-standby`. */
    "ha"?: Schemas["Document.DhcpHa"] | null;
    /** Default lease time in seconds. */
    "lease_time"?: number | null;
    /** Ping an address before offering it, and skip it if something
     * answers: a host still using it without a lease here (after a
     * restore, or when replacing another DHCP server). Default true; turn
     * it off on networks that filter ICMP echo. */
    "ping_check"?: boolean | null;
    /** Implementation: `kea` (the default). `networkd` is not built yet. */
    "provider"?: string | null;
    [key: string]: unknown;
  };
  "Document.DhcpHa": "hot-standby" | "off";
  "Document.DhcpNetwork": {
    /** Lease time in seconds for this network. */
    "lease_time"?: number | null;
    /** Options; router, DNS and NTP default to the gateway address. */
    "options"?: Schemas["Document.DhcpOptions"] | null;
    /** Ping before offering on this network (default: `dhcp.ping_check`). */
    "ping_check"?: boolean | null;
    /** Address range, `first-last`. */
    "pool": string;
    /** Fixed leases by name. */
    "reservations"?: Record<string, Schemas["Document.Reservation"]>;
  };
  "Document.DhcpOptions": {
    "dns"?: Array<string>;
    "domain"?: string | null;
    "ntp"?: Array<string>;
    "router"?: string | null;
  };
  "Document.Diffserv": "besteffort" | "diffserv3" | "diffserv4" | "diffserv8";
  "Document.Dns": {
    /** Local domain for reservation names. */
    "domain"?: string | null;
    /** Names kept pointing at the site's public address as it changes
     * (#316), by a name of your own: dynamic DNS. Independent of the
     * resolver: `enabled` turns only the resolver on and off. */
    "dynamic"?: Record<string, Schemas["Document.DynamicDns"]>;
    "enabled": boolean;
    /** Blocklists the firewall's resolver applies to the networks that
     * want them (#74), by a name of your own: a blocked name gets
     * NXDOMAIN, with its subdomains. */
    "filters"?: Record<string, Schemas["Document.DnsFilter"]>;
    /** Forward to these servers instead of recursing. */
    "forwarders"?: Array<string>;
    /** Networks whose DNS queries go to the resolver the site chose,
     * whatever server a client asks (#73), by network name: the
     * firewall's own resolver there, or `to`. */
    "intercept"?: Record<string, Schemas["Document.DnsIntercept"]>;
    /** Networks to serve; default every network with DHCP. */
    "networks"?: Array<string>;
    /** Implementation: `unbound` (the default). */
    "provider"?: string | null;
    /** Extra local A records, name to address. */
    "records"?: Record<string, string>;
    /** PEM of a CA that signs a TLS forwarder's certificate, for a private
     * resolver: trusted for every TLS forwarder, besides the system
     * trust store. */
    "tls_ca"?: string | null;
    /** Forward over TLS instead (#356), by a name of your own: each
     * forwarder's certificate is verified against its `name`, and there
     * is no fallback to plain DNS. In place of `forwarders`. */
    "tls_forwarders"?: Record<string, Schemas["Document.DnsTlsForwarder"]>;
  };
  /** A DNS filter (`dns.filters.<name>`). */
  "Document.DnsFilter": {
    /** Names never blocked, with their subdomains, whatever the lists say. */
    "allow"?: Array<string>;
    /** Names blocked whatever the lists say. */
    "block"?: Array<string>;
    /** Blocklists to fetch, by URL: hosts files, one name per line, or
     * adblock-style `||name^` lines. Fetched again every `refresh`; the
     * last good copy is kept. */
    "lists"?: Array<string>;
    /** Networks whose queries it filters. The firewall's resolver must
     * serve them. */
    "networks": Array<string>;
    /** How often the lists are fetched (`24h`, `6h`, `1d`). Default `24h`;
     * at least `1h`. */
    "refresh"?: string | null;
  };
  /** How a network's DNS queries are intercepted (`dns.intercept.<network>`). */
  "Document.DnsIntercept": {
    /** Refuse DNS over TLS (TCP 853) from the network, so clients fall back
     * to plain DNS. Default true. DNS over HTTPS can't be told apart by
     * its port. */
    "block_dot"?: boolean | null;
    /** Send them to this resolver instead of the firewall's own, e.g. a
     * Pi-hole. Queries over IPv6 are then refused, so clients ask over
     * IPv4. */
    "to"?: string | null;
  };
  /** A resolver forwarded to over TLS (`dns.tls_forwarders.<name>`, #356). */
  "Document.DnsTlsForwarder": {
    /** Its addresses, e.g. `9.9.9.9` and `149.112.112.112`. */
    "addresses": Array<string>;
    /** The name its certificate is verified against, e.g.
     * `dns.quad9.net`. */
    "name": string;
    /** Its DNS-over-TLS port (default 853). */
    "port"?: number | null;
  };
  /** Dynamic DNS (`dns.dynamic.<name>`): names a provider keeps at the
   * WAN's address. In a pair, only the master sends updates. */
  "Document.DynamicDns": {
    /** `secret:<name>`, the provider's credentials as `KEY=value` lines:
     * `DYNDNS2_USERNAME` and `DYNDNS2_PASSWORD`; `CF_DNS_API_TOKEN`
     * (lego's name, so one secret can serve both); `DUCKDNS_TOKEN`
     * (lego's too). */
    "credentials": string;
    /** Ask this service for the public IPv4 address instead of taking the
     * WAN's, for a WAN behind carrier-grade NAT or another router: a URL
     * that answers with the address alone, e.g. `https://api.ipify.org`. */
    "discover"?: string | null;
    /** Keep the names' AAAA records at the WAN's global IPv6 address too. */
    "ipv6"?: boolean;
    /** The names to keep current, e.g. `vpn.example.org`. */
    "names": Array<string>;
    /** The WAN network whose address the names get (default: the only
     * WAN). */
    "network"?: string | null;
    /** Provider settings. `server`: the update URL for `dyndns2`
     * (required, e.g. `https://dynupdate.no-ip.com/nic/update`), or a
     * compatible service's API for the others. `zone`: the Cloudflare
     * zone (default: found from the names). */
    "options"?: Record<string, string>;
    /** `dyndns2` (Dyn, No-IP and the many services that speak its
     * protocol), `cloudflare` or `duckdns`. */
    "provider": string;
  };
  "Document.DynamicKind": "address" | "prefix";
  "Document.DynamicSource": {
    /** The network whose addresses fill the set. */
    "network": string;
    /** `address` for the node's own address, `prefix` for the subnet. */
    "source"?: Schemas["Document.DynamicKind"];
  };
  "Document.Eab": {
    "hmac": string;
    "kid": string;
  };
  "Document.Fairness": "flows" | "hosts";
  /** An inbound port forward. */
  "Document.Forward": {
    /** Port(s) on the firewall. */
    "dport": Schemas["Document.Match"];
    /** Original destination; default any address of the arriving zone. */
    "dst"?: Schemas["Document.Match"] | null;
    /** Zone the connections arrive from. Default `wan`. */
    "from"?: string | null;
    /** Inside zones whose clients may also use the forward by its outside
     * address (NAT reflection), e.g. `[users]`. Needs `dst`. Clients on
     * the server's own network are also source-NATed to the firewall's
     * address there, so that replies come back through it. */
    "hairpin"?: Array<string>;
    /** Log forwarded connections. */
    "log"?: boolean;
    /** `tcp` or `udp`. */
    "proto": string;
    /** Allowed sources. */
    "src"?: Schemas["Document.Match"] | null;
    /** Internal address to forward to. */
    "to": string;
    /** Internal port; default unchanged. */
    "to_port"?: number | null;
  };
  "Document.Ipv6Mode": "dhcpv6" | "ra" | "static" | "delegated";
  "Document.LacpRate": "slow" | "fast";
  "Document.Logging": {
    /** Record connection start/end with NAT mappings. */
    "connections"?: boolean;
    /** nflog group used for rule logging. Default 0. */
    "group"?: number | null;
    "remote"?: Schemas["Document.RemoteLog"] | null;
  };
  "Document.Management": {
    /** Always accept SSH and HTTPS from the management network to `self`.
     * Only an `admin` may turn this off. */
    "anti_lockout"?: boolean;
    /** Limit each service to this node's static addresses on the named
     * networks, plus loopback. Each list must include `management.network`.
     * Omitting a list keeps that service's default listeners. */
    "listen"?: Schemas["Document.ManagementListen"];
    /** The network with role `management`. */
    "network": string;
    /** Who on the management network reaches SSH and HTTPS through the
     * anti-lockout rule: addresses, prefixes, ranges or `@objects`, of
     * either family. Each family is admitted from the sources it names,
     * IPv6 where the management network has it (schema revision 6). Unset,
     * every host there does. Worth setting when the management network is
     * also an ordinary one, such as a two-NIC box's LAN (#177). */
    "sources"?: Schemas["Document.Match"] | null;
    /** SSH to the node. */
    "ssh"?: Schemas["Document.ManagementSsh"];
    /** Serve the web UI and the HTTP API (`sparewall-httpd`) on the HTTPS
     * port, next to the health endpoints. Off by default; reached only
     * where HTTPS is, the management network. */
    "web"?: boolean;
  };
  "Document.ManagementListen": {
    /** Networks on which to listen for HTTPS, including health endpoints. */
    "https"?: Array<string> | null;
    /** Networks on which to listen for SSH. */
    "ssh"?: Array<string> | null;
  };
  "Document.ManagementSsh": {
    /** Also accept the `admin` password (`sparewall passwd`) over SSH, not
     * only keys. Off by default: the password is the console's
     * break-glass path. */
    "password"?: boolean;
  };
  /** A match value: a scalar, a list, or an `@object` reference. An IPv6
   * address in one needs schema revision 5 (`x-since-ipv6`): earlier
   * releases read only IPv4 there. */
  "Document.Match": number | string | Array<Schemas["Document.MatchItem"]>;
  "Document.MatchItem": number | string;
  "Document.Metrics": {
    /** `external`: `/metrics` answers the management network without a
     * token, for an external Prometheus. `local`: each node also keeps
     * its own history in a local Prometheus, which the API queries
     * (`org.sparewall.Metrics`); `/metrics` needs a token, as it does
     * without a `metrics` section. `off`: not served. */
    "mode": Schemas["Document.MetricsMode"];
    /** With `mode: local`, how long history is kept, in Prometheus's units
     * (`15d`, `12h`, `1y`). Default `15d`. */
    "retention"?: string | null;
    /** With `mode: local`, the most history may take on disk (`512MB`,
     * `2GB`): past it, the oldest goes first, whatever `retention` says.
     * Default `1GB`. */
    "retention_size"?: string | null;
  };
  "Document.MetricsMode": "external" | "local" | "off";
  "Document.Nat": Schemas["Document.NatMode"] | {
    "snat": string;
  };
  "Document.NatMode": "masquerade";
  /** One layer-2 segment. */
  "Document.Network": {
    /** Each node's own address on this network, in CIDR form. */
    "addresses"?: Record<string, Schemas["Document.Cidr"]>;
    /** WAN shaping with CAKE (#329), e.g. `{ upload: 40mbit, overhead: docsis }`. */
    "cake"?: Schemas["Document.Cake"] | null;
    /** A bandwidth cap for each device on this inside network, each its
     * own (#330): every address in its DHCP pool and reservations, and
     * the IPv6 addresses of the host holding one. A device's own `cap`
     * takes its place. */
    "device_cap"?: Schemas["Document.Cap"] | null;
    /** Obtain this node's address by DHCP (WAN or management only). */
    "dhcp_client"?: boolean;
    /** Upstream DNS servers learned statically on this network. */
    "dns"?: Array<string>;
    /** More addresses that move with the gateway address (in its VRRP
     * instance in a pair; static standalone), for forwards and SNAT, e.g.
     * a mail server's public address. In the gateway address's subnet. */
    "extra_vips"?: Array<Schemas["Document.Cidr"]>;
    /** Upstream gateway (default route) for a static WAN or a management
     * network with its own upstream. */
    "gateway"?: string | null;
    /** IPv6 on this network (#211). Unset, the network has link-local
     * IPv6 addresses only, and routes none. Not on the sync network
     * (`x-except-roles`, for editors). */
    "ipv6"?: Schemas["Document.NetworkIpv6"] | null;
    /** Emit and receive LLDP on this network. Default true on untagged ports. */
    "lldp"?: boolean | null;
    /** MTU of this network's interface. */
    "mtu"?: number | null;
    /** The port role this network rides on. */
    "port": string;
    /** What the network is for. Default `service`. */
    "role"?: Schemas["Document.NetworkRole"];
    /** The gateway address clients use. Moved by VRRP in a pair, a plain
     * static address on a standalone node. */
    "vip"?: Schemas["Document.Cidr"] | null;
    /** 802.1Q VLAN ID; omit for the untagged network of a port. */
    "vlan"?: number | null;
    /** On a pair's WAN with private node addresses and a static block:
     * carry the gateway addresses and the public route behind the VRRP
     * virtual MAC (`00:00:5e:00:01:<vrid>`), so a handover changes no MAC
     * the upstream sees (the default). `false` puts them on the nodes'
     * own MACs, for an upstream that limits the MACs it learns on a port.
     * Not `cluster.vrrp.use_vmac`, keepalived's own virtual MAC for the
     * other networks' instances. */
    "vmac"?: boolean;
    /** VRRP virtual router ID (1-255), unique across the deployment. */
    "vrid"?: number | null;
  };
  /** How a network gets its IPv6 addresses. Which fields apply depends on
   * `mode` and on the network's role: each field's `x-modes` lists the
   * modes it applies to, and `x-role` the networks: `wan`, or `inside`
   * (neither a WAN nor the sync network), for editors (the web UI shows a
   * field only where it applies). */
  "Document.NetworkIpv6": {
    /** `static` on a standalone node's WAN: its own address, in `prefix`. */
    "addresses"?: Record<string, string>;
    /** On an inside network: the resolvers its router advertisements
     * name (RDNSS), in place of the node, whatever DHCPv4 hands out; an
     * empty list names none. Unset, they name the node where DHCPv4
     * does, and none otherwise. */
    "dns"?: Array<string> | null;
    /** `static` on a WAN: the upstream router, in `prefix` or link-local
     * (`fe80::1`). */
    "gateway"?: string | null;
    /** On a WAN: `dhcpv6` (an address by DHCPv6 or SLAAC, as the
     * upstream's router advertisements say, and a delegated prefix for
     * the inside networks), `ra` (an address by SLAAC only, no delegated
     * prefix) or `static`. On another network: `delegated` (a /64 of the
     * WAN's delegated prefix) or `static`. */
    "mode": Schemas["Document.Ipv6Mode"];
    /** `static`: the network's prefix. A /64 on an inside network; on a
     * WAN, the upstream link's prefix. */
    "prefix"?: Schemas["Document.Prefix6"] | null;
    /** `dhcpv6`: the length of the prefix to ask the ISP to delegate, 48
     * to 64. Default 56. The ISP may delegate another. */
    "prefix_length"?: number | null;
    /** `delegated`: which /64 of the delegated prefix this network takes,
     * counting from 0 (a /56 has 256). Unique among the networks. */
    "subnet_id"?: number | null;
    /** `static` on a pair's WAN: the address the ISP routes the site to,
     * which moves with the gateway (the nodes have no IPv6 address of
     * their own there). */
    "vip"?: string | null;
  };
  "Document.NetworkRole": "service" | "wan" | "management" | "sync";
  "Document.Ntp": {
    /** Network Time Security (RFC 8915) with every server in `servers`
     * (#357): authenticated time, each server's certificate verified
     * against its name. */
    "nts"?: boolean;
    /** PEM of a CA that signs an NTS server's certificate, for a private
     * server: trusted besides the system trust store. */
    "nts_ca"?: string | null;
    /** Networks to serve time on. */
    "serve"?: Array<string>;
    /** Upstream servers or pools, by host name or address (a name with
     * `pool` in it is used as a pool). */
    "servers"?: Array<string>;
  };
  /** A named set: static elements, or a dynamic set filled by networkd. */
  "Document.Object": {
    /** Fill from a network's addresses instead (`ipv4` and `ipv6`): the
     * node's own, or the network's prefix. */
    "dynamic"?: Schemas["Document.DynamicSource"] | null;
    /** Static elements: addresses, prefixes or ranges for `ipv4` and
     * `ipv6`, ports or ranges for `port`. */
    "elements"?: Array<Schemas["Document.MatchItem"]>;
    /** Fill this set from DNS instead of static elements or a network.
     * IPv4 objects use A records, IPv6 objects use AAAA records. */
    "resolved"?: Schemas["Document.Resolved"] | null;
    /** `ipv6`: hosts in a network's IPv6 prefix, by the network and their
     * suffix, the address's last 64 bits (`users: ["::20"]`). They follow
     * the prefix, so a rule for a host survives the ISP renumbering a
     * delegated one (schema revision 6). Each host configures its own
     * address, with that suffix. */
    "suffixes"?: Record<string, Array<string>>;
    /** Element type. */
    "type": Schemas["Document.ObjectKind"];
  };
  "Document.ObjectKind": "ipv4" | "ipv6" | "port";
  "Document.Offload": {
    "gro"?: boolean | null;
    "gso"?: boolean | null;
    "rx_checksum"?: boolean | null;
    "tso"?: boolean | null;
    "tx_checksum"?: boolean | null;
  };
  /** A link's framing, for CAKE (#329). */
  "Document.Overhead": Schemas["Document.OverheadPreset"] | number;
  "Document.OverheadPreset": "ethernet" | "docsis" | "pppoe-ptm" | "bridged-ptm" | "pppoe-vcmux" | "pppoa-llc";
  /** Policy for traffic from one zone to another. */
  "Document.Policy": {
    /** What happens to traffic no rule matched. */
    "action": Schemas["Document.Action"];
    /** Log traffic that reaches the default action. */
    "log"?: boolean;
    /** Source NAT applied to this zone pair. */
    "nat"?: Schemas["Document.Nat"] | null;
    /** Named rules, evaluated by ascending `order`. */
    "rules"?: Record<string, Schemas["Document.Rule"]>;
  };
  /** What a port role is bound to on one node. */
  "Document.Port": {
    /** A bond of several NICs. */
    "bond"?: Schemas["Document.Bond"] | null;
    /** MTU of the port (VLAN networks may set their own, no larger). */
    "mtu"?: number | null;
    /** One NIC, matched by permanent MAC address (`52:54:00:aa:00:01`) or by
     * udev path (`pci-0000:01:00.0`). */
    "nic"?: string | null;
    /** NIC offload overrides for misbehaving drivers. */
    "offload"?: Schemas["Document.Offload"] | null;
  };
  /** IPv6 prefix, e.g. 2001:db8:0:1::/64 */
  "Document.Prefix6": string;
  /** A connection's priority class (#329): CAKE's diffserv4 tins. */
  "Document.Priority": "voice" | "video" | "best-effort" | "bulk";
  "Document.RawAt": {
    /** Zone pair, `"from->to"`. */
    "pair": string;
    "position": Schemas["Document.RawPosition"];
  } | {
    "hook": Schemas["Document.RawHook"];
  };
  /** A raw nft statement placed at a hook point. */
  "Document.RawEntry": {
    /** Where the statement goes. */
    "at": Schemas["Document.RawAt"];
    /** The nft statement, without a trailing comment. */
    "nft": string;
    /** Position among raw entries at the same point. */
    "order": number;
  };
  "Document.RawHook": "prerouting-raw" | "forward" | "input" | "postrouting";
  "Document.RawPosition": "before" | "after";
  "Document.RemoteLog": {
    /** syslog only: PEM of the CA that signs the collector's certificate,
     * for a private CA (default: the system trust store). */
    "ca"?: string | null;
    /** syslog only, with `tls`: this node's client certificate for a
     * collector that requires one (RELP over TLS always does), as a
     * secret reference, `secret:<name>`: the private key and the
     * certificate (with any intermediates), PEM, in one secret. */
    "certificate"?: string | null;
    /** For journal-upload, a URL or `host:port`. For syslog, `host` or
     * `host:port`; the port defaults to 514 (`udp`, `tcp`), 6514 (`tcp`
     * with `tls`) or 2514 (`relp`). */
    "destination": string;
    /** syslog only: `udp` (the default; messages can be lost), `tcp`, or
     * `relp` (acknowledged delivery). */
    "protocol"?: string | null;
    /** `journal-upload` (the default): systemd-journal-upload to a
     * systemd-journal-remote collector. `syslog`: rsyslog, to a syslog
     * collector (RFC 5424), over `protocol`. */
    "provider"?: string | null;
    /** Encrypt, and check the collector's certificate: its name must be
     * the destination's host. syslog: with `tcp` or `relp`. */
    "tls"?: boolean;
  };
  "Document.Reservation": {
    "address": string;
    /** Hostname to hand out (and publish in local DNS). */
    "hostname"?: string | null;
    "mac": string;
  };
  /** Host names resolved periodically by each node. */
  "Document.Resolved": {
    /** Exact host names, such as `cdn.example.org`. Wildcards are not supported. */
    "names": Array<string>;
    /** How often to look up the names (default `1h`, minimum `5m`).
     * Addresses do not expire between refreshes. */
    "refresh"?: string | null;
  };
  /** restic's keep rules (`restic forget --keep-*`): a snapshot is kept if
   * any rule keeps it. */
  "Document.Retention": {
    /** … days (`--keep-daily`). */
    "daily"?: number | null;
    /** `false` keeps every snapshot: prune elsewhere. */
    "enabled"?: boolean;
    /** The newest snapshot of each of the last N hours (`--keep-hourly`). */
    "hourly"?: number | null;
    /** The newest N snapshots (`--keep-last`). */
    "last"?: number | null;
    /** … months (`--keep-monthly`). */
    "monthly"?: number | null;
    /** … weeks (`--keep-weekly`). */
    "weekly"?: number | null;
    /** … years (`--keep-yearly`). */
    "yearly"?: number | null;
  };
  "Document.Rule": {
    /** What to do with matching packets. */
    "action": Schemas["Document.Action"];
    /** Free-form note, not rendered. */
    "comment"?: string | null;
    /** Destination port(s): a number, `low-high`, a list, or `@object`. */
    "dport"?: Schemas["Document.Match"] | null;
    /** Destination, as for `src`. */
    "dst"?: Schemas["Document.Match"] | null;
    /** ICMP type names, e.g. `echo-request` (proto `icmp` or `icmpv6`). */
    "icmp_type"?: Array<string>;
    /** Rate limit, e.g. `10/second` or `100/minute burst 20`. */
    "limit"?: string | null;
    /** Log matching packets. */
    "log"?: boolean;
    /** Position within the zone pair; leave gaps (100, 200, ...). */
    "order": number;
    /** The priority of the connections this rule accepts (#329): `voice`,
     * `video`, `best-effort` or `bulk`, CAKE's diffserv4 tins. Their
     * packets carry its DSCP on the WAN, both ways, so the WAN's CAKE
     * (`diffserv: diffserv4`) queues them in that tin. Forwarded
     * traffic only. */
    "priority"?: Schemas["Document.Priority"] | null;
    /** `tcp`, `udp`, `icmp`, `icmpv6` or another protocol name nft knows.
     * `icmp` is IPv4's and `icmpv6` IPv6's, so either limits the rule to
     * its family. */
    "proto"?: string | null;
    /** A schedule's name (#331): the rule applies only while the schedule
     * is on. One that drops or rejects also ends the connections it
     * would have caught that are already open when the schedule starts.
     * Forwarded traffic only. */
    "schedule"?: string | null;
    /** Source port(s): a number, `low-high`, a list, or `@object`. */
    "sport"?: Schemas["Document.Match"] | null;
    /** Source: an address, a prefix, a range, a list of them, or
     * `@object`, of either family. The rule applies to the families its
     * addresses (and `proto`) allow: with only IPv4 ones, to IPv4 only. */
    "src"?: Schemas["Document.Match"] | null;
  };
  /** One span of a schedule (#331): from `from` to `to`, local time, on
   * each of `days`. A `to` at or before `from` ends the next day. */
  "Document.Span": {
    /** The days it starts on. */
    "days": Array<Schemas["Document.Weekday"]>;
    /** When it starts, `HH:MM` (24-hour). */
    "from": string;
    /** When it ends, `HH:MM`: at or before `from`, the next day. */
    "to": string;
  };
  "Document.Tls": {
    "certificates"?: Record<string, Schemas["Document.Certificate"]>;
  };
  "Document.UpdateMode": "manual" | "windowed";
  "Document.Updates": {
    /** `stable` or `testing`. */
    "channel"?: string | null;
    /** Check the channel for a newer image every few hours, and log when
     * one appears (on by default). `false` keeps the node from contacting
     * the registry on its own, for an air-gapped site; `sparewall upgrade
     * --check` still asks when run. */
    "check"?: boolean;
    /** `manual` (the default): upgrades run when asked for, with
     * `sparewall upgrade`. `windowed`: the pair's master (or a standalone
     * node) upgrades by itself when `window` opens and the channel offers
     * a newer image, through the same health-gated sequence (#84). */
    "mode"?: Schemas["Document.UpdateMode"] | null;
    /** When a scheduled upgrade may start: a systemd calendar expression
     * (`Sun *-*-* 03:00`), in the node's time zone (UTC unless set).
     * Required with `mode: windowed`. */
    "window"?: string | null;
    /** How many minutes after the window opens an upgrade may still start
     * (default 60). */
    "window_minutes"?: number | null;
  };
  "Document.Vpn": {
    /** Tunnel addresses of the firewall. */
    "addresses": Array<Schemas["Document.Cidr"]>;
    /** Networks routed through the tunnel in client configs; default all. */
    "client_allowed_ips"?: Array<string>;
    /** DNS servers pushed in client configs. */
    "dns"?: Array<string>;
    /** Public name or address clients connect to. */
    "endpoint": string;
    /** More UDP ports clients may use from networks that block the listen
     * port, e.g. `[53, 443]`: redirected to it on the WAN gateway address. */
    "extra_ports"?: Array<number>;
    "listen_port": number;
    "peers"?: Record<string, Schemas["Document.VpnPeer"]>;
    /** The zone the tunnel interface belongs to. */
    "zone": string;
  };
  "Document.VpnClient": {
    /** The tunnel addresses the service assigned. */
    "addresses": Array<Schemas["Document.Cidr"]>;
    /** DNS servers DHCP hands to the routed networks, unless a network
     * sets its own (`dhcp.<network>.options.dns`): usually the service's
     * resolvers, which are reached through the tunnel. */
    "dns"?: Array<string>;
    "peer": Schemas["Document.VpnClientPeer"];
    /** This node's private key, as the service issued it: a cluster
     * secret, `secret:<name>` (in a pair both nodes are the same client). */
    "private_key": string;
    /** What leaves through the tunnel. */
    "route": Schemas["Document.VpnClientRoute"];
    /** The zone the tunnel interface belongs to: policies from the routed
     * networks' zones to it let their traffic through. */
    "zone": string;
  };
  "Document.VpnClientPeer": {
    /** `host:port`, an address or a DNS name. */
    "endpoint": string;
    /** Seconds between keepalives (default 25): they keep the service's
     * NAT mapping open, and let health tell a dead tunnel. */
    "keepalive"?: number | null;
    /** A preshared key, if the service issued one: `secret:<name>`. */
    "preshared_key"?: string | null;
    "public_key": string;
  };
  "Document.VpnClientRoute": {
    /** While the tunnel is down, drop these networks' traffic to the WAN
     * rather than let it leave there (default true). */
    "kill_switch"?: boolean;
    /** The networks whose traffic to anywhere but this node's own
     * networks leaves through the tunnel. The node's own traffic, and
     * every other network's, keeps the WAN. */
    "networks": Array<string>;
  };
  "Document.VpnPeer": {
    /** The peer's tunnel address, and for a site-to-site peer the networks
     * behind it, which are routed through the tunnel. */
    "addresses": Array<Schemas["Document.Cidr"]>;
    /** `host:port`, an address or a DNS name: a site-to-site peer, which
     * this node connects to as well as accepting it. A name is resolved
     * again while the peer does not answer. */
    "endpoint"?: string | null;
    /** Seconds between keepalives to the peer (WireGuard's
     * `PersistentKeepalive`): it keeps a NAT mapping open, and keeps a
     * site-to-site tunnel up, so that after a failover the new master
     * starts it again within this time. */
    "keepalive"?: number | null;
    /** WireGuard preshared key, a cluster secret: `secret:<name>`. The
     * client must be configured with the same key (`wg genpsk`). */
    "preshared_key"?: string | null;
    "public_key": string;
  };
  "Document.Vrrp": {
    /** Advertisement interval in centiseconds (VRRPv3). Default 100 (1 s). */
    "advert_interval_cs"?: number | null;
    /** Fail back by itself: the node with the higher priority takes the
     * gateway addresses back once it has been up and eligible for this
     * many seconds (1-1000). Unset (the default), the pair never
     * preempts, so it cannot bounce while that node flaps; move the
     * addresses with `sparewall failover` instead. The delay is then the
     * only protection against flapping. */
    "preempt_delay_s"?: number | null;
    /** VRRP priority per node; give the larger node the higher value. */
    "priority"?: Record<string, number>;
    /** Send adverts unicast to the peer instead of multicast. */
    "unicast"?: boolean | null;
    /** Use VRRP virtual MAC addresses. */
    "use_vmac"?: boolean | null;
  };
  "Document.Weekday": "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun";
  "Document.Zone": {
    /** Member networks. */
    "networks"?: Array<string>;
  };
  /** A Varlink error: its name and parameters, and a message in words. The HTTP status follows the error (422 ValidationFailed, 409 Conflict, NotPending and ConfirmTimeout, 401 PermissionDenied without credentials and 403 with them, 404 NotFound, MethodNotFound and InterfaceNotFound, 503 PeerUnreachable and ServiceUnavailable, 400 NotSupported, InvalidParameter and malformed calls, 500 the rest; the gateway's own: 502 Unavailable, 404 NotFound, 405 MethodNotAllowed, 413 TooLarge). */
  "Error": {
    "error": "org.sparewall.Firewall.ApplyFailed";
    "message"?: string;
    "parameters": {
      "message": string;
    };
  } | {
    "error": "org.sparewall.Firewall.ConfirmTimeout";
    "message"?: string;
    "parameters": {
      "rolled_back_to": number;
    };
  } | {
    "error": "org.sparewall.Firewall.Conflict";
    "message"?: string;
    "parameters": {
      "current": number;
    };
  } | {
    "error": "org.sparewall.Firewall.NotFound";
    "message"?: string;
    "parameters": {
      "id": number;
    };
  } | {
    "error": "org.sparewall.Firewall.NotPending";
    "message"?: string;
    "parameters": {
      "id": number;
    };
  } | {
    "error": "org.sparewall.Firewall.NotSupported";
    "message"?: string;
    "parameters": {
      "message": string;
    };
  } | {
    "error": "org.sparewall.Firewall.PeerUnreachable";
    "message"?: string;
    "parameters": {
      "peer": string;
    };
  } | {
    "error": "org.sparewall.Firewall.PermissionDenied";
    "message"?: string;
    /** `role` is `none` on a connection not bound to a token. */
    "parameters": {
      "reason"?: string | null;
      "role": string;
    };
  } | {
    "error": "org.sparewall.Firewall.ServiceUnavailable";
    "message"?: string;
    /** A service the call needs is not answering (the local Prometheus, for `org.sparewall.Metrics`). */
    "parameters": {
      "message": string;
      "service": string;
    };
  } | {
    "error": "org.sparewall.Firewall.ValidationFailed";
    "message"?: string;
    "parameters": {
      /** Each problem as one line, `path: message`. */
      "errors": Array<string>;
      /** The same problems, each with its place in the document (#305). Absent from nodes older than 0.8.0. */
      "issues"?: Array<{
        "message": string;
        /** The place as the validator names it: names joined by `.`, and `[n]` for a list index, e.g. `networks.lan.dhcp.ranges[0]`. A name that would not read back as itself (holding a `.`, `[`, `]`, a quote or a `\`, with whitespace at either end, or empty) is quoted with `'`, a `'` or `\` inside escaped with `\`; policy keys always are: `policy.'users->wan'.rules.'allow.web'`. Null for a problem with no place in the document. */
        "path"?: string | null;
        /** The same place as an RFC 6901 JSON Pointer, e.g. `/networks/lan/dhcp/ranges/0`, for marking the field. It may name a field the document leaves out (a required one). Null when `path` is. */
        "pointer"?: string | null;
      }> | null;
    };
  } | {
    "error": "org.sparewall.Httpd.MethodNotAllowed";
    "message"?: string;
    /** Calls are POST; files are GET. */
    "parameters": Record<string, unknown>;
  } | {
    "error": "org.sparewall.Httpd.NotFound";
    "message"?: string;
    /** No call or file has this path. */
    "parameters": Record<string, unknown>;
  } | {
    "error": "org.sparewall.Httpd.TooLarge";
    "message"?: string;
    /** The request body is over the gateway's limit. */
    "parameters": Record<string, unknown>;
  } | {
    "error": "org.sparewall.Httpd.Unavailable";
    "message"?: string;
    /** The coordinator did not answer the gateway. */
    "parameters": Record<string, unknown>;
  } | {
    "error": "org.varlink.service.ExpectedMore";
    "message"?: string;
    /** Method is expected to be called with 'more' set to true, but wasn't. */
    "parameters": Record<string, never>;
  } | {
    "error": "org.varlink.service.ExpectedUpgrade";
    "message"?: string;
    /** Method is expected to be called with 'upgrade' set to true, but wasn't. */
    "parameters": Record<string, never>;
  } | {
    "error": "org.varlink.service.InterfaceNotFound";
    "message"?: string;
    /** The requested interface was not found. */
    "parameters": {
      /** The interface that was not found. */
      "interface": string;
    };
  } | {
    "error": "org.varlink.service.InvalidParameter";
    "message"?: string;
    /** One of the passed parameters is invalid. */
    "parameters": {
      /** The parameter that is invalid. */
      "parameter": string;
    };
  } | {
    "error": "org.varlink.service.MethodNotFound";
    "message"?: string;
    /** The requested method was not found. */
    "parameters": {
      /** The method that was not found. */
      "method": string;
    };
  } | {
    "error": "org.varlink.service.MethodNotImplemented";
    "message"?: string;
    /** The interface defines the requested method, but the service does not implement it. */
    "parameters": {
      /** The method that is not implemented. */
      "method": string;
    };
  } | {
    "error": "org.varlink.service.PermissionDenied";
    "message"?: string;
    /** Client is denied access. */
    "parameters": Record<string, never>;
  };
  "org.sparewall.Auth.TokenInfo": {
    "created": string;
    /** Unix time it expires, if ever. */
    "expires"?: number | null;
    "last_used"?: string | null;
    "name": string;
    /** `monitor`, `viewer`, `operator` or `admin`. */
    "role": string;
  };
  /** A named user (design: "Browser authentication"). */
  "org.sparewall.Auth.UserInfo": {
    /** No password: the user cannot log in. */
    "locked": boolean;
    "name": string;
    "role": string;
    "updated": string;
  };
  /** A device of the document (#365), with the addresses the firewall matches it by now. */
  "org.sparewall.Diagnostics.DeviceState": {
    /** Its `cap`'s download rate (#330), bits per second. */
    "cap_down"?: number | null;
    /** Its `cap`'s upload rate, bits per second. */
    "cap_up"?: number | null;
    /** A set of it couldn't be read (not loaded yet, or nft failed): what it learned is then unknown, not empty. */
    "error"?: string | null;
    /** Its fixed addresses, and its reservation's. */
    "fixed": Array<string>;
    /** A set of it is full: addresses it sends from beyond the limit aren't learned, and its rules don't match them. */
    "full": boolean;
    /** The addresses learned from its packets, each for an hour after the last. */
    "learned": Array<string>;
    /** Lower case: its own and its reservation's. */
    "macs": Array<string>;
    "name": string;
    /** What its capped downloads carried over the last ten seconds or so, bits per second: unknown until a second look at a new tree. */
    "rate_down"?: number | null;
    /** What its capped uploads carried, as `rate_down`. */
    "rate_up"?: number | null;
  };
  /** Something the node sees on an inside network (#365), by its MAC, to name as a device: from DHCP leases, reservations and the neighbour table. */
  "org.sparewall.Diagnostics.DiscoveredDevice": {
    /** The device that already names this MAC, if one does. */
    "device"?: string | null;
    /** The name it gave in its DHCP request, or its reservation's. */
    "hostname"?: string | null;
    "ipv4": Array<string>;
    /** Global addresses only: link-local ones say nothing. */
    "ipv6": Array<string>;
    /** Lower case. */
    "mac": string;
    /** The network it was seen on. */
    "network"?: string | null;
    /** Its DHCP reservation, `<network>/<name>`. */
    "reservation"?: string | null;
    /** Where it was seen: `lease`, `reservation`, `neighbour`. */
    "sources": Array<string>;
  };
  /** One journal entry of Sparewall's own units. */
  "org.sparewall.Diagnostics.LogEntry": {
    /** The entry's other fields, such as an upgrade's `F_STEP` and `F_DETAIL` or a rule hit's `F_RULE`; not the journal's own (`_PID`, `__CURSOR` and the like). */
    "fields": Record<string, string>;
    /** The program that logged it (`SYSLOG_IDENTIFIER`). */
    "identifier"?: string | null;
    "message": string;
    /** syslog priority: 0 (emerg) to 7 (debug). */
    "priority": number;
    /** When it was logged (RFC 3339, in microseconds). */
    "time": string;
    /** The unit it came from (`sparewalld.service`), or `selinux` for a denial of the coordinator's domain. */
    "unit": string;
    /** Microseconds since the Unix epoch. */
    "usec": number;
  };
  /** An entry of the neighbour table (ARP, NDP). */
  "org.sparewall.Diagnostics.Neighbour": {
    "address": string;
    /** `4` or `6`. */
    "family": string;
    "iface": string;
    "mac"?: string | null;
    /** The network the interface carries, if the document has it. */
    "network"?: string | null;
    /** It says it is a router (IPv6). */
    "router": boolean;
    /** `REACHABLE`, `STALE`, `DELAY`, `PROBE`, `FAILED`, `INCOMPLETE`, `PERMANENT`, `NOARP`. */
    "state": Array<string>;
  };
  /** A route, from any table but the local one. */
  "org.sparewall.Diagnostics.Route": {
    /** A prefix, or `default`. */
    "destination": string;
    /** Seconds left, for one that expires. */
    "expires"?: number | null;
    /** `4` or `6`. */
    "family": string;
    /** `linkdown`, `onlink`… */
    "flags": Array<string>;
    "gateway"?: string | null;
    "iface"?: string | null;
    /** `unicast`, `unreachable`, `blackhole`… */
    "kind": string;
    "metric"?: number | null;
    /** The network the interface carries, if the document has it. */
    "network"?: string | null;
    /** Who added it: `kernel`, `dhcp`, `ra`, `static`, `keepalived`… */
    "protocol"?: string | null;
    /** The source address it prefers. */
    "source"?: string | null;
    /** `main`, or another table's number. */
    "table": string;
  };
  /** A hit of a rule, policy default or forward with `log: true`. */
  "org.sparewall.Diagnostics.RuleHit": {
    "dport"?: number | null;
    "dst"?: string | null;
    /** The interfaces it came in on and was going out of. */
    "in_iface"?: string | null;
    "out_iface"?: string | null;
    /** One line: `tcp 192.0.2.7:51234 -> 10.0.0.2:443 in=wan0 out=lan0`. */
    "packet": string;
    /** `tcp`, `udp`, `icmp`, or the protocol's number. */
    "proto"?: string | null;
    /** `users->self:ssh`, `guests->users:default` or `forward:web`. */
    "rule": string;
    "sport"?: number | null;
    "src"?: string | null;
    /** When it was logged (RFC 3339, in microseconds). */
    "time": string;
    "usec": number;
  };
  /** One configuration generation. */
  "org.sparewall.Firewall.Generation": {
    /** When it was created (RFC 3339). */
    "applied": string;
    "author": string;
    "base"?: number | null;
    /** False while it waits for `Confirm`. */
    "confirmed": boolean;
    /** SHA-256 of the canonical document (empty for bootstrap). */
    "hash": string;
    "id": number;
    "schema": number;
    /** One line per changed path. */
    "summary": Array<string>;
  };
  "org.sparewall.Firewall.HealthCheck": {
    "level": string;
    "message": string;
    "name": string;
  };
  "org.sparewall.Secrets.SecretInfo": {
    /** `node` or `cluster`. */
    "class": string;
    "name": string;
    "updated": string;
    "version": number;
  };
}

/** An error reply: its name, its parameters and a message in words. */
export type ApiError = Schemas['Error'];

/** Each call: its parameters, its reply, the role it needs, and whether it streams. */
export interface Calls {
  /** Bind this connection to a token (an API token or a session's): later calls act with its role. Needed first on the restricted socket. */
  "org.sparewall.Auth.Bind": {
    parameters: {
      "token": string;
    };
    reply: {
      /** The token's name. */
      "name": string;
      "role": string;
    };
    role: "none";
    streams: false;
  };
  /** Create an API token with `role`, expiring after `expires_days` if given. The token is shown once. */
  "org.sparewall.Auth.CreateToken": {
    parameters: {
      "expires_days"?: number | null;
      "name": string;
      "role": string;
    };
    reply: {
      "info": Schemas["org.sparewall.Auth.TokenInfo"];
      /** Shown once; only its hash is kept. */
      "token": string;
    };
    role: "admin";
    streams: false;
  };
  /** API tokens (never their values). */
  "org.sparewall.Auth.ListTokens": {
    parameters: Record<string, never>;
    reply: {
      "tokens": Array<Schemas["org.sparewall.Auth.TokenInfo"]>;
    };
    role: "admin";
    streams: false;
  };
  /** Users and their roles, `admin` first. */
  "org.sparewall.Auth.ListUsers": {
    parameters: Record<string, never>;
    reply: {
      "users": Array<Schemas["org.sparewall.Auth.UserInfo"]>;
    };
    role: "admin";
    streams: false;
  };
  /** Check a user's password and open a session of 12 hours; the connection is bound to it. Failed logins are rate-limited per user. */
  "org.sparewall.Auth.Login": {
    parameters: {
      "password": string;
      "user": string;
    };
    reply: {
      /** Unix time the session ends. */
      "expires": number;
      "role": string;
      /** The session token, shown once. */
      "token": string;
      "user": string;
    };
    role: "none";
    streams: false;
  };
  /** End the session this connection is bound to. */
  "org.sparewall.Auth.Logout": {
    parameters: Record<string, never>;
    reply: Record<string, never>;
    role: "monitor";
    streams: false;
  };
  /** Remove a user and end its sessions. */
  "org.sparewall.Auth.RemoveUser": {
    parameters: {
      "name": string;
    };
    reply: Record<string, never>;
    role: "admin";
    streams: false;
  };
  /** Revoke an API token at once. */
  "org.sparewall.Auth.RevokeToken": {
    parameters: {
      "name": string;
    };
    reply: Record<string, never>;
    role: "admin";
    streams: false;
  };
  /** Add a user, or change its role or password (a crypt(3) hash; `!` locks it, empty keeps it). Ends the user's sessions. */
  "org.sparewall.Auth.SetUser": {
    parameters: {
      "name": string;
      "password_hash": string;
      "role": string;
    };
    reply: Record<string, never>;
    role: "admin";
    streams: false;
  };
  /** Move a pair's gateway addresses to `to` (default: the node with the higher VRRP priority). Returns when the move is done, or why it did not happen. */
  "org.sparewall.Cluster.Failover": {
    parameters: {
      "allow_degraded"?: boolean | null;
      "to"?: string | null;
    };
    reply: {
      /** The node that holds the gateway addresses now. */
      "master": string;
      /** What happened, in words. */
      "message": string;
    };
    role: "operator";
    streams: false;
  };
  /** Capture packets on `network` as a pcap (#265), matching `filter` (pcap-filter syntax), for `seconds` (default 30, at most 300) or until `max_size` bytes (default 8 MiB, at most 32 MiB), whichever comes first. With `more`, the pcap's bytes as they come; without, all of it in one reply. One capture runs on a node at a time, and each is recorded in the journal. */
  "org.sparewall.Diagnostics.Capture": {
    parameters: {
      "filter"?: string | null;
      "max_size"?: number | null;
      "network": string;
      "node"?: string | null;
      "seconds"?: number | null;
    };
    reply: {
      /** The capture's size so far, in bytes. */
      "bytes": number;
      /** The next of the pcap's bytes, in base64: empty in the last reply of a stream. */
      "data": string;
      /** Why it ended, in the last reply: `time` (its time limit), `size` (its size limit; the packet past it is left out) or `stopped` (tcpdump stopped, the interface gone, say). */
      "end"?: string | null;
      /** Packets captured so far. */
      "packets": number;
    };
    role: "admin";
    streams: true;
  };
  /** The document's devices (#365), with the addresses each is matched by now: fixed, and learned from its packets. */
  "org.sparewall.Diagnostics.Devices": {
    parameters: Record<string, never>;
    reply: {
      "devices": Array<Schemas["org.sparewall.Diagnostics.DeviceState"]>;
    };
    role: "viewer";
    streams: false;
  };
  /** What this node sees on its inside networks, by MAC (#365), to name as devices: from DHCP leases, reservations and the neighbour table, each marked with the device that already names it. */
  "org.sparewall.Diagnostics.Discovered": {
    parameters: {
      "network"?: string | null;
    };
    reply: {
      "devices": Array<Schemas["org.sparewall.Diagnostics.DiscoveredDevice"]>;
    };
    role: "viewer";
    streams: false;
  };
  /** New hits as they are logged, filtered as `Hits` is, until the caller goes. */
  "org.sparewall.Diagnostics.FollowHits": {
    parameters: {
      "address"?: string | null;
      "node"?: string | null;
      "pair"?: string | null;
      "port"?: number | null;
      "rule"?: string | null;
    };
    reply: {
      /** Absent in the first reply, which says the follow has started. */
      "hit"?: Schemas["org.sparewall.Diagnostics.RuleHit"] | null;
    };
    role: "viewer";
    streams: true;
  };
  /** New entries of Sparewall's units as they are logged, filtered as `Logs` is, until the caller goes. */
  "org.sparewall.Diagnostics.FollowLogs": {
    parameters: {
      "grep"?: string | null;
      "node"?: string | null;
      "priority"?: string | null;
      "units"?: Array<string> | null;
    };
    reply: {
      /** Absent in the first reply, which says the follow has started. */
      "entry"?: Schemas["org.sparewall.Diagnostics.LogEntry"] | null;
    };
    role: "viewer";
    streams: true;
  };
  /** Hits of rules, policy defaults and forwards with `log: true`, newest first: `rule` exactly (`users->self:ssh`, `guests->users:default`, `forward:web`), a zone `pair`, an `address` or prefix at either end, a `port` at either end. `before`, a reply's `older` as it is, pages back. */
  "org.sparewall.Diagnostics.Hits": {
    parameters: {
      "address"?: string | null;
      "before"?: string | null;
      "limit"?: number | null;
      "node"?: string | null;
      "pair"?: string | null;
      "port"?: number | null;
      "rule"?: string | null;
      "since"?: string | null;
      "until"?: string | null;
    };
    reply: {
      /** Newest first. */
      "hits": Array<Schemas["org.sparewall.Diagnostics.RuleHit"]>;
      /** Pass as `before`, as it is, for older hits; absent when there are none. */
      "older"?: string | null;
    };
    role: "viewer";
    streams: false;
  };
  /** Entries of Sparewall's units (and `selinux`, the denials of the coordinator's domain), newest first. `before`, a reply's `older` as it is, pages back; `priority` keeps that one and worse; `grep` matches the message's text, in any case. */
  "org.sparewall.Diagnostics.Logs": {
    parameters: {
      "before"?: string | null;
      "grep"?: string | null;
      "limit"?: number | null;
      "node"?: string | null;
      "priority"?: string | null;
      "since"?: string | null;
      "units"?: Array<string> | null;
      "until"?: string | null;
    };
    reply: {
      /** Newest first. */
      "entries": Array<Schemas["org.sparewall.Diagnostics.LogEntry"]>;
      /** Pass as `before`, as it is, for older entries; absent when there are none. */
      "older"?: string | null;
      /** The units one may ask for, `selinux` included. */
      "units": Array<string>;
    };
    role: "viewer";
    streams: false;
  };
  /** Look `name` up from the node: a `record` type (default A; an address in reverse), through `server` or the node's own resolver. */
  "org.sparewall.Diagnostics.Lookup": {
    parameters: {
      "name": string;
      "node"?: string | null;
      "record"?: string | null;
      "server"?: string | null;
    };
    reply: {
      /** The tool's exit status, in the last reply. */
      "exit"?: number | null;
      /** Lines of output: one each as they come when streamed, all at once otherwise. */
      "lines": Array<string>;
    };
    role: "operator";
    streams: true;
  };
  /** The neighbour table (ARP and NDP), of one network or all, each entry with the network its interface carries. */
  "org.sparewall.Diagnostics.Neighbours": {
    parameters: {
      "network"?: string | null;
      "node"?: string | null;
    };
    reply: {
      /** More than a reply holds: the rest were left out. */
      "cut": boolean;
      "neighbours": Array<Schemas["org.sparewall.Diagnostics.Neighbour"]>;
    };
    role: "viewer";
    streams: false;
  };
  /** Ping `host` from the node: from its own address on `network` if named, `count` times (default 4, at most 10). With `more`, each line as it comes, then the exit status. */
  "org.sparewall.Diagnostics.Ping": {
    parameters: {
      "count"?: number | null;
      "host": string;
      "network"?: string | null;
      "node"?: string | null;
    };
    reply: {
      /** The tool's exit status, in the last reply. */
      "exit"?: number | null;
      /** Lines of output: one each as they come when streamed, all at once otherwise. */
      "lines": Array<string>;
    };
    role: "operator";
    streams: true;
  };
  /** Routes from every table but the local one, of one network or all, of one family (`4`, `6`) or both, each with the network its interface carries. */
  "org.sparewall.Diagnostics.Routes": {
    parameters: {
      "family"?: string | null;
      "network"?: string | null;
      "node"?: string | null;
    };
    reply: {
      /** More than a reply holds: the rest were left out. */
      "cut": boolean;
      "routes": Array<Schemas["org.sparewall.Diagnostics.Route"]>;
    };
    role: "viewer";
    streams: false;
  };
  /** Trace the route to `host` from the node, from its own address on `network` if named: numeric, one probe a hop, at most 20 hops. */
  "org.sparewall.Diagnostics.Traceroute": {
    parameters: {
      "host": string;
      "network"?: string | null;
      "node"?: string | null;
    };
    reply: {
      /** The tool's exit status, in the last reply. */
      "exit"?: number | null;
      /** Lines of output: one each as they come when streamed, all at once otherwise. */
      "lines": Array<string>;
    };
    role: "operator";
    streams: true;
  };
  /** Acknowledge a check that stays degraded until someone has seen it (`selinux`). */
  "org.sparewall.Firewall.AckHealth": {
    parameters: {
      "name": string;
    };
    reply: Record<string, never>;
    role: "admin";
    streams: false;
  };
  /** Replace the configuration with `config`. `base` is the generation it was derived from: Conflict if another change landed meanwhile. With `confirm_seconds`, the change reverts unless confirmed (`Confirm`) in time. `dry_run` validates, renders and checks it without running it. In a pair the peer must be reachable, or `allow_diverge` set. */
  "org.sparewall.Firewall.Apply": {
    parameters: {
      "allow_diverge"?: boolean | null;
      "base": number;
      "config": Schemas["Document"];
      "confirm_seconds"?: number | null;
      "dry_run"?: boolean | null;
    };
    reply: {
      /** Subsystems whose configuration changed. */
      "changed": Array<string>;
      /** Seconds until an unconfirmed generation reverts (0 if confirmed). */
      "confirm_seconds": number;
      /** One line per changed document path. */
      "diff": Array<string>;
      "generation": Schemas["org.sparewall.Firewall.Generation"];
      /** The document was identical to the active one. */
      "unchanged": boolean;
      "warnings": Array<string>;
    };
    role: "operator";
    streams: false;
  };
  /** Write a backup bundle now, and send it to `backup.repository` if one is set. */
  "org.sparewall.Firewall.Backup": {
    parameters: Record<string, never>;
    reply: {
      "digest": string;
      "path": string;
      /** Cluster secrets sealed in the bundle (none without a backup password). */
      "secrets": Array<string>;
      /** The restic snapshot, when sent to `backup.repository`. */
      "snapshot"?: string | null;
    };
    role: "admin";
    streams: false;
  };
  /** Keep generation `id`, which waits for confirmation. */
  "org.sparewall.Firewall.Confirm": {
    parameters: {
      "id": number;
    };
    reply: Record<string, never>;
    role: "operator";
    streams: false;
  };
  /** A generation's document alone (default: the active one); with `format` (`yaml` or `json`), also as `sparewall export` writes it. */
  "org.sparewall.Firewall.Export": {
    parameters: {
      "format"?: string | null;
      "id"?: number | null;
    };
    reply: {
      "config": Schemas["Document"];
      /** With `format`, the document as `sparewall export` writes it, in `yaml` or `json` (#312): a download is then the same, byte for byte. */
      "text"?: string | null;
    };
    role: "viewer";
    streams: false;
  };
  /** A generation's document and record (default: the active one). */
  "org.sparewall.Firewall.GetConfig": {
    parameters: {
      "id"?: number | null;
    };
    reply: {
      "config": Schemas["Document"];
      "generation": Schemas["org.sparewall.Firewall.Generation"];
    };
    role: "viewer";
    streams: false;
  };
  /** This node's health level and VRRP role; with `verbose`, each check. */
  "org.sparewall.Firewall.Health": {
    parameters: {
      "verbose"?: boolean | null;
    };
    reply: {
      "checks"?: Array<Schemas["org.sparewall.Firewall.HealthCheck"]> | null;
      /** `ok`, `degraded` or `failed`. */
      "level": string;
      /** `standalone`, `bootstrap`, `MASTER` or `BACKUP`. */
      "role": string;
    };
    role: "monitor";
    streams: false;
  };
  /** Generations, newest first, up to `limit`. */
  "org.sparewall.Firewall.History": {
    parameters: {
      "limit"?: number | null;
    };
    reply: {
      "generations": Array<Schemas["org.sparewall.Firewall.Generation"]>;
    };
    role: "viewer";
    streams: false;
  };
  /** Change the configuration with a JSON merge patch (RFC 7396) on generation `base`, as `Apply` does. */
  "org.sparewall.Firewall.Merge": {
    parameters: {
      "allow_diverge"?: boolean | null;
      "base": number;
      "confirm_seconds"?: number | null;
      "dry_run"?: boolean | null;
      "patch": Record<string, unknown>;
    };
    reply: {
      /** Subsystems whose configuration changed. */
      "changed": Array<string>;
      /** Seconds until an unconfirmed generation reverts (0 if confirmed). */
      "confirm_seconds": number;
      /** One line per changed document path. */
      "diff": Array<string>;
      "generation": Schemas["org.sparewall.Firewall.Generation"];
      /** The document was identical to the active one. */
      "unchanged": boolean;
      "warnings": Array<string>;
    };
    role: "operator";
    streams: false;
  };
  /** Change the configuration with a JSON patch (RFC 6902) on generation `base`, as `Apply` does. */
  "org.sparewall.Firewall.Patch": {
    parameters: {
      "allow_diverge"?: boolean | null;
      "base": number;
      "confirm_seconds"?: number | null;
      "dry_run"?: boolean | null;
      "ops": Record<string, unknown>;
    };
    reply: {
      /** Subsystems whose configuration changed. */
      "changed": Array<string>;
      /** Seconds until an unconfirmed generation reverts (0 if confirmed). */
      "confirm_seconds": number;
      /** One line per changed document path. */
      "diff": Array<string>;
      "generation": Schemas["org.sparewall.Firewall.Generation"];
      /** The document was identical to the active one. */
      "unchanged": boolean;
      "warnings": Array<string>;
    };
    role: "operator";
    streams: false;
  };
  /** Return to generation `id` (default: the one before the active one) as a new generation; an unconfirmed change is discarded instead. */
  "org.sparewall.Firewall.Rollback": {
    parameters: {
      "allow_diverge"?: boolean | null;
      "id"?: number | null;
    };
    reply: {
      "generation": Schemas["org.sparewall.Firewall.Generation"];
    };
    role: "operator";
    streams: false;
  };
  /** The node's state: generations and hashes, pair sync, links, VRRP, connection tracking, the certificate it serves, and health. */
  "org.sparewall.Firewall.Status": {
    parameters: Record<string, never>;
    reply: {
      "conntrack": Record<string, unknown>;
      /** Each `dns.dynamic` entry (#316), by name: its `names`, `provider`, the `address` and `ipv6` it should have, what the provider was last `sent` and when (`updated`, Unix seconds), the last `error`, and whether this node is the one that updates it (`active`). Absent without entries, and from nodes older than 0.8.0. */
      "dynamic_dns"?: Record<string, unknown> | null;
      "health": Record<string, unknown>;
      /** Each network with IPv6 (#216), by name: `iface`, `mode`, the interface's global `addresses`, the prefixes `delegated` to it by DHCPv6 and its `default_gateway`; an inside network also its advertised `prefixes`. Lifetimes are seconds left. Absent when no network has IPv6, and from nodes older than 0.6.0. */
      "ipv6"?: Record<string, unknown> | null;
      "links": Record<string, unknown>;
      "node": string;
      "role": string;
      /** Each schedule a rule uses (#331), by name: whether it is `on`, `until` when (RFC 3339, with the offset of the document's time zone; null if it never changes), and its `rules`, as `pair:rule`. Absent when no rule has a schedule, and from nodes older than 0.11.0. */
      "schedules"?: Record<string, unknown> | null;
      "services": Record<string, unknown>;
      /** Active generation, pending confirmation, hashes. */
      "sync": Record<string, unknown>;
      /** The certificate served on the management network. */
      "tls": Record<string, unknown>;
      /** The background update check (#188): whether it is on, the image it checks, what that offers (`none`, `newer`, `rebuild`, `different`), its version and digest, when it last ran and succeeded, and its last error. Absent from nodes older than 0.4.0. */
      "update"?: Record<string, unknown> | null;
      "vrrp": Record<string, unknown>;
    };
    role: "viewer";
    streams: false;
  };
  /** Events as they happen: applied and rolled-back generations, peer and health changes, upgrade steps. The first reply confirms the subscription. */
  "org.sparewall.Firewall.Subscribe": {
    parameters: Record<string, never>;
    reply: {
      "event": Record<string, unknown>;
    };
    role: "viewer";
    streams: true;
  };
  /** In a pair, make both nodes run the configuration of `from_node`: this node (push it to the peer) or the peer (take the peer's). */
  "org.sparewall.Firewall.Sync": {
    parameters: {
      "from_node": string;
    };
    reply: {
      "generation": Schemas["org.sparewall.Firewall.Generation"];
    };
    role: "operator";
    streams: false;
  };
  /** Check a document without applying it: errors (as ValidationFailed, each naming its path) or warnings. */
  "org.sparewall.Firewall.Validate": {
    parameters: {
      "config": Record<string, unknown>;
    };
    reply: {
      /** The same warnings, each with the place in the document it concerns, as in ValidationFailed's `issues` (#305). Absent from nodes older than 0.8.0. */
      "issues"?: Array<{
        "message": string;
        /** The place as the validator names it: names joined by `.`, and `[n]` for a list index, e.g. `networks.lan.dhcp.ranges[0]`. A name that would not read back as itself (holding a `.`, `[`, `]`, a quote or a `\`, with whitespace at either end, or empty) is quoted with `'`, a `'` or `\` inside escaped with `\`; policy keys always are: `policy.'users->wan'.rules.'allow.web'`. Null for a problem with no place in the document. */
        "path"?: string | null;
        /** The same place as an RFC 6901 JSON Pointer, e.g. `/networks/lan/dhcp/ranges/0`, for marking the field. It may name a field the document leaves out (a required one). Null when `path` is. */
        "pointer"?: string | null;
      }> | null;
      "warnings": Array<string>;
    };
    role: "viewer";
    streams: false;
  };
  /** A WireGuard client configuration for remote-access peer `peer` (on `port`, one of the instance's ports, if given). */
  "org.sparewall.Firewall.VpnClientConfig": {
    parameters: {
      "instance"?: string | null;
      "peer": string;
      "port"?: number | null;
    };
    reply: {
      "config": string;
    };
    role: "admin";
    streams: false;
  };
  /** Evaluate a PromQL expression at `time` (RFC 3339 or Unix seconds; default now) over this node's history, kept with `metrics.mode: local`. */
  "org.sparewall.Metrics.Query": {
    parameters: {
      "query": string;
      "time"?: string | null;
    };
    reply: {
      /** Prometheus's `data.result`. A vector is `[{metric, value: [time, "value"]}]`, a matrix `[{metric, values: [[time, "value"], ...]}]`, a scalar or a string `[time, "value"]`. */
      "result": Record<string, unknown>;
      /** `vector`, `matrix`, `scalar` or `string`. */
      "result_type": string;
      /** What Prometheus noted about the query (its warnings and infos). */
      "warnings": Array<string>;
    };
    role: "monitor";
    streams: false;
  };
  /** Evaluate a PromQL expression from `start` to `end` (RFC 3339 or Unix seconds), every `step` (a duration such as `1m`, or seconds), over this node's history. */
  "org.sparewall.Metrics.QueryRange": {
    parameters: {
      "end": string;
      "query": string;
      "start": string;
      "step": string;
    };
    reply: {
      /** Prometheus's `data.result`. A vector is `[{metric, value: [time, "value"]}]`, a matrix `[{metric, values: [[time, "value"], ...]}]`, a scalar or a string `[time, "value"]`. */
      "result": Record<string, unknown>;
      /** `vector`, `matrix`, `scalar` or `string`. */
      "result_type": string;
      /** What Prometheus noted about the query (its warnings and infos). */
      "warnings": Array<string>;
    };
    role: "monitor";
    streams: false;
  };
  /** Whether `password` is the stored backup password, and whether it opens the newest bundle on the node (#142). Nothing derived from the stored secret is returned; a wrong one is answered slowly. */
  "org.sparewall.Secrets.CheckBackupPassword": {
    parameters: {
      "password": string;
    };
    reply: {
      /** The newest bundle on the node, if there is one. */
      "bundle"?: string | null;
      /** Whether it is the stored `backup-password`. */
      "matches_stored": boolean;
      /** Why a check could not be made (no stored password, no bundle). */
      "notes": Array<string>;
      /** Whether it opens that bundle's sealed secrets (which may predate a change of the password); absent without a bundle with secrets. */
      "opens_bundle"?: boolean | null;
      /** The secrets it opens there. */
      "secrets": Array<string>;
    };
    role: "admin";
    streams: false;
  };
  /** Delete a secret on this node. */
  "org.sparewall.Secrets.Delete": {
    parameters: {
      "name": string;
    };
    reply: Record<string, never>;
    role: "admin";
    streams: false;
  };
  /** Secrets' names, classes and versions, never their values. */
  "org.sparewall.Secrets.List": {
    parameters: Record<string, never>;
    reply: {
      "secrets": Array<Schemas["org.sparewall.Secrets.SecretInfo"]>;
    };
    role: "admin";
    streams: false;
  };
  /** Store a secret (a cluster secret unless `cluster` is false). Values can never be read back. */
  "org.sparewall.Secrets.Set": {
    parameters: {
      "cluster"?: boolean | null;
      "name": string;
      "value": string;
    };
    reply: {
      "secret": Schemas["org.sparewall.Secrets.SecretInfo"];
    };
    role: "admin";
    streams: false;
  };
  /** Whether a newer image is available on the channel (or `image`, a full reference). */
  "org.sparewall.Upgrade.Check": {
    parameters: {
      "channel"?: string | null;
      "image"?: string | null;
    };
    reply: {
      "available": boolean;
      "booted"?: string | null;
      /** When the next maintenance window opens (RFC 3339, UTC), with `updates.mode: windowed` (#84). Absent otherwise, and from nodes older than 0.4.0. */
      "next_window"?: string | null;
      /** Why the target is or is not offered, when it is not plainly newer: older than this node, the same version, or no version to compare. */
      "note"?: string | null;
      /** This node's Sparewall version. */
      "running"?: string | null;
      "target": string;
      /** The target's Sparewall version, if its image says. */
      "version"?: string | null;
    };
    role: "viewer";
    streams: false;
  };
  /** Start a rolling, health-gated upgrade; progress arrives as events (`Subscribe`). */
  "org.sparewall.Upgrade.Start": {
    parameters: {
      "allow_downgrade"?: boolean | null;
      "channel"?: string | null;
      "image"?: string | null;
    };
    reply: {
      /** What happens next, in words. */
      "plan": Array<string>;
    };
    role: "admin";
    streams: false;
  };
}

export type Method = keyof Calls;
export type Parameters<M extends Method> = Calls[M]['parameters'];
export type Reply<M extends Method> = Calls[M]['reply'];
export type StreamingMethod = {[M in Method]: Calls[M]['streams'] extends true ? M : never}[Method];
