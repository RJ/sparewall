//! systemd-networkd `.link`, `.netdev` and `.network` files (design:
//! "Networking with systemd-networkd" and "Port shapes").
//!
//! Interfaces are named after port roles and networks: a port's interface
//! is its role name, a VLAN network's interface is the network name.

use ipnet::Ipv4Net;
use sparewall_config::identity::Identity;
use sparewall_config::model::*;
use sparewall_config::topology::{
    DEST_MARK, IPV6_GATEWAY, LEASE_IFACE, SYNC_TUNNEL_IFACE, SYNC_TUNNEL_PORT,
};
use sparewall_config::validate::mac_ok;

use crate::ini::Ini;
use crate::{Error, KEY_DIR, Rendered, SYNC_KEY_RUNTIME, Subsystem};

/// Interface name of the management port in bootstrap mode.
pub const BOOTSTRAP_PORT: &str = "mgmt0";
/// Interface name of the tagged management VLAN in bootstrap mode.
pub const BOOTSTRAP_VLAN: &str = "mgmt";
/// Metric of the WAN default route (static or leased).
pub const WAN_METRIC: u32 = 100;
/// Metric of a pair node's default route via its peer on a WAN with
/// private node addresses: above the master's public route, below a
/// management network's (1024).
pub const PEER_EGRESS_METRIC: u32 = 200;

fn match_hw(ini: &mut Ini, nic: &str) {
    if mac_ok(nic) {
        ini.set("PermanentMACAddress", nic.to_ascii_lowercase());
    } else {
        ini.set("Path", nic);
    }
}

/// The sync tunnel address of a node: link-local, by position in
/// `cluster.nodes`.
pub fn sync_tunnel_addr(doc: &Document, node: &str) -> Option<Ipv4Net> {
    let idx = doc.cluster.nodes.iter().position(|n| n == node)?;
    Some(Ipv4Net::new([169, 254, 77, idx as u8 + 1].into(), 30).expect("valid prefix"))
}

pub(crate) fn render(doc: &Document, node: &str, out: &mut Rendered) -> Result<(), Error> {
    let pair = doc.is_pair();
    let ports = doc.node_ports(node);
    for (role, port) in &ports {
        let nets: Vec<(&String, &Network)> = doc
            .networks
            .iter()
            .filter(|(_, n)| n.port == *role)
            .collect();
        match (&port.nic, &port.bond) {
            (Some(nic), _) => {
                let mut link = Ini::new();
                link.section("Match");
                match_hw(&mut link, nic);
                link.section("Link").set("Name", role);
                link.opt("MTUBytes", port.mtu);
                if let Some(o) = &port.offload {
                    link.yes_no("GenericReceiveOffload", o.gro)
                        .yes_no("GenericSegmentationOffload", o.gso)
                        .yes_no("TCPSegmentationOffload", o.tso)
                        .yes_no("ReceiveChecksumOffload", o.rx_checksum)
                        .yes_no("TransmitChecksumOffload", o.tx_checksum);
                }
                out.add(
                    Subsystem::Networkd,
                    format!("10-sparewall-{role}.link"),
                    link.build(),
                );
            }
            (None, Some(bond)) => {
                let mut nd = Ini::new();
                nd.section("NetDev").set("Name", role).set("Kind", "bond");
                nd.opt("MTUBytes", port.mtu);
                nd.section("Bond").set(
                    "Mode",
                    match bond.mode {
                        BondMode::Lacp => "802.3ad",
                        BondMode::ActiveBackup => "active-backup",
                    },
                );
                nd.opt(
                    "LACPTransmitRate",
                    bond.lacp_rate.map(|r| match r {
                        LacpRate::Slow => "slow",
                        LacpRate::Fast => "fast",
                    }),
                );
                nd.opt("TransmitHashPolicy", bond.hash_policy.as_deref());
                nd.set("MIIMonitorSec", bond.miimon.as_deref().unwrap_or("100ms"));
                out.meta.bonds.insert(role.to_string(), bond.members.len());
                out.add(
                    Subsystem::Networkd,
                    format!("10-sparewall-{role}.netdev"),
                    nd.build(),
                );
                for (i, m) in bond.members.iter().enumerate() {
                    let mut mn = Ini::new();
                    mn.section("Match");
                    match_hw(&mut mn, m);
                    mn.section("Network").set("Bond", role);
                    if bond.primary.as_deref() == Some(m.as_str()) {
                        mn.set("PrimarySlave", "yes");
                    }
                    out.add(
                        Subsystem::Networkd,
                        format!("10-sparewall-{role}-m{i}.network"),
                        mn.build(),
                    );
                }
            }
            (None, None) => return Err(Error::Invalid(format!("port {role} has no hardware"))),
        }

        // The port's own .network: VLANs riding on it, plus its untagged
        // network if it has one.
        let mut pn = Ini::new();
        pn.section("Match").set("Name", role);
        let untagged = nets.iter().find(|(_, n)| n.vlan.is_none());
        pn.section("Link");
        pn.opt("MTUBytes", port.mtu);
        if untagged.is_none() {
            pn.set("RequiredForOnline", "carrier");
        }
        pn.section("Network");
        for (name, _) in nets.iter().filter(|(_, n)| n.vlan.is_some()) {
            pn.set("VLAN", name);
        }
        pn.set("LLDP", "yes").set("EmitLLDP", "nearest-bridge");
        match untagged {
            Some((name, net)) => network_body(&mut pn, doc, node, name, net, pair),
            None => {
                pn.set("LinkLocalAddressing", "no");
                pn.set("IPv6AcceptRA", "no");
            }
        }
        out.add(
            Subsystem::Networkd,
            format!("20-sparewall-{role}.network"),
            pn.build(),
        );
        // A port carrying only the sync network is replication-only; one
        // that also carries other networks (a shared trunk) carries traffic.
        if !nets.is_empty() && nets.iter().all(|(_, n)| n.role == NetworkRole::Sync) {
            out.meta.replication_links.push(role.to_string());
        } else {
            out.meta.required_links.push(role.to_string());
        }
    }

    for (name, net) in doc.networks.iter().filter(|(_, n)| n.vlan.is_some()) {
        let mut nd = Ini::new();
        nd.section("NetDev").set("Name", name).set("Kind", "vlan");
        nd.opt("MTUBytes", net.mtu);
        nd.section("VLAN").set("Id", net.vlan.expect("filtered"));
        out.add(
            Subsystem::Networkd,
            format!("30-sparewall-{name}.netdev"),
            nd.build(),
        );
        let mut nn = Ini::new();
        nn.section("Match").set("Name", name);
        nn.section("Link");
        nn.opt("MTUBytes", net.mtu);
        nn.section("Network");
        network_body(&mut nn, doc, node, name, net, pair);
        out.add(
            Subsystem::Networkd,
            format!("30-sparewall-{name}.network"),
            nn.build(),
        );
        if net.role == NetworkRole::Sync {
            out.meta.replication_links.push(name.clone());
        } else {
            out.meta.required_links.push(name.clone());
        }
    }

    for (name, net) in &doc.networks {
        if pair && net.vip.is_some() {
            let iface = doc.network_iface(name).expect("exists");
            out.meta.vip_links.push(iface.to_string());
        }
    }

    if pair {
        sync_tunnel(doc, node, out);
    }
    for (name, net) in &doc.networks {
        if doc.vmac_wan(name) {
            vmac_link(doc, name, net, out);
        }
        ipv6_gateway_link(doc, name, net, out);
        if net.cake.as_ref().is_some_and(|c| c.download.is_some()) {
            download_ifb(out);
        }
    }
    for (name, vpn) in &doc.vpn {
        remote_access(doc, name, vpn, out);
    }
    for (name, c) in &doc.vpn_clients {
        vpn_client(doc, name, c, out);
    }
    out.meta.required_links.sort();
    out.meta.required_links.dedup();
    out.meta.replication_links.sort();
    out.meta.replication_links.dedup();
    out.meta.vip_links.sort();
    out.meta.vip_links.dedup();
    Ok(())
}

/// `[Network]` (already opened) and later sections for one network.
fn network_body(ini: &mut Ini, doc: &Document, node: &str, name: &str, net: &Network, pair: bool) {
    if let Some(a) = net.addresses.get(node) {
        ini.set("Address", a);
    }
    // A standalone node holds the gateway address statically; in a pair it
    // belongs to keepalived.
    if let Some(vip) = &net.vip
        && !pair
        // A held node claims no gateway address, nor the extras that move
        // with it (cluster.hold).
        && !doc.cluster.hold
    {
        ini.set("Address", vip);
        for a in &net.extra_vips {
            ini.set("Address", a);
        }
    }
    if pair && net.role != NetworkRole::Sync {
        // networkd must not remove addresses and routes keepalived added,
        // on any link that may carry them, even with no gateway address
        // now: a change that takes one away (or makes the WAN leased)
        // reloads networkd before keepalived, and on the master the
        // stripped addresses would fail the pair over (#78).
        ini.set("KeepConfiguration", "yes");
    }
    let leased = doc.leased_wan(name).is_some();
    if doc.vmac_wan(name) {
        // The public side is on the macvlan with the virtual MAC: the
        // pair's one lease, or the static block's gateway addresses.
        ini.set("MACVLAN", LEASE_IFACE);
    }
    // A pair's inside network's IPv6 is on the macvlan with its gateway
    // (#215).
    if let Some(gw) = doc.ipv6_gateway_iface(name) {
        ini.set("MACVLAN", gw);
    }
    if net.dhcp_client && !leased {
        ini.set("DHCP", "ipv4");
    }
    for d in &net.dns {
        ini.set("DNS", d);
    }
    // A standalone node's WAN with IPv6 (#213). A pair's is on its
    // macvlan with the virtual MAC (#215): see `vmac_link`, and keepalived.
    let v6 = wan_ipv6(net, pair);
    if let Some(v6) = v6
        && v6.mode == Ipv6Mode::Static
        && let (Some(p), Some(a)) = (v6.prefix, v6.addresses.get(node))
    {
        ini.set("Address", format!("{a}/{}", p.0.prefix_len()));
    }
    // A standalone node's inside network with IPv6 (#214): its address
    // is ::1 in the network's /64, and it advertises the prefix.
    let inside = inside_ipv6(net, pair);
    match inside {
        Some(v6) if v6.mode == Ipv6Mode::Static => {
            if let Some(p) = v6.prefix {
                ini.set("Address", format!("{}/64", node_in_prefix(p.0)));
            }
            ini.set("IPv6SendRA", "yes");
        }
        Some(_) => {
            ini.set("DHCPPrefixDelegation", "yes");
            ini.set("IPv6SendRA", "yes");
        }
        None => {}
    }
    ini.set("LinkLocalAddressing", "ipv6");
    ini.set(
        "IPv6AcceptRA",
        match v6.map(|v| v.mode) {
            Some(Ipv6Mode::Dhcpv6 | Ipv6Mode::Ra) => "yes",
            _ => "no",
        },
    );
    if matches!(
        net.role,
        NetworkRole::Service | NetworkRole::Management | NetworkRole::Sync
    ) {
        ini.set("IPv4ReversePathFilter", "strict");
    }
    if let Some(lldp) = net.lldp {
        let v = if lldp { "yes" } else { "no" };
        ini.set("LLDP", v);
        ini.set("EmitLLDP", if lldp { "nearest-bridge" } else { "no" });
    }
    if doc.split_wan(name).is_some() || leased {
        // The public default route is the master's only (keepalived's, or
        // the lease's on the macvlan). Both nodes route via the peer's
        // private address with a higher metric, which the backup alone
        // uses: its own traffic leaves through the master. A held pair has
        // no master, and the two would only bounce such traffic between
        // them.
        if !doc.cluster.hold
            && let Some(peer) = doc.peer_of(node).and_then(|p| net.addresses.get(p))
        {
            ini.section("Route")
                .set("Gateway", peer.0.addr())
                .set("Metric", PEER_EGRESS_METRIC);
        }
    } else if let Some(gw) = net.gateway {
        ini.section("Route").set("Gateway", gw).set(
            "Metric",
            if net.role == NetworkRole::Wan {
                WAN_METRIC
            } else {
                1024
            },
        );
    }
    if net.dhcp_client && !leased {
        dhcp_client(ini, doc, name, net);
    }
    if let Some(v6) = v6 {
        wan_ipv6_sections(ini, doc, name, v6, None);
    }
    if let Some(v6) = inside {
        inside_ipv6_sections(ini, doc, name, v6, false);
    }
    // A link with caps (#330) gets its tree from sparewalld, which sets
    // the uploads' CAKE as each class's queue: networkd adds a tree's
    // classes in no set order, and a class whose parent isn't there yet
    // becomes a root class that can't borrow.
    let caps = sparewall_config::caps::trees(doc)
        .iter()
        .any(|t| t.network == name);
    if let Some(cake) = net.cake.as_ref().filter(|c| c.upload().is_some() && !caps) {
        cake_section(ini, cake);
    }
}

/// The IFB the WAN's downloads are redirected to (#329): up, with no
/// address and no qdisc of networkd's. sparewalld adds the redirect and
/// the IFB's CAKE (`ingress` mode, which networkd's `[CAKE]` lacks).
fn download_ifb(out: &mut Rendered) {
    use sparewall_config::qos::IFB_IFACE;
    let mut nd = Ini::new();
    nd.section("NetDev")
        .set("Name", IFB_IFACE)
        .set("Kind", "ifb")
        .set("Description", "Sparewall WAN downloads, for shaping");
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{IFB_IFACE}.netdev"),
        nd.build(),
    );
    let mut nn = Ini::new();
    nn.section("Match").set("Name", IFB_IFACE);
    nn.section("Link")
        .set("RequiredForOnline", "no")
        .set("ActivationPolicy", "up");
    nn.section("Network")
        .set("LinkLocalAddressing", "no")
        .set("IPv6AcceptRA", "no")
        .set("ConfigureWithoutCarrier", "yes");
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{IFB_IFACE}.network"),
        nn.build(),
    );
}

/// The WAN's uploads through CAKE (#329), with its framing, fairness and
/// tins. Each is set, defaults too, so what CAKE does doesn't rest on the
/// kernel's own defaults (triple-isolate, diffserv3, no overhead).
fn cake_section(ini: &mut Ini, cake: &sparewall_config::model::Cake) {
    use sparewall_config::model::{Fairness, Overhead, OverheadPreset};
    use sparewall_config::qos::{framing, networkd_rate, rate};
    let s = ini.section("CAKE").set("Parent", "root").set(
        "Handle",
        format!("{:x}", sparewall_config::qos::UPLOAD_HANDLE),
    );
    if let Some(r) = cake.upload().and_then(rate) {
        s.set("Bandwidth", networkd_rate(r));
    }
    let (bytes, mpu, comp) = framing(
        cake.overhead
            .unwrap_or(Overhead::Preset(OverheadPreset::Ethernet)),
    );
    s.set("OverheadBytes", bytes);
    if let Some(m) = mpu {
        s.set("MPUBytes", m);
    }
    s.set("CompensationMode", comp.as_str());
    match cake.fairness.unwrap_or_default() {
        Fairness::Flows => {
            s.set("FlowIsolationMode", "flows");
        }
        // Uploads: by the inside host they come from, found behind the
        // source NAT through conntrack.
        Fairness::Hosts => {
            s.set("FlowIsolationMode", "dual-src-host")
                .set("NAT", "yes");
        }
    }
    let tins = serde_json::to_value(cake.diffserv.unwrap_or_default()).unwrap_or_default();
    s.set(
        "PriorityQueueingPreset",
        tins.as_str().unwrap_or("besteffort"),
    );
}

pub use sparewall_config::model::DEFAULT_PREFIX_LENGTH;

/// The name of the `.network` file whose link sends an inside network's
/// router advertisements: in a pair, its IPv6 gateway's; else its own
/// (a VLAN's, or its port's when untagged). A drop-in beside it
/// (`<name>.d/`) adds prefixes to them (#232).
pub fn ra_network_file(doc: &Document, name: &str) -> Option<String> {
    if let Some(gw) = doc.ipv6_gateway_iface(name) {
        return Some(format!("40-sparewall-{gw}.network"));
    }
    let net = doc.networks.get(name)?;
    Some(match net.vlan {
        Some(_) => format!("30-sparewall-{name}.network"),
        None => format!("20-sparewall-{}.network", net.port),
    })
}

/// A standalone node's WAN IPv6 settings, if any (a pair's are on
/// [`LEASE_IFACE`], #215).
fn wan_ipv6(net: &Network, pair: bool) -> Option<&NetworkIpv6> {
    (net.role == NetworkRole::Wan && !pair)
        .then_some(net.ipv6.as_ref())
        .flatten()
}

/// A standalone node's inside network's IPv6 settings, if any (a pair's
/// are on its gateway link, [`ipv6_gateway_link`], #215).
fn inside_ipv6(net: &Network, pair: bool) -> Option<&NetworkIpv6> {
    (net.role != NetworkRole::Wan && net.role != NetworkRole::Sync && !pair)
        .then_some(net.ipv6.as_ref())
        .flatten()
}

/// The node's own address in an inside network's /64: `::1`, as a
/// delegated network's `Token=static:::1` makes it there.
pub fn node_in_prefix(p: ipnet::Ipv6Net) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::from(u128::from(p.trunc().network()) | 1)
}

/// An inside network's prefix and router advertisements (#214):
///
/// - **`delegated`:** the `subnet_id`th /64 of the prefix the dhcpv6 WAN
///   was delegated, with the node at `::1`; a new prefix from the ISP
///   renumbers the network by itself, the old one advertised as
///   deprecated.
/// - **`static`:** the /64 the document states.
///
/// Hosts take addresses by SLAAC. Where the node serves DNS, the
/// advertisements name it as the resolver: on a static network by its
/// address, on a delegated one by its link-local address, which a new
/// prefix does not change. The search domain is DHCP's.
///
/// On a pair's IPv6 gateway link (`gateway`, #215) the node takes no
/// address in the /64, only the route to it, and the resolver it names
/// is the gateway address.
fn inside_ipv6_sections(
    ini: &mut Ini,
    doc: &Document,
    name: &str,
    v6: &NetworkIpv6,
    gateway: bool,
) {
    let serves_dns = crate::kea::node_is_resolver(doc, name);
    let domain = doc
        .dhcp
        .as_ref()
        .and_then(|d| d.networks.get(name))
        .and_then(|d| d.options.as_ref())
        .and_then(|o| o.domain.clone())
        .or_else(|| doc.dns.as_ref().and_then(|d| d.domain.clone()));
    ini.section("IPv6SendRA");
    if let Some(dns) = &v6.dns {
        if dns.is_empty() {
            ini.set("EmitDNS", "no");
        } else {
            let list: Vec<String> = dns.iter().map(|a| a.to_string()).collect();
            ini.set("EmitDNS", "yes").set("DNS", list.join(" "));
        }
    } else if serves_dns && !crate::unbound::ipv6_dns_ipv4_only(doc, name) {
        let dns = match (v6.mode, v6.prefix) {
            _ if gateway => IPV6_GATEWAY.to_string(),
            (Ipv6Mode::Static, Some(p)) => node_in_prefix(p.0).to_string(),
            _ => "_link_local".to_string(),
        };
        ini.set("EmitDNS", "yes").set("DNS", dns);
    } else {
        ini.set("EmitDNS", "no");
    }
    match domain {
        Some(d) => ini
            .set("EmitDomains", "yes")
            .set("Domains", d.trim_end_matches('.')),
        None => ini.set("EmitDomains", "no"),
    };
    match v6.mode {
        Ipv6Mode::Static => {
            if let Some(p) = v6.prefix {
                ini.section("IPv6Prefix").set("Prefix", p.0.trunc());
                if gateway {
                    ini.section("Route").set("Destination", p.0.trunc());
                }
            }
        }
        Ipv6Mode::Delegated => {
            // The WAN's DHCPv6 client's link: in a pair, the lease's.
            let uplink = doc
                .networks
                .iter()
                .find(|(_, n)| {
                    n.role == NetworkRole::Wan
                        && n.ipv6.as_ref().is_some_and(|v| v.mode == Ipv6Mode::Dhcpv6)
                })
                .and_then(|(n, _)| doc.public_iface(n));
            ini.section("DHCPPrefixDelegation");
            if let Some(u) = uplink {
                ini.set("UplinkInterface", u);
            }
            ini.opt("SubnetId", v6.subnet_id.map(|i| format!("0x{i:x}")));
            ini.set("Announce", "yes");
            if gateway {
                // networkd routes the /64 here itself when it assigns no
                // address. The coordinator fills a pair's ipv6 objects.
                ini.set("Assign", "no");
                return;
            }
            ini.set("Assign", "yes").set("Token", "static:::1");
            // The /64 and the node's address in it, as they change.
            let sets = ipv6_nft_sets(doc, name);
            if !sets.is_empty() {
                ini.set("NFTSet", sets.join(" "));
            }
        }
        _ => {}
    }
}

/// The ipv6 dynamic objects filled from this network, as `NFTSet=`
/// values: `address` for the node's own, `prefix` for the network's.
fn ipv6_nft_sets(doc: &Document, name: &str) -> Vec<String> {
    doc.objects
        .iter()
        .filter_map(|(oname, o)| {
            let d = o.dynamic.as_ref()?;
            (d.network == name && o.kind == ObjectKind::Ipv6).then(|| {
                let src = match d.source {
                    DynamicKind::Address => "address",
                    DynamicKind::Prefix => "prefix",
                };
                format!("{src}:inet:sparewall:{oname}")
            })
        })
        .collect()
}

/// A WAN's IPv6 (#213):
///
/// - **`dhcpv6`:** router advertisements give the default route, and an
///   address by SLAAC when they carry a prefix; the DHCPv6 client starts
///   in managed mode on the first one, whatever its M flag says
///   (`DHCPv6Client=always`), and asks for an address (IA_NA) and a
///   delegated prefix (IA_PD) of the length the document names. Its DUID
///   is the WAN's MAC (DUID-LL), so a reboot keeps the lease and prefix.
/// - **`ra`:** router advertisements only, without DHCPv6.
/// - **`static`:** the address (in `[Network]`) and a route to the
///   gateway.
///
/// A pair's lease link (`lease`: the network's `vrid`, #215) presents
/// one DHCPv6 client from either node: see [`vmac_link`].
fn wan_ipv6_sections(
    ini: &mut Ini,
    doc: &Document,
    name: &str,
    v6: &NetworkIpv6,
    lease: Option<u8>,
) {
    let sets = ipv6_nft_sets(doc, name);
    match v6.mode {
        Ipv6Mode::Dhcpv6 | Ipv6Mode::Ra => {
            let dhcpv6 = v6.mode == Ipv6Mode::Dhcpv6;
            ini.section("IPv6AcceptRA")
                .set("DHCPv6Client", if dhcpv6 { "always" } else { "no" })
                .set("UseDNS", "yes")
                .set("RouteMetric", WAN_METRIC);
            if !sets.is_empty() {
                ini.set("NFTSet", sets.join(" "));
            }
            if dhcpv6 {
                ini.section("DHCPv6")
                    .set("DUIDType", "link-layer")
                    .set("UseDelegatedPrefix", "yes")
                    .set(
                        "PrefixDelegationHint",
                        format!("::/{}", v6.prefix_length.unwrap_or(DEFAULT_PREFIX_LENGTH)),
                    )
                    .set("UseDNS", "yes")
                    .set("SendHostname", "no");
                if let Some(vrid) = lease {
                    // DUID-LL (RFC 8415, 11.4: hardware type 1, Ethernet)
                    // from the virtual MAC, whichever link's networkd
                    // would pick; a fixed IAID, since networkd derives one
                    // from the node's interface by default; and no
                    // Release when the old master stops, so the new one
                    // is offered the same lease and prefix.
                    ini.set("DUIDRawData", format!("00:01:{}", Document::vrrp_mac(vrid)))
                        .set("IAID", vrid)
                        .set("SendRelease", "no");
                }
                // The node's own address may come from IA_NA instead. A
                // WAN's prefix object is the link's, from the RAs, as an
                // IPv4 WAN's is its subnet: the delegated prefix is the
                // inside networks', whose prefix objects hold their /64s
                // (#214).
                let own: Vec<&String> = sets.iter().filter(|s| s.starts_with("address:")).collect();
                if !own.is_empty() {
                    ini.set(
                        "NFTSet",
                        own.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" "),
                    );
                }
            }
        }
        Ipv6Mode::Static => {
            if let Some(gw) = v6.gateway {
                ini.section("Route")
                    .set("Gateway", gw)
                    .set("Metric", WAN_METRIC);
            }
        }
        Ipv6Mode::Delegated => {}
    }
}

/// The `[DHCPv4]` section of a network's DHCP client.
fn dhcp_client(ini: &mut Ini, doc: &Document, name: &str, net: &Network) {
    ini.section("DHCPv4")
        .set("UseDNS", "yes")
        .set("SendHostname", "no")
        .set(
            "RouteMetric",
            if net.role == NetworkRole::Wan {
                WAN_METRIC
            } else {
                1024
            },
        );
    // Dynamic objects filled from this network's leased address.
    let sets: Vec<String> = doc
        .objects
        .iter()
        .filter_map(|(oname, o)| {
            let d = o.dynamic.as_ref()?;
            // An ipv6 object's is the DHCPv6 client's and the RAs'.
            (d.network == name && o.kind == ObjectKind::Ipv4).then(|| {
                let src = match d.source {
                    DynamicKind::Address => "address",
                    DynamicKind::Prefix => "prefix",
                };
                format!("{src}:inet:sparewall:{oname}")
            })
        })
        .collect();
    if !sets.is_empty() {
        ini.set("NFTSet", sets.join(" "));
    }
}

/// The public side of a pair's WAN with private node addresses (#54,
/// #176): a macvlan with the VRRP virtual MAC on the WAN link, so the ISP
/// sees one MAC whichever node is the master.
///
/// - **One lease for the pair:** it runs the DHCP client. networkd
///   leaves it down (`ActivationPolicy=manual`); the coordinator brings
///   it up on the master only, so the ISP also sees one client ID.
/// - **A static block:** keepalived puts the gateway addresses and the
///   public default route on it. It is up on both nodes, since the
///   kernel refuses a route on a link that is down and keepalived adds
///   it the moment it becomes master. The backup's has no address, and
///   no IPv6 or none that sends (see the sysctl file), so it never sends a
///   frame from the virtual MAC.
fn vmac_link(doc: &Document, name: &str, net: &Network, out: &mut Rendered) {
    let Some(vrid) = net.vrid else { return };
    let leased = doc.leased_wan(name).is_some();
    let mut nd = Ini::new();
    nd.section("NetDev")
        .set("Name", LEASE_IFACE)
        .set("Kind", "macvlan")
        .set("MACAddress", Document::vrrp_mac(vrid))
        .set(
            "Description",
            if leased {
                "Sparewall pair WAN lease"
            } else {
                "Sparewall pair WAN gateway addresses"
            },
        );
    nd.section("MACVLAN").set("Mode", "bridge");
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{LEASE_IFACE}.netdev"),
        nd.build(),
    );
    let mut nn = Ini::new();
    nn.section("Match").set("Name", LEASE_IFACE);
    if !leased {
        nn.section("Link").set("RequiredForOnline", "no");
        // Nothing of its own: keepalived's addresses and route, which
        // networkd keeps.
        nn.section("Network")
            .set("LinkLocalAddressing", "no")
            .set("IPv6AcceptRA", "no")
            .set("KeepConfiguration", "yes");
        if net.ipv6.is_some() {
            // Not a router on this link, before it is up: the backup's
            // must join no multicast group, which the kernel would report
            // from the virtual MAC (#215; see the sysctl file).
            nn.set("IPv6Forwarding", "no");
        }
        out.add(
            Subsystem::Networkd,
            format!("40-sparewall-{LEASE_IFACE}.network"),
            nn.build(),
        );
        return;
    }
    nn.section("Link")
        .set("ActivationPolicy", "manual")
        .set("RequiredForOnline", "no");
    // IPv6 too (#215), since the link is the master's alone: DHCPv6 or
    // the router advertisements, or a static address that moves with the
    // gateway.
    let v6 = net.ipv6.as_ref();
    let mode = v6.map(|v| v.mode);
    let accept_ra = matches!(mode, Some(Ipv6Mode::Dhcpv6 | Ipv6Mode::Ra));
    nn.section("Network")
        .set("DHCP", "ipv4")
        .set("LinkLocalAddressing", if accept_ra { "ipv6" } else { "no" })
        .set("IPv6AcceptRA", if accept_ra { "yes" } else { "no" });
    let static_v6 = v6.filter(|v| v.mode == Ipv6Mode::Static);
    let static_addr = static_v6.and_then(|v| Some((v.vip?, v.prefix?)));
    if let Some((vip, p)) = static_addr {
        // Not checked for duplicates: it moves between the nodes.
        nn.section("Address")
            .set("Address", format!("{vip}/{}", p.0.prefix_len()))
            .set("DuplicateAddressDetection", "none");
    }
    dhcp_client(&mut nn, doc, name, net);
    // The same client ID from either node, and the lease kept for the
    // next master when this one stops.
    nn.set("ClientIdentifier", "mac").set("SendRelease", "no");
    if let Some(v6) = v6 {
        wan_ipv6_sections(&mut nn, doc, name, v6, Some(vrid));
    }
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{LEASE_IFACE}.network"),
        nn.build(),
    );
}

/// A pair's inside network's IPv6 gateway (#215): a macvlan on the
/// network's link with the network's IPv6 VRRP virtual MAC and
/// [`IPV6_GATEWAY`], which networkd leaves down
/// (`ActivationPolicy=manual`) and the coordinator brings up on the master
/// only, as it does the lease link. Only the master advertises, so hosts
/// keep one router, at one address and MAC, across a failover. It has no
/// other address: the node routes the /64 there and needs none of its
/// own.
fn ipv6_gateway_link(doc: &Document, name: &str, net: &Network, out: &mut Rendered) {
    let (Some(link), Some(v6), Some(vrid)) = (doc.ipv6_gateway_iface(name), &net.ipv6, net.vrid)
    else {
        return;
    };
    let mut nd = Ini::new();
    nd.section("NetDev")
        .set("Name", &link)
        .set("Kind", "macvlan")
        .set("MACAddress", Document::vrrp6_mac(vrid))
        .set(
            "Description",
            format!("Sparewall pair IPv6 gateway for {name}"),
        );
    nd.section("MACVLAN").set("Mode", "bridge");
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{link}.netdev"),
        nd.build(),
    );
    let mut nn = Ini::new();
    nn.section("Match").set("Name", &link);
    nn.section("Link")
        .set("ActivationPolicy", "manual")
        .set("RequiredForOnline", "no");
    nn.section("Network")
        .set("LinkLocalAddressing", "no")
        .set("IPv6AcceptRA", "no")
        .set("IPv6SendRA", "yes");
    if v6.mode == Ipv6Mode::Delegated {
        nn.set("DHCPPrefixDelegation", "yes");
    }
    // Not checked for duplicates: it moves between the nodes, and for a
    // moment at a failover both may hold it.
    nn.section("Address")
        .set("Address", format!("{IPV6_GATEWAY}/64"))
        .set("DuplicateAddressDetection", "none");
    inside_ipv6_sections(&mut nn, doc, name, v6, true);
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{link}.network"),
        nn.build(),
    );
}

fn sync_tunnel(doc: &Document, node: &str, out: &mut Rendered) {
    let Some(peer) = doc.peer_of(node) else {
        return;
    };
    let Some(peer_key) = doc.cluster.sync_keys.get(peer) else {
        // Not paired yet: the tunnel comes up once both keys are in the
        // document.
        return;
    };
    let Some(sync_net) = doc.cluster.sync_network.as_deref() else {
        return;
    };
    let Some(peer_addr) = doc
        .networks
        .get(sync_net)
        .and_then(|n| n.addresses.get(peer))
    else {
        return;
    };
    let port = doc.cluster.sync_port.unwrap_or(SYNC_TUNNEL_PORT);
    let mut nd = Ini::new();
    nd.section("NetDev")
        .set("Name", SYNC_TUNNEL_IFACE)
        .set("Kind", "wireguard")
        .set("Description", "Sparewall pair sync tunnel");
    nd.section("WireGuard")
        .set("PrivateKeyFile", SYNC_KEY_RUNTIME)
        .set("ListenPort", port);
    let peer_tunnel = sync_tunnel_addr(doc, peer).expect("peer is a node");
    let wp = nd
        .section("WireGuardPeer")
        .set("PublicKey", peer_key)
        .set("Endpoint", format!("{}:{port}", peer_addr.0.addr()))
        .set("AllowedIPs", format!("{}/32", peer_tunnel.addr()))
        .set("PersistentKeepalive", 5);
    // Rosenpass's key (#497): all zeros, WireGuard's "none", until the
    // first exchange, so a netdev networkd recreates reads the live key.
    if crate::rosenpass::ends(doc, node).is_some() {
        wp.set("PresharedKeyFile", crate::SYNC_PSK_RUNTIME);
    }
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{SYNC_TUNNEL_IFACE}.netdev"),
        nd.build(),
    );
    let mut nn = Ini::new();
    nn.section("Match").set("Name", SYNC_TUNNEL_IFACE);
    nn.section("Link").set("RequiredForOnline", "no");
    nn.section("Network")
        .set(
            "Address",
            sync_tunnel_addr(doc, node).expect("node is a node"),
        )
        .set("LinkLocalAddressing", "no")
        .set("IPv6AcceptRA", "no");
    out.add(
        Subsystem::Networkd,
        format!("40-sparewall-{SYNC_TUNNEL_IFACE}.network"),
        nn.build(),
    );
}

fn remote_access(doc: &Document, name: &str, vpn: &Vpn, out: &mut Rendered) {
    let marked = !doc.site_source_wans().is_empty();
    let mut nd = Ini::new();
    nd.section("NetDev")
        .set("Name", name)
        .set("Kind", "wireguard")
        .set("Description", format!("Sparewall remote-access VPN {name}"));
    nd.section("WireGuard")
        .set(
            "PrivateKeyFile",
            format!("{KEY_DIR}/{}", crate::vpn_key_file(name)),
        )
        .set("ListenPort", vpn.listen_port);
    if marked {
        nd.set("FirewallMark", sparewall_config::topology::VPN_FWMARK);
    }
    for (pname, peer) in &vpn.peers {
        nd.section("WireGuardPeer")
            .set("PublicKey", &peer.public_key)
            .set(
                "AllowedIPs",
                peer.addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            );
        nd.opt("Endpoint", peer.endpoint.as_deref());
        nd.opt("PersistentKeepalive", peer.keepalive);
        // A site-to-site peer's networks are routed through the tunnel.
        // (A road warrior's address is in the tunnel's own subnet.)
        if peer.endpoint.is_some() {
            nd.set("RouteTable", "main");
        }
        if peer.preshared_key.is_some() {
            nd.set(
                "PresharedKeyFile",
                format!("{KEY_DIR}/{}", crate::vpn_psk_file(name, pname)),
            );
        }
    }
    out.add(
        Subsystem::Networkd,
        format!("50-sparewall-{name}.netdev"),
        nd.build(),
    );
    let mut nn = Ini::new();
    nn.section("Match").set("Name", name);
    nn.section("Link").set("RequiredForOnline", "no");
    nn.section("Network");
    for a in &vpn.addresses {
        nn.set("Address", a);
    }
    nn.set("LinkLocalAddressing", "no")
        .set("IPv6AcceptRA", "no");
    if marked {
        // Its packets look up the table keepalived fills on the master,
        // then (empty, on the backup) the main table.
        nn.section("RoutingPolicyRule")
            .set("FirewallMark", sparewall_config::topology::VPN_FWMARK)
            .set("Table", sparewall_config::topology::VPN_TABLE)
            .set("Priority", 1000);
    }
    out.add(
        Subsystem::Networkd,
        format!("50-sparewall-{name}.network"),
        nn.build(),
    );
}

/// A WireGuard client (#149): everything through the peer goes to the
/// client's own routing table, which only the routed networks' traffic
/// reaches, by rules on the interfaces it arrives on. Their traffic to
/// this node's own networks keeps the main table, which is looked up
/// first without its default route; the node's own traffic never meets
/// the rules. With `route.destinations`, the same rules reach that table
/// only for the marked traffic, which is that traffic to those
/// destinations, and the rest keeps the WAN. In a pair only the master's
/// interface is up (the coordinator brings it up and down with the role),
/// so the service sees one client.
fn vpn_client(
    doc: &Document,
    name: &str,
    c: &sparewall_config::model::VpnClient,
    out: &mut Rendered,
) {
    let table = doc.vpn_client_table(name).expect("a client");
    let mut nd = Ini::new();
    nd.section("NetDev")
        .set("Name", name)
        .set("Kind", "wireguard")
        .set("Description", format!("Sparewall VPN client {name}"));
    nd.section("WireGuard").set(
        "PrivateKeyFile",
        format!("{KEY_DIR}/{}", crate::vpn_client_key_file(name)),
    );
    nd.section("WireGuardPeer")
        .set("PublicKey", &c.peer.public_key)
        .set("Endpoint", &c.peer.endpoint)
        .set("AllowedIPs", "0.0.0.0/0")
        .set("PersistentKeepalive", c.peer.keepalive.unwrap_or(25))
        .set("RouteTable", table);
    if c.peer.preshared_key.is_some() {
        nd.set(
            "PresharedKeyFile",
            format!("{KEY_DIR}/{}", crate::vpn_client_psk_file(name)),
        );
    }
    out.add(
        Subsystem::Networkd,
        format!("50-sparewall-{name}.netdev"),
        nd.build(),
    );
    let mut nn = Ini::new();
    nn.section("Match").set("Name", name);
    nn.section("Link").set("RequiredForOnline", "no");
    if doc.is_pair() {
        nn.set("ActivationPolicy", "manual");
    }
    nn.section("Network");
    for a in &c.addresses {
        nn.set("Address", a);
    }
    nn.set("LinkLocalAddressing", "no")
        .set("IPv6AcceptRA", "no");
    let mut priority = sparewall_config::topology::VPN_CLIENT_RULE_PRIORITY;
    // Only marked connections use the tunnel when destinations are set.
    let marked = c.route.destinations.is_some();
    for n in &c.route.networks {
        let Some(iface) = doc.network_iface(n) else {
            continue;
        };
        nn.section("RoutingPolicyRule")
            .set("IncomingInterface", iface)
            .set("Table", "main")
            .set("SuppressPrefixLength", 0)
            .set("Priority", priority);
        nn.section("RoutingPolicyRule")
            .set("IncomingInterface", iface)
            .set("Table", table);
        if marked {
            // Masked, so a connection's priority and schedule bits, which
            // a policy rule also puts in the mark, do not hide the choice.
            nn.set("FirewallMark", format!("{DEST_MARK:#x}/{DEST_MARK:#x}"));
        }
        nn.set("Priority", priority + 1);
        priority += 2;
    }
    out.add(
        Subsystem::Networkd,
        format!("50-sparewall-{name}.network"),
        nn.build(),
    );
}

pub(crate) fn render_bootstrap(id: &Identity, out: &mut Rendered) {
    let m = &id.management;
    let mut link = Ini::new();
    link.section("Match");
    match_hw(&mut link, &m.nic);
    link.section("Link").set("Name", BOOTSTRAP_PORT);
    out.add(
        Subsystem::Networkd,
        format!("10-sparewall-{BOOTSTRAP_PORT}.link"),
        link.build(),
    );

    let addressing = |ini: &mut Ini| {
        match &m.address {
            Some(a) => {
                ini.set("Address", a);
                for d in &m.dns {
                    ini.set("DNS", d);
                }
            }
            None => {
                ini.set("DHCP", "ipv4");
            }
        }
        ini.set("LinkLocalAddressing", "ipv6")
            .set("IPv6AcceptRA", "no");
        if let Some(gw) = m.gateway {
            ini.section("Route").set("Gateway", gw);
        }
    };

    let mut pn = Ini::new();
    pn.section("Match").set("Name", BOOTSTRAP_PORT);
    pn.section("Network");
    pn.set("LLDP", "yes").set("EmitLLDP", "nearest-bridge");
    match m.vlan {
        Some(vlan) => {
            pn.set("VLAN", BOOTSTRAP_VLAN)
                .set("LinkLocalAddressing", "no")
                .set("IPv6AcceptRA", "no");
            let mut nd = Ini::new();
            nd.section("NetDev")
                .set("Name", BOOTSTRAP_VLAN)
                .set("Kind", "vlan");
            nd.section("VLAN").set("Id", vlan);
            out.add(
                Subsystem::Networkd,
                format!("30-sparewall-{BOOTSTRAP_VLAN}.netdev"),
                nd.build(),
            );
            let mut nn = Ini::new();
            nn.section("Match").set("Name", BOOTSTRAP_VLAN);
            nn.section("Network");
            addressing(&mut nn);
            out.add(
                Subsystem::Networkd,
                format!("30-sparewall-{BOOTSTRAP_VLAN}.network"),
                nn.build(),
            );
            out.meta.required_links.push(BOOTSTRAP_VLAN.into());
        }
        None => addressing(&mut pn),
    }
    out.add(
        Subsystem::Networkd,
        format!("20-sparewall-{BOOTSTRAP_PORT}.network"),
        pn.build(),
    );
    out.meta.required_links.push(BOOTSTRAP_PORT.into());
    out.meta.required_links.sort();
}

/// The interface management traffic arrives on in bootstrap mode.
pub fn bootstrap_iface(id: &Identity) -> &'static str {
    if id.management.vlan.is_some() {
        BOOTSTRAP_VLAN
    } else {
        BOOTSTRAP_PORT
    }
}
