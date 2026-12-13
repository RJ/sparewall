//! The `inet sparewall` table (design: "Firewall: zones plus raw rules").
//!
//! The rendered script holds only the table body. At activation the nft
//! adapter prepends a prelude, computed from the live table, that flushes
//! and deletes the coordinator-owned chains and sets, except the sets
//! networkd fills (`Meta::preserved_sets`), so one `nft -f` transaction
//! swaps the whole policy without `flush ruleset`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use sparewall_config::identity::Identity;
use sparewall_config::model::*;
use sparewall_config::topology::{DEST_MARK, SELF_ZONE, SYNC_TUNNEL_IFACE, SYNC_TUNNEL_PORT};

use crate::{Error, Rendered, Subsystem};

pub const TABLE: &str = "sparewall";
pub const SCRIPT: &str = "sparewall.nft";
/// TCP ports the anti-lockout rule keeps open from management.
pub const ANTI_LOCKOUT_PORTS: &[u16] = &[22, 443];

/// UDP ports dropped from the WAN whatever the policies say (#363): DNS,
/// DHCP and NTP. TCP 53 too.
pub const WAN_NEVER_UDP: &[u16] = &[53, 67, 123];

fn q(s: &str) -> String {
    format!("\"{s}\"")
}

fn set_lit<I: IntoIterator<Item = String>>(items: I) -> String {
    let v: Vec<String> = items.into_iter().collect();
    if v.len() == 1 {
        v.into_iter().next().unwrap()
    } else {
        format!("{{ {} }}", v.join(", "))
    }
}

fn ifset(ifaces: &[String]) -> String {
    set_lit(ifaces.iter().map(|i| q(i)))
}

fn match_items(m: &Match) -> Vec<String> {
    let item = |i: &MatchItem| match i {
        MatchItem::Number(n) => n.to_string(),
        MatchItem::Text(s) => s.clone(),
    };
    match m {
        Match::Number(n) => vec![n.to_string()],
        Match::Text(s) => vec![s.clone()],
        Match::List(l) => l.iter().map(item).collect(),
    }
}

fn match_expr(m: &Match) -> String {
    set_lit(match_items(m))
}

/// Addresses as nft can match them: an anonymous set can't hold a named
/// one (#259), so the literals together are one match and each `@object`
/// is a match of its own. A packet matches the list when it matches any of
/// them, so a rule renders a line for each (see [`rule_lines`]).
fn addr_groups(items: Vec<String>) -> Vec<String> {
    let (objects, literals): (Vec<String>, Vec<String>) =
        items.into_iter().partition(|i| i.starts_with('@'));
    let mut groups = Vec::new();
    if !literals.is_empty() {
        groups.push(set_lit(literals));
    }
    groups.extend(objects);
    groups
}

/// Every pairing of a source and a destination match, either of which may
/// be absent (`[None]`).
fn cross(src: &[Option<String>], dst: &[Option<String>]) -> Vec<(Option<String>, Option<String>)> {
    src.iter()
        .flat_map(|s| dst.iter().map(move |d| (s.clone(), d.clone())))
        .collect()
}

fn limit_expr(l: &str) -> String {
    let mut words = l.split_whitespace();
    let rate = words.next().unwrap_or_default();
    let rest: Vec<&str> = words.collect();
    match rest.as_slice() {
        ["burst", n] => format!("limit rate {rate} burst {n} packets"),
        _ => format!("limit rate {rate}"),
    }
}

fn verdict(a: Action) -> &'static str {
    match a {
        Action::Accept => "accept",
        Action::Drop => "drop",
        Action::Reject => "reject",
    }
}

fn log_group(doc: &Document) -> u16 {
    doc.logging.as_ref().and_then(|l| l.group).unwrap_or(0)
}

/// Chain name for a zone pair.
pub fn pair_chain(from: &str, to: &str) -> String {
    match (from, to) {
        (f, SELF_ZONE) => format!("in_{f}"),
        (SELF_ZONE, t) => format!("out_{t}"),
        (f, t) => format!("fwd_{f}_{t}"),
    }
}

struct Script {
    sets: String,
    chains: Vec<(String, String)>,
}

impl Script {
    fn chain(&mut self, name: &str, body: String) {
        self.chains.push((name.to_string(), body));
    }

    fn build(self) -> String {
        let mut s = String::from(crate::HEADER);
        writeln!(s, "table inet {TABLE} {{").unwrap();
        s.push_str(&self.sets);
        for (name, body) in self.chains {
            writeln!(s, "\tchain {name} {{").unwrap();
            for line in body.lines() {
                writeln!(s, "\t\t{line}").unwrap();
            }
            writeln!(s, "\t}}").unwrap();
        }
        s.push_str("}\n");
        s
    }
}

/// A rule's lines: one without addresses, or one per family its
/// addresses and protocol allow (#211, #212), each with that family's
/// addresses (`ip saddr`, `ip6 saddr`), and within a family one per pairing
/// of its source and destination matches ([`addr_groups`], #259).
/// Splitting doesn't change what matches: every line has the rule's
/// verdict, a packet is of one family, and one that matches a line ends
/// there. A `limit` would be each line's, so validation refuses one on a
/// rule that needs more than a line per family.
fn rule_lines(doc: &Document, pair: &str, name: &str, r: &Rule, tail: Option<&str>) -> Vec<String> {
    if r.src.is_none() && r.dst.is_none() {
        return vec![rule_line(doc, pair, name, r, None, None, tail)];
    }
    let split = |m: &Option<Match>| m.as_ref().map(|m| doc.split_families(m));
    let (src, dst) = (split(&r.src), split(&r.dst));
    let proto = r.proto.as_deref();
    let mut lines = Vec::new();
    for (six, fam, other) in [(false, "ip", "icmpv6"), (true, "ip6", "icmp")] {
        let pick = |m: &Option<(Vec<String>, Vec<String>)>| -> Option<Option<Vec<String>>> {
            match m {
                None => Some(None),
                Some((v4, v6)) => {
                    let items = if six { v6 } else { v4 };
                    (!items.is_empty()).then(|| Some(items.clone()))
                }
            }
        };
        let (Some(s), Some(d)) = (pick(&src), pick(&dst)) else {
            continue;
        };
        if proto == Some(other) {
            continue;
        }
        let addr = |dir: &str, items: Option<Vec<String>>| -> Vec<Option<String>> {
            match items {
                None => vec![None],
                Some(i) => addr_groups(i)
                    .into_iter()
                    .map(|g| Some(format!("{fam} {dir} {g}")))
                    .collect(),
            }
        };
        for (s, d) in cross(&addr("saddr", s), &addr("daddr", d)) {
            lines.push(rule_line(doc, pair, name, r, s, d, tail));
        }
    }
    lines
}

/// One rendered rule line, with its source and destination matches.
/// With a `tail`, the line ends with it in place of the rule's limit,
/// counter, log and verdict: the same matches, another action.
fn rule_line(
    doc: &Document,
    pair: &str,
    name: &str,
    r: &Rule,
    src: Option<String>,
    dst: Option<String>,
    tail: Option<&str>,
) -> String {
    let mut parts: Vec<String> = Vec::new();
    let proto = r.proto.as_deref();
    let has_ports = r.sport.is_some() || r.dport.is_some();
    match proto {
        Some(p) if has_ports => {
            // `tcp dport` implies the protocol.
            if let Some(s) = &r.sport {
                parts.push(format!("{p} sport {}", match_expr(s)));
            }
            if let Some(d) = &r.dport {
                parts.push(format!("{p} dport {}", match_expr(d)));
            }
        }
        Some("icmp" | "icmpv6") if !r.icmp_type.is_empty() => {}
        Some(p) => parts.push(format!("meta l4proto {p}")),
        None => {}
    }
    // Addresses go first for readability.
    let mut addr: Vec<String> = src.into_iter().chain(dst).collect();
    addr.append(&mut parts);
    let mut parts = addr;
    if !r.icmp_type.is_empty() {
        parts.push(format!(
            "{} type {}",
            if proto == Some("icmpv6") {
                "icmpv6"
            } else {
                "icmp"
            },
            set_lit(r.icmp_type.iter().cloned())
        ));
    }
    if let Some(t) = tail {
        parts.push(t.into());
        return parts.join(" ");
    }
    if let Some(l) = &r.limit {
        parts.push(limit_expr(l));
    }
    // A priority marks the connection (#329): its class in the mark's top
    // byte, the rest (a schedule's bits, #331) kept.
    if let Some(p) = r.priority {
        parts.push(format!(
            "ct mark set ct mark and {:#010x} or {:#010x}",
            !PRIORITY_MARKS,
            sparewall_config::qos::priority_mark(p)
        ));
    }
    parts.push("counter".into());
    if r.log {
        parts.push(format!(
            "log group {} prefix {}",
            log_group(doc),
            q(&format!("{pair}:{name} "))
        ));
    }
    parts.push(verdict(r.action).into());
    parts.push(format!("comment {}", q(&format!("rule:{pair}:{name}"))));
    parts.join(" ")
}

/// A rule on a schedule (#331). Its lines are in its own chain,
/// `sched_rule_N`, which its place in the zone pair's chain reaches
/// through a gate, `sched_on_N`: empty while the schedule is off, a jump
/// to the rule's chain while it is on ([`schedule_script`]). Only the
/// gates change when a schedule starts or ends.
///
/// One that drops or rejects also cuts the connections already open
/// when its schedule starts, but only those it would have caught: each
/// connection that reaches its place in the pair's chain and matches it
/// is marked with the rule's bit of the conntrack mark (`mark`), so one
/// an earlier rule accepted is left alone. The forward chain sends the
/// established packets of marked connections, before it accepts them,
/// to the rule's second gate, `sched_cut_N`, which drops or rejects them
/// while the schedule is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scheduled<'a> {
    pub schedule: &'a str,
    /// The zone pair, `from->to`, and the rule's name.
    pub pair: &'a str,
    pub rule: &'a str,
    /// The number in its chains' names.
    pub n: usize,
    /// For one that drops or rejects, its bit of the conntrack mark.
    pub mark: Option<u32>,
    pub action: Action,
}

/// The conntrack mark's bits priorities use (#329): the DSCP and its
/// flag, the top byte.
pub const PRIORITY_MARKS: u32 = 0xff00_0000;

/// The `priorities` chain (#329): each packet leaving by the WAN of a
/// connection a rule gave a priority carries that priority's DSCP, so the
/// WAN's CAKE queues it in its tin. Downloads get theirs on the WAN's
/// ingress, from the same mark (sparewalld's ctinfo). Empty without one.
fn priority_chain(doc: &Document) -> String {
    use sparewall_config::qos::{DSCP_MARK, DSCP_SET, dscp, priority_mark};
    let used: std::collections::BTreeSet<_> = doc
        .policy
        .values()
        .flat_map(|p| p.rules.values())
        .filter_map(|r| r.priority)
        .collect();
    let wan: Vec<String> = doc
        .networks
        .iter()
        .filter(|(_, n)| n.role == sparewall_config::model::NetworkRole::Wan)
        .filter_map(|(name, _)| doc.zone_of_network(name))
        .flat_map(|z| doc.zone_ifaces(z))
        .collect();
    if used.is_empty() || wan.is_empty() {
        return String::new();
    }
    let mut out = String::new();
    for p in used {
        let (_, name) = dscp(p);
        let class = serde_json::to_value(p)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        for fam in ["ip", "ip6"] {
            writeln!(
                out,
                "oifname {} ct mark and {:#010x} == {:#010x} {fam} dscp set {name} comment {}",
                ifset(&wan),
                DSCP_MARK | DSCP_SET,
                priority_mark(p),
                q(&format!("priority:{class}"))
            )
            .unwrap();
        }
    }
    out
}

/// The `caps` chain (#330): each packet leaving by a link with caps goes
/// to its device's HTB class, with `meta priority`, which HTB takes as
/// the class. Downloads by the destination on an inside network's link,
/// uploads by the source on the WAN's, before the source NAT. A
/// network's `device_cap` by the address's class in `caps_4`, or for
/// IPv6 in `caps_6`; then a named device's own cap, through its sets, in
/// its place, both ways: a named device capped one way only goes to the
/// default class the other, not to its address's. Anything else goes to
/// the tree's default class.
///
/// A `device_cap` host's IPv6 addresses share its IPv4 address's class,
/// by its MAC: `learn_caps`, in prerouting, puts a MAC sending from a
/// capped IPv4 address in `caps_mac` with the address's class (a
/// reservation's MAC is there from the start), and an IPv6 address a MAC
/// in `caps_mac` sends from in `caps_6` with the MAC's class. Each stays
/// an hour after its last packet; a MAC's IPv6 packets keep it too, so a
/// host that stops sending IPv4 stays capped. `meta priority` carries the class from
/// the lookup to the update, and is cleared after. A learned class isn't
/// replaced by the next packet: sparewalld takes a MAC out once DHCP has
/// leased it an address of another class, and its IPv6 addresses with it.
/// A host that has sent nothing over IPv4 yet isn't capped over IPv6.
fn caps_chain(doc: &Document, sc: &mut Script) -> String {
    use sparewall_config::caps::{
        DEFAULT_MINOR, LEARN_MACS, LEARN_TIMEOUT, LEARN_V6, Who, capped, classid,
        device_cap_ifaces, reserved_macs, trees,
    };
    let caps = capped(doc);
    let addrs: Vec<String> = caps
        .iter()
        .filter_map(|c| match c.who {
            Who::Address(a) => Some(format!("{a} : {}", classid(c.minor))),
            Who::Device(_) => None,
        })
        .collect();
    if !addrs.is_empty() {
        writeln!(
            sc.sets,
            "\tmap caps_4 {{\n\t\ttype ipv4_addr : classid\n\t\telements = {{ {} }}\n\t}}",
            addrs.join(", ")
        )
        .unwrap();
        let reserved: Vec<String> = reserved_macs(doc)
            .into_iter()
            .map(|(mac, m)| format!("{mac} : {}", classid(m)))
            .collect();
        write!(
            sc.sets,
            "\tmap caps_mac {{\n\t\ttype ether_addr : classid\n\t\tsize {}\n\t\tflags dynamic,timeout\n",
            LEARN_MACS + reserved.len()
        )
        .unwrap();
        if !reserved.is_empty() {
            writeln!(sc.sets, "\t\telements = {{ {} }}", reserved.join(", ")).unwrap();
        }
        sc.sets.push_str("\t}\n");
        writeln!(
            sc.sets,
            "\tmap caps_6 {{\n\t\ttype ipv6_addr : classid\n\t\tsize {LEARN_V6}\n\t\tflags dynamic,timeout\n\t}}"
        )
        .unwrap();
        let ifaces = device_cap_ifaces(doc);
        if !ifaces.is_empty() {
            let ifs = ifset(&ifaces);
            sc.chain(
                "learn_caps",
                format!(
                    "type filter hook prerouting priority mangle; policy accept;\n\
                     iifname {ifs} meta priority set ip saddr map @caps_4 \
                     update @caps_mac {{ ether saddr timeout {LEARN_TIMEOUT} : meta priority }} \
                     meta priority set 0\n\
                     iifname {ifs} ip6 saddr != {{ ::, fe80::/10 }} \
                     meta priority set ether saddr map @caps_mac \
                     update @caps_mac {{ ether saddr timeout {LEARN_TIMEOUT} : meta priority }} \
                     update @caps_6 {{ ip6 saddr timeout {LEARN_TIMEOUT} : meta priority }} \
                     meta priority set 0\n"
                ),
            );
        }
    }
    let mut out = String::new();
    for t in trees(doc) {
        let (ifaces, dir) = if t.wan {
            let ifs = doc
                .zone_of_network(&t.network)
                .map(|z| doc.zone_ifaces(z))
                .unwrap_or_default();
            (ifs, "saddr")
        } else {
            let ifs: Vec<String> = doc
                .network_iface(&t.network)
                .map(str::to_string)
                .into_iter()
                .chain(doc.ipv6_gateway_iface(&t.network))
                .collect();
            (ifs, "daddr")
        };
        if ifaces.is_empty() {
            continue;
        }
        let ifs = ifset(&ifaces);
        let minors: std::collections::BTreeSet<u16> = t.classes.iter().map(|c| c.minor).collect();
        let mapped = caps.iter().any(|c| minors.contains(&c.minor) && !c.named());
        if mapped {
            writeln!(out, "oifname {ifs} meta priority set ip {dir} map @caps_4").unwrap();
            writeln!(out, "oifname {ifs} meta priority set ip6 {dir} map @caps_6").unwrap();
        }
        for c in &caps {
            if let Who::Device(name) = &c.who {
                // Not capped this way: out of its address's class, if the
                // map put it in one.
                let class = if minors.contains(&c.minor) {
                    classid(c.minor)
                } else if mapped {
                    classid(DEFAULT_MINOR)
                } else {
                    continue;
                };
                let (s4, s6) = sparewall_config::devices::set_names(name);
                writeln!(
                    out,
                    "oifname {ifs} ip {dir} @{s4} meta priority set {class}"
                )
                .unwrap();
                writeln!(
                    out,
                    "oifname {ifs} ip6 {dir} @{s6} meta priority set {class}"
                )
                .unwrap();
            }
        }
    }
    out
}

/// The conntrack mark's bits that scheduled rules use: 8 to 23, clear of
/// the top byte, which QoS's priorities take (#329), and of the low byte.
pub const SCHEDULE_MARKS: u32 = 0x00ff_ff00;

/// The chains whose rules change as schedules start and end, by prefix:
/// the drift check leaves their contents alone.
pub const SCHEDULE_GATES: [&str; 2] = ["sched_on_", "sched_cut_"];

/// The document's rules on a schedule, in the order of `policy` and its
/// rules' names, numbered.
pub fn scheduled(doc: &Document) -> Vec<Scheduled<'_>> {
    let mut out = Vec::new();
    let mut bit = 0;
    for (pair, pol) in &doc.policy {
        for (rule, r) in &pol.rules {
            let Some(schedule) = r.schedule.as_deref() else {
                continue;
            };
            let mark = (r.action != Action::Accept
                && bit < sparewall_config::schedules::MAX_CUTTING)
                .then(|| {
                    bit += 1;
                    1u32 << (7 + bit)
                });
            out.push(Scheduled {
                schedule,
                pair,
                rule,
                n: out.len(),
                mark,
                action: r.action,
            });
        }
    }
    out
}

/// The `nft -f` script that sets every scheduled rule's gates, in one
/// transaction: open for the schedules `on` says are on, shut for the
/// rest.
pub fn schedule_script(doc: &Document, on: impl Fn(&str) -> bool) -> String {
    let mut s = String::new();
    for x in scheduled(doc) {
        let n = x.n;
        writeln!(s, "flush chain inet {TABLE} sched_on_{n}").unwrap();
        if on(x.schedule) {
            writeln!(s, "add rule inet {TABLE} sched_on_{n} jump sched_rule_{n}").unwrap();
        }
        if x.mark.is_some() {
            writeln!(s, "flush chain inet {TABLE} sched_cut_{n}").unwrap();
            if on(x.schedule) {
                writeln!(
                    s,
                    "add rule inet {TABLE} sched_cut_{n} counter {} comment {}",
                    verdict(x.action),
                    q(&format!(
                        "schedule:{}:{}:{}:open",
                        x.schedule, x.pair, x.rule
                    ))
                )
                .unwrap();
            }
        }
    }
    s
}

fn raw_line(name: &str, e: &RawEntry) -> String {
    format!("{} comment {}", e.nft.trim(), q(&format!("raw:{name}")))
}

fn sorted_raw(doc: &Document, pred: impl Fn(&RawAt) -> bool) -> Vec<(&String, &RawEntry)> {
    let mut v: Vec<_> = doc.raw.iter().filter(|(_, e)| pred(&e.at)).collect();
    v.sort_by_key(|(n, e)| (e.order, n.as_str()));
    v
}

fn raw_at_hook(doc: &Document, hook: RawHook) -> String {
    sorted_raw(doc, |a| matches!(a, RawAt::Hook { hook: h } if *h == hook))
        .into_iter()
        .map(|(n, e)| raw_line(n, e) + "\n")
        .collect()
}

fn raw_at_pair(doc: &Document, pair: &str, pos: RawPosition) -> String {
    sorted_raw(
        doc,
        |a| matches!(a, RawAt::Pair { pair: p, position } if p == pair && *position == pos),
    )
    .into_iter()
    .map(|(n, e)| raw_line(n, e) + "\n")
    .collect()
}

const CT_STATE: &str = "ct state vmap { established : accept, related : accept, invalid : drop }\n";
const IPV6_LINK_LOCAL: &str = "meta l4proto ipv6-icmp icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit, nd-router-advert, mld-listener-query, mld2-listener-report } ip6 saddr fe80::/10 accept comment \"ipv6-link-local\"\n";

/// Addresses (elements) of a dynamic object fed from a statically
/// addressed network.
fn static_dynamic_elements(doc: &Document, node: &str, d: &DynamicSource) -> Vec<String> {
    let Some(net) = doc.networks.get(&d.network) else {
        return vec![];
    };
    let mut out = BTreeSet::new();
    match d.source {
        DynamicKind::Address => {
            if let Some(a) = net.addresses.get(node) {
                out.insert(a.0.addr().to_string());
            }
            for v in net.vip.iter().chain(&net.extra_vips) {
                out.insert(v.0.addr().to_string());
            }
        }
        DynamicKind::Prefix => {
            if let Some(s) = doc.subnet(&d.network, node) {
                out.insert(s.to_string());
            }
        }
    }
    out.into_iter().collect()
}

/// A network's prefix, when the document states it (`ipv6.mode: static`).
fn static_ipv6_prefix(doc: &Document, network: &str) -> Option<ipnet::Ipv6Net> {
    let v6 = doc.networks.get(network)?.ipv6.as_ref()?;
    match (v6.mode, v6.prefix) {
        (Ipv6Mode::Static, Some(p)) => Some(p.0.trunc()),
        _ => None,
    }
}

/// The host with suffix `x` in prefix `p`.
fn in_prefix(p: ipnet::Ipv6Net, x: std::net::Ipv6Addr) -> std::net::Ipv6Addr {
    std::net::Ipv6Addr::from(u128::from(p.network()) | u128::from(x))
}

/// Suffixes as addresses in prefix `p`; one that does not parse (which
/// validation refuses) is left out.
fn suffixes_in(p: ipnet::Ipv6Net, sfx: &[String]) -> impl Iterator<Item = String> + '_ {
    sfx.iter().filter_map(move |x| {
        let x: std::net::Ipv6Addr = x.parse().ok()?;
        Some(in_prefix(p, x).to_string())
    })
}

/// Whether a static `ipv6` object names hosts by suffix on a delegated
/// network, whose prefix only the running node knows (#245).
pub fn follows_delegated_prefix(doc: &Document, o: &Object) -> bool {
    o.kind == ObjectKind::Ipv6
        && o.dynamic.is_none()
        && o.suffixes.keys().any(|net| {
            doc.networks
                .get(net)
                .and_then(|n| n.ipv6.as_ref())
                .is_some_and(|v| v.mode == Ipv6Mode::Delegated)
        })
}

/// A static `ipv6` object's elements that the document states: its own,
/// and its hosts by suffix in static prefixes.
fn ipv6_static_elements(doc: &Document, o: &Object) -> Vec<String> {
    let mut e: Vec<String> = o
        .elements
        .iter()
        .map(|e| match e {
            MatchItem::Text(s) => s.clone(),
            MatchItem::Number(n) => n.to_string(),
        })
        .collect();
    for (net, sfx) in &o.suffixes {
        if let Some(p) = static_ipv6_prefix(doc, net) {
            e.extend(suffixes_in(p, sfx));
        }
    }
    e
}

/// What the coordinator keeps in the sets of objects that name hosts by
/// suffix on a delegated network (#245), by set name: the object's
/// static elements, and each suffix in each of its network's /64s in
/// `in_use` (by network, as `2001:db8:0:1::/64`).
pub fn suffix_sets(
    doc: &Document,
    in_use: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeMap<String, BTreeSet<String>> {
    doc.objects
        .iter()
        .filter(|(_, o)| follows_delegated_prefix(doc, o))
        .map(|(name, o)| {
            let mut want: BTreeSet<String> = ipv6_static_elements(doc, o).into_iter().collect();
            for (net, sfx) in &o.suffixes {
                if static_ipv6_prefix(doc, net).is_some() {
                    continue;
                }
                for p in in_use.get(net).into_iter().flatten() {
                    if let Ok(p) = p.parse::<ipnet::Ipv6Net>() {
                        want.extend(suffixes_in(p.trunc(), sfx));
                    }
                }
            }
            (name.clone(), want)
        })
        .collect()
}

/// An ipv6 dynamic object's elements when the document states them: a
/// static network's prefix, or a static WAN's own address. `None` when
/// they are learned at run time.
fn ipv6_dynamic_elements(doc: &Document, node: &str, d: &DynamicSource) -> Option<Vec<String>> {
    let net = doc.networks.get(&d.network)?;
    let v6 = net.ipv6.as_ref()?;
    let prefix = static_ipv6_prefix(doc, &d.network)?;
    match d.source {
        DynamicKind::Prefix => Some(vec![prefix.to_string()]),
        // A pair's static WAN: its address is the vip, on the master
        // (#215).
        DynamicKind::Address if net.role == NetworkRole::Wan => Some(
            v6.addresses
                .get(node)
                .or(v6.vip.as_ref())
                .map(|a| a.to_string())
                .into_iter()
                .collect(),
        ),
        // A pair's inside network: the nodes take no address there
        // (validation refuses one).
        DynamicKind::Address if doc.is_pair() => Some(vec![]),
        // An inside network's: the node is ::1 in its /64 (#214).
        DynamicKind::Address => Some(vec![crate::networkd::node_in_prefix(prefix).to_string()]),
    }
}

/// A pair's WAN with private node addresses (#54), static or leased,
/// as `node` sees it.
struct PrivateWan<'a> {
    /// The network's own link: the private addresses and VRRP.
    link: &'a str,
    /// The link the public side is on: the macvlan with the virtual MAC,
    /// or the network's own for a static block without it (#194).
    public: &'a str,
    /// The private subnet.
    private: ipnet::Ipv4Net,
    /// The static block's gateway address; `None` for a leased WAN.
    vip: Option<std::net::Ipv4Addr>,
    /// The peer's private address.
    peer: std::net::Ipv4Addr,
}

fn private_wans<'a>(doc: &'a Document, node: &str) -> Vec<PrivateWan<'a>> {
    doc.networks
        .iter()
        .filter_map(|(name, n)| {
            let (private, vip) = match (doc.split_wan(name), doc.leased_wan(name)) {
                (Some(p), _) => (p, Some(n.vip?.0.addr())),
                (None, Some(p)) => (p, None),
                (None, None) => return None,
            };
            let peer = n.addresses.get(doc.peer_of(node)?)?;
            Some(PrivateWan {
                link: doc.network_iface(name)?,
                public: doc.public_iface(name)?,
                private,
                vip,
                peer: peer.0.addr(),
            })
        })
        .collect()
}

/// The zones a forward applies from: its `from`, then its hairpin zones.
fn forward_zones(f: &Forward) -> impl Iterator<Item = &str> {
    std::iter::once(f.from.as_deref().unwrap_or("wan")).chain(f.hairpin.iter().map(String::as_str))
}

/// The port a forwarded connection reaches the server on.
fn forward_port(f: &Forward) -> String {
    match f.to_port {
        Some(p) => p.to_string(),
        None => match_expr(&f.dport),
    }
}

/// Forwards reflected for clients on the server's own network: the
/// forward, that network's interface, and the firewall's address there
/// (the gateway address, which moves with the gateway in a pair).
fn same_network_hairpins<'a>(
    doc: &'a Document,
    node: &str,
) -> Vec<(&'a String, &'a Forward, String, std::net::Ipv4Addr)> {
    doc.forwards
        .iter()
        .filter_map(|(name, f)| {
            let net = doc.network_containing(f.to)?;
            let zone = doc.zone_of_network(net)?;
            if !f.hairpin.iter().any(|z| z == zone) {
                return None;
            }
            let n = doc.networks.get(net)?;
            let gw = n.vip.as_ref().or_else(|| n.addresses.get(node))?.0.addr();
            Some((name, f, doc.network_iface(net)?.to_string(), gw))
        })
        .collect()
}

/// A network whose DNS is intercepted (#73).
struct Intercept<'a> {
    network: &'a str,
    iface: String,
    /// The firewall's address on the network: the gateway address in a
    /// pair.
    gateway: std::net::Ipv4Addr,
    /// Where queries go: `to`, or the gateway address (the firewall's own
    /// resolver, which listens there).
    target: std::net::Ipv4Addr,
    /// `to`, a resolver of the site's own.
    to: Option<std::net::Ipv4Addr>,
    /// `to` is on the intercepted network itself.
    same_network: bool,
    ipv6: bool,
    block_dot: bool,
}

fn dns_intercepts<'a>(doc: &'a Document, node: &str) -> Vec<Intercept<'a>> {
    let Some(d) = &doc.dns else { return vec![] };
    d.intercept
        .iter()
        .filter_map(|(n, x)| {
            let iface = doc.network_iface(n)?.to_string();
            let gateway = crate::kea::gateway_addr(doc, n, node)?;
            Some(Intercept {
                network: n,
                iface,
                gateway,
                target: x.to.unwrap_or(gateway),
                to: x.to,
                same_network: x
                    .to
                    .is_some_and(|t| doc.network_containing(t) == Some(n.as_str())),
                ipv6: doc.networks.get(n).is_some_and(|net| net.ipv6.is_some()),
                block_dot: x.blocks_dot(),
            })
        })
        .collect()
}

/// What an intercepted network may not send on (#73), before the state
/// rule, so that a flow conntrack knew before the interception, which
/// the DNAT never sees again, stops too:
///
/// - DNS forwarded anywhere but to the chosen resolver, untranslated: a
///   query the interception would have redirected, from before it;
/// - DNS over IPv6, when the resolver is one of the site's own (an IPv4
///   address), so clients ask over IPv4;
/// - DNS over TLS and QUIC (853), unless kept, so clients fall back to
///   plain DNS.
///
/// The resolver's own queries, from its address, are its upstream's.
fn intercept_refusals(intercepts: &[Intercept]) -> String {
    let mut out = String::new();
    let reject = "counter reject with icmpx type admin-prohibited";
    for x in intercepts {
        let i = q(&x.iface);
        let c = |what: &str| q(&format!("dns-intercept:{}:{what}", x.network));
        match x.to {
            None => writeln!(
                out,
                "iifname {i} meta l4proto {{ tcp, udp }} th dport 53 ct status != dnat {reject} comment {}",
                c("bypass")
            )
            .unwrap(),
            Some(t) => {
                writeln!(
                    out,
                    "iifname {i} ip saddr != {t} ip daddr != {t} meta l4proto {{ tcp, udp }} th dport 53 ct status != dnat {reject} comment {}",
                    c("bypass")
                )
                .unwrap();
                if x.ipv6 {
                    writeln!(
                        out,
                        "iifname {i} meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 {reject} comment {}",
                        c("ipv6")
                    )
                    .unwrap();
                }
            }
        }
        if x.block_dot {
            match x.to {
                None => writeln!(
                    out,
                    "iifname {i} meta l4proto {{ tcp, udp }} th dport 853 {reject} comment {}",
                    c("dot")
                )
                .unwrap(),
                Some(t) => {
                    // Matched by its address, which only IPv4 has.
                    writeln!(
                        out,
                        "iifname {i} meta nfproto ipv4 ip saddr != {t} meta l4proto {{ tcp, udp }} th dport 853 {reject} comment {}",
                        c("dot")
                    )
                    .unwrap();
                    if x.ipv6 {
                        writeln!(
                            out,
                            "iifname {i} meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 853 {reject} comment {}",
                            c("dot")
                        )
                        .unwrap();
                    }
                }
            }
        }
    }
    out
}

pub(crate) fn render(doc: &Document, node: &str, out: &mut Rendered) -> Result<(), Error> {
    let pair = doc.is_pair();
    // With a network that routes IPv6 (#212), the rules that are IPv4's
    // say so; without one, the ruleset is as before IPv6 (and IPv6 is
    // dropped but link-local neighbour discovery).
    let v6 = doc.routes_ipv6();
    let v4_only = if v6 { "meta nfproto ipv4 " } else { "" };
    let mut sc = Script {
        sets: String::new(),
        chains: Vec::new(),
    };
    let sched = scheduled(doc);

    // --- named sets ---------------------------------------------------------
    for (name, o) in &doc.objects {
        if o.resolved.is_some() {
            out.meta.preserved_sets.push(name.clone());
        }
        let (ty, elements): (&str, Vec<String>) = match (&o.kind, &o.dynamic) {
            (ObjectKind::Ipv4, Some(d)) => {
                let dhcp = doc.networks.get(&d.network).is_some_and(|n| n.dhcp_client);
                if dhcp {
                    out.meta.preserved_sets.push(name.clone());
                    if let Some(i) = doc.public_iface(&d.network) {
                        out.meta.set_links.insert(name.clone(), i.to_string());
                    }
                    ("ipv4_addr", vec![])
                } else {
                    ("ipv4_addr", static_dynamic_elements(doc, node, d))
                }
            }
            (ObjectKind::Ipv4, None) => (
                "ipv4_addr",
                o.elements
                    .iter()
                    .map(|e| match e {
                        MatchItem::Text(s) => s.clone(),
                        MatchItem::Number(n) => n.to_string(),
                    })
                    .collect(),
            ),
            (ObjectKind::Ipv6, Some(d)) => match ipv6_dynamic_elements(doc, node, d) {
                Some(e) => ("ipv6_addr", e),
                // Learned at run time (DHCPv6, SLAAC, a delegated prefix):
                // networkd fills it, as a lease does an ipv4 one (#213,
                // #214). A pair's delegated network's, the coordinator
                // (#215): networkd fills sets from the node's address
                // there, which a pair's nodes do not take.
                None => {
                    out.meta.preserved_sets.push(name.clone());
                    if doc.ipv6_gateway_iface(&d.network).is_none()
                        && let Some(i) = doc.public_iface(&d.network)
                    {
                        out.meta.set_links.insert(name.clone(), i.to_string());
                    }
                    ("ipv6_addr", vec![])
                }
            },
            (ObjectKind::Ipv6, None) => {
                // Hosts by suffix in a delegated prefix: the coordinator
                // adds them as the prefix changes (#245), so a reload
                // keeps what it added.
                if follows_delegated_prefix(doc, o) {
                    out.meta.preserved_sets.push(name.clone());
                }
                ("ipv6_addr", ipv6_static_elements(doc, o))
            }
            (ObjectKind::Port, _) => (
                "inet_service",
                o.elements
                    .iter()
                    .map(|e| match e {
                        MatchItem::Text(s) => s.clone(),
                        MatchItem::Number(n) => n.to_string(),
                    })
                    .collect(),
            ),
        };
        write!(
            sc.sets,
            "\tset {name} {{\n\t\ttype {ty}\n\t\tflags interval\n\t\tauto-merge\n"
        )
        .unwrap();
        if !elements.is_empty() {
            writeln!(sc.sets, "\t\telements = {{ {} }}", elements.join(", ")).unwrap();
        }
        sc.sets.push_str("\t}\n");
    }

    // --- zones ----------------------------------------------------------------
    let zone_ifs: BTreeMap<&str, Vec<String>> = doc
        .zones
        .keys()
        .map(|z| (z.as_str(), doc.zone_ifaces(z)))
        .collect();
    let mut policies: Vec<(&str, &str, String, Policy)> = doc
        .policy
        .iter()
        .filter_map(|(k, p)| Document::split_pair(k).map(|(a, b)| (a, b, k.clone(), p.clone())))
        .collect();
    // A forward implies its zone pair: without a policy, the pair gets a
    // chain that accepts only the forwarded connections.
    for f in doc.forwards.values() {
        let Some(to) = doc
            .network_containing(f.to)
            .and_then(|n| doc.zone_of_network(n))
        else {
            continue;
        };
        for from in forward_zones(f) {
            // Within one zone, a pair chain is reached only between two of
            // its interfaces (same_network_hairpins covers the one).
            if from == to && zone_ifs.get(to).is_none_or(|i| i.len() < 2) {
                continue;
            }
            if !policies.iter().any(|(a, b, _, _)| *a == from && *b == to) {
                policies.push((
                    from,
                    to,
                    format!("{from}->{to}"),
                    Policy {
                        action: Action::Drop,
                        log: false,
                        nat: None,
                        rules: Default::default(),
                    },
                ));
            }
        }
    }
    policies.sort_by_key(|(a, b, _, _)| (*a, *b));

    // --- prerouting -----------------------------------------------------------
    // VRRP adverts are never tracked, in either direction (#174): the
    // node's own would otherwise match the WAN egress SNAT and leave with
    // the gateway address as their source, which their checksum covers, so
    // the peer rejects them. A tracked flow keeps its NAT for as long as
    // adverts refresh it, so excluding them from the SNAT alone would not
    // undo it on a running pair; an untracked packet is never NATed. Input
    // accepts them by protocol (`infra:vrrp`), not by state.
    let vrrp_notrack = if pair {
        "ip protocol vrrp notrack comment \"infra:vrrp-notrack\"\n"
    } else {
        ""
    };
    sc.chain(
        "prerouting_raw",
        format!(
            "type filter hook prerouting priority raw; policy accept;\n{vrrp_notrack}{}",
            raw_at_hook(doc, RawHook::PreroutingRaw)
        ),
    );
    // Blocklists (#379) come after conntrack, so a drop can tell who
    // started the connection (#392), and before DNAT, so one rule covers
    // the firewall and its forwards alike.
    let blocklists = blocklist_chain(doc, v6, out, &mut sc.sets);
    if !blocklists.is_empty() {
        sc.chain(
            "blocklists",
            format!("type filter hook prerouting priority mangle; policy accept;\n{blocklists}"),
        );
    }
    // A VPN client's destinations (#149): which connections leave through
    // its tunnel, decided before routing, and that decision carried onto
    // the packets for the routing rule to read.
    let marking = vpn_client_mark(doc);
    if !marking.is_empty() {
        sc.chain(
            "vpn_client_mark",
            format!("type filter hook prerouting priority mangle; policy accept;\n{marking}"),
        );
    }
    device_chains(doc, &mut sc);
    if pair {
        sc.chain(
            "output_raw",
            format!("type filter hook output priority raw; policy accept;\n{vrrp_notrack}"),
        );
    }

    let mut dnat = String::from("type nat hook prerouting priority dstnat; policy accept;\n");
    for (name, f) in &doc.forwards {
        for from in forward_zones(f) {
            let ifs = zone_ifs.get(from).cloned().unwrap_or_default();
            if ifs.is_empty() {
                continue;
            }
            let comment = if f.hairpin.iter().any(|z| z == from) {
                format!("forward:{name}:hairpin")
            } else {
                format!("forward:{name}")
            };
            let to = match f.to_port {
                Some(p) => format!("{}:{p}", f.to),
                None => f.to.to_string(),
            };
            let addr = |dir: &str, m: &Option<Match>| -> Vec<Option<String>> {
                match m {
                    None => vec![None],
                    // Forwards are IPv4's: a device is its IPv4 set (#365).
                    Some(m) => addr_groups(doc.split_families(m).0)
                        .into_iter()
                        .map(|g| Some(format!("ip {dir} {g}")))
                        .collect(),
                }
            };
            for (s, d) in cross(&addr("saddr", &f.src), &addr("daddr", &f.dst)) {
                let mut parts = vec![format!("iifname {}", ifset(&ifs))];
                parts.extend(s);
                parts.extend(d);
                parts.push(format!("{} dport {}", f.proto, match_expr(&f.dport)));
                parts.push("counter".into());
                parts.push(format!("dnat ip to {to}"));
                parts.push(format!("comment {}", q(&comment)));
                dnat.push_str(&parts.join(" "));
                dnat.push('\n');
            }
        }
    }
    // Remote access on more ports: to the listen port, for the gateway
    // address only. In a pair that is the WAN gateway address, kept as the
    // destination (`redirect` would use the node's own address, and the
    // output chain sends remote-access replies only from the gateway
    // address); standalone, any of the firewall's own addresses.
    for (name, vpn) in &doc.vpn {
        if vpn.extra_ports.is_empty() {
            continue;
        }
        let ports = match_expr(&Match::List(
            vpn.extra_ports
                .iter()
                .map(|p| MatchItem::Number(u32::from(*p)))
                .collect(),
        ));
        for (net, n) in doc.networks_with_role(NetworkRole::Wan) {
            let Some(i) = doc.public_iface(net) else {
                continue;
            };
            // A pair's lease is on the master's lease link, as a
            // standalone node's is on the WAN.
            let leased = doc.leased_wan(net).is_some();
            let target = match (pair && !leased, n.vip) {
                (true, Some(vip)) => format!(
                    "ip daddr {a} udp dport {ports} counter dnat ip to {a}:{}",
                    vpn.listen_port,
                    a = vip.0.addr()
                ),
                (true, None) => continue,
                (false, _) => format!(
                    "{v4_only}fib daddr type local udp dport {ports} counter redirect to :{}",
                    vpn.listen_port
                ),
            };
            writeln!(
                dnat,
                "iifname {} {target} comment {}",
                q(i),
                q(&format!("vpn-{name}:extra-ports"))
            )
            .unwrap();
        }
    }
    // DNS interception (#73): a query for any server goes to the chosen
    // resolver. A resolver of the site's own sends its own queries out
    // through the same network, so its address is left alone. Over IPv6
    // the firewall's resolver listens on every address, so a redirect to
    // the address the query came to the node on will do.
    let intercepts = dns_intercepts(doc, node);
    for x in &intercepts {
        let comment = q(&format!("dns-intercept:{}", x.network));
        let own = match x.to {
            Some(t) => format!(" ip saddr != {t}"),
            None => String::new(),
        };
        writeln!(
            dnat,
            "iifname {i}{own} ip daddr != {t} meta l4proto {{ tcp, udp }} th dport 53 counter dnat ip to {t} comment {comment}",
            i = q(&x.iface),
            t = x.target
        )
        .unwrap();
        if x.ipv6 && x.to.is_none() {
            writeln!(
                dnat,
                "iifname {i} meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 fib daddr type != local counter redirect comment {comment}",
                i = q(&x.iface)
            )
            .unwrap();
        }
    }
    sc.chain("prerouting_nat", dnat);

    // --- input ----------------------------------------------------------------
    let mut input = String::from("type filter hook input priority filter; policy drop;\n");
    // The sync tunnel's addresses carry the peer API and Kea HA, which
    // trust whoever reaches them: only WireGuard (the peer's key) may.
    // First, before conntrack state, zone policy and raw rules, so no
    // configuration can open them from another interface.
    let tunnel_net = pair
        .then(|| crate::networkd::sync_tunnel_addr(doc, node))
        .flatten()
        .map(|n| n.trunc());
    if let Some(net) = tunnel_net {
        writeln!(
            input,
            "iifname != {{ \"lo\", {} }} ip daddr {net} drop comment \"infra:sync-isolation\"",
            q(SYNC_TUNNEL_IFACE)
        )
        .unwrap();
    }
    // IPv6 on a link without it is dropped before the state rule, so a
    // flow conntrack knows (begun before a network lost its IPv6, say)
    // cannot carry on there either (#212).
    input.push_str(&wan_services(doc));
    if v6 {
        input.push_str(&ipv6_input_early(doc));
        input.push_str(&dns_served_only(doc));
        input.push_str(&dns_filtered_ipv4_only(doc));
    }
    input.push_str(CT_STATE);
    input.push_str("iifname \"lo\" accept\n");
    let mgmt_if = doc
        .network_iface(&doc.management.network)
        .map(str::to_string);
    if doc.management.anti_lockout
        && let Some(m) = &mgmt_if
    {
        // Narrowed to management.sources, where the management network is
        // also an ordinary one (#177), a line per family it names (#246).
        // IPv6 sources only where the management network has IPv6:
        // elsewhere they match nothing, as validation says. A node with no
        // IPv6 at all drops IPv6 only after this rule, so a line here
        // would admit them. Unset, every host there reaches the node over
        // either family, IPv6 where the network has it or, on a node with
        // no IPv6 at all, by link-local address, as before IPv6 (#212).
        let ports = set_lit(ANTI_LOCKOUT_PORTS.iter().map(u16::to_string));
        let mut line = |from: String| {
            writeln!(
                input,
                "iifname {}{from} tcp dport {ports} accept comment \"anti-lockout\"",
                q(m)
            )
            .unwrap();
        };
        match &doc.management.sources {
            None => line(String::new()),
            Some(s) => {
                let (four, six) = doc.split_families(s);
                for g in addr_groups(four) {
                    line(format!(" ip saddr {g}"));
                }
                let mgmt_v6 = doc
                    .networks
                    .get(&doc.management.network)
                    .is_some_and(|n| n.ipv6.is_some());
                if mgmt_v6 {
                    for g in addr_groups(six) {
                        line(format!(" ip6 saddr {g}"));
                    }
                }
            }
        }
    }
    if !v6 {
        input.push_str(IPV6_LINK_LOCAL);
        input.push_str("meta nfproto ipv6 drop\n");
    }
    input.push_str("icmp type echo-request limit rate over 50/second burst 100 packets drop comment \"icmp-flood\"\n");
    if v6 {
        input.push_str("icmpv6 type echo-request limit rate over 50/second burst 100 packets drop comment \"icmpv6-flood\"\n");
    }
    // Infrastructure the firewall itself needs.
    if pair {
        let vrrp_ifs: Vec<String> = out.meta.vip_links.clone();
        if !vrrp_ifs.is_empty() {
            writeln!(
                input,
                "iifname {} ip protocol vrrp accept comment \"infra:vrrp\"",
                ifset(&vrrp_ifs)
            )
            .unwrap();
        }
        if let Some(sync) = doc.cluster.sync_network.as_deref()
            && let Some(peer) = doc.peer_of(node)
            && let Some(peer_addr) = doc.networks.get(sync).and_then(|n| n.addresses.get(peer))
            && let Some(sync_if) = doc.network_iface(sync)
        {
            writeln!(
                input,
                "iifname {} ip saddr {} udp dport {} accept comment \"infra:sync-tunnel\"",
                q(sync_if),
                peer_addr.0.addr(),
                doc.cluster.sync_port.unwrap_or(SYNC_TUNNEL_PORT)
            )
            .unwrap();
            // Rosenpass, the tunnel's post-quantum key exchange (#497),
            // beside it: from the peer's sync address only, as WireGuard.
            if let Some(e) = crate::rosenpass::ends(doc, node) {
                writeln!(
                    input,
                    "iifname {} ip saddr {} udp dport {} accept comment \"infra:sync-pq\"",
                    q(sync_if),
                    e.peer,
                    e.port
                )
                .unwrap();
            }
            writeln!(
                input,
                "iifname {} accept comment \"infra:sync-peer\"",
                q(SYNC_TUNNEL_IFACE)
            )
            .unwrap();
            // A network of its own carries nothing else to the node; one
            // shared with the LAN (#177) carries everything else too.
            if doc
                .networks
                .get(sync)
                .is_some_and(|n| n.role == NetworkRole::Sync)
            {
                writeln!(
                    input,
                    "iifname {} drop comment \"infra:sync-isolation\"",
                    q(sync_if)
                )
                .unwrap();
            }
        }
    }
    for (name, net) in &doc.networks {
        if net.dhcp_client
            && let Some(i) = doc.public_iface(name)
        {
            writeln!(
                input,
                "iifname {} udp sport 67 udp dport 68 accept comment \"infra:dhcp-client\"",
                q(i)
            )
            .unwrap();
        }
    }
    // DHCPv6 replies to the WAN's client: to the node only, and only on a
    // WAN that asks (#212). A reply answers a multicast solicit, which
    // conntrack cannot pair it with.
    let dhcpv6 = doc.ipv6_ifaces_where(|n, m| n.role == NetworkRole::Wan && m == Ipv6Mode::Dhcpv6);
    if !dhcpv6.is_empty() {
        writeln!(
            input,
            "iifname {} udp sport 547 udp dport 546 accept comment \"infra:dhcpv6-client\"",
            ifset(&dhcpv6)
        )
        .unwrap();
    }
    // A forward's outside address and ports belong to the server behind
    // it. Its own zones are DNATed before input; from any other zone the
    // node would answer itself (the coordinator's HTTPS, say), so refuse.
    for (name, f) in &doc.forwards {
        let Some(d) = &f.dst else { continue };
        let how = if f.proto == "tcp" {
            " with tcp reset"
        } else {
            ""
        };
        for d in addr_groups(match_items(d)) {
            writeln!(
                input,
                "ip daddr {d} {} dport {} counter reject{how} comment {}",
                f.proto,
                match_expr(&f.dport),
                q(&format!("forward:{name}:not-here"))
            )
            .unwrap();
        }
    }
    service_rules(doc, &mut input);
    input.push_str(&raw_at_hook(doc, RawHook::Input));
    let mut in_map: Vec<String> = Vec::new();
    for (from, to, _, _) in &policies {
        if *to == SELF_ZONE && *from != SELF_ZONE {
            for i in zone_ifs.get(from).into_iter().flatten() {
                in_map.push(format!("{} : jump {}", q(i), pair_chain(from, to)));
            }
        }
    }
    if !in_map.is_empty() {
        writeln!(input, "iifname vmap {{ {} }}", in_map.join(", ")).unwrap();
    }
    input.push_str("counter comment \"default:input\"\n");
    sc.chain("input", input);

    // --- forward --------------------------------------------------------------
    let mut fwd = String::from("type filter hook forward priority filter; policy drop;\n");
    if tunnel_net.is_some() {
        // Nothing is routed into or out of the sync tunnel.
        writeln!(
            fwd,
            "iifname {t} drop comment \"infra:sync-isolation\"\noifname {t} drop comment \"infra:sync-isolation\"",
            t = q(SYNC_TUNNEL_IFACE)
        )
        .unwrap();
    }
    fwd.push_str(&raw_at_hook(doc, RawHook::Forward));
    // A VPN client's kill switch (#149): its networks' traffic never
    // leaves through the WAN, so while the tunnel is down it goes nowhere.
    // Before the state rule, so that a flow that began through the WAN
    // (the tunnel was down) does not carry on there.
    let mut wan_ifs: Vec<String> = Vec::new();
    for (n, _) in doc.networks_with_role(NetworkRole::Wan) {
        wan_ifs.extend(doc.network_iface(n).map(str::to_string));
        wan_ifs.extend(doc.public_iface(n).map(str::to_string));
    }
    wan_ifs.sort();
    wan_ifs.dedup();
    for (name, c) in &doc.vpn_clients {
        let from: Vec<String> = c
            .route
            .networks
            .iter()
            .filter_map(|n| doc.network_iface(n).map(str::to_string))
            .collect();
        if from.is_empty() {
            continue;
        }
        // With destinations the WAN is the normal path for unmarked
        // traffic. Hold marked traffic even if another route takes over.
        if c.route.destinations.is_some() {
            if c.route.kill_switch {
                writeln!(
                    fwd,
                    "iifname {} meta mark and {DEST_MARK:#x} == {DEST_MARK:#x} oifname != {} counter drop comment {}",
                    ifset(&from),
                    q(name),
                    q(&format!("vpn-client-{name}:hold"))
                )
                .unwrap();
            }
            continue;
        }
        if !c.route.kill_switch || wan_ifs.is_empty() {
            continue;
        }
        writeln!(
            fwd,
            "iifname {} oifname {} counter drop comment {}",
            ifset(&from),
            ifset(&wan_ifs),
            q(&format!("vpn-client-{name}:kill-switch"))
        )
        .unwrap();
    }
    if !doc.vpn.is_empty() || !doc.vpn_clients.is_empty() {
        // Clamp MSS to the tunnels' smaller MTU.
        let vpn_ifs: Vec<String> = doc
            .vpn
            .keys()
            .chain(doc.vpn_clients.keys())
            .cloned()
            .collect();
        writeln!(
            fwd,
            "oifname {} tcp flags syn tcp option maxseg size set rt mtu comment \"vpn-mss\"",
            ifset(&vpn_ifs)
        )
        .unwrap();
    }
    if v6 {
        // Before the state rule, as on input. ICMPv6 errors for forwarded
        // flows (Packet Too Big, which path MTU discovery needs, and the
        // rest RFC 4890 asks for) are then conntrack's `related`, on the
        // links with IPv6 only.
        fwd.push_str(&ipv6_off(doc, "iifname", &[]));
        fwd.push_str(&ipv6_off(doc, "oifname", &[]));
    }
    fwd.push_str(&intercept_refusals(&intercepts));
    // Connections a scheduled rule would have caught (#331): before
    // they're accepted as established, to its gate.
    let cutting: Vec<&Scheduled> = sched.iter().filter(|x| x.mark.is_some()).collect();
    if !cutting.is_empty() {
        writeln!(
            fwd,
            "ct mark and {SCHEDULE_MARKS:#010x} != 0 jump sched_cut comment \"schedule:open\""
        )
        .unwrap();
        let body: String = cutting
            .iter()
            .filter_map(|x| {
                x.mark
                    .map(|m| format!("ct mark and {m:#010x} != 0 jump sched_cut_{}\n", x.n))
            })
            .collect();
        sc.chain("sched_cut", body);
    }
    fwd.push_str(CT_STATE);
    if !v6 {
        fwd.push_str("meta nfproto ipv6 drop\n");
    }
    // On a WAN with private node addresses the backup's own traffic
    // leaves through the master (#54).
    // It arrives on the WAN's own link and leaves by the macvlan with the
    // virtual MAC, or by the same link without it (#194).
    for w in private_wans(doc, node) {
        writeln!(
            fwd,
            "iifname {} oifname {} ip saddr {} counter accept comment \"infra:peer-egress\"",
            q(w.link),
            q(w.public),
            w.peer
        )
        .unwrap();
    }
    // Intercepted DNS (#73): the site chose the resolver, so the queries
    // sent to it may pass whatever the zone policy says.
    for x in &intercepts {
        if let Some(t) = x.to {
            writeln!(
                fwd,
                "iifname {} ip daddr {t} meta l4proto {{ tcp, udp }} th dport 53 ct status dnat counter accept comment {}",
                q(&x.iface),
                q(&format!("dns-intercept:{}:forward", x.network))
            )
            .unwrap();
        }
    }
    let mut fwd_map: Vec<String> = Vec::new();
    for (from, to, _, _) in &policies {
        if *from == SELF_ZONE || *to == SELF_ZONE {
            continue;
        }
        for i in zone_ifs.get(from).into_iter().flatten() {
            for o in zone_ifs.get(to).into_iter().flatten() {
                if i != o {
                    fwd_map.push(format!(
                        "{} . {} : jump {}",
                        q(i),
                        q(o),
                        pair_chain(from, to)
                    ));
                }
            }
        }
    }
    // A client reflected to a server on its own network leaves by the
    // interface it came in on, which the zone map does not dispatch.
    for (name, f, iface, _) in same_network_hairpins(doc, node) {
        writeln!(
            fwd,
            "iifname {i} oifname {i} ip daddr {} {} dport {} ct status dnat counter accept comment {}",
            f.to,
            f.proto,
            forward_port(f),
            q(&format!("forward:{name}:hairpin")),
            i = q(&iface)
        )
        .unwrap();
    }
    if !fwd_map.is_empty() {
        writeln!(fwd, "iifname . oifname vmap {{ {} }}", fwd_map.join(", ")).unwrap();
    }
    fwd.push_str("counter comment \"default:forward\"\n");
    sc.chain("forward", fwd);

    // --- output ---------------------------------------------------------------
    let mut output = String::from("type filter hook output priority filter; policy accept;\n");
    if pair {
        // WireGuard only from the gateway address. A node that just gave
        // it up still holds its clients' sessions; a reply from its own
        // address would make a client roam to it and lose the tunnel when
        // that node goes (WireGuard follows the source of any
        // authenticated packet). The backup's handshakes to site-to-site
        // peers stop here too: the master's leave from the gateway
        // address, its default route's source on the macvlan that holds
        // it (#148).
        for (net, n) in doc.networks_with_role(NetworkRole::Wan) {
            let (Some(vip), Some(own), Some(public)) =
                (n.vip, doc.network_iface(net), doc.public_iface(net))
            else {
                continue;
            };
            // Both links: the gateway address's (the macvlan on a WAN
            // with private node addresses, #176), and the network's own,
            // by which a backup's replies would leave through its peer.
            let mut ifs = vec![own.to_string(), public.to_string()];
            ifs.sort();
            ifs.dedup();
            for (name, vpn) in &doc.vpn {
                writeln!(
                    output,
                    "oifname {} udp sport {} ip saddr != {} drop comment {}",
                    ifset(&ifs),
                    vpn.listen_port,
                    vip.0.addr(),
                    q(&format!("vpn-{name}:gateway-address-only"))
                )
                .unwrap();
            }
        }
    }
    let mut out_map: Vec<String> = Vec::new();
    for (from, to, _, _) in &policies {
        if *from == SELF_ZONE {
            for o in zone_ifs.get(to).into_iter().flatten() {
                out_map.push(format!("{} : jump {}", q(o), pair_chain(from, to)));
            }
        }
    }
    if !out_map.is_empty() {
        writeln!(output, "oifname vmap {{ {} }}", out_map.join(", ")).unwrap();
    }
    sc.chain("output", output);

    let priorities = priority_chain(doc);
    if !priorities.is_empty() {
        sc.chain(
            "priorities",
            format!("type filter hook postrouting priority mangle; policy accept;\n{priorities}"),
        );
    }

    let caps = caps_chain(doc, &mut sc);
    if !caps.is_empty() {
        sc.chain(
            "caps",
            format!("type filter hook postrouting priority mangle; policy accept;\n{caps}"),
        );
    }

    // --- postrouting ----------------------------------------------------------
    let mut post = String::from("type nat hook postrouting priority srcnat; policy accept;\n");
    post.push_str(&raw_at_hook(doc, RawHook::Postrouting));
    // The nodes' private addresses never reach the ISP: the master's
    // own traffic and the backup's, which it forwards, take the gateway
    // address. On the backup everything outside leaves via the peer, so
    // nothing matches there.
    // Only the master sends by the macvlan with the virtual MAC: its own
    // traffic and its peer's take the gateway address, or the leased one.
    for w in private_wans(doc, node) {
        let to = match w.vip {
            Some(vip) => format!("snat ip to {vip}"),
            None => "masquerade".into(),
        };
        // Without the virtual MAC (#194) the public side is the WAN's own
        // link, which also carries the private subnet and the backup's
        // traffic through its peer: only what leaves for the upstream
        // takes the gateway address.
        let only_out = if w.public == w.link {
            format!(" ip daddr != {} rt ip nexthop != {}", w.private, w.peer)
        } else {
            String::new()
        };
        writeln!(
            post,
            "oifname {} ip saddr {}{only_out} counter {to} comment \"infra:wan-egress\"",
            q(w.public),
            w.private
        )
        .unwrap();
    }
    // A VPN client's service knows only the tunnel address it assigned.
    for (name, c) in &doc.vpn_clients {
        if let Some(a) = c.addresses.first() {
            writeln!(
                post,
                "oifname {} counter snat ip to {} comment {}",
                q(name),
                a.0.addr(),
                q(&format!("vpn-client-{name}:source"))
            )
            .unwrap();
        }
    }
    // The server would answer a client on its own network directly, past
    // the reverse translation: make the firewall the source.
    for (name, f, iface, gw) in same_network_hairpins(doc, node) {
        writeln!(
            post,
            "iifname {i} oifname {i} ip daddr {} {} dport {} ct status dnat counter snat ip to {gw} comment {}",
            f.to,
            f.proto,
            forward_port(f),
            q(&format!("forward:{name}:hairpin")),
            i = q(&iface)
        )
        .unwrap();
    }
    // A resolver on the intercepted network itself would answer the
    // client directly, from its own address, which the client never
    // asked: make the firewall the source, as for a forward's hairpin.
    for x in intercepts.iter().filter(|x| x.same_network) {
        writeln!(
            post,
            "iifname {i} oifname {i} ip daddr {t} meta l4proto {{ tcp, udp }} th dport 53 ct status dnat counter snat ip to {gw} comment {}",
            q(&format!("dns-intercept:{}:hairpin", x.network)),
            i = q(&x.iface),
            t = x.target,
            gw = x.gateway
        )
        .unwrap();
    }
    for (from, to, key, pol) in &policies {
        let Some(nat) = &pol.nat else { continue };
        let (Some(fi), Some(ti)) = (zone_ifs.get(from), zone_ifs.get(to)) else {
            continue;
        };
        if fi.is_empty() || ti.is_empty() {
            continue;
        }
        let target = match nat {
            Nat::Snat { snat } => format!("snat ip to {snat}"),
            Nat::Mode(NatMode::Masquerade) => {
                // Masquerade picks the node's own primary address; when the
                // outbound network has a gateway address, use it so flows
                // survive a failover.
                let vip = doc
                    .zones
                    .get(*to)
                    .into_iter()
                    .flat_map(|z| &z.networks)
                    .find_map(|n| doc.networks.get(n).and_then(|n| n.vip));
                match vip {
                    Some(v) if pair => format!("snat ip to {}", v.0.addr()),
                    _ => "masquerade".to_string(),
                }
            }
        };
        // No NAT for IPv6 (#211): `masquerade` alone would take both.
        writeln!(
            post,
            "iifname {} oifname {} {v4_only}counter {target} comment {}",
            ifset(fi),
            ifset(ti),
            q(&format!("nat:{key}"))
        )
        .unwrap();
    }
    sc.chain("postrouting_nat", post);

    // --- zone-pair chains -----------------------------------------------------
    for (from, to, key, pol) in &policies {
        let mut body = String::new();
        body.push_str(&raw_at_pair(doc, key, RawPosition::Before));
        let mut rules: Vec<(&String, &Rule)> = pol.rules.iter().collect();
        rules.sort_by_key(|(n, r)| (r.order, n.as_str()));
        for (name, r) in rules {
            // A scheduled rule (#331): mark what it would catch, then
            // its gate.
            if let Some(x) = sched
                .iter()
                .find(|x| x.pair == key.as_str() && x.rule == name.as_str())
            {
                if let Some(m) = x.mark {
                    let tail = format!("ct mark set ct mark or {m:#010x}");
                    for line in rule_lines(doc, key, name, r, Some(&tail)) {
                        body.push_str(&line);
                        body.push('\n');
                    }
                }
                writeln!(
                    body,
                    "jump sched_on_{} comment {}",
                    x.n,
                    q(&format!("schedule:{}:{key}:{name}", x.schedule))
                )
                .unwrap();
                continue;
            }
            for line in rule_lines(doc, key, name, r, None) {
                body.push_str(&line);
                body.push('\n');
            }
        }
        // Accept DNATed connections that forwards send into this pair.
        if *to != SELF_ZONE && *from != SELF_ZONE {
            for (fname, f) in &doc.forwards {
                let fto = doc
                    .network_containing(f.to)
                    .and_then(|n| doc.zone_of_network(n));
                if forward_zones(f).any(|z| z == *from) && fto == Some(*to) {
                    let port = forward_port(f);
                    let log = if f.log {
                        format!(
                            " log group {} prefix {}",
                            log_group(doc),
                            q(&format!("forward:{fname} "))
                        )
                    } else {
                        String::new()
                    };
                    writeln!(
                        body,
                        "ip daddr {} {} dport {port} ct status dnat counter{log} accept comment {}",
                        f.to,
                        f.proto,
                        q(&format!("forward:{fname}"))
                    )
                    .unwrap();
                }
            }
        }
        body.push_str(&raw_at_pair(doc, key, RawPosition::After));
        let log = if pol.log {
            format!(
                " log group {} prefix {}",
                log_group(doc),
                q(&format!("{key}:default "))
            )
        } else {
            String::new()
        };
        writeln!(
            body,
            "counter{log} {} comment {}",
            verdict(pol.action),
            q(&format!("default:{key}"))
        )
        .unwrap();
        sc.chain(&pair_chain(from, to), body);
    }

    // --- scheduled rules (#331) ---------------------------------------------
    // Each rule's lines, and its gates, shut: sparewalld opens the gates of
    // the schedules that are on as soon as the table is loaded.
    for x in &sched {
        let r = &doc.policy[x.pair].rules[x.rule];
        let body: String = rule_lines(doc, x.pair, x.rule, r, None)
            .into_iter()
            .map(|l| l + "\n")
            .collect();
        sc.chain(&format!("sched_rule_{}", x.n), body);
        sc.chain(&format!("sched_on_{}", x.n), String::new());
        if x.mark.is_some() {
            sc.chain(&format!("sched_cut_{}", x.n), String::new());
        }
    }

    out.add(Subsystem::Nft, SCRIPT, sc.build());
    out.meta.preserved_sets.sort();
    Ok(())
}

/// IPv6 to the node, before the state rule, when a network routes it
/// (#212): neighbour discovery on every link, and MLD; router
/// solicitations from the inside networks with IPv6, and router
/// advertisements only from a WAN that learns from them; then nothing
/// more on a link without IPv6 (but loopback). Echo is the policies'.
///
/// Before the state rule because conntrack tracks none of these: it
/// makes no connection for neighbour discovery's types, so they are
/// `invalid` to it, and the state rule would drop them (#213).
///
/// Neighbour discovery must come from the link (hop limit 255) with code
/// 0, and never from a multicast address; an advertisement never from the
/// unspecified one, which only duplicate address detection's solicitations
/// use (RFC 4861, 7.1). The kernel checks the rest of each message (its
/// options, a solicitation from `::` being to a solicited-node address)
/// before acting on it.
fn ipv6_input_early(doc: &Document) -> String {
    let mut s = String::from(
        "icmpv6 type nd-neighbor-solicit icmpv6 code 0 ip6 hoplimit 255 ip6 saddr != ff00::/8 accept comment \"ipv6-nd\"\n\
         icmpv6 type nd-neighbor-advert icmpv6 code 0 ip6 hoplimit 255 ip6 saddr != { ::, ff00::/8 } accept comment \"ipv6-nd\"\n\
         icmpv6 type { mld-listener-query, mld2-listener-report } ip6 saddr fe80::/10 accept comment \"ipv6-mld\"\n",
    );
    let inside = doc.ipv6_ifaces_where(|n, _| n.role != NetworkRole::Wan);
    if !inside.is_empty() {
        writeln!(
            s,
            "iifname {} icmpv6 type nd-router-solicit icmpv6 code 0 ip6 hoplimit 255 accept comment \"ipv6-router-solicit\"",
            ifset(&inside)
        )
        .unwrap();
    }
    let ra = doc.ipv6_ifaces_where(|n, m| {
        n.role == NetworkRole::Wan && matches!(m, Ipv6Mode::Dhcpv6 | Ipv6Mode::Ra)
    });
    if !ra.is_empty() {
        writeln!(
            s,
            "iifname {} icmpv6 type nd-router-advert icmpv6 code 0 ip6 saddr fe80::/10 ip6 hoplimit 255 accept comment \"ipv6-router-advert\"",
            ifset(&ra)
        )
        .unwrap();
    }
    s.push_str(&ipv6_off(doc, "iifname", &["lo"]));
    s
}

/// Drop IPv6 to or from (`dir`: `iifname`, `oifname`) any interface
/// without it, but `also`.
fn ipv6_off(doc: &Document, dir: &str, also: &[&str]) -> String {
    let mut ifs: Vec<String> = also.iter().map(|i| i.to_string()).collect();
    ifs.extend(doc.ipv6_ifaces());
    format!(
        "meta nfproto ipv6 {dir} != {} drop comment \"ipv6-off\"\n",
        set_lit(ifs.iter().map(|i| q(i)))
    )
}

/// The interfaces the node's resolver serves: the served networks', and
/// the remote-access instances that name the node's tunnel address as
/// their DNS server.
fn dns_ifaces(doc: &Document) -> Vec<String> {
    let Some(d) = doc.dns.as_ref().filter(|d| d.enabled) else {
        return vec![];
    };
    let nets: Vec<&String> = if d.networks.is_empty() {
        doc.dhcp.iter().flat_map(|x| x.networks.keys()).collect()
    } else {
        d.networks.iter().collect()
    };
    let mut v: Vec<String> = Vec::new();
    for n in nets {
        v.extend(doc.network_iface(n).map(str::to_string));
        // A pair's hosts ask over IPv6 at the gateway address, on its
        // link (#215).
        v.extend(doc.ipv6_gateway_iface(n));
    }
    v.sort();
    v.dedup();
    for (name, vpn) in &doc.vpn {
        if vpn
            .dns
            .iter()
            .any(|d| vpn.addresses.iter().any(|a| a.0.addr() == *d))
        {
            v.push(name.clone());
        }
    }
    v
}

/// Over IPv6 Unbound allows any source where a prefix is delegated, so
/// no policy may open its port from another interface (#214); its IPv4
/// access control already refuses them. Before the state rule, so a flow
/// conntrack knows from before cannot carry on either.
fn dns_served_only(doc: &Document) -> String {
    let v = dns_ifaces(doc);
    if v.is_empty() || !crate::unbound::serves_ipv6(doc) {
        return String::new();
    }
    let mut only: Vec<String> = vec!["lo".into()];
    only.extend(v);
    format!(
        "meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 iifname != {} drop comment \"service:dns-served-only\"\n",
        ifset(&only)
    )
}

/// The host of a `host:port` endpoint, if it is an address (a name can't
/// be known ahead of time).
fn endpoint_addr(e: &str) -> Option<std::net::IpAddr> {
    let host = if let Some(rest) = e.strip_prefix('[') {
        rest.split(']').next()?
    } else if e.matches(':').count() == 1 {
        e.split(':').next()?
    } else {
        e
    };
    host.parse().ok()
}

/// What no blocklist drops (#379): the addresses the site depends on,
/// each family's, as nft set elements. `management.sources` (its literal
/// addresses), static WAN gateways, every node's WAN addresses and the
/// gateway addresses, and the endpoints
/// of VPN peers and providers given as addresses. A list that names them
/// can't cut the site off.
fn blocklist_exempt(doc: &Document) -> (Vec<String>, Vec<String>) {
    use sparewall_config::blocklists::entry;
    let mut v4: BTreeSet<String> = BTreeSet::new();
    let mut v6: BTreeSet<String> = BTreeSet::new();
    let mut add = |n: ipnet::IpNet| match n {
        ipnet::IpNet::V4(a) => {
            v4.insert(a.to_string());
        }
        ipnet::IpNet::V6(a) => {
            v6.insert(a.to_string());
        }
    };
    if let Some(m) = &doc.management.sources {
        for t in match_items(m) {
            if let Some(n) = entry(&t) {
                add(n);
            }
        }
    }
    for (_, net) in doc.networks_with_role(NetworkRole::Wan) {
        if let Some(g) = net.gateway {
            add(ipnet::IpNet::from(std::net::IpAddr::V4(g)));
        }
        if let Some(g) = net.ipv6.as_ref().and_then(|v| v.gateway) {
            add(ipnet::IpNet::from(std::net::IpAddr::V6(g)));
        }
        // Every node's, so a pair's peer (its VRRP adverts, its traffic
        // through the master) is never dropped either.
        for a in net.addresses.values() {
            add(ipnet::IpNet::from(std::net::IpAddr::V4(a.0.addr())));
        }
        for v in net.vip.iter().chain(&net.extra_vips) {
            add(ipnet::IpNet::from(std::net::IpAddr::V4(v.0.addr())));
        }
        if let Some(v) = net.ipv6.as_ref().and_then(|v| v.vip) {
            add(ipnet::IpNet::from(std::net::IpAddr::V6(v)));
        }
    }
    let endpoints = doc
        .vpn
        .values()
        .flat_map(|v| v.peers.values().filter_map(|p| p.endpoint.clone()))
        .chain(doc.vpn_clients.values().map(|c| c.peer.endpoint.clone()));
    for e in endpoints {
        if let Some(a) = endpoint_addr(&e) {
            add(ipnet::IpNet::from(a));
        }
    }
    (v4.into_iter().collect(), v6.into_iter().collect())
}

/// Decide once, before routing. Retransmissions and one-way UDP traffic
/// can stay `new` after conntrack confirms the first packet. Rechecking
/// them against a refreshed set could change a flow's source address.
fn vpn_client_mark(doc: &Document) -> String {
    let mut out = String::new();
    for (name, c) in &doc.vpn_clients {
        let Some(d) = &c.route.destinations else {
            continue;
        };
        let ifs: Vec<String> = c
            .route
            .networks
            .iter()
            .filter_map(|n| doc.network_iface(n).map(str::to_string))
            .collect();
        if ifs.is_empty() {
            continue;
        }
        // Keep DNS separate: a provider resolver may already fall inside
        // a destination prefix, which would overlap in an anonymous set.
        let groups = addr_groups(doc.split_families(d).0);
        let dns = addr_groups(c.dns.iter().map(ToString::to_string).collect());
        for group in groups.into_iter().chain(dns) {
            writeln!(
                out,
                "iifname {} ct state new ct status & confirmed == 0 ip daddr {group} counter ct mark set ct mark or {DEST_MARK:#x} comment {}",
                ifset(&ifs),
                q(&format!("vpn-client-{name}:mark"))
            )
            .unwrap();
        }
        // Carry only our bit to the packet mark on the way out, never
        // on replies arriving from the tunnel.
        writeln!(
            out,
            "iifname {} ct mark and {DEST_MARK:#x} != 0 meta mark set meta mark or {DEST_MARK:#x} comment {}",
            ifset(&ifs),
            q(&format!("vpn-client-{name}:carry"))
        )
        .unwrap();
    }
    out
}

/// The `blocklists` chain (#379), its own prerouting hook at mangle
/// priority (#392): after conntrack, so a drop can match who started a
/// connection, and before DNAT, so a listed address is dropped on its way
/// to the firewall and to a forward alike, and a flow begun before it was
/// listed stops too. Each list's sets are declared empty and
/// kept across a reload: the coordinator fills them from the lists it
/// fetches. Empty without blocklists or a WAN.
fn blocklist_chain(doc: &Document, v6: bool, out: &mut Rendered, sets: &mut String) -> String {
    use sparewall_config::blocklists::{entry, set_names};
    let wan = wan_input_ifaces(doc);
    if doc.blocklists.is_empty() || wan.is_empty() {
        return String::new();
    }
    let (ex4, ex6) = blocklist_exempt(doc);
    // What a WAN learns its addresses and routes with, whoever the ISP's
    // gateway is (a DHCP-learned one isn't known here): DHCP and DHCPv6
    // replies, VRRP, and link-local IPv6 (neighbour discovery, router
    // advertisements), which no list can name anyway.
    let mut chain = String::from(
        "udp sport 67 udp dport 68 return comment \"blocklist:exempt\"\n\
         meta l4proto vrrp return comment \"blocklist:exempt\"\n",
    );
    if v6 {
        chain.push_str(
            "udp sport 547 udp dport 546 return comment \"blocklist:exempt\"\n\
             ip6 saddr fe80::/10 return comment \"blocklist:exempt\"\n",
        );
    }
    // Each VPN's own ports on the firewall (#393): a roaming peer has no
    // endpoint to exempt, and it may be on a listed network (a hotel, a
    // shared mobile address). WireGuard answers only its peers' keys, so
    // dropping by source there gains nothing. The chain runs before DNAT,
    // where a forward's address can be the firewall's too: a port a UDP
    // forward from the WAN also takes isn't exempt, so the forward stays
    // under the lists. The extra ports are redirected over IPv4 only.
    let forwarded = |p: &u16| sparewall_config::validate::wan_udp_forward(doc, *p).is_some();
    let listen: BTreeSet<u16> = doc
        .vpn
        .values()
        .map(|v| v.listen_port)
        .filter(|p| !forwarded(p))
        .collect();
    let extra: BTreeSet<u16> = doc
        .vpn
        .values()
        .flat_map(|v| v.extra_ports.iter().copied())
        .filter(|p| !forwarded(p))
        .collect();
    for (family, ports) in [("", &listen), ("meta nfproto ipv4 ", &extra)] {
        if ports.is_empty() {
            continue;
        }
        let ports = match_expr(&Match::List(
            ports
                .iter()
                .map(|p| MatchItem::Number(u32::from(*p)))
                .collect(),
        ));
        writeln!(
            chain,
            "iifname {} {family}udp dport {ports} fib daddr type local return comment \"blocklist:exempt-vpn\"",
            ifset(&wan)
        )
        .unwrap();
    }
    // Outbound is from inside: not from the WAN, the sync link or tunnel,
    // or the node itself.
    let mut not_inside = wan.clone();
    not_inside.push("lo".into());
    if let Some(sync) = doc.cluster.sync_network.as_deref()
        && let Some(i) = doc.network_iface(sync)
    {
        not_inside.push(i.to_string());
    }
    if doc.is_pair() {
        not_inside.push(SYNC_TUNNEL_IFACE.to_string());
    }
    not_inside.sort();
    not_inside.dedup();
    for (name, b) in &doc.blocklists {
        let (s4, s6) = set_names(name);
        for (set, ty) in [(&s4, "ipv4_addr"), (&s6, "ipv6_addr")] {
            writeln!(
                sets,
                "\tset {set} {{\n\t\ttype {ty}\n\t\tflags interval\n\t\tauto-merge\n\t}}"
            )
            .unwrap();
            out.meta.preserved_sets.push(set.clone());
        }
        let mut a4 = ex4.clone();
        let mut a6 = ex6.clone();
        for a in &b.allow {
            match entry(a) {
                Some(ipnet::IpNet::V4(n)) => a4.push(n.to_string()),
                Some(ipnet::IpNet::V6(n)) => a6.push(n.to_string()),
                None => {}
            }
        }
        let not = |els: &[String]| {
            if els.is_empty() {
                String::new()
            } else {
                format!(" != {{ {} }}", els.join(", "))
            }
        };
        let families: Vec<(&str, &String, String)> = std::iter::once(("ip", &s4, not(&a4)))
            .chain(v6.then(|| ("ip6", &s6, not(&a6))))
            .collect();
        for d in b.directions() {
            let (iif, dir, field) = match d {
                BlocklistDirection::Inbound => {
                    (format!("iifname {}", ifset(&wan)), "inbound", "saddr")
                }
                BlocklistDirection::Outbound => (
                    format!("iifname != {}", ifset(&not_inside)),
                    "outbound",
                    "daddr",
                ),
            };
            for (fam, set, except) in &families {
                let except = if except.is_empty() {
                    String::new()
                } else {
                    format!(" {fam} {field}{except}")
                };
                // Only the side that started the connection: each of its
                // packets is in the original direction, even of a flow begun
                // before the address was listed, and the other side's
                // replies are left to the other direction (#392). A packet
                // conntrack has no entry for (invalid, untracked) matches
                // neither: the filter's state rule drops the invalid, and
                // the untracked (VRRP) are exempt above.
                writeln!(
                    chain,
                    "{iif} ct direction original {fam} {field} @{set}{except} counter drop comment {}",
                    q(&format!("blocklist:{name}:{dir}"))
                )
                .unwrap();
            }
        }
    }
    chain
}

/// Devices (#365): each a pair of sets, IPv4 and IPv6, holding its fixed
/// addresses and the ones it is seen sending from, which rules match as
/// `@<device>`; and the chains that learn them. In prerouting, from the
/// inside networks' interfaces (Ethernet: a port, a VLAN, a bond), a frame
/// from a device's MAC jumps to its chain, which adds the source address
/// to its set, or refreshes it, for an hour. Before the forward and input
/// chains, so the same packet already matches. Unspecified and link-local
/// sources aren't learned. A full set learns nothing more, and the packets
/// it couldn't learn from are counted. The sets aren't kept across a
/// reload: a device is learned again from its next packet.
fn device_chains(doc: &Document, sc: &mut Script) {
    use sparewall_config::devices::{
        LEARN_V4, LEARN_V6, TIMEOUT, chain_name, fixed, macs, set_names,
    };
    if doc.devices.is_empty() {
        return;
    }
    let mut vmap: Vec<String> = Vec::new();
    for (name, d) in &doc.devices {
        let (s4, s6) = set_names(name);
        let (f4, f6) = fixed(doc, d);
        for (set, ty, learn, els) in [
            (&s4, "ipv4_addr", LEARN_V4, &f4),
            (&s6, "ipv6_addr", LEARN_V6, &f6),
        ] {
            write!(
                sc.sets,
                "\tset {set} {{\n\t\ttype {ty}\n\t\tsize {}\n\t\tflags dynamic,timeout\n",
                learn + els.len()
            )
            .unwrap();
            if !els.is_empty() {
                writeln!(sc.sets, "\t\telements = {{ {} }}", els.join(", ")).unwrap();
            }
            sc.sets.push_str("\t}\n");
        }
        let m = macs(doc, d);
        if m.is_empty() {
            continue;
        }
        let chain = chain_name(name);
        sc.chain(
            &chain,
            format!(
                "ip saddr {{ 0.0.0.0, 169.254.0.0/16 }} return\n\
                 update @{s4} {{ ip saddr timeout {TIMEOUT} }} return\n\
                 ip6 saddr {{ ::, fe80::/10 }} return\n\
                 update @{s6} {{ ip6 saddr timeout {TIMEOUT} }} return\n\
                 counter comment {}\n",
                q(&format!("device:{name}:full"))
            ),
        );
        for mac in m {
            vmap.push(format!("{mac} : jump {chain}"));
        }
    }
    if vmap.is_empty() {
        return;
    }
    let mut inside: Vec<String> = doc
        .networks
        .iter()
        // Not the WAN, and not a sync network of its own; a sync network
        // shared with the LAN (two-NIC pairs, #177) is the LAN, and learns.
        .filter(|(_, net)| !matches!(net.role, NetworkRole::Wan | NetworkRole::Sync))
        .filter_map(|(n, _)| doc.network_iface(n).map(str::to_string))
        .collect();
    inside.sort();
    inside.dedup();
    if inside.is_empty() {
        return;
    }
    // (`devices` is a word of nft's own.)
    sc.chain(
        "learn_devices",
        format!(
            "type filter hook prerouting priority mangle; policy accept;\n\
             iifname {} ether saddr vmap {{ {} }}\n",
            ifset(&inside),
            vmap.join(", ")
        ),
    );
}

/// The interfaces WAN traffic reaches the node on: the WAN's own links,
/// and its public side where that is the macvlan with the virtual MAC
/// (#54, #176).
fn wan_input_ifaces(doc: &Document) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for (n, _) in doc.networks_with_role(NetworkRole::Wan) {
        v.extend(doc.network_iface(n).map(str::to_string));
        v.extend(doc.public_iface(n).map(str::to_string));
    }
    v.sort();
    v.dedup();
    v
}

/// The firewall never serves DNS, DHCP or NTP on the WAN (#363), and
/// validation refuses a policy that opens them there. This drops them
/// whatever the policies say, as a second layer: before the state rule,
/// so no flow conntrack knows carries on either. A VPN that listens on
/// one of the UDP ports (WireGuard on 53, to get past networks that
/// allow only DNS) keeps it. The node's own queries and time requests
/// leave from other ports, so their replies don't match. Counted, so
/// probes from the WAN show.
fn wan_services(doc: &Document) -> String {
    let ifs = wan_input_ifaces(doc);
    if ifs.is_empty() {
        return String::new();
    }
    let listen: Vec<u16> = doc.vpn.values().map(|v| v.listen_port).collect();
    let udp: Vec<String> = WAN_NEVER_UDP
        .iter()
        .filter(|p| !listen.contains(p))
        .map(u16::to_string)
        .collect();
    let mut s = format!(
        "iifname {} tcp dport 53 counter drop comment \"infra:wan-services\"\n",
        ifset(&ifs)
    );
    if !udp.is_empty() {
        writeln!(
            s,
            "iifname {} udp dport {} counter drop comment \"infra:wan-services\"",
            ifset(&ifs),
            set_lit(udp)
        )
        .unwrap();
    }
    s
}

/// IPv6 DNS that would escape a filtered network's view (#359,
/// [`crate::unbound::ipv6_dns_refused`]): all of it, or that from
/// link-local addresses. Refused, not dropped, so clients fall back to
/// the IPv4 resolver DHCP gave them at once. Before the state rule, so a
/// flow conntrack knows from before stops too.
fn dns_filtered_ipv4_only(doc: &Document) -> String {
    use crate::unbound::{Ipv6Dns, ipv6_dns_refused};
    let mut all: Vec<String> = Vec::new();
    let mut ll: Vec<String> = Vec::new();
    for n in doc.networks.keys() {
        let into = match ipv6_dns_refused(doc, n) {
            Some(Ipv6Dns::Refused) => &mut all,
            Some(Ipv6Dns::LinkLocalRefused) => &mut ll,
            None => continue,
        };
        into.extend(doc.network_iface(n).map(str::to_string));
        into.extend(doc.ipv6_gateway_iface(n));
    }
    let mut s = String::new();
    for (ifs, from) in [(&mut all, ""), (&mut ll, " ip6 saddr fe80::/10")] {
        if ifs.is_empty() {
            continue;
        }
        ifs.sort();
        ifs.dedup();
        let i = ifset(ifs);
        writeln!(
            s,
            "iifname {i} meta nfproto ipv6{from} udp dport 53 reject with icmpv6 port-unreachable comment \"service:dns-filtered-ipv4-only\"\n\
             iifname {i} meta nfproto ipv6{from} tcp dport 53 reject with tcp reset comment \"service:dns-filtered-ipv4-only\""
        )
        .unwrap();
    }
    s
}

/// Input rules for services the document turns on.
fn service_rules(doc: &Document, input: &mut String) {
    let ifs = |nets: &mut dyn Iterator<Item = &String>| -> Vec<String> {
        let mut v: Vec<String> = nets
            .filter_map(|n| doc.network_iface(n).map(str::to_string))
            .collect();
        v.sort();
        v.dedup();
        v
    };
    if let Some(d) = &doc.dhcp {
        let v = ifs(&mut d.networks.keys());
        if !v.is_empty() {
            writeln!(
                input,
                "iifname {} udp dport 67 accept comment \"service:dhcp\"",
                ifset(&v)
            )
            .unwrap();
        }
    }
    let v = dns_ifaces(doc);
    if !v.is_empty() {
        writeln!(
            input,
            "iifname {} meta l4proto {{ tcp, udp }} th dport 53 accept comment \"service:dns\"",
            ifset(&v)
        )
        .unwrap();
    }
    if let Some(n) = &doc.ntp {
        let v = ifs(&mut n.serve.iter());
        if !v.is_empty() {
            writeln!(
                input,
                "iifname {} udp dport 123 accept comment \"service:ntp\"",
                ifset(&v)
            )
            .unwrap();
        }
    }
    // The VPN endpoint is a public address.
    let wan_ifs = wan_input_ifaces(doc);
    for (name, vpn) in &doc.vpn {
        if !wan_ifs.is_empty() {
            writeln!(
                input,
                "iifname {} udp dport {} accept comment {}",
                ifset(&wan_ifs),
                vpn.listen_port,
                q(&format!("service:vpn-{name}"))
            )
            .unwrap();
        }
    }
}

pub(crate) fn render_bootstrap(id: &Identity, out: &mut Rendered) {
    let mgmt = crate::networkd::bootstrap_iface(id);
    let mut sc = Script {
        sets: String::new(),
        chains: Vec::new(),
    };
    let mut input = String::from("type filter hook input priority filter; policy drop;\n");
    input.push_str(CT_STATE);
    input.push_str("iifname \"lo\" accept\n");
    writeln!(
        input,
        "iifname {} tcp dport {} accept comment \"anti-lockout\"",
        q(mgmt),
        set_lit(ANTI_LOCKOUT_PORTS.iter().map(u16::to_string))
    )
    .unwrap();
    writeln!(
        input,
        "iifname {} icmp type echo-request limit rate 10/second accept comment \"bootstrap:ping\"",
        q(mgmt)
    )
    .unwrap();
    if id.management.address.is_none() {
        writeln!(
            input,
            "iifname {} udp sport 67 udp dport 68 accept comment \"infra:dhcp-client\"",
            q(mgmt)
        )
        .unwrap();
    }
    input.push_str(IPV6_LINK_LOCAL);
    input.push_str("counter comment \"default:input\"\n");
    sc.chain("input", input);
    sc.chain(
        "forward",
        "type filter hook forward priority filter; policy drop;\ncounter comment \"default:forward\"\n".into(),
    );
    sc.chain(
        "output",
        "type filter hook output priority filter; policy accept;\n".into(),
    );
    out.add(Subsystem::Nft, SCRIPT, sc.build());
}
