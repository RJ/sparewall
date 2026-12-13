use serde_json::json;

use super::*;
use crate::path::{combine, get, parse_assignment, parse_path, set_patch, unset_patch};

const STANDALONE: &str = include_str!("../../../examples/standalone.yaml");
const PAIR: &str = include_str!("../../../examples/pair.yaml");
const TWO_NIC: &str = include_str!("../../../examples/two-nic.yaml");
const TWO_NIC_PAIR: &str = include_str!("../../../examples/two-nic-pair.yaml");

fn load(text: &str) -> Document {
    parse(text, Format::Yaml).unwrap_or_else(|e| panic!("{e}"))
}

fn assert_valid(doc: &Document) {
    let issues = validate(doc);
    let errs = validate::errors(&issues);
    assert!(errs.is_empty(), "unexpected errors: {errs:#?}");
}

fn error_paths(doc: &Document) -> Vec<String> {
    validate(doc)
        .into_iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| format!("{}: {}", i.path, i.message))
        .collect()
}

fn warnings(doc: &Document) -> Vec<String> {
    validate::warnings(&validate(doc))
}

fn has_error(doc: &Document, needle: &str) -> bool {
    error_paths(doc).iter().any(|e| e.contains(needle))
}

#[test]
fn examples_are_valid() {
    assert_valid(&load(STANDALONE));
    assert_valid(&load(PAIR));
    assert_valid(&load(TWO_NIC));
    assert_valid(&load(TWO_NIC_PAIR));
    // The two-NIC examples name their admin, so nothing to warn about.
    for d in [load(TWO_NIC), load(TWO_NIC_PAIR)] {
        assert!(
            !warnings(&d)
                .iter()
                .any(|w| w.starts_with("management.sources")),
            "{:?}",
            warnings(&d)
        );
    }
}

/// #177: the management network may be an ordinary one, in a zone; then
/// who reaches the node is worth saying, and the sync tunnel may share it.
#[test]
fn management_and_sync_on_the_lan() {
    let mut open_lan = load(TWO_NIC);
    open_lan.management.sources = None;
    assert_valid(&open_lan);
    assert!(warnings(&open_lan).iter().any(|w| w.starts_with(
        "management.sources: every host on network \"lan\" reaches the node's SSH and HTTPS"
    )));
    // A dedicated management network, in no zone: nothing to warn about.
    assert!(
        !warnings(&load(STANDALONE))
            .iter()
            .any(|w| w.starts_with("management.sources"))
    );
    assert!(has_error(
        &edit(
            TWO_NIC,
            json!({"management": {"sources": ["not-an-address"]}})
        ),
        "management.sources: expected an IPv4 or IPv6 address"
    ));
    assert!(has_error(
        &edit(TWO_NIC, json!({"management": {"sources": ["@nowhere"]}})),
        "management.sources"
    ));
    // Sync over the WAN is refused, and over a network without both
    // nodes' addresses.
    assert!(has_error(
        &edit(TWO_NIC_PAIR, json!({"cluster": {"sync_network": "wan"}})),
        "cluster.sync_network: network \"wan\" is the WAN"
    ));
    assert!(has_error(
        &edit(
            TWO_NIC_PAIR,
            json!({"networks": {"lan": {"addresses": {"fw2": null}}}})
        ),
        "cluster.sync_network: network \"lan\" needs an address for each node"
    ));
    // The usual dedicated sync network still works.
    assert_valid(&load(PAIR));
    // A new field: revision 3.
    assert_eq!(
        crate::schema::revision(&serde_json::to_value(load(TWO_NIC)).unwrap()),
        3
    );
    assert!(crate::schema::revision(&serde_json::to_value(&open_lan).unwrap()) < 3);
}

#[test]
fn hash_is_stable_across_key_order_and_format() {
    let doc = load(STANDALONE);
    let h = hash(&doc);
    // JSON export reparsed.
    let json = export(&doc, Format::Json);
    assert_eq!(hash(&parse(&json, Format::Json).unwrap()), h);
    // YAML export reparsed.
    let yaml = export(&doc, Format::Yaml);
    assert_eq!(hash(&parse(&yaml, Format::Yaml).unwrap()), h);
    // Reverse every object's key order.
    fn reverse(v: &serde_json::Value) -> serde_json::Value {
        match v {
            serde_json::Value::Object(m) => {
                let mut pairs: Vec<_> = m.iter().collect();
                pairs.reverse();
                let mut s = String::from("{");
                for (i, (k, v)) in pairs.into_iter().enumerate() {
                    if i > 0 {
                        s.push(',');
                    }
                    s.push_str(&serde_json::to_string(k).unwrap());
                    s.push(':');
                    s.push_str(&reverse(v).to_string());
                }
                s.push('}');
                serde_json::from_str(&s).unwrap()
            }
            serde_json::Value::Array(a) => {
                serde_json::Value::Array(a.iter().map(reverse).collect())
            }
            other => other.clone(),
        }
    }
    let rev = reverse(&to_value(&doc));
    assert_eq!(hash(&from_value(rev).unwrap()), h);
}

#[test]
fn defaults_are_canonical() {
    // Stating a default explicitly hashes the same as omitting it.
    let doc = load(STANDALONE);
    let mut v = to_value(&doc);
    merge_patch(&mut v, &json!({"management": {"anti_lockout": true}}));
    assert_eq!(hash(&from_value(v).unwrap()), hash(&doc));
}

#[test]
fn export_is_idempotent() {
    for text in [STANDALONE, PAIR] {
        let doc = load(text);
        for f in [Format::Json, Format::Yaml] {
            let once = export(&doc, f);
            let twice = export(&parse(&once, f).unwrap(), f);
            assert_eq!(once, twice);
        }
    }
}

#[test]
fn yaml_is_1_2() {
    // YAML 1.1 would read `no` and `on` as booleans.
    let v = parse_value("a: no\nb: 10\nc: on\nd: true\n", Format::Yaml).unwrap();
    assert_eq!(v, json!({"a": "no", "b": 10, "c": "on", "d": true}));
    assert!(parse_value("a: 1\na: 2\n", Format::Yaml).is_err());
}

#[test]
fn type_errors_have_paths() {
    let mut v = to_value(&load(STANDALONE));
    v["networks"]["users"]["vlan"] = json!("twenty");
    let err = from_value(v).unwrap_err().to_string();
    assert!(err.starts_with("networks.users.vlan"), "{err}");
    let mut v = to_value(&load(STANDALONE));
    v["zones"]["users"]["bogus"] = json!(1);
    let err = from_value(v).unwrap_err().to_string();
    assert!(err.contains("bogus"), "{err}");
}

#[test]
fn paths_parse_and_format() {
    assert_eq!(
        parse_path("policy.'wan->self'.rules").unwrap(),
        ["policy", "wan->self", "rules"]
    );
    assert_eq!(parse_path("a.\"b.c\"").unwrap(), ["a", "b.c"]);
    assert_eq!(parse_path("").unwrap(), Vec::<String>::new());
    assert!(parse_path("a..b").is_err());
    assert!(parse_path("a.'b").is_err());
    let segs = ["policy", "wan->self", "rules"];
    assert_eq!(parse_path(&path::format_path(&segs)).unwrap(), segs);
}

#[test]
fn set_types_values_from_schema() {
    let (p, v) = parse_assignment("networks.users.vlan=20").unwrap();
    assert_eq!(p, ["networks", "users", "vlan"]);
    assert_eq!(v, json!(20));
    // A string field keeps a numeric-looking value as a string.
    let (_, v) = parse_assignment("dhcp.users.reservations.x.mac=52:54:00:00:00:01").unwrap();
    assert_eq!(v, json!("52:54:00:00:00:01"));
    let (_, v) = parse_assignment("vpn.rw.endpoint=1234").unwrap();
    assert_eq!(v, json!("1234"));
    let (_, v) = parse_assignment("networks.wan.dhcp_client=true").unwrap();
    assert_eq!(v, json!(true));
    let (_, v) = parse_assignment("cluster.nodes=[fw1, fw2]").unwrap();
    assert_eq!(v, json!(["fw1", "fw2"]));
    assert!(parse_assignment("networks.users.vlan=abc").is_err());
    // Untagged enums accept either form.
    let (_, v) = parse_assignment("policy.'a->b'.rules.r.dport=443").unwrap();
    assert_eq!(v, json!(443));
    let (_, v) = parse_assignment("policy.'a->b'.rules.r.dport=@web").unwrap();
    assert_eq!(v, json!("@web"));
}

#[test]
fn set_then_get_round_trips() {
    let doc = load(STANDALONE);
    let mut v = to_value(&doc);
    let patch = combine([
        set_patch(&["networks", "users", "vip"], json!("192.0.2.254/24")).unwrap(),
        set_patch(&["dhcp", "users", "pool"], json!("192.0.2.50-192.0.2.60")).unwrap(),
    ]);
    merge_patch(&mut v, &patch);
    let doc2 = from_value(v.clone()).unwrap();
    let v2 = to_value(&doc2);
    assert_eq!(
        get(&v2, &["networks", "users", "vip"]),
        Some(&json!("192.0.2.254/24"))
    );
    assert_eq!(
        get(&v2, &["dhcp", "users", "pool"]),
        Some(&json!("192.0.2.50-192.0.2.60"))
    );
    // Merging the same patch again changes nothing.
    let mut v3 = v2.clone();
    merge_patch(&mut v3, &patch);
    assert_eq!(v3, v2);
}

#[test]
fn unset_removes_map_entries() {
    let mut v = to_value(&load(PAIR));
    merge_patch(
        &mut v,
        &unset_patch(&["vpn", "roadwarrior", "peers", "alice-laptop"]).unwrap(),
    );
    let doc = from_value(v).unwrap();
    assert!(doc.vpn["roadwarrior"].peers.is_empty());
}

#[test]
fn json_patch_ops() {
    let mut v = to_value(&load(PAIR));
    json_patch(
        &mut v,
        &json!([
            {"op": "replace", "path": "/cluster/nodes/1", "value": "fw9"},
        ]),
    )
    .unwrap();
    assert_eq!(v["cluster"]["nodes"], json!(["fw1", "fw9"]));
    assert!(json_patch(&mut v, &json!([{"op": "remove", "path": "/nope"}])).is_err());
}

#[test]
fn diff_summary_lists_leaves() {
    let a = json!({"x": {"y": 1, "z": 2}, "k": 1});
    let b = json!({"x": {"y": 1, "z": 3}, "n": {"m": true}});
    assert_eq!(
        diff_summary(&a, &b),
        ["- k", "+ n = {\"m\":true}", "~ x.z = 3"]
    );
}

#[test]
fn explain_describes_fields() {
    let text = schema::explain(&["networks", "users"]).unwrap();
    assert!(text.contains("vlan"), "{text}");
    assert!(text.contains("802.1Q"), "{text}");
    let text = schema::explain(&["policy", "a->b", "action"]).unwrap();
    assert!(text.contains("accept | drop | reject"), "{text}");
    assert!(schema::explain(&["nope"]).is_none());
}

// --- semantic validation -------------------------------------------------

fn edit(text: &str, patch: serde_json::Value) -> Document {
    let mut v = to_value(&load(text));
    merge_patch(&mut v, &patch);
    from_value(v).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn rejects_sync_network_when_standalone() {
    let d = edit(STANDALONE, json!({"cluster": {"sync_network": "mgmt"}}));
    assert!(has_error(&d, "standalone node has no sync network"));
}

#[test]
fn pair_needs_vrid_and_sync() {
    let d = edit(PAIR, json!({"networks": {"users": {"vrid": null}}}));
    assert!(has_error(&d, "needs a VRRP ID"));
    let d = edit(PAIR, json!({"cluster": {"sync_network": null}}));
    assert!(has_error(&d, "needs a sync network"));
    let d = edit(PAIR, json!({"networks": {"wan": {"vrid": 20}}}));
    assert!(has_error(&d, "already used by network"));
}

#[test]
fn rejects_overlaps_and_bad_addresses() {
    let d = edit(
        STANDALONE,
        json!({"networks": {"guests": {"addresses": {"fw1": "192.0.2.5/25"}, "vip": "192.0.2.6/25"}}}),
    );
    assert!(has_error(&d, "overlaps"), "{:?}", error_paths(&d));
    let d = edit(
        STANDALONE,
        json!({"networks": {"users": {"vip": "192.0.3.1/24"}}}),
    );
    assert!(has_error(&d, "not in the network's subnet"));
    let d = edit(
        STANDALONE,
        json!({"networks": {"users": {"vip": "192.0.2.2/24"}}}),
    );
    assert!(has_error(&d, "must differ"));
}

#[test]
fn rejects_missing_references() {
    let d = edit(
        STANDALONE,
        json!({"zones": {"users": {"networks": ["nope"]}}}),
    );
    assert!(has_error(&d, "no network named \"nope\""));
    let d = edit(
        STANDALONE,
        json!({"policy": {"users->mars": {"action": "accept"}}}),
    );
    assert!(has_error(&d, "no zone named \"mars\""));
    let d = edit(
        STANDALONE,
        json!({"policy": {"wan->self": {"rules": {"x": {"order": 300, "proto": "tcp", "dport": "@nope", "action": "accept"}}}}}),
    );
    assert!(has_error(&d, "no object named \"nope\""));
    let d = edit(
        STANDALONE,
        json!({"policy": {"wan->self": {"rules": {"x": {"order": 300, "proto": "tcp", "src": "@web", "action": "accept"}}}}}),
    );
    assert!(has_error(&d, "is not of type ipv4"));
    let d = edit(
        STANDALONE,
        json!({"raw": {"r": {"at": {"pair": "wan->guests", "position": "after"}, "order": 1, "nft": "counter"}}}),
    );
    assert!(has_error(&d, "no policy for"));
}

#[test]
fn rejects_rule_mistakes() {
    let d = edit(
        STANDALONE,
        json!({"policy": {"wan->self": {"rules": {"dup": {"order": 100, "proto": "tcp", "dport": 1, "action": "accept"}}}}}),
    );
    assert!(has_error(&d, "order 100 is also used"));
    let d = edit(
        STANDALONE,
        json!({"policy": {"wan->self": {"rules": {"p": {"order": 5, "dport": 22, "action": "accept"}}}}}),
    );
    assert!(has_error(&d, "ports need proto"));
    let d = edit(
        STANDALONE,
        json!({"policy": {"wan->self": {"rules": {"p": {"order": 5, "proto": "tcp", "dport": "70000", "action": "accept"}}}}}),
    );
    assert!(has_error(&d, "expected a port"));
    let d = edit(
        STANDALONE,
        json!({"policy": {"wan->self": {"rules": {"p": {"order": 5, "proto": "icmp", "limit": "fast", "action": "accept"}}}}}),
    );
    assert!(has_error(&d, "expected e.g. 10/second"));
    let d = edit(
        STANDALONE,
        json!({"raw": {"evil": {"at": {"hook": "forward"}, "order": 1, "nft": "accept; flush ruleset"}}}),
    );
    assert!(has_error(&d, "one statement per entry"));
}

#[test]
fn rejects_dhcp_mistakes() {
    let d = edit(
        STANDALONE,
        json!({"dhcp": {"users": {"pool": "192.0.2.1-192.0.2.50"}}}),
    );
    assert!(has_error(&d, "contains the firewall's address"));
    let d = edit(
        STANDALONE,
        json!({"dhcp": {"users": {"pool": "10.1.1.1-10.1.1.2"}}}),
    );
    assert!(has_error(&d, "not inside the usable range"));
    let d = edit(
        STANDALONE,
        json!({"dhcp": {"wan": {"pool": "1.1.1.1-1.1.1.2"}}}),
    );
    assert!(has_error(&d, "not served on WAN"));
    let d = edit(PAIR, json!({"dhcp": {"provider": "networkd"}}));
    assert!(has_error(&d, "cannot run in an HA pair"));
    let d = edit(STANDALONE, json!({"dhcp": {"provider": "dnsmasq"}}));
    assert!(has_error(&d, "unknown provider \"dnsmasq\"; use kea"));
}

/// #10: a provider the table lists but this release does not build is
/// rejected (it used to validate and then render nothing), while stored
/// history naming it stays readable.
#[test]
fn rejects_providers_not_built_yet() {
    let path = "dhcp.provider";
    let d = edit(STANDALONE, json!({"dhcp": {"provider": "networkd"}}));
    let e = error_paths(&d);
    assert!(
        e.iter()
            .any(|e| e.starts_with(path) && e.contains("not built yet")),
        "{path}: {e:?}"
    );
    assert!(
        crate::validate::errors(&crate::validate::validate_history(&d)).is_empty(),
        "{path}: history stays readable"
    );
    let d = edit(
        STANDALONE,
        json!({"logging": {"remote": {"provider": "fluentd", "destination": "x:1"}}}),
    );
    assert!(has_error(
        &d,
        "unknown provider \"fluentd\"; use journal-upload, syslog"
    ));
    // ACME DNS: any provider but rfc2136 is a lego provider code, whose
    // options are environment variables.
    let cert = |provider: &str, options: serde_json::Value| {
        json!({"tls": {"certificates": {"mgmt": {
            "names": ["fw.example.org"],
            "acme": {
                "directory": "https://acme.example/dir",
                "dns": {"provider": provider, "credentials": "secret:dns",
                        "options": options}
            }
        }}}})
    };
    let server = json!({"server": "ns.example:53"});
    assert!(!has_error(
        &edit(STANDALONE, cert("rfc2136", server.clone())),
        "provider"
    ));
    let d = edit(STANDALONE, cert("cloudflare", json!({})));
    assert!(
        error_paths(&d).iter().all(|e| !e.contains("acme")),
        "{:?}",
        error_paths(&d)
    );
    let d = edit(
        STANDALONE,
        cert("gcloud", json!({"GCE_PROJECT": "p", "server": "x"})),
    );
    assert!(has_error(&d, "options are its environment variables"));
    assert_eq!(
        error_paths(&d)
            .iter()
            .filter(|e| e.contains("acme"))
            .count(),
        1
    );
    let d = edit(STANDALONE, cert("Cloud Flare", json!({})));
    assert!(has_error(&d, "neither rfc2136 nor a lego provider code"));
}

/// Certificate names become file and secret names: no separators or
/// traversal (#38 review).
#[test]
fn rejects_certificate_names_that_are_not_plain() {
    for bad in ["../../etc/environment", "a/b", ".env", "Mgmt", "-x", ""] {
        let d = edit(
            STANDALONE,
            json!({"tls": {"certificates": {bad: {"names": ["fw.example.org"]}}}}),
        );
        assert!(
            has_error(&d, "a certificate name is lowercase letters"),
            "{bad:?}: {:?}",
            error_paths(&d)
        );
    }
    let d = edit(
        STANDALONE,
        json!({"tls": {"certificates": {"mgmt-2": {"names": ["fw.example.org"]}}}}),
    );
    assert!(!has_error(&d, "a certificate name"));
}

#[test]
fn rejects_port_mistakes() {
    let d = edit(
        PAIR,
        json!({"ports": {"fw2": {"uplink": {"bond": {"primary": "9c:6b:00:00:00:01"}}}}}),
    );
    assert!(has_error(&d, "only valid with mode active-backup"));
    let d = edit(PAIR, json!({"ports": {"fw2": null}}));
    assert!(has_error(&d, "not bound on node \"fw2\""));
    let d = edit(
        STANDALONE,
        json!({"ports": {"fw1": {"uplink": {"nic": "eth0"}}}}),
    );
    assert!(has_error(&d, "MAC address or a udev path"));
    let d = edit(
        STANDALONE,
        json!({"networks": {"averyveryverylongname": {"port": "uplink", "vlan": 50, "addresses": {"fw1": "10.5.0.1/24"}}}}),
    );
    assert!(has_error(&d, "at most 15 characters"));
}

#[test]
fn secrets_must_be_references() {
    let d = edit(
        STANDALONE,
        json!({"backup": {"enabled": true, "credentials": "hunter2"}}),
    );
    assert!(has_error(&d, "secret:<name>"));
    let d = edit(
        STANDALONE,
        json!({"backup": {"enabled": true, "credentials": "secret:restic-s3"}}),
    );
    assert_valid(&d);
    let psk = |k: &str| {
        edit(
            PAIR,
            json!({"vpn": {"roadwarrior": {"peers": {"alice-laptop": {"preshared_key": k}}}}}),
        )
    };
    let d = psk("8y4o0Hq9w1VQ0p2Zr0qYx3vJk7o5nT1mB2cD3eF4gH0=");
    assert!(has_error(
        &d,
        "vpn.roadwarrior.peers.alice-laptop.preshared_key"
    ));
    assert_valid(&psk("secret:psk-alice"));
}

#[test]
fn self_zone_is_reserved() {
    let d = edit(STANDALONE, json!({"zones": {"self": {"networks": []}}}));
    assert!(has_error(&d, "built in"));
}

#[test]
fn rejects_settings_not_built_yet() {
    let d = edit(STANDALONE, json!({"dhcp": {"provider": "networkd"}}));
    assert!(has_error(
        &d,
        "dhcp.provider: the networkd provider is not built yet"
    ));
    // What is built stays valid.
    for metrics in ["external", "local", "off"] {
        assert_valid(&edit(STANDALONE, json!({"metrics": {"mode": metrics}})));
    }
    assert_valid(&edit(
        STANDALONE,
        json!({"updates": {"channel": "testing", "mode": "manual"}}),
    ));
    // History may hold passthrough options that this release refuses:
    // builds before 0.1.0 took anything there.
    let d = edit(
        STANDALONE,
        json!({"provider_options": {"kea": {"valid-lifetime": 600}, "chrony": {}}}),
    );
    assert_eq!(error_paths(&d).len(), 2, "{:?}", error_paths(&d));
    let history = validate::validate_history(&d);
    assert!(validate::errors(&history).is_empty(), "{history:?}");
}

/// Passthrough options (#143): Kea's merged into Dhcp4 and a network's
/// subnet, Unbound's by clause; keys Sparewall sets are refused, and a
/// provider not in use only warns.
#[test]
fn provider_options_are_checked() {
    let po = |v: serde_json::Value| edit(STANDALONE, json!({"provider_options": v}));
    let good = po(json!({
        "kea": {
            "client-classes": [{"name": "voip", "test": "substring(option[60].hex,0,6) == 'Polycom'"}],
            "option-def": [{"name": "tftp", "code": 150, "type": "ipv4-address"}],
            "networks": {"users": {"option-data": [{"name": "tftp", "data": "192.0.2.5"}]}},
        },
        "unbound": {
            "server": {"cache-min-ttl": 60, "serve-expired": true, "local-zone": ["\"lab.\" static", "\"ads.\" refuse"]},
            "forward-zone": [{"name": "corp.example.", "forward-addr": ["10.1.1.1", "10.1.1.2"]}],
            "stub-zone": [{"name": "10.in-addr.arpa.", "stub-addr": "10.1.1.1"}],
        },
    }));
    assert_valid(&good);
    assert!(warnings(&good).is_empty(), "{:?}", warnings(&good));
    assert_eq!(schema::revision(&serde_json::to_value(&good).unwrap()), 7);

    let bad = po(json!({
        "kea": {
            "hooks-libraries": [],
            "dhcp-ddns": {"enable-updates": true},
            "valid-lifetime": 600,
            "Dhcp4": {},
            "networks": {
                "nope": {},
                "users": {"pools": [], "valid-lifetime": 60, "option-data": {}},
                "guests": {"option-data": [{"name": "tftp"}, {"code": 6, "data": "9.9.9.9"}]},
            },
        },
        "unbound": {
            "server": {"interface": "0.0.0.0", "interface-action": "eth0 allow", "ip-address": "0.0.0.0", "access-control-view": "0.0.0.0/0 v", "include": "/x", "Bad_Name": 1, "x": "a\nforward-zone:", "y": [], "z": {}},
            "forward-zone": [{"forward-addr": "10.1.1.1"}, {"name": "a."}, {"name": "A"}],
            "remote-control": {},
        },
        "syslog": {},
        "frobnicator": {},
    }));
    let errs = error_paths(&bad);
    for want in [
        "provider_options.kea.hooks-libraries: Sparewall sets hooks-libraries itself",
        "provider_options.kea.dhcp-ddns: DHCP-to-DNS updates aren't built",
        "provider_options.kea.valid-lifetime: Sparewall sets valid-lifetime itself: set dhcp.lease_time",
        "provider_options.kea.Dhcp4: give Dhcp4's keys directly",
        "provider_options.kea.networks.nope: nope is not a network under dhcp",
        "provider_options.kea.networks.users.pools: Sparewall sets pools itself",
        "provider_options.kea.networks.users.valid-lifetime: Sparewall sets valid-lifetime itself: set dhcp.<network>.lease_time",
        "provider_options.kea.networks.users.option-data: must be a list",
        "provider_options.kea.networks.guests.option-data[1]: Sparewall sets domain-name-servers on the network: set dhcp.<network>.options.dns",
        "provider_options.unbound.server.interface: Sparewall sets interface itself",
        "provider_options.unbound.server.include: give the options here rather than a file",
        "provider_options.unbound.server.interface-action: Sparewall sets interface-action itself",
        "provider_options.unbound.server.ip-address: Sparewall sets ip-address itself",
        "provider_options.unbound.server.access-control-view: Sparewall sets access-control-view itself: dns.networks and dns.filters",
        "provider_options.unbound.server.Bad_Name: not an Unbound option name",
        "provider_options.unbound.server.x: a value can't hold a line break",
        "provider_options.unbound.server.y: an empty list",
        "provider_options.unbound.server.z: must be a string, number or yes/no",
        "provider_options.unbound.forward-zone[0]: needs a name",
        "provider_options.unbound.forward-zone[2].name: A is named twice",
        "provider_options.unbound.remote-control: not an Unbound clause",
        "provider_options.syslog: the syslog provider takes no passthrough options",
        "provider_options.frobnicator: no provider is named frobnicator",
    ] {
        assert!(
            errs.iter().any(|e| e.starts_with(want)),
            "{want}\n{errs:#?}"
        );
    }
    assert_eq!(errs.len(), 23, "{errs:#?}");

    // The root forwarded twice: by dns.forwarders and here.
    let mut d =
        po(json!({"unbound": {"forward-zone": [{"name": ".", "forward-addr": "192.0.2.53"}]}}));
    assert_valid(&d);
    d.dns.as_mut().unwrap().forwarders = vec!["9.9.9.9".parse().unwrap()];
    assert!(has_error(
        &d,
        "forward-zone[0].name: dns.forwarders already forwards the root"
    ));

    // Kea's for a site without Kea, Unbound's without the resolver: kept
    // for switching back, with a warning.
    let mut d = po(json!({"kea": {"option-def": []}, "unbound": {"server": {"prefetch": false}}}));
    d.dhcp.as_mut().unwrap().networks.clear();
    d.dns.as_mut().unwrap().enabled = false;
    assert_valid(&d);
    let w = warnings(&d);
    assert!(
        w.iter()
            .any(|w| w.starts_with("provider_options.kea: ignored")),
        "{w:?}"
    );
    assert!(
        w.iter()
            .any(|w| w.starts_with("provider_options.unbound: ignored")),
        "{w:?}"
    );
}

/// `ntp.servers` are host names or addresses, as each is written into
/// chrony's configuration on the host; history keeps what it has.
#[test]
fn ntp_servers_are_names_or_addresses() {
    for ok in [
        "2.fedora.pool.ntp.org",
        "time.example.",
        "ntp",
        "192.0.2.123",
        "2001:db8::123",
    ] {
        assert!(validate::ntp_server_ok(ok), "{ok}");
    }
    for bad in [
        "",
        "a b",
        "time.example iburst",
        "x\nallow",
        "-x.example",
        "a..b",
        "_ntp.example",
    ] {
        assert!(!validate::ntp_server_ok(bad), "{bad:?}");
    }
    let d = edit(
        STANDALONE,
        json!({"ntp": {"servers": ["time.example", "time.example nts"]}}),
    );
    assert_eq!(
        error_paths(&d),
        vec![
            "ntp.servers[1]: \"time.example nts\" is not a host name or address; chrony options aren't taken here"
        ]
    );
    let history = validate::validate_history(&d);
    assert!(validate::errors(&history).is_empty(), "{history:?}");
}

/// A local Prometheus (#145): retention and its size in Prometheus's
/// units, which apply only to it; the document then needs revision 4.
#[test]
fn local_metrics() {
    let m = |v: serde_json::Value| edit(STANDALONE, json!({"metrics": v}));
    let d = m(json!({"mode": "local", "retention": "30d", "retention_size": "2GB"}));
    assert_valid(&d);
    assert!(warnings(&d).is_empty(), "{:?}", warnings(&d));
    for r in ["15d", "1d12h", "90m", "1y", "500ms", "2w3d"] {
        assert!(validate::prometheus_duration(r), "{r}");
    }
    for r in [
        "", "15", "d", "0d", "12h1d", "1d1d", "15 d", "1.5d", "-1d", "1M",
    ] {
        assert!(!validate::prometheus_duration(r), "{r}");
    }
    for r in ["512MB", "2GB", "1TB", "100B"] {
        assert!(validate::prometheus_size(r), "{r}");
    }
    for r in ["", "2G", "0GB", "2 GB", "2gb", "GB", "1.5GB", "2GiB"] {
        assert!(!validate::prometheus_size(r), "{r}");
    }
    assert!(has_error(
        &m(json!({"mode": "local", "retention": "two weeks"})),
        "metrics.retention: \"two weeks\" is not a duration"
    ));
    assert!(has_error(
        &m(json!({"mode": "local", "retention_size": "2G"})),
        "metrics.retention_size: \"2G\" is not a size"
    ));
    // Without the local Prometheus they do nothing.
    let d = m(json!({"mode": "external", "retention": "30d", "retention_size": "2GB"}));
    assert_valid(&d);
    let w = warnings(&d);
    assert!(
        w.iter()
            .any(|w| w.starts_with("metrics.retention: retention applies to mode: local"))
            && w.iter().any(|w| w.starts_with("metrics.retention_size:")),
        "{w:?}"
    );
    let rev = |v: serde_json::Value| crate::schema::revision(&serde_json::json!({"metrics": v}));
    assert_eq!(rev(json!({"mode": "local"})), 4);
    assert_eq!(rev(json!({"mode": "external"})), 1);
    assert_eq!(rev(json!({"mode": "external", "retention_size": "1GB"})), 4);
}

/// Scheduled upgrades (#84): a window is required with `windowed`, used
/// only with it, and its length bounded; systemd checks the expression
/// itself when the change is applied.
#[test]
fn windowed_upgrades() {
    let w = |u: serde_json::Value| edit(STANDALONE, json!({"updates": u}));
    let d = w(json!({"mode": "windowed", "window": "Sun *-*-* 03:00"}));
    assert_valid(&d);
    assert!(warnings(&d).is_empty(), "{:?}", warnings(&d));
    assert!(has_error(
        &w(json!({"mode": "windowed"})),
        "updates.window: mode: windowed needs a window"
    ));
    assert!(has_error(
        &w(json!({"mode": "windowed", "window": " "})),
        "updates.window: must be one systemd calendar expression"
    ));
    assert!(has_error(
        &w(json!({"mode": "windowed", "window": "Sun\n03:00"})),
        "updates.window: must be one"
    ));
    let manual = w(json!({"mode": "manual", "window": "Sun 03:00"}));
    assert_valid(&manual);
    assert!(
        warnings(&manual)
            .iter()
            .any(|m| m.starts_with("updates.window: the window is used only"))
    );
    for bad in [0, 1441] {
        assert!(has_error(
            &w(json!({"mode": "windowed", "window": "daily", "window_minutes": bad})),
            "updates.window_minutes: must be 1-1440"
        ));
    }
    assert_valid(&w(
        json!({"mode": "windowed", "window": "daily", "window_minutes": 120}),
    ));
    let testing = w(json!({"mode": "windowed", "window": "daily", "channel": "testing"}));
    assert_valid(&testing);
    assert!(
        warnings(&testing)
            .iter()
            .any(|m| m.starts_with("updates.channel: scheduled upgrades on testing"))
    );
    // `windowed` is new in revision 3 (0.3.x rejects it as not built), as
    // is window_minutes; `manual` and `window` are revision 1.
    let rev = |d: &Document| crate::schema::revision(&serde_json::to_value(d).unwrap());
    assert_eq!(rev(&d), 3);
    assert_eq!(rev(&manual), 1);
    assert_eq!(
        rev(&w(
            json!({"mode": "windowed", "window": "daily", "window_minutes": 90})
        )),
        3
    );
}

/// Backup retention (#140): restic's keep rules, a default with a
/// repository, never nothing.
#[test]
fn backup_retention() {
    use crate::model::Retention;
    let b = |v: serde_json::Value| edit(STANDALONE, json!({"backup": v}));
    let with_repo = b(json!({"enabled": true, "repository": "/srv/restic"}));
    assert_valid(&with_repo);
    assert_eq!(
        with_repo.backup.as_ref().unwrap().effective_retention(),
        Some(Retention::default_policy())
    );
    assert_eq!(
        Retention::default_policy().keep_flags(),
        [
            "--keep-hourly=48",
            "--keep-daily=30",
            "--keep-weekly=12",
            "--keep-monthly=24"
        ]
    );
    let custom = b(json!({"enabled": true, "repository": "/srv/restic",
        "retention": {"last": 10, "daily": 7, "yearly": 0}}));
    assert_valid(&custom);
    assert_eq!(
        custom
            .backup
            .as_ref()
            .unwrap()
            .effective_retention()
            .unwrap()
            .keep_flags(),
        ["--keep-last=10", "--keep-daily=7"]
    );
    let off =
        b(json!({"enabled": true, "repository": "/srv/restic", "retention": {"enabled": false}}));
    assert_valid(&off);
    assert_eq!(off.backup.as_ref().unwrap().effective_retention(), None);
    // No repository: nothing to forget in.
    let local = b(json!({"enabled": true}));
    assert_eq!(local.backup.as_ref().unwrap().effective_retention(), None);
    assert!(
        warnings(&b(json!({"enabled": true, "retention": {"daily": 7}})))
            .iter()
            .any(|w| w.starts_with("backup.retention: retention applies to backup.repository"))
    );
    for keeps_nothing in [json!({}), json!({"daily": 0, "last": 0})] {
        assert!(has_error(
            &b(json!({"enabled": true, "repository": "/srv/restic", "retention": keeps_nothing})),
            "backup.retention: keeps nothing"
        ));
    }
    // A new field: revision 3.
    assert_eq!(
        crate::schema::revision(&serde_json::to_value(&custom).unwrap()),
        3
    );
}

/// #10: switching a role's provider away from one whose state the new one
/// cannot import warns; keeping it, or a role without state, does not.
#[test]
fn provider_switch_warns_about_lost_state() {
    use crate::providers::switch_warnings;
    let old = load(STANDALONE);
    let to_networkd = edit(STANDALONE, json!({"dhcp": {"provider": "networkd"}}));
    let w = switch_warnings(&old, &to_networkd);
    assert_eq!(
        w,
        [
            "dhcp.provider: switching from kea to networkd does not carry over Kea's lease database; it starts empty"
        ]
    );
    assert!(switch_warnings(&to_networkd, &to_networkd).is_empty());
    let named = edit(STANDALONE, json!({"dhcp": {"provider": "kea"}}));
    assert!(
        switch_warnings(&old, &named).is_empty(),
        "the default, named"
    );
}

#[test]
fn hairpin_needs_dst_and_inside_zones() {
    let hp = |v: serde_json::Value| edit(STANDALONE, json!({"forwards": {"web-server": v}}));
    // The example's own hairpin is valid.
    assert_valid(&hp(json!({"hairpin": ["users", "guests"]})));
    assert!(has_error(
        &hp(json!({"dst": null, "hairpin": ["users"]})),
        "needs dst"
    ));
    assert!(has_error(
        &hp(json!({"hairpin": ["self"]})),
        "cannot be a hairpin zone"
    ));
    assert!(has_error(&hp(json!({"hairpin": ["lab"]})), "no zone named"));
    assert!(has_error(
        &hp(json!({"hairpin": ["wan"]})),
        "already applies from"
    ));
    assert!(has_error(
        &hp(json!({"hairpin": ["users", "users"]})),
        "listed twice"
    ));
}

#[test]
fn vm_suite_documents_are_valid() {
    // The single-node VM suites' documents (the pair's carries key
    // placeholders, filled in at run time).
    for text in [
        include_str!("../../../tests/vm/site.yaml"),
        include_str!("../../../tests/vm/site-vlans.yaml"),
    ] {
        assert_valid(&load(text));
    }
}

/// Site-to-site peers (#148): a `host:port` endpoint, a keepalive, and
/// networks behind them that overlap nothing local, no tunnel and no
/// other peer's.
#[test]
fn site_to_site_peers() {
    const KEY: &str = "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=";
    const KEY2: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
    let site = |peer: serde_json::Value| {
        edit(
            PAIR,
            json!({"vpn": {"roadwarrior": {"peers": {"office-b": peer}}}}),
        )
    };
    let peer = |endpoint: &str, addresses: serde_json::Value| json!({"public_key": KEY2, "endpoint": endpoint, "addresses": addresses, "keepalive": 25});
    let d = site(peer(
        "office-b.example.net:51821",
        json!(["10.99.0.20/32", "192.168.20.0/24"]),
    ));
    assert_valid(&d);
    assert_eq!(
        crate::schema::revision(&serde_json::to_value(&d).unwrap()),
        4
    );
    assert_valid(&site(peer(
        "198.51.100.7:51821",
        json!(["10.99.0.20/32", "172.16.0.0/16"]),
    )));
    for e in [
        "office-b.example.net",
        "198.51.100.7",
        "1.2.3:51821",
        "-x.example:1",
        ":51821",
        "a.example:0",
        "[2001:db8::1]:51821",
    ] {
        assert!(
            has_error(
                &site(peer(e, json!(["10.99.0.20/32"]))),
                "office-b.endpoint"
            ),
            "{e}"
        );
    }
    assert!(has_error(
        &site(json!({"public_key": KEY2, "addresses": ["10.99.0.20/32"], "keepalive": 0})),
        "office-b.keepalive: seconds between keepalives"
    ));
    // The networks behind it: not a local one, a tunnel's, another
    // peer's, or everything.
    for (net, what) in [
        ("192.0.2.0/25", "overlaps network users"),
        ("10.99.0.0/16", "overlaps vpn roadwarrior's tunnel"),
        ("0.0.0.0/0", "cannot take the default route"),
    ] {
        let d = site(peer(
            "office-b.example.net:51821",
            json!(["10.99.0.20/32", net]),
        ));
        assert!(
            has_error(
                &d,
                &format!(
                    "vpn.roadwarrior.peers.office-b.addresses: {}",
                    if net == "0.0.0.0/0" { "" } else { net }
                )
            ) && has_error(&d, what),
            "{net}: {:?}",
            validate::errors(&validate::validate(&d))
        );
    }
    let d = edit(
        PAIR,
        json!({"vpn": {"roadwarrior": {"peers": {
            "office-b": peer("b.example.net:51821", json!(["10.99.0.20/32", "192.168.20.0/24"])),
            "office-c": {"public_key": KEY, "endpoint": "c.example.net:51821",
                         "addresses": ["10.99.0.21/32", "192.168.20.128/25"]},
        }}}}),
    );
    assert!(has_error(
        &d,
        "office-c.addresses: 192.168.20.128/25 overlaps vpn.roadwarrior.peers.office-b"
    ));
    // In a pair, only with one static WAN with a gateway address and a
    // gateway: not a WAN leased by DHCP, none, or two.
    let one = site(peer("b.example.net:51821", json!(["10.99.0.20/32"])));
    let mut leased = serde_json::to_value(&one).unwrap();
    let wan = leased["networks"]["wan"].as_object_mut().unwrap();
    for k in ["vip", "gateway", "extra_vips"] {
        wan.remove(k);
    }
    wan.insert("dhcp_client".into(), json!(true));
    wan.insert("vrid".into(), json!(10));
    let leased: Document = serde_json::from_value(leased).unwrap();
    assert!(
        has_error(
            &leased,
            "vpn: site-to-site peers in a pair need exactly one WAN"
        ),
        "{:?}",
        validate::errors(&validate::validate(&leased))
    );
    let mut none = serde_json::to_value(&one).unwrap();
    none["networks"]["wan"]["role"] = json!("service");
    let none: Document = serde_json::from_value(none).unwrap();
    assert!(
        has_error(&none, "this pair has none"),
        "{:?}",
        validate::errors(&validate::validate(&none))
    );
    // A road warrior's addresses stay inside the tunnel.
    assert!(has_error(
        &site(json!({"public_key": KEY2, "addresses": ["192.168.20.0/24"]})),
        "is outside the tunnel's subnet"
    ));
}

/// A WireGuard client (#149): the networks it routes, its keys as
/// secrets, its endpoint and keepalive.
#[test]
fn vpn_clients() {
    const KEY: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
    let client = |c: serde_json::Value| {
        edit(
            PAIR,
            json!({"vpn_clients": {"egress": c}, "zones": {"egress": {}}}),
        )
    };
    let base = || {
        json!({"private_key": "secret:provider-key", "addresses": ["10.64.12.34/32"],
               "zone": "egress",
               "peer": {"public_key": KEY, "endpoint": "nl1.provider.example:51820",
                        "preshared_key": "secret:provider-psk"},
               "dns": ["10.64.0.1"], "route": {"networks": ["users"]}})
    };
    let d = client(base());
    assert_valid(&d);
    assert!(warnings(&d).is_empty(), "{:?}", warnings(&d));
    assert_eq!(
        crate::schema::revision(&serde_json::to_value(&d).unwrap()),
        4
    );
    let with = |path: &str, v: serde_json::Value| {
        let mut c = base();
        let mut at = &mut c;
        let parts: Vec<&str> = path.split('.').collect();
        for p in &parts[..parts.len() - 1] {
            at = &mut at[*p];
        }
        at[parts[parts.len() - 1]] = v;
        client(c)
    };
    for (path, v, msg) in [
        (
            "private_key",
            json!("aGVsbG8="),
            "vpn_clients.egress.private_key: secrets are referenced",
        ),
        (
            "peer.preshared_key",
            json!("plain"),
            "vpn_clients.egress.peer.preshared_key: secrets",
        ),
        (
            "peer.public_key",
            json!("nope"),
            "vpn_clients.egress.peer.public_key: not a WireGuard",
        ),
        (
            "peer.endpoint",
            json!("nl1.provider.example"),
            "vpn_clients.egress.peer.endpoint",
        ),
        (
            "peer.keepalive",
            json!(0),
            "vpn_clients.egress.peer.keepalive",
        ),
        ("addresses", json!([]), "vpn_clients.egress.addresses"),
        ("zone", json!("nowhere"), "vpn_clients.egress.zone: no zone"),
        (
            "zone",
            json!("users"),
            "vpn_clients.egress.zone: the tunnel's zone cannot hold",
        ),
        (
            "route.networks",
            json!([]),
            "vpn_clients.egress.route.networks: name the networks",
        ),
        (
            "route.networks",
            json!(["wan"]),
            "route.networks[0]: only the networks behind",
        ),
        (
            "route.networks",
            json!(["nope"]),
            "route.networks[0]: no network named",
        ),
    ] {
        let d = with(path, v);
        assert!(
            has_error(&d, msg),
            "{path}: {:?}",
            validate::errors(&validate::validate(&d))
        );
    }
    let d = with("route.kill_switch", json!(false));
    assert_valid(&d);
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("vpn_clients.egress.route.kill_switch"))
    );
    // A network leaves through one client.
    let d = edit(
        PAIR,
        json!({"vpn_clients": {"egress": base(), "other": base()}, "zones": {"egress": {}}}),
    );
    assert!(has_error(&d, "\"users\" already leaves through \"egress\""));
    // Names are interfaces: not a network's or a VPN instance's.
    let d = edit(
        PAIR,
        json!({"vpn_clients": {"roadwarrior": base()}, "zones": {"egress": {}}}),
    );
    assert!(has_error(
        &d,
        "vpn_clients.roadwarrior: name is already used"
    ));
}

#[test]
fn vpn_client_destinations() {
    const KEY: &str = "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=";
    let client = |route: serde_json::Value| {
        edit(
            PAIR,
            json!({
                "vpn_clients": {
                    "egress": {
                        "private_key": "secret:provider-key",
                        "addresses": ["10.64.12.34/32"],
                        "zone": "egress",
                        "peer": {"public_key": KEY, "endpoint": "nl1.provider.example:51820",
                                 "preshared_key": "secret:provider-psk"},
                        "dns": ["10.64.0.1"],
                        "route": route,
                    }
                },
                "zones": {"egress": {}},
            }),
        )
    };
    // Naming destinations is a document of revision 13, and asks for
    // nothing else: no warning, since the kill switch holds them.
    let d =
        client(json!({"networks": ["users"], "destinations": ["203.0.113.0/24", "@admin_nets"]}));
    assert_valid(&d);
    assert!(warnings(&d).is_empty(), "{:?}", warnings(&d));
    assert_eq!(
        crate::schema::revision(&serde_json::to_value(&d).unwrap()),
        13
    );
    // One destination, a range, and an @object are all the same match a
    // forward's destination is, so they are all legal here.
    for one in [
        json!("203.0.113.7"),
        json!("203.0.113.10-203.0.113.20"),
        json!("@admin_nets"),
    ] {
        assert_valid(&client(json!({"networks": ["users"], "destinations": one})));
    }
    // The tunnel carries IPv4, so an IPv6 destination could never take it,
    // said in the tunnel's words rather than a forward's.
    for (v, msg) in [
        (
            json!("2001:db8::/32"),
            "vpn_clients.egress.route.destinations: IPv4 only: the tunnel carries IPv4",
        ),
        (
            json!(["203.0.113.7", "2001:db8::/32"]),
            "route.destinations: IPv4 only",
        ),
    ] {
        let d = client(json!({"networks": ["users"], "destinations": v}));
        assert!(
            has_error(&d, msg),
            "{v}: {:?}",
            validate::errors(&validate::validate(&d))
        );
    }
    // And the match is a match: an object that does not exist is named as
    // it is anywhere else, and so is an empty list.
    let d = client(json!({"networks": ["users"], "destinations": "@nowhere"}));
    assert!(has_error(
        &d,
        "route.destinations: no object or device named"
    ));
    let d = client(json!({"networks": ["users"], "destinations": []}));
    assert!(has_error(&d, "route.destinations: empty list"));
    // Without the kill switch nothing holds the marked traffic to the
    // tunnel, so the warning is the destinations', not the blanket one
    // about every routed connection: the rest of the networks' traffic is
    // meant to use the WAN.
    let d = client(json!({
        "networks": ["users"],
        "destinations": ["203.0.113.7"],
        "kill_switch": false,
    }));
    assert_valid(&d);
    let w = warnings(&d);
    assert!(
        w.iter()
            .any(|w| w.starts_with("vpn_clients.egress.route.destinations")
                && w.contains("without the provider's source address")),
        "{w:?}"
    );
    assert!(
        !w.iter()
            .any(|w| w.starts_with("vpn_clients.egress.route.kill_switch")),
        "the blanket warning is not the one that fits: {w:?}"
    );
    // A routed network with IPv6 leaves it by the WAN, with the traffic
    // the destinations do not name, rather than being dropped by a kill
    // switch that now only holds the marked traffic.
    let d = edit(
        PAIR,
        json!({
            "networks": {"users": {"ipv6": {"mode": "delegated", "subnet_id": 1}}},
            "vpn_clients": {"egress": {
                "private_key": "secret:provider-key",
                "addresses": ["10.64.12.34/32"],
                "zone": "egress",
                "peer": {"public_key": KEY, "endpoint": "nl1.provider.example:51820",
                         "preshared_key": "secret:provider-psk"},
                "dns": ["10.64.0.1"],
                "route": {"networks": ["users"], "destinations": ["203.0.113.7"]},
            }},
            "zones": {"egress": {}},
        }),
    );
    let w = warnings(&d);
    assert!(
        w.iter()
            .any(|w| w.contains("IPv6 bypasses the tunnel even with the kill switch enabled")),
        "{w:?}"
    );
    assert!(
        !w.iter().any(|w| w.contains("the kill switch drops it")),
        "the kill switch no longer drops the network's IPv6: {w:?}"
    );
}

#[test]
fn vpn_extra_ports_must_be_free() {
    let ports =
        |v: serde_json::Value| edit(PAIR, json!({"vpn": {"roadwarrior": {"extra_ports": v}}}));
    assert_valid(&ports(json!([53, 443])));
    assert!(has_error(&ports(json!([51820])), "already in use by a VPN"));
    assert!(has_error(
        &ports(json!([53, 53])),
        "already in use by a VPN"
    ));
    assert!(has_error(&ports(json!([0])), "not a port"));
    // A UDP forward from the WAN zone on that port, directly or by range.
    for dport in [json!(53), json!("50-60"), json!([443, 53])] {
        let d = edit(
            PAIR,
            json!({"vpn": {"roadwarrior": {"extra_ports": [53]}},
                   "forwards": {"dns-in": {"proto": "udp", "dport": dport, "to": "192.0.2.53"}}}),
        );
        assert!(
            has_error(&d, "forwards.dns-in already uses UDP 53"),
            "{dport}"
        );
    }
    // TCP does not collide.
    let d = edit(
        PAIR,
        json!({"vpn": {"roadwarrior": {"extra_ports": [443]}},
               "forwards": {"web": {"proto": "tcp", "dport": 443, "to": "192.0.2.80"}}}),
    );
    assert!(!has_error(&d, "already uses UDP"));
}

/// #363: the firewall never serves DNS, DHCP or NTP on the WAN, so a
/// policy rule from the WAN to the firewall that accepts them is refused.
#[test]
fn wan_to_self_never_opens_dns_dhcp_or_ntp() {
    let rule = |pair: &str, r: serde_json::Value| {
        edit(
            PAIR,
            json!({"policy": {pair: {"action": "drop", "rules": {"x": r}}}}),
        )
    };
    let msg = "policy.'wan->self'.rules.x.dport: the firewall never serves";
    for (proto, dport) in [
        ("udp", json!(53)),
        ("tcp", json!(53)),
        ("udp", json!(67)),
        ("udp", json!(123)),
        ("udp", json!("100-200")),
        ("udp", json!([500, 123])),
    ] {
        let d = rule(
            "wan->self",
            json!({"order": 900, "proto": proto, "dport": dport, "action": "accept"}),
        );
        assert!(
            has_error(&d, msg),
            "{proto} {dport}: {:#?}",
            error_paths(&d)
        );
    }
    // Through a port object.
    let mut v = to_value(&rule(
        "wan->self",
        json!({"order": 900, "proto": "udp", "dport": "@svc", "action": "accept"}),
    ));
    merge_patch(
        &mut v,
        &json!({"objects": {"svc": {"type": "port", "elements": [123]}}}),
    );
    let d: Document = from_value(v).unwrap();
    assert!(has_error(&d, msg), "{:#?}", error_paths(&d));
    // Narrowing the source doesn't help: the port is closed to everyone.
    let d = rule(
        "wan->self",
        json!({"order": 900, "proto": "udp", "dport": 123, "src": "198.51.100.7", "action": "accept"}),
    );
    assert!(has_error(&d, msg));
    // Not refused: TCP 67 or 123, a drop, another zone, no port, or a
    // port a VPN listens on.
    for (pair, r) in [
        (
            "wan->self",
            json!({"order": 900, "proto": "tcp", "dport": [67, 123], "action": "accept"}),
        ),
        (
            "wan->self",
            json!({"order": 900, "proto": "udp", "dport": 53, "action": "drop"}),
        ),
        (
            "users->self",
            json!({"order": 900, "proto": "udp", "dport": 53, "action": "accept"}),
        ),
        (
            "wan->users",
            json!({"order": 900, "proto": "udp", "dport": 53, "action": "accept"}),
        ),
    ] {
        let d = rule(pair, r.clone());
        assert!(
            !has_error(&d, "never serves"),
            "{pair} {r}: {:#?}",
            error_paths(&d)
        );
    }
    let mut d = rule(
        "wan->self",
        json!({"order": 900, "proto": "udp", "dport": 53, "action": "accept"}),
    );
    d.vpn.get_mut("roadwarrior").unwrap().listen_port = 53;
    assert!(!has_error(&d, "never serves"), "{:#?}", error_paths(&d));
}

/// #364: a rule that opens SSH or the HTTPS listener to the whole
/// internet is warned about, not refused; one narrowed to some sources is
/// the careful way.
#[test]
fn wan_to_self_management_is_warned_about() {
    let rule = |pair: &str, r: serde_json::Value| {
        edit(
            PAIR,
            json!({"policy": {pair: {"action": "drop", "rules": {"x": r}}}}),
        )
    };
    let warned = |d: &Document, what: &str| {
        warnings(d).iter().any(|w| {
            w.starts_with("policy.'wan->self'.rules.x:")
                && w.contains(what)
                && w.contains("whole internet")
        })
    };
    for (r, what) in [
        (
            json!({"order": 900, "proto": "tcp", "dport": 22, "action": "accept"}),
            "SSH",
        ),
        (
            json!({"order": 900, "proto": "tcp", "dport": "400-500", "action": "accept"}),
            "HTTPS",
        ),
        (
            json!({"order": 900, "proto": "tcp", "dport": [8080, 443], "action": "accept"}),
            "HTTPS",
        ),
        (
            json!({"order": 900, "proto": "tcp", "action": "accept"}),
            "SSH and web UI",
        ),
        (json!({"order": 900, "action": "accept"}), "SSH and web UI"),
        (
            json!({"order": 900, "proto": "tcp", "dport": 22, "src": "0.0.0.0/0", "action": "accept"}),
            "SSH",
        ),
        // A list's items are alternatives: one everywhere is enough.
        (
            json!({"order": 900, "proto": "tcp", "dport": 22, "src": ["198.51.100.7", "0.0.0.0/0"], "action": "accept"}),
            "SSH",
        ),
        (
            json!({"order": 900, "proto": "tcp", "dport": 22, "src": ["::/0"], "action": "accept"}),
            "SSH",
        ),
    ] {
        let d = rule("wan->self", r.clone());
        assert!(warned(&d, what), "{r}: {:#?}", warnings(&d));
        assert!(!has_error(&d, "whole internet"), "a warning, not an error");
    }
    // Through a port object.
    let mut v = to_value(&rule(
        "wan->self",
        json!({"order": 900, "proto": "tcp", "dport": "@mgmt", "action": "accept"}),
    ));
    merge_patch(
        &mut v,
        &json!({"objects": {"mgmt": {"type": "port", "elements": [22]}}}),
    );
    let d: Document = from_value(v).unwrap();
    assert!(warned(&d, "SSH"), "{:#?}", warnings(&d));
    // A source object that holds everywhere is no narrowing.
    let mut v = to_value(&rule(
        "wan->self",
        json!({"order": 900, "proto": "tcp", "dport": 22, "src": "@anywhere", "action": "accept"}),
    ));
    merge_patch(
        &mut v,
        &json!({"objects": {"anywhere": {"type": "ipv4", "elements": ["0.0.0.0/0"]}}}),
    );
    let d: Document = from_value(v).unwrap();
    assert!(warned(&d, "SSH"), "{:#?}", warnings(&d));
    // Not warned about: a narrowed source, another port, UDP, a drop,
    // another zone pair. (The example's own ssh-admin rule is narrowed to
    // @admin_nets.)
    for (pair, r) in [
        (
            "wan->self",
            json!({"order": 900, "proto": "tcp", "dport": 22, "src": "198.51.100.7", "action": "accept"}),
        ),
        (
            "wan->self",
            json!({"order": 900, "proto": "tcp", "dport": 22, "src": "@admin_nets", "action": "accept"}),
        ),
        (
            "wan->self",
            json!({"order": 900, "proto": "tcp", "dport": 8443, "action": "accept"}),
        ),
        (
            "wan->self",
            json!({"order": 900, "proto": "udp", "action": "accept"}),
        ),
        (
            "wan->self",
            json!({"order": 900, "proto": "tcp", "dport": 22, "action": "drop"}),
        ),
        (
            "users->self",
            json!({"order": 900, "proto": "tcp", "dport": 22, "action": "accept"}),
        ),
    ] {
        let d = rule(pair, r.clone());
        assert!(
            !warnings(&d).iter().any(|w| w.contains("whole internet")),
            "{pair} {r}: {:#?}",
            warnings(&d)
        );
    }
    assert!(
        !warnings(&load(PAIR))
            .iter()
            .any(|w| w.contains("whole internet"))
    );
    // A zone that holds the WAN alongside another network.
    let mut d = rule(
        "wan->self",
        json!({"order": 900, "proto": "tcp", "dport": 22, "action": "accept"}),
    );
    d.zones
        .get_mut("wan")
        .unwrap()
        .networks
        .push("users".into());
    d.zones.get_mut("users").unwrap().networks.clear();
    assert!(warned(&d, "SSH"), "{:#?}", warnings(&d));
    // Port 80: nothing listens there.
    let d = rule(
        "wan->self",
        json!({"order": 900, "proto": "tcp", "dport": 80, "src": "198.51.100.7", "action": "accept"}),
    );
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("policy.'wan->self'.rules.x.dport:")
                && w.contains("nothing on the firewall listens on port 80")),
        "{:#?}",
        warnings(&d)
    );
    let d = rule(
        "wan->self",
        json!({"order": 900, "proto": "udp", "dport": 80, "action": "accept"}),
    );
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.contains("nothing on the firewall listens on port 80")),
        "UDP too: {:#?}",
        warnings(&d)
    );
    // A policy that accepts by default.
    let d = edit(PAIR, json!({"policy": {"wan->self": {"action": "accept"}}}));
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("policy.'wan->self'.action:") && w.contains("whole internet")),
        "{:#?}",
        warnings(&d)
    );
}

#[test]
fn extra_vips_are_checked_and_count_as_held() {
    let x = |v: serde_json::Value| edit(PAIR, json!({"networks": {"wan": {"extra_vips": v}}}));
    assert_valid(&x(json!(["203.0.113.5/29", "203.0.113.4/29"])));
    assert!(has_error(
        &x(json!(["198.51.100.5/29"])),
        "not in the gateway address's subnet"
    ));
    assert!(has_error(
        &x(json!(["203.0.113.5/29", "203.0.113.5/29"])),
        "already used on network wan"
    ));
    assert!(has_error(
        &x(json!(["203.0.113.1/29"])),
        "already used on network wan"
    ));
    assert!(has_error(
        &x(json!(["203.0.113.7/29"])),
        "network or broadcast"
    ));
    let d = edit(
        PAIR,
        json!({"networks": {"users": {"vip": null, "vrid": null, "extra_vips": ["192.0.2.9/24"]}}}),
    );
    assert!(has_error(&d, "need a gateway address"));

    // An SNAT target or forward destination inside a static network must
    // be held by some node: the gateway, an extra or a node address.
    let snat = |a: &str, extras: serde_json::Value| {
        edit(
            PAIR,
            json!({"networks": {"wan": {"extra_vips": extras}},
                   "policy": {"users->wan": {"nat": {"snat": a}}}}),
        )
    };
    assert_valid(&snat("203.0.113.5", json!(["203.0.113.5/29"])));
    assert_valid(&snat("203.0.113.1", json!(["203.0.113.5/29"])));
    assert!(has_error(
        &snat("203.0.113.4", json!(["203.0.113.5/29"])),
        "no node holds 203.0.113.4"
    ));
    // Outside every static network (a DHCP WAN's, say): not checked.
    assert_valid(&snat("100.64.0.9", json!(["203.0.113.5/29"])));
    let d = edit(PAIR, json!({"forwards": {"mail": {"dst": "203.0.113.4"}}}));
    assert!(has_error(&d, "forwards.mail.dst"));
}

#[test]
fn pair_wan_public_block_beside_private_node_addresses() {
    // The example: private node addresses, the public block on its own.
    let doc = load(PAIR);
    assert_eq!(
        doc.split_wan("wan").map(|s| s.to_string()).as_deref(),
        Some("10.0.10.0/24")
    );
    let wan = |v: serde_json::Value| edit(PAIR, json!({"networks": {"wan": v}}));
    assert!(has_error(
        &wan(json!({"gateway": null})),
        "needs the ISP's gateway"
    ));
    assert!(has_error(
        &wan(json!({"gateway": "10.0.10.1"})),
        "not inside the gateway address's subnet 203.0.113.0/29"
    ));
    assert!(has_error(
        &wan(json!({"gateway": "203.0.113.5"})),
        "one of the pair's own addresses"
    ));
    assert!(has_error(
        &wan(json!({"vip": "10.0.10.128/25"})),
        "overlaps the nodes' subnet"
    ));
    assert!(has_error(
        &wan(json!({"vip": "203.0.113.0/29", "extra_vips": []})),
        "network or broadcast"
    ));
    // The public subnet counts for overlaps with other networks.
    assert!(has_error(
        &edit(
            PAIR,
            json!({"networks": {"users": {
            "addresses": {"fw1": "203.0.113.2/29", "fw2": "203.0.113.3/29"},
            "vip": "203.0.113.4/29"}}})
        ),
        "overlaps network"
    ));
    // Public node addresses in the gateway address's subnet still work.
    let public = wan(json!({"addresses": {"fw1": "203.0.113.2/29", "fw2": "203.0.113.3/29"}}));
    assert_valid(&public);
    assert_eq!(public.split_wan("wan"), None);
    // Only a pair's WAN: elsewhere the gateway address stays in the subnet.
    assert!(has_error(
        &edit(
            PAIR,
            json!({"networks": {"users": {"vip": "198.18.0.1/24"}}})
        ),
        "not in the network's subnet"
    ));
    let standalone = edit(
        STANDALONE,
        json!({"networks": {"wan": {"dhcp_client": false, "addresses": {"fw1": "10.0.10.2/24"},
               "vip": "203.0.113.1/29", "gateway": "203.0.113.6"}}}),
    );
    assert!(has_error(&standalone, "not in the network's subnet"));
}

#[test]
fn vmac_only_on_a_static_block_with_private_node_addresses() {
    // The pair example's WAN is one (#194).
    let off = edit(PAIR, json!({"networks": {"wan": {"vmac": false}}}));
    assert_valid(&off);
    assert!(!off.vmac_wan("wan"));
    assert_eq!(off.public_iface("wan"), Some("wan"));
    assert_eq!(
        crate::schema::revision(&serde_json::to_value(&off).unwrap()),
        3
    );
    // The default needs nothing newer.
    assert!(crate::schema::revision(&serde_json::to_value(edit(PAIR, json!({}))).unwrap()) < 3);
    let on = edit(PAIR, json!({}));
    assert!(on.vmac_wan("wan"));
    assert_eq!(on.public_iface("wan"), Some(crate::topology::LEASE_IFACE));
    // Anywhere else it is refused: public node addresses, a leased WAN,
    // another network, a standalone node.
    let msg = "chooses its MAC";
    assert!(has_error(
        &edit(
            PAIR,
            json!({"networks": {"wan": {"vmac": false,
                "addresses": {"fw1": "203.0.113.2/29", "fw2": "203.0.113.3/29"}}}})
        ),
        msg
    ));
    assert!(has_error(&leased_pair(json!({"vmac": false})), msg));
    assert!(has_error(
        &edit(PAIR, json!({"networks": {"users": {"vmac": false}}})),
        msg
    ));
    assert!(has_error(
        &edit(STANDALONE, json!({"networks": {"wan": {"vmac": false}}})),
        msg
    ));
}

/// The pair example with one DHCP lease for the pair on its WAN.
fn leased_pair(extra: serde_json::Value) -> Document {
    let mut wan = json!({"dhcp_client": true, "vip": null, "extra_vips": [], "gateway": null});
    if let (Some(w), Some(e)) = (wan.as_object_mut(), extra.as_object()) {
        w.extend(e.clone());
    }
    edit(PAIR, json!({"networks": {"wan": wan}}))
}

#[test]
fn pair_wan_one_lease_for_the_pair() {
    let doc = leased_pair(json!({}));
    assert_valid(&doc);
    assert_eq!(
        doc.leased_wan("wan").map(|s| s.to_string()).as_deref(),
        Some("10.0.10.0/24")
    );
    assert_eq!(doc.split_wan("wan"), None);
    assert_eq!(Document::vrrp_mac(10), "00:00:5e:00:01:0a");
    assert!(has_error(
        &leased_pair(json!({"vrid": null})),
        "needs a VRRP ID"
    ));
    assert!(has_error(
        &leased_pair(json!({"vip": "203.0.113.1/29"})),
        "the lease is the public address"
    ));
    assert!(has_error(
        &leased_pair(json!({"addresses": {"fw2": null}})),
        "no address for node \"fw2\""
    ));
    // The lease follows the VRRP master: some network needs a vip.
    let d = edit(
        PAIR,
        json!({"networks": {
            "wan": {"dhcp_client": true, "vip": null, "extra_vips": [], "gateway": null},
            "users": {"vip": null, "vrid": null}}}),
    );
    assert!(has_error(&d, "follows the master"));
    // Standalone: a DHCP client and addresses are still exclusive.
    let d = edit(
        STANDALONE,
        json!({"networks": {"wan": {"addresses": {"fw1": "10.0.10.2/24"}}}}),
    );
    assert!(has_error(&d, "not both"));
}

#[test]
fn preempt_delay_is_bounded_and_warned_about() {
    let with = |d: u16| {
        let mut doc = load(PAIR);
        doc.cluster
            .vrrp
            .get_or_insert_with(|| serde_json::from_value(json!({})).unwrap())
            .preempt_delay_s = Some(d);
        validate(&doc)
    };
    let at = |issues: Vec<Issue>, sev: Severity| {
        issues
            .iter()
            .any(|i| i.path == "cluster.vrrp.preempt_delay_s" && i.severity == sev)
    };
    assert!(at(with(0), Severity::Error));
    assert!(at(with(1001), Severity::Error));
    assert!(!at(with(300), Severity::Error));
    assert!(at(with(300), Severity::Warning));
}

#[test]
fn node_names_are_hostnames() {
    use crate::identity::{BootstrapPort, Identity};
    let id = |node: &str| Identity {
        node: node.into(),
        ssh_keys: vec![],
        management: BootstrapPort {
            nic: "52:54:00:aa:00:01".into(),
            vlan: None,
            address: None,
            gateway: None,
            dns: vec![],
        },
        password_hash: None,
    };
    let long = format!("fw{}", "1".repeat(29));
    for good in ["fw1", "edge-a", long.as_str()] {
        assert!(id(good).check().is_ok(), "{good}");
        let mut doc = load(STANDALONE);
        doc.cluster.nodes = vec![good.into()];
        assert!(!has_error(&doc, "invalid node name"), "{good}");
    }
    let too_long = format!("{long}1");
    for bad in ["fw1-", "1fw", "Fw1", "fw_1", "fw.1", "", too_long.as_str()] {
        assert!(id(bad).check().is_err(), "{bad:?}");
        let mut doc = load(STANDALONE);
        doc.cluster.nodes = vec![bad.into()];
        assert!(has_error(&doc, "invalid node name"), "{bad:?}");
    }
}

/// Forwarding to a syslog collector with rsyslog (#147).
#[test]
fn syslog_forwarding() {
    let r = |v: serde_json::Value| edit(STANDALONE, json!({"logging": {"remote": v}}));
    let rev = |d: &Document| crate::schema::revision(&serde_json::to_value(d).unwrap());
    let udp = r(json!({"provider": "syslog", "destination": "logs.example.org"}));
    assert_valid(&udp);
    assert_eq!(rev(&udp), 4, "syslog is new in revision 4");
    for dest in [
        "10.0.0.5:1514",
        "[2001:db8::5]:6514",
        "[2001:db8::5]",
        "logs",
    ] {
        assert_valid(&r(
            json!({"provider": "syslog", "destination": dest, "protocol": "tcp"}),
        ));
    }
    for dest in [
        "udp://logs:514",
        "logs:0",
        "logs:x",
        "",
        "[logs]:514",
        "a b",
    ] {
        assert!(
            has_error(
                &r(json!({"provider": "syslog", "destination": dest})),
                "logging.remote.destination: for syslog, a host name or address"
            ),
            "{dest:?}"
        );
    }
    assert!(has_error(
        &r(json!({"provider": "syslog", "destination": "logs", "protocol": "gelf"})),
        "logging.remote.protocol: unknown protocol \"gelf\""
    ));
    assert!(has_error(
        &r(json!({"provider": "syslog", "destination": "logs", "tls": true})),
        "logging.remote.tls: TLS needs protocol tcp or relp"
    ));
    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let relp = r(
        json!({"provider": "syslog", "destination": "logs", "protocol": "relp",
                        "tls": true, "ca": PEM, "certificate": "secret:log-client"}),
    );
    assert_valid(&relp);
    assert_eq!(rev(&relp), 4);
    assert!(has_error(
        &r(json!({"provider": "syslog", "destination": "logs", "protocol": "relp", "tls": true})),
        "logging.remote.certificate: RELP over TLS needs a client certificate"
    ));
    assert_valid(&r(
        json!({"provider": "syslog", "destination": "logs", "protocol": "relp"}),
    ));
    assert_valid(&r(
        json!({"provider": "syslog", "destination": "logs", "protocol": "tcp", "tls": true,
               "certificate": "secret:log-client"}),
    ));
    assert!(has_error(
        &r(
            json!({"provider": "syslog", "destination": "logs", "protocol": "tcp", "tls": true,
                  "certificate": "-----BEGIN PRIVATE KEY-----"})
        ),
        "logging.remote.certificate: secrets are referenced as secret:<name>"
    ));
    assert!(has_error(
        &r(
            json!({"provider": "syslog", "destination": "logs", "protocol": "tcp",
                  "certificate": "secret:log-client"})
        ),
        "logging.remote.certificate: a client certificate is for tls: true"
    ));
    assert!(has_error(
        &r(json!({"provider": "syslog", "destination": "logs", "protocol": "tcp", "ca": PEM})),
        "logging.remote.ca: a CA is for tls: true"
    ));
    assert!(has_error(
        &r(
            json!({"provider": "syslog", "destination": "logs", "protocol": "tcp", "tls": true,
                  "ca": "not a certificate"})
        ),
        "logging.remote.ca: not a PEM certificate"
    ));
    // journal-upload takes neither.
    let ju = |extra: serde_json::Value| {
        let mut v = json!({"destination": "https://logs:19532"});
        v.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        r(v)
    };
    assert_valid(&ju(json!({})));
    assert!(has_error(
        &ju(json!({"protocol": "tcp"})),
        "logging.remote.protocol: only the syslog provider takes a protocol"
    ));
    assert!(has_error(
        &ju(json!({"ca": PEM})),
        "logging.remote.ca: only the syslog provider takes a CA"
    ));
    assert!(has_error(
        &ju(json!({"certificate": "secret:log-client"})),
        "logging.remote.certificate: only the syslog provider takes a client certificate"
    ));
}

/// IPv6 in the document (#211), checked as a document kept in history is:
/// everything but the refusal of what is not built yet.
fn history_errors(doc: &Document) -> Vec<String> {
    validate::validate_history(doc)
        .into_iter()
        .filter(|i| i.severity == Severity::Error)
        .map(|i| format!("{}: {}", i.path, i.message))
        .collect()
}

fn history_error(doc: &Document, needle: &str) -> bool {
    let e = history_errors(doc);
    e.iter().any(|e| e.contains(needle)) || {
        eprintln!("no {needle:?} in {e:#?}");
        false
    }
}

/// A two-NIC box whose WAN asks for a delegated prefix, and whose LAN
/// takes subnet 1 of it.
fn v6(patch: serde_json::Value) -> Document {
    let mut v = to_value(&edit(
        TWO_NIC,
        json!({"networks": {
            "wan": {"ipv6": {"mode": "dhcpv6", "prefix_length": 56}},
            "lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
        }}),
    ));
    merge_patch(&mut v, &patch);
    from_value(v).unwrap_or_else(|e| panic!("{e}"))
}

#[test]
fn ipv6_networks_take_the_modes_their_role_allows() {
    assert_eq!(history_errors(&v6(json!({}))), Vec::<String>::new());
    // A standalone node's WAN (#213) and inside networks (#214) activate
    // IPv6, as a pair's do (#215).
    assert_valid(&v6(json!({})));
    // Hosts by suffix, in a delegated prefix (#245) or a static one.
    let d = v6(json!({"objects": {"nas": {"type": "ipv6", "suffixes": {"lan": ["::20"]}}}}));
    assert_valid(&d);
    let d = v6(json!({
        "networks": {"lan": {"ipv6": {"mode": "static", "subnet_id": null, "prefix": "2001:db8:0:1::/64"}}},
        "objects": {"nas": {"type": "ipv6", "suffixes": {"lan": ["::20"]}}},
    }));
    assert_valid(&d);
    let wan_only = edit(
        TWO_NIC,
        json!({"networks": {"wan": {"ipv6": {"mode": "dhcpv6"}}}}),
    );
    assert_valid(&wan_only);

    let d = v6(
        json!({"networks": {"wan": {"ipv6": {"mode": "delegated", "prefix_length": null, "subnet_id": 0}}}}),
    );
    assert!(history_error(
        &d,
        "networks.wan.ipv6.mode: a WAN takes dhcpv6, ra or static"
    ));
    let d = v6(json!({"networks": {"lan": {"ipv6": {"mode": "ra", "subnet_id": null}}}}));
    assert!(history_error(
        &d,
        "networks.lan.ipv6.mode: an inside network takes delegated or static"
    ));
    // A delegated network needs a WAN that asks for a prefix.
    let d = v6(json!({"networks": {"wan": {"ipv6": {"mode": "ra", "prefix_length": null}}}}));
    assert!(history_error(
        &d,
        "networks.lan.ipv6.mode: no WAN has ipv6 mode dhcpv6"
    ));
    let d = v6(json!({"networks": {"lan": {"ipv6": {"subnet_id": null}}}}));
    assert!(history_error(
        &d,
        "networks.lan.ipv6.subnet_id: a delegated network needs one"
    ));
    // A /56 has 256 subnets.
    let d = v6(json!({"networks": {"lan": {"ipv6": {"subnet_id": 256}}}}));
    assert!(history_error(&d, "a /56 has 256 subnets (0 to 255)"));
    // The default the WAN asks for is a /56 too (#248).
    let d = v6(
        json!({"networks": {"wan": {"ipv6": {"prefix_length": null}},
        "lan": {"ipv6": {"subnet_id": 256}}}}),
    );
    assert!(history_error(
        &d,
        "networks.lan.ipv6.subnet_id: a /56, the default the WAN asks for when its prefix_length is unset, has 256 subnets (0 to 255)"
    ));
    assert_valid(&v6(
        json!({"networks": {"wan": {"ipv6": {"prefix_length": null}},
        "lan": {"ipv6": {"subnet_id": 255}}}}),
    ));
    let d = v6(
        json!({"networks": {"wan": {"ipv6": {"prefix_length": 64}}, "lan": {"ipv6": {"subnet_id": 1}}}}),
    );
    assert!(history_error(&d, "a /64 is one subnet, 0"));
    let d = v6(json!({"networks": {"wan": {"ipv6": {"prefix_length": 40}}}}));
    assert!(history_error(
        &d,
        "networks.wan.ipv6.prefix_length: 48 to 64"
    ));
    // A length out of range is an error, never a panic, with a delegated
    // network counting subnets in it.
    for len in [0, 47, 65, 128, 255] {
        let d = v6(json!({"networks": {"wan": {"ipv6": {"prefix_length": len}}}}));
        assert!(
            history_error(&d, "networks.wan.ipv6.prefix_length: 48 to 64"),
            "{len}"
        );
    }
    // Fields for another mode.
    let d = v6(json!({"networks": {"lan": {"ipv6": {"prefix_length": 60}}}}));
    assert!(history_error(
        &d,
        "networks.lan.ipv6.prefix_length: for mode dhcpv6, not delegated"
    ));
    let d = v6(json!({"networks": {"lan": {"ipv6": {"prefix": "2001:db8:1::/64"}}}}));
    assert!(history_error(
        &d,
        "networks.lan.ipv6.prefix: for mode static, not delegated"
    ));
}

#[test]
fn two_networks_cannot_share_a_subnet_or_a_prefix() {
    let mut v = to_value(&load(STANDALONE));
    merge_patch(
        &mut v,
        &json!({"networks": {
            "wan": {"ipv6": {"mode": "dhcpv6"}},
            "users": {"ipv6": {"mode": "delegated", "subnet_id": 3}},
            "mgmt": {"ipv6": {"mode": "delegated", "subnet_id": 3}},
        }}),
    );
    let d = from_value(v.clone()).unwrap();
    assert!(history_error(&d, "subnet 3 is also network"));
    merge_patch(
        &mut v,
        &json!({"networks": {
            "users": {"ipv6": {"mode": "static", "subnet_id": null, "prefix": "2001:db8:0:1::/64"}},
            "mgmt": {"ipv6": {"mode": "static", "subnet_id": null, "prefix": "2001:db8:0:1::/64"}},
        }}),
    );
    let d = from_value(v.clone()).unwrap();
    assert!(history_error(&d, "overlaps network"));
    merge_patch(
        &mut v,
        &json!({"networks": {"users": {"ipv6": {"prefix": "2001:db8:0:2::/64"}}}}),
    );
    let d = from_value(v).unwrap();
    assert_eq!(history_errors(&d), Vec::<String>::new());
}

#[test]
fn a_static_ipv6_network_states_its_prefix() {
    let st = |lan: serde_json::Value| v6(json!({"networks": {"lan": {"ipv6": lan}}}));
    let base = json!({"mode": "static", "subnet_id": null, "prefix": "2001:db8:0:1::/64"});
    assert_eq!(history_errors(&st(base.clone())), Vec::<String>::new());
    let mut b = base.clone();
    b["prefix"] = "2001:db8:0:1::/60".into();
    assert!(history_error(&st(b), "an inside network's prefix is a /64"));
    let mut b = base.clone();
    b["prefix"] = "2001:db8:0:1::5/64".into();
    assert!(history_error(
        &st(b),
        "has host bits set; the prefix is 2001:db8:0:1::/64"
    ));
    let mut b = base.clone();
    b["prefix"] = "fe80::/64".into();
    assert!(history_error(&st(b), "not a routable prefix"));
    let mut b = base.clone();
    b["gateway"] = "fe80::1".into();
    assert!(history_error(
        &st(b),
        "networks.lan.ipv6.gateway: for a static WAN"
    ));
    let mut b = base;
    b["addresses"] = json!({"fw1": "2001:db8:0:1::1"});
    assert!(history_error(
        &st(b),
        "networks.lan.ipv6.addresses: for a static WAN"
    ));
    // A static WAN: each node's address in the prefix, and a gateway.
    let wan = |w: serde_json::Value| {
        let mut v = to_value(&edit(TWO_NIC, json!({"networks": {"wan": {"ipv6": w}}})));
        merge_patch(&mut v, &json!({}));
        from_value(v).unwrap()
    };
    let ok = json!({"mode": "static", "prefix": "2001:db8:ffff::/64",
        "addresses": {"fw1": "2001:db8:ffff::2"}, "gateway": "fe80::1"});
    assert_eq!(history_errors(&wan(ok.clone())), Vec::<String>::new());
    let mut w = ok.clone();
    w["gateway"] = "2001:db8:ffff::1".into();
    assert_eq!(history_errors(&wan(w)), Vec::<String>::new());
    let mut w = ok.clone();
    w["gateway"] = "2001:db8:eeee::1".into();
    assert!(history_error(
        &wan(w),
        "networks.wan.ipv6.gateway: neither in 2001:db8:ffff::/64 nor link-local"
    ));
    let mut w = ok.clone();
    w["gateway"] = serde_json::Value::Null;
    assert!(history_error(
        &wan(w),
        "a static WAN needs the upstream router"
    ));
    let mut w = ok.clone();
    w["addresses"] = json!({"fw1": "2001:db8:eeee::2"});
    assert!(history_error(
        &wan(w),
        "networks.wan.ipv6.addresses.fw1: not a host in 2001:db8:ffff::/64"
    ));
    let mut w = ok;
    w["addresses"] = json!({"fw9": "2001:db8:ffff::2"});
    let d = wan(w);
    assert!(history_error(&d, "no address for node \"fw1\""));
    assert!(history_error(
        &d,
        "networks.wan.ipv6.addresses.fw9: no node named \"fw9\""
    ));
}

#[test]
fn ipv6_dns_names_routable_resolvers_on_inside_networks() {
    let lan = |dns: serde_json::Value| v6(json!({"networks": {"lan": {"ipv6": {"dns": dns}}}}));
    assert_eq!(
        history_errors(&lan(json!(["2001:db8:0:5::53", "fd00::53"]))),
        Vec::<String>::new()
    );
    assert_eq!(history_errors(&lan(json!([]))), Vec::<String>::new());
    let d = lan(json!([
        "fe80::53",
        "ff02::1",
        "::",
        "2001:db8::53",
        "2001:db8::53"
    ]));
    for (i, what) in [
        (0, "not a routable address"),
        (1, "not a routable"),
        (2, "not a routable"),
    ] {
        assert!(history_error(
            &d,
            &format!("networks.lan.ipv6.dns[{i}]: {what}")
        ));
    }
    assert!(history_error(
        &d,
        "networks.lan.ipv6.dns[4]: 2001:db8::53 is listed twice"
    ));
    let d = v6(json!({"networks": {"wan": {"ipv6": {"dns": ["2001:db8::53"]}}}}));
    assert!(history_error(
        &d,
        "networks.wan.ipv6.dns: for an inside network's router advertisements"
    ));
}

#[test]
fn the_sync_network_stays_ipv4() {
    let d = load(PAIR);
    let sync = d.cluster.sync_network.clone().unwrap();
    let mut v = to_value(&d);
    merge_patch(
        &mut v,
        &json!({"networks": {sync.clone(): {"ipv6": {"mode": "static", "prefix": "2001:db8:9::/64"}}}}),
    );
    let d: Document = from_value(v).unwrap();
    assert!(history_error(
        &d,
        &format!("networks.{sync}.ipv6: the sync network is IPv4 only")
    ));
}

#[test]
fn ipv6_objects_and_suffixes() {
    let obj = |o: serde_json::Value| v6(json!({"objects": {"o": o}}));
    let ok = |o: serde_json::Value| {
        assert_eq!(history_errors(&obj(o.clone())), Vec::<String>::new(), "{o}")
    };
    ok(
        json!({"type": "ipv6", "elements": ["2001:db8::1", "2001:db8:1::/48", "2001:db8::10-2001:db8::20"]}),
    );
    ok(json!({"type": "ipv6", "suffixes": {"lan": ["::20", "::a00:27ff:fe4e:66a1"]}}));
    ok(json!({"type": "ipv6", "elements": ["2001:db8::1"], "suffixes": {"lan": ["::20"]}}));
    ok(json!({"type": "ipv6", "dynamic": {"network": "wan"}}));
    ok(json!({"type": "ipv6", "dynamic": {"network": "lan", "source": "prefix"}}));
    assert!(history_error(
        &obj(json!({"type": "ipv6", "elements": ["10.0.0.1"]})),
        "objects.o.elements[0]: not a valid ipv6 element"
    ));
    assert!(history_error(
        &obj(json!({"type": "ipv4", "elements": ["2001:db8::1"]})),
        "objects.o.elements[0]: not a valid ipv4 element"
    ));
    assert!(history_error(
        &obj(json!({"type": "ipv4", "suffixes": {"lan": ["::20"]}})),
        "only ipv6 objects have suffixes"
    ));
    assert!(history_error(
        &obj(json!({"type": "ipv6", "suffixes": {"lan": ["2001:db8::20"]}})),
        "objects.o.suffixes.lan[0]: \"2001:db8::20\" is not a suffix"
    ));
    assert!(history_error(
        &obj(json!({"type": "ipv6", "suffixes": {"lan": ["::"]}})),
        "is not a suffix"
    ));
    assert!(history_error(
        &obj(json!({"type": "ipv6", "suffixes": {"lan": []}})),
        "objects.o.suffixes.lan: empty list"
    ));
    assert!(history_error(
        &obj(json!({"type": "ipv6", "suffixes": {"nope": ["::1"]}})),
        "no network named \"nope\""
    ));
    // A WAN's address is not the site's own prefix: no suffixes in it.
    assert!(history_error(
        &obj(json!({"type": "ipv6", "suffixes": {"wan": ["::1"]}})),
        "needs an IPv6 prefix of its own"
    ));
    assert!(history_error(
        &obj(json!({"type": "ipv6", "dynamic": {"network": "lan"}, "suffixes": {"lan": ["::1"]}})),
        "a dynamic object has no static elements"
    ));
    assert!(history_error(
        &obj(json!({"type": "port", "dynamic": {"network": "lan"}})),
        "a port object cannot be dynamic"
    ));
    // Without IPv6 on the network, an ipv6 object cannot follow it.
    let d = edit(
        TWO_NIC,
        json!({"objects": {"o": {"type": "ipv6", "dynamic": {"network": "lan"}}}}),
    );
    assert!(history_error(&d, "network \"lan\" has no IPv6"));
    // The firewall renders them (#212): only the networks' IPv6 is
    // refused at activation.
    let d = edit(
        TWO_NIC,
        json!({"objects": {"o": {"type": "ipv6", "elements": ["2001:db8::1"]}}}),
    );
    assert_valid(&d);
}

/// An `objects.<name>.resolved` set: names to track, refused in the words
/// that fit a set of addresses rather than a DNS filter's.
#[test]
fn resolved_objects() {
    let obj = |o: serde_json::Value| edit(PAIR, json!({"objects": {"cdn": o}}));
    // Naming a handful of a CDN's hosts is all it takes, and asks for
    // nothing else: no warning, since the names fill it.
    let d = obj(json!({
        "type": "ipv4",
        "resolved": {"names": ["i.example.org", "m.example.org"]},
    }));
    assert_valid(&d);
    assert!(warnings(&d).is_empty(), "{:?}", warnings(&d));
    assert_eq!(
        crate::schema::revision(&serde_json::to_value(&d).unwrap()),
        12,
        "tracking names is a document of revision 12"
    );
    // An IPv6 object asks for AAAA records, and a refresh is a duration.
    assert_valid(&obj(json!({
        "type": "ipv6",
        "resolved": {"names": ["i.example.org"], "refresh": "6h"},
    })));
    // A name is asked for as written, so a wildcard, which is how a DNS
    // filter names a subtree, would fill the set with nothing. Said in the
    // words of a set of addresses: nothing about a name is matched here.
    let d = obj(json!({
        "type": "ipv4",
        "resolved": {"names": ["*.example.org"]},
    }));
    assert!(
        has_error(&d, "objects.cdn.resolved.names[0]"),
        "{:?}",
        error_paths(&d)
    );
    assert!(
        has_error(&d, "wildcards cannot enumerate hosts"),
        "{:?}",
        error_paths(&d)
    );
    for v in [json!(""), json!("not a name"), json!("cdn.example.org..")] {
        let d = obj(json!({"type": "ipv4", "resolved": {"names": [v]}}));
        assert!(
            has_error(&d, "is not a host name"),
            "{v:?}: {:?}",
            error_paths(&d)
        );
    }
    // An address needs no resolving: it is the set's own element, and
    // saying so points at where it belongs.
    let d = obj(json!({"type": "ipv4", "resolved": {"names": ["192.0.2.1"]}}));
    assert!(
        has_error(&d, "is an address, not a name"),
        "{:?}",
        error_paths(&d)
    );
    // Asked twice is answered twice, and an object with no names to ask
    // for is an empty set with a rule pointed at it.
    let d = obj(json!({
        "type": "ipv4",
        "resolved": {"names": ["i.example.org", "I.EXAMPLE.ORG."]},
    }));
    assert!(has_error(&d, "given twice"), "{:?}", error_paths(&d));
    let d = obj(json!({"type": "ipv4", "resolved": {"names": []}}));
    assert!(
        has_error(&d, "objects.cdn.resolved.names: empty list"),
        "{:?}",
        error_paths(&d)
    );
    // A port object has no address to resolve to.
    let d = obj(json!({
        "type": "port",
        "resolved": {"names": ["i.example.org"]},
    }));
    assert!(
        has_error(&d, "a port object cannot be resolved"),
        "{:?}",
        error_paths(&d)
    );
    // One source of elements: the addresses are either written, filled
    // from a network, or filled from names.
    let d = obj(json!({
        "type": "ipv4",
        "elements": ["192.0.2.1"],
        "resolved": {"names": ["i.example.org"]},
    }));
    assert!(
        has_error(&d, "resolved cannot be combined with elements or suffixes"),
        "{:?}",
        error_paths(&d)
    );
    let d = obj(json!({
        "type": "ipv4",
        "dynamic": {"network": "wan"},
        "resolved": {"names": ["i.example.org"]},
    }));
    assert!(
        has_error(&d, "resolved cannot be combined with dynamic"),
        "{:?}",
        error_paths(&d)
    );
    // `refresh` is the whole lifecycle, so a short one would be a query
    // storm rather than a fresher answer.
    let d = obj(json!({
        "type": "ipv4",
        "resolved": {"names": ["i.example.org"], "refresh": "30s"},
    }));
    assert!(has_error(&d, "at least 5m"), "{:?}", error_paths(&d));
    let d = obj(json!({
        "type": "ipv4",
        "resolved": {"names": ["i.example.org"], "refresh": "hourly"},
    }));
    assert!(
        has_error(&d, "is not a duration such as 24h, 2h or 1d"),
        "{:?}",
        error_paths(&d)
    );
    // What the names fill is a match like any other: a rule's destination
    // and a policy's both take it.
    let d = edit(
        PAIR,
        json!({
            "objects": {"cdn": {"type": "ipv4", "resolved": {"names": ["i.example.org"]}}},
            "policy": {"users->wan": {"rules": {
                "cdn": {"order": 900, "action": "accept", "dst": ["@cdn"]}
            }}},
        }),
    );
    assert_valid(&d);
}

/// A rule applies to the families its addresses and protocol allow (#211).
#[test]
fn a_rule_takes_the_families_of_its_addresses() {
    let rule = |r: serde_json::Value| {
        let mut r = r;
        r["order"] = 900.into();
        r["action"] = "accept".into();
        v6(json!({
            "objects": {
                "h4": {"type": "ipv4", "elements": ["192.168.1.20"]},
                "h6": {"type": "ipv6", "suffixes": {"lan": ["::20"]}},
                "p": {"type": "port", "elements": [22]},
            },
            "policy": {"wan->lan": {"action": "drop", "rules": {"r": r}}},
        }))
    };
    let ok = |r: serde_json::Value| {
        assert_eq!(
            history_errors(&rule(r.clone())),
            Vec::<String>::new(),
            "{r}"
        )
    };
    ok(json!({"proto": "tcp", "dport": 22}));
    ok(json!({"dst": "2001:db8::/32"}));
    ok(json!({"dst": ["@h4", "@h6"], "proto": "tcp", "dport": "@p"}));
    ok(json!({"src": "2001:db8::1", "dst": "@h6"}));
    ok(json!({"dst": ["192.168.1.20", "2001:db8::20"], "src": "10.0.0.0/8"}));
    ok(json!({"proto": "icmpv6", "icmp_type": ["echo-request"], "dst": "@h6"}));
    ok(json!({"proto": "icmpv6"}));
    ok(json!({"proto": "icmp", "dst": ["@h4", "@h6"]}));
    let bad = |r: serde_json::Value, needle: &str| {
        assert!(history_error(&rule(r.clone()), needle), "{r}");
    };
    bad(
        json!({"src": "10.0.0.1", "dst": "@h6"}),
        "policy.'wan->lan'.rules.r: src is IPv4 and dst IPv6: no packet is both",
    );
    bad(
        json!({"proto": "icmp", "dst": "@h6"}),
        "its addresses are IPv6 and proto icmp is the other family's",
    );
    bad(
        json!({"proto": "icmpv6", "src": "10.0.0.1"}),
        "its addresses are IPv4 and proto icmpv6 is the other family's",
    );
    bad(
        json!({"proto": "tcp", "icmp_type": ["echo-request"]}),
        "needs proto icmp or icmpv6",
    );
    bad(
        json!({"dst": "@p"}),
        "object \"p\" is not of type ipv4 or ipv6",
    );
    bad(
        json!({"dst": "2001:db8::zz"}),
        "expected an IPv4 or IPv6 address",
    );
    // The firewall renders them (#212): a policy with IPv6 activates.
    let d = edit(
        TWO_NIC,
        json!({"policy": {"wan->lan": {"action": "drop", "rules": {
            "a": {"order": 100, "dst": "2001:db8::/32", "action": "accept"},
            "b": {"order": 200, "proto": "icmpv6", "icmp_type": ["echo-request"], "action": "accept"},
        }}}}),
    );
    assert_valid(&d);
    // Management over IPv6 (#246), where the management network has it.
    let d = edit(
        TWO_NIC,
        json!({"management": {"sources": ["192.168.1.10", "2001:db8::10"]}}),
    );
    assert!(warnings(&d).iter().any(|w| w.contains(
        "management.sources: IPv6 sources, while network \"lan\" has no IPv6 (networks.lan.ipv6): they match nothing"
    )));
    let d = edit(
        TWO_NIC,
        json!({"management": {"sources": ["2001:db8::10"]}}),
    );
    assert!(has_error(
        &d,
        "management.sources: IPv6 sources, while network \"lan\" has no IPv6 (networks.lan.ipv6): nothing would reach the node's SSH and HTTPS"
    ));
    let d = edit(
        TWO_NIC,
        json!({"networks": {"wan": {"ipv6": {"mode": "dhcpv6"}},
                            "lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}}},
               "management": {"sources": ["fe80::10"]}}),
    );
    assert_valid(&d);
}

/// Forwards and NAT stay IPv4: opening a port to an inside IPv6 host is a
/// policy, with no NAT (#211).
#[test]
fn forwards_stay_ipv4() {
    let d = v6(
        json!({"forwards": {"web": {"proto": "tcp", "dport": 443, "to": "192.168.1.20",
        "src": "2001:db8::/32"}}}),
    );
    assert!(history_error(&d, "forwards.web.src: IPv4 only"));
    let d = v6(json!({
        "objects": {"h6": {"type": "ipv6", "elements": ["2001:db8::1"]}},
        "forwards": {"web": {"proto": "tcp", "dport": 443, "to": "192.168.1.20", "src": "@h6"}}}));
    assert!(history_error(&d, "forwards.web.src: IPv4 only"));
}

/// The fields survive `get` and `set`, as text the CLI takes.
#[test]
fn ipv6_settings_by_path() {
    let mut v = to_value(&load(TWO_NIC));
    for a in [
        "networks.lan.ipv6.mode=delegated",
        "networks.lan.ipv6.subnet_id=2",
        "objects.nas.type=ipv6",
        r#"objects.nas.suffixes.lan=["::20"]"#,
    ] {
        let (path, value) = parse_assignment(a).unwrap_or_else(|e| panic!("{a}: {e}"));
        merge_patch(&mut v, &set_patch(&path, value).unwrap());
    }
    let d = from_value(v.clone()).unwrap();
    let lan = d.networks["lan"].ipv6.as_ref().unwrap();
    assert_eq!(
        (lan.mode, lan.subnet_id),
        (model::Ipv6Mode::Delegated, Some(2))
    );
    assert_eq!(
        get(&v, &["networks", "lan", "ipv6", "subnet_id"]),
        Some(&json!(2))
    );
    assert_eq!(d.objects["nas"].suffixes["lan"], vec!["::20".to_string()]);
}

/// A VPN client's tunnel is IPv4: an IPv6 network routed through it gets
/// a warning either way (#214).
#[test]
fn ipv6_through_a_vpn_client_is_said() {
    let client = |kill: bool| {
        v6(json!({
            "zones": {"egress": {}},
            "vpn_clients": {"egress": {"private_key": "secret:k", "addresses": ["10.64.0.2/32"],
                "zone": "egress", "peer": {"public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
                    "endpoint": "203.0.113.4:51820"},
                "route": {"networks": ["lan"], "kill_switch": kill}}},
        }))
    };
    let w = warnings(&client(true));
    assert!(
        w.iter().any(|w| w.contains("the kill switch drops it")),
        "{w:#?}"
    );
    let w = warnings(&client(false));
    assert!(w.iter().any(|w| w.contains("around the tunnel")), "{w:#?}");
}

/// IPv6 in a pair (#215): DHCPv6 only on the pair's one lease, a static
/// WAN by its vip, none on the nodes' own MACs, and a vrid for each
/// inside network's gateway.
#[test]
fn ipv6_in_a_pair() {
    // The example's WAN is a static block on the virtual MAC.
    let pair = |patch: serde_json::Value| edit(PAIR, patch);
    let lan = json!({"mode": "delegated", "subnet_id": 1});
    // A static block takes static IPv6 with a vip, not DHCPv6.
    let d = pair(json!({"networks": {
        "wan": {"ipv6": {"mode": "dhcpv6"}}, "users": {"ipv6": lan}}}));
    assert!(history_error(
        &d,
        "networks.wan.ipv6.mode: in a pair, DHCPv6 and router advertisements need the WAN's one DHCP lease"
    ));
    let st = json!({"mode": "static", "prefix": "2001:db8:ffff::/64", "gateway": "fe80::1",
        "vip": "2001:db8:ffff::2"});
    let users = json!({"mode": "static", "prefix": "2001:db8:0:1::/64"});
    let d = pair(json!({"networks": {"wan": {"ipv6": st}, "users": {"ipv6": users}}}));
    assert_valid(&d);
    let mut b = st.clone();
    b["vip"] = serde_json::Value::Null;
    b["addresses"] = json!({"fw1": "2001:db8:ffff::3", "fw2": "2001:db8:ffff::4"});
    let d = pair(json!({"networks": {"wan": {"ipv6": b}}}));
    assert!(history_error(
        &d,
        "networks.wan.ipv6.vip: a pair's static WAN needs one"
    ));
    assert!(history_error(
        &d,
        "networks.wan.ipv6.addresses: on a pair the WAN's IPv6 address is the vip"
    ));
    let mut b = st.clone();
    b["vip"] = "2001:db8:eeee::2".into();
    assert!(history_error(
        &pair(json!({"networks": {"wan": {"ipv6": b}}})),
        "networks.wan.ipv6.vip: not a host in 2001:db8:ffff::/64"
    ));
    // On the nodes' own MACs: IPv4 only.
    let d = pair(json!({"networks": {"wan": {"vmac": false, "ipv6": st}}}));
    assert!(history_error(
        &d,
        "networks.wan.ipv6: a pair's WAN on the nodes' own MACs (vmac: false) is IPv4 only"
    ));
    // Not on the virtual MAC (#247): public node addresses in the gateway
    // address's subnet, or each node leasing its own, are IPv4 only.
    let public = json!({"addresses": {"fw1": "203.0.113.2/29", "fw2": "203.0.113.3/29"}});
    let mut wan6 = public.clone();
    wan6["ipv6"] = st.clone();
    let d = pair(json!({"networks": {"wan": wan6, "users": {"ipv6": users}}}));
    assert!(history_error(
        &d,
        "networks.wan.ipv6: in a pair, IPv6 on the WAN needs it on the virtual MAC"
    ));
    assert_valid(&pair(json!({"networks": {"wan": public}})));
    let mut own = to_value(&load(PAIR));
    let wan = own["networks"]["wan"].as_object_mut().unwrap();
    for k in ["vip", "gateway", "extra_vips", "vrid"] {
        wan.remove(k);
    }
    wan.insert("dhcp_client".into(), json!(true));
    merge_patch(
        &mut own,
        &json!({"networks": {"wan": {"ipv6": st}, "users": {"ipv6": users}}}),
    );
    let own: Document = from_value(own).unwrap();
    assert_eq!(own.leased_wan("wan"), None);
    assert!(history_error(
        &own,
        "networks.wan.ipv6: in a pair, IPv6 on the WAN needs it on the virtual MAC"
    ));
    // An inside network without a vrid has no virtual MAC for its gateway.
    let d = pair(json!({"networks": {"wan": {"ipv6": st},
        "users": {"vrid": null, "vip": null, "ipv6": users}}}));
    assert!(history_error(
        &d,
        "networks.users.ipv6: in a pair, an inside network's IPv6 gateway needs the network's vrid"
    ));

    // One DHCP lease for the pair: DHCPv6 and delegation are fine.
    let mut leased = to_value(&load(PAIR));
    let wan = leased["networks"]["wan"].as_object_mut().unwrap();
    for k in ["vip", "gateway", "extra_vips"] {
        wan.remove(k);
    }
    wan.insert("dhcp_client".into(), json!(true));
    merge_patch(
        &mut leased,
        &json!({"networks": {"wan": {"ipv6": {"mode": "dhcpv6"}}, "users": {"ipv6": lan}}}),
    );
    let leased: Document = from_value(leased).unwrap();
    assert_valid(&leased);
    // A static address on the one lease's link is on the virtual MAC too
    // (#247): still valid.
    let mut lst = to_value(&leased);
    let mut users_static = users.clone();
    users_static["subnet_id"] = serde_json::Value::Null;
    merge_patch(
        &mut lst,
        &json!({"networks": {"wan": {"ipv6": st}, "users": {"ipv6": users_static}}}),
    );
    let lst: Document = from_value(lst).unwrap();
    assert!(lst.leased_wan("wan").is_some());
    assert_valid(&lst);

    // A vip is a pair's.
    let mut b = st;
    b["addresses"] = json!({"fw1": "2001:db8:ffff::3"});
    let d = edit(TWO_NIC, json!({"networks": {"wan": {"ipv6": b}}}));
    assert!(history_error(
        &d,
        "networks.wan.ipv6.vip: for a pair's static WAN"
    ));
}

#[test]
fn ipv6_gateway_link_names_are_reserved() {
    // A pair's inside networks' IPv6 gateways are `swgw<vrid>` (#215).
    use crate::topology::reserved_iface;
    for name in ["lo", "swsync", "swwan", "swgw1", "swgw255"] {
        assert!(reserved_iface(name), "{name}");
    }
    for name in ["swgw", "swgwa", "swgw1a", "lan", "gw1"] {
        assert!(!reserved_iface(name), "{name}");
    }
    let mut doc = load(STANDALONE);
    let (old, net) = doc.networks.pop_last().unwrap();
    assert!(old != "swgw20");
    doc.networks.insert("swgw20".into(), net);
    assert!(has_error(
        &doc,
        "networks.swgw20: network names become interface names"
    ));
    // The link of a pair's inside network with IPv6.
    let d = edit(
        PAIR,
        json!({"networks": {"users": {"ipv6": {"mode": "static", "prefix": "2001:db8:0:1::/64"}}}}),
    );
    assert_eq!(d.ipv6_gateway_iface("users").as_deref(), Some("swgw20"));
    assert_eq!(d.ipv6_gateway_iface("wan"), None);
    assert!(
        d.zone_ifaces("users").contains(&"swgw20".to_string()),
        "{:?}",
        d.zone_ifaces("users")
    );
    assert!(d.ipv6_ifaces().contains(&"swgw20".to_string()));
    assert_eq!(load(STANDALONE).ipv6_gateway_iface("lan"), None);
}

#[test]
fn a_pair_s_inside_ipv6_objects_take_the_prefix() {
    // The nodes take no address on a pair's inside network (#215).
    let users = json!({"mode": "static", "prefix": "2001:db8:0:1::/64"});
    let d = edit(
        PAIR,
        json!({"networks": {"users": {"ipv6": users}},
            "objects": {"fw6": {"type": "ipv6", "dynamic": {"network": "users"}}}}),
    );
    assert!(has_error(
        &d,
        "objects.fw6.dynamic.source: in a pair, the nodes take no IPv6 address"
    ));
    let d = edit(
        PAIR,
        json!({"networks": {"users": {"ipv6": users}},
            "objects": {"net6": {"type": "ipv6", "dynamic": {"network": "users", "source": "prefix"}}}}),
    );
    assert!(!has_error(&d, "objects.net6"), "{:?}", error_paths(&d));
}

/// A rule nft matches with several lines of one family (@objects beside
/// other addresses, #259) can't have a limit: each line would have one of
/// its own, so the rule's rate would multiply.
#[test]
fn a_limit_needs_one_line_per_family() {
    let rule = |r: serde_json::Value| {
        let mut r = r;
        r["order"] = 900.into();
        r["action"] = "accept".into();
        r["limit"] = "10/second".into();
        v6(json!({
            "objects": {
                "a4": {"type": "ipv4", "elements": ["192.168.1.20"]},
                "b4": {"type": "ipv4", "elements": ["192.168.1.21"]},
                "h6": {"type": "ipv6", "suffixes": {"lan": ["::20"]}},
            },
            "policy": {"wan->lan": {"action": "drop", "rules": {"r": r}}},
        }))
    };
    let ok = |r: serde_json::Value| {
        assert_eq!(
            history_errors(&rule(r.clone())),
            Vec::<String>::new(),
            "{r}"
        )
    };
    ok(json!({}));
    ok(json!({"dst": ["192.168.1.20", "192.168.1.21"]}));
    ok(json!({"dst": "@a4", "src": "10.0.0.0/8"}));
    // One line per family.
    ok(json!({"dst": ["@a4", "@h6"]}));
    ok(json!({"dst": ["@a4", "2001:db8::1"]}));
    let bad = |r: serde_json::Value| {
        assert!(
            history_error(
                &rule(r.clone()),
                "policy.'wan->lan'.rules.r.limit: with @objects among one family's addresses"
            ),
            "{r}"
        );
    };
    bad(json!({"dst": ["192.168.1.22", "@a4"]}));
    bad(json!({"dst": ["@a4", "@b4"]}));
    bad(json!({"src": ["10.0.0.1", "@a4"], "dst": "192.168.1.20"}));
}

/// DNS interception (#73): on a routed network, to the firewall's
/// resolver only where it serves, and to a resolver of the site's own on
/// one of its networks.
#[test]
fn dns_interception_is_checked() {
    let with = |intercept: serde_json::Value| {
        let mut doc = load(STANDALONE);
        doc.dns.as_mut().unwrap().intercept = serde_json::from_value(intercept).unwrap();
        doc
    };
    assert_valid(&with(json!({"users": {}, "guests": {"to": "192.0.2.53"}})));
    let doc = with(json!({
        "lab": {},
        "wan": {},
        "mgmt": {},
        "guests": {"to": "203.0.113.9"},
    }));
    let errs = error_paths(&doc);
    for want in [
        "dns.intercept.lab: no network named \"lab\"",
        "dns.intercept.wan: the WAN's DNS is not intercepted",
        "dns.intercept.mgmt: the firewall's resolver does not serve mgmt",
        "dns.intercept.guests.to: 203.0.113.9 is on none of the networks",
    ] {
        assert!(
            errs.iter().any(|e| e.starts_with(want)),
            "missing {want}: {errs:#?}"
        );
    }
    // A resolver of the site's own works without the firewall's.
    let mut doc = with(json!({"mgmt": {"to": "192.0.2.53"}}));
    doc.dns.as_mut().unwrap().enabled = false;
    assert_valid(&doc);
    let mut doc = with(json!({"users": {}}));
    doc.dns.as_mut().unwrap().enabled = false;
    assert!(has_error(
        &doc,
        "the firewall's resolver does not serve users"
    ));
}

/// DNS filters (#74): names, networks the firewall's resolver serves,
/// URLs, names to block and allow, and how often lists are fetched.
#[test]
fn dynamic_dns_is_checked() {
    let with = |dynamic: serde_json::Value| {
        let mut doc = load(STANDALONE);
        doc.dns.as_mut().unwrap().dynamic = serde_json::from_value(dynamic).unwrap();
        doc
    };
    assert_valid(&with(json!({
        "mixed": {"names": ["Home.DuckDNS.org"], "provider": "duckdns",
            "credentials": "secret:duck", "discover": "https://ip.example/?who=a@b"},
        "home": {"names": ["vpn.example.org"], "provider": "cloudflare",
            "credentials": "secret:ddns-cf", "options": {"zone": "example.org"}},
        "duck": {"names": ["mysite.duckdns.org"], "provider": "duckdns",
            "credentials": "secret:duck", "network": "wan",
            "discover": "https://api.ipify.org"},
        "noip": {"names": ["mysite.ddns.net"], "provider": "dyndns2",
            "credentials": "secret:noip",
            "options": {"server": "https://dynupdate.no-ip.com/nic/update"}},
    })));
    let doc = with(json!({
        "Bad": {"names": ["vpn.example.org"], "provider": "inadyn",
            "credentials": "hunter2", "network": "users", "options": {"zone": "x"}},
        "d": {"names": ["home.example.org", "a.b.duckdns.org", "vpn.example.org", "x_y.example.org"],
            "provider": "duckdns", "credentials": "secret:d", "ipv6": true,
            "options": {"zone": "example.org"}, "discover": "ftp://x"},
        "n": {"names": [], "provider": "dyndns2", "credentials": "secret:n",
            "options": {"server": "http://dyn.example/nic/update"}},
        "u": {"names": ["u.example.org"], "provider": "dyndns2", "credentials": "secret:u",
            "options": {"server": "https://me:pw@dyn.example/nic/update"},
            "discover": "https://k@ip.example/?x=a@b"},
    }));
    let errs = error_paths(&doc);
    for want in [
        "dns.dynamic.Bad: a name for dynamic DNS",
        "dns.dynamic.Bad.provider: unknown provider \"inadyn\"; use dyndns2, cloudflare, duckdns",
        "dns.dynamic.Bad.credentials: secrets are referenced as secret:<name>",
        "dns.dynamic.Bad.network: users is not a WAN",
        "dns.dynamic.d.names[0]: DuckDNS keeps only names under duckdns.org",
        "dns.dynamic.d.names[1]: DuckDNS updates <name>.duckdns.org",
        "dns.dynamic.d.names[2]: vpn.example.org is kept by dns.dynamic.Bad too",
        "dns.dynamic.d.names[3]: \"x_y.example.org\" is not a host name",
        "dns.dynamic.d.options.zone: duckdns takes no option \"zone\"",
        "dns.dynamic.d.discover: \"ftp://x\" is not",
        "dns.dynamic.d.ipv6: the WAN has no IPv6",
        "dns.dynamic.n.names: names no names",
        "dns.dynamic.u.options.server: a user or password in the URL",
        "dns.dynamic.u.discover: a user or password in the URL",
    ] {
        assert!(
            errs.iter().any(|e| e.starts_with(want)),
            "missing {want}: {errs:#?}"
        );
    }
    assert!(
        warnings(&doc)
            .iter()
            .any(|w| w.contains("anyone on the way is sent your credentials")),
        "{:#?}",
        warnings(&doc)
    );
    // dyndns2 needs its server; a second WAN needs `network`.
    let mut doc = with(json!({
        "n": {"names": ["a.example.org"], "provider": "dyndns2", "credentials": "secret:n"},
    }));
    let mut wan2 = doc.networks["wan"].clone();
    wan2.vlan = Some(11);
    doc.networks.insert("wan2".into(), wan2);
    let errs = error_paths(&doc);
    for want in [
        "dns.dynamic.n.options: dyndns2 needs `server`",
        "dns.dynamic.n: with more than one WAN",
    ] {
        assert!(
            errs.iter().any(|e| e.starts_with(want)),
            "missing {want}: {errs:#?}"
        );
    }
}

/// #356: forwarders over TLS, each with the name its certificate is for.
#[test]
fn dns_tls_forwarders_are_checked() {
    let tls = |v: serde_json::Value| edit(STANDALONE, json!({"dns": v}));
    let quad9 = json!({"addresses": ["9.9.9.9", "149.112.112.112"], "name": "dns.quad9.net"});
    let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    assert_valid(&tls(json!({"tls_forwarders": {"quad9": quad9}})));
    assert_valid(&tls(
        json!({"tls_forwarders": {"quad9": quad9}, "tls_ca": ca}),
    ));
    for (v, want) in [
        (
            json!({"tls_forwarders": {"quad9": quad9}, "forwarders": ["9.9.9.9"]}),
            "dns.tls_forwarders: forward over TLS or in plain DNS, not both",
        ),
        (
            json!({"tls_forwarders": {"x": {"addresses": [], "name": "dns.quad9.net"}}}),
            "dns.tls_forwarders.x.addresses: names no addresses",
        ),
        (
            json!({"tls_forwarders": {"x": {"addresses": ["9.9.9.9"], "name": "quad9"}}}),
            "dns.tls_forwarders.x.name: \"quad9\" is not the host name",
        ),
        (
            json!({"tls_forwarders": {"x": {"addresses": ["9.9.9.9"], "name": "9.9.9.9#x"}}}),
            "dns.tls_forwarders.x.name:",
        ),
        (
            json!({"tls_forwarders": {"x": {"addresses": ["9.9.9.9"], "name": "dns.quad9.net", "port": 0}}}),
            "dns.tls_forwarders.x.port: not a port",
        ),
        (
            json!({"tls_forwarders": {"a": quad9, "b": {"addresses": ["9.9.9.9"], "name": "dns9.quad9.net"}}}),
            "dns.tls_forwarders.b.addresses[0]: 9.9.9.9 is also in dns.tls_forwarders.a",
        ),
        (
            json!({"tls_forwarders": {"quad9": quad9}, "tls_ca": "not a certificate"}),
            "dns.tls_ca: not a PEM certificate",
        ),
    ] {
        let d = tls(v.clone());
        assert!(has_error(&d, want), "{v}: {:#?}", error_paths(&d));
    }
    // The same address on another port is another forwarder.
    assert_valid(&tls(json!({"tls_forwarders": {
        "a": quad9,
        "b": {"addresses": ["9.9.9.9"], "name": "dns.quad9.net", "port": 443},
    }})));
    // Warnings: the resolver off, a CA nothing uses.
    let d = tls(json!({"enabled": false, "tls_forwarders": {"quad9": quad9}}));
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("dns.tls_forwarders: the resolver is off"))
    );
    let d = tls(json!({"tls_ca": ca}));
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("dns.tls_ca: no dns.tls_forwarders use it"))
    );
    // Passthrough may not forward the root beside them, or change what
    // their certificates are verified against; without them it may.
    let d = tls(json!({"tls_forwarders": {"quad9": quad9}}));
    let mut v = to_value(&d);
    merge_patch(
        &mut v,
        &json!({"provider_options": {"unbound": {
            "server": {"tls-cert-bundle": "/x.pem", "tls-system-cert": "no"},
            "forward-zone": [{"name": ".", "forward-addr": "192.0.2.53"}],
        }}}),
    );
    let d: Document = from_value(v).unwrap();
    for want in [
        "provider_options.unbound.server.tls-cert-bundle: ",
        "provider_options.unbound.server.tls-system-cert: ",
        "provider_options.unbound.forward-zone[0].name: dns.tls_forwarders already forwards the root",
    ] {
        assert!(has_error(&d, want), "{want}: {:#?}", error_paths(&d));
    }
    let d = edit(
        STANDALONE,
        json!({"provider_options": {"unbound": {"server": {"tls-cert-bundle": "/x.pem"}}}}),
    );
    assert!(!has_error(&d, "tls-cert-bundle"), "{:#?}", error_paths(&d));
}

/// #357: NTS with named servers only, and an optional CA.
#[test]
fn ntp_nts_is_checked() {
    let ntp = |v: serde_json::Value| edit(STANDALONE, json!({"ntp": v}));
    let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    assert_valid(&ntp(
        json!({"servers": ["time.cloudflare.com"], "nts": true}),
    ));
    assert_valid(&ntp(
        json!({"servers": ["nts.example.net"], "nts": true, "nts_ca": ca}),
    ));
    for (v, want) in [
        (
            json!({"servers": [], "nts": true}),
            "ntp.nts: the default pool doesn't offer NTS",
        ),
        (
            json!({"servers": ["time.cloudflare.com", "162.159.200.1"], "nts": true}),
            "ntp.servers[1]: NTS checks a server's certificate against its name",
        ),
        (
            json!({"servers": ["time.cloudflare.com"], "nts": true, "nts_ca": "nope"}),
            "ntp.nts_ca: not a PEM certificate",
        ),
    ] {
        let d = ntp(v.clone());
        assert!(has_error(&d, want), "{v}: {:#?}", error_paths(&d));
    }
    // An address is fine without NTS; a CA without NTS is only a warning.
    assert_valid(&ntp(json!({"servers": ["162.159.200.1"]})));
    let d = ntp(json!({"servers": ["time.cloudflare.com"], "nts_ca": ca}));
    assert_valid(&d);
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("ntp.nts_ca: used only with ntp.nts"))
    );
}

/// #359: a filter on a delegated network makes its DNS IPv4 only, and
/// validation says so.
#[test]
fn filters_on_delegated_networks_warn_of_ipv4_only_dns() {
    let mut v = to_value(&load(TWO_NIC));
    merge_patch(
        &mut v,
        &json!({"networks": {"wan": {"ipv6": {"mode": "dhcpv6"}},
                             "lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}}},
                "dns": {"enabled": true, "filters": {"split": {"networks": ["lan"], "block": ["corp.example"]}}}}),
    );
    let d: Document = from_value(v).unwrap();
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("dns.filters.split.networks[0]: lan's DNS is IPv4 only")),
        "{:#?}",
        warnings(&d)
    );
    // Intercepted too: still warned, and said so.
    let mut v = to_value(&d);
    // To a resolver of the site's own: the branch that used to stop at
    // its own warning.
    merge_patch(
        &mut v,
        &json!({"dns": {"intercept": {"lan": {"to": "192.168.1.53"}}}}),
    );
    let d: Document = from_value(v).unwrap();
    assert!(
        warnings(&d).iter().any(|w| w
            .starts_with("dns.filters.split.networks[0]: lan's DNS is IPv4 only")
            && w.contains("dns.intercept's IPv6 queries are refused too")),
        "{:#?}",
        warnings(&d)
    );
}

/// #379: blocklists' names, URLs, credentials, refresh and allow.
#[test]
fn blocklists_are_checked() {
    let bl = |v: serde_json::Value| edit(STANDALONE, json!({"blocklists": v}));
    assert_valid(&bl(json!({
        "crowdsec": {"url": "https://admin.api.crowdsec.net/v1/integrations/x/content",
                     "credentials": "secret:crowdsec-blocklist", "refresh": "2h",
                     "direction": ["inbound", "outbound"], "allow": ["198.51.100.7", "2001:db8::/32"]},
        "spamhaus-drop": {"url": "https://www.spamhaus.org/drop/drop.txt"},
    })));
    for (v, want) in [
        (
            json!({"Bad": {"url": "https://x.example/l"}}),
            "blocklists.Bad: a blocklist's name is",
        ),
        (
            json!({"a_b": {"url": "https://x.example/l"}}),
            "blocklists.a_b: a blocklist's name is",
        ),
        (
            json!({"x": {"url": "ftp://x.example/l"}}),
            "blocklists.x.url: \"ftp://x.example/l\" is not an http:// or https:// URL",
        ),
        (
            json!({"x": {"url": "https://user:pass@x.example/l"}}),
            "blocklists.x.url: credentials don't go in the URL",
        ),
        (
            json!({"x": {"url": "https://x.example/l", "credentials": "hunter2"}}),
            "blocklists.x.credentials: secrets are referenced as secret:<name>",
        ),
        (
            json!({"x": {"url": "http://x.example/l", "credentials": "secret:c"}}),
            "blocklists.x.credentials: credentials are sent only over https://",
        ),
        (
            json!({"x": {"url": "https://x.example/l", "refresh": "5m"}}),
            "blocklists.x.refresh: at least 15m",
        ),
        (
            json!({"x": {"url": "https://x.example/l", "refresh": "often"}}),
            "blocklists.x.refresh: \"often\" is not a duration",
        ),
        (
            json!({"x": {"url": "https://x.example/l", "direction": ["inbound", "inbound"]}}),
            "blocklists.x.direction[1]: given twice",
        ),
        (
            json!({"x": {"url": "https://x.example/l", "allow": ["nas.example"]}}),
            "blocklists.x.allow[0]: \"nas.example\" is not an IPv4 or IPv6 address or prefix",
        ),
    ] {
        let d = bl(v.clone());
        assert!(has_error(&d, want), "{v}: {:#?}", error_paths(&d));
    }
    let d = bl(json!({"x": {"url": "http://x.example/l"}}));
    assert_valid(&d);
    assert!(
        warnings(&d)
            .iter()
            .any(|w| w.starts_with("blocklists.x.url: fetched without TLS"))
    );
    // An object can't take a list's set name.
    let d = edit(
        STANDALONE,
        json!({"blocklists": {"x": {"url": "https://x.example/l"}},
        "objects": {"bl_x_4": {"type": "ipv4", "elements": ["192.0.2.1"]}}}),
    );
    assert!(
        has_error(&d, "blocklists.x: its set is named bl_x_4"),
        "{:#?}",
        error_paths(&d)
    );
}

#[test]
fn dns_filters_are_checked() {
    let with = |filters: serde_json::Value| {
        let mut doc = load(STANDALONE);
        doc.dns.as_mut().unwrap().filters = serde_json::from_value(filters).unwrap();
        doc
    };
    assert_valid(&with(json!({
        "ads": {"networks": ["users", "guests"], "lists": ["https://lists.example/ads.txt"],
            "allow": ["cdn.example.com"], "refresh": "12h"},
        "kids": {"networks": ["users"], "block": ["games.example"]},
    })));
    let doc = with(json!({
        "Bad Name": {"networks": ["users"], "block": ["x.example"]},
        "f": {
            "networks": ["lab", "mgmt"],
            "lists": ["ftp://lists.example/x", "https://", "http://lists.example/plain"],
            "block": ["example", "cdn.example.com"],
            "allow": ["example.com"],
            "refresh": "10m",
        },
    }));
    let errs = error_paths(&doc);
    for want in [
        "dns.filters.Bad Name: a filter's name",
        "dns.filters.f.networks[0]: no network named \"lab\"",
        "dns.filters.f.networks[1]: the firewall's resolver does not serve mgmt",
        "dns.filters.f.lists[0]: \"ftp://lists.example/x\" is not",
        "dns.filters.f.lists[1]: \"https://\" is not",
        "dns.filters.f.block[0]: \"example\" is not a domain name",
        "dns.filters.f.block[1]: cdn.example.com is also allowed",
        "dns.filters.f.refresh: at least 1h",
    ] {
        assert!(
            errs.iter().any(|e| e.starts_with(want)),
            "missing {want}: {errs:#?}"
        );
    }
    assert!(
        warnings(&doc)
            .iter()
            .any(|w| w.contains("fetched without TLS")),
        "{:#?}",
        warnings(&doc)
    );
}

/// #365: devices' names, what identifies them, their MACs and addresses,
/// and where they can be named.
#[test]
fn devices_are_checked() {
    let dev = |v: serde_json::Value| edit(STANDALONE, json!({"devices": v}));
    let ok = dev(json!({
        "kids-tablet": {"mac": ["AA:BB:CC:DD:EE:01"]},
        "printer": {"reservation": "users/printer"},
        "nas": {"addresses": ["192.0.2.30", "2001:db8::30"]},
    }));
    assert_valid(&ok);
    assert_eq!(crate::schema::revision(&crate::to_value(&ok)), 9);
    for (v, want) in [
        (
            json!({"Bad": {"mac": ["aa:bb:cc:dd:ee:01"]}}),
            "devices.Bad: a device's name is",
        ),
        (
            json!({"x": {}}),
            "devices.x: a device needs a mac, a reservation or addresses",
        ),
        (
            json!({"x": {"mac": ["aa:bb:cc"]}}),
            "devices.x.mac[0]: not a MAC address",
        ),
        (
            json!({"x": {"reservation": "printer"}}),
            "devices.x.reservation: expected <network>/<reservation>",
        ),
        (
            json!({"x": {"reservation": "users/nope"}}),
            "devices.x.reservation: no DHCP reservation \"users/nope\"",
        ),
        (
            json!({"x": {"addresses": ["192.0.2.0/24"]}}),
            "devices.x.addresses[0]: expected an IPv4 or IPv6 address",
        ),
        (
            json!({"a": {"mac": ["52:54:00:12:34:56"]}, "b": {"reservation": "users/printer"}}),
            "devices.b: MAC 52:54:00:12:34:56 is device \"a\"'s too",
        ),
        (
            json!({"admin_nets": {"mac": ["aa:bb:cc:dd:ee:02"]}}),
            "devices.admin_nets: a device's name is",
        ),
    ] {
        let d = dev(v.clone());
        assert!(has_error(&d, want), "{v}: {:#?}", error_paths(&d));
    }
    // An object's name, which rules name the same way.
    let d = edit(
        STANDALONE,
        json!({
            "objects": {"tv": {"type": "ipv4", "elements": ["192.0.2.40"]}},
            "devices": {"tv": {"mac": ["aa:bb:cc:dd:ee:03"]}},
        }),
    );
    assert!(
        has_error(&d, "devices.tv: an object is named \"tv\" too"),
        "{:#?}",
        error_paths(&d)
    );
    // Nor one of its sets' names in the ruleset.
    let d = edit(
        STANDALONE,
        json!({
            "objects": {"dev_tablet_4": {"type": "ipv4", "elements": ["192.0.2.41"]}},
            "devices": {"tablet": {"mac": ["aa:bb:cc:dd:ee:05"]}},
        }),
    );
    assert!(
        has_error(
            &d,
            "devices.tablet: object \"dev_tablet_4\" has the name of this device's set"
        ),
        "{:#?}",
        error_paths(&d)
    );
    // A forward's source: the device's IPv4 addresses.
    assert_valid(&edit(
        STANDALONE,
        json!({
            "devices": {"laptop": {"mac": ["aa:bb:cc:dd:ee:06"]}},
            "forwards": {"web-server": {"src": ["@laptop", "198.51.100.9"]}},
        }),
    ));
    let many: Vec<String> = (0..65).map(|i| format!("192.0.2.{}", i + 100)).collect();
    assert!(has_error(
        &dev(json!({"x": {"addresses": many}})),
        "devices.x.addresses: at most 64"
    ));
    // Rules name a device, for both families; a missing name is refused.
    let rule = |src: &str| {
        edit(
            STANDALONE,
            json!({
                "devices": {"kids-tablet": {"mac": ["aa:bb:cc:dd:ee:01"]}},
                "policy": {"users->wan": {"rules": {"no-tablet": {"order": 50, "src": src, "action": "reject"}}}},
            }),
        )
    };
    assert_valid(&rule("@kids-tablet"));
    assert!(has_error(
        &rule("@nobody"),
        "no object or device named \"nobody\""
    ));
    // Not a management source.
    let d = edit(
        STANDALONE,
        json!({
            "devices": {"laptop": {"mac": ["aa:bb:cc:dd:ee:04"]}},
            "management": {"sources": ["@laptop"]},
        }),
    );
    assert!(
        has_error(
            &d,
            "management.sources: a device can't be a management source"
        ),
        "{:#?}",
        error_paths(&d)
    );
}

/// #331: the time zone, and schedules' names and spans.
#[test]
fn schedules_are_checked() {
    let sch = |v: serde_json::Value| edit(STANDALONE, json!({"schedules": v}));
    let ok = edit(
        STANDALONE,
        json!({
            "timezone": "America/Chicago",
            "schedules": {"bedtime": [
                {"days": ["sun", "mon", "tue", "wed", "thu"], "from": "21:30", "to": "07:00"},
                {"days": ["fri", "sat"], "from": "23:00", "to": "08:00"},
            ]},
        }),
    );
    assert_valid(&ok);
    assert_eq!(crate::schema::revision(&crate::to_value(&ok)), 10);
    // Without either, the document reads as it did before.
    assert!(crate::schema::revision(&crate::to_value(&load(STANDALONE))) < 10);
    assert!(has_error(
        &edit(STANDALONE, json!({"timezone": "Mars/Olympus_Mons"})),
        "timezone: \"Mars/Olympus_Mons\" is not a time zone"
    ));
    let span = |from: &str, to: &str| json!([{"days": ["mon"], "from": from, "to": to}]);
    for (v, want) in [
        (
            json!({"Bad": span("21:00", "07:00")}),
            "schedules.Bad: a schedule's name is",
        ),
        (
            json!({"x": []}),
            "schedules.x: a schedule needs at least one span",
        ),
        (
            json!({"x": [{"days": [], "from": "21:00", "to": "07:00"}]}),
            "schedules.x[0].days: a span needs at least one day",
        ),
        (
            json!({"x": span("9:00", "17:00")}),
            "schedules.x[0].from: \"9:00\" is not a time of day",
        ),
        (
            json!({"x": span("09:00", "24:00")}),
            "schedules.x[0].to: \"24:00\" is not a time of day",
        ),
        (
            json!({"x": span("09:00", "09:00")}),
            "schedules.x[0].to: a span can't end when it starts",
        ),
    ] {
        let errs = error_paths(&sch(v.clone()));
        assert!(errs.iter().any(|e| e.contains(want)), "{v}: {errs:#?}");
    }
    // A day that isn't one is refused when the document is read.
    let day = |d: &str| {
        serde_json::from_value::<crate::model::Span>(
            json!({"days": [d], "from": "09:00", "to": "17:00"}),
        )
    };
    assert!(day("sun").is_ok());
    assert!(day("someday").is_err());
}

/// #331: a rule's schedule must exist, on forwarded traffic, and at most
/// 16 rules may drop or reject on one.
#[test]
fn scheduled_rules_are_checked() {
    let with = |rules: serde_json::Value| {
        edit(
            STANDALONE,
            json!({
                "schedules": {"bedtime": [{"days": ["mon"], "from": "21:00", "to": "07:00"}]},
                "policy": {"users->wan": {"rules": rules}, "users->self": {"rules": {
                    "ping": {"order": 100, "proto": "icmp", "action": "accept"}}}},
            }),
        )
    };
    let ok = with(json!({"bedtime": {"order": 100, "schedule": "bedtime", "action": "reject"}}));
    assert_valid(&ok);
    assert_eq!(crate::schema::revision(&crate::to_value(&ok)), 10);
    assert!(has_error(
        &with(json!({"x": {"order": 100, "schedule": "nope", "action": "drop"}})),
        "policy.'users->wan'.rules.x.schedule: no schedule named \"nope\""
    ));
    let to_self = edit(
        &serde_json::to_string(&crate::to_value(&ok)).unwrap(),
        json!({"policy": {"users->self": {"rules": {
            "ssh-at-night": {"order": 300, "proto": "tcp", "dport": 22, "schedule": "bedtime", "action": "drop"}}}}}),
    );
    assert!(has_error(&to_self, "schedules apply to forwarded traffic"));
    assert!(has_error(
        &with(
            json!({"x": {"order": 100, "schedule": "bedtime", "limit": "10/second", "action": "drop"}})
        ),
        "policy.'users->wan'.rules.x.limit: a rule that drops or rejects on a schedule can't have a limit"
    ));
    assert_valid(&with(
        json!({"x": {"order": 100, "schedule": "bedtime", "limit": "10/second", "action": "accept"}}),
    ));
    let many: serde_json::Map<String, serde_json::Value> = (0..17)
        .map(|i| {
            (
                format!("r{i}"),
                json!({"order": 100 + i, "schedule": "bedtime", "action": "drop"}),
            )
        })
        .collect();
    assert!(has_error(
        &with(serde_json::Value::Object(many)),
        "17 rules drop or reject on a schedule: at most 16"
    ));
}

#[test]
fn cake_is_checked() {
    let with =
        |cake: serde_json::Value| edit(STANDALONE, json!({"networks": {"wan": {"cake": cake}}}));
    let old = with(json!({"bandwidth": "900mbit"}));
    assert_valid(&old);
    // The old name alone needs no newer revision.
    assert!(crate::schema::revision(&crate::to_value(&old)) < 10);
    let new = with(
        json!({"upload": "40mbit", "overhead": "docsis", "fairness": "hosts", "diffserv": "diffserv4"}),
    );
    assert_valid(&new);
    assert_eq!(crate::schema::revision(&crate::to_value(&new)), 10);
    assert!(has_error(
        &with(json!({"upload": "40mbit", "bandwidth": "40mbit"})),
        "networks.wan.cake.bandwidth: bandwidth is upload's old name: set upload only"
    ));
    assert!(has_error(
        &with(json!({"diffserv": "diffserv4"})),
        "networks.wan.cake: needs a rate: upload, download or both"
    ));
    let down = with(json!({"download": "400mbit"}));
    assert_valid(&down);
    assert_eq!(crate::schema::revision(&crate::to_value(&down)), 10);
    assert!(has_error(
        &with(json!({"download": "fast"})),
        "networks.wan.cake.download: \"fast\" isn't a rate"
    ));
    assert!(has_error(
        &with(json!({"upload": "40 megs"})),
        "networks.wan.cake.upload: \"40 megs\" isn't a rate"
    ));
    assert!(has_error(
        &with(json!({"upload": "40M", "overhead": 300})),
        "networks.wan.cake.overhead: must be -64 to 256 bytes"
    ));
    assert_valid(&with(json!({"upload": "40M", "overhead": -4})));
}

#[test]
fn caps_are_checked() {
    let with = |v: serde_json::Value| edit(STANDALONE, v);
    let ok = with(json!({
        "networks": {"wan": {"cake": {"upload": "40mbit", "download": "400mbit"}},
                     "guests": {"device_cap": {"down": "10mbit", "up": "2mbit"}}},
        "devices": {"tablet": {"mac": ["52:54:00:12:34:20"], "cap": {"down": "25mbit"}}},
    }));
    assert_valid(&ok);
    assert_eq!(crate::schema::revision(&crate::to_value(&ok)), 10);
    // The guests' pool and the tablet: one class each.
    assert_eq!(crate::caps::capped(&ok).len(), 152);
    assert!(has_error(
        &with(json!({"devices": {"tablet": {"mac": ["52:54:00:12:34:20"], "cap": {}}}})),
        "devices.tablet.cap: needs a rate: down, up or both"
    ));
    assert!(has_error(
        &with(json!({"networks": {"guests": {"device_cap": {"down": "lots"}}}})),
        "networks.guests.device_cap.down: \"lots\" isn't a rate"
    ));
    assert!(has_error(
        &with(json!({"networks": {"wan": {"cake": {"upload": "40mbit"}},
                                  "guests": {"device_cap": {"up": "50mbit"}}}})),
        "networks.guests.device_cap.up: 50mbit is more than the WAN's upload rate"
    ));
    assert!(has_error(
        &with(json!({"devices": {"tablet": {"mac": ["52:54:00:12:34:20"], "cap": {"up": "500"}}}})),
        "devices.tablet.cap.up: 500 is too little to hold: a cap is at least 8kbit"
    ));
    // A guarantee is never above its ceiling, however many share the link.
    let many = with(json!({
        "networks": {"wan": {"cake": {"upload": "40mbit"}},
                     "guests": {"device_cap": {"up": "8kbit"}}},
    }));
    assert_valid(&many);
    // Nor do the guarantees add up to more than the link, even on a slow
    // one with many classes.
    let slow = with(json!({
        "networks": {"wan": {"cake": {"upload": "1mbit"}},
                     "guests": {"device_cap": {"up": "8kbit"}}},
    }));
    assert_valid(&slow);
    for doc in [&many, &slow] {
        for t in crate::caps::trees(doc) {
            let all: Vec<_> = t.classes.iter().chain([&t.default]).collect();
            assert!(
                all.iter().all(|c| c.rate > 0 && c.rate <= c.ceil),
                "{all:?}"
            );
            assert!(all.iter().map(|c| c.rate).sum::<u64>() <= t.rate, "{t:?}");
        }
    }
    assert!(has_error(
        &with(json!({
            "networks": {"wan": {"cake": {"upload": "1k"}},
                         "guests": {"device_cap": {"up": "8kbit"}}},
        })),
        "networks.guests.device_cap.up: 8kbit is more than the WAN's upload rate"
    ));
    assert!(has_error(
        &with(json!({"networks": {"wan": {"device_cap": {"down": "5mbit"}}}})),
        "networks.wan.device_cap: device_cap is for an inside network's devices"
    ));
    // No pool: nothing to cap.
    assert!(
        warnings(&with(
            json!({"networks": {"mgmt": {"device_cap": {"down": "5mbit"}}}})
        ))
        .iter()
        .any(|w| w.contains("networks.mgmt.device_cap: caps nothing")),
    );
    // A /19's worth is too many classes for a link.
    assert!(has_error(
        &with(
            json!({"networks": {"users": {"addresses": {"fw1": "192.0.0.2/19"}, "vip": "192.0.0.1/19",
                                            "device_cap": {"down": "5mbit"}}},
                     "dhcp": {"users": {"pool": "192.0.0.100-192.0.31.250"}}})
        ),
        "networks.users.device_cap: more than 4096 capped devices and addresses"
    ));
    // A network's link holds either its caps or a cake.
    assert!(has_error(
        &with(
            json!({"networks": {"guests": {"device_cap": {"down": "5mbit"}, "cake": {"upload": "20mbit"}}}})
        ),
        "networks.guests.cake: the network's link caps its devices' downloads"
    ));
}

#[test]
fn priorities_are_checked() {
    let with = |cake: serde_json::Value, rules: serde_json::Value| {
        edit(
            STANDALONE,
            json!({
                "networks": {"wan": {"cake": cake}},
                "policy": {"users->wan": {"rules": rules}, "users->self": {"rules": {
                    "ping": {"order": 100, "proto": "icmp", "action": "accept"}}}},
            }),
        )
    };
    let cake = json!({"upload": "40mbit", "download": "400mbit", "diffserv": "diffserv4"});
    let calls = json!({"calls": {"order": 100, "proto": "udp", "dport": 3478, "priority": "voice", "action": "accept"}});
    let ok = with(cake.clone(), calls.clone());
    assert_valid(&ok);
    assert_eq!(crate::schema::revision(&crate::to_value(&ok)), 10);
    // Without diffserv4's tins: a warning, not an error.
    let flat = with(json!({"upload": "40mbit"}), calls);
    let warns = |d: &Document| {
        validate(d).iter().any(|i| {
            i.severity == Severity::Warning
                && i.message
                    .contains("takes its tin only with the WAN's cake on diffserv: diffserv4")
        })
    };
    assert!(warns(&flat));
    assert!(!warns(&ok));
    // diffserv3 has no video tin: a warning there too.
    let video = json!({"v": {"order": 100, "proto": "udp", "dport": 5000, "priority": "video", "action": "accept"}});
    assert!(warns(&with(
        json!({"upload": "40mbit", "diffserv": "diffserv3"}),
        video.clone()
    )));
    assert!(!warns(&with(cake.clone(), video)));
    assert!(has_error(
        &with(
            cake.clone(),
            json!({"x": {"order": 100, "priority": "bulk", "action": "drop"}})
        ),
        "policy.'users->wan'.rules.x.priority: a priority is for the connections a rule accepts"
    ));
    let to_self = edit(
        &serde_json::to_string(&crate::to_value(&ok)).unwrap(),
        json!({"policy": {"users->self": {"rules": {
            "ssh": {"order": 300, "proto": "tcp", "dport": 22, "priority": "voice", "action": "accept"}}}}}),
    );
    assert!(has_error(&to_self, "priorities apply to forwarded traffic"));
}

/// The sync tunnel's post-quantum key (#497): on by default in a pair,
/// on the tunnel's port plus one, which no VPN may take; off, a warning.
#[test]
fn sync_post_quantum() {
    let pair = load(PAIR);
    assert!(crate::topology::sync_post_quantum(&pair));
    assert_eq!(crate::topology::rosenpass_port(&pair), Some(51872));
    assert!(
        warnings(&pair)
            .iter()
            .all(|w| !w.contains("sync_post_quantum"))
    );
    // The default needs nothing newer; saying so, or turning it off, does.
    assert!(crate::schema::revision(&crate::to_value(&pair)) < 11);
    let off = edit(PAIR, json!({"cluster": {"sync_post_quantum": false}}));
    assert_valid(&off);
    assert!(!crate::topology::sync_post_quantum(&off));
    assert_eq!(crate::schema::revision(&crate::to_value(&off)), 11);
    assert!(
        warnings(&off)
            .iter()
            .any(|w| w.contains("cluster.sync_post_quantum") && w.contains("X25519")),
        "{:?}",
        warnings(&off)
    );
    // The tunnel on the last port leaves Rosenpass none.
    let last = edit(PAIR, json!({"cluster": {"sync_port": 65535}}));
    assert!(
        has_error(&last, "cluster.sync_port"),
        "{:?}",
        error_paths(&last)
    );
    assert_valid(&edit(
        PAIR,
        json!({"cluster": {"sync_port": 65535, "sync_post_quantum": false}}),
    ));
    // A VPN on Rosenpass's port.
    let vpn = |port: u16, pq: bool| {
        edit(
            PAIR,
            json!({"cluster": {"sync_post_quantum": pq},
                   "vpn": {"roadwarrior": {"listen_port": port}}}),
        )
    };
    assert!(has_error(
        &vpn(51872, true),
        "vpn.roadwarrior.listen_port: port already in use"
    ));
    assert!(!has_error(&vpn(51872, false), "port already in use"));
    // Standalone: ignored, with a warning.
    let single = edit(STANDALONE, json!({"cluster": {"sync_post_quantum": false}}));
    assert_valid(&single);
    assert!(
        warnings(&single)
            .iter()
            .any(|w| w.contains("ignored on a standalone node"))
    );
}

/// A WireGuard peer without a preshared key is X25519 alone: a warning,
/// with its place, for remote-access and site-to-site peers and VPN
/// clients (#498).
#[test]
fn vpn_peers_without_preshared_keys_warn() {
    let pair = load(PAIR);
    assert!(warnings(&pair).is_empty(), "{:?}", warnings(&pair));
    let none = edit(
        PAIR,
        json!({"vpn": {"roadwarrior": {"peers": {"alice-laptop": {"preshared_key": null}}}}}),
    );
    assert_valid(&none);
    let w = validate(&none);
    let w: Vec<_> = w
        .iter()
        .filter(|i| i.severity == Severity::Warning)
        .collect();
    assert_eq!(w.len(), 1, "{w:?}");
    assert_eq!(w[0].path, "vpn.roadwarrior.peers.alice-laptop");
    assert!(w[0].message.contains("X25519 alone"), "{w:?}");
    assert!(w[0].message.contains("--generate"), "{w:?}");
    let client = edit(
        PAIR,
        json!({"vpn_clients": {"egress": {
                   "private_key": "secret:provider-key", "addresses": ["10.64.12.34/32"],
                   "zone": "egress",
                   "peer": {"public_key": "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=",
                            "endpoint": "nl1.provider.example:51820"},
                   "route": {"networks": ["users"]}}},
               "zones": {"egress": {}}}),
    );
    assert_valid(&client);
    assert!(
        validate(&client)
            .iter()
            .any(|i| i.severity == Severity::Warning
                && i.path == "vpn_clients.egress.peer"
                && i.message.contains("if it issues one")),
        "{:?}",
        warnings(&client)
    );
}
