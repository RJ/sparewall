//! Snapshot tests from documents to rendered files, plus a real `nft -c`
//! check of every ruleset in an unprivileged user and network namespace.

use std::io::Write;
use std::process::{Command, Stdio};

use sparewall_config::identity::{BootstrapPort, Identity};
use sparewall_config::{Format, parse, validate};
use sparewall_render::{Rendered, Subsystem, nft, render, render_bootstrap};

fn example(name: &str) -> sparewall_config::Document {
    let path = format!("{}/../../examples/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap();
    let doc = parse(&text, Format::Yaml).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    doc
}

fn snapshot(name: &str, r: &Rendered) {
    for (path, content) in &r.files {
        let snap = format!("{name}__{}", path.replace('/', "__"));
        insta::assert_snapshot!(snap, content);
    }
    insta::assert_yaml_snapshot!(format!("{name}__meta"), r.meta);
}

/// `nft -c -f` in a fresh user+network namespace, or `None` when the
/// sandbox cannot create one (then the test only checks snapshots).
fn nft_check(script: &str) -> Option<Result<(), String>> {
    let probe = Command::new("unshare")
        .args(["-rn", "true"])
        .stderr(Stdio::null())
        .status()
        .ok()?;
    if !probe.success() || Command::new("nft").arg("--version").output().is_err() {
        eprintln!("skipping nft check: no unprivileged namespaces or nft");
        return None;
    }
    let mut child = Command::new("unshare")
        .args(["-rn", "nft", "-c", "-f", "-"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    child
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    Some(if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    })
}

fn assert_nft_ok(r: &Rendered) {
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    if let Some(Err(e)) = nft_check(script) {
        panic!("nft rejected the ruleset:\n{e}\n---\n{script}");
    }
}

#[test]
fn standalone() {
    let doc = example("standalone.yaml");
    let r = render(&doc, "fw1").unwrap();
    snapshot("standalone_fw1", &r);
    assert_nft_ok(&r);
}

#[test]
fn pair_both_nodes() {
    let doc = example("pair.yaml");
    for node in ["fw1", "fw2"] {
        let r = render(&doc, node).unwrap();
        snapshot(&format!("pair_{node}"), &r);
        assert_nft_ok(&r);
    }
}

/// VRRP adverts are never tracked, so the WAN egress SNAT cannot rewrite
/// a node's own adverts (#174): one rule in each direction, at raw
/// priority, on a pair only.
#[test]
fn vrrp_is_untracked_in_a_pair() {
    let rule = "ip protocol vrrp notrack comment \"infra:vrrp-notrack\"";
    let nft = |doc: &sparewall_config::Document, node: &str| {
        render(doc, node).unwrap().files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)]
            .clone()
    };
    let pair = nft(&example("pair.yaml"), "fw1");
    assert!(pair.contains("infra:wan-egress"), "{pair}");
    for chain in ["prerouting_raw", "output_raw"] {
        let body = pair.split(&format!("chain {chain} {{")).nth(1).unwrap();
        let body = &body[..body.find("\n\t}").unwrap()];
        assert!(body.contains("priority raw;"), "{chain}: {body}");
        assert!(body.contains(rule), "{chain}: {body}");
    }
    let standalone = nft(&example("standalone.yaml"), "fw1");
    assert!(!standalone.contains("vrrp"), "{standalone}");
    assert!(!standalone.contains("output_raw"), "{standalone}");
}

/// The pair example with both sync keys: paired, with its tunnel.
fn paired() -> sparewall_config::Document {
    let mut doc = example("pair.yaml");
    doc.cluster.sync_keys.insert(
        "fw1".into(),
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=".into(),
    );
    doc.cluster.sync_keys.insert(
        "fw2".into(),
        "ZmVkY2JhWllYV1ZVVFNSUVBPTk1MS0pJSEdGRURDQkE=".into(),
    );
    doc
}

fn kea_ha(conf: &serde_json::Value) -> bool {
    conf["Dhcp4"]["hooks-libraries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|h| h["library"].as_str().unwrap().ends_with("libdhcp_ha.so"))
}

#[test]
fn kea_waits_for_the_pair() {
    // Unpaired (the example has no sync keys): no tunnel, so no HA, whose
    // listener binds the tunnel address; and nothing offered, so that two
    // unpaired nodes do not both hand out the same pool.
    let conf = kea_conf(&example("pair.yaml"));
    assert!(!kea_ha(&conf));
    assert_eq!(conf["Dhcp4"]["authoritative"], false);
    for s in conf["Dhcp4"]["subnet4"].as_array().unwrap() {
        assert!(s["pools"].as_array().unwrap().is_empty(), "{s}");
    }
    // Only the peer's key (the node's own is missing): still unpaired.
    let mut doc = paired();
    doc.cluster.sync_keys.remove("fw1");
    let conf = kea_conf(&doc);
    assert!(!kea_ha(&conf));
    assert_eq!(conf["Dhcp4"]["authoritative"], false);
    // HA off: the operator's choice, served without waiting.
    let mut doc = example("pair.yaml");
    doc.dhcp.as_mut().unwrap().ha = Some(sparewall_config::model::DhcpHa::Off);
    let conf = kea_conf(&doc);
    assert!(!kea_ha(&conf));
    assert_eq!(conf["Dhcp4"]["authoritative"], true);
    // Paired: HA over the tunnel, and the pools offered.
    let conf = kea_conf(&paired());
    assert!(kea_ha(&conf));
    assert_eq!(conf["Dhcp4"]["authoritative"], true);
    assert!(
        conf["Dhcp4"]["subnet4"]
            .as_array()
            .unwrap()
            .iter()
            .all(|s| !s["pools"].as_array().unwrap().is_empty())
    );
}

#[test]
fn pair_with_sync_keys_renders_tunnel() {
    let doc = paired();
    let r = render(&doc, "fw1").unwrap();
    let nd = &r.files["network/40-sparewall-swsync.netdev"];
    assert!(
        nd.contains("PublicKey=ZmVkY2JhWllYV1ZVVFNSUVBPTk1MS0pJSEdGRURDQkE="),
        "{nd}"
    );
    assert!(nd.contains("Endpoint=10.255.0.2:51871"), "{nd}");
    assert!(nd.contains("AllowedIPs=169.254.77.2/32"), "{nd}");
    let nn = &r.files["network/40-sparewall-swsync.network"];
    assert!(nn.contains("Address=169.254.77.1/30"), "{nn}");
    insta::assert_snapshot!(
        "paired_fw1__conntrackd",
        r.files["conntrackd/conntrackd.conf"]
    );
    assert!(r.meta.services.contains_key("conntrack-sync"));
    assert_nft_ok(&r);
}

/// Rosenpass on the sync tunnel (#497): its configuration, its unit, the
/// preshared key networkd reads, and its port from the peer only; none of
/// it unpaired, or with `cluster.sync_post_quantum: false`.
#[test]
fn paired_sync_tunnel_gets_rosenpass() {
    let r = render(&paired(), "fw1").unwrap();
    insta::assert_snapshot!("paired_fw1__rosenpass", r.files["rosenpass/config.toml"]);
    let svc = &r.meta.services["sync-pq"];
    assert_eq!(svc.unit, "sparewall-rosenpass.service");
    assert!(svc.management && !svc.reload);
    let nd = &r.files["network/40-sparewall-swsync.netdev"];
    assert!(
        nd.contains("PresharedKeyFile=/run/systemd/network/sparewall-sync.psk"),
        "{nd}"
    );
    let nft = &r.files["nftables/sparewall.nft"];
    assert!(
        nft.contains(
            r#"iifname "sync" ip saddr 10.255.0.2 udp dport 51872 accept comment "infra:sync-pq""#
        ),
        "{nft}"
    );
    assert_nft_ok(&r);
    // The other node's mirrors it.
    let r2 = render(&paired(), "fw2").unwrap();
    let c2 = &r2.files["rosenpass/config.toml"];
    assert!(c2.contains(r#"listen = ["10.255.0.2:51872"]"#), "{c2}");
    assert!(c2.contains(r#"endpoint = "10.255.0.1:51872""#), "{c2}");
    // A port of its own follows the tunnel's.
    let mut doc = paired();
    doc.cluster.sync_port = Some(40000);
    let r = render(&doc, "fw1").unwrap();
    assert!(r.files["rosenpass/config.toml"].contains(":40001"));
    // Off, and unpaired: nothing.
    let mut off = paired();
    off.cluster.sync_post_quantum = Some(false);
    for (what, doc) in [("off", off), ("unpaired", example("pair.yaml"))] {
        let r = render(&doc, "fw1").unwrap();
        assert!(!r.files.contains_key("rosenpass/config.toml"), "{what}");
        assert!(!r.meta.services.contains_key("sync-pq"), "{what}");
        assert!(
            !r.files["nftables/sparewall.nft"].contains("infra:sync-pq"),
            "{what}"
        );
        if let Some(nd) = r.files.get("network/40-sparewall-swsync.netdev") {
            assert!(!nd.contains("PresharedKeyFile"), "{what}: {nd}");
        }
    }
    // Standalone: nothing.
    let r = render(&example("standalone.yaml"), "fw1").unwrap();
    assert!(!r.files.keys().any(|k| k.starts_with("rosenpass/")));
}

#[test]
fn bootstrap_untagged_and_tagged() {
    let mut id = Identity {
        node: "fw1".into(),
        ssh_keys: vec!["ssh-ed25519 AAAA test".into()],
        password_hash: None,
        management: BootstrapPort {
            nic: "52:54:00:aa:00:01".into(),
            vlan: None,
            address: None,
            gateway: None,
            dns: vec![],
        },
    };
    let r = render_bootstrap(&id);
    snapshot("bootstrap_dhcp", &r);
    assert_nft_ok(&r);
    id.management.vlan = Some(99);
    id.management.address = Some(sparewall_config::model::Cidr(
        "10.0.99.2/24".parse().unwrap(),
    ));
    id.management.gateway = Some("10.0.99.1".parse().unwrap());
    let r = render_bootstrap(&id);
    snapshot("bootstrap_vlan_static", &r);
    assert_nft_ok(&r);
}

#[test]
fn changed_subsystems() {
    let doc = example("standalone.yaml");
    let a = render(&doc, "fw1").unwrap();
    let mut doc2 = doc.clone();
    doc2.policy.get_mut("wan->self").unwrap().action = sparewall_config::model::Action::Reject;
    let b = render(&doc2, "fw1").unwrap();
    assert_eq!(a.changed(&b), vec![Subsystem::Nft]);
    let mut doc3 = doc.clone();
    doc3.networks.get_mut("users").unwrap().mtu = Some(1400);
    let c = render(&doc3, "fw1").unwrap();
    assert_eq!(a.changed(&c), vec![Subsystem::Networkd]);
}

#[test]
fn web_runs_only_when_enabled() {
    let mut doc = example("standalone.yaml");
    let off = render(&doc, "fw1").unwrap();
    assert!(!off.meta.services.contains_key("web"));
    doc.management.web = true;
    let on = render(&doc, "fw1").unwrap();
    assert_eq!(on.meta.services["web"].unit, sparewall_render::web::UNIT);
    // No files of its own, and no new rules: HTTPS is already open where
    // the health endpoints are.
    assert_eq!(off.files, on.files);
}

#[test]
fn unknown_node_is_rejected() {
    let doc = example("standalone.yaml");
    assert!(render(&doc, "fw9").is_err());
}

#[test]
fn single_gateway_pair_has_no_sync_group() {
    let mut doc = example("pair.yaml");
    let wan = doc.networks.get_mut("wan").unwrap();
    wan.vip = None;
    wan.vrid = None;
    let r = render(&doc, "fw1").unwrap();
    let ka = &r.files["keepalived/keepalived.conf"];
    assert!(!ka.contains("vrrp_sync_group"), "{ka}");
    assert!(ka.contains("vrrp_instance VI_users"), "{ka}");
}

/// Issue #6: links that carry only replication are kept apart from the
/// ones carrying traffic, so their loss degrades health instead of
/// failing it.
#[test]
fn replication_links_are_separate() {
    // Sync as a VLAN on the shared uplink: the uplink carries traffic.
    let r = render(&example("pair.yaml"), "fw1").unwrap();
    assert_eq!(r.meta.replication_links, ["sync"]);
    assert!(r.meta.required_links.contains(&"uplink".to_string()));
    assert!(!r.meta.required_links.contains(&"sync".to_string()));

    // Sync on a dedicated port, tagged or untagged: the port too is
    // replication-only.
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/pair.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    for vlan in [Some(4000), None] {
        let mut v = sparewall_config::parse_value(&text, Format::Yaml).unwrap();
        v["ports"]["fw1"]["syncp"] = serde_json::json!({"nic": "52:54:00:aa:00:09"});
        v["ports"]["fw2"]["syncp"] = serde_json::json!({"nic": "9c:6b:00:00:00:09"});
        v["networks"]["sync"]["port"] = serde_json::json!("syncp");
        v["networks"]["sync"]["vlan"] = serde_json::to_value(vlan).unwrap();
        let doc = sparewall_config::from_value(v).unwrap();
        let errs = validate::errors(&validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        let r = render(&doc, "fw1").unwrap();
        let want: &[&str] = if vlan.is_some() {
            &["sync", "syncp"]
        } else {
            &["syncp"]
        };
        assert_eq!(r.meta.replication_links, want, "vlan {vlan:?}");
        for l in want {
            assert!(!r.meta.required_links.contains(&l.to_string()), "{l}");
        }
        assert!(r.meta.required_links.contains(&"uplink".to_string()));
    }
}

#[test]
fn vpn_peer_preshared_key() {
    let mut doc = example("pair.yaml");
    let peer = doc
        .vpn
        .get_mut("roadwarrior")
        .unwrap()
        .peers
        .get_mut("alice-laptop")
        .unwrap();
    peer.preshared_key = Some("secret:psk-alice".into());
    let r = render(&doc, "fw1").unwrap();
    let netdev = &r.files[&format!(
        "{}/50-sparewall-roadwarrior.netdev",
        Subsystem::Networkd.dir()
    )];
    let line = format!(
        "PresharedKeyFile={}/{}",
        sparewall_render::KEY_DIR,
        sparewall_render::vpn_psk_file("roadwarrior", "alice-laptop")
    );
    assert!(netdev.contains(&line), "{netdev}");
    // Never the key itself, nor the secret's name.
    assert!(!netdev.contains("psk-alice\n"), "{netdev}");
}

/// A site-to-site peer (#148): its keepalive, and routes through the
/// tunnel for its networks; a road warrior gets neither.
#[test]
fn vpn_site_to_site_peer() {
    use sparewall_config::model::{Cidr, VpnPeer};
    let mut doc = example("pair.yaml");
    doc.vpn.get_mut("roadwarrior").unwrap().peers.insert(
        "office-b".into(),
        VpnPeer {
            public_key: "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=".into(),
            addresses: vec![
                Cidr("10.99.0.20/32".parse().unwrap()),
                Cidr("192.168.20.0/24".parse().unwrap()),
            ],
            endpoint: Some("office-b.example.net:51821".into()),
            keepalive: Some(25),
            preshared_key: None,
        },
    );
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw2").unwrap();
    let netdev = &r.files[&format!(
        "{}/50-sparewall-roadwarrior.netdev",
        Subsystem::Networkd.dir()
    )];
    let peers: Vec<&str> = netdev.split("[WireGuardPeer]").skip(1).collect();
    let site = peers
        .iter()
        .find(|p| p.contains("Endpoint=office-b.example.net:51821"))
        .expect("the site's peer");
    assert!(
        site.contains("AllowedIPs=10.99.0.20/32,192.168.20.0/24"),
        "{site}"
    );
    assert!(site.contains("PersistentKeepalive=25"), "{site}");
    assert!(site.contains("RouteTable=main"), "{site}");
    // In a pair, WireGuard's packets route from the gateway address,
    // through a table only the master's keepalived fills.
    assert!(netdev.contains("FirewallMark=21335"), "{netdev}");
    let network = &r.files[&format!(
        "{}/50-sparewall-roadwarrior.network",
        Subsystem::Networkd.dir()
    )];
    assert!(
        network.contains("[RoutingPolicyRule]\nFirewallMark=21335\nTable=5357\n"),
        "{network}"
    );
    let ka = r
        .files
        .iter()
        .find(|(p, _)| p.ends_with("keepalived.conf"))
        .unwrap()
        .1;
    assert!(
        ka.contains("0.0.0.0/0 via 203.0.113.6 dev swwan src 203.0.113.1 table 5357 onlink"),
        "{ka}"
    );
    assert!(
        ka.contains("203.0.113.0/29 dev swwan src 203.0.113.1 table 5357"),
        "{ka}"
    );
    let alice = peers.iter().find(|p| !p.contains("Endpoint=")).unwrap();
    assert!(
        !alice.contains("RouteTable") && !alice.contains("PersistentKeepalive"),
        "{alice}"
    );
}

#[test]
fn vpn_extra_ports_standalone_redirect() {
    let mut doc = example("standalone.yaml");
    doc.vpn.insert(
        "roadwarrior".into(),
        serde_json::from_value(serde_json::json!({
            "listen_port": 51820,
            "extra_ports": [53],
            "endpoint": "vpn.example.org",
            "addresses": ["10.99.0.1/24"],
            "zone": "users",
        }))
        .unwrap(),
    );
    let r = render(&doc, "fw1").unwrap();
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    assert!(
        nft.contains(
            "iifname \"wan\" fib daddr type local udp dport 53 counter redirect to :51820 comment \"vpn-roadwarrior:extra-ports\""
        ),
        "{nft}"
    );
    assert_nft_ok(&r);
}

#[test]
fn extra_vips_standalone_are_static_addresses() {
    let mut doc = example("standalone.yaml");
    let users = doc.networks.get_mut("users").unwrap();
    users.extra_vips = vec![serde_json::from_value(serde_json::json!("192.0.2.5/24")).unwrap()];
    let r = render(&doc, "fw1").unwrap();
    let (_, network) = r
        .files
        .iter()
        .find(|(p, c)| p.ends_with(".network") && c.contains("Address=192.0.2.1/24"))
        .expect("the users .network file");
    assert!(network.contains("Address=192.0.2.5/24"), "{network}");
}

#[test]
fn pair_wan_with_public_node_addresses_routes_on_both() {
    // The pair example's WAN with public node addresses: each node has
    // its own default route, and keepalived moves none.
    let mut doc = example("pair.yaml");
    let wan = doc.networks.get_mut("wan").unwrap();
    wan.addresses = serde_json::from_value(
        serde_json::json!({"fw1": "203.0.113.2/29", "fw2": "203.0.113.3/29"}),
    )
    .unwrap();
    let r = render(&doc, "fw1").unwrap();
    let ka = &r.files[&format!(
        "{}/{}",
        Subsystem::Keepalived.dir(),
        sparewall_render::keepalived::CONF
    )];
    assert!(!ka.contains("virtual_routes"), "{ka}");
    let network = &r.files[&format!("{}/30-sparewall-wan.network", Subsystem::Networkd.dir())];
    assert!(
        network.contains("[Route]\nGateway=203.0.113.6\nMetric=100\n"),
        "{network}"
    );
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    assert!(!nft.contains("infra:wan-egress"), "{nft}");
    assert!(!nft.contains("infra:peer-egress"), "{nft}");
    assert_nft_ok(&r);
}

#[test]
fn pair_wan_static_block_without_the_virtual_mac() {
    // `vmac: false` (#194): the gateway addresses and the public route go
    // on the WAN's own link, on the nodes' own MACs, as before #176.
    let mut doc = example("pair.yaml");
    doc.networks.get_mut("wan").unwrap().vmac = false;
    let r = render(&doc, "fw1").unwrap();
    assert!(
        !r.files.keys().any(|p| p.contains("swwan")),
        "{:?}",
        r.files.keys()
    );
    let base = &r.files[&format!("{}/30-sparewall-wan.network", Subsystem::Networkd.dir())];
    assert!(!base.contains("MACVLAN"), "{base}");
    let ka = &r.files[&format!(
        "{}/{}",
        Subsystem::Keepalived.dir(),
        sparewall_render::keepalived::CONF
    )];
    assert!(!ka.contains("swwan"), "{ka}");
    assert!(ka.contains("        203.0.113.1/29 dev wan\n"), "{ka}");
    assert!(ka.contains("        203.0.113.5/29 dev wan\n"), "{ka}");
    assert!(
        ka.contains("0.0.0.0/0 via 203.0.113.6 dev wan metric 100 onlink"),
        "{ka}"
    );
    let sysctl = &r.files[&format!("{}/90-sparewall.conf", Subsystem::Sysctl.dir())];
    assert!(!sysctl.contains("swwan"), "{sysctl}");
    assert!(
        sysctl.contains("net.ipv4.conf.wan.arp_ignore = 1\n"),
        "{sysctl}"
    );
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    assert!(!nft.contains("swwan"), "{nft}");
    for want in [
        "iifname \"wan\" oifname \"wan\" ip saddr 10.0.10.3 counter accept comment \"infra:peer-egress\"",
        "oifname \"wan\" ip saddr 10.0.10.0/24 ip daddr != 10.0.10.0/24 rt ip nexthop != 10.0.10.3 counter snat ip to 203.0.113.1 comment \"infra:wan-egress\"",
    ] {
        assert!(nft.contains(want), "{want}\n{nft}");
    }
    assert_nft_ok(&r);

    // The default keeps the virtual MAC.
    doc.networks.get_mut("wan").unwrap().vmac = true;
    let r = render(&doc, "fw1").unwrap();
    let ka = &r.files[&format!(
        "{}/{}",
        Subsystem::Keepalived.dir(),
        sparewall_render::keepalived::CONF
    )];
    assert!(ka.contains("        203.0.113.1/29 dev swwan\n"), "{ka}");
}

fn kea_conf(doc: &sparewall_config::Document) -> serde_json::Value {
    let r = render(doc, "fw1").unwrap();
    let text = &r.files[&format!("{}/kea-dhcp4.conf", Subsystem::Dhcp.dir())];
    serde_json::from_str(text).unwrap()
}

fn ping_hook(conf: &serde_json::Value) -> Option<serde_json::Value> {
    conf["Dhcp4"]["hooks-libraries"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| {
            h["library"]
                .as_str()
                .unwrap()
                .ends_with("libdhcp_ping_check.so")
        })
        .cloned()
}

fn subnet_ping(conf: &serde_json::Value, subnet: &str) -> Option<bool> {
    conf["Dhcp4"]["subnet4"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["subnet"] == subnet)
        .unwrap()["user-context"]["ping-check"]["enable-ping-check"]
        .as_bool()
}

#[test]
fn ping_check_default_and_overrides() {
    // On by default; the example turns it off for guests only.
    let mut doc = example("standalone.yaml");
    let conf = kea_conf(&doc);
    assert_eq!(
        ping_hook(&conf).unwrap()["parameters"]["enable-ping-check"],
        true
    );
    assert_eq!(subnet_ping(&conf, "192.0.2.0/24"), None);
    assert_eq!(subnet_ping(&conf, "198.51.100.0/24"), Some(false));

    // Off by default, on for one network: loaded, enabled there only.
    let dhcp = doc.dhcp.as_mut().unwrap();
    dhcp.ping_check = Some(false);
    dhcp.networks.get_mut("users").unwrap().ping_check = Some(true);
    dhcp.networks.get_mut("guests").unwrap().ping_check = None;
    let conf = kea_conf(&doc);
    assert_eq!(
        ping_hook(&conf).unwrap()["parameters"]["enable-ping-check"],
        false
    );
    assert_eq!(subnet_ping(&conf, "192.0.2.0/24"), Some(true));
    assert_eq!(subnet_ping(&conf, "198.51.100.0/24"), None);

    // Off everywhere: not loaded at all (Kea cannot start without its
    // ICMP socket, so nothing should depend on it).
    doc.dhcp
        .as_mut()
        .unwrap()
        .networks
        .get_mut("users")
        .unwrap()
        .ping_check = None;
    assert!(ping_hook(&kea_conf(&doc)).is_none());
}

#[test]
fn kea_binds_one_address_per_interface() {
    // Standalone, beside the gateway address: the node's own address.
    let mut doc = example("standalone.yaml");
    let users = doc.networks.get_mut("users").unwrap();
    assert!(users.vip.is_some());
    let own = users.addresses["fw1"].0.addr();
    let iface = doc.network_iface("users").unwrap().to_string();
    let bound = |doc: &sparewall_config::Document| {
        kea_conf(doc)["Dhcp4"]["interfaces-config"]["interfaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|i| i.as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert!(
        bound(&doc).contains(&format!("{iface}/{own}")),
        "{:?}",
        bound(&doc)
    );
    assert!(
        bound(&doc).iter().all(|i| i.contains('/')),
        "{:?}",
        bound(&doc)
    );
    // Only the gateway address: that one.
    let users = doc.networks.get_mut("users").unwrap();
    users.addresses.clear();
    let vip = users.vip.as_ref().unwrap().0.addr();
    assert!(
        bound(&doc).contains(&format!("{iface}/{vip}")),
        "{:?}",
        bound(&doc)
    );
}

#[test]
fn hold_claims_no_gateway_address() {
    // A pair: keepalived runs, but every instance also tracks a script
    // that always fails, so all stay in FAULT.
    let mut doc = paired();
    doc.cluster.hold = true;
    let r = render(&doc, "fw1").unwrap();
    let ka = &r.files[&format!(
        "{}/{}",
        Subsystem::Keepalived.dir(),
        sparewall_render::keepalived::CONF
    )];
    assert!(ka.contains("vrrp_script sparewall_held"), "{ka}");
    let instances = ka.matches("vrrp_instance ").count();
    assert!(instances > 0);
    assert_eq!(
        ka.matches("        sparewall_held\n").count(),
        instances,
        "{ka}"
    );
    // Kea knows the subnets (HA runs) but offers nothing, and does not
    // NAK the clients of the server it sits beside.
    let kea: serde_json::Value =
        serde_json::from_str(&r.files[&format!("{}/kea-dhcp4.conf", Subsystem::Dhcp.dir())])
            .unwrap();
    assert_eq!(kea["Dhcp4"]["authoritative"], false);
    assert!(kea_ha(&kea));
    // On a WAN with private node addresses, no route via the peer: with
    // no master it would bounce between the two.
    let wan = &r.files[&format!("{}/30-sparewall-wan.network", Subsystem::Networkd.dir())];
    assert!(!wan.contains("[Route]"), "{wan}");
    for s in kea["Dhcp4"]["subnet4"].as_array().unwrap() {
        assert!(s["pools"].as_array().unwrap().is_empty(), "{s}");
        assert!(s["reservations"].as_array().unwrap().is_empty(), "{s}");
    }

    // Standalone: neither the gateway address nor an extra one is
    // installed.
    let mut doc = example("standalone.yaml");
    let users = doc.networks.get_mut("users").unwrap();
    users.extra_vips = vec![serde_json::from_value(serde_json::json!("192.0.2.5/24")).unwrap()];
    let installed = |doc: &sparewall_config::Document, a: &str| {
        render(doc, "fw1")
            .unwrap()
            .files
            .values()
            .any(|c| c.contains(&format!("Address={a}")))
    };
    assert!(installed(&doc, "192.0.2.1/24"));
    assert!(installed(&doc, "192.0.2.5/24"));
    doc.cluster.hold = true;
    assert!(!installed(&doc, "192.0.2.1/24"));
    assert!(!installed(&doc, "192.0.2.5/24"));
}

#[test]
fn pair_wan_one_lease_on_the_master() {
    // The pair example's WAN with one DHCP lease for the pair (#54).
    let mut doc = example("pair.yaml");
    let wan = doc.networks.get_mut("wan").unwrap();
    wan.dhcp_client = true;
    wan.vip = None;
    wan.extra_vips.clear();
    wan.gateway = None;
    doc.objects.insert(
        "wan_address".into(),
        serde_json::from_value(serde_json::json!({"type": "ipv4", "dynamic": {"network": "wan"}}))
            .unwrap(),
    );
    let r = render(&doc, "fw1").unwrap();
    let file = |name: &str| r.files[&format!("{}/{name}", Subsystem::Networkd.dir())].clone();
    // The WAN itself: the private address, the macvlan, the route via the
    // peer, and no DHCP client.
    let base = file("30-sparewall-wan.network");
    assert!(base.contains("Address=10.0.10.2/24\n"), "{base}");
    assert!(base.contains("MACVLAN=swwan\n"), "{base}");
    assert!(
        base.contains("[Route]\nGateway=10.0.10.3\nMetric=200\n"),
        "{base}"
    );
    assert!(!base.contains("DHCP"), "{base}");
    // No gateway address now, but switching to the lease must not strip
    // the old one from under keepalived on the master (#78).
    assert!(base.contains("KeepConfiguration=yes\n"), "{base}");
    // The lease link: the VRRP virtual MAC, down until the coordinator
    // brings it up on the master, one client ID, the lease kept.
    let nd = file("40-sparewall-swwan.netdev");
    assert!(nd.contains("Kind=macvlan\n"), "{nd}");
    assert!(nd.contains("MACAddress=00:00:5e:00:01:0a\n"), "{nd}");
    let nn = file("40-sparewall-swwan.network");
    for line in [
        "ActivationPolicy=manual\n",
        "DHCP=ipv4\n",
        "ClientIdentifier=mac\n",
        "SendRelease=no\n",
        "RouteMetric=100\n",
        "NFTSet=address:inet:sparewall:wan_address\n",
    ] {
        assert!(nn.contains(line), "{line}: {nn}");
    }
    // No keepalived instance, route or address for the WAN.
    let ka = &r.files[&format!(
        "{}/{}",
        Subsystem::Keepalived.dir(),
        sparewall_render::keepalived::CONF
    )];
    assert!(!ka.contains("VI_wan"), "{ka}");
    // The lease link is down on the backup by design: tracking it would
    // hold the backup in FAULT, and it could never become the master.
    assert!(!ka.contains("swwan"), "{ka}");
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    for line in [
        "iifname \"swwan\" udp sport 67 udp dport 68 accept comment \"infra:dhcp-client\"",
        "iifname \"wan\" oifname \"swwan\" ip saddr 10.0.10.3 counter accept comment \"infra:peer-egress\"",
        "oifname \"swwan\" ip saddr 10.0.10.0/24 counter masquerade comment \"infra:wan-egress\"",
        "iifname \"users\" oifname { \"swwan\", \"wan\" } counter masquerade comment \"nat:users->wan\"",
        "iifname \"swwan\" fib daddr type local udp dport { 53, 443 } counter redirect to :51820 comment \"vpn-roadwarrior:extra-ports\"",
        // The listen port itself, on the leased address.
        "iifname { \"swwan\", \"wan\" } udp dport 51820 accept comment \"service:vpn-roadwarrior\"",
    ] {
        assert!(nft.contains(line), "{line}\n{nft}");
    }
    assert_eq!(
        r.meta.set_links.get("wan_address").map(String::as_str),
        Some("swwan")
    );
    assert_nft_ok(&r);
    // Held, there is no master: no route via the peer either.
    doc.cluster.hold = true;
    let r = render(&doc, "fw1").unwrap();
    let base = &r.files[&format!("{}/30-sparewall-wan.network", Subsystem::Networkd.dir())];
    assert!(!base.contains("[Route]"), "{base}");
}

#[test]
fn forward_destination_refused_from_other_zones() {
    // #102: a zone the forward does not apply from (mgmt here) reaching
    // the forward's outside address and port must not get the node's own
    // service there: refused in input, before any zone's ->self rules.
    let doc = example("standalone.yaml");
    let r = render(&doc, "fw1").unwrap();
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    let input = &nft[nft.find("chain input").unwrap()..];
    let reject = input
        .find("ip daddr @wan_address tcp dport @web counter reject with tcp reset comment \"forward:web-server:not-here\"")
        .unwrap_or_else(|| panic!("{input}"));
    let dispatch = input.find("iifname vmap").unwrap();
    assert!(reject < dispatch, "{input}");
    assert_nft_ok(&r);
}

#[test]
fn failback_is_on_request_unless_a_preempt_delay_is_set() {
    use sparewall_render::keepalived::{preferred, priority};
    let ka = |doc: &sparewall_config::Document| {
        render(doc, "fw1").unwrap().files["keepalived/keepalived.conf"].clone()
    };
    // Default: never preempt; every instance tracks the failover yield.
    let mut doc = paired();
    let conf = ka(&doc);
    let instances = conf.matches("vrrp_instance ").count();
    assert!(instances > 0);
    assert_eq!(conf.matches("    nopreempt\n").count(), instances, "{conf}");
    assert!(!conf.contains("preempt_delay"), "{conf}");
    assert!(conf.contains("vrrp_script sparewall_yield"), "{conf}");
    assert_eq!(
        conf.matches("        sparewall_yield\n").count(),
        instances,
        "{conf}"
    );
    // Opted in: preempt after the delay instead.
    doc.cluster
        .vrrp
        .get_or_insert_with(|| serde_json::from_value(serde_json::json!({})).unwrap())
        .preempt_delay_s = Some(300);
    let conf = ka(&doc);
    assert_eq!(
        conf.matches("    preempt_delay 300\n").count(),
        instances,
        "{conf}"
    );
    assert!(!conf.contains("nopreempt"), "{conf}");
    // The preferred node: the higher priority, the first listed on a tie.
    assert_eq!(preferred(&doc), Some("fw1"));
    let v = doc.cluster.vrrp.as_mut().unwrap();
    v.priority.insert("fw2".into(), 200);
    assert_eq!(priority(&doc, "fw2"), 200);
    assert_eq!(preferred(&doc), Some("fw2"));
}

/// #177: a two-NIC box with no VLANs. The LAN is the management network
/// too: its zone policy applies, management.sources narrows the
/// anti-lockout rule; in a pair it carries the sync tunnel as well, and
/// the isolation rule of a dedicated sync network is left out.
#[test]
fn two_nic_without_vlans() {
    let doc = example("two-nic.yaml");
    let issues = sparewall_config::validate::validate(&doc);
    assert!(
        sparewall_config::validate::errors(&issues).is_empty(),
        "{issues:?}"
    );
    let r = render(&doc, "fw1").unwrap();
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    for want in [
        "iifname \"lan0\" ip saddr 192.168.1.10 tcp dport { 22, 443 } accept comment \"anti-lockout\"",
        "iifname \"lan0\" udp dport 67 accept comment \"service:dhcp\"",
        "iifname . oifname vmap { \"lan0\" . \"wan0\" : jump fwd_lan_wan }",
        "counter drop comment \"default:lan->self\"",
    ] {
        assert!(nft.contains(want), "{want}\n{nft}");
    }
    // The anti-lockout rule comes before the zone's drop.
    assert!(nft.find("anti-lockout").unwrap() < nft.find("jump in_lan").unwrap());
    assert!(
        !r.files.keys().any(|p| p.contains(".netdev")),
        "no VLANs: {:?}",
        r.files.keys()
    );
    assert_nft_ok(&r);

    let pair = example("two-nic-pair.yaml");
    let issues = sparewall_config::validate::validate(&pair);
    assert!(
        sparewall_config::validate::errors(&issues).is_empty(),
        "{issues:?}"
    );
    let mut pair = pair;
    pair.cluster.sync_keys = [
        (
            "fw1".to_string(),
            "4f5a3fNaOVfb56yjOv1jvWdAoGXT6O/4N+ySwjjQhW8=".to_string(),
        ),
        (
            "fw2".to_string(),
            "kJt7Ms2Qy07Mh7z6IFkjWlTZ6x5xlZyMfLy9JQ+Y0Ho=".to_string(),
        ),
    ]
    .into();
    // A device on the LAN, which is the sync network here too: it is still
    // learned there (the two-NIC pair's VM test found it wasn't).
    pair.devices.insert(
        "tablet".into(),
        serde_json::from_value(serde_json::json!({"mac": ["aa:bb:cc:dd:ee:01"]})).unwrap(),
    );
    let r = render(&pair, "fw1").unwrap();
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    assert!(
        nft.contains("iifname \"lan0\" ether saddr vmap { aa:bb:cc:dd:ee:01 : jump dev_tablet }"),
        "the shared sync network learns devices: {nft}"
    );
    assert!(
        nft.contains("iifname \"lan0\" ip saddr 192.168.1.3 udp dport 51871 accept comment \"infra:sync-tunnel\""),
        "{nft}"
    );
    // The tunnel stays isolated; the LAN link itself is not dropped.
    assert!(
        !nft.contains("iifname \"lan0\" drop comment \"infra:sync-isolation\""),
        "{nft}"
    );
    assert!(
        nft.contains("iifname \"swsync\" drop comment \"infra:sync-isolation\""),
        "{nft}"
    );
    let tunnel = &r.files[&format!("{}/40-sparewall-swsync.netdev", Subsystem::Networkd.dir())];
    assert!(tunnel.contains("Endpoint=192.168.1.3:51871"), "{tunnel}");
    assert!(
        r.meta.required_links.contains(&"lan0".to_string()),
        "{:?}",
        r.meta
    );
    assert!(
        !r.meta.replication_links.contains(&"lan0".to_string()),
        "{:?}",
        r.meta
    );
    assert_nft_ok(&r);
}

/// `logging.remote.provider: syslog` (#147): rsyslog reads the journal and
/// forwards it over the chosen protocol; journal-upload no longer runs.
#[test]
fn syslog_forwarding() {
    use sparewall_config::model::{Logging, RemoteLog};
    use sparewall_render::logging::{SYSLOG_CA, SYSLOG_CONF, SYSLOG_UNIT, UPLOAD_CONF};
    let with = |remote: RemoteLog| {
        let mut doc = example("standalone.yaml");
        doc.logging = Some(Logging {
            group: None,
            connections: false,
            remote: Some(remote),
        });
        let errs = validate::errors(&validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        render(&doc, "fw1").unwrap()
    };
    let remote = |protocol: Option<&str>, tls: bool, ca: Option<&str>| RemoteLog {
        provider: Some("syslog".into()),
        destination: "logs.example.org".into(),
        protocol: protocol.map(Into::into),
        tls,
        ca: ca.map(Into::into),
        // RELP over TLS needs one; plain TCP over TLS works without.
        certificate: (protocol == Some("relp")).then(|| "secret:log-client".into()),
    };
    let file = |r: &Rendered, name: &str| {
        r.files
            .iter()
            .find(|(p, _)| p.ends_with(&format!("/{name}")))
            .map(|(_, c)| c.clone())
    };

    let udp = with(remote(None, false, None));
    let conf = file(&udp, SYSLOG_CONF).expect("rsyslog.conf");
    assert!(conf.contains(r#"type="omfwd""#) && conf.contains(r#"protocol="udp""#));
    assert!(conf.contains(r#"port="514""#));
    assert!(!conf.contains("StreamDriver"));
    assert_eq!(udp.meta.services["log-forwarding"].unit, SYSLOG_UNIT);
    assert!(file(&udp, UPLOAD_CONF).is_none());
    assert!(file(&udp, SYSLOG_CA).is_none());

    let tls = with(remote(Some("tcp"), true, None));
    let conf = file(&tls, SYSLOG_CONF).unwrap();
    assert!(conf.contains(r#"port="6514""#));
    assert!(conf.contains(r#"StreamDriverPermittedPeers="logs.example.org""#));
    assert!(conf.contains(r#"StreamDriver.CAFile="/etc/pki/tls/certs/ca-bundle.crt""#));
    assert!(!conf.contains("StreamDriver.CertFile"));

    const PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----";
    let relp = with(remote(Some("relp"), true, Some(PEM)));
    let conf = file(&relp, SYSLOG_CONF).unwrap();
    assert!(conf.contains(r#"tls.caCert="/run/sparewall/logging/syslog-ca.pem""#));
    assert!(conf.contains(r#"tls.myPrivKey="/run/sparewall/secrets/syslog-client.key""#));
    assert_eq!(file(&relp, SYSLOG_CA).unwrap(), format!("{PEM}\n"));
    insta::assert_snapshot!("syslog_relp_tls", conf);
}

/// A local Prometheus (#145): rendered only with `metrics.mode: local`,
/// scraping this node's coordinator over loopback, with the document's
/// retention or the defaults; a management service, reloaded on change
/// and checked with promtool.
#[test]
fn local_metrics() {
    use sparewall_config::model::{Metrics, MetricsMode};
    use sparewall_render::metrics::{CONF, UNIT};
    let with = |m: Option<Metrics>| {
        let mut doc = example("pair.yaml");
        doc.metrics = m;
        let errs = validate::errors(&validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        render(&doc, "fw2").unwrap()
    };
    let conf = |r: &Rendered| r.files.get(&format!("metrics/{CONF}")).cloned();
    let mode = |mode| Metrics {
        mode,
        retention: None,
        retention_size: None,
    };
    for m in [
        None,
        Some(mode(MetricsMode::External)),
        Some(mode(MetricsMode::Off)),
    ] {
        let r = with(m);
        assert!(conf(&r).is_none());
        assert!(!r.meta.services.contains_key("metrics"));
    }
    let r = with(Some(mode(MetricsMode::Local)));
    let c = conf(&r).expect("prometheus.yml");
    assert!(c.contains("      time: 15d\n      size: 1GB\n"), "{c}");
    assert!(c.contains("targets: [\"127.0.0.1:443\"]"), "{c}");
    assert!(c.contains("instance: fw2"), "{c}");
    let s = &r.meta.services["metrics"];
    assert_eq!(s.unit, UNIT);
    assert!(s.management && s.reload);
    assert_eq!(s.check.as_ref().unwrap().command[0], "promtool");
    let r = with(Some(Metrics {
        retention: Some("30d".into()),
        retention_size: Some("512MB".into()),
        ..mode(MetricsMode::Local)
    }));
    insta::assert_snapshot!("local_metrics", conf(&r).unwrap());
}

/// A WireGuard client (#149): its netdev and table, the rules for the
/// routed networks, the kill switch and source, the routed networks'
/// DNS; in a pair, up on the master only.
#[test]
fn vpn_client() {
    use sparewall_config::model::{Cidr, VpnClient, VpnClientPeer, VpnClientRoute, Zone};
    let with = |example_file: &str, kill_switch: bool| {
        let mut doc = example(example_file);
        let routed = if doc.networks.contains_key("users") {
            "users"
        } else {
            "lan"
        };
        doc.zones.insert("egress".into(), Zone { networks: vec![] });
        doc.vpn_clients.insert(
            "egress".into(),
            VpnClient {
                private_key: "secret:provider-key".into(),
                addresses: vec![Cidr("10.64.12.34/32".parse().unwrap())],
                zone: "egress".into(),
                peer: VpnClientPeer {
                    public_key: "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=".into(),
                    endpoint: "nl1.provider.example:51820".into(),
                    keepalive: None,
                    preshared_key: None,
                },
                dns: vec!["10.64.0.1".parse().unwrap()],
                route: VpnClientRoute {
                    networks: vec![routed.into()],
                    kill_switch,
                    destinations: None,
                },
            },
        );
        let errs = validate::errors(&validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        (render(&doc, "fw1").unwrap(), doc)
    };
    let (r, doc) = with("pair.yaml", true);
    let f = |name: &str| r.files[&format!("{}/{name}", Subsystem::Networkd.dir())].clone();
    let netdev = f("50-sparewall-egress.netdev");
    for line in [
        "PrivateKeyFile=/run/systemd/network/sparewall-vpnc-egress.key",
        "AllowedIPs=0.0.0.0/0",
        "Endpoint=nl1.provider.example:51820",
        "PersistentKeepalive=25",
        "RouteTable=5360",
    ] {
        assert!(netdev.contains(line), "{line}: {netdev}");
    }
    let network = f("50-sparewall-egress.network");
    assert!(network.contains("ActivationPolicy=manual"), "{network}");
    let users = doc.network_iface("users").unwrap();
    assert!(
        network.contains(&format!(
            "[RoutingPolicyRule]\nIncomingInterface={users}\nTable=main\nSuppressPrefixLength=0\nPriority=2000\n"
        )),
        "{network}"
    );
    assert!(
        network.contains(&format!(
            "[RoutingPolicyRule]\nIncomingInterface={users}\nTable=5360\nPriority=2001\n"
        )),
        "{network}"
    );
    let nft = r
        .files
        .iter()
        .find(|(p, _)| p.ends_with("sparewall.nft"))
        .unwrap()
        .1;
    assert!(
        nft.contains(&format!(
            "iifname \"{users}\" oifname {{ \"swwan\", \"wan\" }} counter drop comment \"vpn-client-egress:kill-switch\""
        )),
        "{nft}"
    );
    assert!(
        nft.contains(
            "oifname \"egress\" counter snat ip to 10.64.12.34 comment \"vpn-client-egress:source\""
        ),
        "{nft}"
    );
    let kea = r
        .files
        .iter()
        .find(|(p, _)| p.ends_with("kea-dhcp4.conf"))
        .unwrap()
        .1;
    assert!(kea.contains("\"data\": \"10.64.0.1\""), "{kea}");
    // Without the kill switch; and standalone, always up.
    let (r, _) = with("pair.yaml", false);
    assert!(!r.files.values().any(|c| c.contains("kill-switch")));
    let (r, _) = with("standalone.yaml", true);
    let network = &r.files[&format!("{}/50-sparewall-egress.network", Subsystem::Networkd.dir())];
    assert!(!network.contains("ActivationPolicy"), "{network}");
}

/// A WireGuard client on the pair's `users` network, whose DNS is the
/// provider's and whose path is decided by `route`.
fn egress_client(
    doc: &mut sparewall_config::Document,
    route: sparewall_config::model::VpnClientRoute,
) {
    use sparewall_config::model::{Cidr, VpnClient, VpnClientPeer, Zone};
    doc.zones.insert("egress".into(), Zone { networks: vec![] });
    doc.vpn_clients.insert(
        "egress".into(),
        VpnClient {
            private_key: "secret:provider-key".into(),
            addresses: vec![Cidr("10.64.12.34/32".parse().unwrap())],
            zone: "egress".into(),
            peer: VpnClientPeer {
                public_key: "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=".into(),
                endpoint: "nl1.provider.example:51820".into(),
                keepalive: None,
                preshared_key: None,
            },
            dns: vec!["10.64.0.1".parse().unwrap()],
            route,
        },
    );
}

#[test]
fn vpn_client_destinations() {
    use sparewall_config::model::{Match, MatchItem, VpnClientRoute};
    let with = |destinations: Match, kill_switch: bool| {
        let mut doc = example("pair.yaml");
        egress_client(
            &mut doc,
            VpnClientRoute {
                networks: vec!["users".into()],
                kill_switch,
                destinations: Some(destinations),
            },
        );
        let errs = validate::errors(&validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        let r = render(&doc, "fw1").unwrap();
        assert_nft_ok(&r);
        (r, doc)
    };
    // A literal and an @object of the document's, so both shapes of an
    // address match are in the render: an anonymous set cannot hold a
    // named one (#259), so each is a rule of its own.
    let (r, doc) = with(
        Match::List(vec![
            MatchItem::Text("203.0.113.0/24".into()),
            MatchItem::Text("@admin_nets".into()),
        ]),
        true,
    );
    let users = doc.network_iface("users").unwrap();
    let network = &r.files[&format!("{}/50-sparewall-egress.network", Subsystem::Networkd.dir())];
    // The main-table rule is unchanged: traffic to this node's own networks
    // keeps reaching them, destinations or no destinations.
    assert!(
        network.contains(&format!(
            "[RoutingPolicyRule]\nIncomingInterface={users}\nTable=main\nSuppressPrefixLength=0\nPriority=2000\n"
        )),
        "{network}"
    );
    // And the client's table is reached only by marked traffic, the mask
    // keeping a connection's priority and schedule bits out of the compare.
    assert!(
        network.contains(&format!(
            "[RoutingPolicyRule]\nIncomingInterface={users}\nTable=5360\nFirewallMark=0x1/0x1\nPriority=2001\n"
        )),
        "{network}"
    );
    let nft = r
        .files
        .iter()
        .find(|(p, _)| p.ends_with("sparewall.nft"))
        .unwrap()
        .1;
    insta::assert_snapshot!("vpn_client_destinations_mark_chain", mark_lines(nft));
    // The kill switch holds the marked traffic to the tunnel, and says
    // nothing about the rest of these networks' traffic, which is meant to
    // leave by the WAN while the tunnel is down.
    assert!(
        nft.contains(&format!(
            "iifname \"{users}\" meta mark and 0x1 == 0x1 oifname != \"egress\" counter drop comment \"vpn-client-egress:hold\""
        )),
        "{nft}"
    );
    assert!(!nft.contains("vpn-client-egress:kill-switch"), "{nft}");
    // The source translation is the tunnel's alone: marked traffic that
    // could not reach the tunnel is held, never translated out elsewhere.
    assert!(
        nft.contains("oifname \"egress\" counter snat ip to 10.64.12.34"),
        "{nft}"
    );
    // The provider DNS address overlaps this prefix. Keep them in
    // separate matches, and reference resolved sets by name.
    let mut v = sparewall_config::to_value(&doc);
    v["objects"]["cdn"] =
        serde_json::json!({"type":"ipv4", "resolved":{"names":["cdn.example.org"]}});
    v["vpn_clients"]["egress"]["route"]["destinations"] =
        serde_json::json!(["10.64.0.0/16", "@cdn"]);
    let resolved = sparewall_config::from_value(v.clone()).unwrap();
    assert!(validate::errors(&validate(&resolved)).is_empty());
    let rendered = render(&resolved, "fw1").unwrap();
    assert_nft_ok(&rendered);
    let marks = mark_lines(&rendered.files[&format!("nftables/{}", nft::SCRIPT)]);
    for target in ["10.64.0.0/16", "10.64.0.1", "@cdn"] {
        assert!(
            marks.contains(&format!("ip daddr {target} counter")),
            "{marks}"
        );
    }
    v["objects"]["cdn"]["type"] = serde_json::json!("ipv6");
    let six = sparewall_config::from_value(v).unwrap();
    assert!(
        validate::errors(&validate(&six))
            .iter()
            .any(|e| e.contains("route.destinations: IPv4 only"))
    );
    // Without the kill switch nothing holds the marked traffic, which
    // validation warns of, and the rule is the client's table as before.
    let (held, _) = with(Match::Text("203.0.113.7".into()), false);
    let held_nft = held
        .files
        .iter()
        .find(|(p, _)| p.ends_with("sparewall.nft"))
        .unwrap()
        .1;
    assert!(!held_nft.contains("vpn-client-egress:hold"), "{held_nft}");
    // A client without destinations renders none of this: the blanket
    // kill switch and the unmarked rule are what they were.
    let mut doc = example("pair.yaml");
    egress_client(
        &mut doc,
        VpnClientRoute {
            networks: vec!["users".into()],
            kill_switch: true,
            destinations: None,
        },
    );
    let plain = render(&doc, "fw1").unwrap();
    assert!(
        !plain.files.values().any(|c| c.contains("vpn_client_mark")),
        "a client without destinations marks nothing"
    );
    let plain_network =
        &plain.files[&format!("{}/50-sparewall-egress.network", Subsystem::Networkd.dir())];
    assert!(!plain_network.contains("FirewallMark"), "{plain_network}");
}

/// The rules that decide a VPN client's paths: the marking chain and the
/// forward's hold, as one snapshot, so a change to either is reviewed.
fn mark_lines(nft: &str) -> String {
    nft.lines()
        .filter(|l| l.contains("vpn-client-"))
        .map(|l| l.trim_start().to_string())
        .collect::<Vec<_>>()
        .join("\n")
}

/// A two-NIC box whose WAN asks for a prefix by DHCPv6, with a static /64
/// on a second inside network (#212): a document validation keeps in
/// history (activating IPv6 on networks waits for #213 and #214).
fn ipv6_two_nic() -> sparewall_config::Document {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "ports": {"fw1": {"lab0": {"nic": "52:54:00:aa:00:03"}}},
            "networks": {
                "wan": {"ipv6": {"mode": "dhcpv6", "prefix_length": 56}},
                "lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
                "lab": {"port": "lab0", "addresses": {"fw1": "192.168.2.1/24"},
                    "ipv6": {"mode": "static", "prefix": "2001:db8:0:2::/64"}},
            },
            "zones": {"lab": {"networks": ["lab"]}},
            "objects": {
                "nas": {"type": "ipv6", "elements": ["2001:db8:ffff::5"],
                    "suffixes": {"lab": ["::20"], "lan": ["::30"]}},
                "nas4": {"type": "ipv4", "elements": ["192.168.2.20"]},
                "wan6": {"type": "ipv6", "dynamic": {"network": "wan"}},
                "lab6": {"type": "ipv6", "dynamic": {"network": "lab", "source": "prefix"}},
            },
            "policy": {
                "lab->wan": {"action": "accept", "nat": "masquerade"},
                "wan->lab": {"action": "drop", "rules": {
                    "nas-https": {"order": 100, "proto": "tcp", "dport": 443,
                        "dst": ["@nas4", "@nas"], "action": "accept"},
                    "ping6": {"order": 200, "proto": "icmpv6",
                        "icmp_type": ["echo-request"], "action": "accept"},
                    "ping4": {"order": 300, "proto": "icmp",
                        "icmp_type": ["echo-request"], "action": "accept"},
                    "ssh": {"order": 400, "proto": "tcp", "dport": 22, "action": "drop"},
                    "doc6": {"order": 500, "src": ["198.51.100.0/24", "2001:db8:beef::/48"],
                        "dst": "2001:db8:0:2::/64", "action": "reject"},
                }},
            },
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&sparewall_config::validate::validate_history(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    doc
}

/// Hosts by suffix in a delegated prefix (#245): the set holds what the
/// document states, a reload keeps what the coordinator adds, and it adds
/// each suffix in each /64 a rule should reach.
#[test]
fn hosts_by_suffix_follow_a_delegated_prefix() {
    let doc = ipv6_two_nic();
    let r = render(&doc, "fw1").unwrap();
    assert!(
        r.meta.preserved_sets.contains(&"nas".to_string()),
        "{:?}",
        r.meta.preserved_sets
    );
    assert!(
        !r.meta.set_links.contains_key("nas"),
        "networkd does not fill it"
    );
    assert!(!r.meta.preserved_sets.contains(&"nas4".to_string()));
    let in_use = |nets: &[&str]| {
        std::collections::BTreeMap::from([(
            "lan".to_string(),
            nets.iter().map(|n| n.to_string()).collect(),
        )])
    };
    let want = |els: &[&str]| -> std::collections::BTreeSet<String> {
        els.iter().map(|e| e.to_string()).collect()
    };
    let sets = nft::suffix_sets(&doc, &Default::default());
    assert_eq!(
        sets,
        std::collections::BTreeMap::from([(
            "nas".to_string(),
            want(&["2001:db8:ffff::5", "2001:db8:0:2::20"])
        )]),
        "no prefix yet: what the document states"
    );
    let sets = nft::suffix_sets(&doc, &in_use(&["2001:db8:100:1::/64"]));
    assert_eq!(
        sets["nas"],
        want(&["2001:db8:ffff::5", "2001:db8:0:2::20", "2001:db8:100:1::30"])
    );
    // Renumbered, with the old /64 still reached (deprecated, or the
    // peer's at a takeover).
    let sets = nft::suffix_sets(
        &doc,
        &in_use(&["2001:db8:100:1::/64", "2001:db8:200:1::/64"]),
    );
    assert_eq!(
        sets["nas"],
        want(&[
            "2001:db8:ffff::5",
            "2001:db8:0:2::20",
            "2001:db8:100:1::30",
            "2001:db8:200:1::30"
        ])
    );
    // A static prefix's hosts are not the coordinator's to follow.
    let lab =
        std::collections::BTreeMap::from([("lab".to_string(), want(&["2001:db8:300:2::/64"]))]);
    assert_eq!(
        nft::suffix_sets(&doc, &lab)["nas"],
        want(&["2001:db8:ffff::5", "2001:db8:0:2::20"])
    );
}

#[test]
fn resolved_sets_are_empty_and_preserved() {
    let mut v = sparewall_config::to_value(&example("pair.yaml"));
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "objects": {
                "cdn": {"type": "ipv4", "resolved": {"names": ["cdn.example.org"]}},
                "cdn6": {"type": "ipv6", "resolved": {"names": ["cdn.example.org"]}}
            },
            "policy": {"users->wan": {"rules": {
                "cdn": {"order": 100, "dst": ["@cdn", "@cdn6"], "action": "reject"}
            }}}
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    for (name, ty, family) in [("cdn", "ipv4_addr", "ip"), ("cdn6", "ipv6_addr", "ip6")] {
        assert!(script.contains(&format!(
            "\tset {name} {{\n\t\ttype {ty}\n\t\tflags interval\n\t\tauto-merge\n\t}}\n"
        )));
        assert!(script.contains(&format!("{family} daddr @{name} ")));
        assert!(r.meta.preserved_sets.iter().any(|s| s == name));
        assert!(!r.meta.set_links.contains_key(name));
    }
    assert_nft_ok(&r);
}

/// Management over IPv6 (#246): the anti-lockout rule takes each family
/// management.sources names, or both when it names none.
#[test]
fn management_over_ipv6() {
    let anti = |sources: serde_json::Value| -> Vec<String> {
        let mut v = sparewall_config::to_value(&ipv6_two_nic());
        sparewall_config::merge_patch(
            &mut v,
            &serde_json::json!({
                "networks": {"lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}}},
                "objects": {"admin6": {"type": "ipv6", "elements": ["2001:db8:ffff::99"]}},
                "management": {"sources": sources},
            }),
        );
        let doc = sparewall_config::from_value(v).unwrap();
        let errs = validate::errors(&validate::validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        let r = render(&doc, "fw1").unwrap();
        assert_nft_ok(&r);
        r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)]
            .lines()
            .filter(|l| l.contains("\"anti-lockout\""))
            .map(|l| l.trim().to_string())
            .collect()
    };
    let rule = |from: &str| {
        format!("iifname \"lan0\"{from} tcp dport {{ 22, 443 }} accept comment \"anti-lockout\"")
    };
    assert_eq!(
        anti(serde_json::json!(["192.168.1.10", "fe80::10", "fe80::11"])),
        [
            rule(" ip saddr 192.168.1.10"),
            rule(" ip6 saddr { fe80::10, fe80::11 }")
        ]
    );
    assert_eq!(
        anti(serde_json::json!("fe80::10")),
        [rule(" ip6 saddr fe80::10")]
    );
    assert_eq!(
        anti(serde_json::json!(["192.168.1.10", "@admin6"])),
        [rule(" ip saddr 192.168.1.10"), rule(" ip6 saddr @admin6")]
    );
    assert_eq!(anti(serde_json::json!(null)), [rule("")]);

    // IPv6 sources while the management network has no IPv6 match
    // nothing, as validation warns: no line for them, whether some other
    // network has IPv6 (`ipv6-off` drops it first on lan0) or none does
    // (IPv6 is dropped only after this rule).
    let without = |patch: serde_json::Value| -> Vec<String> {
        let text = std::fs::read_to_string(format!(
            "{}/../../examples/two-nic.yaml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
        sparewall_config::merge_patch(&mut v, &patch);
        let doc = sparewall_config::from_value(v).unwrap();
        let errs = validate::errors(&validate::validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        let r = render(&doc, "fw1").unwrap();
        assert_nft_ok(&r);
        r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)]
            .lines()
            .filter(|l| l.contains("\"anti-lockout\""))
            .map(|l| l.trim().to_string())
            .collect()
    };
    let sources = serde_json::json!({"management": {"sources": ["192.168.1.10", "fe80::10"]}});
    assert_eq!(without(sources.clone()), [rule(" ip saddr 192.168.1.10")]);
    let mut wan6 = sources;
    wan6["networks"] = serde_json::json!({"wan": {"ipv6": {"mode": "dhcpv6"}}});
    assert_eq!(without(wan6), [rule(" ip saddr 192.168.1.10")]);
}

#[test]
fn ipv6_firewall() {
    let doc = ipv6_two_nic();
    let r = render(&doc, "fw1").unwrap();
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    insta::assert_snapshot!("ipv6_two_nic_fw1__nft", nft);
    for want in [
        // Objects: static elements, a static prefix's hosts by suffix (a
        // delegated one's the coordinator adds, #245), and dynamic ones.
        "elements = { 2001:db8:ffff::5, 2001:db8:0:2::20 }",
        "elements = { 2001:db8:0:2::/64 }",
        // Neighbour discovery everywhere, router solicitations from the
        // inside, advertisements from the WAN that learns from them.
        "icmpv6 type nd-neighbor-solicit icmpv6 code 0 ip6 hoplimit 255 ip6 saddr != ff00::/8 accept comment \"ipv6-nd\"",
        "icmpv6 type nd-neighbor-advert icmpv6 code 0 ip6 hoplimit 255 ip6 saddr != { ::, ff00::/8 } accept comment \"ipv6-nd\"",
        "iifname { \"lab0\", \"lan0\" } icmpv6 type nd-router-solicit icmpv6 code 0 ip6 hoplimit 255 accept",
        "iifname \"wan0\" icmpv6 type nd-router-advert icmpv6 code 0 ip6 saddr fe80::/10 ip6 hoplimit 255 accept",
        "meta nfproto ipv6 iifname != { \"lo\", \"lab0\", \"lan0\", \"wan0\" } drop comment \"ipv6-off\"",
        "meta nfproto ipv6 iifname != { \"lab0\", \"lan0\", \"wan0\" } drop comment \"ipv6-off\"",
        "meta nfproto ipv6 oifname != { \"lab0\", \"lan0\", \"wan0\" } drop comment \"ipv6-off\"",
        "iifname \"wan0\" udp sport 547 udp dport 546 accept comment \"infra:dhcpv6-client\"",
        "icmpv6 type echo-request limit rate over 50/second burst 100 packets drop comment \"icmpv6-flood\"",
        // Management from the IPv4 sources it names (#246), NAT IPv4's.
        "iifname \"lan0\" ip saddr 192.168.1.10 tcp dport { 22, 443 } accept comment \"anti-lockout\"",
        "iifname \"lab0\" oifname \"wan0\" meta nfproto ipv4 counter masquerade comment \"nat:lab->wan\"",
        // A rule per family its addresses allow.
        "ip daddr @nas4 tcp dport 443 counter accept comment \"rule:wan->lab:nas-https\"",
        "ip6 daddr @nas tcp dport 443 counter accept comment \"rule:wan->lab:nas-https\"",
        "icmpv6 type echo-request counter accept comment \"rule:wan->lab:ping6\"",
        "icmp type echo-request counter accept comment \"rule:wan->lab:ping4\"",
        "tcp dport 22 counter drop comment \"rule:wan->lab:ssh\"",
        "ip6 saddr 2001:db8:beef::/48 ip6 daddr 2001:db8:0:2::/64 counter reject comment \"rule:wan->lab:doc6\"",
    ] {
        assert!(nft.contains(want), "{want}\n{nft}");
    }
    // The IPv4 source of a rule whose destination is IPv6 only is no line
    // of its own; nor does the old blanket drop remain.
    assert!(!nft.contains("198.51.100.0/24"), "{nft}");
    assert!(!nft.contains("meta nfproto ipv6 drop\n"), "{nft}");
    // IPv6 on a link without it is dropped before the state rule, in
    // input and forward, so not even a flow conntrack knows carries on.
    for chain in ["chain input {", "chain forward {"] {
        let body = &nft[nft.find(chain).unwrap()..];
        let body = &body[..body.find("\n\t}").unwrap()];
        let off = body
            .find("ipv6-off")
            .unwrap_or_else(|| panic!("{chain}: no ipv6-off"));
        let state = body.find("ct state vmap").unwrap();
        assert!(
            off < state,
            "{chain}: ipv6-off after the state rule\n{body}"
        );
        // And neighbour discovery and router solicitations and
        // advertisements before both, in input: conntrack makes no
        // connection for them, so the state rule would drop them as
        // invalid (#213).
        if chain == "chain input {" {
            for nd in ["ipv6-nd", "ipv6-router-solicit", "ipv6-router-advert"] {
                assert!(body.find(nd).unwrap() < off, "{nd}\n{body}");
            }
        }
    }
    // The ipv6 dynamic object a lease fills is kept across activations.
    assert!(
        r.meta.preserved_sets.contains(&"wan6".to_string()),
        "{:?}",
        r.meta
    );
    assert_nft_ok(&r);
}

/// A standalone node's WAN with IPv6 (#213), from the two-NIC example.
fn ipv6_wan(ipv6: serde_json::Value) -> Rendered {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "networks": {"wan": {"ipv6": ipv6}},
            "objects": {
                "wan6": {"type": "ipv6", "dynamic": {"network": "wan"}},
                "wan6net": {"type": "ipv6", "dynamic": {"network": "wan", "source": "prefix"}},
            },
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    assert_nft_ok(&r);
    r
}

fn wan_network(r: &Rendered) -> &str {
    let (_, f) = r
        .files
        .iter()
        .find(|(p, _)| p.starts_with("network/") && p.ends_with("-wan0.network"))
        .unwrap_or_else(|| panic!("no WAN .network in {:?}", r.files.keys()));
    f
}

#[test]
fn ipv6_wan_dhcpv6() {
    let r = ipv6_wan(serde_json::json!({"mode": "dhcpv6"}));
    let wan = wan_network(&r);
    insta::assert_snapshot!("ipv6_wan_dhcpv6__wan", wan);
    for want in [
        "IPv6AcceptRA=yes",
        "[IPv6AcceptRA]\nDHCPv6Client=always\nUseDNS=yes\nRouteMetric=100\nNFTSet=address:inet:sparewall:wan6 prefix:inet:sparewall:wan6net\n",
        "[DHCPv6]\nDUIDType=link-layer\nUseDelegatedPrefix=yes\nPrefixDelegationHint=::/56\nUseDNS=yes\nSendHostname=no\nNFTSet=address:inet:sparewall:wan6\n",
    ] {
        assert!(wan.contains(want), "{want:?}\n{wan}");
    }
    assert!(!wan.contains("IPv6AcceptRA=no"), "{wan}");
    // A WAN alone routes nothing: forwarding stays off until an inside
    // network has IPv6 (#214).
    let sysctl = &r.files[&format!("{}/90-sparewall.conf", Subsystem::Sysctl.dir())];
    assert!(
        sysctl.contains("net.ipv6.conf.all.forwarding = 0"),
        "{sysctl}"
    );
    // The sets the DHCPv6 client and the RAs fill are kept.
    for s in ["wan6", "wan6net"] {
        assert!(
            r.meta.preserved_sets.contains(&s.to_string()),
            "{:?}",
            r.meta
        );
    }
    // A /60, asked for.
    let r = ipv6_wan(serde_json::json!({"mode": "dhcpv6", "prefix_length": 60}));
    assert!(wan_network(&r).contains("PrefixDelegationHint=::/60"));
}

#[test]
fn ipv6_wan_ra_and_static() {
    let r = ipv6_wan(serde_json::json!({"mode": "ra"}));
    let wan = wan_network(&r);
    assert!(wan.contains("IPv6AcceptRA=yes"), "{wan}");
    assert!(wan.contains("[IPv6AcceptRA]\nDHCPv6Client=no\n"), "{wan}");
    assert!(!wan.contains("[DHCPv6]"), "{wan}");

    let r = ipv6_wan(
        serde_json::json!({"mode": "static", "prefix": "2001:db8:ffff::/64",
        "addresses": {"fw1": "2001:db8:ffff::2"}, "gateway": "fe80::1"}),
    );
    let wan = wan_network(&r);
    assert!(wan.contains("Address=2001:db8:ffff::2/64"), "{wan}");
    assert!(wan.contains("IPv6AcceptRA=no"), "{wan}");
    assert!(
        wan.contains("[Route]\nGateway=fe80::1\nMetric=100\n"),
        "{wan}"
    );
    // The document states the address and prefix: elements, not a fill.
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    assert!(nft.contains("elements = { 2001:db8:ffff::2 }"), "{nft}");
    assert!(nft.contains("elements = { 2001:db8:ffff::/64 }"), "{nft}");
}

/// Inside networks with IPv6 (#214): the two-NIC example's LAN takes
/// subnet 1 of the WAN's delegated prefix, and a lab a static /64.
fn ipv6_inside() -> Rendered {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "ports": {"fw1": {"lab0": {"nic": "52:54:00:aa:00:03"}}},
            "networks": {
                "wan": {"ipv6": {"mode": "dhcpv6"}},
                "lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
                "lab": {"port": "lab0", "addresses": {"fw1": "192.168.2.1/24"},
                    "ipv6": {"mode": "static", "prefix": "2001:db8:0:2::/64"}},
            },
            "zones": {"lab": {"networks": ["lab"]}},
            "dhcp": {"lab": {"pool": "192.168.2.100-192.168.2.199"}},
            "objects": {
                "lan6": {"type": "ipv6", "dynamic": {"network": "lan", "source": "prefix"}},
                "fw6": {"type": "ipv6", "dynamic": {"network": "lab"}},
                "nas": {"type": "ipv6", "suffixes": {"lab": ["::20"]}},
            },
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    assert_nft_ok(&r);
    r
}

fn network_file<'a>(r: &'a Rendered, link: &str) -> &'a str {
    r.files
        .iter()
        .find(|(p, _)| p.starts_with("network/") && p.ends_with(&format!("-{link}.network")))
        .map(|(_, f)| f.as_str())
        .unwrap_or_else(|| panic!("no {link}.network in {:?}", r.files.keys()))
}

#[test]
fn ipv6_inside_networks() {
    let r = ipv6_inside();
    let lan = network_file(&r, "lan0");
    insta::assert_snapshot!("ipv6_inside__lan", lan);
    for want in [
        "DHCPPrefixDelegation=yes\nIPv6SendRA=yes\n",
        "IPv6AcceptRA=no",
        // The node serves DNS on the LAN: named by its link-local address,
        // which a new prefix does not change; the search domain is DHCP's.
        "[IPv6SendRA]\nEmitDNS=yes\nDNS=_link_local\nEmitDomains=yes\nDomains=home.arpa\n",
        "[DHCPPrefixDelegation]\nUplinkInterface=wan0\nSubnetId=0x1\nAnnounce=yes\nAssign=yes\nToken=static:::1\nNFTSet=prefix:inet:sparewall:lan6\n",
    ] {
        assert!(lan.contains(want), "{want:?}\n{lan}");
    }
    let lab = network_file(&r, "lab0");
    for want in [
        "Address=2001:db8:0:2::1/64",
        "IPv6SendRA=yes",
        "[IPv6SendRA]\nEmitDNS=yes\nDNS=2001:db8:0:2::1\n",
        "[IPv6Prefix]\nPrefix=2001:db8:0:2::/64\n",
    ] {
        assert!(lab.contains(want), "{want:?}\n{lab}");
    }
    assert!(!lab.contains("DHCPPrefixDelegation"), "{lab}");
    // The node routes IPv6 now.
    let sysctl = &r.files[&format!("{}/90-sparewall.conf", Subsystem::Sysctl.dir())];
    assert!(
        sysctl.contains("net.ipv6.conf.all.forwarding = 1"),
        "{sysctl}"
    );
    // Unbound answers over IPv6 on every address (a delegated network's
    // change), to whoever the firewall lets through.
    let unbound = r
        .files
        .iter()
        .find(|(p, _)| p.ends_with("unbound.conf"))
        .map(|(_, f)| f.as_str())
        .unwrap();
    for want in [
        "interface: ::0\n",
        "do-ip6: yes\n",
        "access-control: ::0/0 allow\n",
    ] {
        assert!(unbound.contains(want), "{want:?}\n{unbound}");
    }
    // Objects: the lab's own address and a host by suffix are elements;
    // the LAN's prefix is networkd's to fill.
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    assert!(nft.contains("elements = { 2001:db8:0:2::1 }"), "{nft}");
    assert!(nft.contains("elements = { 2001:db8:0:2::20 }"), "{nft}");
    assert!(
        r.meta.preserved_sets.contains(&"lan6".to_string()),
        "{:?}",
        r.meta
    );
}

/// With only static prefixes, Unbound allows just them, link-local and
/// loopback.
#[test]
fn ipv6_unbound_static_only() {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"networks": {"lan": {"ipv6": {"mode": "static", "prefix": "2001:db8:0:1::/64"}}}}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let r = render(&doc, "fw1").unwrap();
    let unbound = r
        .files
        .iter()
        .find(|(p, _)| p.ends_with("unbound.conf"))
        .map(|(_, f)| f.as_str())
        .unwrap();
    assert!(
        unbound.contains("    access-control: ::0/0 refuse\n    access-control: ::1 allow\n    access-control: fe80::/10 allow\n    access-control: 2001:db8:0:1::/64 allow\n"),
        "{unbound}"
    );
    assert!(!unbound.contains("::0/0 allow"), "{unbound}");
}

/// The router advertisements name the node as the resolver only where
/// DHCPv4 does (#214): not without `dns`, and not where the network's DHCP
/// options name other servers (a directory's, say), so IPv6 never sends
/// clients past them.
#[test]
fn ipv6_ras_name_the_node_only_where_dhcp_does() {
    let lan = |patch: serde_json::Value| {
        let text = std::fs::read_to_string(format!(
            "{}/../../examples/two-nic.yaml",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
        sparewall_config::merge_patch(
            &mut v,
            &serde_json::json!({"networks": {
                "wan": {"ipv6": {"mode": "dhcpv6"}},
                "lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
            }}),
        );
        sparewall_config::merge_patch(&mut v, &patch);
        let doc = sparewall_config::from_value(v).unwrap();
        let r = render(&doc, "fw1").unwrap();
        network_file(&r, "lan0").to_string()
    };
    assert!(lan(serde_json::json!({})).contains("EmitDNS=yes\nDNS=_link_local\n"));
    // No resolver on the node.
    let f = lan(serde_json::json!({"dns": null}));
    assert!(f.contains("[IPv6SendRA]\nEmitDNS=no\n"), "{f}");
    // The node resolves, but DHCP hands the LAN other servers.
    let f = lan(
        serde_json::json!({"dhcp": {"lan": {"options": {"dns": ["192.168.1.5", "192.168.1.6"]}}}}),
    );
    assert!(f.contains("[IPv6SendRA]\nEmitDNS=no\n"), "{f}");
    assert!(!f.contains("DNS=_link_local"), "{f}");
    // ipv6.dns names other servers, whatever DHCP hands out (#230).
    let f = lan(serde_json::json!({"networks": {"lan": {"ipv6": {
        "dns": ["2001:db8:0:5::53", "2001:db8:0:5::54"]}}}}));
    assert!(
        f.contains("EmitDNS=yes\nDNS=2001:db8:0:5::53 2001:db8:0:5::54\n"),
        "{f}"
    );
    // An empty list names none, even where DHCP names the node.
    let f = lan(serde_json::json!({"networks": {"lan": {"ipv6": {"dns": []}}}}));
    assert!(f.contains("[IPv6SendRA]\nEmitDNS=no\n"), "{f}");
}

/// Unbound allows any IPv6 source where a prefix is delegated, so the
/// firewall keeps every interface but the served networks' from its port
/// over IPv6, whatever a policy accepts (#214): here a lab with IPv6 that
/// DNS does not serve, and `lab->self: accept`.
#[test]
fn ipv6_dns_only_from_served_networks() {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "ports": {"fw1": {"lab0": {"nic": "52:54:00:aa:00:03"}}},
            "networks": {
                "wan": {"ipv6": {"mode": "dhcpv6"}},
                "lan": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
                "lab": {"port": "lab0", "addresses": {"fw1": "192.168.2.1/24"},
                    "ipv6": {"mode": "delegated", "subnet_id": 2}},
            },
            "zones": {"lab": {"networks": ["lab"]}},
            "dns": {"networks": ["lan"]},
            "policy": {"lab->self": {"action": "accept"}},
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    assert_nft_ok(&r);
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    let input = &nft[nft.find("chain input {").unwrap()..];
    let input = &input[..input.find("\n\t}").unwrap()];
    let gate = "meta nfproto ipv6 meta l4proto { tcp, udp } th dport 53 iifname != { \"lo\", \"lan0\" } drop comment \"service:dns-served-only\"";
    let at = input
        .find(gate)
        .unwrap_or_else(|| panic!("{gate}\n{input}"));
    // Before the zone policies, which accept everything from the lab,
    // and before the state rule, so not even a flow conntrack knows from
    // before carries on.
    assert!(at < input.find("iifname vmap").unwrap(), "{input}");
    assert!(at < input.find("ct state vmap").unwrap(), "{input}");
    // Without IPv6 on a served network, no such rule.
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"networks": {"wan": {"ipv6": {"mode": "dhcpv6"}}}}),
    );
    let r = render(&sparewall_config::from_value(v).unwrap(), "fw1").unwrap();
    let nft = &r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)];
    assert!(!nft.contains("service:dns-served-only"), "{nft}");
}

/// The pair example with a patch, for IPv6 in a pair (#215).
fn pair_v6(patch: serde_json::Value) -> Rendered {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/pair.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(&mut v, &patch);
    let mut doc = sparewall_config::from_value(v).unwrap();
    doc.cluster.sync_keys = paired().cluster.sync_keys;
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    assert_nft_ok(&r);
    r
}

fn file_in(r: &Rendered, sub: Subsystem, name: &str) -> String {
    r.files
        .get(&format!("{}/{name}", sub.dir()))
        .unwrap_or_else(|| panic!("no {name} in {:?}", r.files.keys()))
        .clone()
}

fn assert_has(text: &str, wants: &[&str]) {
    for w in wants {
        assert!(text.contains(w), "{w:?}\n{text}");
    }
}

#[test]
fn pair_ipv6_leased_wan_and_delegated_network() {
    let r = pair_v6(serde_json::json!({
        "networks": {
            "wan": {"dhcp_client": true, "vip": null, "extra_vips": [], "gateway": null,
                "ipv6": {"mode": "dhcpv6", "prefix_length": 56}},
            "users": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
        },
    }));
    let net = |n: &str| file_in(&r, Subsystem::Networkd, n);
    // The master's DHCPv6 client, on the lease link: one DUID and IAID
    // whichever node asks, and the lease kept for the next master.
    assert_has(
        &net("40-sparewall-swwan.network"),
        &[
            "ActivationPolicy=manual\n",
            "LinkLocalAddressing=ipv6\nIPv6AcceptRA=yes\n",
            "[IPv6AcceptRA]\nDHCPv6Client=always\n",
            "[DHCPv6]\nDUIDType=link-layer\nUseDelegatedPrefix=yes\nPrefixDelegationHint=::/56\n\
             UseDNS=yes\nSendHostname=no\nDUIDRawData=00:01:00:00:5e:00:01:0a\nIAID=10\nSendRelease=no\n",
        ],
    );
    // The network's own link: nothing of IPv6's but the gateway's macvlan.
    let users = net("30-sparewall-users.network");
    assert_has(&users, &["MACVLAN=swgw20\n", "IPv6AcceptRA=no\n"]);
    for not in ["IPv6SendRA", "DHCPPrefixDelegation", "Token"] {
        assert!(!users.contains(not), "{not}\n{users}");
    }
    // The gateway: the IPv6 virtual MAC and fe80::1, up on the master
    // only, routing the /64 with no address of its own in it.
    assert_has(
        &net("40-sparewall-swgw20.netdev"),
        &[
            "Kind=macvlan\n",
            "MACAddress=00:00:5e:00:02:14\n",
            "[MACVLAN]\nMode=bridge\n",
        ],
    );
    let gw = net("40-sparewall-swgw20.network");
    assert_has(
        &gw,
        &[
            "[Match]\nName=swgw20\n",
            "[Link]\nActivationPolicy=manual\nRequiredForOnline=no\n",
            "LinkLocalAddressing=no\nIPv6AcceptRA=no\nIPv6SendRA=yes\nDHCPPrefixDelegation=yes\n",
            "[Address]\nAddress=fe80::1/64\nDuplicateAddressDetection=none\n",
            "EmitDNS=yes\nDNS=fe80::1\n",
            "[DHCPPrefixDelegation]\nUplinkInterface=swwan\nSubnetId=0x1\nAnnounce=yes\nAssign=no\n",
        ],
    );
    assert!(!gw.contains("Token"), "{gw}");
    let sysctl = file_in(&r, Subsystem::Sysctl, sparewall_render::sysctl::FILE);
    assert_has(
        &sysctl,
        &[
            "net.ipv6.conf.all.forwarding = 1\n",
            "net.ipv6.conf.swwan.disable_ipv6 = 0\n",
            "net.ipv4.conf.swgw20.arp_ignore = 8\n",
        ],
    );
    // The lease link runs networkd's own IPv6; it is down on the backup.
    assert!(!sysctl.contains("swwan.forwarding"), "{sysctl}");
    let ct = file_in(
        &r,
        Subsystem::Conntrackd,
        sparewall_render::conntrackd::CONF,
    );
    assert_has(
        &ct,
        &[
            "            IPv6-ICMP\n",
            "IPv6_address ::1\n",
            "IPv6_address fe80::/10\n",
        ],
    );
    let ub = file_in(&r, Subsystem::Dns, sparewall_render::unbound::CONF);
    assert_has(&ub, &["interface: ::0\n", "do-ip6: yes\n"]);
    let ka = file_in(
        &r,
        Subsystem::Keepalived,
        sparewall_render::keepalived::CONF,
    );
    assert!(!ka.contains("swgw") && !ka.contains("swwan"), "{ka}");
    let nft = file_in(&r, Subsystem::Nft, nft::SCRIPT);
    assert_has(
        &nft,
        &[
            "\"swgw20\"",
            "udp sport 547 udp dport 546 accept comment \"infra:dhcpv6-client\"",
        ],
    );
    let rs = nft
        .lines()
        .find(|l| l.contains("ipv6-router-solicit"))
        .unwrap_or_else(|| panic!("{nft}"));
    assert!(rs.contains("\"swgw20\""), "{rs}");
    let dns = nft
        .lines()
        .find(|l| l.contains("service:dns-served-only"))
        .unwrap_or_else(|| panic!("{nft}"));
    assert!(dns.contains("\"swgw20\""), "{dns}");
}

#[test]
fn pair_ipv6_static_block_and_static_network() {
    let r = pair_v6(serde_json::json!({
        "networks": {
            "wan": {"ipv6": {"mode": "static", "prefix": "2001:db8:10::/64",
                "vip": "2001:db8:10::1", "gateway": "2001:db8:10::fffe"}},
            "users": {"ipv6": {"mode": "static", "prefix": "2001:db8:20::/64"}},
        },
    }));
    // keepalived moves the address and route with the IPv4 ones.
    let ka = file_in(
        &r,
        Subsystem::Keepalived,
        sparewall_render::keepalived::CONF,
    );
    assert_has(
        &ka,
        &[
            // The virtual MAC's link-local address too: the kernel
            // solicits a forwarded packet's next hop from one.
            "    virtual_ipaddress_excluded {\n        2001:db8:10::1/64 dev swwan\n        fe80::200:5eff:fe00:10a/64 dev swwan\n    }\n",
            "        ::/0 via 2001:db8:10::fffe dev swwan metric 100\n",
        ],
    );
    // The macvlan is up on both nodes: never a router there, so the
    // backup's joins no group it would report from the virtual MAC.
    let swwan = file_in(&r, Subsystem::Networkd, "40-sparewall-swwan.network");
    assert_has(&swwan, &["LinkLocalAddressing=no\n", "IPv6Forwarding=no\n"]);
    let sysctl = file_in(&r, Subsystem::Sysctl, sparewall_render::sysctl::FILE);
    let at = |k: &str| sysctl.find(k).unwrap_or_else(|| panic!("{k}\n{sysctl}"));
    assert!(
        at("net.ipv6.conf.all.forwarding = 1\n") < at("net.ipv6.conf.swwan.addr_gen_mode = 1\n")
    );
    assert!(
        at("net.ipv6.conf.swwan.addr_gen_mode = 1\n") < at("net.ipv6.conf.swwan.forwarding = 0\n")
    );
    assert!(
        at("net.ipv6.conf.swwan.forwarding = 0\n") < at("net.ipv6.conf.swwan.disable_ipv6 = 0\n")
    );
    // The nodes take no IPv6 address on the WAN.
    let wan = file_in(&r, Subsystem::Networkd, "30-sparewall-wan.network");
    assert!(!wan.contains("2001:db8"), "{wan}");
    // A static network: the prefix advertised and routed from the
    // gateway's link, and named as the resolver there.
    let gw = file_in(&r, Subsystem::Networkd, "40-sparewall-swgw20.network");
    assert_has(
        &gw,
        &[
            "DNS=fe80::1\n",
            "[IPv6Prefix]\nPrefix=2001:db8:20::/64\n",
            "[Route]\nDestination=2001:db8:20::/64\n",
        ],
    );
    assert!(!gw.contains("DHCPPrefixDelegation"), "{gw}");
    let users = file_in(&r, Subsystem::Networkd, "30-sparewall-users.network");
    assert!(!users.contains("2001:db8"), "{users}");
}

#[test]
fn pair_ipv6_objects() {
    // A delegated network's prefix: the coordinator fills it, since
    // networkd fills from the node's address there, which a pair's nodes
    // do not take.
    let r = pair_v6(serde_json::json!({
        "networks": {
            "wan": {"dhcp_client": true, "vip": null, "extra_vips": [], "gateway": null,
                "ipv6": {"mode": "dhcpv6"}},
            "users": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
        },
        "objects": {
            "users6": {"type": "ipv6", "dynamic": {"network": "users", "source": "prefix"}},
        },
    }));
    assert!(r.meta.preserved_sets.contains(&"users6".to_string()));
    assert!(
        !r.meta.set_links.contains_key("users6"),
        "{:?}",
        r.meta.set_links
    );
    let gw = file_in(&r, Subsystem::Networkd, "40-sparewall-swgw20.network");
    assert!(!gw.contains("NFTSet"), "{gw}");
    // A static WAN's address: the vip.
    let r = pair_v6(serde_json::json!({
        "networks": {
            "wan": {"ipv6": {"mode": "static", "prefix": "2001:db8:10::/64",
                "vip": "2001:db8:10::1", "gateway": "2001:db8:10::fffe"}},
        },
        "objects": {"wan6": {"type": "ipv6", "dynamic": {"network": "wan"}}},
    }));
    let nft = file_in(&r, Subsystem::Nft, nft::SCRIPT);
    let wan6 = nft
        .split("set wan6 {")
        .nth(1)
        .and_then(|s| s.split('}').next())
        .unwrap_or_else(|| panic!("{nft}"));
    assert!(wan6.contains("2001:db8:10::1"), "{wan6}");
}

#[test]
fn pair_ipv6_static_address_on_a_leased_wan() {
    // The lease link is down on the backup, where keepalived could not
    // add a route: networkd holds the address on the master's.
    let r = pair_v6(serde_json::json!({
        "networks": {
            "wan": {"dhcp_client": true, "vip": null, "extra_vips": [], "gateway": null,
                "ipv6": {"mode": "static", "prefix": "2001:db8:10::/64",
                    "vip": "2001:db8:10::1", "gateway": "fe80::1"}},
        },
    }));
    let swwan = file_in(&r, Subsystem::Networkd, "40-sparewall-swwan.network");
    assert_has(
        &swwan,
        &[
            "LinkLocalAddressing=no\nIPv6AcceptRA=no\n",
            "[Address]\nAddress=2001:db8:10::1/64\nDuplicateAddressDetection=none\n",
            "[Route]\nGateway=fe80::1\nMetric=100\n",
        ],
    );
    let ka = file_in(
        &r,
        Subsystem::Keepalived,
        sparewall_render::keepalived::CONF,
    );
    assert!(!ka.contains("2001:db8"), "{ka}");
}

/// The file whose link advertises a delegated network's prefix (#232): its
/// own on a single node (here an untagged port's), its IPv6 gateway's in a
/// pair.
#[test]
fn the_file_that_advertises_a_network_s_prefix() {
    let doc = ipv6_two_nic();
    let r = render(&doc, "fw1").unwrap();
    let f = sparewall_render::networkd::ra_network_file(&doc, "lan").unwrap();
    let text = file_in(&r, Subsystem::Networkd, &f);
    assert!(text.contains("[DHCPPrefixDelegation]"), "{f}\n{text}");

    let text = std::fs::read_to_string(format!(
        "{}/../../examples/pair.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"networks": {
            "wan": {"dhcp_client": true, "vip": null, "extra_vips": [], "gateway": null,
                "ipv6": {"mode": "dhcpv6"}},
            "users": {"ipv6": {"mode": "delegated", "subnet_id": 1}},
        }}),
    );
    let mut doc = sparewall_config::from_value(v).unwrap();
    doc.cluster.sync_keys = paired().cluster.sync_keys;
    let r = render(&doc, "fw1").unwrap();
    let f = sparewall_render::networkd::ra_network_file(&doc, "users").unwrap();
    assert_eq!(f, "40-sparewall-swgw20.network");
    let text = file_in(&r, Subsystem::Networkd, &f);
    assert!(text.contains("IPv6SendRA=yes"), "{text}");
}

/// An address list mixing literals and `@objects` of one family (#259):
/// nft can't put a named set inside an anonymous one, so the literals are
/// one match and each object another, a line for each (the cross product
/// for a rule's source and destination), wherever addresses are listed.
#[test]
fn mixed_address_lists_render_a_line_per_match() {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "management": {"sources": ["192.168.1.10", "@admins"]},
            "objects": {
                "admins": {"type": "ipv4", "elements": ["192.168.1.11"]},
                "ops": {"type": "ipv4", "elements": ["192.168.1.12"]},
                "nas": {"type": "ipv4", "elements": ["198.51.100.20"]},
                "partners": {"type": "ipv4", "elements": ["203.0.113.0/24"]},
                "outside": {"type": "ipv4", "elements": ["198.51.100.11"]},
            },
            "policy": {"lan->wan": {"rules": {
                "mixed": {"order": 100, "proto": "tcp", "dport": 22,
                    "src": ["192.168.1.10", "@admins", "192.168.1.13", "@ops"],
                    "dst": ["@nas", "198.51.100.21"], "action": "accept"},
            }}},
            "forwards": {"web": {"proto": "tcp", "dport": 443, "to": "192.168.1.20",
                "src": ["198.51.100.0/24", "@partners"],
                "dst": ["198.51.100.10", "@outside"]}},
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&sparewall_config::validate::validate_history(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    assert_nft_ok(&r);
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    let lines = |comment: &str| -> Vec<&str> {
        script
            .lines()
            .map(str::trim)
            .filter(|l| l.ends_with(&format!("comment \"{comment}\"")))
            .collect()
    };
    let rule = lines("rule:lan->wan:mixed");
    let want: Vec<String> = ["{ 192.168.1.10, 192.168.1.13 }", "@admins", "@ops"]
        .iter()
        .flat_map(|s| {
            ["198.51.100.21", "@nas"].iter().map(move |d| {
                format!("ip saddr {s} ip daddr {d} tcp dport 22 counter accept comment \"rule:lan->wan:mixed\"")
            })
        })
        .collect();
    assert_eq!(rule, want, "{script}");
    let web: Vec<&str> = lines("forward:web")
        .into_iter()
        .filter(|l| l.contains("dnat ip to"))
        .collect();
    let pairs: Vec<String> = ["198.51.100.0/24", "@partners"]
        .iter()
        .flat_map(|s| {
            ["198.51.100.10", "@outside"]
                .iter()
                .map(move |d| format!("ip saddr {s} ip daddr {d} tcp dport 443 "))
        })
        .collect();
    assert_eq!(web.len(), pairs.len(), "{web:#?}");
    for (l, p) in web.iter().zip(&pairs) {
        assert!(l.contains(p.as_str()), "{l} lacks {p}");
    }
    let not_here = lines("forward:web:not-here");
    assert_eq!(
        not_here,
        [
            "ip daddr 198.51.100.10 tcp dport 443 counter reject with tcp reset comment \"forward:web:not-here\"",
            "ip daddr @outside tcp dport 443 counter reject with tcp reset comment \"forward:web:not-here\"",
        ],
        "{script}"
    );
    let lockout = lines("anti-lockout");
    assert_eq!(lockout.len(), 2, "{lockout:#?}");
    assert!(
        lockout[0].contains("ip saddr 192.168.1.10 tcp"),
        "{lockout:#?}"
    );
    assert!(lockout[1].contains("ip saddr @admins tcp"), "{lockout:#?}");
}

/// A document patched with `patch` (a JSON merge patch), which must
/// validate.
fn patched(
    doc: &sparewall_config::Document,
    patch: serde_json::Value,
) -> sparewall_config::Document {
    let mut v = sparewall_config::to_value(doc);
    sparewall_config::merge_patch(&mut v, &patch);
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    doc
}

fn nft_script(doc: &sparewall_config::Document, node: &str) -> String {
    let r = render(doc, node).unwrap();
    assert_nft_ok(&r);
    r.files[&format!("{}/{}", Subsystem::Nft.dir(), nft::SCRIPT)].clone()
}

/// DNS interception (#73): queries to any server go to the firewall's
/// resolver, or to the site's own; DNS over TLS is refused unless kept.
#[test]
fn dns_interception() {
    let doc = patched(
        &example("standalone.yaml"),
        serde_json::json!({"dns": {"intercept": {
            "users": {},
            "guests": {"to": "192.0.2.53", "block_dot": false},
        }}}),
    );
    let s = nft_script(&doc, "fw1");
    for want in [
        // To the firewall's resolver, at the gateway address.
        "iifname \"users\" ip daddr != 192.0.2.1 meta l4proto { tcp, udp } th dport 53 counter dnat ip to 192.0.2.1 comment \"dns-intercept:users\"",
        "iifname \"users\" meta l4proto { tcp, udp } th dport 853 counter reject with icmpx type admin-prohibited comment \"dns-intercept:users:dot\"",
        // To a resolver of the site's own on another network: its own
        // queries pass, and the redirected ones are let through.
        "iifname \"guests\" ip saddr != 192.0.2.53 ip daddr != 192.0.2.53 meta l4proto { tcp, udp } th dport 53 counter dnat ip to 192.0.2.53 comment \"dns-intercept:guests\"",
        "iifname \"guests\" ip daddr 192.0.2.53 meta l4proto { tcp, udp } th dport 53 ct status dnat counter accept comment \"dns-intercept:guests:forward\"",
    ] {
        assert!(s.contains(want), "missing {want}\n{s}");
    }
    assert!(!s.contains("dns-intercept:guests:dot"), "{s}");
    // A query from before the interception, which conntrack carries on
    // untranslated, is refused before the state rule accepts it; so is
    // DNS over TLS from an existing flow.
    for want in [
        "iifname \"users\" meta l4proto { tcp, udp } th dport 53 ct status != dnat counter reject with icmpx type admin-prohibited comment \"dns-intercept:users:bypass\"",
        "iifname \"guests\" ip saddr != 192.0.2.53 ip daddr != 192.0.2.53 meta l4proto { tcp, udp } th dport 53 ct status != dnat counter reject with icmpx type admin-prohibited comment \"dns-intercept:guests:bypass\"",
    ] {
        assert!(s.contains(want), "missing {want}\n{s}");
    }
    let fwd_chain = s.split("chain forward {").nth(1).unwrap();
    let state = fwd_chain.find("ct state vmap").unwrap();
    for c in [
        "dns-intercept:users:bypass",
        "dns-intercept:guests:bypass",
        "dns-intercept:users:dot",
    ] {
        assert!(
            fwd_chain.find(c).unwrap() < state,
            "{c} after the state rule\n{fwd_chain}"
        );
    }
    assert!(!s.contains("dns-intercept:guests:hairpin"), "{s}");
    // The accept comes before the zone policy's dispatch.
    let fwd = s.split("chain forward {").nth(1).unwrap();
    assert!(
        fwd.find("dns-intercept:guests:forward").unwrap()
            < fwd.find("iifname . oifname vmap").unwrap(),
        "{fwd}"
    );

    // A resolver on the intercepted network itself answers through the
    // firewall.
    let doc = patched(
        &example("standalone.yaml"),
        serde_json::json!({"dns": {"intercept": {"users": {"to": "192.0.2.53"}}}}),
    );
    let s = nft_script(&doc, "fw1");
    let want = "iifname \"users\" oifname \"users\" ip daddr 192.0.2.53 meta l4proto { tcp, udp } th dport 53 ct status dnat counter snat ip to 192.0.2.1 comment \"dns-intercept:users:hairpin\"";
    assert!(s.contains(want), "missing {want}\n{s}");
    let dot = "iifname \"users\" meta nfproto ipv4 ip saddr != 192.0.2.53 meta l4proto { tcp, udp } th dport 853";
    assert!(s.contains(dot), "missing {dot}\n{s}");

    // In a pair, the gateway address, which moves with the gateway.
    let doc = patched(
        &example("pair.yaml"),
        serde_json::json!({"dns": {"intercept": {"users": {}}}}),
    );
    for node in ["fw1", "fw2"] {
        let s = nft_script(&doc, node);
        assert!(
            s.contains("counter dnat ip to 192.0.2.1 comment \"dns-intercept:users\""),
            "{s}"
        );
    }
}

/// Over IPv6 the firewall's resolver gets the queries too; a resolver of
/// the site's own has only an IPv4 address, so they are refused.
#[test]
fn dns_interception_over_ipv6() {
    let base = ipv6_two_nic();
    let mut v = sparewall_config::to_value(&base);
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"dns": {"enabled": true, "networks": ["lan", "lab"],
            "intercept": {"lab": {}, "lan": {"to": "192.168.2.53"}}}}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&sparewall_config::validate::validate_history(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let s = nft_script(&doc, "fw1");
    let lab = doc.network_iface("lab").unwrap();
    let lan = doc.network_iface("lan").unwrap();
    for want in [
        format!(
            "iifname \"{lab}\" meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 fib daddr type != local counter redirect comment \"dns-intercept:lab\""
        ),
        format!(
            "iifname \"{lan}\" meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 53 counter reject with icmpx type admin-prohibited comment \"dns-intercept:lan:ipv6\""
        ),
        format!(
            "iifname \"{lan}\" meta nfproto ipv6 meta l4proto {{ tcp, udp }} th dport 853 counter reject"
        ),
    ] {
        assert!(s.contains(&want), "missing {want}\n{s}");
    }
    let fwd = s.split("chain forward {").nth(1).unwrap();
    assert!(
        fwd.find("dns-intercept:lan:ipv6").unwrap() < fwd.find("ct state vmap").unwrap(),
        "{fwd}"
    );
}

/// DNS filters (#74): one view per set of filters, chosen by the
/// network's subnet; allowed names resolve, and the fetched names are
/// included from a file that may not exist yet.
#[test]
fn dns_filters_make_views() {
    let doc = patched(
        &example("standalone.yaml"),
        serde_json::json!({"dns": {"filters": {
            "ads": {"networks": ["users", "guests"], "lists": ["https://lists.example/ads.txt"],
                "allow": ["cdn.example.com"]},
            "kids": {"networks": ["users"], "block": ["games.example"], "allow": ["School.example."]},
        }}}),
    );
    let r = render(&doc, "fw1").unwrap();
    let conf = &r.files[&format!("{}/{}", Subsystem::Dns.dir(), "unbound.conf")];
    for want in [
        "    access-control-view: 198.51.100.0/24 ads\n",
        "    access-control-view: 192.0.2.0/24 ads+kids\n",
        "view:\n    name: \"ads\"\n    view-first: yes\n    local-zone: \"cdn.example.com.\" transparent\n    include: \"/etc/unbound/.filter-ads.con[f]\"\n",
        "view:\n    name: \"ads+kids\"\n    view-first: yes\n    local-zone: \"cdn.example.com.\" transparent\n    local-zone: \"school.example.\" transparent\n    include: \"/etc/unbound/.filter-ads+kids.con[f]\"\n",
    ] {
        assert!(conf.contains(want), "missing {want:?}\n{conf}");
    }
    // The access control comes in the server clause, before any view.
    assert!(conf.find("access-control-view").unwrap() < conf.find("\nview:").unwrap());
}

/// Passthrough options (#143): Kea's merged into Dhcp4 and one network's
/// subnet, after Sparewall's own; Unbound's in its server: clause and as
/// zones of their own. A key Sparewall sets is refused at its path.
#[test]
fn provider_options_passthrough() {
    let mut doc = example("standalone.yaml");
    let opts = serde_json::json!({
        "kea": {
            "option-def": [{"name": "tftp-servers", "code": 150, "type": "ipv4-address", "array": true}],
            "client-classes": [{
                "name": "phones",
                "test": "substring(option[60].hex,0,7) == 'Polycom'",
                "option-data": [{"name": "tftp-servers", "data": "192.0.2.5"}],
            }],
            "networks": {
                "users": {
                    "option-data": [{"name": "time-offset", "data": "-21600"}],
                    "renew-timer": 900,
                },
            },
        },
        "unbound": {
            "server": {
                "cache-min-ttl": 60,
                "serve-expired": true,
                "local-zone": ["\"lab.example.\" static", "\"ads.example.\" always_nxdomain"],
            },
            "forward-zone": [{"name": "corp.example.", "forward-addr": ["10.1.1.1", "10.1.1.2"]}],
            "stub-zone": [{"name": "10.in-addr.arpa.", "stub-addr": "10.1.1.1"}],
        },
    });
    doc.provider_options = serde_json::from_value(opts).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");

    let r = render(&doc, "fw1").unwrap();
    let kea = &r.files[&format!("{}/kea-dhcp4.conf", Subsystem::Dhcp.dir())];
    insta::assert_snapshot!("provider_options__kea-dhcp4.conf", kea);
    let unbound = &r.files[&format!("{}/unbound.conf", Subsystem::Dns.dir())];
    insta::assert_snapshot!("provider_options__unbound.conf", unbound);

    // Kea's config test sees the same merge.
    let check = &r.meta.services["dhcp"].check.as_ref().unwrap().overrides["kea-dhcp4.conf"];
    let check: serde_json::Value = serde_json::from_str(check).unwrap();
    assert_eq!(check["Dhcp4"]["client-classes"][0]["name"], "phones");

    // Switching DHCP off for every network leaves Kea's out, with a
    // warning, and the resolver keeps its own.
    let mut off = doc.clone();
    off.dhcp.as_mut().unwrap().networks.clear();
    let issues = validate(&off);
    assert!(validate::errors(&issues).is_empty());
    assert!(
        validate::warnings(&issues)
            .iter()
            .any(|w| w.starts_with("provider_options.kea: ignored")),
        "{issues:?}"
    );

    // A key Sparewall sets.
    doc.provider_options.get_mut("kea").unwrap()["hooks-libraries"] = serde_json::json!([]);
    let errs = validate::errors(&validate(&doc));
    assert!(
        errs.iter()
            .any(|e| e.starts_with("provider_options.kea.hooks-libraries: Sparewall sets")),
        "{errs:#?}"
    );
}

/// #356: forwarders over TLS, verified against their names by the system
/// trust store and `dns.tls_ca`, with no plain forwarders beside them.
#[test]
fn dns_tls_forwarders() {
    let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let mut v = sparewall_config::to_value(&example("standalone.yaml"));
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"dns": {
            "tls_forwarders": {
                "quad9": {"addresses": ["9.9.9.9", "149.112.112.112"], "name": "dns.quad9.net"},
                "inside": {"addresses": ["192.0.2.53"], "name": "dns.example.net", "port": 8853},
            },
            "tls_ca": ca,
        }}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let conf = &r.files["dns/unbound.conf"];
    let server = conf.split("\nremote-control:").next().unwrap();
    assert!(server.contains("    tls-system-cert: yes\n"), "{conf}");
    assert!(
        server.contains("    tls-cert-bundle: \"/etc/unbound/tls-ca.pem\"\n"),
        "{conf}"
    );
    let fwd = conf
        .split("\nforward-zone:\n")
        .nth(1)
        .expect("a forward-zone");
    assert_eq!(
        fwd.lines().take(5).collect::<Vec<_>>(),
        [
            "    name: \".\"",
            "    forward-tls-upstream: yes",
            "    forward-addr: 192.0.2.53@8853#dns.example.net",
            "    forward-addr: 9.9.9.9@853#dns.quad9.net",
            "    forward-addr: 149.112.112.112@853#dns.quad9.net",
        ],
        "{conf}"
    );
    assert_eq!(r.files["dns/tls-ca.pem"], ca);
    // Unbound sets up its outgoing TLS only when it starts: what it
    // trusts is in the restart key, so a change to it restarts Unbound.
    let key = r.meta.services["dns"].restart_key.clone();
    assert!(key.is_some());
    assert_ne!(
        render(&example("standalone.yaml"), "fw1")
            .unwrap()
            .meta
            .services["dns"]
            .restart_key,
        key
    );
    // Without a CA: the system trust store alone, and no file.
    let mut v = sparewall_config::to_value(&doc);
    sparewall_config::merge_patch(&mut v, &serde_json::json!({"dns": {"tls_ca": null}}));
    let r = render(&sparewall_config::from_value(v).unwrap(), "fw1").unwrap();
    assert!(!r.files["dns/unbound.conf"].contains("tls-cert-bundle"));
    assert!(r.files["dns/unbound.conf"].contains("tls-system-cert: yes"));
    assert!(!r.files.contains_key("dns/tls-ca.pem"));
    assert_ne!(
        r.meta.services["dns"].restart_key, key,
        "another CA, another key"
    );
}

/// #399: Unbound opens its listening sockets only when it starts, so a
/// change to what it listens on restarts it rather than reloading it,
/// and a change it picks up on a reload doesn't.
#[test]
fn a_change_of_listeners_restarts_the_resolver() {
    let with = |patch: serde_json::Value| {
        let mut v = sparewall_config::to_value(&example("standalone.yaml"));
        sparewall_config::merge_patch(&mut v, &patch);
        let doc = sparewall_config::from_value(v).unwrap();
        let errs = validate::errors(&validate(&doc));
        assert!(errs.is_empty(), "{errs:#?}");
        let r = render(&doc, "fw1").unwrap();
        (
            r.files["dns/unbound.conf"].clone(),
            r.meta.services["dns"].restart_key.clone().unwrap(),
        )
    };
    let (one, key) = with(serde_json::json!({"dns": {"networks": ["users"]}}));
    assert!(one.contains("interface: 192.0.2.1\n"), "{one}");
    assert!(!one.contains("interface: 198.51.100.1\n"), "{one}");
    let (two, more) = with(serde_json::json!({"dns": {"networks": ["users", "guests"]}}));
    assert!(two.contains("interface: 198.51.100.1\n"), "{two}");
    assert_ne!(key, more, "another network, another listener: a restart");
    // A local record is picked up on a reload.
    let (_, same) = with(serde_json::json!({
        "dns": {"networks": ["users"], "records": {"nas": "192.0.2.20"}}
    }));
    assert_eq!(key, same, "a record reloads");
    // Passthrough server options may be read only at start.
    let (_, opts) = with(serde_json::json!({
        "dns": {"networks": ["users"]},
        "provider_options": {"unbound": {"server": {"so-rcvbuf": "4m"}}}
    }));
    assert_ne!(key, opts);
}

/// #363: whatever the policies say, the WAN never reaches DNS, DHCP or NTP
/// on the node. Validation refuses a policy that opens them, so this one
/// bypasses it, and a real ruleset in a namespace takes packets from an
/// outside host over both families: the services' ports stay closed,
/// while the policy's other ports, the probe's control, open.
#[test]
fn wan_services_stay_closed_whatever_the_policy() {
    let mut v = sparewall_config::to_value(&ipv6_two_nic());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"policy": {"wan->self": {"rules": {
            "udp": {"order": 100, "proto": "udp", "dport": [53, 67, 123, 5353], "action": "accept"},
            "tcp": {"order": 200, "proto": "tcp", "dport": [53, 5353], "action": "accept"},
        }}}}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    assert!(script.contains("infra:wan-services"), "{script}");

    let probes = [
        ("4/udp:53", "closed"),
        ("4/tcp:53", "closed"),
        ("4/udp:67", "closed"),
        ("4/udp:123", "closed"),
        ("6/udp:53", "closed"),
        ("6/tcp:53", "closed"),
        ("6/udp:123", "closed"),
        ("4/udp:5353", "open"),
        ("4/tcp:5353", "open"),
        ("6/udp:5353", "open"),
        ("6/tcp:5353", "open"),
    ];
    let available = Command::new("unshare")
        .args([
            "-rn",
            "sh",
            "-c",
            "unshare -n true && nft --version && ip -V && python3 -V",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !available {
        // CI sets this, so the probe can't be skipped there unnoticed.
        assert!(
            std::env::var_os("SPAREWALL_REQUIRE_NETNS").is_none(),
            "no unprivileged namespaces, nft, ip or python3"
        );
        eprintln!("skipping the WAN probe: no unprivileged namespaces, nft, ip or python3");
        return;
    }
    let dir = std::env::temp_dir().join(format!("sparewall-wan-probe-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ruleset = dir.join("ruleset.nft");
    std::fs::write(&ruleset, script).unwrap();
    let probe = format!("{}/tests/wan-probe.sh", env!("CARGO_MANIFEST_DIR"));
    let list: Vec<&str> = probes.iter().map(|(p, _)| *p).collect();
    let out = Command::new("unshare")
        .arg("-rn")
        .arg("sh")
        .arg(&probe)
        .arg(&ruleset)
        .arg("wan0")
        .arg(list.join(" "))
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "the probe failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mut got: Vec<&str> = stdout.lines().collect();
    got.sort_unstable();
    let mut want: Vec<String> = probes.iter().map(|(p, s)| format!("{p} {s}")).collect();
    want.sort_unstable();
    assert_eq!(got, want, "\n{script}");
}

/// #357: NTS on every server, and a private CA beside the configuration.
#[test]
fn ntp_nts() {
    let ca = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let mut v = sparewall_config::to_value(&example("standalone.yaml"));
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"ntp": {
            "servers": ["time.cloudflare.com", "nts.pool.example.net"],
            "nts": true,
            "nts_ca": ca,
        }}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let conf = &r.files["ntp/sparewall.conf"];
    assert!(
        conf.contains("server time.cloudflare.com iburst nts\n"),
        "{conf}"
    );
    assert!(
        conf.contains("pool nts.pool.example.net iburst nts\n"),
        "{conf}"
    );
    assert!(!conf.contains("2.fedora.pool.ntp.org"), "{conf}");
    assert!(
        conf.contains("ntstrustedcerts /run/chrony/nts-ca.pem\n"),
        "{conf}"
    );
    assert_eq!(r.files["ntp/nts-ca.pem"], ca);
    // Without NTS, plain servers and no CA, whatever nts_ca says.
    let mut v = sparewall_config::to_value(&doc);
    sparewall_config::merge_patch(&mut v, &serde_json::json!({"ntp": {"nts": null}}));
    let r = render(&sparewall_config::from_value(v).unwrap(), "fw1").unwrap();
    let conf = &r.files["ntp/sparewall.conf"];
    assert!(
        conf.contains("server time.cloudflare.com iburst\n"),
        "{conf}"
    );
    assert!(
        !conf.contains("nts\n") && !conf.contains("ntstrustedcerts"),
        "{conf}"
    );
    assert!(!r.files.contains_key("ntp/nts-ca.pem"));
}

/// #359: a filtered network whose clients would ask over IPv6 at a
/// link-local address (here, delegated) has IPv4 DNS only: its
/// advertisements name no resolver, and IPv6 DNS from it is refused. A
/// filtered static network keeps both, as its view names its prefix.
#[test]
fn filtered_delegated_networks_resolve_over_ipv4_only() {
    let mut v = sparewall_config::to_value(&ipv6_two_nic());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "dhcp": {"lab": {"pool": "192.168.2.100-192.168.2.199"}},
            "dns": {"enabled": true, "filters": {"split": {
                "networks": ["lan", "lab"],
                "block": ["corp.example"],
                "allow": ["git.corp.example"],
            }}},
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let r = render(&doc, "fw1").unwrap();
    let ra = |iface: &str| {
        r.files
            .iter()
            .find(|(p, c)| {
                p.starts_with("network/")
                    && p.ends_with(".network")
                    && c.contains(&format!("Name={iface}\n"))
                    && c.contains("[IPv6SendRA]")
            })
            .map(|(_, c)| c.clone())
            .unwrap_or_else(|| panic!("no .network with RAs for {iface}: {:?}", r.files.keys()))
    };
    let lan = ra("lan0");
    assert!(lan.contains("EmitDNS=no"), "{lan}");
    let lab = ra("lab0");
    assert!(lab.contains("EmitDNS=yes"), "{lab}");
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    assert!(
        script.contains("iifname \"lan0\" meta nfproto ipv6 udp dport 53 reject with icmpv6 port-unreachable comment \"service:dns-filtered-ipv4-only\""),
        "{script}"
    );
    // The static network: only link-local queries, which its view can't
    // name, are refused.
    assert!(
        script
            .contains("iifname \"lab0\" meta nfproto ipv6 ip6 saddr fe80::/10 udp dport 53 reject"),
        "{script}"
    );
    assert!(
        !script.contains("iifname \"lab0\" meta nfproto ipv6 udp dport 53 reject"),
        "{script}"
    );
    // Before the state rule.
    let input = script.split("chain input {").nth(1).unwrap();
    assert!(input.find("dns-filtered-ipv4-only").unwrap() < input.find("ct state vmap").unwrap());
    assert_nft_ok(&r);
    // An advertisement naming no resolver (ipv6.dns: []) doesn't stop a
    // client asking the node's link-local address: still refused.
    let mut v = sparewall_config::to_value(&doc);
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"networks": {"lan": {"ipv6": {"dns": []}}}}),
    );
    let r2 = render(&sparewall_config::from_value(v).unwrap(), "fw1").unwrap();
    assert!(
        r2.files[&format!("nftables/{}", nft::SCRIPT)]
            .contains("iifname \"lan0\" meta nfproto ipv6 udp dport 53 reject"),
        "ipv6.dns: [] escaped"
    );
    // Without the filter, the delegated network names its resolver again.
    let mut v = sparewall_config::to_value(&doc);
    sparewall_config::merge_patch(&mut v, &serde_json::json!({"dns": {"filters": null}}));
    let r = render(&sparewall_config::from_value(v).unwrap(), "fw1").unwrap();
    assert!(!r.files[&format!("nftables/{}", nft::SCRIPT)].contains("dns-filtered-ipv4-only"));
}

/// #359: in a pair, clients ask at the gateway's fe80::1, so a filtered
/// network's DNS is IPv4 only even with a static prefix: on its own link
/// and the gateway's.
#[test]
fn filtered_pair_networks_resolve_over_ipv4_only() {
    let mut v = sparewall_config::to_value(&example("pair.yaml"));
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "networks": {"users": {"ipv6": {"mode": "static", "prefix": "2001:db8:20::/64"}}},
            "dns": {"filters": {"split": {"networks": ["users"], "block": ["corp.example"]}}},
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&sparewall_config::validate::validate_history(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    let line = script
        .lines()
        .find(|l| l.contains("udp dport 53 reject") && l.contains("dns-filtered-ipv4-only"))
        .unwrap_or_else(|| panic!("no refusal: {script}"));
    assert!(
        line.contains("\"users\"") && line.contains("\"swgw"),
        "{line}"
    );
    for (p, c) in r
        .files
        .iter()
        .filter(|(p, c)| p.starts_with("network/") && c.contains("[IPv6SendRA]"))
    {
        assert!(c.contains("EmitDNS=no"), "{p}: {c}");
    }
    assert_nft_ok(&r);
}

/// #379: each list's sets, kept across a reload, and drops in prerouting
/// for the directions it takes, sparing the addresses the site depends on
/// and the list's own allow. #392: after conntrack and before DNAT, and
/// only of the side that started the connection.
#[test]
fn blocklists() {
    let mut v = sparewall_config::to_value(&example("standalone.yaml"));
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"blocklists": {
            "crowdsec": {
                "url": "https://admin.api.crowdsec.net/v1/integrations/x/content",
                "credentials": "secret:crowdsec-blocklist",
                "refresh": "2h",
                "direction": ["inbound", "outbound"],
                "allow": ["198.51.100.7", "2001:db8::/32"],
            },
            "spamhaus-drop": {"url": "https://www.spamhaus.org/drop/drop.txt"},
        }}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    for set in [
        "bl_crowdsec_4",
        "bl_crowdsec_6",
        "bl_spamhaus_drop_4",
        "bl_spamhaus_drop_6",
    ] {
        assert!(
            script.contains(&format!("\tset {set} {{")),
            "{set}\n{script}"
        );
        assert!(
            r.meta.preserved_sets.contains(&set.to_string()),
            "{set} not preserved"
        );
    }
    let raw = script.split("chain prerouting_raw {").nth(1).unwrap();
    let raw = raw.split("\t}").next().unwrap();
    assert!(!raw.contains("blocklist"), "{raw}");
    let chain = script
        .split("chain blocklists {")
        .nth(1)
        .unwrap()
        .split("\t}")
        .next()
        .unwrap();
    // Its own hook: conntrack is -200 and DNAT -100.
    assert!(
        chain
            .trim_start()
            .starts_with("type filter hook prerouting priority mangle; policy accept;"),
        "{chain}"
    );
    // DHCP replies and VRRP pass first, whoever sends them.
    assert!(
        chain.contains("udp sport 67 udp dport 68 return"),
        "{chain}"
    );
    assert!(chain.contains("meta l4proto vrrp return"), "{chain}");
    let lines: Vec<&str> = chain
        .lines()
        .map(str::trim)
        .filter(|l| l.contains("drop comment"))
        .collect();
    // The standalone example routes no IPv6: IPv4 rules only.
    assert_eq!(lines.len(), 3, "{chain}");
    assert!(
        lines[0].starts_with(
            "iifname \"wan\" ct direction original ip saddr @bl_crowdsec_4 ip saddr != {"
        ),
        "{}",
        lines[0]
    );
    assert!(
        lines[0].contains("198.51.100.7"),
        "the list's allow: {}",
        lines[0]
    );
    assert!(
        lines[0].ends_with("counter drop comment \"blocklist:crowdsec:inbound\""),
        "{}",
        lines[0]
    );
    assert!(
        lines[1]
            .starts_with("iifname != { \"lo\", \"wan\" } ct direction original ip daddr @bl_crowdsec_4 ip daddr != {"),
        "{}",
        lines[1]
    );
    assert!(
        lines[1].ends_with("comment \"blocklist:crowdsec:outbound\""),
        "{}",
        lines[1]
    );
    // Spamhaus: inbound only, and the site's own exemptions without
    // crowdsec's allow.
    assert!(
        lines[2].starts_with("iifname \"wan\" ct direction original ip saddr @bl_spamhaus_drop_4"),
        "{}",
        lines[2]
    );
    assert!(!lines[2].contains("198.51.100.7"), "{}", lines[2]);
    // No VPN, no VPN exemption.
    assert!(!chain.contains("exempt-vpn"), "{chain}");
    assert_nft_ok(&r);
    // None without blocklists.
    let r = render(&example("standalone.yaml"), "fw1").unwrap();
    assert!(!r.files[&format!("nftables/{}", nft::SCRIPT)].contains("blocklists"));
}

/// #379: with IPv6 routed, each direction drops listed IPv6 too.
#[test]
fn blocklists_over_ipv6() {
    let mut v = sparewall_config::to_value(&ipv6_two_nic());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"blocklists": {"x": {"url": "https://lists.example/x.txt", "allow": ["2001:db8:beef::/48"]}}}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    assert!(
        script.contains("iifname \"wan0\" ct direction original ip6 saddr @bl_x_6 ip6 saddr != { 2001:db8:beef::/48 } counter drop comment \"blocklist:x:inbound\""),
        "{script}"
    );
    assert_nft_ok(&r);
}

/// #379: in a pair, the peer's WAN address and the gateway addresses are
/// never dropped, and outbound is from inside only, not the sync link.
#[test]
fn blocklists_in_a_pair() {
    let mut v = sparewall_config::to_value(&example("pair.yaml"));
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"blocklists": {"x": {"url": "https://lists.example/x.txt", "direction": ["inbound", "outbound"]}}}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    let chain = script
        .split("chain blocklists {")
        .nth(1)
        .unwrap()
        .split("\t}")
        .next()
        .unwrap();
    let wan = &doc.networks["wan"];
    for a in wan.addresses.values() {
        assert!(
            chain.contains(&a.0.addr().to_string()),
            "node address {a}: {chain}"
        );
    }
    let vip = wan.vip.unwrap().0.addr().to_string();
    assert!(chain.contains(&vip), "{chain}");
    let out = chain
        .lines()
        .find(|l| l.contains("blocklist:x:outbound"))
        .unwrap();
    assert!(
        out.contains("\"swsync\"") && out.contains("\"lo\""),
        "{out}"
    );
    // A roaming peer, from wherever, reaches the VPN's ports on the
    // firewall: the listen port, and over IPv4 the extra ones (#393).
    // Before every list's drops.
    let lines: Vec<&str> = chain.lines().map(str::trim).collect();
    let exempt: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains("blocklist:exempt-vpn"))
        .collect();
    assert_eq!(exempt.len(), 2, "{chain}");
    assert!(
        lines[exempt[0]].contains(" udp dport 51820 fib daddr type local return"),
        "{}",
        lines[exempt[0]]
    );
    assert!(
        lines[exempt[1]]
            .contains(" meta nfproto ipv4 udp dport { 53, 443 } fib daddr type local return"),
        "{}",
        lines[exempt[1]]
    );
    let first_drop = lines
        .iter()
        .position(|l| l.contains("drop comment"))
        .unwrap();
    assert!(exempt[1] < first_drop, "{chain}");
    // A UDP forward from the WAN on the listen port (to another address,
    // say): that port isn't exempt, so the forward stays under the lists.
    let mut v = sparewall_config::to_value(&doc);
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"forwards": {"game": {"proto": "udp", "dport": 51820, "to": "192.0.2.80"}}}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    let exempt: Vec<&str> = script
        .lines()
        .filter(|l| l.contains("blocklist:exempt-vpn"))
        .collect();
    assert_eq!(exempt.len(), 1, "{exempt:?}");
    assert!(!exempt[0].contains("51820"), "{}", exempt[0]);
    assert_nft_ok(&r);
}

/// #365: a device is a pair of sets the ruleset fills from its packets,
/// with its fixed addresses, and rules name it in both families.
#[test]
fn devices_are_learned_from_their_packets() {
    let mut v = sparewall_config::to_value(&example("standalone.yaml"));
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "devices": {
                "kids-tablet": {"mac": ["AA:BB:CC:DD:EE:01"]},
                "printer": {"reservation": "users/printer", "addresses": ["2001:db8::20"]},
                "nas": {"addresses": ["192.0.2.30"]},
            },
            "policy": {"users->wan": {"rules": {
                "no-tablet": {"order": 50, "src": "@kids-tablet", "action": "reject"},
            }}},
            "forwards": {"web-server": {"src": ["@nas"]}},
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    let set = |name: &str| {
        script
            .split(&format!("\tset {name} {{"))
            .nth(1)
            .unwrap_or_else(|| panic!("no set {name}: {script}"))
            .split("\t}")
            .next()
            .unwrap()
            .to_string()
    };
    // Learned addresses up to 16 and 64, and the fixed ones on top.
    let t4 = set("dev_kids_tablet_4");
    assert!(
        t4.contains("size 16") && t4.contains("flags dynamic,timeout"),
        "{t4}"
    );
    let p4 = set("dev_printer_4");
    assert!(
        p4.contains("size 17") && p4.contains("elements = { 192.0.2.20 }"),
        "{p4}"
    );
    let p6 = set("dev_printer_6");
    assert!(
        p6.contains("size 65") && p6.contains("2001:db8::20"),
        "{p6}"
    );
    assert!(set("dev_nas_4").contains("192.0.2.30"));
    // A device with a MAC has a learning chain; one with none doesn't.
    let chain = script
        .split("chain dev_kids_tablet {")
        .nth(1)
        .unwrap()
        .split("\t}")
        .next()
        .unwrap();
    for want in [
        "ip saddr { 0.0.0.0, 169.254.0.0/16 } return",
        "update @dev_kids_tablet_4 { ip saddr timeout 1h } return",
        "ip6 saddr { ::, fe80::/10 } return",
        "update @dev_kids_tablet_6 { ip6 saddr timeout 1h } return",
        "counter comment \"device:kids-tablet:full\"",
    ] {
        assert!(chain.contains(want), "{want}: {chain}");
    }
    assert!(!script.contains("chain dev_nas {"), "{script}");
    // Inside networks' frames, by MAC (the reservation's too), lower case.
    let pre = script
        .split("chain learn_devices {")
        .nth(1)
        .unwrap()
        .split("\t}")
        .next()
        .unwrap();
    assert!(
        pre.contains("type filter hook prerouting priority mangle"),
        "{pre}"
    );
    assert!(
        pre.contains("aa:bb:cc:dd:ee:01 : jump dev_kids_tablet"),
        "{pre}"
    );
    assert!(
        pre.contains("52:54:00:12:34:56 : jump dev_printer"),
        "{pre}"
    );
    assert!(!pre.contains("\"wan\""), "not the WAN: {pre}");
    // A forward's source: the device's IPv4 set.
    let fwd = script
        .lines()
        .find(|l| l.contains("comment \"forward:web-server\"") && l.contains("dnat"))
        .unwrap();
    assert!(fwd.contains("ip saddr @dev_nas_4"), "{fwd}");
    // The rule, in each family.
    assert!(script.contains("ip saddr @dev_kids_tablet_4"), "{script}");
    assert!(script.contains("ip6 saddr @dev_kids_tablet_6"), "{script}");
    assert_nft_ok(&r);
}

/// Scheduled rules that cut take bits 8 to 23 of the conntrack mark, one
/// each, clear of the top byte, which QoS's priorities take (#329), and of
/// the low byte; and the ruleset they render loads.
#[test]
fn schedule_marks_leave_the_priority_byte_alone() {
    let mut v = sparewall_config::to_value(&example("standalone.yaml"));
    v["schedules"] =
        serde_json::json!({"bedtime": [{"days": ["mon"], "from": "21:00", "to": "07:00"}]});
    let rules: serde_json::Map<String, serde_json::Value> = (0..16)
        .map(|i| {
            (
                format!("r{i:02}"),
                serde_json::json!({"order": 100 + i, "proto": "tcp", "dport": 1000 + i,
                    "schedule": "bedtime", "action": if i % 2 == 0 { "drop" } else { "reject" }}),
            )
        })
        .collect();
    v["policy"]["users->wan"]["rules"] = serde_json::Value::Object(rules);
    let doc: sparewall_config::Document = serde_json::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let marks: Vec<u32> = nft::scheduled(&doc).iter().filter_map(|x| x.mark).collect();
    assert_eq!(marks.len(), 16);
    assert_eq!(marks.iter().fold(0, |a, m| a | m), nft::SCHEDULE_MARKS);
    assert_eq!(nft::SCHEDULE_MARKS, 0x00ff_ff00);
    assert!(marks.iter().all(|m| m.count_ones() == 1));
    let r = render(&doc, "fw1").unwrap();
    assert_nft_ok(&r);
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    assert!(
        script.contains("ct mark and 0x00ffff00 != 0 jump sched_cut"),
        "{script}"
    );
}

/// The two-NIC example's WAN with a `cake` (#329).
fn cake_wan(cake: serde_json::Value) -> Rendered {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"networks": {"wan": {"cake": cake}}}),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    render(&doc, "fw1").unwrap()
}

/// The CAKE section networkd puts on the WAN, its lines in order.
fn cake_lines(r: &Rendered) -> Vec<String> {
    let f = wan_network(r);
    let at = f.find("[CAKE]").expect("no [CAKE]");
    f[at..]
        .lines()
        .skip(1)
        .take_while(|l| !l.starts_with('['))
        .filter(|l| !l.is_empty())
        .map(String::from)
        .collect()
}

#[test]
fn cake_sets_each_option_defaults_too() {
    // The old name, alone: as it was, with every default set, and a rate
    // networkd reads (its units are K, M and G, not mbit).
    let r = cake_wan(serde_json::json!({"bandwidth": "900mbit"}));
    assert_eq!(
        cake_lines(&r),
        [
            "Parent=root",
            "Handle=5357",
            "Bandwidth=900M",
            "OverheadBytes=38",
            "MPUBytes=84",
            "CompensationMode=none",
            "FlowIsolationMode=flows",
            "PriorityQueueingPreset=besteffort",
        ]
    );
    let r = cake_wan(serde_json::json!({
        "upload": "40mbit", "overhead": "pppoe-ptm", "fairness": "hosts", "diffserv": "diffserv4"
    }));
    assert_eq!(
        cake_lines(&r),
        [
            "Parent=root",
            "Handle=5357",
            "Bandwidth=40M",
            "OverheadBytes=30",
            "CompensationMode=ptm",
            "FlowIsolationMode=dual-src-host",
            "NAT=yes",
            "PriorityQueueingPreset=diffserv4",
        ]
    );
    let r = cake_wan(serde_json::json!({"upload": "1500kbit", "overhead": 44}));
    assert!(cake_lines(&r).contains(&"OverheadBytes=44".to_string()));
    assert!(cake_lines(&r).contains(&"Bandwidth=1500K".to_string()));
    assert!(cake_lines(&r).contains(&"CompensationMode=none".to_string()));
}

#[test]
fn downloads_go_through_an_ifb() {
    let r = cake_wan(serde_json::json!({"download": "400mbit"}));
    // No upload rate: no CAKE on the WAN's egress.
    assert!(!wan_network(&r).contains("[CAKE]"), "{}", wan_network(&r));
    let nd = &r.files["network/40-sparewall-swifb.netdev"];
    assert!(nd.contains("Name=swifb") && nd.contains("Kind=ifb"), "{nd}");
    let nn = &r.files["network/40-sparewall-swifb.network"];
    assert!(nn.contains("ActivationPolicy=up"), "{nn}");
    assert!(nn.contains("LinkLocalAddressing=no"), "{nn}");
    // Uploads only: no IFB.
    let r = cake_wan(serde_json::json!({"upload": "40mbit"}));
    assert!(!r.files.keys().any(|k| k.contains("swifb")));
    let r = cake_wan(serde_json::json!({"upload": "40mbit", "download": "400mbit"}));
    assert!(wan_network(&r).contains("Bandwidth=40M"));
    assert!(r.files.contains_key("network/40-sparewall-swifb.netdev"));
}

/// A rule's priority (#329) marks the connection's top byte and the WAN's
/// way out sets its DSCP; beside a scheduled rule that cuts (#331) on the
/// same pair, each keeps the other's bits, and the ruleset loads.
#[test]
fn priorities_mark_connections_beside_schedules() {
    let mut v = sparewall_config::to_value(&example("standalone.yaml"));
    v["networks"]["wan"]["cake"] = serde_json::json!({"upload": "40mbit", "diffserv": "diffserv4"});
    v["schedules"] =
        serde_json::json!({"bedtime": [{"days": ["mon"], "from": "21:00", "to": "07:00"}]});
    v["policy"]["users->wan"]["rules"] = serde_json::json!({
        "calls": {"order": 50, "proto": "udp", "dport": 3478, "priority": "voice", "action": "accept"},
        "backup": {"order": 60, "proto": "tcp", "dport": 873, "priority": "bulk", "action": "accept"},
        "bedtime": {"order": 100, "proto": "tcp", "dport": 443, "schedule": "bedtime", "action": "reject"},
    });
    let doc: sparewall_config::Document = serde_json::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    // An unprivileged namespace may not write packet headers (nft refuses
    // any payload set there with EPERM, `ip dscp set` among them), so the
    // check loads the rest; the two-NIC VM suite loads it all, as root.
    let unwritten = [
        "ip dscp set ef",
        "ip6 dscp set ef",
        "ip dscp set cs1",
        "ip6 dscp set cs1",
    ]
    .iter()
    .fold(script.clone(), |s, w| s.replace(w, "counter"));
    if let Some(Err(e)) = nft_check(&unwritten) {
        panic!("nft rejected the ruleset:\n{e}\n---\n{unwritten}");
    }
    // The priority keeps the schedule's bits (and the low byte)...
    assert!(
        script.contains(
            "udp dport 3478 ct mark set ct mark and 0x00ffffff or 0xb9000000 counter accept"
        ),
        "{script}"
    );
    assert!(
        script.contains("ct mark set ct mark and 0x00ffffff or 0x21000000"),
        "{script}"
    );
    // ...and the schedule's mark keeps the priority's.
    assert!(
        script.contains("ct mark set ct mark or 0x00000100"),
        "{script}"
    );
    // Each class used, both families, on the WAN's way out, at mangle
    // priority (before source NAT).
    let at = script.find("chain priorities").expect("a priorities chain");
    let chain = &script[at..script[at..].find("\n\t}").map_or(script.len(), |e| at + e)];
    assert!(
        chain.contains("type filter hook postrouting priority mangle"),
        "{chain}"
    );
    for line in [
        "ct mark and 0xfd000000 == 0xb9000000 ip dscp set ef comment \"priority:voice\"",
        "ct mark and 0xfd000000 == 0xb9000000 ip6 dscp set ef comment \"priority:voice\"",
        "ct mark and 0xfd000000 == 0x21000000 ip dscp set cs1 comment \"priority:bulk\"",
    ] {
        assert!(chain.contains(line), "{line}\n{chain}");
    }
    assert!(!chain.contains("af41"), "only the classes used: {chain}");
}

/// Caps (#330): a named device's own, and a network's for each address in
/// its pool, as HTB trees on the LAN's link (downloads) and the WAN's
/// (uploads), with nft putting each packet in its class.
#[test]
fn caps_build_trees_and_classify() {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "networks": {
                "wan": {"cake": {"upload": "40mbit", "download": "400mbit", "diffserv": "diffserv4"}},
                "lan": {"device_cap": {"down": "10mbit", "up": "2mbit"}},
            },
            "devices": {"tablet": {"mac": ["52:54:00:12:34:20"], "cap": {"down": "25mbit", "up": "5mbit"}}},
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    // networkd sets no tree, nor the uploads' CAKE at the WAN's root:
    // sparewalld builds each tree, parents first.
    let wan = wan_network(&r);
    assert!(
        !wan.contains("[CAKE]") && !wan.contains("HierarchyTokenBucket"),
        "{wan}"
    );
    let builds = sparewall_config::caps::builds(&doc);
    let link = |l: &str| builds.iter().find(|b| b.link == l).unwrap();
    let (w, l) = (link("wan0"), link("lan0"));
    // The WAN: HTB at the upload rate, counting the framing's overhead;
    // 103 classes under its root class: the default, the tablet, and the
    // LAN's 101 addresses (its pool and its reservation).
    assert_eq!(
        w.lines[0],
        "qdisc replace dev wan0 root handle 5343: htb default 2"
    );
    assert_eq!(
        w.lines[1],
        "class replace dev wan0 parent 5343: classid 5343:1 htb rate 40000000bit ceil 40000000bit quantum 5000 overhead 38 mpu 84"
    );
    assert_eq!(w.classes.len(), 104);
    assert!(
        w.classes
            .iter()
            .all(|(&m, &p)| if m == 1 { p == 0 } else { p == 1 })
    );
    let has = |b: &sparewall_config::caps::Build, line: &str| {
        assert!(
            b.lines.iter().any(|x| x == line),
            "{line}\n{:#?}",
            &b.lines[..8]
        );
    };
    has(
        w,
        "class replace dev wan0 parent 5343:1 classid 5343:3 htb rate 388000bit ceil 5000000bit quantum 1514 overhead 38 mpu 84",
    );
    // The tablet's and the default class's queues: CAKE, unshaped, with
    // the WAN's settings; an address's, a small fq_codel.
    has(
        w,
        "qdisc replace dev wan0 parent 5343:3 cake unlimited overhead 38 mpu 84 noatm flows diffserv4",
    );
    has(
        w,
        "qdisc replace dev wan0 parent 5343:2 cake unlimited overhead 38 mpu 84 noatm flows diffserv4",
    );
    has(w, "qdisc replace dev wan0 parent 5343:4 fq_codel flows 64");
    // Each class after its parent, each queue after its class.
    let at = |b: &sparewall_config::caps::Build, p: &str| {
        b.lines.iter().position(|x| x.contains(p)).unwrap()
    };
    assert!(at(w, "classid 5343:1 ") < at(w, "classid 5343:3 "));
    assert!(at(w, "classid 5343:3 ") < at(w, "parent 5343:3 cake"));
    // The LAN: HTB at the download rate, the tablet's queue CAKE with the
    // WAN's tins, the default class's fq_codel; no overhead.
    has(
        l,
        "class replace dev lan0 parent 5343: classid 5343:1 htb rate 400000000bit ceil 400000000bit quantum 50000",
    );
    has(
        l,
        "class replace dev lan0 parent 5343:1 classid 5343:3 htb rate 3883000bit ceil 25000000bit quantum 1514",
    );
    has(
        l,
        "qdisc replace dev lan0 parent 5343:3 cake unlimited flows diffserv4",
    );
    has(l, "qdisc replace dev lan0 parent 5343:2 fq_codel");
    assert_eq!(l.leaves[&3], "cake");
    assert_eq!(l.leaves[&4], "fq_codel");
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    // Addresses by their class, the reservation's first; the tablet by
    // its sets, after the map, so its own cap wins.
    assert!(
        script.contains("type ipv4_addr : classid\n\t\telements = { 192.168.1.10 : 5343:4, 192.168.1.100 : 5343:5,"),
        "{script}"
    );
    // IPv6 by MAC: the reservation's from the start, the rest learned.
    assert!(
        script.contains(
            "map caps_mac {\n\t\ttype ether_addr : classid\n\t\tsize 4097\n\t\tflags dynamic,timeout\n\t\telements = { 52:54:00:12:34:10 : 5343:4 }\n\t}"
        ),
        "{script}"
    );
    assert!(script.contains("map caps_6 {\n\t\ttype ipv6_addr : classid\n\t\tsize 16384\n"));
    let at = script
        .find("chain learn_caps {")
        .expect("a learn_caps chain");
    let chain = &script[at..at + script[at..].find("\n\t}").unwrap()];
    let lines: Vec<&str> = chain.lines().skip(1).map(str::trim).collect();
    assert_eq!(
        lines,
        [
            "type filter hook prerouting priority mangle; policy accept;",
            "iifname \"lan0\" meta priority set ip saddr map @caps_4 \
             update @caps_mac { ether saddr timeout 1h : meta priority } meta priority set 0",
            "iifname \"lan0\" ip6 saddr != { ::, fe80::/10 } \
             meta priority set ether saddr map @caps_mac \
             update @caps_mac { ether saddr timeout 1h : meta priority } \
             update @caps_6 { ip6 saddr timeout 1h : meta priority } meta priority set 0",
        ]
    );
    let at = script.find("chain caps {").expect("a caps chain");
    let chain = &script[at..at + script[at..].find("\n\t}").unwrap()];
    let lines: Vec<&str> = chain.lines().skip(1).map(str::trim).collect();
    assert_eq!(
        lines,
        [
            "type filter hook postrouting priority mangle; policy accept;",
            "oifname \"lan0\" meta priority set ip daddr map @caps_4",
            "oifname \"lan0\" meta priority set ip6 daddr map @caps_6",
            "oifname \"lan0\" ip daddr @dev_tablet_4 meta priority set 5343:3",
            "oifname \"lan0\" ip6 daddr @dev_tablet_6 meta priority set 5343:3",
            "oifname \"wan0\" meta priority set ip saddr map @caps_4",
            "oifname \"wan0\" meta priority set ip6 saddr map @caps_6",
            "oifname \"wan0\" ip saddr @dev_tablet_4 meta priority set 5343:3",
            "oifname \"wan0\" ip6 saddr @dev_tablet_6 meta priority set 5343:3",
        ]
    );
    if let Some(Err(e)) = nft_check(script) {
        panic!("nft rejected the ruleset:\n{e}");
    }
}

/// A named device capped one way only (#330): its own cap takes its
/// network's place both ways, so the other way it goes to the default
/// class, not its address's.
#[test]
fn a_partial_device_cap_replaces_the_networks_both_ways() {
    let text = std::fs::read_to_string(format!(
        "{}/../../examples/two-nic.yaml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap();
    let mut v = sparewall_config::to_value(&parse(&text, Format::Yaml).unwrap());
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({
            "networks": {"lan": {"device_cap": {"down": "10mbit", "up": "2mbit"}}},
            "devices": {"admin": {"reservation": "lan/admin", "cap": {"down": "25mbit"}}},
        }),
    );
    let doc = sparewall_config::from_value(v).unwrap();
    let errs = validate::errors(&validate(&doc));
    assert!(errs.is_empty(), "{errs:#?}");
    let r = render(&doc, "fw1").unwrap();
    let script = &r.files[&format!("nftables/{}", nft::SCRIPT)];
    let at = script.find("chain caps {").expect("a caps chain");
    let chain = &script[at..at + script[at..].find("\n\t}").unwrap()];
    for line in [
        "oifname \"lan0\" ip daddr @dev_admin_4 meta priority set 5343:3",
        "oifname \"wan0\" meta priority set ip saddr map @caps_4",
        "oifname \"wan0\" ip saddr @dev_admin_4 meta priority set 5343:2",
        "oifname \"wan0\" ip6 saddr @dev_admin_6 meta priority set 5343:2",
    ] {
        assert!(chain.contains(line), "{line}\n{chain}");
    }
    if let Some(Err(e)) = nft_check(script) {
        panic!("nft rejected the ruleset:\n{e}");
    }
}
