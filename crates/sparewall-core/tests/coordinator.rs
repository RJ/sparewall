//! The apply/confirm/rollback state machine against a fake system.

use serde_json::{Value, json};
use sparewall_config::identity::{BootstrapPort, Identity};
use sparewall_core::Generation;
use sparewall_core::system::Fake;
use sparewall_core::{ApplyOptions, Coordinator, Error, Event, Level, PeerGate, Store};

fn identity() -> Identity {
    Identity {
        node: "fw1".into(),
        ssh_keys: vec![],
        password_hash: None,
        management: BootstrapPort {
            nic: "52:54:00:aa:00:01".into(),
            vlan: None,
            address: None,
            gateway: None,
            dns: vec![],
        },
    }
}

fn example() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/standalone.yaml"
    ))
    .unwrap();
    sparewall_config::parse_value(&text, sparewall_config::Format::Yaml).unwrap()
}

struct T {
    _dir: tempfile::TempDir,
    c: Coordinator<Fake>,
}

fn setup() -> T {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let mut c = Coordinator::new(store, Fake::default(), identity());
    c.boot(false).unwrap();
    T { _dir: dir, c }
}

fn opts(base: u64, confirm: Option<u32>) -> ApplyOptions {
    ApplyOptions {
        base,
        confirm_seconds: confirm,
        author: "test".into(),
        dry_run: false,
        note: None,
        stage_sync_link: false,
        role: None,
    }
}

#[test]
fn boots_into_bootstrap() {
    let mut t = setup();
    assert_eq!(t.c.active().unwrap(), 0);
    let body = t.c.system().nft_body.clone().unwrap();
    assert!(body.contains("anti-lockout"), "{body}");
    assert!(t.c.system().network.contains_key("10-sparewall-mgmt0.link"));
    let h = t.c.health().unwrap();
    assert_eq!(h.check("generation").unwrap().level, Level::Degraded);
    assert_eq!(h.check("nft").unwrap().level, Level::Ok);
}

#[test]
fn apply_confirm_and_history() {
    let mut t = setup();
    let r = t.c.apply(example(), &opts(0, Some(120))).unwrap();
    assert_eq!(r.generation.id, 1);
    assert_eq!(r.generation.base, Some(0));
    assert!(r.changed.contains(&"nftables".to_string()));
    assert!(!r.diff.is_empty());
    let st = t.c.state().unwrap();
    assert_eq!((st.active, st.confirmed), (1, 0));
    assert!(st.pending.is_some());
    assert_eq!(
        t.c.health().unwrap().check("confirm").unwrap().level,
        Level::Degraded
    );
    t.c.confirm(1).unwrap();
    let st = t.c.state().unwrap();
    assert_eq!((st.active, st.confirmed, st.pending), (1, 1, None));
    assert_eq!(t.c.history(None).unwrap().len(), 1);
    let ev = t.c.drain_events();
    assert!(matches!(
        ev[0],
        Event::Applied {
            id: 1,
            pending: true,
            ..
        }
    ));
    assert_eq!(ev[1], Event::Confirmed { id: 1 });
}

/// Each refusal names its place in the document as the validator's path
/// and as a JSON Pointer into the document sent (#305), and reads as it
/// always has.
#[test]
fn refusals_name_their_place_in_the_document() {
    let mut t = setup();
    let place = |r: Result<(), Error>| match r {
        Err(Error::Validation(e)) => e
            .iter()
            .map(|p| (p.path.clone(), p.pointer.clone(), p.to_string()))
            .collect::<Vec<_>>(),
        other => panic!("expected a validation error, got {other:?}"),
    };
    let some = |s: &str| Some(s.to_string());

    // A nested path: a network's field.
    let mut v = example();
    v["networks"]["users"]["mtu"] = json!(100);
    assert_eq!(
        place(t.c.validate(v).map(drop)),
        [(
            some("networks.users.mtu"),
            some("/networks/users/mtu"),
            "networks.users.mtu: must be 576-9216".into()
        )]
    );

    // A list index.
    let mut v = example();
    v["ntp"] = json!({"serve": ["users", "nope"]});
    assert_eq!(
        place(t.c.apply(v, &opts(0, None)).map(drop)),
        [(
            some("ntp.serve[1]"),
            some("/ntp/serve/1"),
            "ntp.serve[1]: no network named \"nope\"".into()
        )]
    );

    // Names that extend one another (#337 review): `web` and `web.tls`,
    // the fault in `web.tls`. The path quotes the name holding a `.`, so
    // the pointer names that rule and not `web`.
    let mut v = example();
    v["policy"]["users->self"]["rules"]["web"] =
        json!({"order": 300, "proto": "tcp", "dport": 80, "action": "accept"});
    v["policy"]["users->self"]["rules"]["web.tls"] =
        json!({"order": 400, "dport": 443, "action": "accept"});
    assert_eq!(
        place(t.c.validate(v).map(drop)),
        [(
            some("policy.'users->self'.rules.'web.tls'.dport"),
            some("/policy/users->self/rules/web.tls/dport"),
            "policy.'users->self'.rules.'web.tls'.dport: ports need proto tcp, udp or sctp".into()
        )]
    );

    // A field of the wrong type, refused when the document is read.
    let mut v = example();
    v["networks"]["users"]["vlan"] = json!("twenty");
    let p = place(t.c.validate(v).map(drop));
    assert_eq!(
        (p[0].0.as_deref(), p[0].1.as_deref()),
        (Some("networks.users.vlan"), Some("/networks/users/vlan")),
        "{p:?}"
    );

    // A check outside the validator: this node isn't in the cluster.
    let mut v = example();
    v["cluster"]["nodes"] = json!(["fw2"]);
    v["ports"] = json!({"fw2": {"uplink": {"nic": "52:54:00:aa:00:01"}}});
    v["networks"]["mgmt"]["addresses"] = json!({"fw2": "10.0.99.2/24"});
    v["networks"]["users"]["addresses"] = json!({"fw2": "192.0.2.2/24"});
    v["networks"]["guests"]["addresses"] = json!({"fw2": "198.51.100.2/24"});
    let p = place(t.c.validate(v).map(drop));
    assert_eq!(
        (p[0].0.as_deref(), p[0].1.as_deref()),
        (Some("cluster.nodes"), Some("/cluster/nodes")),
        "{p:?}"
    );
    assert!(
        matches!(t.c.validate(json!("not a document")), Err(Error::Validation(e)) if e[0].path.is_none() && e[0].pointer.is_none())
    );
}

/// The maintenance window is checked by systemd when a change is applied
/// (#84): one systemd rejects is refused at its path, and nothing runs.
#[test]
fn a_window_systemd_rejects_is_refused() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let mut v = example();
    v["updates"] = json!({"mode": "windowed", "window": "bogus 03:00"});
    match t.c.apply(v.clone(), &opts(1, None)) {
        Err(Error::Validation(e)) => assert!(
            e.iter()
                .any(|m| m.to_string().starts_with("updates.window: Failed to parse")),
            "{e:?}"
        ),
        other => panic!("expected a validation error, got {other:?}"),
    }
    assert!(t.c.validate(v.clone()).is_err());
    assert_eq!(t.c.state().unwrap().active, 1);
    v["updates"]["window"] = json!("Sun *-*-* 03:00");
    assert_eq!(t.c.apply(v, &opts(1, None)).unwrap().generation.id, 2);
}

#[test]
fn stale_base_conflicts() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let mut v = example();
    v["policy"]["wan->self"]["action"] = json!("reject");
    match t.c.apply(v, &opts(0, None)) {
        Err(Error::Conflict { current: 1 }) => {}
        other => panic!("expected conflict, got {other:?}"),
    }
}

#[test]
fn unchanged_document_is_a_noop() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let r = t.c.apply(example(), &opts(1, None)).unwrap();
    assert!(r.unchanged);
    assert_eq!(r.generation.id, 1);
    assert_eq!(t.c.history(None).unwrap().len(), 1);
}

#[test]
fn missed_confirm_reverts() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let mut v = example();
    v["policy"]["wan->self"]["action"] = json!("reject");
    t.c.apply(v, &opts(1, Some(60))).unwrap();
    assert_eq!(t.c.active().unwrap(), 2);
    let now = jiff::Timestamp::now().as_second();
    assert_eq!(t.c.tick(now).unwrap(), None);
    assert_eq!(t.c.tick(now + 61).unwrap(), Some(1));
    let st = t.c.state().unwrap();
    assert_eq!((st.active, st.confirmed, st.pending), (1, 1, None));
    let body = t.c.system().nft_body.clone().unwrap();
    assert!(
        body.contains("counter drop comment \"default:wan->self\""),
        "{body}"
    );
}

#[test]
fn first_apply_unconfirmed_returns_to_bootstrap() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, Some(30))).unwrap();
    let now = jiff::Timestamp::now().as_second();
    assert_eq!(t.c.tick(now + 31).unwrap(), Some(0));
    assert_eq!(t.c.active().unwrap(), 0);
    assert!(
        t.c.system()
            .nft_body
            .as_ref()
            .unwrap()
            .contains("bootstrap:ping")
    );
}

#[test]
fn stacked_pending_changes_revert_to_last_confirmed() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let mut v = example();
    v["policy"]["wan->self"]["action"] = json!("reject");
    t.c.apply(v.clone(), &opts(1, Some(60))).unwrap();
    v["policy"]["users->wan"]["action"] = json!("drop");
    t.c.apply(v, &opts(2, Some(60))).unwrap();
    assert!(matches!(t.c.confirm(2), Err(Error::NotPending(2))));
    let now = jiff::Timestamp::now().as_second();
    assert_eq!(t.c.tick(now + 61).unwrap(), Some(1));
}

#[test]
fn reboot_during_window_reverts() {
    let dir = tempfile::tempdir().unwrap();
    {
        let mut c = Coordinator::new(
            Store::open(dir.path()).unwrap(),
            Fake::default(),
            identity(),
        );
        c.boot(false).unwrap();
        c.apply(example(), &opts(0, None)).unwrap();
        let mut v = example();
        v["policy"]["wan->self"]["action"] = json!("reject");
        c.apply(v, &opts(1, Some(600))).unwrap();
    }
    let mut c = Coordinator::new(
        Store::open(dir.path()).unwrap(),
        Fake::default(),
        identity(),
    );
    assert_eq!(c.boot(false).unwrap(), 1);
    assert!(c.state().unwrap().pending.is_none());
    assert!(matches!(
        c.drain_events()[0],
        Event::RolledBack { to: 1, from: 2, .. }
    ));
}

#[test]
fn rollback_is_a_new_generation() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let h1 = t.c.generation(1).unwrap().hash;
    let mut v = example();
    v["policy"]["wan->self"]["action"] = json!("reject");
    t.c.apply(v, &opts(1, None)).unwrap();
    let h2 = t.c.generation(2).unwrap().hash;

    // Back to the base: generation 1's document as generation 3, on top
    // of 2, which stays in history.
    let g = t.c.rollback(None, "admin").unwrap();
    assert_eq!((g.id, g.base, &g.hash), (3, Some(2), &h1));
    assert_eq!(g.author, "admin");
    assert_eq!(g.summary[0], "rollback to generation 1");
    assert_eq!(t.c.active().unwrap(), 3);
    assert_eq!(t.c.state().unwrap().confirmed, 3);
    assert_eq!(
        t.c.document_value(3).unwrap()["policy"]["wan->self"]["action"],
        t.c.document_value(1).unwrap()["policy"]["wan->self"]["action"]
    );
    let ids: Vec<u64> = t.c.history(None).unwrap().iter().map(|g| g.id).collect();
    assert_eq!(ids, [3, 2, 1]);
    assert!(matches!(
        t.c.drain_events().last(),
        Some(Event::RolledBack { to: 3, from: 2, .. })
    ));

    // To an explicit id, and back again: each is a new generation.
    let g = t.c.rollback(Some(2), "admin").unwrap();
    assert_eq!((g.id, g.base, &g.hash), (4, Some(3), &h2));
    // Rolling back to what is already running changes nothing.
    let g = t.c.rollback(Some(2), "admin").unwrap();
    assert_eq!(g.id, 4);
    assert!(matches!(
        t.c.rollback(Some(9), "admin"),
        Err(Error::NotFound(9))
    ));
    // A new change after a rollback gets a fresh id and records its base.
    let mut v = example();
    v["policy"]["users->wan"]["action"] = json!("reject");
    let r = t.c.apply(v, &opts(4, None)).unwrap();
    assert_eq!((r.generation.id, r.generation.base), (5, Some(4)));
}

#[test]
fn rollback_discards_a_pending_change() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let mut v = example();
    v["policy"]["wan->self"]["action"] = json!("reject");
    t.c.apply(v.clone(), &opts(1, None)).unwrap();
    v["policy"]["users->wan"]["action"] = json!("reject");
    t.c.apply(v, &opts(2, Some(600))).unwrap();
    // The unconfirmed change never left this node: returning to its
    // revert target is no new generation.
    let g = t.c.rollback(None, "admin").unwrap();
    assert_eq!(g.id, 2);
    assert_eq!(t.c.active().unwrap(), 2);
    assert!(t.c.state().unwrap().pending.is_none());
    // Past the revert target, the rest is a new generation.
    let mut v = example();
    v["networks"]["users"]["mtu"] = json!(1400);
    t.c.apply(v, &opts(2, Some(600))).unwrap();
    let g = t.c.rollback(Some(1), "admin").unwrap();
    assert_eq!((g.id, g.base), (5, Some(2)));
    assert_eq!(g.hash, t.c.generation(1).unwrap().hash);
    assert!(t.c.state().unwrap().pending.is_none());
}

/// Issue #5: the live firewall drifts after a successful apply (rules
/// flushed, chains kept). Health, the applied hash and pair sync all see
/// it; reloading the generation (what a sparewalld restart does) clears it.
#[test]
fn live_firewall_drift_fails_readiness() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let h = t.c.health().unwrap();
    assert_eq!(h.check("nft").unwrap().level, Level::Ok);
    assert_eq!(h.check("applied").unwrap().level, Level::Ok);
    let desired = t.c.generation(1).unwrap().hash;
    assert_eq!(t.c.hashes().unwrap().1.as_deref(), Some(desired.as_str()));

    // Every rule removed, every chain kept.
    let body = t.c.system().nft_body.clone().unwrap();
    let flushed: String = body
        .lines()
        .filter(|l| {
            let l = l.trim();
            l.is_empty()
                || l.starts_with("chain ")
                || l.starts_with("type ")
                || l == "}"
                || l.starts_with("table ")
                || l.starts_with("set ")
        })
        .map(|l| format!("{l}\n"))
        .collect();
    t.c.system().nft_body = Some(flushed);
    let h = t.c.health().unwrap();
    assert_eq!(h.level, Level::Failed);
    let nft = h.check("nft").unwrap();
    assert_eq!(nft.level, Level::Failed);
    assert!(
        nft.message
            .contains("differs from what generation 1 loaded"),
        "{}",
        nft.message
    );
    assert_eq!(h.check("applied").unwrap().level, Level::Failed);
    // Config sync reports the node as not running its configuration.
    assert_eq!(t.c.hashes().unwrap().1, None);
    assert_eq!(t.c.view().unwrap().applied, None);
    let mut peer = t.c.view().unwrap();
    peer.node = "fw2".into();
    peer.applied = Some(desired);
    assert!(matches!(
        sparewall_core::pair::sync_state(&t.c.view().unwrap(), Some(&peer)),
        sparewall_core::pair::SyncState::ApplyFailed { .. }
    ));

    // Any later change reloads the drifted table, even one that does not
    // touch the firewall.
    let mut v = example();
    v["dhcp"]["lease_time"] = json!(7200);
    t.c.apply(v, &opts(1, None)).unwrap();
    let h = t.c.health().unwrap();
    assert_eq!(h.check("nft").unwrap().level, Level::Ok, "{h:?}");
    assert_eq!(h.check("applied").unwrap().level, Level::Ok);

    // The table gone entirely.
    t.c.system().nft_body = None;
    let nft = t.c.health().unwrap().check("nft").unwrap().clone();
    assert!(nft.message.contains("not loaded"), "{}", nft.message);

    // Reloading the generation restores it.
    t.c.boot(false).unwrap();
    let h = t.c.health().unwrap();
    assert_eq!(h.check("nft").unwrap().level, Level::Ok);
    assert_eq!(h.check("applied").unwrap().level, Level::Ok);
    assert_eq!(
        t.c.hashes().unwrap().1,
        Some(t.c.generation(2).unwrap().hash)
    );
}

/// The table loads but cannot be read back right after (a listing error,
/// or no table listed): the node must not claim a verified activation,
/// and must not later learn a possibly drifted table as its baseline.
/// Only a reload verifies it again (review of #17).
#[test]
fn unverifiable_load_fails_closed() {
    for mode in ["error", "absent"] {
        let mut t = setup();
        t.c.apply(example(), &opts(0, None)).unwrap();
        let set_broken = |t: &mut T, on: bool| {
            if mode == "error" {
                t.c.system().fail_nft_json = on.then(|| "nft: listing failed".to_string());
            } else {
                t.c.system().hide_nft_json = on;
            }
        };
        // A later load (here, a firewall change) whose read-back fails.
        set_broken(&mut t, true);
        let mut v = example();
        v["policy"]["wan->self"]["action"] = json!("reject");
        t.c.apply(v, &opts(1, None)).unwrap();
        let check = |t: &mut T| {
            let h = t.c.health().unwrap();
            // The fake has no links; only these two checks matter here.
            (
                h.check("nft").unwrap().level,
                h.check("nft").unwrap().message.clone(),
                h.check("applied").unwrap().level,
            )
        };
        let (level, msg, applied) = check(&mut t);
        assert_eq!(level, Level::Failed, "{mode}");
        assert_eq!(applied, Level::Failed, "{mode}");
        assert!(
            msg.contains("cannot verify the live firewall"),
            "{mode}: {msg}"
        );
        assert_eq!(t.c.hashes().unwrap().1, None, "{mode}");

        // Reads work again: still not verified, nothing learned from the
        // live table, and tampering now is not mistaken for the baseline.
        set_broken(&mut t, false);
        assert_eq!(
            check(&mut t).0,
            Level::Failed,
            "{mode}: blessed on recovery"
        );
        t.c.system().nft_body = Some("table inet sparewall {\n}\n".into());
        let (level, msg, _) = check(&mut t);
        assert_eq!(level, Level::Failed, "{mode}");
        assert!(msg.contains("cannot verify"), "{mode}: {msg}");
        assert_eq!(t.c.hashes().unwrap().1, None, "{mode}");

        // A reload records a trusted baseline; drift is detected from it.
        t.c.boot(false).unwrap();
        let (level, msg, applied) = check(&mut t);
        assert_eq!((level, applied), (Level::Ok, Level::Ok), "{mode}: {msg}");
        assert!(t.c.hashes().unwrap().1.is_some(), "{mode}");
        t.c.system().nft_body = Some("table inet sparewall {\n}\n".into());
        let (level, msg, _) = check(&mut t);
        assert_eq!(level, Level::Failed, "{mode}");
        assert!(msg.contains("live ruleset differs"), "{mode}: {msg}");
    }
}

/// Issue #6: losing a replication-only link degrades health (it never
/// fails it, which would put keepalived in FAULT and move the gateway
/// addresses); losing a link that carries traffic still fails it.
/// Sync on its own port, `syncp`, on both nodes.
fn dedicated_sync_port(v: &mut Value) {
    v["ports"]["fw1"]["syncp"] = json!({"nic": "52:54:00:aa:00:09"});
    v["ports"]["fw2"]["syncp"] = json!({"nic": "9c:6b:00:00:00:09"});
    v["networks"]["sync"]["port"] = json!("syncp");
}

/// Issue #19: replication-link health across sync topologies. Losing a
/// link that carries only replication degrades health (the pair stops
/// replicating, the gateway addresses stay); losing one that carries
/// traffic fails it; restoring either returns to ok.
#[test]
fn a_bond_member_down_degrades_health() {
    // fw2's uplink in the example is a bond of two NICs.
    let mut t = pair_node("fw2");
    t.c.apply(pair_example(), &opts(0, None)).unwrap();
    let doc =
        sparewall_config::from_value(t.c.document_value(t.c.active().unwrap()).unwrap()).unwrap();
    let m = sparewall_render::render(&doc, "fw2").unwrap().meta;
    assert_eq!(m.bonds, [("uplink".to_string(), 2)].into());
    for l in m.required_links.iter().chain(&m.replication_links) {
        t.c.system().links.insert(l.clone(), "up".into());
    }
    let bond = |t: &mut T, members: &[(&str, bool)]| {
        t.c.system().bonds.insert(
            "uplink".into(),
            members.iter().map(|(m, up)| (m.to_string(), *up)).collect(),
        );
        let h = t.c.health().unwrap();
        let c = h.check("bonds").unwrap();
        (c.level, h.level, c.message.clone())
    };
    let (check, overall, _) = bond(&mut t, &[("eth1", true), ("eth2", true)]);
    assert_eq!((check, overall), (Level::Ok, Level::Ok));
    // A member whose link is down, then one the bond no longer holds:
    // traffic still flows, so degraded, never failed.
    for (members, said) in [
        (
            &[("eth1", true), ("eth2", false)][..],
            "uplink: 1 of 2 members up (eth2 down)",
        ),
        (&[("eth1", true)][..], "uplink: 1 of 2 members up"),
    ] {
        let (check, overall, msg) = bond(&mut t, members);
        assert_eq!(
            (check, overall),
            (Level::Degraded, Level::Degraded),
            "{said}"
        );
        assert_eq!(msg, said);
    }
    // fw1's uplink is one NIC: no bonds check.
    let mut t = pair_node("fw1");
    t.c.apply(pair_example(), &opts(0, None)).unwrap();
    assert!(t.c.health().unwrap().check("bonds").is_none());
}

#[test]
fn replication_link_loss_degrades_health() {
    struct Case {
        name: &'static str,
        edit: fn(&mut Value),
        /// The links classified as replication-only.
        replication: &'static [&'static str],
    }
    let cases = [
        Case {
            name: "tagged sync on the shared trunk",
            edit: |_| {},
            replication: &["sync"],
        },
        Case {
            name: "tagged sync on a dedicated port",
            edit: dedicated_sync_port,
            replication: &["sync", "syncp"],
        },
        Case {
            name: "untagged sync on a dedicated port",
            edit: |v| {
                dedicated_sync_port(v);
                v["networks"]["sync"]["vlan"] = Value::Null;
            },
            replication: &["syncp"],
        },
        Case {
            name: "untagged sync on a dedicated active-backup bond",
            edit: |v| {
                for (node, macs) in [
                    ("fw1", ["52:54:00:aa:00:09", "52:54:00:aa:00:0a"]),
                    ("fw2", ["9c:6b:00:00:00:09", "9c:6b:00:00:00:0a"]),
                ] {
                    v["ports"][node]["syncb"] =
                        json!({"bond": {"members": macs, "mode": "active-backup"}});
                }
                v["networks"]["sync"]["port"] = json!("syncb");
                v["networks"]["sync"]["vlan"] = Value::Null;
            },
            replication: &["syncb"],
        },
        Case {
            // The trunk's own interface carries sync and the service VLANs:
            // it is required, so there is nothing replication-only.
            name: "untagged sync sharing the service trunk",
            edit: |v| {
                v["networks"]["sync"]["vlan"] = Value::Null;
            },
            replication: &[],
        },
    ];
    let meta = |t: &mut T| {
        sparewall_render::render(
            &sparewall_config::from_value(t.c.document_value(t.c.active().unwrap()).unwrap())
                .unwrap(),
            "fw1",
        )
        .unwrap()
        .meta
    };
    let all_up = |t: &mut T| {
        let m = meta(t);
        for l in m.required_links.iter().chain(&m.replication_links) {
            t.c.system().links.insert(l.clone(), "up".into());
        }
        for (bond, &n) in &m.bonds {
            let members = (0..n).map(|i| (format!("{bond}{i}"), true)).collect();
            t.c.system().bonds.insert(bond.clone(), members);
        }
    };
    let levels = |t: &mut T| {
        let h = t.c.health().unwrap();
        (
            h.check("links").unwrap().level,
            h.check("replication").map(|c| c.level),
            h.level,
        )
    };
    let message =
        |t: &mut T, check: &str| t.c.health().unwrap().check(check).unwrap().message.clone();
    for case in cases {
        let name = case.name;
        let mut t = pair_node("fw1");
        let mut v = pair_example();
        (case.edit)(&mut v);
        t.c.apply(v, &opts(0, None))
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let m = meta(&mut t);
        assert_eq!(m.replication_links, case.replication, "{name}");
        assert!(m.required_links.contains(&"uplink".to_string()), "{name}");
        for l in case.replication {
            assert!(!m.required_links.contains(&l.to_string()), "{name}: {l}");
        }
        let ok = (
            Level::Ok,
            (!case.replication.is_empty()).then_some(Level::Ok),
            Level::Ok,
        );
        all_up(&mut t);
        assert_eq!(levels(&mut t), ok, "{name}");

        for l in case.replication {
            for (state, said) in [(Some("down"), "is down"), (None, "is missing")] {
                match state {
                    Some(s) => t.c.system().links.insert(l.to_string(), s.into()),
                    None => t.c.system().links.remove(*l),
                };
                assert_eq!(
                    levels(&mut t),
                    (Level::Ok, Some(Level::Degraded), Level::Degraded),
                    "{name}: {l} {said}"
                );
                let msg = message(&mut t, "replication");
                assert!(msg.contains(&format!("{l} {said}")), "{name}: {msg}");
                all_up(&mut t);
                assert_eq!(levels(&mut t), ok, "{name}: {l} restored");
            }
        }

        // The trunk carries traffic: losing it fails health, and any
        // separate replication links still report on their own.
        for (state, said) in [(Some("down"), "is down"), (None, "is missing")] {
            match state {
                Some(s) => t.c.system().links.insert("uplink".into(), s.into()),
                None => t.c.system().links.remove("uplink"),
            };
            assert_eq!(
                levels(&mut t),
                (Level::Failed, ok.1, Level::Failed),
                "{name}: uplink {said}"
            );
            let msg = message(&mut t, "links");
            assert!(msg.contains(&format!("uplink {said}")), "{name}: {msg}");
            all_up(&mut t);
            assert_eq!(levels(&mut t), ok, "{name}: uplink restored");
        }
    }
}

#[test]
fn merge_and_patch() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let r =
        t.c.merge(
            &json!({"networks": {"users": {"mtu": 1400}}}),
            &opts(1, None),
        )
        .unwrap();
    assert_eq!(r.changed, ["network"]);
    let r =
        t.c.patch(
            &json!([{"op": "replace", "path": "/policy/wan->self/action", "value": "reject"}]),
            &opts(2, None),
        )
        .unwrap();
    assert_eq!(r.changed, ["nftables"]);
    assert_eq!(r.diff, ["~ policy.'wan->self'.action = \"reject\""]);
}

#[test]
fn validation_and_dry_run_failures_change_nothing() {
    let mut t = setup();
    let mut v = example();
    v["zones"]["users"]["networks"] = json!(["nope"]);
    assert!(matches!(
        t.c.apply(v, &opts(0, None)),
        Err(Error::Validation(_))
    ));
    let mut v = example();
    v["cluster"]["nodes"] = json!(["fw2"]);
    v["ports"] = json!({"fw2": {"uplink": {"nic": "52:54:00:aa:00:01"}}});
    v["networks"]["mgmt"]["addresses"] = json!({"fw2": "10.0.99.2/24"});
    v["networks"]["users"]["addresses"] = json!({"fw2": "192.0.2.2/24"});
    v["networks"]["guests"]["addresses"] = json!({"fw2": "198.51.100.2/24"});
    match t.c.apply(v, &opts(0, None)) {
        Err(Error::Validation(e)) => {
            assert!(
                e[0].to_string().contains("this node (fw1) is not listed"),
                "{e:?}"
            )
        }
        other => panic!("{other:?}"),
    }
    t.c.system().fail_nft_check = Some("syntax error".into());
    assert!(matches!(
        t.c.apply(example(), &opts(0, None)),
        Err(Error::Check(_))
    ));
    assert_eq!(t.c.active().unwrap(), 0);
    assert!(t.c.history(None).unwrap().is_empty());
}

#[test]
fn failed_activation_restores_previous() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    t.c.system().fail_nft_load = Some("kernel says no".into());
    let mut v = example();
    v["policy"]["wan->self"]["action"] = json!("reject");
    assert!(matches!(t.c.apply(v, &opts(1, None)), Err(Error::Apply(_))));
    assert_eq!(t.c.active().unwrap(), 1);
    assert!(matches!(
        t.c.drain_events().last(),
        Some(Event::ApplyFailed { id: 2, .. })
    ));
}

#[test]
fn dry_run_saves_nothing() {
    let mut t = setup();
    let mut o = opts(0, None);
    o.dry_run = true;
    let r = t.c.apply(example(), &o).unwrap();
    assert!(r.dry_run);
    assert_eq!(r.generation.id, 1);
    assert_eq!(t.c.active().unwrap(), 0);
    assert!(t.c.history(None).unwrap().is_empty());
}

#[test]
fn provider_check_failure_blocks_apply() {
    let mut t = setup();
    t.c.system().fail_service_check = Some("kea says no".into());
    match t.c.apply(example(), &opts(0, None)) {
        Err(Error::Check(m)) => assert!(m.contains("kea") && m.contains("kea says no"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(t.c.active().unwrap(), 0);
}

#[test]
fn services_follow_generations() {
    let mut t = setup();
    // Bootstrap runs only chrony, and sshd (as installed) for its keys.
    assert_eq!(t.c.system().running, ["chronyd.service", "sshd.service"]);
    t.c.apply(example(), &opts(0, Some(30))).unwrap();
    assert_eq!(
        t.c.system().running,
        [
            "chronyd.service",
            "sparewall-kea.service",
            "sparewall-ulogd.service",
            "sparewall-unbound.service",
            "sshd.service"
        ]
    );
    let dhcp = &t.c.system().installed[&sparewall_render::Subsystem::Dhcp];
    assert!(dhcp["kea-dhcp4.conf"].contains("192.0.2.100 - 192.0.2.199"));
    let h = t.c.health().unwrap();
    assert_eq!(h.check("services").unwrap().level, Level::Ok);
    // A DHCP-only change reloads with "dhcp" changed.
    t.c.confirm(1).unwrap();
    t.c.merge(&json!({"dhcp": {"lease_time": 7200}}), &opts(1, None))
        .unwrap();
    let last = t.c.system().log.last().unwrap().clone();
    assert!(last.ends_with("changed dhcp"), "{last}");
    // Back to bootstrap: the providers stop.
    t.c.rollback(Some(0), "admin").unwrap();
    assert_eq!(t.c.system().running, ["chronyd.service", "sshd.service"]);
}

#[test]
fn web_runs_while_enabled_and_never_fails_health() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let web = sparewall_render::web::UNIT.to_string();
    assert!(!t.c.system().running.contains(&web));
    t.c.merge(&json!({"management": {"web": true}}), &opts(1, None))
        .unwrap();
    assert!(t.c.system().running.contains(&web));
    // Down, the web UI degrades health but does not fail it: it carries
    // no traffic, so it must not move the gateway address.
    t.c.system().running.retain(|u| *u != web);
    let h = t.c.health().unwrap();
    let services = h.check("services").unwrap();
    assert_eq!(services.level, Level::Degraded, "{services:?}");
    assert!(services.message.contains(&web), "{services:?}");
    // A provider down as well fails it.
    t.c.system()
        .running
        .retain(|u| u != "sparewall-kea.service");
    assert_eq!(
        t.c.health().unwrap().check("services").unwrap().level,
        Level::Failed
    );
    t.c.merge(&json!({"management": {"web": false}}), &opts(2, None))
        .unwrap();
    assert!(!t.c.system().running.contains(&web));
}

#[test]
fn https_binding_follows_activation_and_revert() {
    use std::sync::{Arc, Mutex};
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let calls = Arc::new(Mutex::new(vec![]));
    let log = calls.clone();
    t.c.attach_https(Box::new(move |ips| {
        log.lock().unwrap().push(ips.map(<[_]>::to_vec));
        Ok(())
    }))
    .unwrap();
    let patch = json!({"management":{"listen":{"https":["mgmt"]}}});
    let mut dry = opts(1, None);
    dry.dry_run = true;
    assert_eq!(t.c.merge(&patch, &dry).unwrap().changed, ["https"]);
    assert_eq!(calls.lock().unwrap().len(), 1);
    t.c.merge(&patch, &opts(1, Some(30))).unwrap();
    t.c.rollback(Some(1), "admin").unwrap();
    assert_eq!(
        *calls.lock().unwrap(),
        vec![None, Some(vec!["10.0.99.2".parse().unwrap()]), None]
    );
}

#[test]
fn failed_https_bind_undoes_the_generation() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    t.c.attach_https(Box::new(|ips| {
        if ips.is_some() {
            Err(Error::Apply("address busy".into()))
        } else {
            Ok(())
        }
    }))
    .unwrap();
    let err =
        t.c.merge(
            &json!({"management":{"listen":{"https":["mgmt"]}}}),
            &opts(1, None),
        )
        .unwrap_err();
    assert!(err.to_string().contains("address busy"), "{err}");
    assert_eq!(t.c.active().unwrap(), 1);
}

#[test]
fn a_failed_https_attach_is_not_kept() {
    use std::sync::{Arc, Mutex};
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let calls = Arc::new(Mutex::new(vec![]));
    let log = calls.clone();
    let err =
        t.c.attach_https(Box::new(move |ips| {
            log.lock().unwrap().push(ips.map(<[_]>::to_vec));
            Err(Error::Apply("address busy".into()))
        }))
        .unwrap_err();
    assert!(err.to_string().contains("address busy"), "{err}");
    // Nothing is attached, so the activation doesn't bind.
    t.c.merge(
        &json!({"management":{"listen":{"https":["mgmt"]}}}),
        &opts(1, None),
    )
    .unwrap();
    assert_eq!(calls.lock().unwrap().len(), 1);
    // sparewalld's retry binds what is live by then.
    let log = calls.clone();
    t.c.attach_https(Box::new(move |ips| {
        log.lock().unwrap().push(ips.map(<[_]>::to_vec));
        Ok(())
    }))
    .unwrap();
    assert_eq!(
        *calls.lock().unwrap(),
        vec![None, Some(vec!["10.0.99.2".parse().unwrap()])]
    );
}

#[test]
fn ssh_password_opt_in_reloads_sshd() {
    use sparewall_render::Subsystem;
    let mut t = setup();
    let conf = |t: &mut T| t.c.system().installed[&Subsystem::Ssh]["sparewall.conf"].clone();
    assert!(conf(&mut t).contains("PasswordAuthentication no"));
    t.c.apply(example(), &opts(0, None)).unwrap();
    assert!(conf(&mut t).contains("PasswordAuthentication no"));
    // Opting in is a change like any other, with a confirm window.
    t.c.merge(
        &json!({"management": {"ssh": {"password": true}}}),
        &opts(1, Some(30)),
    )
    .unwrap();
    assert!(conf(&mut t).contains("PasswordAuthentication yes"));
    let last = t.c.system().log.last().unwrap().clone();
    assert!(last.ends_with("changed ssh"), "{last}");
    // Rolling back turns it off, and sshd is reloaded again.
    t.c.rollback(Some(1), "admin").unwrap();
    assert!(conf(&mut t).contains("PasswordAuthentication no"));
    let last = t.c.system().log.last().unwrap().clone();
    assert!(last.ends_with("changed ssh"), "{last}");
}

#[test]
fn backup_and_restore_drill() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    t.c.merge(
        &json!({"networks": {"users": {"mtu": 1400}}}),
        &opts(1, None),
    )
    .unwrap();
    let out = tempfile::tempdir().unwrap();
    let leases = out.path().join("leases.csv");
    std::fs::write(&leases, "address,hwaddr\n192.0.2.100,52:54:00:00:00:01\n").unwrap();
    let src = sparewall_core::backup::Sources {
        leases: Some(leases.clone()),
        out_dir: out.path().join("backups"),
        image_digest: Some("ghcr.io/sparewall/sparewall@sha256:abc".into()),
    };
    use sparewall_core::secrets::SecretClass;
    t.c.secret_set("vpn-office", b"the vpn key", SecretClass::Cluster)
        .unwrap();
    t.c.secret_set("local", b"never leaves", SecretClass::Node)
        .unwrap();
    // Without a backup password the secrets stay out of the bundle.
    let (bundle, _) = t.c.backup(&src, 20).unwrap();
    assert!(
        sparewall_core::backup::manifest(&bundle)
            .unwrap()
            .secrets
            .is_empty()
    );
    let e = sparewall_core::backup::check_password(&bundle, b"hunter2").unwrap_err();
    assert!(e.to_string().contains("no secrets"), "{e}");
    std::fs::remove_file(&bundle).unwrap();
    t.c.secret_set("backup-password", b"hunter2", SecretClass::Cluster)
        .unwrap();
    let (bundle, digest) = t.c.backup(&src, 20).unwrap();
    assert_eq!(digest.len(), 64);
    let m = sparewall_core::backup::manifest(&bundle).unwrap();
    assert_eq!(
        (m.active, m.generations.clone(), m.leases),
        (2, vec![1, 2], true)
    );
    assert_eq!(m.secrets, ["backup-password", "vpn-office"]);
    // The password can be checked against the newest bundle, which
    // changes nothing.
    assert_eq!(
        sparewall_core::backup::newest(&src.out_dir).as_deref(),
        Some(bundle.as_path())
    );
    assert_eq!(
        sparewall_core::backup::check_password(&bundle, b"hunter2").unwrap(),
        ["backup-password", "vpn-office"]
    );
    let e = sparewall_core::backup::check_password(&bundle, b"hunter2\r").unwrap_err();
    assert!(e.to_string().contains("wrong backup password"), "{e}");
    assert_eq!(
        sparewall_core::backup::newest(&out.path().join("none")),
        None
    );

    // Both nodes lost: restore onto a fresh state directory. A wrong
    // password changes nothing.
    let fresh = tempfile::tempdir().unwrap();
    let restored_leases = fresh.path().join("kea-leases4.csv");
    let r = sparewall_core::backup::restore(
        &bundle,
        fresh.path(),
        Some(&restored_leases),
        Some(b"hunter3"),
    );
    assert!(r.is_err());
    assert!(!fresh.path().join("state.json").exists());
    let (_, secrets) = sparewall_core::backup::restore(
        &bundle,
        fresh.path(),
        Some(&restored_leases),
        Some(b"hunter2"),
    )
    .unwrap();
    let mut fake = Fake::default();
    for s in &secrets {
        use sparewall_core::System;
        let blob = fake.encrypt(&s.info.name, &s.value).unwrap();
        sparewall_core::secrets::store_encrypted(fresh.path(), &s.info, &blob).unwrap();
    }
    assert!(
        std::fs::read_to_string(&restored_leases)
            .unwrap()
            .contains("192.0.2.100")
    );
    let mut c = Coordinator::new(
        Store::open(fresh.path()).unwrap(),
        Fake::default(),
        identity(),
    );
    assert_eq!(c.boot(false).unwrap(), 2);
    assert_eq!(
        c.document_value(2).unwrap()["networks"]["users"]["mtu"],
        1400
    );
    assert_eq!(
        c.secret_get("vpn-office").unwrap().as_deref(),
        Some(&b"the vpn key"[..])
    );
    assert_eq!(c.secret_get("local").unwrap(), None);
    assert_eq!(
        c.health().unwrap().check("applied").unwrap().level,
        Level::Ok
    );
    // Older generations come back too, and re-render on demand.
    let g = c.rollback(None, "admin").unwrap();
    assert_eq!((g.id, &g.hash), (3, &c.generation(1).unwrap().hash));
    assert_eq!(c.history(None).unwrap().len(), 3);
}

fn pair_example() -> Value {
    let text = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/pair.yaml"
    ))
    .unwrap();
    let mut v = sparewall_config::parse_value(&text, sparewall_config::Format::Yaml).unwrap();
    // The example's peer has a preshared key (#498), a secret these
    // nodes don't hold; the tests that want one set their own.
    v["vpn"]["roadwarrior"]["peers"]["alice-laptop"]
        .as_object_mut()
        .unwrap()
        .remove("preshared_key");
    v
}

fn pair_node(name: &str) -> T {
    let dir = tempfile::tempdir().unwrap();
    let mut id = identity();
    id.node = name.into();
    let mut c = Coordinator::new(Store::open(dir.path()).unwrap(), Fake::default(), id);
    c.boot(false).unwrap();
    T { _dir: dir, c }
}

#[test]
fn pair_push_conflict_and_sync_from() {
    use sparewall_core::pair::{SyncState, push_plan, sync_state};
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    a.c.apply(v.clone(), &opts(1, None)).unwrap();

    // b is two generations behind; push them in order.
    let (va, vb) = (a.c.view().unwrap(), b.c.view().unwrap());
    assert_eq!(sync_state(&va, Some(&vb)), SyncState::PeerBehind);
    for id in push_plan(&va, vb.active, &vb.desired).unwrap() {
        let g = a.c.generation(id).unwrap();
        b.c.receive(&g, a.c.document_value(id).unwrap(), PeerGate::Immediate)
            .unwrap();
    }
    assert_eq!(b.c.active().unwrap(), 2);
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
    // Pushing the same generation again is harmless.
    b.c.receive(
        &a.c.generation(2).unwrap(),
        a.c.document_value(2).unwrap(),
        PeerGate::Immediate,
    )
    .unwrap();

    // Both sides change while apart: generation 3 differs.
    v["networks"]["users"]["mtu"] = json!(1300);
    a.c.apply(v.clone(), &opts(2, None)).unwrap();
    v["networks"]["users"]["mtu"] = json!(1200);
    b.c.apply(v, &opts(2, None)).unwrap();
    let (va, vb) = (a.c.view().unwrap(), b.c.view().unwrap());
    assert_eq!(sync_state(&va, Some(&vb)), SyncState::Diverged);
    let g3 = a.c.generation(3).unwrap();
    assert!(matches!(
        b.c.receive(&g3, a.c.document_value(3).unwrap(), PeerGate::Immediate),
        Err(Error::Conflict { current: 3 })
    ));
    // `sync --from fw1` on fw2: fw2's own generation 3 is set aside.
    b.c.adopt(&g3, a.c.document_value(3).unwrap(), PeerGate::Immediate)
        .unwrap();
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
    assert_eq!(
        b.c.document_value(3).unwrap()["networks"]["users"]["mtu"],
        1300
    );
    let aside: Vec<_> = std::fs::read_dir(b.c.store().root().join("generations"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.starts_with("3.diverged-"))
        .collect();
    assert_eq!(aside.len(), 1);
    // A tampered push is refused.
    let mut bad = a.c.generation(3).unwrap();
    bad.id = 4;
    bad.base = Some(3);
    bad.hash = "0".repeat(64);
    assert!(matches!(
        b.c.receive(&bad, a.c.document_value(3).unwrap(), PeerGate::Immediate),
        Err(Error::Validation(_))
    ));
}

/// One background sync pass from `from` towards `to`, as sparewalld does
/// it: push only when `to` is behind; only the last generation runs there.
/// Returns the state `from` saw.
fn sync_pass(from: &mut T, to: &mut T) -> sparewall_core::pair::SyncState {
    use sparewall_core::pair::{SyncState, push_plan, sync_state};
    let (vf, vt) = (from.c.view().unwrap(), to.c.view().unwrap());
    let state = sync_state(&vf, Some(&vt));
    if state == SyncState::PeerBehind {
        let plan = push_plan(&vf, vt.active, &vt.desired).unwrap();
        let last = *plan.last().unwrap();
        for id in plan {
            let g = from.c.generation(id).unwrap();
            let v = from.c.document_value(id).unwrap();
            if id == last {
                to.c.receive(&g, v, PeerGate::Immediate).unwrap();
            } else {
                to.c.receive_history(&g, v).unwrap();
            }
        }
    }
    state
}

/// Issue #4: both nodes confirm generation 2, one rolls back, and
/// background sync must carry the rollback to the peer rather than push
/// generation 2 back. Either node may roll back.
#[test]
fn pair_rollback_is_not_undone_by_sync() {
    use sparewall_core::pair::{SyncState, sync_state};
    for roller in ["fw1", "fw2"] {
        let mut a = pair_node("fw1");
        let mut b = pair_node("fw2");
        a.c.apply(pair_example(), &opts(0, None)).unwrap();
        let mut v = pair_example();
        v["networks"]["users"]["mtu"] = json!(1400);
        a.c.apply(v, &opts(1, None)).unwrap();
        sync_pass(&mut a, &mut b);
        assert_eq!(b.c.active().unwrap(), 2);
        let h1 = a.c.generation(1).unwrap().hash;

        let (r, other) = if roller == "fw1" {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let g = r.c.rollback(None, "admin").unwrap();
        assert_eq!((g.id, &g.hash), (3, &h1), "{roller}");
        // Both directions of background sync, several times over.
        for _ in 0..3 {
            assert_ne!(
                sync_pass(other, r),
                SyncState::PeerBehind,
                "{roller}: the peer pushed"
            );
            sync_pass(r, other);
        }
        for n in [&*r, &*other] {
            assert_eq!(n.c.active().unwrap(), 3, "{roller}");
            assert_eq!(n.c.generation(3).unwrap().hash, h1, "{roller}");
            assert!(
                n.c.document_value(3).unwrap()["networks"]["users"]
                    .get("mtu")
                    .is_none()
            );
            // The rolled-back configuration stays in history.
            assert_eq!(
                n.c.history(None)
                    .unwrap()
                    .iter()
                    .map(|g| g.id)
                    .collect::<Vec<_>>(),
                [3, 2, 1],
                "{roller}"
            );
        }
        assert_eq!(
            sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
            SyncState::InSync,
            "{roller}"
        );
    }
}

/// The peer misses a change, then the rollback of it: the content the peer
/// runs is already right, but its history is not, so it is still behind.
/// It catches up without ever running the rolled-back generation, and a
/// later ordinary change on it is no divergence (review of #16).
#[test]
fn pair_rollback_of_a_change_the_peer_missed() {
    use sparewall_core::pair::{SyncState, sync_state};
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    sync_pass(&mut a, &mut b);
    assert_eq!(b.c.active().unwrap(), 1);
    // b is away while a makes generation 2 and rolls it back.
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    a.c.apply(v, &opts(1, None)).unwrap();
    a.c.rollback(None, "admin").unwrap();
    assert_eq!(a.c.active().unwrap(), 3);
    let (va, vb) = (a.c.view().unwrap(), b.c.view().unwrap());
    assert_eq!(va.desired, vb.desired, "same content");
    assert_eq!(sync_state(&va, Some(&vb)), SyncState::PeerBehind);
    assert_eq!(sync_state(&vb, Some(&va)), SyncState::LocalBehind);

    b.c.drain_events();
    let installed_before = b.c.system().log.len();
    sync_pass(&mut a, &mut b);
    assert_eq!(b.c.active().unwrap(), 3);
    let ids: Vec<u64> = b.c.history(None).unwrap().iter().map(|g| g.id).collect();
    assert_eq!(ids, [3, 2, 1], "b has the whole history");
    // Generation 2 was stored, never run.
    for e in b.c.drain_events() {
        assert!(!matches!(e, Event::Applied { id: 2, .. }), "{e:?}");
    }
    // Generations 1 and 3 have the same content, so going from 1 to 3
    // reloads nothing; running 2 on the way (an MTU change) would have.
    assert!(
        !b.c.system().log[installed_before..]
            .iter()
            .any(|l| l.starts_with("networkd")),
        "b ran the rolled-back generation: {:?}",
        &b.c.system().log[installed_before..]
    );
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );

    // An ordinary change on b afterwards is pushed to a, not divergence.
    let mut v = b.c.document_value(3).unwrap();
    v["networks"]["users"]["mtu"] = json!(1300);
    b.c.apply(v, &opts(3, None)).unwrap();
    assert_eq!(sync_pass(&mut b, &mut a), SyncState::PeerBehind);
    assert_eq!(a.c.active().unwrap(), 4);
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
}

/// Nodes that applied the same document independently, with unrelated
/// histories, stay in sync (how a pair is formed).
#[test]
fn same_content_with_unrelated_histories_is_in_sync() {
    use sparewall_core::pair::{SyncState, sync_state};
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    a.c.apply(v, &opts(0, None)).unwrap();
    a.c.apply(pair_example(), &opts(1, None)).unwrap();
    b.c.apply(pair_example(), &opts(0, None)).unwrap();
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
}

/// A rollback made while the peer was away is an ordinary change: it
/// reaches the peer when it returns, unless the peer changed too, which
/// is divergence for `sync --from` to resolve.
#[test]
fn pair_rollback_with_the_peer_away() {
    use sparewall_core::pair::{SyncState, sync_state};
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    a.c.apply(v, &opts(1, None)).unwrap();
    sync_pass(&mut a, &mut b);

    // b was away; when it returns it takes the rollback.
    a.c.rollback(None, "admin").unwrap();
    assert_eq!(sync_pass(&mut a, &mut b), SyncState::PeerBehind);
    assert_eq!(b.c.active().unwrap(), 3);

    // Both change while apart: a rolls back, b makes another change.
    a.c.rollback(Some(2), "admin").unwrap();
    let mut v = b.c.document_value(3).unwrap();
    v["networks"]["users"]["mtu"] = json!(1300);
    b.c.apply(v, &opts(3, None)).unwrap();
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::Diverged
    );
    // Nothing merges by itself; an admin picks a side.
    for _ in 0..2 {
        sync_pass(&mut a, &mut b);
        sync_pass(&mut b, &mut a);
    }
    assert_ne!(
        a.c.generation(4).unwrap().hash,
        b.c.generation(4).unwrap().hash
    );
    let g = a.c.generation(4).unwrap();
    b.c.adopt(&g, a.c.document_value(4).unwrap(), PeerGate::Immediate)
        .unwrap();
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
}

/// Two paired nodes both running generation 1; `a` has made generation
/// 2, which changes the firewall, links and a provider, and `b` has not
/// received it yet.
fn peers_with_change() -> (T, T, Generation, Value) {
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let g1 = a.c.generation(1).unwrap();
    b.c.receive(&g1, a.c.document_value(1).unwrap(), PeerGate::Immediate)
        .unwrap();
    let mut v = pair_example();
    v["policy"]["wan->self"]["action"] = json!("reject");
    v["networks"]["users"]["mtu"] = json!(1400);
    v["dhcp"]["lease_time"] = json!(7200);
    a.c.apply(v, &opts(1, None)).unwrap();
    let g2 = a.c.generation(2).unwrap();
    let v2 = a.c.document_value(2).unwrap();
    (a, b, g2, v2)
}

/// What `b` runs: its firewall script, networkd files and providers.
fn running(t: &mut T) -> (Option<String>, String, Vec<String>) {
    let s = t.c.system();
    (
        s.nft_body.clone(),
        format!("{:?}", s.network),
        s.running.clone(),
    )
}

/// Issue #7: a peer generation that fails partway through activation
/// (after the firewall loaded, or links changed, or at the provider
/// reload) leaves the previous generation running, and is rejected
/// rather than retried into the same failure.
#[test]
fn failed_peer_activation_restores_the_previous_generation() {
    for stage in ["nft load", "link changes", "provider reload"] {
        let (mut a, mut b, g2, v2) = peers_with_change();
        let before = running(&mut b);
        let fail = Some(format!("injected failure at {stage}"));
        // A transient failure partway through: restoring generation 1 works.
        b.c.system().fail_once = true;
        match stage {
            "nft load" => b.c.system().fail_nft_load = fail,
            "link changes" => b.c.system().fail_networkd_apply = fail,
            _ => b.c.system().fail_services_apply = fail,
        }
        let e =
            b.c.receive(&g2, v2.clone(), PeerGate::PeerConfirms)
                .unwrap_err();
        assert!(e.to_string().contains("injected failure"), "{stage}: {e}");
        assert_eq!(b.c.active().unwrap(), 1, "{stage}");
        assert!(b.c.state().unwrap().pending.is_none(), "{stage}");
        // Back on generation 1 everywhere, and the failure cleared itself.
        assert!(
            b.c.system().fail_nft_load.is_none()
                && b.c.system().fail_networkd_apply.is_none()
                && b.c.system().fail_services_apply.is_none()
        );
        assert_eq!(
            running(&mut b),
            before,
            "{stage}: generation 1 not restored"
        );
        let h = b.c.health().unwrap();
        assert_eq!(h.check("applied").unwrap().level, Level::Ok, "{stage}");
        let r = h.check("peer-generation").unwrap();
        assert_eq!(r.level, Level::Degraded, "{stage}");
        assert!(
            r.message.contains("activating it failed"),
            "{stage}: {}",
            r.message
        );

        // The same generation is refused without another attempt.
        let tries = b.c.system().log.len();
        let e =
            b.c.receive(&g2, v2.clone(), PeerGate::PeerConfirms)
                .unwrap_err();
        assert!(e.to_string().contains("was rejected here"), "{stage}: {e}");
        assert_eq!(b.c.system().log.len(), tries, "{stage}: activated again");

        // A newer generation replaces it (2 goes to history, 3 runs).
        let mut v = v2.clone();
        v["dhcp"]["lease_time"] = json!(3600);
        a.c.apply(v, &opts(2, None)).unwrap();
        b.c.receive_history(&g2, v2.clone()).unwrap();
        let g3 = a.c.generation(3).unwrap();
        b.c.receive(&g3, a.c.document_value(3).unwrap(), PeerGate::PeerConfirms)
            .unwrap();
        b.c.confirm_received(3).unwrap();
        assert_eq!(b.c.active().unwrap(), 3, "{stage}");
        assert!(b.c.state().unwrap().rejected.is_none(), "{stage}");
    }
}

/// A gated generation runs pending, is not reported applied (the pair
/// is "applying"), and is confirmed by the pusher.
#[test]
fn peer_generation_waits_for_the_pushers_confirmation() {
    use sparewall_core::pair::{SyncState, sync_state};
    let (mut a, mut b, g2, v2) = peers_with_change();
    b.c.receive(&g2, v2, PeerGate::PeerConfirms).unwrap();
    let st = b.c.state().unwrap();
    assert_eq!(st.active, 2);
    assert_eq!(st.confirmed, 1);
    let p = st.pending.unwrap();
    assert!(p.from_peer);
    assert_eq!(p.revert_to, 1);
    let vb = b.c.view().unwrap();
    assert_eq!((vb.applied, vb.applying), (None, true));
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::Applying
    );
    let h = b.c.health().unwrap();
    assert!(
        h.check("confirm")
            .unwrap()
            .message
            .contains("unless the peer confirms it"),
        "{h:?}"
    );
    b.c.confirm_received(2).unwrap();
    // A repeated confirmation is fine.
    b.c.confirm_received(2).unwrap();
    let st = b.c.state().unwrap();
    assert_eq!((st.active, st.confirmed, st.pending), (2, 2, None));
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
}

/// The pusher never confirms (the change cut the sync tunnel): at the
/// deadline the receiver returns to the previous generation and rejects
/// the pushed one.
#[test]
fn unconfirmed_peer_generation_reverts_at_its_deadline() {
    let (_a, mut b, g2, v2) = peers_with_change();
    let before = running(&mut b);
    b.c.receive(&g2, v2.clone(), PeerGate::PeerConfirms)
        .unwrap();
    let deadline = b.c.state().unwrap().pending.unwrap().deadline;
    assert_eq!(b.c.tick(deadline - 1).unwrap(), None);
    assert_eq!(b.c.tick(deadline).unwrap(), Some(1));
    let st = b.c.state().unwrap();
    assert_eq!((st.active, st.confirmed, st.pending), (1, 1, None));
    assert_eq!(running(&mut b), before);
    assert!(
        st.rejected
            .unwrap()
            .reason
            .contains("did not confirm it in time")
    );
    assert!(
        b.c.receive(&g2, v2.clone(), PeerGate::PeerConfirms)
            .is_err()
    );
    // An explicit sync retries it.
    b.c.adopt(&g2, v2, PeerGate::PeerConfirms).unwrap();
    assert_eq!(b.c.active().unwrap(), 2);
    b.c.confirm_received(2).unwrap();
}

/// The receiver's daemon restarts during the window: the revert deadline
/// is in the persisted state, and booting returns to the previous
/// generation; the pusher then pushes again (not rejected).
#[test]
fn restart_during_the_window_reverts_and_allows_a_retry() {
    let (_a, mut b, g2, v2) = peers_with_change();
    b.c.receive(&g2, v2.clone(), PeerGate::PeerConfirms)
        .unwrap();
    let mut id = identity();
    id.node = "fw2".into();
    let mut c = Coordinator::new(Store::open(b._dir.path()).unwrap(), Fake::default(), id);
    assert_eq!(c.boot(false).unwrap(), 1);
    let st = c.state().unwrap();
    assert_eq!((st.active, st.pending, st.rejected), (1, None, None));
    c.receive(&g2, v2, PeerGate::PeerConfirms).unwrap();
    c.confirm_received(2).unwrap();
    assert_eq!(c.state().unwrap().confirmed, 2);
}

/// Confirmation needs the generation to fail no health check that did
/// not fail before it ran (here, a required link it adds never appears);
/// until then it stays pending, and reverts at the deadline.
#[test]
fn peer_generation_that_breaks_health_is_not_confirmed() {
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    b.c.receive(
        &a.c.generation(1).unwrap(),
        a.c.document_value(1).unwrap(),
        PeerGate::Immediate,
    )
    .unwrap();
    // Every link generation 1 needs is up on b.
    let r = sparewall_render::render(
        &sparewall_config::from_value(b.c.document_value(1).unwrap()).unwrap(),
        "fw2",
    )
    .unwrap();
    for l in r
        .meta
        .required_links
        .iter()
        .chain(&r.meta.replication_links)
    {
        b.c.system().links.insert(l.clone(), "up".into());
    }
    assert_eq!(
        b.c.health().unwrap().check("links").unwrap().level,
        Level::Ok
    );
    let mut v = pair_example();
    v["networks"]["lab"] = json!({"port": "uplink", "vlan": 30,
        "addresses": {"fw1": "198.51.100.2/24", "fw2": "198.51.100.3/24"}});
    v["zones"]["lab"] = json!({"networks": ["lab"]});
    a.c.apply(v, &opts(1, None)).unwrap();
    b.c.receive(
        &a.c.generation(2).unwrap(),
        a.c.document_value(2).unwrap(),
        PeerGate::PeerConfirms,
    )
    .unwrap();
    let e = b.c.confirm_received(2).unwrap_err();
    assert!(e.to_string().contains("link lab"), "{e}");
    assert!(b.c.state().unwrap().pending.is_some(), "still pending");
    let deadline = b.c.state().unwrap().pending.unwrap().deadline;
    assert_eq!(b.c.tick(deadline).unwrap(), Some(1));
    assert!(b.c.state().unwrap().rejected.is_some());
}

/// Mark every link generation `id` needs on `t` up, except `down`.
fn links_up_except(t: &mut T, id: u64, down: &[&str]) {
    let r = sparewall_render::render(
        &sparewall_config::from_value(t.c.document_value(id).unwrap()).unwrap(),
        t.c.node(),
    )
    .unwrap();
    for l in r
        .meta
        .required_links
        .iter()
        .chain(&r.meta.replication_links)
    {
        let state = if down.contains(&l.as_str()) {
            "down"
        } else {
            "up"
        };
        t.c.system().links.insert(l.clone(), state.into());
    }
}

/// `b` runs generation 1 from `a`; `a` has generation 2, made from
/// `change` applied to the pair example.
fn peers_with(change: impl Fn(&mut Value)) -> (T, T, Generation, Value) {
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    b.c.receive(
        &a.c.generation(1).unwrap(),
        a.c.document_value(1).unwrap(),
        PeerGate::Immediate,
    )
    .unwrap();
    let mut v = pair_example();
    change(&mut v);
    a.c.apply(v, &opts(1, None)).unwrap();
    let g2 = a.c.generation(2).unwrap();
    let v2 = a.c.document_value(2).unwrap();
    (a, b, g2, v2)
}

fn add_lab(v: &mut Value) {
    v["networks"]["lab"] = json!({"port": "uplink", "vlan": 30,
        "addresses": {"fw1": "198.51.100.2/24", "fw2": "198.51.100.3/24"}});
    v["zones"]["lab"] = json!({"networks": ["lab"]});
}

/// A link already down when the generation ran does not excuse a new
/// one: the gate compares failed resources, not check names (review of
/// #20).
#[test]
fn a_known_fault_does_not_hide_a_new_one() {
    let (_a, mut b, g2, v2) = peers_with(add_lab);
    links_up_except(&mut b, 1, &["wan"]);
    assert_eq!(
        b.c.health().unwrap().check("links").unwrap().level,
        Level::Failed
    );
    b.c.receive(&g2, v2, PeerGate::PeerConfirms).unwrap();
    // wan recovers; lab, which generation 2 needs, never appears.
    b.c.system().links.insert("wan".into(), "up".into());
    let msg =
        b.c.health()
            .unwrap()
            .check("links")
            .unwrap()
            .message
            .clone();
    assert_eq!(msg, "lab is missing");
    let e = b.c.confirm_received(2).unwrap_err();
    assert!(e.to_string().contains("link lab"), "{e}");
    let st = b.c.state().unwrap();
    assert_eq!((st.confirmed, st.pending.is_some()), (1, true));
}

/// An unchanged fault from before is tolerated: a change can still land
/// on a node with a link down.
#[test]
fn an_unchanged_fault_is_tolerated() {
    let (_a, mut b, g2, v2) = peers_with(|v| v["dhcp"]["lease_time"] = json!(7200));
    links_up_except(&mut b, 1, &["wan"]);
    b.c.receive(&g2, v2, PeerGate::PeerConfirms).unwrap();
    assert_eq!(
        b.c.health().unwrap().check("links").unwrap().level,
        Level::Failed
    );
    b.c.confirm_received(2).unwrap();
    assert_eq!(b.c.state().unwrap().confirmed, 2);
}

/// Status, metrics and health agree with the peer view: a pushed
/// generation is not applied before the peer confirms it, is after, and
/// after a timeout the previous generation is (review of #20).
#[test]
fn status_and_metrics_wait_for_the_peers_confirmation() {
    let applied_metric = |t: &mut T| {
        t.c.metrics()
            .unwrap()
            .lines()
            .find_map(|l| {
                l.strip_prefix("sparewall_config_applied ")
                    .map(str::to_string)
            })
            .unwrap()
    };
    for outcome in ["confirmed", "timed out"] {
        let (_a, mut b, g2, v2) = peers_with(|v| v["dhcp"]["lease_time"] = json!(7200));
        let h1 = b.c.generation(1).unwrap().hash;
        links_up_except(&mut b, 1, &[]);
        b.c.receive(&g2, v2, PeerGate::PeerConfirms).unwrap();
        assert_eq!(b.c.hashes().unwrap().1, None, "{outcome}");
        assert_eq!(applied_metric(&mut b), "0", "{outcome}");
        let h = b.c.health().unwrap();
        let applied = h.check("applied").unwrap();
        assert_eq!(applied.level, Level::Degraded, "{outcome}");
        assert!(
            applied.message.contains("awaiting its confirmation"),
            "{}",
            applied.message
        );
        // Waiting is not a failure (it would block its own confirmation
        // and lower VRRP priority).
        assert_ne!(h.level, Level::Failed, "{outcome}: {h:?}");
        if outcome == "confirmed" {
            b.c.confirm_received(2).unwrap();
            assert_eq!(b.c.hashes().unwrap().1, Some(g2.hash.clone()));
            assert_eq!(applied_metric(&mut b), "1");
            assert_eq!(
                b.c.health().unwrap().check("applied").unwrap().level,
                Level::Ok
            );
        } else {
            let deadline = b.c.state().unwrap().pending.unwrap().deadline;
            b.c.tick(deadline).unwrap();
            assert_eq!(b.c.hashes().unwrap().1, Some(h1));
            assert_eq!(applied_metric(&mut b), "1");
            assert_eq!(
                b.c.health().unwrap().check("applied").unwrap().level,
                Level::Ok
            );
        }
    }
}

/// The other end of a site-to-site peer (#148): the site's own tunnel
/// address and listen port, and this side's tunnel and networks (not
/// the WAN or the sync network).
#[test]
fn vpn_site_config() {
    let mut a = pair_node("fw1");
    let mut doc = pair_example();
    doc["vpn"]["roadwarrior"]["peers"]["office-b"] = json!({
        "public_key": "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=",
        "endpoint": "office-b.example.net:51821",
        "addresses": ["10.99.0.20/32", "192.168.20.0/24"],
        "keepalive": 10,
    });
    a.c.apply(doc, &opts(0, None)).unwrap();
    let cfg = a.c.vpn_client_config(None, "office-b", None).unwrap();
    assert!(cfg.starts_with("# Sparewall site-to-site"), "{cfg}");
    assert!(
        cfg.contains("Address = 10.99.0.20/32\nListenPort = 51821\n"),
        "{cfg}"
    );
    assert!(cfg.contains("Endpoint = vpn.example.org:51820"), "{cfg}");
    assert!(
        cfg.contains("AllowedIPs = 10.99.0.0/24, 10.0.99.0/24, 192.0.2.0/24\n"),
        "{cfg}"
    );
    assert!(cfg.contains("PersistentKeepalive = 10"), "{cfg}");
    assert!(!cfg.contains("DNS ="), "{cfg}");
}

#[test]
fn vpn_keys_and_client_config() {
    let mut a = pair_node("fw1");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    // The key is installed exactly where the rendered netdev reads it
    // (they once disagreed, and networkd never created the interface).
    let netdev = &a.c.system().network["50-sparewall-roadwarrior.netdev"];
    let path = netdev
        .lines()
        .find_map(|l| l.strip_prefix("PrivateKeyFile="))
        .unwrap()
        .to_string();
    let file = path
        .strip_prefix(&format!("{}/", sparewall_render::KEY_DIR))
        .unwrap();
    assert!(
        a.c.system().runtime_keys.contains_key(file),
        "netdev reads {path}; installed: {:?}",
        a.c.system().runtime_keys.keys().collect::<Vec<_>>()
    );
    let cfg = a.c.vpn_client_config(None, "alice-laptop", None).unwrap();
    assert!(cfg.contains("Endpoint = vpn.example.org:51820"), "{cfg}");
    assert!(cfg.contains("Address = 10.99.0.10/32"), "{cfg}");
    // One of the extra ports the example's instance is also reached on.
    let cfg =
        a.c.vpn_client_config(None, "alice-laptop", Some(53))
            .unwrap();
    assert!(cfg.contains("Endpoint = vpn.example.org:53"), "{cfg}");
    assert!(
        a.c.vpn_client_config(None, "alice-laptop", Some(9))
            .is_err()
    );
    // The key is generated once; a peer receives it rather than making one.
    let shared = a.c.cluster_secrets().unwrap();
    assert_eq!(shared.len(), 1);
    let mut b = pair_node("fw2");
    assert_eq!(b.c.receive_secrets(shared).unwrap(), ["vpn-roadwarrior"]);
    b.c.receive(
        &a.c.generation(1).unwrap(),
        a.c.document_value(1).unwrap(),
        PeerGate::Immediate,
    )
    .unwrap();
    assert_eq!(b.c.system().keys_made, 0);
    assert_eq!(
        b.c.vpn_public_key("roadwarrior").unwrap(),
        a.c.vpn_public_key("roadwarrior").unwrap()
    );
}

/// A VPN client's key (#149): referenced before it is set, the change
/// applies with a warning and health says the tunnel cannot come up; set,
/// it is installed where the netdev reads it and the interface recreated.
#[test]
fn vpn_client_key() {
    use sparewall_core::secrets::SecretClass;
    let mut doc = pair_example();
    doc["zones"]["egress"] = json!({});
    doc["vpn_clients"] = json!({"egress": {
        "private_key": "secret:provider-key",
        "addresses": ["10.64.12.34/32"],
        "zone": "egress",
        "peer": {"public_key": "HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=",
                 "endpoint": "nl1.provider.example:51820"},
        "route": {"networks": ["users"]},
    }});
    let mut a = pair_node("fw1");
    let r = a.c.apply(doc, &opts(0, None)).unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("vpn_clients.egress: its private key")),
        "{:?}",
        r.warnings
    );
    assert_eq!(
        a.c.health().unwrap().check("vpn").unwrap().level,
        Level::Degraded
    );
    a.c.secret_set("provider-key", b"the key", SecretClass::Cluster)
        .unwrap();
    a.c.refresh_runtime_secrets(&["provider-key".to_string()])
        .unwrap();
    let netdev = &a.c.system().network["50-sparewall-egress.netdev"];
    let path = netdev
        .lines()
        .find_map(|l| l.strip_prefix("PrivateKeyFile="))
        .unwrap()
        .to_string();
    let file = path
        .strip_prefix(&format!("{}/", sparewall_render::KEY_DIR))
        .unwrap();
    assert_eq!(
        a.c.system().runtime_keys.get(file).map(Vec::as_slice),
        Some(&b"the key"[..])
    );
    assert!(a.c.system().log.iter().any(|l| l == "recreate egress"));
    assert!(a.c.health().unwrap().check("vpn").is_none());
}

#[test]
fn vpn_preshared_keys() {
    use sparewall_core::secrets::SecretClass;
    let mut doc = pair_example();
    doc["vpn"]["roadwarrior"]["peers"]["alice-laptop"]["preshared_key"] = json!("secret:psk-alice");
    let mut a = pair_node("fw1");
    // Referenced before it is set: applied, with a warning, and health
    // says the peer cannot connect.
    let r = a.c.apply(doc.clone(), &opts(0, None)).unwrap();
    assert!(
        r.warnings.iter().any(|w| w.contains("psk-alice")),
        "{:?}",
        r.warnings
    );
    assert_eq!(
        a.c.health().unwrap().check("vpn").unwrap().level,
        Level::Degraded
    );
    assert!(a.c.vpn_client_config(None, "alice-laptop", None).is_err());

    // Set: installed where the netdev reads it, and the interface is
    // recreated so networkd reads it.
    a.c.secret_set("psk-alice", b"the psk", SecretClass::Cluster)
        .unwrap();
    a.c.refresh_runtime_secrets(&["psk-alice".to_string()])
        .unwrap();
    let netdev = &a.c.system().network["50-sparewall-roadwarrior.netdev"];
    let path = netdev
        .lines()
        .find_map(|l| l.strip_prefix("PresharedKeyFile="))
        .unwrap()
        .to_string();
    let file = path
        .strip_prefix(&format!("{}/", sparewall_render::KEY_DIR))
        .unwrap();
    assert_eq!(
        a.c.system().runtime_keys.get(file).map(Vec::as_slice),
        Some(&b"the psk"[..])
    );
    assert!(a.c.system().log.iter().any(|l| l == "recreate roadwarrior"));
    assert!(a.c.health().unwrap().check("vpn").is_none());
    let cfg = a.c.vpn_client_config(None, "alice-laptop", None).unwrap();
    assert!(cfg.contains("PresharedKey = the psk\n"), "{cfg}");

    // It is a cluster secret: the peer installs it once it arrives.
    let mut b = pair_node("fw2");
    b.c.receive(
        &a.c.generation(1).unwrap(),
        a.c.document_value(1).unwrap(),
        PeerGate::Immediate,
    )
    .unwrap();
    assert_eq!(
        b.c.health().unwrap().check("vpn").unwrap().level,
        Level::Degraded
    );
    let changed = b.c.receive_secrets(a.c.cluster_secrets().unwrap()).unwrap();
    b.c.refresh_runtime_secrets(&changed).unwrap();
    assert_eq!(
        b.c.system().runtime_keys.get(file).map(Vec::as_slice),
        Some(&b"the psk"[..])
    );
    assert!(b.c.health().unwrap().check("vpn").is_none());
}

#[test]
fn tokens_create_check_revoke() {
    use sparewall_core::tokens::Role;
    let mut t = setup();
    let (tok, info) = t.c.token_create("prom", Role::Monitor, Some(90)).unwrap();
    assert!(tok.starts_with("swt_") && !info.hash.contains(&tok));
    assert_eq!(t.c.token_check(&tok).unwrap(), Some(Role::Monitor));
    assert!(t.c.tokens().unwrap()[0].last_used.is_some());
    assert_eq!(t.c.token_check("swt_nope").unwrap(), None);
    assert!(t.c.token_create("prom", Role::Admin, None).is_err());
    assert!(t.c.token_revoke("prom").unwrap());
    assert_eq!(t.c.token_check(&tok).unwrap(), None);
}

/// A bound connection checks its token on every call, without the
/// coordinator: revoking or expiring it takes effect at once.
#[test]
fn tokens_are_looked_up_by_hash() {
    use sparewall_core::tokens::{Role, current};
    let mut t = setup();
    let (tok, _) = t.c.token_create("ci", Role::Operator, None).unwrap();
    let info = t.c.token_use(&tok).unwrap().unwrap();
    assert_eq!((info.name.as_str(), info.role), ("ci", Role::Operator));
    let root = t.c.store().root().to_path_buf();
    assert_eq!(current(&root, &info.hash).unwrap().unwrap().name, "ci");
    assert!(t.c.token_revoke("ci").unwrap());
    assert!(current(&root, &info.hash).unwrap().is_none());
}

/// A token's `last_used` is saved at most once a minute: a scraper
/// presents it on every request (#282).
#[test]
fn token_use_saves_last_used_at_most_once_a_minute() {
    use sparewall_core::tokens::Role;
    let mut t = setup();
    let (tok, _) = t.c.token_create("scrape", Role::Monitor, None).unwrap();
    let path = t.c.store().root().join("tokens.json");
    let first = t.c.token_use(&tok).unwrap().unwrap();
    assert!(first.last_used.is_some());
    let saved = std::fs::read(&path).unwrap();
    for _ in 0..5 {
        let again = t.c.token_use(&tok).unwrap().unwrap();
        assert!(again.last_used.is_some(), "the reply has the current time");
    }
    assert_eq!(
        std::fs::read(&path).unwrap(),
        saved,
        "no save within the minute"
    );

    // Two minutes ago: the next use saves the current time.
    let mut all: Vec<Value> = serde_json::from_slice(&saved).unwrap();
    let old = jiff::Timestamp::now() - jiff::SignedDuration::from_secs(120);
    all[0]["last_used"] = json!(old.to_string());
    std::fs::write(&path, serde_json::to_vec(&all).unwrap()).unwrap();
    t.c.token_use(&tok).unwrap().unwrap();
    let now: Vec<Value> = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let used: jiff::Timestamp = now[0]["last_used"].as_str().unwrap().parse().unwrap();
    assert!(used > old + jiff::SignedDuration::from_secs(60));
}

/// Only an admin may turn the anti-lockout rule off; anyone may turn it
/// back on, and root (no role) may do either.
#[test]
fn anti_lockout_off_needs_admin() {
    use sparewall_core::tokens::Role;
    let mut t = setup();
    let off = |mut v: Value| {
        v["management"]["anti_lockout"] = json!(false);
        v
    };
    let as_role = |base, role| ApplyOptions {
        role: Some(role),
        ..opts(base, None)
    };
    for role in [Role::Operator, Role::Viewer] {
        let e = t.c.apply(off(example()), &as_role(0, role)).unwrap_err();
        assert!(matches!(e, sparewall_core::Error::Denied { .. }), "{e}");
    }
    t.c.apply(example(), &as_role(0, Role::Operator)).unwrap();
    let e =
        t.c.apply(off(example()), &as_role(1, Role::Operator))
            .unwrap_err();
    assert!(e.to_string().contains("anti_lockout"), "{e}");
    // Nor by rolling back to a generation that had it off.
    t.c.apply(off(example()), &as_role(1, Role::Admin)).unwrap();
    t.c.apply(example(), &as_role(2, Role::Operator)).unwrap();
    let e =
        t.c.rollback_staging(Some(2), "ci", false, Some(Role::Operator))
            .unwrap_err();
    assert!(matches!(e, sparewall_core::Error::Denied { .. }), "{e}");
    t.c.rollback_staging(Some(2), "root", false, None).unwrap();
    // Already off: an operator's other changes go through.
    let mut v = off(example());
    v["networks"]["users"]["mtu"] = json!(1400);
    t.c.apply(v, &as_role(4, Role::Operator)).unwrap();
}

/// Settings earlier versions accepted and this one rejects (issue #9),
/// as patches to the pair example, with the path each is rejected at.
fn unbuilt_settings() -> Vec<(Value, &'static str)> {
    vec![
        (
            json!({"provider_options": {"kea": {"valid-lifetime": 600}}}),
            "provider_options.kea.valid-lifetime",
        ),
        // Builds before 0.1.0 took any retention, which then did nothing.
        (
            json!({"metrics": {"mode": "local", "retention": "two weeks"}}),
            "metrics.retention",
        ),
    ]
}

/// A generation as an earlier version stored it, bypassing validation.
fn legacy(id: u64, base: u64, patch: &Value) -> (Generation, Value) {
    let mut v = pair_example();
    for (k, x) in patch.as_object().unwrap() {
        v[k] = x.clone();
    }
    let doc = sparewall_config::from_value(v.clone()).unwrap();
    let g = Generation {
        id,
        hash: sparewall_config::hash(&doc),
        base: Some(base),
        schema: 1,
        author: "old version".into(),
        created: "2026-01-01T00:00:00Z".into(),
        summary: vec![],
    };
    (g, v)
}

fn store_legacy(t: &T, g: &Generation, v: &Value) {
    let doc = sparewall_config::from_value(v.clone()).unwrap();
    let rendered = sparewall_render::render(&doc, t.c.node()).unwrap();
    t.c.store().save(g, &doc, &rendered).unwrap();
}

/// Issue #9 review: a generation stored before the upgrade (in history,
/// or pushed and then rolled back) is checked as this version would
/// before a push or `sync --from` runs it, and nothing changes when it
/// is refused.
#[test]
fn stored_generations_are_checked_before_they_run() {
    for (patch, path) in unbuilt_settings() {
        let (_a, mut b, _, _) = peers_with_change();
        let (g2, v2) = legacy(2, 1, &patch);
        store_legacy(&b, &g2, &v2);
        let before = running(&mut b);
        for gate in [PeerGate::PeerConfirms, PeerGate::Immediate] {
            let r = b.c.receive(&g2, v2.clone(), gate);
            assert!(
                matches!(&r, Err(Error::Validation(e)) if e.iter().any(|m| m.to_string().starts_with(path))),
                "{path}: {r:?}"
            );
            let r = b.c.adopt(&g2, v2.clone(), gate);
            assert!(
                matches!(&r, Err(Error::Validation(e)) if e.iter().any(|m| m.to_string().starts_with(path))),
                "{path}: {r:?}"
            );
            let st = b.c.state().unwrap();
            assert_eq!(
                (st.active, st.confirmed, st.pending),
                (1, 1, None),
                "{path}"
            );
            assert_eq!(running(&mut b), before, "{path}");
        }
    }
}

/// Issue #9 review: a peer behind by a legacy generation the other node
/// has since repaired catches up through it, keeping it in history
/// without running it.
#[test]
fn legacy_history_does_not_block_catch_up() {
    for (patch, path) in unbuilt_settings() {
        let (_a, mut b, _, _) = peers_with_change();
        let (g2, v2) = legacy(2, 1, &patch);
        b.c.receive_history(&g2, v2).unwrap();
        // The repaired descendant runs.
        let mut v3 = pair_example();
        v3["networks"]["users"]["mtu"] = json!(1400);
        let doc3 = sparewall_config::from_value(v3.clone()).unwrap();
        let g3 = Generation {
            id: 3,
            hash: sparewall_config::hash(&doc3),
            base: Some(2),
            ..g2.clone()
        };
        b.c.receive(&g3, v3, PeerGate::Immediate)
            .unwrap_or_else(|e| panic!("{path}: {e}"));
        let st = b.c.state().unwrap();
        assert_eq!((st.active, st.confirmed), (3, 3), "{path}");
        assert_eq!(b.c.generation(2).unwrap().hash, g2.hash, "{path}");
    }
}

/// Generations stored here under `<id>.<why>-<hash>`.
fn set_aside_names(t: &T, why: &str) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(t.c.store().root().join("generations"))
        .unwrap()
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| n.contains(&format!(".{why}-")))
        .collect();
    v.sort();
    v
}

/// Issue #24: a local change that failed to activate never ran, so it
/// leaves history and its id, and the peer's next change (numbered the
/// same) is accepted rather than refused as a conflict forever.
#[test]
fn failed_apply_does_not_block_the_peer() {
    use sparewall_core::pair::{SyncState, push_plan, sync_state};
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let g1 = a.c.generation(1).unwrap();
    b.c.receive(&g1, a.c.document_value(1).unwrap(), PeerGate::Immediate)
        .unwrap();

    // The same failing change twice on b: both attempts are kept aside.
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    for _ in 0..2 {
        b.c.system().fail_networkd_apply = Some("networkd says no".into());
        b.c.system().fail_once = true;
        assert!(matches!(
            b.c.apply(v.clone(), &opts(1, None)),
            Err(Error::Apply(_))
        ));
        assert_eq!(b.c.active().unwrap(), 1);
    }
    let ids = |t: &T| -> Vec<u64> { t.c.history(None).unwrap().iter().map(|g| g.id).collect() };
    assert_eq!(ids(&b), [1]);
    let aside = set_aside_names(&b, "failed");
    assert_eq!(aside.len(), 2, "{aside:?}");
    assert!(
        aside.iter().all(|n| n.starts_with("2.failed-")),
        "{aside:?}"
    );

    // a's next change is also generation 2.
    v["networks"]["users"]["mtu"] = json!(1300);
    a.c.apply(v, &opts(1, None)).unwrap();
    let (va, vb) = (a.c.view().unwrap(), b.c.view().unwrap());
    assert_eq!(sync_state(&va, Some(&vb)), SyncState::PeerBehind);
    for id in push_plan(&va, vb.active, &vb.desired).unwrap() {
        b.c.receive(
            &a.c.generation(id).unwrap(),
            a.c.document_value(id).unwrap(),
            PeerGate::Immediate,
        )
        .unwrap();
    }
    assert_eq!(b.c.active().unwrap(), 2);
    assert_eq!(
        b.c.document_value(2).unwrap()["networks"]["users"]["mtu"],
        1300
    );
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
}

/// Issue #24: a crash after activating a change but before `state.json`
/// named it comes back on the previous generation, with the change on
/// disk. The peer's generations with the same ids replace it, whether
/// pushed as history or to run.
#[test]
fn generation_left_by_a_crash_does_not_block_the_peer() {
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let g1 = a.c.generation(1).unwrap();
    b.c.receive(&g1, a.c.document_value(1).unwrap(), PeerGate::Immediate)
        .unwrap();

    // b applies generation 2 and "crashes" before recording it.
    let state = b.c.store().root().join("state.json");
    let before = std::fs::read(&state).unwrap();
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    b.c.apply(v.clone(), &opts(1, None)).unwrap();
    std::fs::write(&state, before).unwrap();
    let id = b.c.identity().clone();
    b.c = Coordinator::new(Store::open(b._dir.path()).unwrap(), Fake::default(), id);
    assert_eq!(b.c.boot(false).unwrap(), 1);
    assert!(b.c.store().exists(2));

    // a makes generations 2 and 3; b stores 2 as history and runs 3.
    for mtu in [1300, 1200] {
        v["networks"]["users"]["mtu"] = json!(mtu);
        let base = a.c.active().unwrap();
        a.c.apply(v.clone(), &opts(base, None)).unwrap();
    }
    let g2 = a.c.generation(2).unwrap();
    b.c.receive_history(&g2, a.c.document_value(2).unwrap())
        .unwrap();
    let g3 = a.c.generation(3).unwrap();
    b.c.receive(&g3, a.c.document_value(3).unwrap(), PeerGate::Immediate)
        .unwrap();
    assert_eq!(b.c.active().unwrap(), 3);
    assert_eq!(b.c.generation(2).unwrap().hash, g2.hash);
    assert_eq!(set_aside_names(&b, "diverged").len(), 1);
    assert_eq!(b.c.lineage().unwrap(), a.c.lineage().unwrap());
}

/// A generation this node ran or confirmed is never replaced by a push
/// with the same id: that is divergence, resolved only by `sync --from`.
#[test]
fn a_generation_that_ran_still_conflicts() {
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let g1 = a.c.generation(1).unwrap();
    b.c.receive(&g1, a.c.document_value(1).unwrap(), PeerGate::Immediate)
        .unwrap();
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    b.c.apply(v.clone(), &opts(1, None)).unwrap();
    v["networks"]["users"]["mtu"] = json!(1300);
    a.c.apply(v, &opts(1, None)).unwrap();
    let g2 = a.c.generation(2).unwrap();
    for r in [
        b.c.receive(&g2, a.c.document_value(2).unwrap(), PeerGate::Immediate),
        b.c.receive_history(&g2, a.c.document_value(2).unwrap()),
    ] {
        assert!(matches!(r, Err(Error::Conflict { current: 2 })), "{r:?}");
    }
    assert_eq!(
        b.c.document_value(2).unwrap()["networks"]["users"]["mtu"],
        1400
    );

    // Review of #27: the metadata is the peer's word. A push numbered as
    // the active generation and naming it as its own base must not pass
    // as coming after it, nor any id not above its base.
    let network = b.c.system().network.clone();
    let lineage = b.c.lineage().unwrap();
    for (id, base) in [(2, 2), (3, 3), (3, 4)] {
        let mut bad = g2.clone();
        bad.id = id;
        bad.base = Some(base);
        let v = a.c.document_value(2).unwrap();
        for r in [
            b.c.receive(&bad, v.clone(), PeerGate::PeerConfirms),
            b.c.receive_history(&bad, v.clone()),
        ] {
            assert!(
                matches!(r, Err(Error::Conflict { current: 2 })),
                "{id}/{base}: {r:?}"
            );
        }
    }
    assert_eq!(b.c.state().unwrap().active, 2);
    assert_eq!(b.c.lineage().unwrap(), lineage);
    assert_eq!(
        b.c.document_value(2).unwrap()["networks"]["users"]["mtu"],
        1400
    );
    assert_eq!(b.c.system().network, network);
    assert!(set_aside_names(&b, "diverged").is_empty());
}

/// Review of #27: a push to run, gated by the peer, replaces a crash
/// leftover with its id directly, and stays pending until confirmed. One
/// that fails validation leaves the leftover where it was.
#[test]
fn gated_push_replaces_a_crash_leftover() {
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let g1 = a.c.generation(1).unwrap();
    b.c.receive(&g1, a.c.document_value(1).unwrap(), PeerGate::Immediate)
        .unwrap();
    let state = b.c.store().root().join("state.json");
    let before = std::fs::read(&state).unwrap();
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    b.c.apply(v.clone(), &opts(1, None)).unwrap();
    std::fs::write(&state, before).unwrap();
    let id = b.c.identity().clone();
    b.c = Coordinator::new(Store::open(b._dir.path()).unwrap(), Fake::default(), id);
    assert_eq!(b.c.boot(false).unwrap(), 1);
    let leftover = b.c.generation(2).unwrap().hash;

    v["networks"]["users"]["mtu"] = json!(1300);
    a.c.apply(v, &opts(1, None)).unwrap();
    let g2 = a.c.generation(2).unwrap();
    // Content that does not match the hash: refused, leftover kept.
    let mut wrong = a.c.document_value(2).unwrap();
    wrong["networks"]["users"]["mtu"] = json!(1200);
    assert!(matches!(
        b.c.receive(&g2, wrong, PeerGate::PeerConfirms),
        Err(Error::Validation(_))
    ));
    assert_eq!(b.c.generation(2).unwrap().hash, leftover);
    assert!(set_aside_names(&b, "diverged").is_empty());

    b.c.receive(&g2, a.c.document_value(2).unwrap(), PeerGate::PeerConfirms)
        .unwrap();
    let st = b.c.state().unwrap();
    assert_eq!((st.active, st.confirmed), (2, 1));
    assert!(st.pending.is_some_and(|p| p.from_peer && p.id == 2));
    assert_eq!(b.c.generation(2).unwrap().hash, g2.hash);
    assert_eq!(set_aside_names(&b, "diverged").len(), 1);
    b.c.confirm_received(2).unwrap();
    assert_eq!(b.c.state().unwrap().confirmed, 2);
}

/// Make every `state.json` write fail (its temporary file is a
/// directory) until the returned guard is dropped.
fn break_state_writes(t: &T) -> impl Drop + use<> {
    struct Guard(std::path::PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir(&self.0);
        }
    }
    let p = t.c.store().root().join(".state.json.tmp");
    std::fs::create_dir(&p).unwrap();
    Guard(p)
}

/// Issue #28: a local change that ran but could not be recorded in
/// `state.json` is undone like a failed activation, so the node runs
/// what `state.json` says and no change outlives it unrecorded.
#[test]
fn failed_state_commit_restores_the_recorded_generation() {
    let (mut a, _b, _, v2) = peers_with_change();
    // a runs 2; make 3 on top of it, which cannot be recorded.
    let before = running(&mut a);
    let applied = a.c.applied().unwrap();
    let mut v3 = v2.clone();
    v3["networks"]["users"]["mtu"] = json!(1300);
    v3["policy"]["wan->self"]["action"] = json!("drop");
    a.c.drain_events();
    {
        let _broken = break_state_writes(&a);
        let r = a.c.apply(v3.clone(), &opts(2, Some(60)));
        assert!(matches!(r, Err(Error::Io { .. })), "{r:?}");
    }
    let st = a.c.state().unwrap();
    assert_eq!((st.active, st.confirmed, st.pending), (2, 2, None));
    assert_eq!(running(&mut a), before);
    assert_eq!(a.c.applied().unwrap(), applied);
    assert!(matches!(
        a.c.drain_events().last(),
        Some(Event::ApplyFailed { id: 3, .. })
    ));
    assert_eq!(set_aside_names(&a, "failed").len(), 1);
    assert!(!a.c.store().exists(3));
    // Once writes work again, the same change goes through.
    let r = a.c.apply(v3, &opts(2, Some(60))).unwrap();
    assert_eq!(r.generation.id, 3);
    assert_eq!(a.c.state().unwrap().pending.map(|p| p.id), Some(3));
}

/// Issue #28: the peer's generation, run but not recorded, is undone
/// and the push fails, so the peer pushes it again later; it is not
/// left running behind a `state.json` naming the previous one.
#[test]
fn failed_state_commit_undoes_the_peers_generation() {
    for gate in [PeerGate::Immediate, PeerGate::PeerConfirms] {
        let (_a, mut b, g2, v2) = peers_with_change();
        let before = running(&mut b);
        b.c.drain_events();
        {
            let _broken = break_state_writes(&b);
            let r = b.c.receive(&g2, v2.clone(), gate);
            assert!(matches!(r, Err(Error::Io { .. })), "{gate:?}: {r:?}");
        }
        let st = b.c.state().unwrap();
        // The rejection could not be recorded either: nothing blocks a retry.
        assert_eq!(
            (st.active, st.pending, st.rejected),
            (1, None, None),
            "{gate:?}"
        );
        assert_eq!(running(&mut b), before, "{gate:?}");
        assert!(matches!(
            b.c.drain_events().last(),
            Some(Event::ApplyFailed { id: 2, .. })
        ));
        b.c.receive(&g2, v2, gate).unwrap();
        assert_eq!(b.c.active().unwrap(), 2, "{gate:?}");
    }
}

/// Fail the syncs of `dir` numbered in `calls` (1 = its first sync from
/// now), calling `then` on each failure; every sync is logged.
fn fail_syncs(
    t: &T,
    dir: std::path::PathBuf,
    calls: &'static [usize],
    then: impl Fn() + Send + 'static,
) -> std::sync::Arc<std::sync::Mutex<Vec<std::path::PathBuf>>> {
    let log = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = log.clone();
    let mut n = 0;
    t.c.store().inject_sync_faults(move |d| {
        seen.lock().unwrap().push(d.to_path_buf());
        if d != dir {
            return false;
        }
        n += 1;
        let fail = calls.contains(&n);
        if fail {
            then();
        }
        fail
    });
    log
}

/// Review of #30: syncing the state directory can fail after the rename
/// put the new record in place. The node must end up running what the
/// readable record names, and keep every generation a record may name.
#[test]
fn state_sync_failure_after_the_rename() {
    // (failed syncs of the state directory, re-record fails before its
    // rename, expected active, generation 3 kept)
    let cases: [(&'static [usize], bool, u64, bool); 3] = [
        // The previous record is written back: 3 is unreferenced.
        (&[1], false, 2, false),
        // Written back, but its sync fails too: 3 may still be on disk.
        (&[1, 2], false, 2, true),
        // Not written back: the new record stands and keeps running.
        (&[1], true, 3, true),
    ];
    for (calls, block_rerecord, active, kept) in cases {
        let (mut a, _b, _, v2) = peers_with_change();
        let at_2 = running(&mut a);
        let mut v3 = v2.clone();
        v3["networks"]["users"]["mtu"] = json!(1300);
        v3["policy"]["wan->self"]["action"] = json!("drop");
        let root = a.c.store().root().to_path_buf();
        let tmp = root.join(".state.json.tmp");
        fail_syncs(&a, root.clone(), calls, move || {
            if block_rerecord {
                std::fs::create_dir(&tmp).unwrap();
            }
        });
        let case = format!("{calls:?} {block_rerecord}");
        let r = a.c.apply(v3, &opts(2, Some(60)));
        assert!(matches!(r, Err(Error::Io { .. })), "{case}: {r:?}");
        a.c.store().inject_sync_faults(|_| false);
        let _ = std::fs::remove_dir(root.join(".state.json.tmp"));

        let st = a.c.state().unwrap();
        assert_eq!(st.active, active, "{case}");
        assert_eq!(a.c.store().exists(3), kept, "{case}");
        assert!(a.c.health().is_ok(), "{case}");
        if active == 2 {
            assert_eq!(running(&mut a), at_2, "{case}");
            assert_eq!(
                a.c.applied().unwrap(),
                Some(a.c.generation(2).unwrap().hash)
            );
        } else {
            assert_eq!(st.pending.map(|p| p.id), Some(3), "{case}");
            assert_ne!(running(&mut a), at_2, "{case}");
        }
        // A restart comes back on 2 (a pending 3 reverts), never bootstrap.
        let id = a.c.identity().clone();
        let mut c = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
        assert_eq!(c.boot(false).unwrap(), 2, "{case}");
    }
}

/// Review of #30: the same for the peer's generation, under both gates.
/// Rejected only once the previous record is back.
#[test]
fn peer_state_sync_failure_after_the_rename() {
    for gate in [PeerGate::Immediate, PeerGate::PeerConfirms] {
        for (block_rerecord, active) in [(false, 1), (true, 2)] {
            let case = format!("{gate:?} {block_rerecord}");
            let (_a, mut b, g2, v2) = peers_with_change();
            let at_1 = running(&mut b);
            let root = b.c.store().root().to_path_buf();
            let tmp = root.join(".state.json.tmp");
            fail_syncs(&b, root.clone(), &[1], move || {
                if block_rerecord {
                    std::fs::create_dir(&tmp).unwrap();
                }
            });
            let r = b.c.receive(&g2, v2.clone(), gate);
            assert!(matches!(r, Err(Error::Io { .. })), "{case}: {r:?}");
            b.c.store().inject_sync_faults(|_| false);
            let _ = std::fs::remove_dir(root.join(".state.json.tmp"));

            let st = b.c.state().unwrap();
            assert_eq!(st.active, active, "{case}");
            assert!(b.c.store().exists(2), "{case}");
            assert!(b.c.health().is_ok(), "{case}");
            if active == 1 {
                assert_eq!(running(&mut b), at_1, "{case}");
                assert_eq!(st.rejected.map(|r| r.id), Some(2), "{case}");
            } else {
                assert_ne!(running(&mut b), at_1, "{case}");
                assert_eq!(st.rejected, None, "{case}");
            }
            let id = b.c.identity().clone();
            let mut c = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
            let expect = if gate == PeerGate::PeerConfirms {
                1
            } else {
                active
            };
            assert_eq!(c.boot(false).unwrap(), expect, "{case}");
        }
    }
}

/// Review of #30: a generation whose sync failed is synced again before
/// a state record names it, on whichever path the retry takes: a fresh
/// save over the empty directory left behind, or the cached generation.
#[test]
fn retried_push_syncs_the_generation_first() {
    // (directory whose sync fails, which of its syncs)
    for (dir, call) in [("generations", 1), ("generations/2", 3)] {
        let (_a, mut b, g2, v2) = peers_with_change();
        let root = b.c.store().root().to_path_buf();
        fail_syncs(
            &b,
            root.join(dir),
            if call == 1 { &[1] } else { &[3] },
            || {},
        );
        let r = b.c.receive(&g2, v2.clone(), PeerGate::Immediate);
        assert!(matches!(r, Err(Error::Io { .. })), "{dir}: {r:?}");
        assert_eq!(b.c.active().unwrap(), 1, "{dir}");

        let log = fail_syncs(&b, root.join("none"), &[], || {});
        b.c.receive(&g2, v2, PeerGate::Immediate).unwrap();
        assert_eq!(b.c.active().unwrap(), 2, "{dir}");
        let log = log.lock().unwrap();
        let first = |p: &std::path::Path| log.iter().position(|d| d == p);
        let state = first(&root).expect("the state was recorded");
        for d in [root.join("generations/2"), root.join("generations")] {
            let at = first(&d).unwrap_or_else(|| panic!("{dir}: {} not synced", d.display()));
            assert!(at < state, "{dir}: {} synced after the state", d.display());
        }
    }
}

/// The pair example, paired: both nodes' sync keys are set.
fn paired_example() -> Value {
    let mut v = pair_example();
    v["cluster"]["sync_keys"] = json!({
        "fw1": "xTIBA5rboUvnH4htodjb6e697QjLERt1NAB4mZqp8Dg=",
        "fw2": "M6astOdmoOXA9wbbSh6itjkcHKGdkoDSy01sGZ68FVw=",
    });
    v
}

/// Two nodes in sync at generation 1 of the paired example.
fn synced_pair() -> (T, T) {
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(paired_example(), &opts(0, None)).unwrap();
    let g1 = a.c.generation(1).unwrap();
    b.c.receive(&g1, a.c.document_value(1).unwrap(), PeerGate::Immediate)
        .unwrap();
    (a, b)
}

/// The pair example with the sync tunnel on other addresses.
fn moved_sync_link() -> Value {
    let mut v = paired_example();
    v["networks"]["sync"]["addresses"] = json!({"fw1": "10.255.1.1/30", "fw2": "10.255.1.2/30"});
    v
}

fn staging(base: u64, confirm: Option<u32>) -> ApplyOptions {
    ApplyOptions {
        stage_sync_link: true,
        ..opts(base, confirm)
    }
}

/// #25: a change to the sync link is stored, not run; other changes,
/// and any change without a pair, run as before.
#[test]
fn sync_link_changes_are_staged() {
    let (mut a, _b) = synced_pair();
    let before = running(&mut a);
    let r = a.c.apply(moved_sync_link(), &staging(1, Some(60))).unwrap();
    assert!(r.staged);
    assert_eq!(r.generation.id, 2);
    assert_eq!(a.c.state().unwrap().active, 1);
    assert!(a.c.store().exists(2));
    assert_eq!(running(&mut a), before);
    a.c.discard_staged(2).unwrap();
    assert!(!a.c.store().exists(2));
    assert_eq!(set_aside_names(&a, "unsent").len(), 1);

    // Other changes, and sync-link changes without the flag, just run.
    for (v, o) in [
        (
            {
                let mut v = paired_example();
                v["networks"]["users"]["mtu"] = json!(1400);
                v
            },
            staging(1, None),
        ),
        (moved_sync_link(), opts(2, None)),
    ] {
        let r = a.c.apply(v, &o).unwrap();
        assert!(!r.staged);
        assert_eq!(a.c.active().unwrap(), r.generation.id);
    }

    // Standalone: nothing to stage.
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let mut v = example();
    v["networks"]["users"]["mtu"] = json!(1400);
    assert!(!t.c.apply(v, &staging(1, None)).unwrap().staged);
}

/// What the daemon's sync loop does on an in-doubt node `b` once it
/// reaches `a`: if `a` has decided (nothing pending), do as it did.
fn follow(b: &mut T, a: &mut T) {
    let Some((id, hash, _)) = b.c.in_doubt().unwrap() else {
        return;
    };
    let decided =
        a.c.published_link_decision()
            .unwrap()
            .filter(|d| d.id == id && d.hash == hash)
            .map(|d| d.kept)
            .or_else(|| {
                (!a.c.publishes_pending().unwrap() && a.c.lineage().unwrap().contains(&(id, hash)))
                    .then_some(true)
            });
    if let Some(kept) = decided {
        b.c.resolve_in_doubt(kept).unwrap();
    }
    if !b.c.publishes_pending().unwrap() {
        a.c.peer_followed().unwrap();
    }
}

/// `a` stages the sync-link move, `b` runs it pending (pushed through the
/// old link), then `a` runs it with `window`.
fn moving_link(window: u32) -> (T, T) {
    let (mut a, mut b) = synced_pair();
    let r =
        a.c.apply(moved_sync_link(), &staging(1, Some(window)))
            .unwrap();
    assert!(r.staged);
    b.c.receive(
        &r.generation,
        a.c.document_value(2).unwrap(),
        PeerGate::PeerConfirms,
    )
    .unwrap();
    a.c.activate_staged(2, window).unwrap();
    (a, b)
}

fn at(t: &T) -> (u64, u64, bool) {
    let st = t.c.state().unwrap();
    (st.active, st.confirmed, st.pending.is_some())
}

/// #25: the peer confirms the change over the new link but stays in
/// doubt; this node decides once the peer has and (with a window) the
/// admin has, in either order, and the peer follows.
#[test]
fn sync_link_change_kept_once_both_agree() {
    for admin in [None, Some("first"), Some("last")] {
        let window = if admin.is_some() { 60 } else { 0 };
        let (mut a, mut b) = moving_link(window);
        let p = a.c.state().unwrap().pending.unwrap();
        assert!(p.peer_gate && p.needs_admin == admin.is_some(), "{admin:?}");
        let msg =
            a.c.health()
                .unwrap()
                .check("confirm")
                .unwrap()
                .message
                .clone();
        assert!(msg.contains("over the new sync link"), "{msg}");

        if admin == Some("first") {
            a.c.confirm(2).unwrap();
            assert_eq!(at(&a), (2, 1, true), "{admin:?}");
        }
        // The peer's confirmation prepares it; it does not decide.
        b.c.confirm_received(2).unwrap();
        b.c.confirm_received(2).unwrap();
        assert_eq!(at(&b), (2, 1, true), "{admin:?}");
        assert!(b.c.in_doubt().unwrap().is_some());
        follow(&mut b, &mut a);
        assert_eq!(at(&b), (2, 1, true), "{admin:?}: a has not decided");

        a.c.peer_confirmed(2).unwrap();
        if admin == Some("last") {
            assert_eq!(at(&a), (2, 1, true));
            follow(&mut b, &mut a);
            assert_eq!(at(&b), (2, 1, true), "the admin can still veto");
            a.c.confirm(2).unwrap();
        }
        assert_eq!(at(&a), (2, 2, false), "{admin:?}");
        follow(&mut b, &mut a);
        assert_eq!(at(&b), (2, 2, false), "{admin:?}");
        assert!(b.c.in_doubt().unwrap().is_none());
        a.c.peer_confirmed(2).unwrap();
    }
}

/// Review of #34: the peer confirmed first but the admin never does.
/// This node reverts at its deadline; the peer, in doubt, never reverts
/// on its own deadline but follows: both end on the old link.
#[test]
fn admin_veto_reverts_both_nodes() {
    let (mut a, mut b) = moving_link(60);
    b.c.confirm_received(2).unwrap();
    a.c.peer_confirmed(2).unwrap();
    let a_deadline = a.c.state().unwrap().pending.unwrap().deadline;
    let b_deadline = b.c.state().unwrap().pending.unwrap().deadline;
    assert_eq!(b.c.tick(b_deadline.max(a_deadline) + 600).unwrap(), None);
    assert_eq!(a.c.tick(a_deadline).unwrap(), Some(1));
    follow(&mut b, &mut a);
    assert_eq!((at(&a), at(&b)), ((1, 1, false), (1, 1, false)));
}

/// Review of #34: the peer prepared but its reply was lost, or this node
/// restarted before deciding: this node reverts (at its deadline, or at
/// boot) and the in-doubt peer follows instead of keeping the change.
#[test]
fn lost_reply_or_restart_reverts_both_nodes() {
    for restart in [false, true] {
        let (mut a, mut b) = moving_link(0);
        b.c.confirm_received(2).unwrap();
        // a never learns: no peer_confirmed.
        if restart {
            let id = a.c.identity().clone();
            let root = a.c.store().root().to_path_buf();
            a.c = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
            assert_eq!(a.c.boot(false).unwrap(), 1);
        } else {
            let d = a.c.state().unwrap().pending.unwrap().deadline;
            assert_eq!(a.c.tick(d).unwrap(), Some(1));
        }
        follow(&mut b, &mut a);
        assert_eq!(
            (at(&a), at(&b)),
            ((1, 1, false), (1, 1, false)),
            "{restart}"
        );
    }
}

/// Review of #34: an in-doubt node keeps its doubt across a restart,
/// looks for the peer on the other link (only the sync link differs, and
/// health is degraded, not failed), and still follows the decision.
#[test]
fn in_doubt_survives_restart_and_switches_links() {
    let (mut a, mut b) = moving_link(0);
    b.c.confirm_received(2).unwrap();
    let id = b.c.identity().clone();
    let root = b.c.store().root().to_path_buf();
    b.c = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
    assert_eq!(b.c.boot(false).unwrap(), 2);
    assert!(
        b.c.in_doubt()
            .unwrap()
            .is_some_and(|(id, _, old)| id == 2 && !old)
    );
    let new_link = b.c.live_document().unwrap().unwrap();

    b.c.alternate_in_doubt().unwrap();
    assert!(b.c.in_doubt().unwrap().is_some_and(|(_, _, old)| old));
    assert_eq!(
        sparewall_config::to_value(&b.c.live_document().unwrap().unwrap()),
        a.c.document_value(1).unwrap()
    );
    let h = b.c.health().unwrap().check("applied").unwrap().clone();
    assert_eq!(h.level, Level::Degraded, "{}", h.message);
    assert!(h.message.contains("old link"), "{}", h.message);
    b.c.alternate_in_doubt().unwrap();
    assert_eq!(b.c.live_document().unwrap().unwrap(), new_link);
    b.c.alternate_in_doubt().unwrap();

    // a keeps it; b, on the old link, switches back and keeps it too.
    let sync_address = |t: &mut T| {
        let net = format!("{:?}", t.c.system().network);
        (net.contains("10.255.0.2/30"), net.contains("10.255.1.2/30"))
    };
    assert_eq!(sync_address(&mut b), (true, false), "on the old link");
    a.c.peer_confirmed(2).unwrap();
    follow(&mut b, &mut a);
    assert_eq!(sync_address(&mut b), (false, true), "back on the new link");
    assert_eq!(
        b.c.applied().unwrap(),
        Some(a.c.generation(2).unwrap().hash)
    );
    assert_eq!((at(&a), at(&b)), ((2, 2, false), (2, 2, false)));
    assert_eq!(
        sparewall_config::to_value(&b.c.live_document().unwrap().unwrap()),
        a.c.document_value(2).unwrap()
    );
}

/// Review of #34: a change only to a node's port carrying the sync
/// network (its NIC, a bond member) is a sync-link change; a pending
/// change blocks one; and one must change nothing else.
#[test]
fn sync_link_detection_and_limits() {
    let (mut a, _b) = synced_pair();
    for (what, edit) in [
        (
            "nic",
            Box::new(|v: &mut Value| {
                v["ports"]["fw1"]["uplink"]["nic"] = json!("52:54:00:aa:00:99");
            }) as Box<dyn Fn(&mut Value)>,
        ),
        (
            "bond member",
            Box::new(|v: &mut Value| {
                v["ports"]["fw2"]["uplink"]["bond"]["members"][1] = json!("9c:6b:00:00:00:09");
            }),
        ),
    ] {
        let mut v = paired_example();
        edit(&mut v);
        let r = a.c.apply(v, &staging(1, None)).unwrap();
        assert!(r.staged, "{what}");
        a.c.discard_staged(r.generation.id).unwrap();
    }

    let mut mixed = moved_sync_link();
    mixed["networks"]["users"]["mtu"] = json!(1400);
    let e = a.c.apply(mixed, &staging(1, None)).unwrap_err();
    assert!(e.to_string().contains("must change nothing else"), "{e}");

    let mut v = paired_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    let r = a.c.apply(v, &staging(1, Some(60))).unwrap();
    let e =
        a.c.apply(moved_sync_link(), &staging(r.generation.id, None))
            .unwrap_err();
    assert!(e.to_string().contains("is pending"), "{e}");
    let st = a.c.state().unwrap();
    assert_eq!(
        (st.active, st.pending.map(|p| p.id)),
        (r.generation.id, Some(r.generation.id))
    );
}

/// #25: if the new link never works, the peer reverts at its deadline
/// and this node at its later one: both are back on the old link.
#[test]
fn sync_link_change_reverts_on_both_without_the_peer() {
    let (mut a, mut b) = synced_pair();
    a.c.apply(moved_sync_link(), &staging(1, None)).unwrap();
    let g2 = a.c.generation(2).unwrap();
    b.c.receive(&g2, a.c.document_value(2).unwrap(), PeerGate::PeerConfirms)
        .unwrap();
    a.c.activate_staged(2, 0).unwrap();
    let peer_deadline = b.c.state().unwrap().pending.unwrap().deadline;
    let our_deadline = a.c.state().unwrap().pending.unwrap().deadline;
    assert_eq!(b.c.tick(peer_deadline).unwrap(), Some(1));
    assert_eq!(a.c.tick(peer_deadline).unwrap(), None);
    assert_eq!(a.c.tick(our_deadline).unwrap(), Some(1));
    for t in [&a, &b] {
        let st = t.c.state().unwrap();
        assert_eq!((st.active, st.confirmed, st.pending), (1, 1, None));
    }
    assert_eq!(
        a.c.document_value(1).unwrap()["networks"]["sync"],
        paired_example()["networks"]["sync"]
    );
}

/// #25: a change made here between staging and running the sync-link
/// change wins; the staged one is set aside. A rollback across a
/// sync-link change is staged like any other.
#[test]
fn staged_sync_link_change_yields_and_rollback_stages() {
    let (mut a, _b) = synced_pair();
    a.c.apply(moved_sync_link(), &staging(1, None)).unwrap();
    let mut v = paired_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    let r = a.c.apply(v, &opts(1, None)).unwrap();
    assert_eq!(r.generation.id, 3);
    assert!(matches!(
        a.c.activate_staged(2, 0),
        Err(Error::Conflict { current: 3 })
    ));
    assert!(!a.c.store().exists(2));
    assert_eq!(a.c.active().unwrap(), 3);

    // Now move the link properly, then roll it back.
    let (mut a2, mut b2) = synced_pair();
    a2.c.apply(moved_sync_link(), &staging(1, None)).unwrap();
    let g2 = a2.c.generation(2).unwrap();
    b2.c.receive(&g2, a2.c.document_value(2).unwrap(), PeerGate::PeerConfirms)
        .unwrap();
    a2.c.activate_staged(2, 0).unwrap();
    b2.c.confirm_received(2).unwrap();
    a2.c.peer_confirmed(2).unwrap();
    let (g, staged) = a2.c.rollback_staging(None, "admin", true, None).unwrap();
    assert!(staged);
    assert_eq!((g.id, a2.c.active().unwrap()), (3, 2));
}

/// Review of #34: keeping a sync-link change is final for both nodes once
/// the peer sees it, so it shows only once it is on disk. If recording
/// it fails after the rename, the pending record is written back; if
/// that fails too, the peer is told it is still pending until the state
/// directory syncs.
#[test]
fn a_kept_decision_shows_only_once_durable() {
    // (failed syncs of the state directory, write-back fails before its
    // rename, still pending after, unsure after)
    let cases: [(&'static [usize], bool, bool, bool); 3] = [
        (&[1], false, true, false),
        (&[1, 2], false, true, true),
        (&[1], true, false, true),
    ];
    for ((calls, block, pending_after, unsure), path) in
        cases.into_iter().flat_map(|c| [(c, "peer"), (c, "admin")])
    {
        let case = format!("{path} {calls:?} {block}");
        let (mut a, mut b) = moving_link(if path == "admin" { 60 } else { 0 });
        b.c.confirm_received(2).unwrap();
        if path == "admin" {
            a.c.peer_confirmed(2).unwrap();
        }
        let decide = |a: &mut T| {
            if path == "admin" {
                a.c.confirm(2)
            } else {
                a.c.peer_confirmed(2)
            }
        };
        let root = a.c.store().root().to_path_buf();
        let tmp = root.join(".state.json.tmp");
        fail_syncs(&a, root.clone(), calls, move || {
            if block {
                std::fs::create_dir(&tmp).unwrap();
            }
        });
        assert!(decide(&mut a).is_err(), "{case}");
        a.c.store().inject_sync_faults(|_| false);
        let _ = std::fs::remove_dir(root.join(".state.json.tmp"));
        assert_eq!(
            a.c.state().unwrap().pending.is_some(),
            pending_after,
            "{case}"
        );
        // Whatever is readable, the peer is not released.
        assert!(a.c.publishes_pending().unwrap(), "{case}");
        assert_eq!(a.c.published_link_decision().unwrap(), None, "{case}");
        follow(&mut b, &mut a);
        assert!(b.c.in_doubt().unwrap().is_some(), "{case}");
        // The next tick syncs the directory; the sync loop retries.
        let now = a.c.state().unwrap().pending.map_or(0, |p| p.deadline - 1);
        a.c.tick(now).unwrap();
        assert_eq!(
            a.c.publishes_pending().unwrap(),
            pending_after,
            "{case}: {unsure}"
        );
        decide(&mut a).unwrap();
        follow(&mut b, &mut a);
        assert_eq!((at(&a), at(&b)), ((2, 2, false), (2, 2, false)), "{case}");
    }
}

/// Review of #34: the peer follows the recorded decision, not the
/// lineage, which pruning shortens: after many later changes it still
/// keeps the change, and the record goes only once it has.
#[test]
fn a_late_peer_follows_the_record_past_pruning() {
    let (mut a, mut b) = moving_link(0);
    b.c.confirm_received(2).unwrap();
    a.c.peer_confirmed(2).unwrap();
    let mut v = moved_sync_link();
    for i in 0..55 {
        v["dhcp"]["lease_time"] = json!(3600 + i);
        let base = a.c.active().unwrap();
        a.c.apply(v.clone(), &opts(base, None)).unwrap();
    }
    assert!(!a.c.store().exists(2), "generation 2 was pruned");
    assert!(!a.c.lineage().unwrap().iter().any(|(id, _)| *id == 2));
    assert!(
        a.c.published_link_decision()
            .unwrap()
            .is_some_and(|d| d.id == 2 && d.kept)
    );
    follow(&mut b, &mut a);
    assert_eq!(at(&b), (2, 2, false));
    assert!(
        format!("{:?}", b.c.system().network).contains("10.255.1.2/30"),
        "b stays on the new link"
    );
    assert_eq!(a.c.published_link_decision().unwrap(), None, "followed");
}

/// Review of #34: a node restarting in doubt installs its remote-access
/// keys like any boot.
#[test]
fn in_doubt_boot_installs_vpn_keys() {
    let (mut a, mut b) = moving_link(0);
    let shared = a.c.cluster_secrets().unwrap();
    b.c.receive_secrets(shared).unwrap();
    b.c.confirm_received(2).unwrap();
    let id = b.c.identity().clone();
    let root = b.c.store().root().to_path_buf();
    b.c = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
    assert_eq!(b.c.boot(false).unwrap(), 2);
    assert!(b.c.in_doubt().unwrap().is_some());
    assert!(!b.c.system().runtime_keys.is_empty());
}

/// Everything activation changes on the fake: firewall, sysctls, links,
/// provider files and running services.
fn live(t: &mut T) -> String {
    let s = t.c.system();
    format!(
        "{:?}",
        (&s.nft_body, &s.sysctl, &s.network, &s.installed, &s.running)
    )
}

/// A change to every layer activation touches: the firewall, sysctls,
/// links and a provider.
fn change_every_layer(v: &Value) -> Value {
    let mut v = v.clone();
    v["policy"]["wan->self"]["action"] = json!("drop");
    v["networks"]["users"]["mtu"] = json!(1300);
    v["dhcp"]["lease_time"] = json!(3600);
    v["cluster"]["conntrack"] = json!({"max": 131072});
    v
}

/// Which step of activation an injected failure hits.
fn fail_at(t: &mut T, step: &str, msg: Option<String>, once: bool) {
    let s = t.c.system();
    s.fail_once = once;
    s.fail_sysctl_skip = 0;
    match step {
        "nft" => s.fail_nft_load = msg,
        "sysctl before links" => s.fail_sysctl_apply = msg,
        "sysctl after links" => {
            s.fail_sysctl_skip = 1;
            s.fail_sysctl_apply = msg;
        }
        "links" => s.fail_networkd_apply = msg,
        "provider files" => s.fail_install_files = msg,
        "services" => s.fail_services_apply = msg,
        _ => unreachable!("{step}"),
    }
}

/// The `applied` check: whether the node verifiably runs its record.
/// (These fixtures fail health anyway: the fake's links are not up.)
fn applied_level(t: &mut T) -> Level {
    t.c.health().unwrap().check("applied").unwrap().level
}

const STEPS: [&str; 6] = [
    "nft",
    "sysctl before links",
    "links",
    "sysctl after links",
    "provider files",
    "services",
];

/// #14: a local change failing at any step of activation is compensated:
/// the node runs exactly what it ran before, reports `ApplyFailed`, its
/// health is ok again, and the change is set aside.
#[test]
fn local_apply_fails_at_each_step() {
    for step in STEPS {
        let (mut a, _b, _, v2) = peers_with_change();
        let v3 = change_every_layer(&v2);
        let before = live(&mut a);
        let applied = a.c.applied().unwrap();
        a.c.drain_events();
        fail_at(&mut a, step, Some(format!("injected at {step}")), true);
        let r = a.c.apply(v3, &opts(2, None));
        assert!(
            matches!(&r, Err(Error::Apply(m)) if m.contains("injected")),
            "{step}: {r:?}"
        );
        assert_eq!(live(&mut a), before, "{step}");
        assert_eq!(a.c.applied().unwrap(), applied, "{step}");
        let st = a.c.state().unwrap();
        assert_eq!(
            (st.active, st.confirmed, st.pending),
            (2, 2, None),
            "{step}"
        );
        assert!(matches!(
            a.c.drain_events().last(),
            Some(Event::ApplyFailed { id: 3, .. })
        ));
        assert_eq!(applied_level(&mut a), Level::Ok, "{step}");
        assert!(!a.c.store().exists(3), "{step}");
    }
}

/// #14: if compensating fails too, the node runs a mixture: it reports
/// apply failed (failed health, no applied hash), `state.json` still
/// names the previous generation, and the next change goes through.
#[test]
fn failed_compensation_reports_apply_failed() {
    for step in STEPS {
        let (mut a, _b, _, v2) = peers_with_change();
        let sysctl_at_2 = a.c.system().sysctl.clone();
        let v3 = change_every_layer(&v2);
        fail_at(&mut a, step, Some(format!("injected at {step}")), false);
        assert!(a.c.apply(v3.clone(), &opts(2, None)).is_err(), "{step}");
        assert_eq!(applied_level(&mut a), Level::Failed, "{step}");
        let h = a.c.health().unwrap();
        assert!(
            h.check("applied").unwrap().message.contains("injected"),
            "{step}"
        );
        assert_eq!(a.c.applied().unwrap(), None, "{step}");
        assert_eq!(a.c.state().unwrap().active, 2, "{step}");
        // The fault clears; the admin applies the change again.
        fail_at(&mut a, step, None, false);
        let r = a.c.apply(v3, &opts(2, None)).unwrap();
        assert_eq!(a.c.active().unwrap(), r.generation.id, "{step}");
        assert_eq!(applied_level(&mut a), Level::Ok, "{step}");
        assert_ne!(a.c.system().sysctl, sysctl_at_2, "the change sets sysctls");
    }
}

/// #416: after a change failed and its compensation failed too, what runs
/// is a mixture no generation describes, so the next change applies every
/// layer, as at boot, rather than only what differs from the record. Once
/// a change succeeds, changes are incremental again.
#[test]
fn a_change_after_a_failed_compensation_applies_every_layer() {
    for step in STEPS {
        let (mut a, _b, _, v2) = peers_with_change();
        let v3 = change_every_layer(&v2);
        fail_at(&mut a, step, Some(format!("injected at {step}")), false);
        assert!(a.c.apply(v3, &opts(2, None)).is_err(), "{step}");
        assert_eq!(a.c.applied().unwrap(), None, "{step}");
        fail_at(&mut a, step, None, false);
        // A change to the firewall only.
        let mut v4 = v2.clone();
        v4["policy"]["users->self"]["action"] = json!("reject");
        a.c.system().log.clear();
        a.c.apply(v4.clone(), &opts(2, None)).unwrap();
        let log = a.c.system().log.clone();
        for want in ["networkd-apply", "install dhcp"] {
            assert!(
                log.iter().any(|l| l == want),
                "{step}: no {want} in {log:?}"
            );
        }
        assert!(a.c.applied().unwrap().is_some(), "{step}");
        // Applied now: the next firewall-only change is incremental.
        let mut v5 = v4.clone();
        v5["policy"]["users->self"]["action"] = json!("drop");
        let active = a.c.active().unwrap();
        a.c.system().log.clear();
        a.c.apply(v5, &opts(active, None)).unwrap();
        let log = a.c.system().log.clone();
        assert!(
            !log.iter()
                .any(|l| l == "install dhcp" || l == "networkd-apply"),
            "{step}: {log:?}"
        );
    }
}

/// #417: once a change's window closed and its revert failed, a late
/// confirm is refused: the pending record stays, and the next tick
/// finishes the revert, rather than the node keeping the mixture.
#[test]
fn a_confirm_after_the_window_closed_is_refused() {
    let (mut a, _b, _, v2) = peers_with_change();
    let v3 = change_every_layer(&v2);
    a.c.apply(v3, &opts(2, Some(60))).unwrap();
    let deadline = a.c.state().unwrap().pending.unwrap().deadline;
    fail_at(&mut a, "services", Some("injected".into()), false);
    assert!(a.c.tick(deadline).is_err());
    assert!(matches!(a.c.confirm(3), Err(Error::NotPending(3))));
    let st = a.c.state().unwrap();
    assert_eq!(
        st.pending.as_ref().map(|p| (p.id, p.reverting)),
        Some((3, true))
    );
    fail_at(&mut a, "services", None, false);
    assert_eq!(a.c.tick(deadline + 1).unwrap(), Some(2));
    let st = a.c.state().unwrap();
    assert_eq!((st.active, st.confirmed, st.pending), (2, 2, None));
}

/// #417, review: the peer's confirmation, arriving after the window
/// closed and a revert failed, doesn't stop the retries either.
#[test]
fn a_late_peer_confirmation_is_refused() {
    let (_a, mut b, g2, v2) = peers_with_change();
    b.c.receive(&g2, v2, PeerGate::PeerConfirms).unwrap();
    let deadline = b.c.state().unwrap().pending.unwrap().deadline;
    fail_at(&mut b, "services", Some("injected".into()), false);
    assert!(b.c.tick(deadline).is_err());
    assert!(matches!(b.c.confirm_received(2), Err(Error::NotPending(2))));
    assert!(matches!(b.c.confirm(2), Err(Error::NotPending(2))));
    assert_eq!(b.c.state().unwrap().pending.map(|p| p.id), Some(2));
    fail_at(&mut b, "services", None, false);
    assert_eq!(b.c.tick(deadline + 1).unwrap(), Some(1));
}

/// #14: a failed revert of an expired change is retried on every tick:
/// the change stays pending and health failed until the revert succeeds.
/// (A failed new change, by contrast, is not retried.)
#[test]
fn failed_revert_is_retried_until_it_succeeds() {
    for step in STEPS {
        let (mut a, _b, _, v2) = peers_with_change();
        let at_2 = live(&mut a);
        let v3 = change_every_layer(&v2);
        a.c.apply(v3, &opts(2, Some(60))).unwrap();
        let deadline = a.c.state().unwrap().pending.unwrap().deadline;
        fail_at(&mut a, step, Some(format!("injected at {step}")), false);
        for n in 0..3 {
            assert!(a.c.tick(deadline + n).is_err(), "{step}");
            let st = a.c.state().unwrap();
            assert_eq!(
                (st.active, st.pending.map(|p| p.id)),
                (3, Some(3)),
                "{step}"
            );
            assert_eq!(applied_level(&mut a), Level::Failed, "{step}");
        }
        fail_at(&mut a, step, None, false);
        assert_eq!(a.c.tick(deadline + 3).unwrap(), Some(2), "{step}");
        let st = a.c.state().unwrap();
        assert_eq!(
            (st.active, st.confirmed, st.pending),
            (2, 2, None),
            "{step}"
        );
        assert_eq!(live(&mut a), at_2, "{step}");
        assert_eq!(applied_level(&mut a), Level::Ok, "{step}");
    }
}

/// #14: a restart while the node runs a mixture (activation and its
/// compensation both failed) activates the recorded generation from
/// scratch: every layer, not only what differs.
#[test]
fn restart_after_a_mixture_activates_the_record_in_full() {
    let (mut a, _b, _, v2) = peers_with_change();
    let at_2 = a.c.system().network.clone();
    let mut v3 = v2.clone();
    v3["networks"]["users"]["mtu"] = json!(1300);
    fail_at(&mut a, "links", Some("injected".into()), false);
    assert!(a.c.apply(v3, &opts(2, None)).is_err());
    assert_eq!(a.c.applied().unwrap(), None);

    let id = a.c.identity().clone();
    let root = a.c.store().root().to_path_buf();
    let mut c = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
    assert_eq!(c.boot(false).unwrap(), 2);
    assert_eq!(c.applied().unwrap(), Some(c.generation(2).unwrap().hash));
    let log = c.system().log.join(" ");
    for step in [
        "nft-load",
        "sysctl",
        "networkd-apply",
        "install",
        "services",
    ] {
        assert!(log.contains(step), "{step} missing from {log}");
    }
    assert_eq!(c.system().network, at_2);
}

/// Review of #34: on the receiving node the peer's sync-link change is
/// the peer's to decide: ordinary changes, a confirmation and a rollback
/// are refused there, before and after it prepared the change.
#[test]
fn receiver_refuses_changes_during_a_link_change() {
    for prepared in [false, true] {
        let (mut a, mut b) = moving_link(60);
        if prepared {
            b.c.confirm_received(2).unwrap();
            a.c.peer_confirmed(2).unwrap();
        }
        let mut v = moved_sync_link();
        v["networks"]["users"]["mtu"] = json!(1400);
        let e = b.c.apply(v, &staging(2, None)).unwrap_err();
        assert!(
            e.to_string().contains("the peer decides"),
            "{prepared}: {e}"
        );
        assert!(b.c.confirm(2).is_err(), "{prepared}");
        assert!(b.c.rollback(None, "admin").is_err(), "{prepared}");
        assert_eq!(at(&b), (2, 1, true), "{prepared}");
        assert_eq!(b.c.in_doubt().unwrap().is_some(), prepared);
        // The admin never confirms on a: both end on the old link.
        let d = a.c.state().unwrap().pending.unwrap().deadline;
        a.c.tick(d).unwrap();
        if prepared {
            follow(&mut b, &mut a);
        } else {
            let d = b.c.state().unwrap().pending.unwrap().deadline;
            b.c.tick(d).unwrap();
        }
        assert_eq!(
            (at(&a), at(&b)),
            ((1, 1, false), (1, 1, false)),
            "{prepared}"
        );
    }
}

/// Review of #34: a decider that restarts while its kept decision is not
/// known to be on disk syncs the state record before publishing it, and
/// withholds it while that fails.
#[test]
fn restarted_decider_withholds_an_unsynced_decision() {
    let (mut a, mut b) = moving_link(0);
    b.c.confirm_received(2).unwrap();
    let root = a.c.store().root().to_path_buf();
    let tmp = root.join(".state.json.tmp");
    fail_syncs(&a, root.clone(), &[1], move || {
        std::fs::create_dir(&tmp).unwrap();
    });
    assert!(a.c.peer_confirmed(2).is_err());
    let _ = std::fs::remove_dir(root.join(".state.json.tmp"));
    assert!(a.c.publishes_pending().unwrap());

    // The process restarts; its state directory still cannot sync.
    let id = a.c.identity().clone();
    a.c = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
    let tries = fail_syncs(&a, root.clone(), &[1, 2, 3, 4, 5, 6, 7, 8], || {});
    a.c.boot(false).unwrap();
    assert!(tries.lock().unwrap().contains(&root), "boot tried to sync");
    assert!(a.c.publishes_pending().unwrap());
    assert_eq!(a.c.published_link_decision().unwrap(), None);
    follow(&mut b, &mut a);
    assert!(b.c.in_doubt().unwrap().is_some());

    // The disk recovers: the decision shows, and the peer follows.
    a.c.store().inject_sync_faults(|_| false);
    a.c.tick(0).unwrap();
    assert!(
        a.c.published_link_decision()
            .unwrap()
            .is_some_and(|d| d.kept)
    );
    follow(&mut b, &mut a);
    assert_eq!((at(&a), at(&b)), ((2, 2, false), (2, 2, false)));
}

#[test]
fn hold_is_reported_and_released_like_any_change() {
    let mut t = setup();
    let mut doc = example();
    doc["cluster"]["hold"] = json!(true);
    t.c.apply(doc.clone(), &opts(0, None)).unwrap();
    let h = t.c.health().unwrap();
    let held = h.check("held").unwrap();
    assert_eq!(held.level, Level::Degraded);
    assert!(
        held.message.contains("cluster.hold=false"),
        "{}",
        held.message
    );
    // Release: one small generation, with a confirm window like any other.
    doc["cluster"]["hold"] = json!(false);
    let r = t.c.apply(doc, &opts(1, Some(120))).unwrap();
    assert_eq!(r.generation.id, 2);
    assert!(t.c.health().unwrap().check("held").is_none());
    t.c.confirm(2).unwrap();
}

#[test]
fn pairing_by_applying_on_each_node_leaves_a_common_base() {
    // #101: fw1 reaches the pairing document at generation 3, fw2 at 1.
    use sparewall_core::pair::{SyncState, adopt_peer_base, push_plan, sync_state};
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    a.c.apply(v, &opts(0, None)).unwrap();
    v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1300);
    a.c.apply(v, &opts(1, None)).unwrap();
    a.c.apply(pair_example(), &opts(2, None)).unwrap();
    b.c.apply(pair_example(), &opts(0, None)).unwrap();
    let (va, vb) = (a.c.view().unwrap(), b.c.view().unwrap());
    assert_eq!(sync_state(&va, Some(&vb)), SyncState::InSync);

    // fw2, with the lower id, takes fw1's generation: nothing new runs.
    assert!(adopt_peer_base(&vb, &va) && !adopt_peer_base(&va, &vb));
    b.c.adopt(
        &a.c.generation(3).unwrap(),
        a.c.document_value(3).unwrap(),
        PeerGate::Immediate,
    )
    .unwrap();
    let vb = b.c.view().unwrap();
    assert_eq!((vb.active, &vb.desired), (3, &va.desired));
    assert!(!adopt_peer_base(&vb, &va) && !adopt_peer_base(&va, &vb));

    // The next change on fw1 is pushed, not diverged.
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1200);
    a.c.apply(v, &opts(3, None)).unwrap();
    let va = a.c.view().unwrap();
    assert_eq!(sync_state(&va, Some(&vb)), SyncState::PeerBehind);
    for id in push_plan(&va, vb.active, &vb.desired).unwrap() {
        b.c.receive(
            &a.c.generation(id).unwrap(),
            a.c.document_value(id).unwrap(),
            PeerGate::Immediate,
        )
        .unwrap();
    }
    assert_eq!(
        sync_state(&a.c.view().unwrap(), Some(&b.c.view().unwrap())),
        SyncState::InSync
    );
    assert_eq!(b.c.active().unwrap(), 4);
}

#[test]
fn admin_password_seeded_synced_and_locked() {
    use sparewall_core::secrets::{ADMIN_PASSWORD, SecretClass};
    const SEED: &str = "$6$rounds=5000$saltsaltsaltsalt$seeded";
    const SET: &str = "$6$rounds=5000$othersaltothersa$changed";
    // Seeded on fw1 at first boot: version 1, set on the account.
    let dir = tempfile::tempdir().unwrap();
    let mut id = identity();
    id.password_hash = Some(SEED.into());
    let mut a = Coordinator::new(Store::open(dir.path()).unwrap(), Fake::default(), id);
    a.boot(false).unwrap();
    a.seed_admin_password().unwrap();
    a.apply_admin_password().unwrap();
    assert_eq!(a.secret_info(ADMIN_PASSWORD).unwrap().unwrap().version, 1);
    assert_eq!(a.system().admin_password.as_deref(), Some(SEED));

    // Changed later (sparewall passwd): a seed at the next boot keeps it.
    a.secret_set(ADMIN_PASSWORD, SET.as_bytes(), SecretClass::Cluster)
        .unwrap();
    a.seed_admin_password().unwrap();
    a.apply_admin_password().unwrap();
    assert_eq!(a.system().admin_password.as_deref(), Some(SET));

    // The peer takes it with the cluster secrets, and so does a lock.
    let mut b = pair_node("fw2");
    b.c.apply_admin_password().unwrap();
    assert_eq!(b.c.system().admin_password, None, "no secret: left alone");
    let changed = b.c.receive_secrets(a.cluster_secrets().unwrap()).unwrap();
    assert!(changed.iter().any(|n| n == ADMIN_PASSWORD));
    b.c.apply_admin_password().unwrap();
    assert_eq!(b.c.system().admin_password.as_deref(), Some(SET));
    a.secret_set(ADMIN_PASSWORD, b"!", SecretClass::Cluster)
        .unwrap();
    b.c.receive_secrets(a.cluster_secrets().unwrap()).unwrap();
    b.c.apply_admin_password().unwrap();
    assert_eq!(b.c.system().admin_password.as_deref(), Some("!"));
}

#[test]
fn hostname_is_the_node_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = Coordinator::new(
        Store::open(dir.path()).unwrap(),
        Fake::default(),
        identity(),
    );
    a.boot(false).unwrap();
    a.apply_hostname().unwrap();
    assert_eq!(a.system().hostname.as_deref(), Some("fw1"));
    let mut b = pair_node("fw2");
    b.c.apply_hostname().unwrap();
    assert_eq!(b.c.system().hostname.as_deref(), Some("fw2"));
}

/// `$6$` crypt(3) of "not a password".
const NOT_A_PASSWORD: &str = "$6$saltsaltsaltsalt$xBi0h9JAwekg0C/DjMgN2QuqkLmpxS6oSlGvlfbpVmNU6BoD2CIlyMob7DONgVGP/f3HoIdRtnZQ3hEVYIRer.";

/// Users log in with their password and get a session with their role;
/// changing or removing a user ends its sessions.
#[test]
fn users_log_in_to_sessions() {
    use sparewall_core::tokens::{Role, current};
    let mut t = setup();
    let root = t.c.store().root().to_path_buf();
    let users = t.c.users().unwrap();
    assert_eq!((users.len(), users[0].name.as_str()), (1, "admin"));
    assert!(users[0].locked, "no admin password yet");

    t.c.user_set("alice", Role::Operator, NOT_A_PASSWORD)
        .unwrap();
    assert!(t.c.login("alice", "wrong").unwrap().is_none());
    assert!(t.c.login("bob", "not a password").unwrap().is_none());
    assert!(t.c.login("../x", "not a password").unwrap().is_none());
    let (tok, s) = t.c.login("alice", "not a password").unwrap().unwrap();
    assert_eq!((s.user.as_deref(), s.role), (Some("alice"), Role::Operator));
    assert!(s.name.starts_with("session-") && s.expires.is_some());
    assert_eq!(t.c.token_use(&tok).unwrap().unwrap().hash, s.hash);

    // A new password (or role) ends the session.
    t.c.user_set("alice", Role::Viewer, NOT_A_PASSWORD).unwrap();
    assert!(current(&root, &s.hash).unwrap().is_none());
    let (_, s) = t.c.login("alice", "not a password").unwrap().unwrap();
    assert_eq!(s.role, Role::Viewer);

    // Removed: a tombstone, which the peer receives, and no sessions.
    assert!(t.c.user_remove("alice").unwrap());
    assert!(current(&root, &s.hash).unwrap().is_none());
    assert!(t.c.login("alice", "not a password").unwrap().is_none());
    assert_eq!(t.c.users().unwrap().len(), 1);
    assert!(
        t.c.cluster_secrets()
            .unwrap()
            .iter()
            .any(|s| s.info.name == "user.alice" && s.info.version == 3)
    );
    assert!(!t.c.user_remove("alice").unwrap());

    // admin is the admin password, and stays an admin.
    t.c.user_set("admin", Role::Admin, NOT_A_PASSWORD).unwrap();
    assert_eq!(t.c.system().admin_password.as_deref(), Some(NOT_A_PASSWORD));
    let (_, s) = t.c.login("admin", "not a password").unwrap().unwrap();
    assert_eq!(s.role, Role::Admin);
    assert!(t.c.user_set("admin", Role::Viewer, NOT_A_PASSWORD).is_err());
    assert!(t.c.user_remove("admin").is_err());
    assert!(t.c.user_set("Bad", Role::Viewer, NOT_A_PASSWORD).is_err());
    assert!(t.c.user_set("carol", Role::Viewer, "plaintext").is_err());
    assert!(
        t.c.user_set("carol", Role::Viewer, "").is_err(),
        "no password to keep"
    );
    t.c.user_set("carol", Role::Viewer, NOT_A_PASSWORD).unwrap();
    t.c.user_set("carol", Role::Admin, "").unwrap();
    let (_, s2) = t.c.login("carol", "not a password").unwrap().unwrap();
    assert_eq!(s2.role, Role::Admin, "role changed, password kept");
    // A change from the peer ends sessions here too.
    t.c.users_changed(&["admin-password".into()]).unwrap();
    assert!(current(&root, &s.hash).unwrap().is_none());
    // API tokens cannot pose as sessions.
    assert!(t.c.token_create("session-x", Role::Admin, None).is_err());
}

/// Two confirmed generations, the second's document then rewritten with a
/// field this release does not know, as a newer release would leave it
/// (#169). Returns the store's directory and the bootstrap firewall.
fn with_unreadable_generation() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let bootstrap = {
        let mut c = Coordinator::new(
            Store::open(dir.path()).unwrap(),
            Fake::default(),
            identity(),
        );
        c.boot(false).unwrap();
        let bootstrap = c.system().nft_body.clone().unwrap();
        c.apply(example(), &opts(0, None)).unwrap();
        let mut v = example();
        v["policy"]["wan->self"]["action"] = json!("reject");
        c.apply(v, &opts(1, None)).unwrap();
        bootstrap
    };
    let p = dir.path().join("generations/2/document.json");
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    doc["management"]["from_the_future"] = json!(true);
    std::fs::write(&p, serde_json::to_string(&doc).unwrap()).unwrap();
    (dir, bootstrap)
}

fn reopen(dir: &tempfile::TempDir) -> Coordinator<Fake> {
    Coordinator::new(
        Store::open(dir.path()).unwrap(),
        Fake::default(),
        identity(),
    )
}

#[test]
fn unreadable_generation_boots_into_bootstrap() {
    let (dir, bootstrap) = with_unreadable_generation();
    // Nothing older to fall back to: the bootstrap configuration runs.
    make_unreadable(&dir, 1);
    // sparewall-early, then sparewalld: neither fails, and both install the
    // bootstrap configuration, which keeps management and SSH up.
    let mut early = reopen(&dir);
    assert_eq!(early.boot(true).unwrap(), 2);
    assert_eq!(early.system().nft_body.as_deref(), Some(bootstrap.as_str()));
    let mut c = reopen(&dir);
    assert_eq!(c.boot(false).unwrap(), 2);
    assert_eq!(c.system().nft_body.as_deref(), Some(bootstrap.as_str()));
    let (id, why) = c.unreadable().next().unwrap();
    assert_eq!(id, 2);
    assert!(why.contains("from_the_future"), "{why}");
    assert!(c.active_document().unwrap().is_none());
    let h = c.health().unwrap();
    let g = h.check("generation").unwrap();
    assert_eq!(g.level, Level::Failed);
    assert!(
        g.message.contains("generation 2 cannot be read"),
        "{}",
        g.message
    );
    assert_eq!(h.check("applied").unwrap().level, Level::Failed);
    // Rolling back to it reports why it cannot be read.
    let e = c.rollback(Some(2), "admin").unwrap_err().to_string();
    assert!(e.contains("from_the_future"), "{e}");
}

#[test]
fn unreadable_generation_recovers_by_rollback() {
    let (dir, _) = with_unreadable_generation();
    let mut c = reopen(&dir);
    c.boot(false).unwrap();
    let g = c.rollback(Some(1), "admin").unwrap();
    assert_eq!((g.id, &g.hash), (3, &c.generation(1).unwrap().hash));
    let h = c.health().unwrap();
    assert_eq!(h.check("generation").unwrap().level, Level::Ok);
    assert_eq!(h.check("applied").unwrap().level, Level::Ok);
    assert!(c.active_document().unwrap().is_some());
}

#[test]
fn unreadable_generation_recovers_by_apply() {
    let (dir, bootstrap) = with_unreadable_generation();
    // Nothing older to fall back to: the bootstrap configuration runs.
    make_unreadable(&dir, 1);
    let mut c = reopen(&dir);
    c.boot(false).unwrap();
    // A change left unconfirmed reverts to the unreadable generation, which
    // runs the bootstrap configuration again.
    let now = jiff::Timestamp::now().as_second();
    c.apply(example(), &opts(2, Some(60))).unwrap();
    assert_ne!(c.system().nft_body.as_deref(), Some(bootstrap.as_str()));
    assert_eq!(c.tick(now + 61).unwrap(), Some(2));
    assert_eq!(c.system().nft_body.as_deref(), Some(bootstrap.as_str()));
    assert_eq!(
        c.health().unwrap().check("generation").unwrap().level,
        Level::Failed
    );
    let r = c.apply(example(), &opts(2, None)).unwrap();
    assert_eq!(r.generation.id, 4);
    let h = c.health().unwrap();
    assert_eq!(h.check("generation").unwrap().level, Level::Ok);
    assert_eq!(h.check("applied").unwrap().level, Level::Ok);
}

#[test]
fn unreadable_generation_refuses_partial_changes_and_backs_up() {
    let (dir, _) = with_unreadable_generation();
    let mut c = reopen(&dir);
    c.boot(false).unwrap();
    // `sparewall set` and patches change the active document; there is
    // none to change.
    let e = c
        .merge(
            &json!({"networks": {"users": {"mtu": 1400}}}),
            &opts(2, None),
        )
        .unwrap_err()
        .to_string();
    assert!(e.contains("apply a whole document"), "{e}");
    let e = c
        .patch(
            &json!([{"op": "replace", "path": "/networks/users/mtu", "value": 1400}]),
            &opts(2, None),
        )
        .unwrap_err()
        .to_string();
    assert!(e.contains("apply a whole document"), "{e}");
    // A backup still works, with the unreadable generation's files as
    // they are.
    let out = tempfile::tempdir().unwrap();
    let src = sparewall_core::backup::Sources {
        leases: None,
        out_dir: out.path().join("backups"),
        image_digest: None,
    };
    let (bundle, _) = c.backup(&src, 20).unwrap();
    let m = sparewall_core::backup::manifest(&bundle).unwrap();
    assert_eq!((m.active, m.generations), (2, vec![1, 2]));
}

/// Make generation `id`'s document unreadable, as in
/// [`with_unreadable_generation`].
fn make_unreadable(dir: &tempfile::TempDir, id: u64) {
    let p = dir.path().join(format!("generations/{id}/document.json"));
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    doc["management"]["from_the_future"] = json!(true);
    std::fs::write(&p, serde_json::to_string(&doc).unwrap()).unwrap();
}

#[test]
fn unreadable_generations_while_a_sync_link_change_is_in_doubt() {
    // Generation 2 is a sync-link change from the peer, in doubt, and this
    // node runs generation 1 in its place while it looks for the peer on
    // the old link.
    for unreadable in [vec![1, 2], vec![1]] {
        let (dir, bootstrap) = with_unreadable_generation();
        if !unreadable.contains(&2) {
            // Readable again: only the generation that runs is not.
            let p = dir.path().join("generations/2/document.json");
            let mut doc: Value =
                serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
            doc["management"]
                .as_object_mut()
                .unwrap()
                .remove("from_the_future");
            std::fs::write(&p, serde_json::to_string(&doc).unwrap()).unwrap();
        }
        make_unreadable(&dir, 1);
        let p = dir.path().join("state.json");
        let mut state: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        state["pending"] = json!({
            "id": 2, "revert_to": 1, "deadline": i64::MAX / 2,
            "from_peer": true, "link_change": true, "prepared": true, "trying_old": true,
        });
        std::fs::write(&p, serde_json::to_string(&state).unwrap()).unwrap();
        let mut c = reopen(&dir);
        assert_eq!(c.boot(false).unwrap(), 2, "{unreadable:?}");
        assert_eq!(
            c.unreadable().map(|(id, _)| id).collect::<Vec<_>>(),
            unreadable,
            "{unreadable:?}"
        );
        assert_eq!(c.system().nft_body.as_deref(), Some(bootstrap.as_str()));
        let g = c.health().unwrap().check("generation").unwrap().clone();
        assert_eq!(g.level, Level::Failed, "{unreadable:?}: {}", g.message);
        assert!(g.message.contains("cannot be read"), "{}", g.message);
    }
}

#[test]
fn an_apply_records_the_schema_revision_it_needs() {
    let mut t = setup();
    // Whatever the document says, it is stored with the revision it needs:
    // 1 without fields added since 0.2.0, so 0.2.0 still reads it.
    let mut v = example();
    v["schema"] = json!(2);
    t.c.apply(v, &opts(0, None)).unwrap();
    assert_eq!(t.c.document_value(1).unwrap()["schema"], 1);
    t.c.merge(&json!({"management": {"web": true}}), &opts(1, None))
        .unwrap();
    assert_eq!(t.c.document_value(2).unwrap()["schema"], 2);
    // A revision newer than this release reads is refused.
    let mut v = example();
    v["schema"] = json!(sparewall_config::SCHEMA_VERSION + 1);
    let e = t.c.apply(v, &opts(2, None)).unwrap_err().to_string();
    assert!(e.contains("this release reads revisions 1 to"), "{e}");
}

#[test]
fn a_generation_from_the_peer_keeps_its_schema_revision() {
    // From a release that wrote `schema: 1` with fields added since: kept
    // as it came, so its hash matches the peer's.
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let g1 = a.c.generation(1).unwrap();
    b.c.receive(&g1, a.c.document_value(1).unwrap(), PeerGate::Immediate)
        .unwrap();
    let mut v = a.c.document_value(1).unwrap();
    v["management"]["web"] = json!(true);
    let doc = sparewall_config::from_value(v.clone()).unwrap();
    let mut g = g1.clone();
    g.id = 2;
    g.base = Some(1);
    g.hash = sparewall_config::hash(&doc);
    b.c.receive(&g, v, PeerGate::Immediate).unwrap();
    assert_eq!(b.c.document_value(2).unwrap()["schema"], 1);
    assert_eq!(b.c.generation(2).unwrap().hash, g.hash);
}

#[test]
fn a_newer_generation_falls_back_to_the_newest_one_this_release_reads() {
    let (dir, _) = with_unreadable_generation();
    // As a newer release writes it: a revision this release does not read.
    let p = dir.path().join("generations/2/document.json");
    let mut doc: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    doc["schema"] = json!(sparewall_config::SCHEMA_VERSION + 1);
    std::fs::write(&p, serde_json::to_string(&doc).unwrap()).unwrap();
    let gen1 = {
        let mut c = reopen(&dir);
        c.boot(false).unwrap();
        // What generation 1 loads, for comparison.
        c.rollback(Some(1), "admin").unwrap();
        c.system().nft_body.clone().unwrap()
    };
    let (dir, _) = with_unreadable_generation();
    std::fs::write(
        dir.path().join("generations/2/document.json"),
        serde_json::to_string(&doc).unwrap(),
    )
    .unwrap();
    let mut c = reopen(&dir);
    assert_eq!(c.boot(false).unwrap(), 2);
    assert_eq!(c.fallback(), 1);
    assert_eq!(c.system().nft_body.as_deref(), Some(gen1.as_str()));
    assert_eq!(
        c.active_document().unwrap().unwrap().policy,
        sparewall_config::from_value(example()).unwrap().policy
    );
    let g = c.health().unwrap().check("generation").unwrap().clone();
    assert_eq!(g.level, Level::Failed);
    assert!(g.message.contains("needs schema revision"), "{}", g.message);
    assert!(g.message.contains("running generation 1"), "{}", g.message);
    // An apply from here diffs against what runs, and recovers.
    c.apply(example(), &opts(2, None)).unwrap();
    assert_eq!(
        c.health().unwrap().check("generation").unwrap().level,
        Level::Ok
    );
}

#[test]
fn a_change_the_peer_cannot_read_is_refused() {
    let mut a = pair_node("fw1");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let mut web = pair_example();
    web["management"]["web"] = json!(true);
    a.c.set_peer_reads(Some(("fw2".into(), 2)));
    a.c.apply(web.clone(), &opts(1, None)).unwrap();
    a.c.apply(pair_example(), &opts(2, None)).unwrap();
    // The peer, as its hello said, reads revision 1 only (0.3.1 or older).
    a.c.set_peer_reads(Some(("fw2".into(), 1)));
    let e =
        a.c.apply(web.clone(), &opts(3, None))
            .unwrap_err()
            .to_string();
    assert!(
        e.contains("needs schema revision 2, and fw2 reads revisions 1 to 1"),
        "{e}"
    );
    let e =
        a.c.merge(&json!({"management": {"web": true}}), &opts(3, None))
            .unwrap_err()
            .to_string();
    assert!(e.contains("upgrade fw2 first"), "{e}");
    let e = a.c.rollback(Some(2), "admin").unwrap_err().to_string();
    assert!(e.contains("upgrade fw2 first"), "{e}");
    // What it reads still goes ahead.
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    a.c.apply(v, &opts(3, None)).unwrap();
    // Once the peer reads it, so does the change.
    a.c.set_peer_reads(Some(("fw2".into(), 2)));
    a.c.apply(web, &opts(4, None)).unwrap();
}

#[test]
fn what_the_peer_reads_is_unknown_until_it_answers() {
    let mut web = pair_example();
    web["management"]["web"] = json!(true);
    // A new pairing is not checked here: the peer checks its own apply.
    let mut a = pair_node("fw1");
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    // Once paired, a revision-2 change needs to know what fw2 reads: not
    // before its first hello, and not from another node.
    let mut v = web.clone();
    v["networks"]["users"]["mtu"] = json!(1400);
    let e =
        a.c.apply(v.clone(), &opts(1, None))
            .unwrap_err()
            .to_string();
    assert!(e.contains("not known until it is reached"), "{e}");
    a.c.set_peer_reads(Some(("fw3".into(), 2)));
    let e =
        a.c.apply(v.clone(), &opts(1, None))
            .unwrap_err()
            .to_string();
    assert!(e.contains("reach fw2 first"), "{e}");
    a.c.set_peer_reads(Some(("fw2".into(), 2)));
    a.c.apply(v.clone(), &opts(1, None)).unwrap();
    // What it said holds while it is out of reach (a failed hello leaves
    // it), and across a restart (#224).
    let id = a.c.identity().clone();
    let root = a.c.store().root().to_path_buf();
    let mut a2 = Coordinator::new(Store::open(&root).unwrap(), Fake::default(), id);
    a2.boot(false).unwrap();
    v["networks"]["users"]["mtu"] = json!(1300);
    a2.apply(v.clone(), &opts(2, None)).unwrap();
    // Forgotten only with the peer.
    a2.set_peer_reads(None);
    let mut later = v.clone();
    later["management"]["sources"] = json!(["10.0.0.0/8"]);
    let e = a2.apply(later, &opts(3, None)).unwrap_err().to_string();
    assert!(e.contains("not known until it is reached"), "{e}");
    // A change that needs no later revision than the running generation's
    // goes ahead: that generation is the peer's too. So a pair restored
    // from its backups can be re-paired, which takes a change before the
    // peer can be reached.
    v["networks"]["users"]["mtu"] = json!(1200);
    a2.apply(v, &opts(3, None)).unwrap();
    // A revision-1 change goes ahead regardless.
    a2.apply(pair_example(), &opts(4, None)).unwrap();
}

#[test]
fn a_gated_push_reaches_a_node_running_an_older_generation() {
    let mut a = pair_node("fw1");
    let dir = tempfile::tempdir().unwrap();
    let id2 = || {
        let mut id = identity();
        id.node = "fw2".into();
        id
    };
    let mut b = Coordinator::new(Store::open(dir.path()).unwrap(), Fake::default(), id2());
    b.boot(false).unwrap();
    a.c.apply(pair_example(), &opts(0, None)).unwrap();
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1400);
    a.c.apply(v, &opts(1, None)).unwrap();
    for id in [1, 2] {
        let g = a.c.generation(id).unwrap();
        b.receive(&g, a.c.document_value(id).unwrap(), PeerGate::Immediate)
            .unwrap();
    }
    // fw2's generation 2 becomes unreadable (a newer release's), so after a
    // restart it runs generation 1 in its place.
    make_unreadable(&dir, 2);
    drop(b);
    let mut b = Coordinator::new(Store::open(dir.path()).unwrap(), Fake::default(), id2());
    b.boot(false).unwrap();
    assert_eq!(b.fallback(), 1);
    // A change from fw1, gated as protocol 2 peers push it, recovers it.
    let mut v = pair_example();
    v["networks"]["users"]["mtu"] = json!(1300);
    a.c.apply(v.clone(), &opts(2, None)).unwrap();
    let doc3 = a.c.document_value(3).unwrap();
    assert!(!b.changes_sync_link(&doc3).unwrap());
    b.receive(&a.c.generation(3).unwrap(), doc3, PeerGate::PeerConfirms)
        .unwrap();
    assert_eq!(b.active().unwrap(), 3);
}

/// The syslog client certificate (#147): referenced before it is set, the
/// change applies with a warning and health says so; once set, its key
/// and certificate are installed for rsyslog, which restarts; dropping
/// the reference removes them.
#[test]
fn syslog_client_certificate() {
    use sparewall_core::secrets::SecretClass;
    use sparewall_render::logging::{SYSLOG_CLIENT_CERT, SYSLOG_CLIENT_KEY};
    let mut t = setup();
    let mut doc = example();
    doc["logging"] = json!({"remote": {
        "provider": "syslog", "destination": "logs.example.org", "protocol": "relp",
        "tls": true, "certificate": "secret:log-client",
    }});
    let r = t.c.apply(doc.clone(), &opts(0, None)).unwrap();
    assert!(
        r.warnings
            .iter()
            .any(|w| w.contains("\"log-client\" is not set")),
        "{:?}",
        r.warnings
    );
    assert_eq!(
        t.c.health().unwrap().check("log-forwarding").unwrap().level,
        Level::Degraded
    );
    assert!(t.c.system().secret_files.is_empty());

    // Neither a key nor a certificate alone will do.
    t.c.secret_set(
        "log-client",
        b"-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----\n",
        SecretClass::Cluster,
    )
    .unwrap();
    t.c.refresh_runtime_secrets(&["log-client".to_string()])
        .unwrap();
    assert!(t.c.system().secret_files.is_empty());
    assert!(
        t.c.health()
            .unwrap()
            .check("log-forwarding")
            .unwrap()
            .message
            .contains("needs a private key")
    );

    let bundle = "-----BEGIN PRIVATE KEY-----\nKK\n-----END PRIVATE KEY-----\n\
                  -----BEGIN CERTIFICATE-----\nC1\n-----END CERTIFICATE-----\n\
                  -----BEGIN CERTIFICATE-----\nC2\n-----END CERTIFICATE-----\n";
    t.c.secret_set("log-client", bundle.as_bytes(), SecretClass::Cluster)
        .unwrap();
    let before = t.c.system().log.len();
    t.c.refresh_runtime_secrets(&["log-client".to_string()])
        .unwrap();
    let files = &t.c.system().secret_files;
    assert_eq!(
        String::from_utf8_lossy(&files[SYSLOG_CLIENT_KEY]),
        "-----BEGIN PRIVATE KEY-----\nKK\n-----END PRIVATE KEY-----\n"
    );
    assert_eq!(
        String::from_utf8_lossy(&files[SYSLOG_CLIENT_CERT]),
        "-----BEGIN CERTIFICATE-----\nC1\n-----END CERTIFICATE-----\n\
         -----BEGIN CERTIFICATE-----\nC2\n-----END CERTIFICATE-----\n"
    );
    assert!(
        t.c.system().log[before..]
            .iter()
            .any(|l| l.starts_with("services ")
                && l.contains("rsyslog.service")
                && l.ends_with("changed logging")),
        "{:?}",
        &t.c.system().log[before..]
    );
    assert!(t.c.health().unwrap().check("log-forwarding").is_none());

    doc["logging"] = json!({"remote": {"destination": "https://logs.example.org:19532"}});
    t.c.apply(doc, &opts(1, None)).unwrap();
    assert!(t.c.system().secret_files.is_empty());
}

/// IPv6 in health, status and metrics (#216): degraded until the WAN has
/// an IPv6 default route and the prefix the users network takes a /64 of.
#[test]
fn ipv6_health_and_metrics_follow_the_wan() {
    let mut t = setup();
    let mut v = example();
    sparewall_config::merge_patch(
        &mut v,
        &serde_json::json!({"networks": {
            "wan": {"ipv6": {"mode": "dhcpv6"}},
            "users": {"ipv6": {"mode": "delegated", "subnet_id": 1}}}}),
    );
    t.c.apply(v, &opts(0, None)).unwrap();
    let h = t.c.health().unwrap();
    let c = h.check("ipv6").unwrap();
    assert_eq!(c.level, Level::Degraded);
    assert_eq!(
        c.message,
        "wan: no IPv6 default route; wan: no delegated prefix, so users has no IPv6"
    );
    let m = t.c.metrics().unwrap();
    assert!(
        m.contains("sparewall_ipv6_default_route{network=\"wan\"} 0\n"),
        "{m}"
    );
    assert!(
        !m.contains("sparewall_ipv6_delegated_prefix_valid_seconds"),
        "{m}"
    );

    let lt = |a: &str| sparewall_core::ipv6::Lifetimed {
        address: a.into(),
        preferred_seconds: Some(1800),
        valid_seconds: Some(3600),
    };
    t.c.system().ipv6.insert(
        "wan".into(),
        sparewall_core::ipv6::LinkIpv6 {
            addresses: vec![lt("2001:db8:ffff::100/128")],
            delegated: vec![lt("2001:db8:100::/56")],
            default_gateway: Some("fe80::1".parse().unwrap()),
        },
    );
    let h = t.c.health().unwrap();
    assert_eq!(h.check("ipv6").unwrap().level, Level::Ok);
    let m = t.c.metrics().unwrap();
    for line in [
        "sparewall_ipv6_default_route{network=\"wan\"} 1\n",
        "sparewall_ipv6_delegated_prefix_valid_seconds{network=\"wan\",prefix=\"2001:db8:100::/56\"} 3600\n",
        "sparewall_ipv6_delegated_prefix_preferred_seconds{network=\"wan\",prefix=\"2001:db8:100::/56\"} 1800\n",
    ] {
        assert!(m.contains(line), "{line} not in {m}");
    }
}

#[test]
fn no_ipv6_no_ipv6_check() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    assert!(t.c.health().unwrap().check("ipv6").is_none());
    assert!(!t.c.metrics().unwrap().contains("sparewall_ipv6"));
}

/// #398: API tokens follow the pair. Each is a cluster secret too, so the
/// peer learns it (and its revocation) when the secrets arrive; last use
/// stays per node, and browser sessions aren't shared.
#[test]
fn api_tokens_follow_the_pair() {
    use sparewall_core::tokens::{Role, current};
    let mut a = setup();
    let mut b = setup();
    let sync = |from: &mut T, to: &mut T| {
        let changed =
            to.c.receive_secrets(from.c.cluster_secrets().unwrap())
                .unwrap();
        to.c.tokens_from_secrets(Some(&changed)).unwrap();
    };
    let (tok, info) = a.c.token_create("prom", Role::Monitor, None).unwrap();
    assert!(info.shared);
    sync(&mut a, &mut b);
    assert_eq!(
        b.c.token_check(&tok).unwrap(),
        Some(Role::Monitor),
        "made on a, works on b"
    );
    let broot = b.c.store().root().to_path_buf();
    assert!(
        current(&broot, &info.hash).unwrap().is_some(),
        "bound connections see it"
    );
    // Last use stays with the node it was used on, across an update.
    assert!(b.c.tokens().unwrap()[0].last_used.is_some());
    assert!(a.c.tokens().unwrap()[0].last_used.is_none());
    sync(&mut a, &mut b);
    assert!(
        b.c.tokens().unwrap()[0].last_used.is_some(),
        "b's last use kept"
    );

    // Revoked on b, it's revoked on a when b's secrets arrive.
    assert!(b.c.token_revoke("prom").unwrap());
    assert_eq!(b.c.token_check(&tok).unwrap(), None);
    sync(&mut b, &mut a);
    assert_eq!(
        a.c.token_check(&tok).unwrap(),
        None,
        "revoked on b, revoked on a"
    );
    assert!(a.c.tokens().unwrap().is_empty());
    // The name can be used again, and the new one follows the pair.
    let (tok2, _) = a.c.token_create("prom", Role::Monitor, None).unwrap();
    sync(&mut a, &mut b);
    assert_eq!(b.c.token_check(&tok2).unwrap(), Some(Role::Monitor));

    // Sessions stay with the node that signed the user in.
    const HASH: &str = "$6$saltsaltsaltsalt$xBi0h9JAwekg0C/DjMgN2QuqkLmpxS6oSlGvlfbpVmNU6BoD2CIlyMob7DONgVGP/f3HoIdRtnZQ3hEVYIRer.";
    a.c.user_set("alice", Role::Viewer, HASH).unwrap();
    let (stok, _) = a.c.login("alice", "not a password").unwrap().unwrap();
    assert!(
        !a.c.cluster_secrets()
            .unwrap()
            .iter()
            .any(|s| s.info.name.starts_with("token.session-")),
        "a session isn't shared"
    );
    sync(&mut a, &mut b);
    assert_eq!(b.c.token_check(&stok).unwrap(), None);

    // A name too long for its shared record's secret is refused.
    assert!(
        a.c.token_create(&"x".repeat(60), Role::Viewer, None)
            .is_err()
    );
}

/// #398: tokens made before they were shared (by 0.9.0) are published at
/// start, and one whose name the pair already uses for another token is
/// renamed rather than replacing it.
#[test]
fn unshared_tokens_are_published_at_start() {
    use sparewall_core::tokens::Role;
    let mut a = setup();
    let mut b = setup();
    let (ta, _) = a.c.token_create("mon", Role::Monitor, None).unwrap();
    let (tb, _) = b.c.token_create("mon", Role::Monitor, None).unwrap();
    let (tc, _) = b.c.token_create("ci", Role::Operator, None).unwrap();
    // As 0.9.0 left b's: no shared records, no `shared` marks.
    for n in ["token.mon", "token.ci"] {
        b.c.secret_delete(n).unwrap();
    }
    let path = b.c.store().root().join("tokens.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"shared\": true", "\"shared\": false");
    std::fs::write(&path, raw).unwrap();
    assert!(b.c.tokens().unwrap().iter().all(|t| !t.shared));
    // a's arrive, then b starts.
    let changed = b.c.receive_secrets(a.c.cluster_secrets().unwrap()).unwrap();
    assert_eq!(changed, ["token.mon"]);
    let renamed = b.c.tokens_from_secrets(None).unwrap();
    assert_eq!(renamed, ["mon-fw1"]);
    for (tok, role) in [
        (&ta, Role::Monitor),
        (&tb, Role::Monitor),
        (&tc, Role::Operator),
    ] {
        assert_eq!(
            b.c.token_check(tok).unwrap(),
            Some(role),
            "every token still works on b"
        );
    }
    let names: Vec<String> = b.c.tokens().unwrap().into_iter().map(|t| t.name).collect();
    assert!(
        names.contains(&"mon".to_string())
            && names.contains(&"mon-fw1".to_string())
            && names.contains(&"ci".to_string()),
        "{names:?}"
    );
    // And they reach a.
    let changed = a.c.receive_secrets(b.c.cluster_secrets().unwrap()).unwrap();
    a.c.tokens_from_secrets(Some(&changed)).unwrap();
    for tok in [&ta, &tb, &tc] {
        assert!(
            a.c.token_check(tok).unwrap().is_some(),
            "b's tokens work on a"
        );
    }
}

/// #398, review: an ordinary secret named like a token's record (made
/// before tokens were shared) is left alone, and its name can't be taken
/// by a token; names are checked as before.
#[test]
fn ordinary_token_secrets_are_left_alone() {
    use sparewall_core::secrets::SecretClass;
    use sparewall_core::tokens::Role;
    let mut t = setup();
    t.c.secret_set("token.api", b"not json", SecretClass::Cluster)
        .unwrap();
    // Start: no error, the secret untouched.
    assert!(t.c.tokens_from_secrets(None).unwrap().is_empty());
    assert_eq!(t.c.secret_get("token.api").unwrap().unwrap(), b"not json");
    assert!(!t.c.secret_is_token("token.api").unwrap());
    let e = t.c.token_create("api", Role::Viewer, None).unwrap_err();
    assert!(e.to_string().contains("holds something else"), "{e}");
    assert_eq!(t.c.secret_get("token.api").unwrap().unwrap(), b"not json");
    // Revoking by that name doesn't touch it either.
    assert!(!t.c.token_revoke("api").unwrap());
    assert_eq!(t.c.secret_get("token.api").unwrap().unwrap(), b"not json");
    for bad in ["", "-x", ".x", "session-x"] {
        assert!(
            t.c.token_create(bad, Role::Viewer, None).is_err(),
            "{bad:?}"
        );
    }
    let (_, info) = t.c.token_create("ok", Role::Viewer, None).unwrap();
    assert!(t.c.secret_is_token("token.ok").unwrap());
    assert!(sparewall_core::tokens::is_token_record(
        &t.c.secret_get("token.ok").unwrap().unwrap()
    ));
    assert!(info.shared);
}

/// #398, review: a legacy token renamed on a clash gets a name no other
/// token here, nor the pair, nor an ordinary secret uses, and one that
/// fits a secret name.
#[test]
fn legacy_tokens_are_renamed_to_free_names() {
    use sparewall_core::secrets::SecretClass;
    use sparewall_core::tokens::Role;
    let mut a = setup();
    let mut b = setup();
    let long = "l".repeat(58);
    let (pa, _) = a.c.token_create("foo", Role::Viewer, None).unwrap();
    a.c.token_create(&long, Role::Viewer, None).unwrap();
    let (fb, _) = b.c.token_create("foo", Role::Viewer, None).unwrap();
    let (fb1, _) = b.c.token_create("foo-fw1", Role::Viewer, None).unwrap();
    let (lb, _) = b.c.token_create(&long, Role::Viewer, None).unwrap();
    let (sb, _) = b.c.token_create("api", Role::Viewer, None).unwrap();
    // As 0.9.0 left b's, and with an ordinary secret by one of the names.
    for n in ["foo", "foo-fw1", long.as_str(), "api"] {
        b.c.secret_delete(&format!("token.{n}")).unwrap();
    }
    b.c.secret_set("token.api", b"plain", SecretClass::Cluster)
        .unwrap();
    let path = b.c.store().root().join("tokens.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap()
        .replace("\"shared\": true", "\"shared\": false");
    std::fs::write(&path, raw).unwrap();
    b.c.receive_secrets(a.c.cluster_secrets().unwrap()).unwrap();
    let mut renamed = b.c.tokens_from_secrets(None).unwrap();
    renamed.sort();
    let names: Vec<String> = b.c.tokens().unwrap().into_iter().map(|t| t.name).collect();
    let mut unique = names.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), names.len(), "duplicate names: {names:?}");
    assert!(renamed.contains(&"foo-fw1-2".to_string()), "{renamed:?}");
    assert!(renamed.contains(&"api-fw1".to_string()), "{renamed:?}");
    for n in &renamed {
        assert!(
            sparewall_core::secrets::name_ok(&format!("token.{n}")),
            "{n}"
        );
    }
    for tok in [&pa, &fb, &fb1, &lb, &sb] {
        assert!(
            b.c.token_check(tok).unwrap().is_some(),
            "every token works on b"
        );
    }
    assert_eq!(b.c.secret_get("token.api").unwrap().unwrap(), b"plain");
}

/// #398, review: a token's record from the peer never replaces an
/// ordinary secret by the same name here, nor the other way round,
/// whatever the versions.
#[test]
fn token_records_and_ordinary_secrets_never_replace_each_other() {
    use sparewall_core::secrets::SecretClass;
    use sparewall_core::tokens::Role;
    let mut a = setup();
    let mut b = setup();
    // b has an ordinary node secret token.api; a makes a token "api",
    // then revokes and remakes it, so its record is at a higher version.
    b.c.secret_set("token.api", b"plain", SecretClass::Node)
        .unwrap();
    a.c.token_create("api", Role::Viewer, None).unwrap();
    a.c.token_revoke("api").unwrap();
    let (tok, _) = a.c.token_create("api", Role::Viewer, None).unwrap();
    let changed = b.c.receive_secrets(a.c.cluster_secrets().unwrap()).unwrap();
    assert!(!changed.iter().any(|n| n == "token.api"), "{changed:?}");
    b.c.tokens_from_secrets(Some(&changed)).unwrap();
    assert_eq!(b.c.secret_get("token.api").unwrap().unwrap(), b"plain");
    assert_eq!(b.c.token_check(&tok).unwrap(), None);
    // And the other way: an ordinary cluster secret from the peer doesn't
    // replace a token's record here.
    let mut c = setup();
    let (ctok, _) = c.c.token_create("ci", Role::Viewer, None).unwrap();
    let mut d = setup();
    for _ in 0..3 {
        d.c.secret_set("token.ci", b"plain", SecretClass::Cluster)
            .unwrap();
    }
    let changed = c.c.receive_secrets(d.c.cluster_secrets().unwrap()).unwrap();
    assert!(changed.is_empty(), "{changed:?}");
    c.c.tokens_from_secrets(Some(&changed)).unwrap();
    assert_eq!(c.c.token_check(&ctok).unwrap(), Some(Role::Viewer));
}

/// #415: a push naming a generation stored here gets the same refusals as
/// a new one: one older than what runs is a conflict, and so is any push
/// while a change waits for confirmation here.
#[test]
fn a_stored_generation_is_not_rerun_by_a_push() {
    let (a, mut b, g2, v2) = peers_with_change();
    b.c.receive(&g2, v2.clone(), PeerGate::Immediate).unwrap();
    let g1 = a.c.generation(1).unwrap();
    let v1 = a.c.document_value(1).unwrap();
    // Older, stored, inactive: refused, not run again.
    let tries = b.c.system().log.len();
    assert!(matches!(
        b.c.receive(&g1, v1, PeerGate::Immediate),
        Err(Error::Conflict { current: 2 })
    ));
    assert_eq!(b.c.system().log.len(), tries, "nothing ran");
    // A change pending here: a push of a stored generation is refused too.
    let mut v3 = v2.clone();
    v3["dhcp"]["lease_time"] = json!(3600);
    b.c.apply(v3, &opts(2, Some(300))).unwrap();
    assert!(b.c.can_receive(&g2).is_err());
    assert!(matches!(
        b.c.receive(&g2, v2, PeerGate::Immediate),
        Err(Error::Conflict { .. })
    ));
    assert_eq!(b.c.state().unwrap().pending.map(|p| p.id), Some(3));
    let _ = a;
}

/// #421: a peer's change keeps its health gate when confirmed here, and a
/// local change can't go on top of it while it waits.
#[test]
fn a_peers_pending_change_keeps_its_health_gate() {
    let (_a, mut b, g2, v2) = peers_with_change();
    let doc = sparewall_config::from_value(v2.clone()).unwrap();
    let m = sparewall_render::render(&doc, "fw2").unwrap().meta;
    for l in m.required_links.iter().chain(&m.replication_links) {
        b.c.system().links.insert(l.clone(), "up".into());
    }
    b.c.receive(&g2, v2.clone(), PeerGate::PeerConfirms)
        .unwrap();
    // A local change on top: refused while the peer's waits.
    let mut v3 = v2.clone();
    v3["dhcp"]["lease_time"] = json!(3600);
    let e = b.c.apply(v3, &opts(2, None)).unwrap_err();
    assert!(
        e.to_string()
            .contains("waiting for the peer's confirmation"),
        "{e}"
    );
    // It broke a link: confirming it here is refused, as the peer's would be.
    let l = m.required_links.first().unwrap().clone();
    b.c.system().links.insert(l, "down".into());
    let e = b.c.confirm(2).unwrap_err();
    assert!(
        e.to_string().contains("fails what did not fail before"),
        "{e}"
    );
    assert_eq!(b.c.state().unwrap().pending.map(|p| p.id), Some(2));
}

/// #420: a generation is pruned by renaming it aside first, so a crash
/// partway through deleting it never leaves one that lists but can't be
/// read; opening the store finishes a prune a crash cut short.
#[test]
fn a_prune_cut_short_is_finished_at_open() {
    let mut t = setup();
    t.c.apply(example(), &opts(0, None)).unwrap();
    let gens = t.c.store().root().join("generations");
    // As a crash would leave it: renamed aside, half deleted.
    let aside = gens.join(".prune-7");
    std::fs::create_dir_all(aside.join("rendered")).unwrap();
    std::fs::write(aside.join("rendered/x"), "x").unwrap();
    // And one torn some other way: no meta.json, so not listed.
    std::fs::create_dir_all(gens.join("9")).unwrap();
    std::fs::write(gens.join("9/document.json"), "{}").unwrap();
    let store = sparewall_core::store::Store::open(t.c.store().root()).unwrap();
    assert!(!aside.exists(), "the prune was finished");
    assert_eq!(store.ids().unwrap(), vec![1]);
}

/// #442: a deleted cluster secret leaves a tombstone that reaches the
/// peer, so the peer's copy is deleted rather than coming back; and a
/// secret set again after a delete continues from the tombstone's
/// version, so the rotation wins over the peer's older copy.
#[test]
fn deleted_secrets_stay_deleted_on_a_pair() {
    use sparewall_core::secrets::SecretClass;
    let mut a = setup();
    let mut b = setup();
    let send = |from: &mut T, to: &mut T| {
        let mut all = from.c.cluster_secrets().unwrap();
        all.extend(from.c.cluster_tombstones());
        to.c.receive_secrets(all).unwrap()
    };
    for _ in 0..5 {
        a.c.secret_set("s", b"old", SecretClass::Cluster).unwrap();
    }
    send(&mut a, &mut b);
    assert_eq!(b.c.secret_info("s").unwrap().unwrap().version, 5);

    // A plain delete on a: b's copy goes too, and doesn't come back.
    assert!(a.c.secret_remove("s").unwrap());
    assert_eq!(send(&mut a, &mut b), ["s"]);
    assert!(b.c.secret_get("s").unwrap().is_none());
    assert!(send(&mut b, &mut a).is_empty());
    assert!(a.c.secret_get("s").unwrap().is_none());

    // Delete, then set: version 7, over the tombstone at 6; b takes it,
    // and b's sending everything again doesn't undo it.
    a.c.secret_set("t", b"v1", SecretClass::Cluster).unwrap();
    a.c.secret_set("t", b"v1b", SecretClass::Cluster).unwrap();
    send(&mut a, &mut b);
    a.c.secret_remove("t").unwrap();
    let info = a.c.secret_set("t", b"new", SecretClass::Cluster).unwrap();
    assert_eq!(info.version, 4);
    assert!(a.c.secret_tombstone("t").unwrap().is_none());
    send(&mut a, &mut b);
    assert_eq!(b.c.secret_get("t").unwrap().as_deref(), Some(&b"new"[..]));
    assert!(send(&mut b, &mut a).is_empty());
    assert_eq!(a.c.secret_get("t").unwrap().as_deref(), Some(&b"new"[..]));

    // A tombstone older than a value set on the peer since loses.
    b.c.secret_set("u", b"b's", SecretClass::Cluster).unwrap();
    send(&mut b, &mut a);
    a.c.secret_remove("u").unwrap(); // tombstone at 2
    b.c.secret_set("u", b"b's again", SecretClass::Cluster)
        .unwrap(); // 2
    b.c.secret_set("u", b"b's third", SecretClass::Cluster)
        .unwrap(); // 3
    send(&mut a, &mut b);
    assert_eq!(
        b.c.secret_get("u").unwrap().as_deref(),
        Some(&b"b's third"[..])
    );
    send(&mut b, &mut a);
    assert_eq!(
        a.c.secret_get("u").unwrap().as_deref(),
        Some(&b"b's third"[..])
    );

    // Node secrets leave no tombstone.
    a.c.secret_set("n", b"x", SecretClass::Node).unwrap();
    a.c.secret_remove("n").unwrap();
    assert!(a.c.secret_tombstone("n").unwrap().is_none());
}

/// #442: one secret from the peer that can't be stored doesn't stop the
/// others in the batch.
#[test]
fn one_bad_secret_doesnt_stop_the_rest() {
    use sparewall_core::secrets::{SecretClass, SecretInfo, SharedSecret};
    let mut b = setup();
    let s = |name: &str| SharedSecret {
        info: SecretInfo {
            name: name.into(),
            class: SecretClass::Cluster,
            version: 1,
            updated: "2026-11-30T00:00:00Z".into(),
        },
        value: b"v".to_vec(),
        removed: false,
    };
    let changed = b.c.receive_secrets(vec![s("bad/name"), s("good")]).unwrap();
    assert_eq!(changed, ["good"]);
}

/// #441: the deciding node is gone for good while its sync-link change is
/// in doubt here. `sparewall sync --from` this node keeps it here, on the
/// new link, even while the node was looking for its peer on the old one.
#[test]
fn an_in_doubt_change_is_kept_here_when_the_peer_is_gone() {
    for trying_old in [false, true] {
        let (_a, mut b) = moving_link(0);
        b.c.confirm_received(2).unwrap();
        if trying_old {
            b.c.alternate_in_doubt().unwrap();
            assert!(b.c.in_doubt().unwrap().is_some_and(|(_, _, old)| old));
        }
        b.c.keep_in_doubt_here().unwrap();
        assert!(b.c.in_doubt().unwrap().is_none(), "{trying_old}");
        assert_eq!(at(&b), (2, 2, false), "{trying_old}");
        let net = format!("{:?}", b.c.system().network);
        assert!(
            net.contains("10.255.1.2/30"),
            "on the new link: {trying_old}"
        );
    }
}

/// #455: a node that only receives generations prunes them as one that
/// applies does, keeping what its state names.
#[test]
fn a_node_that_only_receives_prunes() {
    use sparewall_core::coordinator::DEFAULT_KEEP;
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    let n = DEFAULT_KEEP as u64 + 5;
    for i in 0..n {
        let mut v = pair_example();
        v["networks"]["users"]["mtu"] = json!(1400 + i);
        let id = a.c.apply(v, &opts(i, None)).unwrap().generation.id;
        let g = a.c.generation(id).unwrap();
        b.c.receive(&g, a.c.document_value(id).unwrap(), PeerGate::Immediate)
            .unwrap();
    }
    assert_eq!(b.c.active().unwrap(), n);
    let kept = b.c.store().ids().unwrap();
    assert!(kept.len() <= DEFAULT_KEEP, "{} kept", kept.len());
    assert!(kept.contains(&n));
}

/// Review of #461: a node far behind takes the peer's history first, then
/// the generation it leads to; nothing on the way is pruned before that
/// receive walks back to the active one.
#[test]
fn a_long_push_through_history_isnt_pruned_halfway() {
    use sparewall_core::coordinator::DEFAULT_KEEP;
    let mut a = pair_node("fw1");
    let mut b = pair_node("fw2");
    let apply = |a: &mut T, i: u64| {
        let mut v = pair_example();
        v["networks"]["users"]["mtu"] = json!(1400 + i);
        a.c.apply(v, &opts(i, None)).unwrap().generation.id
    };
    // b follows a for five generations, then falls behind.
    for i in 0..5 {
        let id = apply(&mut a, i);
        let g = a.c.generation(id).unwrap();
        b.c.receive(&g, a.c.document_value(id).unwrap(), PeerGate::Immediate)
            .unwrap();
    }
    let mut last = 0;
    for i in 5..(DEFAULT_KEEP as u64 + 4) {
        last = apply(&mut a, i);
    }
    // What a still has after b's active, as a push sends it.
    let ids: Vec<u64> =
        a.c.store()
            .ids()
            .unwrap()
            .into_iter()
            .filter(|&id| id > 5)
            .collect();
    assert_eq!(ids.first(), Some(&6), "a still has what b needs");
    for &id in &ids[..ids.len() - 1] {
        let g = a.c.generation(id).unwrap();
        b.c.receive_history(&g, a.c.document_value(id).unwrap())
            .unwrap();
    }
    let g = a.c.generation(last).unwrap();
    b.c.receive(&g, a.c.document_value(last).unwrap(), PeerGate::Immediate)
        .unwrap();
    assert_eq!(b.c.active().unwrap(), last);
    assert!(b.c.store().ids().unwrap().len() <= DEFAULT_KEEP);
}

/// #331: the document's time zone is the node's, and UTC without one.
#[test]
fn the_time_zone_follows_the_document() {
    let mut t = setup();
    // Booting sets the zone the bootstrap configuration has: UTC.
    assert_eq!(t.c.system().timezone.as_deref(), Some("UTC"));
    let mut v = example();
    v["timezone"] = json!("America/Chicago");
    t.c.apply(v, &opts(0, None)).unwrap();
    assert_eq!(t.c.system().timezone.as_deref(), Some("America/Chicago"));
    // Without it, back to UTC.
    t.c.apply(example(), &opts(1, None)).unwrap();
    assert_eq!(t.c.system().timezone.as_deref(), Some("UTC"));
}

/// #331: a scheduled rule's gates follow its schedule, in the document's
/// zone: set when the table loads, and changed only when a schedule
/// starts or ends.
#[test]
fn scheduled_rules_follow_the_clock() {
    let mut t = setup();
    let mut v = example();
    v["timezone"] = json!("America/Chicago");
    v["schedules"] = json!({"bedtime": [{"days": ["mon"], "from": "21:30", "to": "07:00"}]});
    v["policy"]["users->wan"]["rules"] =
        json!({"bedtime": {"order": 100, "schedule": "bedtime", "action": "reject"}});
    t.c.apply(v, &opts(0, None)).unwrap();
    // The load shut or opened the gates as the clock said then.
    assert_eq!(t.c.system().nft_scripts.len(), 1);
    let at = |s: &str| -> jiff::Timestamp { s.parse().unwrap() };
    // Monday 2026-12-07, 22:00 in Chicago (04:00Z on the 8th): on.
    let next = t.c.apply_schedules(at("2026-12-08T04:00:00Z")).unwrap();
    assert_eq!(next, Some(at("2026-12-08T13:00:00Z")));
    let on = t.c.system().nft_scripts.last().unwrap().clone();
    assert!(
        on.contains("add rule inet sparewall sched_on_0 jump sched_rule_0"),
        "{on}"
    );
    assert!(
        on.contains("add rule inet sparewall sched_cut_0 counter reject"),
        "{on}"
    );
    // Still on a minute later: nothing to change, nothing run.
    let n = t.c.system().nft_scripts.len();
    t.c.apply_schedules(at("2026-12-08T04:01:00Z")).unwrap();
    assert_eq!(t.c.system().nft_scripts.len(), n);
    // Tuesday 07:00 there: off, until next Monday 21:30.
    let next = t.c.apply_schedules(at("2026-12-08T13:00:00Z")).unwrap();
    assert_eq!(next, Some(at("2026-12-15T03:30:00Z")));
    let off = t.c.system().nft_scripts.last().unwrap();
    assert!(
        off.contains("flush chain inet sparewall sched_on_0"),
        "{off}"
    );
    assert!(!off.contains("add rule"), "{off}");
}

/// Status says each schedule in use, whether it is on, until when in the
/// document's zone, and its rules (#331).
#[test]
fn status_says_what_each_schedule_is_doing() {
    let mut v = example();
    v["timezone"] = json!("America/Chicago");
    v["schedules"] = json!({
        "bedtime": [{"days": ["mon"], "from": "21:30", "to": "07:00"}],
        "unused": [{"days": ["sat"], "from": "09:00", "to": "10:00"}],
    });
    v["policy"]["users->wan"]["rules"] = json!({
        "bedtime": {"order": 100, "schedule": "bedtime", "action": "reject"},
        "late-ok": {"order": 50, "proto": "tcp", "dport": 443, "schedule": "bedtime", "action": "accept"},
    });
    let doc: sparewall_config::Document = serde_json::from_value(v).unwrap();
    let at = |s: &str| -> jiff::Timestamp { s.parse().unwrap() };
    type C = Coordinator<sparewall_core::system::Fake>;
    let st = C::schedule_status(&doc, at("2026-12-08T04:00:00Z")).unwrap();
    assert_eq!(
        st,
        json!({"bedtime": {"on": true, "until": "2026-12-08T07:00:00-06:00",
            "rules": ["users->wan:bedtime", "users->wan:late-ok"]}})
    );
    let st = C::schedule_status(&doc, at("2026-12-08T13:00:00Z")).unwrap();
    assert_eq!(st["bedtime"]["on"], json!(false));
    assert_eq!(st["bedtime"]["until"], json!("2026-12-14T21:30:00-06:00"));
    // No rule on a schedule: nothing to say.
    let mut plain = doc.clone();
    plain.policy.get_mut("users->wan").unwrap().rules.clear();
    assert_eq!(C::schedule_status(&plain, at("2026-12-08T04:00:00Z")), None);
}
