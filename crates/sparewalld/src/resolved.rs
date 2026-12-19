//! Each node fills resolved address sets from its own DNS answers. Keep a
//! copy per question so one failed lookup doesn't undo another's refresh.
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime};

use serde_json::Value;
use sha2::{Digest, Sha256};
use sparewall_config::model::{MAX_RESOLVED_ENTRIES, ObjectKind};
use sparewall_core::{Check, Level};
use tokio::sync::broadcast;

use crate::service::{Core, with_core_raw};

const ROUND: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(15 * 60);
const RETIRE: Duration = Duration::from_secs(24 * 3600);
const CHECK: &str = "resolved";

type Addresses = BTreeSet<IpAddr>;

fn addresses(text: &str, family: ObjectKind) -> Addresses {
    // dig +short can include CNAME targets as well as addresses.
    text.lines()
        .filter_map(|s| s.trim().parse::<IpAddr>().ok())
        .filter(|a| match family {
            ObjectKind::Ipv4 => a.is_ipv4(),
            ObjectKind::Ipv6 => a.is_ipv6(),
            ObjectKind::Port => false,
        })
        .collect()
}

async fn lookup(host: &str, kind: ObjectKind, server: Option<IpAddr>) -> Result<Addresses, String> {
    let mut cmd = tokio::process::Command::new("dig");
    cmd.args(["+short", "+time=2", "+tries=1"]);
    if let Some(ip) = server {
        cmd.arg(format!("@{ip}"));
    }
    let rr = if kind == ObjectKind::Ipv6 {
        "AAAA"
    } else {
        "A"
    };
    let out = tokio::time::timeout(
        Duration::from_secs(15),
        cmd.args(["-q", host, "-t", rr])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "lookup timed out".to_string())?
    .map_err(|e| format!("dig: {e}"))?;
    if !out.status.success() {
        return Err(format!("dig: {}", out.status));
    }
    let got = addresses(&String::from_utf8_lossy(&out.stdout), kind);
    if got.is_empty() {
        return Err(format!("no {rr} addresses returned"));
    }
    Ok(got)
}

// A change of family, name or resolver must never reuse the old answers.
fn cache(
    dir: &Path,
    object: &str,
    host: &str,
    kind: ObjectKind,
    server: Option<IpAddr>,
) -> PathBuf {
    let key = format!("{object}:{host}:{kind:?}:{server:?}");
    dir.join(hex::encode(Sha256::digest(key)))
}

struct Question {
    host: String,
    path: PathBuf,
    current: Addresses,
    due: bool,
}

impl Question {
    fn update(&mut self, result: Result<Addresses, String>) -> Result<(), String> {
        let got = result?;
        let text = got
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        sparewall_core::store::write_atomic(&self.path, text.as_bytes())
            .map_err(|e| format!("cannot keep answers: {e}"))?;
        self.current = got;
        Ok(())
    }
}

fn union(questions: &[Question]) -> Addresses {
    questions
        .iter()
        .flat_map(|q| q.current.iter().copied())
        .collect()
}

#[derive(Default)]
struct State {
    loaded: BTreeMap<String, Addresses>,
    failures: BTreeMap<PathBuf, (Instant, String)>,
}

impl State {
    async fn load(
        &mut self,
        core: &Core,
        events: &broadcast::Sender<Value>,
        generation: u64,
        name: &str,
        questions: &[Question],
    ) -> Result<usize, String> {
        let mut set = union(questions);
        let count = set.len();
        while set.len() > MAX_RESOLVED_ENTRIES {
            set.pop_last();
        }
        if self.loaded.get(name) != Some(&set) {
            let els: Vec<_> = set.iter().map(ToString::to_string).collect();
            let script = crate::blocklists::load_script(name, &els);
            // A lookup may span an apply that repurposes this set. Check
            // the generation and write under the same coordinator lock.
            let applied = with_core_raw(core, events, move |c| {
                if c.active()? != generation {
                    return Ok(false);
                }
                c.system().nft_script(&script)?;
                Ok(true)
            })
            .await
            .map_err(|e| e.to_string())?;
            if !applied {
                return Err("configuration changed".into());
            }
            self.loaded.insert(name.to_string(), set);
        }
        Ok(count)
    }
}

pub async fn resolved_loop(core: Core, events: broadcast::Sender<Value>, state_dir: PathBuf) {
    let dir = state_dir.join(CHECK);
    let mut rx = events.subscribe();
    let mut clock = crate::kept::Clock::new();
    let mut state = State::default();
    loop {
        let snapshot =
            with_core_raw(&core, &events, |c| Ok((c.active()?, c.active_document()?))).await;
        if let Ok((generation, doc)) = snapshot {
            let wanted: BTreeMap<_, _> = doc
                .iter()
                .flat_map(|d| &d.objects)
                .filter_map(|(name, o)| Some((name.as_str(), (o.kind, o.resolved.as_ref()?))))
                .collect();
            let server = doc
                .as_ref()
                .filter(|d| sparewall_config::passthrough::unbound_used(d))
                .map(|_| IpAddr::from([127, 0, 0, 1]));
            let ready = !wanted.is_empty() && clock.ready().await;
            let mut problems = Vec::new();
            let mut counts = Vec::new();
            let mut keep = BTreeSet::new();
            let mut pending = Vec::new();
            if !wanted.is_empty()
                && let Err(e) = std::fs::create_dir_all(&dir)
            {
                problems.push(e.to_string());
            }
            state
                .loaded
                .retain(|name, _| wanted.contains_key(name.as_str()));
            // Restore all sets before waiting for even the first DNS reply.
            for (name, (kind, r)) in wanted {
                let refresh = Duration::from_secs(r.refresh_secs());
                let mut questions = Vec::new();
                for host in &r.names {
                    let host = sparewall_config::filters::normalize(host);
                    let path = cache(&dir, name, &host, kind, server);
                    keep.insert(path.clone());
                    if ready {
                        crate::kept::settle(&path, SystemTime::now());
                    }
                    let current =
                        addresses(&std::fs::read_to_string(&path).unwrap_or_default(), kind);
                    let due = match state.failures.get(&path) {
                        Some((when, _)) => when.elapsed() >= RETRY.min(refresh),
                        None => current.is_empty() || crate::kept::due(&path, refresh, ready),
                    };
                    questions.push(Question {
                        host,
                        path,
                        current,
                        due,
                    });
                }
                if !state.loaded.contains_key(name)
                    && let Err(e) = state
                        .load(&core, &events, generation, name, &questions)
                        .await
                {
                    problems.push(format!("{name}: {e}"));
                }
                pending.push((name, kind, questions));
            }
            for (name, kind, mut questions) in pending {
                for q in &mut questions {
                    if q.due {
                        match q.update(lookup(&q.host, kind, server).await) {
                            Ok(()) => {
                                state.failures.remove(&q.path);
                            }
                            Err(e) => {
                                state.failures.insert(q.path.clone(), (Instant::now(), e));
                            }
                        }
                    }
                    if let Some((_, e)) = state.failures.get(&q.path) {
                        problems.push(format!(
                            "{name}: {}: {e} ({} kept)",
                            q.host,
                            q.current.len()
                        ));
                    }
                }
                match state
                    .load(&core, &events, generation, name, &questions)
                    .await
                {
                    Ok(n) if n > MAX_RESOLVED_ENTRIES => problems.push(format!(
                        "{name}: {n} addresses, limited to {MAX_RESOLVED_ENTRIES}"
                    )),
                    Ok(n) => counts.push(format!("{name}: {n} addresses")),
                    Err(e) => problems.push(format!("{name}: {e}")),
                }
            }
            state.failures.retain(|path, _| keep.contains(path));
            for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
                let path = entry.path();
                if !keep.contains(&path) && crate::kept::age(&path).is_some_and(|age| age >= RETIRE)
                {
                    let _ = std::fs::remove_file(path);
                }
            }
            let checks = if !problems.is_empty() {
                vec![Check::new(CHECK, Level::Degraded, problems.join("; "))]
            } else if !counts.is_empty() {
                vec![Check::new(CHECK, Level::Ok, counts.join("; "))]
            } else {
                vec![]
            };
            let _ = with_core_raw(&core, &events, move |c| {
                if c.active()? == generation {
                    c.set_named_checks(CHECK, checks);
                }
                Ok(())
            })
            .await;
        }
        let wake = async {
            loop {
                match rx.recv().await {
                    Ok(v)
                        if matches!(
                            v["type"].as_str(),
                            Some("applied" | "rolled-back" | "apply-failed")
                        ) =>
                    {
                        break;
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => break,
                    Err(broadcast::error::RecvError::Closed) => std::future::pending::<()>().await,
                    _ => {}
                }
            }
        };
        if tokio::time::timeout(ROUND, wake).await.is_ok() {
            state.loaded.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ObjectKind::{Ipv4, Ipv6};

    #[tokio::test]
    async fn a_refresh_cannot_write_to_a_replacement_generation() {
        use sparewall_config::identity::{BootstrapPort, Identity};
        let dir = tempfile::tempdir().unwrap();
        let id = Identity {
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
        };
        let sys: Box<dyn sparewall_core::System> =
            Box::new(sparewall_core::system::Fake::default());
        let c = sparewall_core::Coordinator::new(
            sparewall_core::Store::open(dir.path()).unwrap(),
            sys,
            id,
        );
        let generation = c.active().unwrap();
        let core = std::sync::Arc::new(std::sync::Mutex::new(c));
        let (events, _) = broadcast::channel(16);
        let mut state = State::default();
        let questions = [Question {
            host: "cdn.example.org".into(),
            path: dir.path().join("cdn"),
            current: addresses("192.0.2.1", Ipv4),
            due: false,
        }];
        assert!(
            state
                .load(&core, &events, generation + 1, "cdn", &questions)
                .await
                .is_err()
        );
        assert!(state.loaded.is_empty());
        assert_eq!(
            state
                .load(&core, &events, generation, "cdn", &questions)
                .await
                .unwrap(),
            1
        );
    }

    #[test]
    fn answers_match_the_set_family() {
        let output = "alias.example.org.\n192.0.2.1\n2001:db8::1\n192.0.2.1\n";
        assert_eq!(addresses(output, Ipv4), addresses("192.0.2.1", Ipv4));
        assert_eq!(addresses(output, Ipv6), addresses("2001:db8::1", Ipv6));
        assert_eq!(addresses(output, Ipv6).len(), 1);
        assert!(addresses(";; no servers could be reached", Ipv4).is_empty());
    }

    #[test]
    fn partial_failure_keeps_only_the_failed_hosts_previous_answer() {
        let dir = tempfile::tempdir().unwrap();
        let question = |host: &str| Question {
            host: host.into(),
            path: cache(dir.path(), "cdn", host, Ipv4, None),
            current: Addresses::new(),
            due: true,
        };
        let mut qs = [question("a.example.org"), question("b.example.org")];
        qs[0].update(Ok(addresses("192.0.2.1", Ipv4))).unwrap();
        qs[1].update(Ok(addresses("192.0.2.2", Ipv4))).unwrap();
        qs[0].update(Ok(addresses("192.0.2.3", Ipv4))).unwrap();
        assert!(qs[1].update(Err("timeout".into())).is_err());
        assert_eq!(union(&qs), addresses("192.0.2.2\n192.0.2.3", Ipv4));
        assert_eq!(std::fs::read_to_string(&qs[1].path).unwrap(), "192.0.2.2");
        assert!(!cache(dir.path(), "cdn", "b.example.org", Ipv6, None).exists());
        assert_ne!(question("other.example.org").path, qs[0].path);
    }
}
