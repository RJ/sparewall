//! `org.sparewall.Firewall` served over Varlink.

// zlink 0.9 deprecates the `service` macro, for `interface` and
// `derive(Service)`: moving to them is #255.

use std::sync::{Arc, Mutex};

use futures_util::Stream;
use serde_json::{Value, json};
use sparewall_api::{
    ApplyReply, BackupReply, BindReply, CaptureReply, CheckBackupPasswordReply, ConfigReply,
    DeviceState, DevicesReply, DiscoveredDevice, DiscoveredReply, Empty, EventReply, ExportReply,
    FailoverReply, FirewallError, GenerationReply, HealthCheck, HealthReply, HistoryReply,
    HitReply, HitsReply, LogEntry, LogReply, LoginReply, LogsReply, Neighbour, NeighboursReply,
    QueryReply, Route, RoutesReply, RuleHit, SecretInfo, SecretListReply, SecretSetReply,
    StatusReply, TokenCreateReply, TokenInfo, TokenListReply, ToolReply, UpgradeCheckReply,
    UpgradeStartReply, UserInfo, UserListReply, ValidateReply, ValidationIssue, VpnConfigReply,
};
use sparewall_core::hostop::HostOp;
use sparewall_core::pair::SyncState;
use sparewall_core::secrets::{ADMIN_PASSWORD, SecretClass};
use sparewall_core::tokens::Role;
use sparewall_core::tokens::TOKEN_PREFIX;
use sparewall_core::users::USER_PREFIX;
use sparewall_core::{ApplyOptions, ApplyResult, Coordinator, Error, Generation, System};
use tokio::sync::{Notify, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use zlink::connection::socket::FetchPeerCredentials;
use zlink::{Reply, interface};

use crate::access::{Principal, Session};
use crate::author;
use crate::peer::{Pair, PairStatus};
use crate::remote;

pub type Core = Arc<Mutex<Coordinator<Box<dyn System>>>>;

/// The booted image (`name@digest`), looked up once by
/// [`lookup_booted_image`]; fixed for the life of the boot.
static BOOTED: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// The digest of the booted image, once known. Never blocks: request
/// handlers call this.
pub fn booted_image_digest() -> Option<String> {
    BOOTED.get().cloned()
}

/// Ask bootc (outside the sandbox) for the booted image, retrying for a
/// while during boot. Blocking; run it off the async workers.
pub fn lookup_booted_image() {
    for _ in 0..20 {
        let found = crate::upgrade::host_run(&HostOp::BootcStatus)
            .ok()
            .and_then(|out| {
                let v: Value = serde_json::from_str(&out).ok()?;
                let img = &v["status"]["booted"]["image"];
                let digest = img["imageDigest"].as_str()?;
                let name = img["image"]["image"].as_str().unwrap_or_default();
                Some(format!("{name}@{digest}"))
            });
        if let Some(b) = found {
            let _ = BOOTED.set(b);
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(15));
    }
    tracing::warn!("cannot read the booted image from bootc status");
}

/// What the interfaces of the Varlink service share. Coordinator calls run
/// on the blocking pool, since they shell out to nft and networkctl. Each
/// connection is served by its own clone of the service
/// (`varlink::serve`), so calls from different clients overlap.
#[derive(Clone)]
pub struct Shared {
    core: Core,
    events: broadcast::Sender<Value>,
    pair: Pair,
    sync: Arc<Notify>,
    /// Held for the whole of a call that changes the configuration, so
    /// changes still run one at a time: a sync-link change must not have
    /// another land between the peer taking it and it running here.
    changes: Changes,
    /// On the restricted socket, the connection's principal; `None` on
    /// the root-only sockets.
    session: Option<Session>,
    logins: Logins,
    /// Serving the peer, on its listener: a diagnostics call runs here
    /// only, never on to the node it came from (#268).
    peer_api: bool,
}

/// The lock that runs changes one at a time, shared with the peer service
/// (an upgrade the backup forwards takes it on the master).
pub type Changes = Arc<tokio::sync::Mutex<()>>;

impl Shared {
    fn new(
        core: Core,
        events: broadcast::Sender<Value>,
        pair: Pair,
        sync: Arc<Notify>,
        changes: Changes,
    ) -> Self {
        Shared {
            core,
            events,
            pair,
            sync,
            changes,
            session: None,
            logins: Logins::default(),
            peer_api: false,
        }
    }

    /// The state of the diagnostics the peer's listener serves (#268).
    pub fn for_peer(
        core: Core,
        events: broadcast::Sender<Value>,
        pair: Pair,
        sync: Arc<Notify>,
        changes: Changes,
    ) -> Self {
        Shared {
            peer_api: true,
            ..Shared::new(core, events, pair, sync, changes)
        }
    }

    /// Where a diagnostics call naming `node` runs: here for this node or
    /// none, on the peer through the sync tunnel for the peer (#268).
    async fn diagnostics_on(&self, node: Option<&str>) -> Result<remote::Where, FirewallError> {
        let Some(node) = node else {
            return Ok(remote::Where::Here);
        };
        let (own, ends) = with_core(&self.core, &self.events, |c| {
            let ends = c
                .active_document()?
                .and_then(|d| crate::peer::tunnel_addrs(&d, c.node()));
            Ok((c.node().to_string(), ends))
        })
        .await?;
        if node == own {
            return Ok(remote::Where::Here);
        }
        match ends {
            Some((own_addr, peer_addr, peer)) if peer == node && !self.peer_api => {
                Ok(remote::Where::Peer {
                    link: crate::peer::Link {
                        own: own_addr,
                        peer: peer_addr,
                    },
                    peer,
                })
            }
            Some((_, _, peer)) if peer == node => Err(FirewallError::NotSupported {
                message: "a call from the peer runs on the node it reached".into(),
            }),
            Some((_, _, peer)) => Err(FirewallError::NotSupported {
                message: format!("no node {node:?} here: this pair is {own} and {peer}"),
            }),
            None => Err(FirewallError::NotSupported {
                message: format!("no node {node:?} here: {own} has no peer"),
            }),
        }
    }

    fn principal(&self) -> Option<Principal> {
        self.session
            .as_ref()
            .and_then(|s| s.lock().unwrap_or_else(|p| p.into_inner()).clone())
    }

    /// The caller's role on the restricted socket (`None`: root).
    fn role(&self) -> Option<Role> {
        self.session
            .as_ref()
            .map(|_| self.principal().map_or(Role::Monitor, |p| p.role))
    }

    /// Who is calling, for a generation's author and the journal.
    async fn author<Sock: zlink::connection::socket::Socket>(
        &self,
        conn: &mut zlink::Connection<Sock>,
    ) -> String
    where
        Sock::ReadHalf: FetchPeerCredentials,
    {
        match self.principal() {
            Some(p) => p.describe(),
            None => author::of(conn).await,
        }
    }

    /// The divergence policy: in a pair, a change needs the peer reachable
    /// (or `allow_diverge`), and a node behind its peer takes no changes.
    /// Returns whether the peer is reachable, so a change to the sync link
    /// can go to it first.
    fn gate(
        &self,
        allow_diverge: Option<bool>,
        dry_run: Option<bool>,
    ) -> Result<bool, FirewallError> {
        if dry_run.unwrap_or(false) {
            return Ok(false);
        }
        let (paired, reachable, state) = crate::peer::reachable(&self.pair);
        if !paired {
            return Ok(false);
        }
        if state == Some(SyncState::LocalBehind) {
            return Err(FirewallError::ApplyFailed {
                message: "this node is behind its peer and catches up shortly; or run sparewall sync --from <peer>".into(),
            });
        }
        if !reachable && !allow_diverge.unwrap_or(false) {
            let peer = self
                .pair
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .peer
                .clone()
                .unwrap_or_default();
            return Err(FirewallError::PeerUnreachable { peer });
        }
        Ok(reachable)
    }

    /// Finish a change. One to the sync link was only stored: push it to
    /// the peer through the current link, then run it here.
    async fn finish(
        &self,
        r: Result<ApplyResult, FirewallError>,
        window: Option<i64>,
    ) -> Result<ApplyReply, FirewallError> {
        let r = r?;
        if r.staged {
            self.run_staged(r.generation.id, window).await?;
        }
        self.sync.notify_one();
        with_core(&self.core, &self.events, move |c| Ok(apply_reply(c, r))).await
    }

    async fn run_staged(&self, id: u64, window: Option<i64>) -> Result<(), FirewallError> {
        // Only between nodes in sync (#418): a peer with a change pending,
        // or a diverged pair, couldn't take it, and the nodes would end up
        // on different links.
        let (_, _, state) = crate::peer::reachable(&self.pair);
        if state != Some(SyncState::InSync) {
            let _ = with_core(&self.core, &self.events, move |c| c.discard_staged(id)).await;
            return Err(FirewallError::ApplyFailed {
                message: format!(
                    "the change alters the sync link, which needs the pair in sync ({}): \
                     nothing changed",
                    state.map_or("state unknown".to_string(), |s| s.name().to_string())
                ),
            });
        }
        match crate::peer::push_first(&self.core, &self.events, id).await {
            Ok(crate::peer::PushFirst::Taken) => {}
            Ok(crate::peer::PushFirst::Unknown(e)) => {
                tracing::warn!(id, error = %e, "no reply to the sync-link push; running it, the peer's confirmation decides");
            }
            Err(e) => {
                let _ = with_core(&self.core, &self.events, move |c| c.discard_staged(id)).await;
                return Err(FirewallError::ApplyFailed {
                    message: format!(
                        "the change alters the sync link, so the peer takes it first, \
                         but it did not: {e}. Nothing changed"
                    ),
                });
            }
        }
        let w = window.unwrap_or(0).clamp(0, 24 * 3600) as u32;
        with_core(&self.core, &self.events, move |c| c.activate_staged(id, w)).await
    }
}

type ToolStream =
    std::pin::Pin<Box<dyn Stream<Item = Result<Reply<ToolReply>, FirewallError>> + Send>>;

/// A tool's run as replies: with `more`, a line each as it comes, then
/// the exit status; without, all of it in one.
fn tool_replies(run: Result<crate::tools::Run, FirewallError>, more: bool) -> ToolStream {
    use crate::tools::Out;
    let run = match run {
        Err(e) => return Box::pin(tokio_stream::once(Err(e))),
        Ok(r) => r,
    };
    if more {
        return Box::pin(run.map(|o| {
            o.map(|o| match o {
                Out::Line(l) => Reply::new(Some(ToolReply {
                    lines: vec![l],
                    exit: None,
                }))
                .set_continues(Some(true)),
                Out::Exit(c) => Reply::new(Some(ToolReply {
                    lines: vec![],
                    exit: Some(c),
                }))
                .set_continues(Some(false)),
            })
        }));
    }
    Box::pin(futures_util::stream::once(async move {
        let mut lines = Vec::new();
        let mut exit = None;
        let mut run = run;
        while let Some(o) = futures_util::StreamExt::next(&mut run).await {
            match o? {
                Out::Line(l) => lines.push(l),
                Out::Exit(c) => exit = Some(c),
            }
        }
        Ok(Reply::new(Some(ToolReply { lines, exit })))
    }))
}

/// A tool's stream from the peer: relayed as it comes with `more`,
/// gathered into one reply without, as a local run answers (#268).
fn tool_on_peer(
    link: crate::peer::Link,
    peer: String,
    more: bool,
    method: &'static str,
    params: serde_json::Map<String, Value>,
) -> ToolStream {
    let s = remote::relay(link, peer, method, params);
    if more { s } else { remote::gather(s) }
}

/// Run a coordinator call off the async thread, then publish its events.
pub async fn with_core_raw<T: Send + 'static>(
    core: &Core,
    events: &broadcast::Sender<Value>,
    f: impl FnOnce(&mut Coordinator<Box<dyn System>>) -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    let core = core.clone();
    let (result, evs) = tokio::task::spawn_blocking(move || {
        let mut c = core.lock().unwrap_or_else(|p| p.into_inner());
        let r = f(&mut c);
        (r, c.drain_events())
    })
    .await
    .map_err(|e| Error::Internal(e.to_string()))?;
    for e in evs {
        let v = serde_json::to_value(&e).unwrap_or(Value::Null);
        tracing::info!(event = %v, "event");
        let _ = events.send(v);
    }
    result
}

/// [`with_core_raw`] with errors as the API reports them.
pub async fn with_core<T: Send + 'static>(
    core: &Core,
    events: &broadcast::Sender<Value>,
    f: impl FnOnce(&mut Coordinator<Box<dyn System>>) -> Result<T, Error> + Send + 'static,
) -> Result<T, FirewallError> {
    with_core_raw(core, events, f).await.map_err(to_api_error)
}

/// A rollback under one coordinator lock: whether it only discards an
/// unconfirmed change (which never left this node, so needs no peer) is
/// decided in the same critical section that rolls back, so neither the
/// confirm-window ticker nor a confirmation can change the answer in
/// between. Any other rollback is a change the peer receives, and must
/// have passed the divergence `gate`.
/// Returns the generation, and whether it changes the sync link and was
/// only stored, to go to the peer first.
pub fn gated_rollback(
    c: &mut Coordinator<Box<dyn System>>,
    target: Option<u64>,
    author: &str,
    gate: Result<bool, FirewallError>,
    role: Option<Role>,
) -> Result<Result<(Generation, bool), FirewallError>, Error> {
    let reachable = match gate {
        Ok(r) => r,
        Err(e) if !c.rollback_is_local(target)? => return Ok(Err(e)),
        Err(_) => false,
    };
    c.rollback_staging(target, author, reachable, role).map(Ok)
}

/// A validation problem as the API gives it (#305).
fn api_issue(p: sparewall_core::Problem) -> ValidationIssue {
    ValidationIssue {
        path: p.path,
        pointer: p.pointer,
        message: p.message,
    }
}

pub fn to_api_error(e: Error) -> FirewallError {
    match e {
        Error::Validation(problems) => FirewallError::ValidationFailed {
            errors: problems.iter().map(ToString::to_string).collect(),
            issues: Some(problems.into_iter().map(api_issue).collect()),
        },
        Error::Check(m) => FirewallError::invalid(vec![format!("dry run: {m}")]),
        Error::Conflict { current } => FirewallError::Conflict {
            current: current as i64,
        },
        Error::NotFound(id) => FirewallError::NotFound { id: id as i64 },
        Error::NotPending(id) => FirewallError::NotPending { id: id as i64 },
        Error::Denied { role, reason } => FirewallError::PermissionDenied {
            role,
            reason: Some(reason),
        },
        other => FirewallError::ApplyFailed {
            message: other.to_string(),
        },
    }
}

pub fn api_generation(g: &Generation, confirmed: bool) -> sparewall_api::Generation {
    sparewall_api::Generation {
        id: g.id as i64,
        hash: g.hash.clone(),
        base: g.base.map(|b| b as i64),
        schema: i64::from(g.schema),
        author: g.author.clone(),
        applied: g.created.clone(),
        confirmed,
        summary: g.summary.clone(),
    }
}

fn is_confirmed(c: &Coordinator<Box<dyn System>>, id: u64) -> bool {
    c.state()
        .map(|s| s.pending.is_none_or(|p| p.id != id) && id <= s.active.max(s.confirmed))
        .unwrap_or(false)
}

fn apply_reply(c: &Coordinator<Box<dyn System>>, r: ApplyResult) -> ApplyReply {
    let remaining = c
        .pending_remaining()
        .ok()
        .flatten()
        .filter(|(id, _)| *id == r.generation.id && !r.dry_run)
        .map_or(0, |(_, s)| s);
    ApplyReply {
        generation: api_generation(&r.generation, remaining == 0 && !r.dry_run),
        changed: r.changed,
        diff: r.diff,
        warnings: r.warnings,
        unchanged: r.unchanged,
        confirm_seconds: remaining,
    }
}

fn opts(
    base: i64,
    confirm: Option<i64>,
    dry_run: Option<bool>,
    author: String,
    peer_reachable: bool,
    role: Option<Role>,
) -> ApplyOptions {
    ApplyOptions {
        role,
        stage_sync_link: peer_reachable,
        base: base.max(0) as u64,
        confirm_seconds: confirm.map(|s| s.clamp(0, 24 * 3600) as u32),
        author,
        dry_run: dry_run.unwrap_or(false),
        note: None,
    }
}

/// The Varlink service: its interfaces, and the state they share.
#[derive(Clone, zlink::Service)]
#[zlink(
    vendor = "Sparewall",
    product = "sparewalld",
    version = sparewall_core::VERSION,
    url = "https://sparewall.org"
)]
pub struct Firewall {
    #[zlink(state)]
    shared: Shared,
    firewall: FirewallInterface,
    secrets: SecretsInterface,
    upgrade: UpgradeInterface,
    cluster: ClusterInterface,
    auth: AuthInterface,
    metrics: MetricsInterface,
    diagnostics: DiagnosticsInterface,
}

impl Firewall {
    pub fn new(
        core: Core,
        events: broadcast::Sender<Value>,
        pair: Pair,
        sync: Arc<Notify>,
        changes: Changes,
    ) -> Self {
        Firewall {
            shared: Shared::new(core, events, pair, sync, changes),
            firewall: FirewallInterface,
            secrets: SecretsInterface,
            upgrade: UpgradeInterface,
            cluster: ClusterInterface,
            auth: AuthInterface,
            metrics: MetricsInterface,
            diagnostics: DiagnosticsInterface,
        }
    }

    /// This service for one connection of the restricted socket.
    pub fn restricted(&self, session: Session) -> Firewall {
        let mut f = self.clone();
        f.shared.session = Some(session);
        f
    }
}

/// `org.sparewall.Firewall`.
#[derive(Clone, Default)]
pub struct FirewallInterface;

#[interface("org.sparewall.Firewall")]
impl<Sock> FirewallInterface
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    /// Check a document without applying it: errors (as ValidationFailed,
    /// each naming its path) or warnings.
    #[zlink(types = [sparewall_api::Generation, HealthCheck])]
    async fn validate(
        &mut self,
        config: Value,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<ValidateReply, FirewallError> {
        let warnings = with_core(&fw.core, &fw.events, move |c| c.validate(config)).await?;
        Ok(ValidateReply {
            warnings: warnings.iter().map(ToString::to_string).collect(),
            issues: Some(warnings.into_iter().map(api_issue).collect()),
        })
    }

    /// Replace the configuration with `config`. `base` is the generation it
    /// was derived from: Conflict if another change landed meanwhile. With
    /// `confirm_seconds`, the change reverts unless confirmed (`Confirm`) in
    /// time. `dry_run` validates, renders and checks it without running it.
    /// In a pair the peer must be reachable, or `allow_diverge` set.
    async fn apply(
        &mut self,
        config: Value,
        base: i64,
        confirm_seconds: Option<i64>,
        dry_run: Option<bool>,
        allow_diverge: Option<bool>,
        #[zlink(connection)] conn: &mut Connection<Sock>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<ApplyReply, FirewallError> {
        let _change = fw.changes.lock().await;
        let reachable = fw.gate(allow_diverge, dry_run)?;
        let o = opts(
            base,
            confirm_seconds,
            dry_run,
            fw.author(conn).await,
            reachable,
            fw.role(),
        );
        let r = with_core(&fw.core, &fw.events, move |c| c.apply(config, &o)).await;
        fw.finish(r, confirm_seconds).await
    }

    /// Change the configuration with a JSON merge patch (RFC 7396) on
    /// generation `base`, as `Apply` does.
    async fn merge(
        &mut self,
        patch: Value,
        base: i64,
        confirm_seconds: Option<i64>,
        dry_run: Option<bool>,
        allow_diverge: Option<bool>,
        #[zlink(connection)] conn: &mut Connection<Sock>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<ApplyReply, FirewallError> {
        let _change = fw.changes.lock().await;
        let reachable = fw.gate(allow_diverge, dry_run)?;
        let o = opts(
            base,
            confirm_seconds,
            dry_run,
            fw.author(conn).await,
            reachable,
            fw.role(),
        );
        let r = with_core(&fw.core, &fw.events, move |c| c.merge(&patch, &o)).await;
        fw.finish(r, confirm_seconds).await
    }

    /// Change the configuration with a JSON patch (RFC 6902) on generation
    /// `base`, as `Apply` does.
    async fn patch(
        &mut self,
        ops: Value,
        base: i64,
        confirm_seconds: Option<i64>,
        dry_run: Option<bool>,
        allow_diverge: Option<bool>,
        #[zlink(connection)] conn: &mut Connection<Sock>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<ApplyReply, FirewallError> {
        let _change = fw.changes.lock().await;
        let reachable = fw.gate(allow_diverge, dry_run)?;
        let o = opts(
            base,
            confirm_seconds,
            dry_run,
            fw.author(conn).await,
            reachable,
            fw.role(),
        );
        let r = with_core(&fw.core, &fw.events, move |c| c.patch(&ops, &o)).await;
        fw.finish(r, confirm_seconds).await
    }

    /// Keep generation `id`, which waits for confirmation.
    async fn confirm(
        &mut self,
        id: i64,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<Empty, FirewallError> {
        let _change = fw.changes.lock().await;
        with_core(&fw.core, &fw.events, move |c| c.confirm(id.max(0) as u64)).await?;
        // A confirmed generation goes to the peer.
        fw.sync.notify_one();
        Ok(Empty {})
    }

    /// Return to generation `id` (default: the one before the active one) as
    /// a new generation; an unconfirmed change is discarded instead.
    async fn rollback(
        &mut self,
        id: Option<i64>,
        allow_diverge: Option<bool>,
        #[zlink(connection)] conn: &mut Connection<Sock>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<GenerationReply, FirewallError> {
        let _change = fw.changes.lock().await;
        let target = id.map(|i| i.max(0) as u64);
        // Evaluated now, applied below only if the rollback reaches the peer.
        let gate = fw.gate(allow_diverge, None);
        let author = fw.author(conn).await;
        let role = fw.role();
        let (g, staged) = with_core_raw(&fw.core, &fw.events, move |c| {
            gated_rollback(c, target, &author, gate, role)
        })
        .await
        .map_err(to_api_error)??;
        if staged {
            fw.run_staged(g.id, None).await?;
        }
        fw.sync.notify_one();
        Ok(GenerationReply {
            generation: api_generation(&g, true),
        })
    }

    /// A generation's document and record (default: the active one).
    async fn get_config(
        &mut self,
        id: Option<i64>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<ConfigReply, FirewallError> {
        with_core(&fw.core, &fw.events, move |c| {
            let id = match id {
                Some(i) => i.max(0) as u64,
                None => c.active()?,
            };
            let g = c.generation(id)?;
            Ok(ConfigReply {
                config: c.document_value(id)?,
                generation: api_generation(&g, is_confirmed(c, id)),
            })
        })
        .await
    }

    /// A generation's document alone (default: the active one); with
    /// `format` (`yaml` or `json`), also as `sparewall export` writes it.
    async fn export(
        &mut self,
        id: Option<i64>,
        format: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<ExportReply, FirewallError> {
        let format = match format.as_deref() {
            None => None,
            Some("yaml") => Some(sparewall_config::Format::Yaml),
            Some("json") => Some(sparewall_config::Format::Json),
            Some(f) => {
                return Err(FirewallError::invalid(vec![format!(
                    "format {f:?}: yaml or json"
                )]));
            }
        };
        with_core(&fw.core, &fw.events, move |c| {
            let id = match id {
                Some(i) => i.max(0) as u64,
                None => c.active()?,
            };
            let config = c.document_value(id)?;
            let text = match format {
                Some(f) => Some(sparewall_config::export(
                    &sparewall_config::from_value(config.clone())
                        .map_err(|e| sparewall_core::Error::Internal(e.to_string()))?,
                    f,
                )),
                None => None,
            };
            Ok(ExportReply { config, text })
        })
        .await
    }

    /// Generations, newest first, up to `limit`.
    async fn history(
        &mut self,
        limit: Option<i64>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<HistoryReply, FirewallError> {
        with_core(&fw.core, &fw.events, move |c| {
            let gens = c.history(limit.map(|l| l.max(0) as usize))?;
            Ok(HistoryReply {
                generations: gens
                    .iter()
                    .map(|g| api_generation(g, is_confirmed(c, g.id)))
                    .collect(),
            })
        })
        .await
    }

    /// In a pair, make both nodes run the configuration of `from_node`: this
    /// node (push it to the peer) or the peer (take the peer's).
    async fn sync(
        &mut self,
        from_node: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<GenerationReply, FirewallError> {
        let _change = fw.changes.lock().await;
        let (node, peer) = with_core(&fw.core, &fw.events, |c| {
            let doc = c.active_document()?;
            Ok((
                c.node().to_string(),
                doc.and_then(|d| d.peer_of(c.node()).map(str::to_string)),
            ))
        })
        .await?;
        let Some(peer) = peer else {
            return Err(FirewallError::NotSupported {
                message: "this node is not in a pair".into(),
            });
        };
        // Not while a change waits for confirmation here (#415): giving it
        // to the peer, or taking the peer's over it, would outlive its
        // window. Except the peer's sync-link change, in doubt here: only
        // the peer can decide it, and sync is the way out when the peer is
        // gone or replaced (#441). Taking the peer's configuration replaces
        // it; giving this node's keeps it here first, as this node runs it.
        let pending = with_core(&fw.core, &fw.events, |c| Ok(c.state()?.pending)).await?;
        let in_doubt = pending
            .as_ref()
            .is_some_and(|p| p.link_change && p.prepared);
        if let Some(p) = pending.as_ref().filter(|_| !in_doubt) {
            return Err(FirewallError::NotSupported {
                message: format!(
                    "generation {} is waiting for confirmation here: confirm it, or let it revert, then sync",
                    p.id
                ),
            });
        }
        if in_doubt && from_node == node {
            with_core(&fw.core, &fw.events, |c| c.keep_in_doubt_here()).await?;
        }
        let result = if from_node == peer {
            crate::peer::take_from_peer(&fw.core, &fw.events).await
        } else if from_node == node {
            crate::peer::give_to_peer(&fw.core, &fw.events).await
        } else {
            return Err(FirewallError::NotSupported {
                message: format!("{from_node} is neither {node} nor its peer {peer}"),
            });
        };
        let g = result.map_err(|e| {
            if e.contains("timed out") || e.contains("refused") || e.contains("unreachable") {
                FirewallError::PeerUnreachable { peer: peer.clone() }
            } else {
                FirewallError::ApplyFailed { message: e }
            }
        })?;
        fw.sync.notify_one();
        Ok(GenerationReply {
            generation: api_generation(&g, true),
        })
    }

    /// This node's health level and VRRP role; with `verbose`, each check.
    async fn health(
        &mut self,
        verbose: Option<bool>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<HealthReply, FirewallError> {
        let vrrp = fw
            .pair
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .role
            .clone();
        let (h, role) = with_core(&fw.core, &fw.events, move |c| {
            let role = match vrrp {
                Some(r) => r,
                None => role_of(c)?,
            };
            Ok((c.health()?, role))
        })
        .await?;
        Ok(HealthReply {
            level: h.level.as_str().into(),
            role,
            checks: verbose.unwrap_or(false).then(|| {
                h.checks
                    .iter()
                    .map(|c| HealthCheck {
                        name: c.name.clone(),
                        level: c.level.as_str().into(),
                        message: c.message.clone(),
                    })
                    .collect()
            }),
        })
    }

    /// Acknowledge a check that stays degraded until someone has seen it
    /// (`selinux`).
    async fn ack_health(
        &mut self,
        name: String,
        #[zlink(connection)] conn: &mut Connection<Sock>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<Empty, FirewallError> {
        let by = fw.author(conn).await;
        crate::selinux::acknowledge(&fw.core, &fw.events, name, by).await?;
        Ok(Empty {})
    }

    /// The node's state: generations and hashes, pair sync, links, VRRP,
    /// connection tracking, the certificate it serves, and health.
    async fn status(
        &mut self,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<StatusReply, FirewallError> {
        let pair = fw.pair.lock().unwrap_or_else(|p| p.into_inner()).clone();
        with_core(&fw.core, &fw.events, move |c| status(c, &pair)).await
    }

    /// Write a backup bundle now, and send it to `backup.repository` if one
    /// is set.
    async fn backup(
        &mut self,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<BackupReply, FirewallError> {
        crate::backup::run(&fw.core, &fw.events, &fw.pair).await
    }

    /// Events as they happen: applied and rolled-back generations, peer
    /// and health changes, upgrade steps. The first reply confirms the
    /// subscription.
    /// [Requires 'more' flag]
    #[zlink(more)]
    async fn subscribe(
        &mut self,
        more: bool,
        #[zlink(state)] fw: &mut Shared,
    ) -> impl Stream<Item = Reply<EventReply>> + Unpin + 'static {
        let rx = fw.events.subscribe();
        let hello = Reply::new(Some(EventReply {
            event: json!({"type": "subscribed"}),
        }))
        .set_continues(Some(more));
        let rest = BroadcastStream::new(rx).filter_map(move |e| {
            e.ok()
                .map(|event| Reply::new(Some(EventReply { event })).set_continues(Some(true)))
        });
        let rest: std::pin::Pin<Box<dyn Stream<Item = Reply<EventReply>> + Send>> = if more {
            Box::pin(rest)
        } else {
            Box::pin(tokio_stream::empty())
        };
        tokio_stream::once(hello).chain(rest)
    }

    /// A WireGuard client configuration for remote-access peer `peer`
    /// (on `port`, one of the instance's ports, if given).
    async fn vpn_client_config(
        &mut self,
        instance: Option<String>,
        peer: String,
        port: Option<i64>,
        #[zlink(connection)] conn: &mut Connection<Sock>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<VpnConfigReply, FirewallError> {
        let port = port.map(|p| u16::try_from(p).unwrap_or(0));
        // It carries the peer's keys: who read it is kept, as for other
        // admin reads (#310).
        let by = fw.author(conn).await;
        let (inst, name) = (instance.clone(), peer.clone());
        let config = with_core(&fw.core, &fw.events, move |c| {
            c.vpn_client_config(instance.as_deref(), &peer, port)
        })
        .await?;
        tracing::info!(
            by,
            peer = name,
            instance = inst.as_deref().unwrap_or("(the only one)"),
            "a VPN peer's configuration was read"
        );
        Ok(VpnConfigReply { config })
    }
}

/// `org.sparewall.Secrets`.
#[derive(Clone, Default)]
pub struct SecretsInterface;

#[interface("org.sparewall.Secrets")]
impl<Sock> SecretsInterface
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    /// Store a secret (a cluster secret unless `cluster` is false). Values
    /// can never be read back.
    #[zlink(types = [SecretInfo], rename = "Set")]
    async fn secret_set(
        &mut self,
        name: String,
        value: String,
        cluster: Option<bool>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<SecretSetReply, FirewallError> {
        let class = if cluster.unwrap_or(true) {
            SecretClass::Cluster
        } else {
            SecretClass::Node
        };
        if name.starts_with(USER_PREFIX) {
            return Err(FirewallError::NotSupported {
                message: "users are set with sparewall user".into(),
            });
        }
        // An ordinary secret may have a name like a token's record (one
        // made before tokens were shared): only a record is refused, or a
        // value that would read as one.
        if name.starts_with(TOKEN_PREFIX)
            && (sparewall_core::tokens::is_token_record(value.as_bytes()) || {
                let n = name.clone();
                with_core(&fw.core, &fw.events, move |c| c.secret_is_token(&n)).await?
            })
        {
            return Err(FirewallError::NotSupported {
                message: "API tokens are made with sparewall token".into(),
            });
        }
        let info = with_core(&fw.core, &fw.events, move |c| {
            let admin_password = name == ADMIN_PASSWORD;
            if admin_password {
                if !sparewall_config::identity::password_hash_ok(&value) {
                    return Err(Error::invalid(format!(
                        "{ADMIN_PASSWORD} takes a crypt(3) hash or \"!\": use sparewall passwd"
                    )));
                }
                if class != SecretClass::Cluster {
                    return Err(Error::invalid(format!(
                        "{ADMIN_PASSWORD} is a cluster secret"
                    )));
                }
            }
            let info = c.secret_set(&name, value.as_bytes(), class)?;
            // A key the live remote-access VPN uses (a server key, or a
            // peer's preshared key) takes effect now.
            c.refresh_runtime_secrets(std::slice::from_ref(&name))?;
            if admin_password {
                c.apply_admin_password()?;
                c.users_changed(std::slice::from_ref(&name))?;
            }
            Ok(info)
        })
        .await?;
        fw.sync.notify_one();
        Ok(SecretSetReply {
            secret: api_secret(&info),
        })
    }

    /// Secrets' names, classes and versions, never their values.
    #[zlink(rename = "List")]
    async fn secret_list(
        &mut self,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<SecretListReply, FirewallError> {
        let list = with_core(&fw.core, &fw.events, |c| c.secret_list()).await?;
        Ok(SecretListReply {
            secrets: list.iter().map(api_secret).collect(),
        })
    }

    /// Whether `password` is the stored backup password, and whether it
    /// opens the newest bundle on the node (#142). Nothing derived from
    /// the stored secret is returned; a wrong one is answered slowly.
    #[zlink(rename = "CheckBackupPassword")]
    async fn check_backup_password(
        &mut self,
        password: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<CheckBackupPasswordReply, FirewallError> {
        let r = with_core(&fw.core, &fw.events, move |c| {
            Ok(crate::backup::check_password(c, password.as_bytes()))
        })
        .await?;
        // Not a fast guessing oracle: a password that is not the stored
        // one costs a second.
        if !r.matches_stored {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        Ok(r)
    }

    /// Delete a secret on this node.
    #[zlink(rename = "Delete")]
    async fn secret_delete(
        &mut self,
        name: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<Empty, FirewallError> {
        if name.starts_with(USER_PREFIX) {
            return Err(FirewallError::NotSupported {
                message: "users are removed with sparewall user remove".into(),
            });
        }
        if name.starts_with(TOKEN_PREFIX) && {
            let n = name.clone();
            with_core(&fw.core, &fw.events, move |c| c.secret_is_token(&n)).await?
        } {
            return Err(FirewallError::NotSupported {
                message: "API tokens are revoked with sparewall token revoke".into(),
            });
        }
        // A deletion would neither reach the peer nor lock the account.
        if name == ADMIN_PASSWORD {
            return Err(FirewallError::NotSupported {
                message: format!("{ADMIN_PASSWORD} is removed with sparewall passwd --lock"),
            });
        }
        let existed = with_core(&fw.core, &fw.events, move |c| c.secret_remove(&name)).await?;
        if !existed {
            return Err(FirewallError::NotSupported {
                message: "no such secret".into(),
            });
        }
        Ok(Empty {})
    }
}

/// `org.sparewall.Upgrade`.
#[derive(Clone, Default)]
pub struct UpgradeInterface;

#[interface("org.sparewall.Upgrade")]
impl<Sock> UpgradeInterface
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    /// Whether a newer image is available on the channel (or `image`, a full
    /// reference).
    #[zlink(rename = "Check")]
    async fn upgrade_check(
        &mut self,
        channel: Option<String>,
        image: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<UpgradeCheckReply, FirewallError> {
        let updates = with_core(&fw.core, &fw.events, |c| {
            Ok(c.active_document()?.and_then(|d| d.updates))
        })
        .await?;
        let doc_channel = updates.as_ref().and_then(|u| u.channel.clone());
        // The next maintenance window, with scheduled upgrades on (#84).
        let window = updates
            .filter(|u| u.mode == Some(sparewall_config::model::UpdateMode::Windowed))
            .and_then(|u| u.window);
        let next_window = match window {
            Some(w) => tokio::task::spawn_blocking(move || crate::schedule::next_window(&w))
                .await
                .ok()
                .flatten(),
            None => None,
        };
        let tracked = crate::upgrade::tracked_ref();
        let target = crate::upgrade::target_ref(
            image.as_deref(),
            channel.as_deref(),
            doc_channel.as_deref(),
            tracked.as_deref(),
        );
        // A check of what the background check checks refreshes its
        // answer too, so the status reply agrees with this one (#389):
        // the same target as the loop resolves it (the document's
        // channel, else the one the node tracks).
        let background =
            crate::upgrade::target_ref(None, None, doc_channel.as_deref(), tracked.as_deref());
        if target == background {
            crate::update::check_now();
        }
        let t = target.clone();
        let remote = tokio::task::spawn_blocking(move || crate::upgrade::inspect(&t))
            .await
            .map_err(|e| FirewallError::ApplyFailed {
                message: e.to_string(),
            })?;
        let booted = booted_image_digest();
        let offer = crate::upgrade::offer(
            sparewall_core::VERSION,
            booted
                .as_deref()
                .and_then(|b| b.rsplit_once('@'))
                .map(|(_, d)| d),
            &remote,
        );
        // An image this node can't boot yet isn't offered (#530): say why.
        let own = crate::verity::local().map(|s| crate::verity::name(s.state));
        let unready = crate::upgrade::verity_refusal(&target, &remote, &[("this node", own)]);
        let available = if unready.is_some() {
            false
        } else if let Some(a) = offer.available {
            a
        } else if tracked.as_deref() == Some(target.as_str()) {
            let out = tokio::task::spawn_blocking(|| crate::upgrade::host_run(&HostOp::BootcCheck))
                .await
                .map_err(|e| FirewallError::ApplyFailed {
                    message: e.to_string(),
                })?;
            match &out {
                Ok(o) => !o.contains("No changes") && !o.contains("No update available"),
                Err(_) => false,
            }
        } else {
            // Moving to another channel or image is always a change.
            true
        };
        Ok(UpgradeCheckReply {
            booted,
            target,
            available,
            version: remote.ok().and_then(|r| r.version),
            running: Some(sparewall_core::VERSION.to_string()),
            note: unready.or(offer.note),
            next_window,
        })
    }

    /// Start a rolling, health-gated upgrade; progress arrives as events
    /// (`Subscribe`).
    #[zlink(rename = "Start")]
    async fn upgrade_start(
        &mut self,
        channel: Option<String>,
        image: Option<String>,
        allow_downgrade: Option<bool>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<UpgradeStartReply, FirewallError> {
        let _change = fw.changes.lock().await;
        let plan = crate::upgrade::start(
            &fw.core,
            &fw.events,
            &fw.pair,
            channel,
            image,
            allow_downgrade.unwrap_or(false),
            true,
        )
        .await
        .map_err(|message| FirewallError::ApplyFailed { message })?;
        // An upgrade started by hand lifts a failed scheduled one's block
        // (#84): someone is looking.
        let _ = crate::schedule::unblock(&fw.core, &fw.events, "an upgrade started by hand").await;
        Ok(UpgradeStartReply { plan })
    }
}

/// `org.sparewall.Cluster`.
#[derive(Clone, Default)]
pub struct ClusterInterface;

#[interface("org.sparewall.Cluster")]
impl<Sock> ClusterInterface
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    /// Move a pair's gateway addresses to `to` (default: the node with the
    /// higher VRRP priority). Returns when the move is done, or why it did
    /// not happen.
    #[zlink(rename = "Failover")]
    async fn failover(
        &mut self,
        to: Option<String>,
        allow_degraded: Option<bool>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<FailoverReply, FirewallError> {
        crate::failover::failover(
            &fw.core,
            &fw.events,
            &fw.pair,
            to.as_deref(),
            allow_degraded.unwrap_or(false),
        )
        .await
        .map_err(|message| FirewallError::ApplyFailed { message })
    }
}

/// `org.sparewall.Auth`.
#[derive(Clone, Default)]
pub struct AuthInterface;

#[interface("org.sparewall.Auth")]
impl<Sock> AuthInterface
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    /// Create an API token with `role`, expiring after `expires_days` if
    /// given. The token is shown once.
    #[zlink(types = [TokenInfo])]
    async fn create_token(
        &mut self,
        name: String,
        role: String,
        expires_days: Option<i64>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<TokenCreateReply, FirewallError> {
        let role = parse_role(&role)?;
        let ttl = expires_days.map(|d| d.clamp(1, 3650) as u32);
        let (token, info) = with_core(&fw.core, &fw.events, move |c| {
            c.token_create(&name, role, ttl)
        })
        .await?;
        Ok(TokenCreateReply {
            token,
            info: api_token(&info),
        })
    }

    /// Bind this connection to a token (an API token or a session's): later
    /// calls act with its role. Needed first on the restricted socket.
    async fn bind(
        &mut self,
        token: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<BindReply, FirewallError> {
        let Some(session) = fw.session.clone() else {
            return Err(FirewallError::NotSupported {
                message: "the root-only socket needs no token".into(),
            });
        };
        let found = with_core(&fw.core, &fw.events, move |c| c.token_use(&token)).await?;
        let mut s = session.lock().unwrap_or_else(|p| p.into_inner());
        let Some(t) = found else {
            *s = None;
            return Err(FirewallError::PermissionDenied {
                role: "none".into(),
                reason: Some("unknown or expired token".into()),
            });
        };
        let p = Principal::of(&t);
        tracing::info!(
            principal = p.describe(),
            role = t.role.as_str(),
            "bound a connection"
        );
        *s = Some(p);
        Ok(BindReply {
            name: t.name,
            role: t.role.as_str().into(),
        })
    }

    /// Check a user's password and open a session of 12 hours; the
    /// connection is bound to it. Failed logins are rate-limited per user.
    async fn login(
        &mut self,
        user: String,
        password: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<LoginReply, FirewallError> {
        let refused = |reason: &str| FirewallError::PermissionDenied {
            role: "none".into(),
            reason: Some(reason.into()),
        };
        let name = user.clone();
        let exists = with_core(&fw.core, &fw.events, move |c| c.user_exists(&name)).await?;
        if !fw.logins.attempt(&user, exists) {
            return Err(refused("too many failed logins; try again later"));
        }
        let name = user.clone();
        let found = with_core(&fw.core, &fw.events, move |c| c.login(&name, &password)).await?;
        let Some((token, t)) = found else {
            // Slows guessing on one connection; others are not held up.
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            return Err(refused("wrong user name or password"));
        };
        fw.logins.succeeded(&user);
        if let Some(s) = &fw.session {
            *s.lock().unwrap_or_else(|p| p.into_inner()) = Some(Principal::of(&t));
        }
        Ok(LoginReply {
            token,
            user,
            role: t.role.as_str().into(),
            expires: t.expires.unwrap_or_default(),
        })
    }

    /// End the session this connection is bound to.
    async fn logout(&mut self, #[zlink(state)] fw: &mut Shared) -> Result<Empty, FirewallError> {
        let Some(p) = fw.principal().filter(|p| p.user.is_some()) else {
            return Err(FirewallError::NotSupported {
                message: "this connection is not bound to a session".into(),
            });
        };
        if let Some(s) = &fw.session {
            *s.lock().unwrap_or_else(|p| p.into_inner()) = None;
        }
        let hash = p.hash.clone();
        with_core(&fw.core, &fw.events, move |c| c.token_revoke_hash(&hash)).await?;
        tracing::info!(user = p.describe(), "logged out");
        Ok(Empty {})
    }

    /// Add a user, or change its role or password (a crypt(3) hash; `!`
    /// locks it, empty keeps it). Ends the user's sessions.
    #[zlink(types = [UserInfo])]
    async fn set_user(
        &mut self,
        name: String,
        role: String,
        password_hash: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<Empty, FirewallError> {
        let role = parse_role(&role)?;
        with_core(&fw.core, &fw.events, move |c| {
            c.user_set(&name, role, &password_hash)
        })
        .await?;
        fw.sync.notify_one();
        Ok(Empty {})
    }

    /// Users and their roles, `admin` first.
    async fn list_users(
        &mut self,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<UserListReply, FirewallError> {
        let users = with_core(&fw.core, &fw.events, |c| c.users()).await?;
        Ok(UserListReply {
            users: users
                .into_iter()
                .map(|u| UserInfo {
                    name: u.name,
                    role: u.role.as_str().into(),
                    locked: u.locked,
                    updated: u.updated,
                })
                .collect(),
        })
    }

    /// Remove a user and end its sessions.
    async fn remove_user(
        &mut self,
        name: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<Empty, FirewallError> {
        let existed = with_core(&fw.core, &fw.events, move |c| c.user_remove(&name)).await?;
        if !existed {
            return Err(FirewallError::NotSupported {
                message: "no such user".into(),
            });
        }
        fw.sync.notify_one();
        Ok(Empty {})
    }

    /// API tokens (never their values).
    async fn list_tokens(
        &mut self,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<TokenListReply, FirewallError> {
        let t = with_core(&fw.core, &fw.events, |c| c.tokens()).await?;
        Ok(TokenListReply {
            // Sessions are the users'.
            tokens: t
                .iter()
                .filter(|t| t.user.is_none())
                .map(api_token)
                .collect(),
        })
    }

    /// Revoke an API token at once.
    async fn revoke_token(
        &mut self,
        name: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<Empty, FirewallError> {
        let existed = with_core(&fw.core, &fw.events, move |c| c.token_revoke(&name)).await?;
        if !existed {
            return Err(FirewallError::NotSupported {
                message: "no such token".into(),
            });
        }
        Ok(Empty {})
    }
}

/// `org.sparewall.Metrics`.
#[derive(Clone, Default)]
pub struct MetricsInterface;

#[interface("org.sparewall.Metrics")]
impl<Sock> MetricsInterface
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    /// Evaluate a PromQL expression at `time` (RFC 3339 or Unix seconds;
    /// default now) over this node's history, kept with `metrics.mode:
    /// local`.
    #[zlink(rename = "Query")]
    async fn metrics_query(
        &mut self,
        query: String,
        time: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<QueryReply, FirewallError> {
        fw.history_kept().await?;
        let mut p = vec![("query", query.as_str())];
        if let Some(t) = &time {
            p.push(("time", t));
        }
        crate::history::query("/api/v1/query", &p).await
    }

    /// Evaluate a PromQL expression from `start` to `end` (RFC 3339 or Unix
    /// seconds), every `step` (a duration such as `1m`, or seconds), over
    /// this node's history.
    #[zlink(rename = "QueryRange")]
    async fn metrics_query_range(
        &mut self,
        query: String,
        start: String,
        end: String,
        step: String,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<QueryReply, FirewallError> {
        fw.history_kept().await?;
        let p = [
            ("query", query.as_str()),
            ("start", &start),
            ("end", &end),
            ("step", &step),
        ];
        crate::history::query("/api/v1/query_range", &p).await
    }
}

/// `org.sparewall.Diagnostics`.
#[derive(Clone, Default)]
pub struct DiagnosticsInterface;

#[interface("org.sparewall.Diagnostics")]
impl<Sock> DiagnosticsInterface
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    /// Entries of Sparewall's units (and `selinux`, the denials of the
    /// coordinator's domain), newest first. `before`, a reply's `older`
    /// as it is, pages back; `priority` keeps that one and worse; `grep`
    /// matches the message's text, in any case.
    #[zlink(rename = "Logs", types = [LogEntry])]
    #[allow(clippy::too_many_arguments)]
    async fn diagnostics_logs(
        &mut self,
        units: Option<Vec<String>>,
        priority: Option<String>,
        since: Option<String>,
        until: Option<String>,
        grep: Option<String>,
        limit: Option<i64>,
        before: Option<String>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<LogsReply, FirewallError> {
        if let remote::Where::Peer { link, peer } = fw.diagnostics_on(node.as_deref()).await? {
            let mut c = remote::connect(link, &peer).await?;
            let r = sparewall_api::DiagnosticsProxy::logs(
                &mut c,
                units.as_deref(),
                priority.as_deref(),
                since.as_deref(),
                until.as_deref(),
                grep.as_deref(),
                limit,
                before.as_deref(),
                None,
            )
            .await;
            return remote::reply(&peer, r);
        }
        let q = crate::journal::Query::new(units, priority, since, until, grep, limit, before)?;
        crate::journal::logs(&q).await
    }

    /// New entries of Sparewall's units as they are logged, filtered as
    /// `Logs` is, until the caller goes.
    /// [Requires 'more' flag]
    #[zlink(rename = "FollowLogs", more)]
    async fn diagnostics_follow_logs(
        &mut self,
        more: bool,
        units: Option<Vec<String>>,
        priority: Option<String>,
        grep: Option<String>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> impl Stream<Item = Result<Reply<LogReply>, FirewallError>> + Unpin + 'static {
        let on = match fw.diagnostics_on(node.as_deref()).await {
            Ok(w) => w,
            Err(e) => return Box::pin(tokio_stream::once(Err(e))) as remote::Relayed<LogReply>,
        };
        if let (true, remote::Where::Peer { link, peer }) = (more, on) {
            return remote::relay(
                link,
                peer,
                "org.sparewall.Diagnostics.FollowLogs",
                remote::params([
                    ("units", units.map(|u| json!(u))),
                    ("priority", priority.map(|p| json!(p))),
                    ("grep", grep.map(|g| json!(g))),
                ]),
            );
        }
        let follow = if more {
            crate::journal::Query::new(units, priority, None, None, grep, None, None)
                .and_then(|q| crate::journal::follow(&q))
        } else {
            Err(FirewallError::NotSupported {
                message: "FollowLogs streams: call it with more".into(),
            })
        };
        let s: std::pin::Pin<
            Box<dyn Stream<Item = Result<Reply<LogReply>, FirewallError>> + Send>,
        > = match follow {
            Err(e) => Box::pin(tokio_stream::once(Err(e))),
            // A first reply with no entry says the follow has started,
            // as a quiet journal may have none for a long while.
            Ok(entries) => {
                let started = Reply::new(Some(LogReply { entry: None })).set_continues(Some(true));
                Box::pin(tokio_stream::once(Ok(started)).chain(entries.map(|e| {
                    e.map(|entry| {
                        Reply::new(Some(LogReply { entry: Some(entry) })).set_continues(Some(true))
                    })
                })))
            }
        };
        s
    }

    /// Hits of rules, policy defaults and forwards with `log: true`,
    /// newest first: `rule` exactly (`users->self:ssh`,
    /// `guests->users:default`, `forward:web`), a zone `pair`, an
    /// `address` or prefix at either end, a `port` at either end. `before`,
    /// a reply's `older` as it is, pages back.
    #[zlink(rename = "Hits", types = [RuleHit])]
    #[allow(clippy::too_many_arguments)]
    async fn diagnostics_hits(
        &mut self,
        rule: Option<String>,
        pair: Option<String>,
        address: Option<String>,
        port: Option<i64>,
        since: Option<String>,
        until: Option<String>,
        limit: Option<i64>,
        before: Option<String>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<HitsReply, FirewallError> {
        if let remote::Where::Peer { link, peer } = fw.diagnostics_on(node.as_deref()).await? {
            let mut c = remote::connect(link, &peer).await?;
            let r = sparewall_api::DiagnosticsProxy::hits(
                &mut c,
                rule.as_deref(),
                pair.as_deref(),
                address.as_deref(),
                port,
                since.as_deref(),
                until.as_deref(),
                limit,
                before.as_deref(),
                None,
            )
            .await;
            return remote::reply(&peer, r);
        }
        let q = crate::hits::Query::new(rule, pair, address, port, since, until, limit, before)?;
        crate::hits::hits(&q).await
    }

    /// New hits as they are logged, filtered as `Hits` is, until the
    /// caller goes.
    /// [Requires 'more' flag]
    #[zlink(rename = "FollowHits", more)]
    #[allow(clippy::too_many_arguments)]
    async fn diagnostics_follow_hits(
        &mut self,
        more: bool,
        rule: Option<String>,
        pair: Option<String>,
        address: Option<String>,
        port: Option<i64>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> impl Stream<Item = Result<Reply<HitReply>, FirewallError>> + Unpin + 'static {
        let on = match fw.diagnostics_on(node.as_deref()).await {
            Ok(w) => w,
            Err(e) => return Box::pin(tokio_stream::once(Err(e))) as remote::Relayed<HitReply>,
        };
        if let (true, remote::Where::Peer { link, peer }) = (more, on) {
            return remote::relay(
                link,
                peer,
                "org.sparewall.Diagnostics.FollowHits",
                remote::params([
                    ("rule", rule.map(|r| json!(r))),
                    ("pair", pair.map(|p| json!(p))),
                    ("address", address.map(|a| json!(a))),
                    ("port", port.map(|p| json!(p))),
                ]),
            );
        }
        let follow = if more {
            crate::hits::Query::new(rule, pair, address, port, None, None, None, None)
                .and_then(|q| crate::hits::follow(&q))
        } else {
            Err(FirewallError::NotSupported {
                message: "FollowHits streams: call it with more".into(),
            })
        };
        let s: std::pin::Pin<
            Box<dyn Stream<Item = Result<Reply<HitReply>, FirewallError>> + Send>,
        > = match follow {
            Err(e) => Box::pin(tokio_stream::once(Err(e))),
            Ok(hits) => {
                let started = Reply::new(Some(HitReply { hit: None })).set_continues(Some(true));
                Box::pin(tokio_stream::once(Ok(started)).chain(hits.map(|h| {
                    h.map(|hit| {
                        Reply::new(Some(HitReply { hit: Some(hit) })).set_continues(Some(true))
                    })
                })))
            }
        };
        s
    }

    /// The document's devices (#365), with the addresses each is matched
    /// by now: fixed, and learned from its packets.
    #[zlink(rename = "Devices", types = [DeviceState])]
    async fn diagnostics_devices(
        &mut self,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<DevicesReply, FirewallError> {
        let doc = with_core(&fw.core, &fw.events, |c| c.active_document()).await?;
        let Some(doc) = doc else {
            return Ok(DevicesReply { devices: vec![] });
        };
        let out = crate::discover::device_states(&doc).await;
        Ok(DevicesReply { devices: out })
    }

    /// What this node sees on its inside networks, by MAC (#365), to
    /// name as devices: from DHCP leases, reservations and the neighbour
    /// table, each marked with the device that already names it.
    #[zlink(rename = "Discovered", types = [DiscoveredDevice])]
    async fn diagnostics_discovered(
        &mut self,
        network: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<DiscoveredReply, FirewallError> {
        let (doc, node) = with_core(&fw.core, &fw.events, |c| {
            Ok((c.active_document()?, c.node().to_string()))
        })
        .await?;
        let Some(doc) = doc else {
            return Ok(DiscoveredReply { devices: vec![] });
        };
        if let Some(n) = &network
            && !doc.networks.contains_key(n)
        {
            return Err(FirewallError::NotSupported {
                message: format!("no network named {n}"),
            });
        }
        let csv = tokio::task::spawn_blocking(|| {
            std::fs::read_to_string(sparewall_config::providers::KEA_LEASES).unwrap_or_default()
        })
        .await
        .unwrap_or_default();
        let leases = crate::discover::leases(&csv, jiff::Timestamp::now().as_second());
        let (map, _) = fw.network_filter(None).await?;
        let mut neigh = Vec::new();
        for fam in ["4", "6"] {
            let j = crate::network::ip_json(&[&format!("-{fam}"), "neigh", "show"]).await?;
            neigh.extend(crate::network::neighbours(&j, fam, &map));
        }
        Ok(DiscoveredReply {
            devices: crate::discover::discovered(&doc, &node, &leases, &neigh, network.as_deref()),
        })
    }

    /// The neighbour table (ARP and NDP), of one network or all, each
    /// entry with the network its interface carries.
    #[zlink(rename = "Neighbours", types = [Neighbour])]
    async fn diagnostics_neighbours(
        &mut self,
        network: Option<String>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<NeighboursReply, FirewallError> {
        if let remote::Where::Peer { link, peer } = fw.diagnostics_on(node.as_deref()).await? {
            let mut c = remote::connect(link, &peer).await?;
            let r =
                sparewall_api::DiagnosticsProxy::neighbours(&mut c, network.as_deref(), None).await;
            return remote::reply(&peer, r);
        }
        let (map, keep) = fw.network_filter(network.as_deref()).await?;
        let mut out = Vec::new();
        for fam in ["4", "6"] {
            let j = crate::network::ip_json(&[&format!("-{fam}"), "neigh", "show"]).await?;
            out.extend(crate::network::neighbours(&j, fam, &map));
        }
        out.retain(|n| keep.as_ref().is_none_or(|k| k.contains(&n.iface)));
        let cut = out.len() > crate::network::MAX_ENTRIES;
        out.truncate(crate::network::MAX_ENTRIES);
        Ok(NeighboursReply {
            neighbours: out,
            cut,
        })
    }

    /// Routes from every table but the local one, of one network or all,
    /// of one family (`4`, `6`) or both, each with the network its
    /// interface carries.
    #[zlink(rename = "Routes", types = [Route])]
    async fn diagnostics_routes(
        &mut self,
        network: Option<String>,
        family: Option<String>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> Result<RoutesReply, FirewallError> {
        if let remote::Where::Peer { link, peer } = fw.diagnostics_on(node.as_deref()).await? {
            let mut c = remote::connect(link, &peer).await?;
            let r = sparewall_api::DiagnosticsProxy::routes(
                &mut c,
                network.as_deref(),
                family.as_deref(),
                None,
            )
            .await;
            return remote::reply(&peer, r);
        }
        let fams = crate::network::families(family.as_deref())?;
        let (map, keep) = fw.network_filter(network.as_deref()).await?;
        let mut out = Vec::new();
        for fam in fams {
            let j = crate::network::ip_json(&[&format!("-{fam}"), "route", "show", "table", "all"])
                .await?;
            out.extend(crate::network::routes(&j, fam, &map));
        }
        out.retain(|r| {
            keep.as_ref()
                .is_none_or(|k| r.iface.as_ref().is_some_and(|i| k.contains(i)))
        });
        let cut = out.len() > crate::network::MAX_ENTRIES;
        out.truncate(crate::network::MAX_ENTRIES);
        Ok(RoutesReply { routes: out, cut })
    }

    /// Ping `host` from the node: from its own address on `network` if
    /// named, `count` times (default 4, at most 10). With `more`, each
    /// line as it comes, then the exit status.
    /// [Supports 'more' flag]
    #[zlink(rename = "Ping", more)]
    async fn diagnostics_ping(
        &mut self,
        more: bool,
        host: String,
        network: Option<String>,
        count: Option<i64>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> impl Stream<Item = Result<Reply<ToolReply>, FirewallError>> + Unpin + 'static {
        match fw.diagnostics_on(node.as_deref()).await {
            Err(e) => return Box::pin(tokio_stream::once(Err(e))) as ToolStream,
            Ok(remote::Where::Here) => {}
            Ok(remote::Where::Peer { link, peer }) => {
                let p = remote::params([
                    ("host", Some(json!(host))),
                    ("network", network.map(|n| json!(n))),
                    ("count", count.map(|c| json!(c))),
                ]);
                return tool_on_peer(link, peer, more, "org.sparewall.Diagnostics.Ping", p);
            }
        }
        let run = match crate::tools::Target::parse(&host, "host") {
            Err(e) => Err(e),
            Ok(t) => match fw.tool_source(network.as_deref(), &t).await {
                Err(e) => Err(e),
                Ok(src) => crate::tools::ping_args(&t, src.as_ref(), count)
                    .and_then(|a| crate::tools::run("ping", a, crate::tools::PING_LIMIT)),
            },
        };
        tool_replies(run, more)
    }

    /// Trace the route to `host` from the node, from its own address on
    /// `network` if named: numeric, one probe a hop, at most 20 hops.
    /// [Supports 'more' flag]
    #[zlink(rename = "Traceroute", more)]
    async fn diagnostics_traceroute(
        &mut self,
        more: bool,
        host: String,
        network: Option<String>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> impl Stream<Item = Result<Reply<ToolReply>, FirewallError>> + Unpin + 'static {
        match fw.diagnostics_on(node.as_deref()).await {
            Err(e) => return Box::pin(tokio_stream::once(Err(e))) as ToolStream,
            Ok(remote::Where::Here) => {}
            Ok(remote::Where::Peer { link, peer }) => {
                let p = remote::params([
                    ("host", Some(json!(host))),
                    ("network", network.map(|n| json!(n))),
                ]);
                return tool_on_peer(link, peer, more, "org.sparewall.Diagnostics.Traceroute", p);
            }
        }
        let run = match crate::tools::Target::parse(&host, "host") {
            Err(e) => Err(e),
            Ok(t) => match fw.tool_source(network.as_deref(), &t).await {
                Err(e) => Err(e),
                Ok(src) => crate::tools::run(
                    "traceroute",
                    crate::tools::traceroute_args(&t, src.as_ref()),
                    crate::tools::TRACEROUTE_LIMIT,
                ),
            },
        };
        tool_replies(run, more)
    }

    /// Look `name` up from the node: a `record` type (default A; an
    /// address in reverse), through `server` or the node's own resolver.
    /// [Supports 'more' flag]
    #[zlink(rename = "Lookup", more)]
    async fn diagnostics_lookup(
        &mut self,
        more: bool,
        name: String,
        record: Option<String>,
        server: Option<String>,
        node: Option<String>,
        #[zlink(state)] fw: &mut Shared,
    ) -> impl Stream<Item = Result<Reply<ToolReply>, FirewallError>> + Unpin + 'static {
        match fw.diagnostics_on(node.as_deref()).await {
            Err(e) => return Box::pin(tokio_stream::once(Err(e))) as ToolStream,
            Ok(remote::Where::Here) => {}
            Ok(remote::Where::Peer { link, peer }) => {
                let p = remote::params([
                    ("name", Some(json!(name))),
                    ("record", record.map(|r| json!(r))),
                    ("server", server.map(|s| json!(s))),
                ]);
                return tool_on_peer(link, peer, more, "org.sparewall.Diagnostics.Lookup", p);
            }
        }
        let run = crate::tools::Target::parse(&name, "name")
            .and_then(|t| crate::tools::lookup_args(&t, record.as_deref(), server.as_deref()))
            .and_then(|a| crate::tools::run("dig", a, crate::tools::LOOKUP_LIMIT));
        tool_replies(run, more)
    }

    /// Capture packets on `network` as a pcap (#265), matching `filter`
    /// (pcap-filter syntax), for `seconds` (default 30, at most 300) or
    /// until `max_size` bytes (default 8 MiB, at most 32 MiB), whichever
    /// comes first. With `more`, the pcap's bytes as they come; without,
    /// all of it in one reply. One capture runs on a node at a time, and
    /// each is recorded in the journal.
    /// [Supports 'more' flag]
    #[zlink(rename = "Capture", more)]
    #[allow(clippy::too_many_arguments)]
    async fn diagnostics_capture(
        &mut self,
        more: bool,
        network: String,
        filter: Option<String>,
        seconds: Option<i64>,
        max_size: Option<i64>,
        node: Option<String>,
        #[zlink(connection)] conn: &mut Connection<Sock>,
        #[zlink(state)] fw: &mut Shared,
    ) -> impl Stream<Item = Result<Reply<CaptureReply>, FirewallError>> + Unpin + 'static {
        let fail = |e| Box::pin(tokio_stream::once(Err(e))) as CaptureStream;
        let (seconds, max_size) = match crate::capture::limits(seconds, max_size) {
            Ok(l) => l,
            Err(e) => return fail(e),
        };
        let filter = filter.filter(|f| !f.trim().is_empty());
        if let Some(p) = filter.as_deref().and_then(crate::capture::filter_problem) {
            return fail(FirewallError::invalid(vec![p]));
        }
        let who = if fw.peer_api {
            "the peer, through the sync tunnel".to_string()
        } else {
            fw.author(conn).await
        };
        let at = match fw.diagnostics_on(node.as_deref()).await {
            Err(e) => return fail(e),
            Ok(w) => w,
        };
        if let remote::Where::Peer { link, peer } = at {
            tracing::info!(
                who,
                node = peer,
                network,
                filter,
                seconds,
                max_size,
                "capture started on the peer"
            );
            let p = remote::params([
                ("network", Some(json!(network))),
                ("filter", filter.map(|f| json!(f))),
                ("seconds", Some(json!(seconds))),
                ("max_size", Some(json!(max_size))),
            ]);
            let audit = format!("{who} on {peer}");
            let relayed =
                remote::relay::<CaptureReply>(link, peer, "org.sparewall.Diagnostics.Capture", p)
                    .filter_map(|r| match r {
                        Ok(r) => r.into_parameters().map(Ok),
                        Err(e) => Some(Err(e)),
                    })
                    .map(move |r| {
                        if let Ok(c) = &r
                            && let Some(end) = &c.end
                        {
                            tracing::info!(
                                capture = audit,
                                bytes = c.bytes,
                                packets = c.packets,
                                end,
                                "capture ended on the peer"
                            );
                        }
                        r
                    });
            return capture_replies(Box::pin(relayed), more);
        }
        let found = with_core(&fw.core, &fw.events, |c| {
            Ok((c.active_document()?, c.node().to_string()))
        })
        .await;
        let (doc, own) = match found {
            Ok(f) => f,
            Err(e) => return fail(e),
        };
        // The network's own interface (its VLAN, or its port), where its
        // traffic is: not the VIP's or the IPv6 gateway's macvlans, which
        // see only what is sent to their own addresses.
        let iface = match doc.as_ref().and_then(|d| d.network_iface(&network)) {
            Some(i) => i.to_string(),
            None => {
                return fail(FirewallError::invalid(vec![format!(
                    "network: no network named {network:?}"
                )]));
            }
        };
        let slot = match crate::capture::slot(&own) {
            Ok(s) => s,
            Err(e) => return fail(e),
        };
        tracing::info!(
            who,
            network,
            iface,
            filter,
            seconds,
            max_size,
            "capture started"
        );
        let audit = format!("{who} on {network}");
        let req = crate::capture::Request {
            iface,
            filter,
            seconds,
            max_size,
        };
        capture_replies(crate::capture::run(req, slot, audit), more)
    }
}

type CaptureStream =
    std::pin::Pin<Box<dyn Stream<Item = Result<Reply<CaptureReply>, FirewallError>> + Send>>;

/// A capture as replies: with `more`, each part as it comes, the last
/// with why it ended; without, the pcap whole in one.
fn capture_replies(s: crate::capture::Captured, more: bool) -> CaptureStream {
    let s = if more { s } else { crate::capture::gather(s) };
    Box::pin(s.map(move |r| {
        r.map(|c| {
            let last = c.end.is_some();
            let r = Reply::new(Some(c));
            if more {
                r.set_continues(Some(!last))
            } else {
                r
            }
        })
    }))
}

impl Shared {
    /// Where a tool's run leaves from, for `network`.
    async fn tool_source(
        &self,
        network: Option<&str>,
        target: &crate::tools::Target,
    ) -> Result<Option<crate::tools::Source>, FirewallError> {
        let Some(network) = network.map(str::to_string) else {
            return Ok(None);
        };
        let (doc, node) = with_core(&self.core, &self.events, |c| {
            Ok((c.active_document()?, c.node().to_string()))
        })
        .await?;
        crate::tools::source(doc.as_ref(), &node, Some(&network), target)
    }

    /// Each interface's network, from the live document, and the
    /// interfaces of `network` when one is asked for.
    async fn network_filter(
        &self,
        network: Option<&str>,
    ) -> Result<
        (
            std::collections::BTreeMap<String, String>,
            Option<Vec<String>>,
        ),
        FirewallError,
    > {
        let doc = with_core(&self.core, &self.events, |c| c.active_document()).await?;
        let map = doc
            .as_ref()
            .map(crate::network::iface_networks)
            .unwrap_or_default();
        let keep = network
            .map(|n| crate::network::ifaces_of(&map, doc.as_ref(), n))
            .transpose()?;
        Ok((map, keep))
    }

    /// Whether the live document keeps history here, to query.
    async fn history_kept(&self) -> Result<(), FirewallError> {
        let local = with_core(&self.core, &self.events, |c| {
            Ok(c.active_document()?
                .and_then(|d| d.metrics)
                .is_some_and(|m| m.mode == sparewall_config::model::MetricsMode::Local))
        })
        .await?;
        if local {
            Ok(())
        } else {
            Err(FirewallError::NotSupported {
                message: "this node keeps no history: metrics.mode is not local".into(),
            })
        }
    }
}

fn parse_role(role: &str) -> Result<Role, FirewallError> {
    Role::parse(role).ok_or_else(|| {
        FirewallError::invalid(vec![format!(
            "role must be monitor, viewer, operator or admin, not {role:?}"
        )])
    })
}

/// Login attempts per user name, to refuse guessing (design: "Password
/// logins are rate-limited"). Shared by every connection.
///
/// Users' counts are kept apart from other names' so that a flood of
/// made-up names, which no one can log in as, cannot lock out a user or
/// grow the table without end: other names share a table of
/// [`Self::NAMES`], emptied when it fills, and are refused the same way
/// as users meanwhile, so the refusal does not tell which names are users.
#[derive(Clone, Default)]
pub struct Logins(Arc<Mutex<LoginCounts>>);

type Counts = std::collections::HashMap<String, (u32, std::time::Instant)>;

#[derive(Default)]
pub struct LoginCounts {
    users: Counts,
    others: Counts,
}

impl Logins {
    /// Attempts allowed in a [`Self::WINDOW`].
    const LIMIT: u32 = 5;
    const WINDOW: std::time::Duration = std::time::Duration::from_secs(15 * 60);
    /// Names that are not users tracked at once.
    const NAMES: usize = 10_000;

    /// Count an attempt for `user` (a user or not, as `exists` says)
    /// before its password is checked, so that attempts made at once
    /// cannot pass the limit together; `false` when it is refused.
    /// [`Self::succeeded`] forgets the count.
    pub(crate) fn attempt(&self, user: &str, exists: bool) -> bool {
        let mut m = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let t = if exists { &mut m.users } else { &mut m.others };
        let now = std::time::Instant::now();
        if !t.contains_key(user) && t.len() >= Self::NAMES {
            t.retain(|_, (_, since)| since.elapsed() <= Self::WINDOW);
            if t.len() >= Self::NAMES {
                if exists {
                    // Only removed users' stale counts can fill it.
                    tracing::warn!("{} users failing to log in", t.len());
                } else {
                    t.clear();
                }
            }
        }
        let e = t.entry(user.to_string()).or_insert((0, now));
        if e.1.elapsed() > Self::WINDOW {
            *e = (0, now);
        }
        if e.0 >= Self::LIMIT {
            return false;
        }
        e.0 += 1;
        true
    }

    pub(crate) fn succeeded(&self, user: &str) {
        self.0
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .users
            .remove(user);
    }
}

pub fn api_token(t: &sparewall_core::tokens::TokenInfo) -> TokenInfo {
    TokenInfo {
        name: t.name.clone(),
        role: t.role.as_str().into(),
        created: t.created.clone(),
        expires: t.expires,
        last_used: t.last_used.clone(),
    }
}

pub fn api_secret(i: &sparewall_core::secrets::SecretInfo) -> SecretInfo {
    SecretInfo {
        name: i.name.clone(),
        class: match i.class {
            SecretClass::Node => "node".into(),
            SecretClass::Cluster => "cluster".into(),
        },
        version: i.version as i64,
        updated: i.updated.clone(),
    }
}

pub fn role_of(c: &Coordinator<Box<dyn System>>) -> Result<String, Error> {
    Ok(match c.active_document()? {
        None => "bootstrap".into(),
        Some(d) if d.is_pair() => "unknown".into(),
        Some(_) => "standalone".into(),
    })
}

pub fn status(
    c: &mut Coordinator<Box<dyn System>>,
    pair: &PairStatus,
) -> Result<StatusReply, Error> {
    let state = c.state()?;
    let role = match &pair.role {
        Some(r) => r.clone(),
        None => role_of(c)?,
    };
    let (desired, applied) = c.hashes()?;
    let pending = c
        .pending_remaining()?
        .map(|(id, s)| json!({"id": id, "reverts_in": s}));
    let health = c.health()?;
    let links = c.system().link_states();
    let ipv6 = match c.active_document()? {
        Some(doc) if doc.networks.values().any(|n| n.ipv6.is_some()) => {
            let l = c.system().ipv6_links();
            sparewall_core::ipv6::status(&doc, &l)
        }
        _ => None,
    };
    let schedules = c.active_document()?.and_then(|doc| {
        Coordinator::<Box<dyn System>>::schedule_status(&doc, jiff::Timestamp::now())
    });
    let sync_key = c.system().sync_public_key().ok();
    let ct = |c: &mut Coordinator<Box<dyn System>>, k: &str| {
        c.system()
            .proc_sys(&format!("net/netfilter/{k}"))
            .and_then(|s| s.parse::<u64>().ok())
    };
    let ct_count = ct(c, "nf_conntrack_count");
    let ct_max = ct(c, "nf_conntrack_max");
    let sync_state = if pair.peer.is_none() {
        "standalone".to_string()
    } else {
        pair.state
            .as_ref()
            .map_or("unknown".to_string(), |s| s.name().to_string())
    };
    Ok(StatusReply {
        node: c.node().to_string(),
        role,
        sync: json!({
            "active": state.active,
            "confirmed": state.confirmed,
            "pending": pending,
            "desired_hash": desired,
            "applied_hash": applied,
            "state": sync_state,
            "peer": pair.peer,
            "peer_reachable": pair.reachable,
            "peer_active": pair.peer_view.as_ref().map(|v| v.active),
            "peer_desired_hash": pair.peer_view.as_ref().map(|v| v.desired.clone()),
            "peer_applied_hash": pair.peer_view.as_ref().and_then(|v| v.applied.clone()),
            "image": booted_image_digest(),
            "peer_image": pair.peer_image,
            "peer_version": pair.peer_version,
            "sync_public_key": sync_key,
            "last_error": pair.last_error,
            "last_apply_ms": c.last_apply_ms(),
        }),
        links: serde_json::to_value(links).unwrap_or_default(),
        vrrp: json!({"role": pair.role}),
        conntrack: json!({"count": ct_count, "max": ct_max}),
        services: json!({}),
        tls: json!({"fingerprint": crate::http::FINGERPRINT.get()}),
        health: serde_json::to_value(&health).unwrap_or_default(),
        update: Some(crate::update::status()),
        dynamic_dns: crate::ddns::status(),
        ipv6,
        schedules,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use sparewall_config::identity::{BootstrapPort, Identity};
    use sparewall_core::Store;
    use sparewall_core::system::Fake;

    fn node() -> (tempfile::TempDir, Coordinator<Box<dyn System>>) {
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
        let mut c = Coordinator::new(
            Store::open(dir.path()).unwrap(),
            Box::new(Fake::default()) as Box<dyn System>,
            id,
        );
        c.boot(false).unwrap();
        (dir, c)
    }

    /// #142: the node compares a backup password with its own and tries
    /// it on its newest bundle, and returns nothing derived from the
    /// stored one.
    #[test]
    fn backup_password_checks() {
        use sparewall_core::secrets::SecretClass;
        let (dir, mut c) = node();
        apply(&mut c, 1500, None);
        let check = |c: &mut Coordinator<Box<dyn System>>, pw: &str| {
            crate::backup::check_password(c, pw.as_bytes())
        };
        // Nothing stored, no bundle.
        let r = check(&mut c, "right");
        assert!(!r.matches_stored);
        assert_eq!((r.bundle.as_deref(), r.opens_bundle), (None, None));
        assert!(
            r.notes
                .iter()
                .any(|n| n.starts_with("no backup-password is stored")),
            "{:?}",
            r.notes
        );
        assert!(
            r.notes
                .iter()
                .any(|n| n.starts_with("no bundle on the node")),
            "{:?}",
            r.notes
        );
        let src = sparewall_core::backup::Sources {
            leases: None,
            out_dir: dir.path().join("backups"),
            image_digest: None,
        };
        // A bundle written without a password has nothing to open.
        c.backup(&src, 5).unwrap();
        let r = check(&mut c, "right");
        assert_eq!(r.opens_bundle, None);
        assert!(
            r.notes
                .iter()
                .any(|n| n.starts_with("the newest bundle holds no secrets")),
            "{:?}",
            r.notes
        );
        std::thread::sleep(std::time::Duration::from_millis(1100));
        c.secret_set("backup-password", b"right", SecretClass::Cluster)
            .unwrap();
        c.backup(&src, 5).unwrap();
        let r = check(&mut c, "right");
        assert!(r.matches_stored);
        assert_eq!(r.opens_bundle, Some(true));
        assert!(
            r.secrets.contains(&"backup-password".to_string()),
            "{:?}",
            r.secrets
        );
        let r = check(&mut c, "wrong");
        assert!(!r.matches_stored);
        assert_eq!(r.opens_bundle, Some(false));
        assert!(r.secrets.is_empty());
        // The newest bundle predates a change of the password.
        c.secret_set("backup-password", b"new", SecretClass::Cluster)
            .unwrap();
        let r = check(&mut c, "new");
        assert!(r.matches_stored);
        assert_eq!(r.opens_bundle, Some(false));
    }

    fn doc(mtu: u32) -> Value {
        let text = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../examples/standalone.yaml"
        ))
        .unwrap();
        let mut v = sparewall_config::parse_value(&text, sparewall_config::Format::Yaml).unwrap();
        v["networks"]["users"]["mtu"] = json!(mtu);
        v
    }

    fn apply(c: &mut Coordinator<Box<dyn System>>, mtu: u32, confirm: Option<u32>) {
        let base = c.active().unwrap();
        c.apply(
            doc(mtu),
            &ApplyOptions {
                base,
                confirm_seconds: confirm,
                author: "test".into(),
                ..Default::default()
            },
        )
        .unwrap();
    }

    /// Generations 1 and 2 confirmed; 3 waiting for confirmation (revert
    /// target 2).
    fn with_pending() -> (tempfile::TempDir, Coordinator<Box<dyn System>>) {
        let (d, mut c) = node();
        apply(&mut c, 1400, None);
        apply(&mut c, 1300, None);
        apply(&mut c, 1200, Some(600));
        assert_eq!(c.state().unwrap().pending.as_ref().unwrap().revert_to, 2);
        (d, c)
    }

    fn refused() -> Result<bool, FirewallError> {
        Err(FirewallError::PeerUnreachable { peer: "fw2".into() })
    }

    /// With the peer unreachable, `rollback` of a pending change discards it.
    #[test]
    fn pending_discard_needs_no_peer() {
        let (_d, mut c) = with_pending();
        let g = gated_rollback(&mut c, None, "admin", refused(), None)
            .unwrap()
            .unwrap();
        assert_eq!((g.0.id, c.active().unwrap()), (2, 2));
        assert!(c.state().unwrap().pending.is_none());
    }

    /// The confirm window expires between the request and the locked
    /// section: the pending change is already gone, so `rollback` would
    /// now be a new generation (back to 1), which the gate refuses
    /// instead of slipping through as a "discard".
    #[test]
    fn expiry_in_between_is_gated() {
        let (_d, mut c) = with_pending();
        c.tick(i64::MAX).unwrap();
        assert_eq!(c.active().unwrap(), 2);
        let r = gated_rollback(&mut c, None, "admin", refused(), None).unwrap();
        assert!(
            matches!(r, Err(FirewallError::PeerUnreachable { .. })),
            "{r:?}"
        );
        assert_eq!(c.active().unwrap(), 2);
        assert_eq!(c.history(None).unwrap().len(), 3, "no generation was made");
        // With the gate passed, the same request is an ordinary rollback.
        let g = gated_rollback(&mut c, None, "admin", Ok(true), None)
            .unwrap()
            .unwrap();
        assert_eq!((g.0.id, g.0.hash), (4, c.generation(1).unwrap().hash));
    }

    /// A confirmation lands in between: generation 3 is now confirmed and
    /// may have reached the peer, so rolling back is a new generation and
    /// is gated.
    #[test]
    fn confirmation_in_between_is_gated() {
        let (_d, mut c) = with_pending();
        c.confirm(3).unwrap();
        let r = gated_rollback(&mut c, None, "admin", refused(), None).unwrap();
        assert!(
            matches!(r, Err(FirewallError::PeerUnreachable { .. })),
            "{r:?}"
        );
        assert_eq!(c.active().unwrap(), 3);
        assert_eq!(c.history(None).unwrap().len(), 3);
    }

    /// Rolling back past a pending change's revert target goes beyond a
    /// discard, so it is gated even with the change still pending.
    #[test]
    fn rollback_past_the_revert_target_is_gated() {
        let (_d, mut c) = with_pending();
        let r = gated_rollback(&mut c, Some(1), "admin", refused(), None).unwrap();
        assert!(
            matches!(r, Err(FirewallError::PeerUnreachable { .. })),
            "{r:?}"
        );
        assert_eq!(c.active().unwrap(), 3, "nothing changed");
        assert!(c.state().unwrap().pending.is_some());
    }
}
