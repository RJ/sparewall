//! The peer link (design: "Configuration lifecycle", step 6, and "Pair
//! sync states").
//!
//! Each node serves `org.sparewall.Peer` on a root-only Unix socket and
//! listens on TCP on its sync-tunnel address, splicing connections onto
//! that socket. Only the peer can reach the tunnel address: WireGuard
//! authenticates it and nft admits the tunnel interface alone.

// zlink 0.9 deprecates the `service` macro, for `interface` and
// `derive(Service)`: moving to them is #255.

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::Stream;
use serde::Serialize;
use serde_json::{Value, json};
use sparewall_api::{
    BlocklistCopyReply, DelegatedPrefix, EventReply, FailoverReply, FetchReply, HelloReply,
    LineageEntry, LinkDecisionReply, NetworkReach, PEER_PORT, PEER_PROTOCOL, PeerError,
    PeerGeneration, PeerProxy, PeerSecret, PeerSecretsProxy, PushReply, PutSecretsReply,
    RosenpassKeyReply, UpgradeReply,
};
use sparewall_core::pair::{NodeView, SyncState, adopt_peer_base, push_plan, sync_state};
use sparewall_core::secrets::{ADMIN_PASSWORD, SecretClass, SecretInfo, SharedSecret};
use sparewall_core::{Check, Error, Generation, Level, PeerGate};
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{Notify, broadcast};
use tokio_stream::StreamExt;
use tokio_stream::wrappers::BroadcastStream;
use zlink::{Connection, Reply, interface};

use crate::service::{Changes, Core, with_core_raw};

/// What the daemon knows about the pair, for status and health.
#[derive(Debug, Clone, Default, Serialize)]
pub struct PairStatus {
    pub paired: bool,
    pub peer: Option<String>,
    pub reachable: bool,
    pub state: Option<SyncState>,
    pub peer_view: Option<NodeView>,
    pub peer_image: Option<String>,
    /// The peer's version, from its last hello (#389).
    pub peer_version: Option<String>,
    pub last_error: Option<String>,
    /// VRRP role from keepalived (`MASTER`, `BACKUP`, `FAULT`).
    pub role: Option<String>,
    /// The peer's, from its last hello (#410).
    #[serde(skip)]
    pub peer_role: Option<String>,
    /// Cluster secret versions last delivered to the peer.
    #[serde(skip)]
    pub secrets_sent: Vec<(String, u64, bool)>,
    /// Why nothing is sent to the peer yet: no post-quantum key on the
    /// tunnel (#512).
    #[serde(skip)]
    pub held: Option<String>,
    /// While a sync-link change is in doubt: when the peer was last
    /// reached, or this node last switched links to look for it.
    #[serde(skip)]
    pub doubt_since: Option<std::time::Instant>,
    /// What this node reaches on each network with a gateway address
    /// (`reach::probe_loop`), for the peer's hello.
    #[serde(skip)]
    pub reach: Vec<NetworkReach>,
    /// The same from the peer's last hello, while it answers.
    #[serde(skip)]
    pub peer_reach: Option<Vec<NetworkReach>>,
    /// The prefixes DHCPv6 delegated to this node (`lease::lease_loop`),
    /// for the peer's hello (#215).
    #[serde(skip)]
    pub delegated: Vec<DelegatedPrefix>,
    /// The last the peer reported, and when: kept while it does not
    /// answer, since a backup takes them over when the master is gone.
    #[serde(skip)]
    pub peer_delegated: Option<(std::time::Instant, Vec<DelegatedPrefix>)>,
}

/// How long an in-doubt node tries one sync link before the other.
const IN_DOUBT_SWITCH: std::time::Duration = std::time::Duration::from_secs(30);

pub type Pair = Arc<Mutex<PairStatus>>;

pub fn to_peer(g: &Generation) -> PeerGeneration {
    PeerGeneration {
        id: g.id as i64,
        hash: g.hash.clone(),
        base: g.base.map(|b| b as i64),
        schema: i64::from(g.schema),
        author: g.author.clone(),
        created: g.created.clone(),
        summary: g.summary.clone(),
    }
}

pub fn from_peer(g: &PeerGeneration) -> Generation {
    Generation {
        id: g.id.max(0) as u64,
        hash: g.hash.clone(),
        base: g.base.map(|b| b.max(0) as u64),
        schema: g.schema.max(0) as u32,
        author: g.author.clone(),
        created: g.created.clone(),
        summary: g.summary.clone(),
    }
}

fn peer_error(e: Error) -> PeerError {
    match e {
        Error::Conflict { current } => PeerError::Conflict {
            current: current as i64,
        },
        Error::NotFound(id) => PeerError::NotFound { id: id as i64 },
        other => PeerError::Rejected {
            message: other.to_string(),
        },
    }
}

/// The node's own and the peer's sync-tunnel addresses, once paired.
/// The two ends of the sync tunnel, as this node sees them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub own: IpAddr,
    pub peer: IpAddr,
}

pub fn tunnel_addrs(
    doc: &sparewall_config::Document,
    node: &str,
) -> Option<(IpAddr, IpAddr, String)> {
    let peer = doc.peer_of(node)?;
    if !doc.cluster.sync_keys.contains_key(node) || !doc.cluster.sync_keys.contains_key(peer) {
        return None;
    }
    let own = sparewall_render::networkd::sync_tunnel_addr(doc, node)?.addr();
    let other = sparewall_render::networkd::sync_tunnel_addr(doc, peer)?.addr();
    Some((IpAddr::V4(own), IpAddr::V4(other), peer.to_string()))
}

/// The peer API's one interface, `org.sparewall.Peer`.
pub struct PeerInterface {
    core: Core,
    events: broadcast::Sender<Value>,
    sync: Arc<Notify>,
    pair: Pair,
    changes: Changes,
}

/// The peer API, which the other node of a pair calls: `org.sparewall.Peer`,
/// and the read-only diagnostics of this node, which the peer serves to its
/// callers as this node's (#268).
#[derive(zlink::Service)]
pub struct PeerService {
    #[zlink(state)]
    diagnostics_state: crate::service::Shared,
    peer: PeerInterface,
    diagnostics: crate::service::DiagnosticsInterface,
}

impl PeerService {
    pub fn new(
        core: Core,
        events: broadcast::Sender<Value>,
        sync: Arc<Notify>,
        pair: Pair,
        changes: Changes,
    ) -> Self {
        PeerService {
            diagnostics_state: crate::service::Shared::for_peer(
                core.clone(),
                events.clone(),
                pair.clone(),
                sync.clone(),
                changes.clone(),
            ),
            peer: PeerInterface {
                core,
                events,
                sync,
                pair,
                changes,
            },
            diagnostics: crate::service::DiagnosticsInterface,
        }
    }
}

#[interface("org.sparewall.Peer", types = [PeerGeneration, LineageEntry, LinkDecisionReply, NetworkReach, PeerSecret, DelegatedPrefix])]
impl PeerInterface {
    async fn hello(&mut self, node: String, protocol: i64) -> Result<HelloReply, PeerError> {
        let (role, reach, delegated) = {
            let p = self.pair.lock().unwrap_or_else(|p| p.into_inner());
            (p.role.clone(), p.reach.clone(), p.delegated.clone())
        };
        with_core_raw(&self.core, &self.events, move |c| {
            if let Some(doc) = c.active_document()?
                && let Some(expected) = doc.peer_of(c.node())
                && expected != node
            {
                return Ok(Err(PeerError::WrongNode {
                    expected: expected.to_string(),
                }));
            }
            let v = c.view()?;
            // A kept sync-link change shows only once it is on disk.
            let pending = c.publishes_pending()?;
            let link_decision = c.published_link_decision()?.map(|d| LinkDecisionReply {
                id: d.id as i64,
                hash: d.hash,
                kept: d.kept,
            });
            let h = c.health()?;
            let health = h.level.as_str().to_string();
            let gate_health = Some(h.gate_level().as_str().to_string());
            Ok(Ok(HelloReply {
                node: v.node,
                protocol: PEER_PROTOCOL.min(protocol),
                active: v.active as i64,
                desired: v.desired,
                applied: v.applied,
                applying: v.applying,
                lineage: v
                    .lineage
                    .into_iter()
                    .map(|(id, hash)| LineageEntry {
                        id: id as i64,
                        hash,
                    })
                    .collect(),
                pending,
                image: crate::service::booted_image_digest(),
                health: Some(health),
                gate_health,
                role,
                link_decision,
                reach,
                schema: Some(i64::from(sparewall_config::SCHEMA_VERSION)),
                delegated,
                version: Some(sparewall_core::VERSION.to_string()),
                verified_boot: crate::verity::local().map(|s| crate::verity::name(s.state).into()),
            }))
        })
        .await
        .map_err(peer_error)?
    }

    async fn push(
        &mut self,
        generation: PeerGeneration,
        config: Value,
        force: Option<bool>,
        activate: Option<bool>,
        gated: Option<bool>,
    ) -> Result<PushReply, PeerError> {
        refuse_held_here(&self.core, &self.events).await?;
        let g = from_peer(&generation);
        let gate = if gated.unwrap_or(false) {
            PeerGate::PeerConfirms
        } else {
            PeerGate::Immediate
        };
        // A gated change to the sync link: running it switches the tunnel
        // this reply goes through, so validate it now (a refusal is the
        // reply) and run it once the reply is out. A failure after that
        // is never confirmed, so the pusher reverts at its deadline.
        if gate == PeerGate::PeerConfirms && !force.unwrap_or(false) && activate.unwrap_or(true) {
            let (g2, cfg2, g3) = (g.clone(), config.clone(), g.clone());
            let link = with_core_raw(&self.core, &self.events, move |c| {
                if !c.changes_sync_link(&cfg2)? {
                    return Ok(None);
                }
                // The refusals `receive` would make, before the reply says
                // it's taken (#418): the pusher moves to the new link on
                // that reply alone.
                c.can_receive(&g3)?;
                c.check(cfg2)?;
                Ok(Some(c.active()?))
            })
            .await
            .map_err(peer_error)?;
            if let Some(active) = link {
                let (core, events, sync) =
                    (self.core.clone(), self.events.clone(), self.sync.clone());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    if let Err(e) =
                        with_core_raw(&core, &events, move |c| c.receive(&g2, config, gate)).await
                    {
                        tracing::warn!(error = %e, "the peer's sync-link change did not run here");
                    }
                    sync.notify_one();
                });
                return Ok(PushReply {
                    active: active as i64,
                });
            }
        }
        let active = with_core_raw(&self.core, &self.events, move |c| {
            if force.unwrap_or(false) {
                c.adopt(&g, config, gate)?;
            } else if activate.unwrap_or(true) {
                c.receive(&g, config, gate)?;
            } else {
                c.receive_history(&g, config)?;
            }
            c.active()
        })
        .await
        .map_err(peer_error)?;
        self.sync.notify_one();
        Ok(PushReply {
            active: active as i64,
        })
    }

    async fn confirm(&mut self, id: i64) -> Result<PushReply, PeerError> {
        let active = with_core_raw(&self.core, &self.events, move |c| {
            c.confirm_received(id.max(0) as u64)?;
            c.active()
        })
        .await
        .map_err(peer_error)?;
        // Report the confirmed generation as applied now, not a pass later.
        self.sync.notify_one();
        Ok(PushReply {
            active: active as i64,
        })
    }

    async fn put_secrets(
        &mut self,
        secrets: Vec<PeerSecret>,
    ) -> Result<PutSecretsReply, PeerError> {
        refuse_held_here(&self.core, &self.events).await?;
        let mut shared = Vec::new();
        for s in secrets {
            let value = hex::decode(&s.value).map_err(|e| PeerError::Rejected {
                message: format!("secret {}: {e}", s.name),
            })?;
            shared.push(SharedSecret {
                info: SecretInfo {
                    name: s.name,
                    class: SecretClass::Cluster,
                    version: s.version.max(0) as u64,
                    updated: s.updated,
                },
                value,
                removed: s.removed.unwrap_or(false),
            });
        }
        let stored = with_core_raw(&self.core, &self.events, move |c| {
            let changed = c.receive_secrets(shared)?;
            // Keys for the live generation may have just arrived.
            if !changed.is_empty() {
                c.refresh_runtime_secrets(&changed)?;
            }
            if changed.iter().any(|n| n == ADMIN_PASSWORD) {
                c.apply_admin_password()?;
            }
            c.users_changed(&changed)?;
            c.tokens_from_secrets(Some(&changed))?;
            Ok(changed.len())
        })
        .await
        .map_err(peer_error)?;
        Ok(PutSecretsReply {
            stored: stored as i64,
        })
    }

    async fn upgrade(&mut self, image: String) -> Result<UpgradeReply, PeerError> {
        use sparewall_core::host::{HostUpgrade, UpgradeHost};
        // Only the standby, known to be: never reboot the node holding the
        // gateway addresses, or one whose role isn't known yet, on the
        // peer's word (#454, review of #458).
        let role = || {
            self.pair
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .role
                .clone()
        };
        standby_only(role().as_deref(), None).map_err(|message| PeerError::Rejected { message })?;
        // The master asked first (#530), but a node that isn't ready
        // checks for itself: one that deploys an image requiring fs-verity
        // doesn't boot. A ready node, the common case, asks no registry.
        let me = image.clone();
        let refusal = tokio::task::spawn_blocking(move || {
            let own = crate::verity::local().map(|s| crate::verity::name(s.state));
            if crate::upgrade::unready("this node", own).is_none() {
                // Ready: any image will do.
                None
            } else {
                // Not ready: refused only if the image requires fs-verity.
                let remote = crate::upgrade::inspect(&me);
                crate::upgrade::verity_refusal(&me, &remote, &[("this node", own)])
            }
        })
        .await
        .map_err(|e| PeerError::Rejected {
            message: e.to_string(),
        })?;
        if let Some(message) = refusal {
            return Err(PeerError::Rejected { message });
        }
        let staged = tokio::task::spawn_blocking(move || HostUpgrade.stage(&image))
            .await
            .map_err(|e| PeerError::Rejected {
                message: e.to_string(),
            })?
            .map_err(|message| PeerError::Rejected { message })?;
        let Some(staged) = staged else {
            return Err(PeerError::Rejected {
                message: "already running the newest image".into(),
            });
        };
        // Again before the reboot: staging can take minutes, and the node
        // may have become the master meanwhile (review of #458).
        standby_only(role().as_deref(), Some(&staged))
            .map_err(|message| PeerError::Rejected { message })?;
        HostUpgrade
            .reboot_soon()
            .map_err(|message| PeerError::Rejected { message })?;
        // For `sparewall upgrade` run here, on the backup: its command
        // ends with this node's reboot.
        crate::upgrade::REBOOTING.store(true, std::sync::atomic::Ordering::SeqCst);
        let _ = self.events.send(json!({
            "type": "upgrade",
            "step": "reboot",
            "detail": format!("staged {staged}; rebooting this node into it"),
        }));
        Ok(UpgradeReply { staged })
    }

    /// `sparewall failover` run on the backup, the caller: hand it the
    /// gateway addresses if it is fit to take them. Returns once the
    /// handover has started (`crate::failover::start_for_peer`).
    async fn failover(
        &mut self,
        to: String,
        allow_degraded: Option<bool>,
    ) -> Result<FailoverReply, PeerError> {
        crate::failover::start_for_peer(
            &self.core,
            &self.events,
            &self.pair,
            &to,
            allow_degraded.unwrap_or(false),
        )
        .await
        .map_err(|message| PeerError::Rejected { message })
    }

    /// An upgrade started on the backup: run it here, the master, and
    /// stream its plan and events back (`crate::upgrade::start`).
    #[zlink(more)]
    async fn start_upgrade(
        &mut self,
        more: bool,
        channel: Option<String>,
        image: Option<String>,
        allow_downgrade: Option<bool>,
    ) -> impl Stream<Item = Reply<EventReply>> + Unpin + 'static {
        let rx = self.events.subscribe();
        let first = {
            let _change = self.changes.lock().await;
            match crate::upgrade::start(
                &self.core,
                &self.events,
                &self.pair,
                channel,
                image,
                allow_downgrade.unwrap_or(false),
                false,
            )
            .await
            {
                Ok(plan) => json!({"type": "upgrade", "step": "plan", "plan": plan}),
                Err(detail) => json!({"type": "upgrade", "step": "failed", "detail": detail}),
            }
        };
        let go_on = more && first["step"] == "plan";
        let head = Reply::new(Some(EventReply { event: first })).set_continues(Some(go_on));
        let rest = BroadcastStream::new(rx)
            .filter_map(|e| e.ok().filter(|e| e["type"] == "upgrade"))
            .map_while({
                // Through the last event, which says it is the last.
                let mut ended = false;
                move |event| {
                    if ended {
                        return None;
                    }
                    ended = crate::upgrade::ends(&event);
                    Some(Reply::new(Some(EventReply { event })).set_continues(Some(!ended)))
                }
            });
        let rest: std::pin::Pin<Box<dyn Stream<Item = Reply<EventReply>> + Send>> = if go_on {
            Box::pin(rest)
        } else {
            Box::pin(tokio_stream::empty())
        };
        tokio_stream::once(head).chain(rest)
    }

    /// This node's Rosenpass public key, for the sync tunnel's
    /// post-quantum key exchange (#497), unless the caller holds it.
    async fn rosenpass_key(
        &mut self,
        have: Option<String>,
    ) -> Result<RosenpassKeyReply, PeerError> {
        Ok(
            tokio::task::spawn_blocking(move || crate::rosenpass::key_for_peer(have.as_deref()))
                .await
                .unwrap_or(RosenpassKeyReply {
                    digest: None,
                    key: None,
                }),
        )
    }

    /// This node's kept copy of a blocklist its active document names
    /// (#410), when newer than the caller's.
    async fn blocklist(
        &mut self,
        url: String,
        have: Option<i64>,
        have_age: Option<i64>,
    ) -> Result<BlocklistCopyReply, PeerError> {
        with_core_raw(&self.core, &self.events, move |c| {
            let named = c
                .active_document()?
                .is_some_and(|d| d.blocklists.values().any(|b| b.url == url));
            if !named {
                return Ok(BlocklistCopyReply {
                    fetched: None,
                    age: None,
                    entries: None,
                    retry_in: None,
                });
            }
            Ok(crate::blocklists::copy_for_peer(
                c.store().root(),
                &url,
                have,
                have_age,
            ))
        })
        .await
        .map_err(peer_error)
    }

    async fn fetch(&mut self, id: Option<i64>) -> Result<FetchReply, PeerError> {
        refuse_held_here(&self.core, &self.events).await?;
        with_core_raw(&self.core, &self.events, move |c| {
            let id = match id {
                Some(i) => i.max(0) as u64,
                // What this node has confirmed, never a change still in its
                // window (#415): `sync --from` would make the peer keep a
                // change this node then reverts.
                None => {
                    let st = c.state()?;
                    if st.pending.is_some() {
                        st.confirmed
                    } else {
                        st.active
                    }
                }
            };
            Ok(FetchReply {
                generation: to_peer(&c.generation(id)?),
                config: c.document_value(id)?,
            })
        })
        .await
        .map_err(peer_error)
    }
}

/// How long a push may take: the peer checks and activates the
/// generation before it replies (#419).
const PUSH_TIMEOUT: Duration = Duration::from_secs(180);
/// How long any other call to the peer may take.
pub(crate) const CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// A call to the peer, bounded (#419): keepalives end a dead connection,
/// but not a peer whose daemon is alive and stuck, and a call waiting on
/// it forever would hold up the sync loop or `sparewall sync`, with its
/// change lock. "timed out" reads as the peer being unreachable.
pub(crate) async fn bounded<T>(
    what: &str,
    limit: Duration,
    call: impl std::future::Future<Output = zlink::Result<Result<T, PeerError>>>,
) -> Result<T, String> {
    match tokio::time::timeout(limit, call).await {
        Err(_) => Err(format!(
            "{what}: the peer timed out after {} s",
            limit.as_secs()
        )),
        Ok(r) => r.map_err(|e| e.to_string())?.map_err(|e| e.to_string()),
    }
}

/// Connect to the peer's listener on the tunnel, from this node's own
/// tunnel address (the peer accepts no other source).
pub async fn connect(link: Link) -> Result<Connection<zlink::tokio::unix::Stream>, String> {
    let addr = link.peer;
    let sock = match addr {
        IpAddr::V4(_) => TcpSocket::new_v4(),
        IpAddr::V6(_) => TcpSocket::new_v6(),
    }
    .map_err(|e| e.to_string())?;
    sock.bind(SocketAddr::new(link.own, 0))
        .map_err(|e| format!("{}: {e}", link.own))?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(3),
        sock.connect(SocketAddr::new(addr, PEER_PORT)),
    )
    .await
    .map_err(|_| format!("{addr}: timed out"))?
    .map_err(|e| format!("{addr}: {e}"))?;
    keep_alive(&tcp);
    let (ours, theirs) = tokio::net::UnixStream::pair().map_err(|e| e.to_string())?;
    tokio::spawn(async move {
        let (mut tcp, mut theirs) = (tcp, theirs);
        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut theirs).await;
    });
    let stream: zlink::tokio::unix::Stream =
        ours.try_into().map_err(|e: zlink::Error| e.to_string())?;
    Ok(Connection::new(stream))
}

/// Find a peer connection that went silent: keepalives after 10 s idle,
/// every 5 s, three missed, and at most 30 s for sent data to be
/// acknowledged. Most calls are short, but a diagnostics follow (#268) can
/// be idle for long, and without this a tunnel that drops packets would
/// keep it open on both nodes for good.
pub fn keep_alive(tcp: &tokio::net::TcpStream) {
    let ka = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(10))
        .with_interval(Duration::from_secs(5))
        .with_retries(3);
    let s = socket2::SockRef::from(tcp);
    if let Err(e) = s
        .set_tcp_keepalive(&ka)
        .and_then(|()| s.set_tcp_user_timeout(Some(Duration::from_secs(30))))
    {
        tracing::warn!(error = %e, "cannot set keepalives on a peer connection");
    }
}

/// Listen for the peer on this node's tunnel address. With `device`, the
/// socket is also bound to the tunnel interface (`SO_BINDTODEVICE`): the
/// kernel then delivers only connections that arrived through WireGuard,
/// whatever the firewall policy lets reach the address from elsewhere.
pub fn bind_peer(addr: IpAddr, device: Option<&str>) -> std::io::Result<TcpListener> {
    let s = match addr {
        IpAddr::V4(_) => TcpSocket::new_v4()?,
        IpAddr::V6(_) => TcpSocket::new_v6()?,
    };
    s.set_reuseaddr(true)?;
    if let Some(d) = device {
        s.bind_device(Some(d.as_bytes()))?;
    }
    s.bind(SocketAddr::new(addr, PEER_PORT))?;
    s.listen(16)
}

/// Whether an accepted connection comes from the peer. WireGuard only
/// accepts the peer's tunnel address from the peer's key, so on the
/// tunnel interface the source address is the peer's identity.
pub fn from_peer_addr(link: &Link, from: SocketAddr) -> bool {
    from.ip() == link.peer
}

/// The peer listener's binding, kept in line with the configuration and
/// with the tunnel interface itself.
pub struct PeerListener {
    device: Option<String>,
    bound: Option<(Link, TcpListener)>,
}

impl PeerListener {
    /// `device` is the tunnel interface (`None` only for `--fake-system`).
    pub fn new(device: Option<String>) -> PeerListener {
        PeerListener {
            device,
            bound: None,
        }
    }

    /// Whether the socket is still bound to the live tunnel interface.
    /// `SO_BINDTODEVICE` stores an interface index: when networkd deletes
    /// and recreates `swsync` (a new sync key, a rollback), the old index
    /// no longer resolves and the socket would never see the peer again.
    fn attached(&self, l: &TcpListener) -> bool {
        match &self.device {
            None => true,
            Some(d) => {
                socket2::SockRef::from(l).device().ok().flatten().as_deref() == Some(d.as_bytes())
            }
        }
    }

    /// Bind (or rebind) for `want`: when the tunnel addresses change, when
    /// the interface was recreated, and until the interface and its
    /// address exist.
    pub fn refresh(&mut self, want: Option<Link>) {
        let current = self.bound.as_ref().map(|b| b.0);
        let stale = self.bound.as_ref().is_some_and(|(_, l)| !self.attached(l));
        if current == want && !stale {
            return;
        }
        if stale {
            tracing::info!(device = ?self.device, "the tunnel interface was recreated: rebinding");
        }
        self.bound = None;
        let Some(link) = want else { return };
        match bind_peer(link.own, self.device.as_deref()) {
            Ok(l) => {
                tracing::info!(addr = %link.own, port = PEER_PORT, device = ?self.device, "listening for the peer");
                self.bound = Some((link, l));
            }
            // The tunnel address appears once networkd brings it up.
            Err(e) => tracing::debug!(addr = %link.own, error = %e, "peer listener not ready"),
        }
    }

    /// Wait up to `wait` for a connection from the peer; connections from
    /// any other source are refused.
    pub async fn accept(&self, wait: Duration) -> Option<(tokio::net::TcpStream, SocketAddr)> {
        let Some((link, l)) = &self.bound else {
            tokio::time::sleep(wait).await;
            return None;
        };
        let (tcp, from) = tokio::time::timeout(wait, l.accept()).await.ok()?.ok()?;
        if !from_peer_addr(link, from) {
            tracing::warn!(%from, expected = %link.peer, "refused a peer connection from another address");
            return None;
        }
        Some((tcp, from))
    }
}

/// Accept connections from the peer on the tunnel and splice them onto the
/// peer socket. `device` is the tunnel interface (`None` only for
/// `--fake-system` tests).
pub async fn listener(
    core: Core,
    events: broadcast::Sender<Value>,
    socket: std::path::PathBuf,
    device: Option<String>,
) {
    let mut pl = PeerListener::new(device);
    loop {
        let want = with_core_raw(&core, &events, |c| {
            Ok(c.active_document()?
                .and_then(|d| tunnel_addrs(&d, c.node()))
                .map(|(own, peer, _)| Link { own, peer }))
        })
        .await
        .ok()
        .flatten();
        pl.refresh(want);
        if let Some((mut tcp, from)) = pl.accept(Duration::from_secs(5)).await {
            keep_alive(&tcp);
            let socket = socket.clone();
            tokio::spawn(async move {
                match tokio::net::UnixStream::connect(&socket).await {
                    Ok(mut unix) => {
                        let _ = tokio::io::copy_bidirectional(&mut tcp, &mut unix).await;
                    }
                    Err(e) => tracing::warn!(%from, error = %e, "peer socket unavailable"),
                }
            });
        }
    }
}

fn view_of(h: &HelloReply) -> NodeView {
    NodeView {
        node: h.node.clone(),
        active: h.active.max(0) as u64,
        desired: h.desired.clone(),
        applied: h.applied.clone(),
        lineage: h
            .lineage
            .iter()
            .map(|e| (e.id.max(0) as u64, e.hash.clone()))
            .collect(),
        applying: h.applying,
    }
}

/// Exchange state with the peer and bring it up to date. Runs every ten
/// seconds and whenever a change is applied or confirmed.
pub async fn sync_loop(
    core: Core,
    events: broadcast::Sender<Value>,
    pair: Pair,
    wake: Arc<Notify>,
) {
    loop {
        if let Err(e) = sync_once(&core, &events, &pair).await {
            tracing::debug!(error = %e, "pair sync");
        }
        tokio::select! {
            () = wake.notified() => {}
            () = tokio::time::sleep(Duration::from_secs(10)) => {}
        }
    }
}

fn set_checks(pair: &PairStatus) -> Vec<Check> {
    if !pair.paired {
        return match &pair.peer {
            Some(p) => vec![Check::new(
                "pair",
                Level::Degraded,
                format!(
                    "not paired with {p}: add both nodes' sync keys (from sparewall status) to cluster.sync_keys; until then DHCP with HA offers nothing"
                ),
            )],
            None => vec![],
        };
    }
    let peer = pair.peer.clone().unwrap_or_default();
    if pair.reachable
        && let Some(why) = &pair.held
    {
        return vec![Check::new("pair", Level::Degraded, why.clone())];
    }
    let (level, msg) = match &pair.state {
        Some(SyncState::InSync) => (Level::Ok, format!("in sync with {peer}")),
        Some(SyncState::Applying) => (Level::Ok, "applying".to_string()),
        Some(SyncState::ApplyFailed { node }) => (
            Level::Degraded,
            format!("{node} failed to apply the configuration"),
        ),
        Some(SyncState::PeerBehind) => (Level::Degraded, format!("{peer} is behind; pushing")),
        Some(SyncState::LocalBehind) => (Level::Degraded, format!("this node is behind {peer}")),
        Some(SyncState::Diverged) => (
            Level::Degraded,
            format!(
                "diverged from {peer}: resolve with sparewall sync --from <node>, naming the \
                 node whose configuration should win (the other's is kept on disk)"
            ),
        ),
        Some(SyncState::PeerUnreachable) | None => (
            Level::Degraded,
            format!(
                "{peer} unreachable over the sync tunnel{}",
                pair.last_error
                    .as_ref()
                    .map(|e| format!(": {e}"))
                    .unwrap_or_default()
            ),
        ),
        Some(SyncState::Unpaired) => (Level::Degraded, "unpaired".to_string()),
    };
    vec![Check::new("pair", level, msg)]
}

async fn sync_once(
    core: &Core,
    events: &broadcast::Sender<Value>,
    pair: &Pair,
) -> Result<(), String> {
    let (doc, local, pending, node, doubt) = with_core_raw(core, events, |c| {
        Ok((
            // The tunnel as it runs: an in-doubt node may be on the old link.
            c.live_document()?,
            c.view()?,
            c.state()?.pending,
            c.node().to_string(),
            c.in_doubt()?,
        ))
    })
    .await
    .map_err(|e| e.to_string())?;
    let peer_name = doc
        .as_ref()
        .and_then(|d| d.peer_of(&node))
        .map(str::to_string);
    let addrs = doc.as_ref().and_then(|d| tunnel_addrs(d, &node));
    let mut status = {
        let p = pair.lock().unwrap_or_else(|p| p.into_inner());
        PairStatus {
            secrets_sent: p.secrets_sent.clone(),
            doubt_since: p.doubt_since.filter(|_| doubt.is_some()),
            held: p.held.clone(),
            ..Default::default()
        }
    };
    status.peer = peer_name.clone();
    if let Some((own, peer_addr, peer)) = addrs {
        let link = Link {
            own,
            peer: peer_addr,
        };
        status.paired = true;
        match hello(link, &node).await {
            Ok(h) => {
                status.reachable = true;
                status.peer_image = h.image.clone();
                status.peer_version = h.version.clone();
                status.peer_role = h.role.clone();
                // What the peer reads, for refusing a change it could not
                // (#168). One that does not say reads revision 1 only.
                let reads = reads_of(&h);
                let name = h.node.clone();
                let _ = with_core_raw(core, events, move |c| {
                    c.set_peer_reads(Some((name, reads)));
                    Ok(())
                })
                .await;
                status.peer_reach = Some(h.reach.clone());
                if !h.delegated.is_empty() {
                    status.peer_delegated = Some((std::time::Instant::now(), h.delegated.clone()));
                }
                // Neither secrets nor a generation before the tunnel has a
                // post-quantum key (#512).
                let held = doc
                    .as_ref()
                    .and_then(|d| crate::rosenpass::hold(d, &node, reads));
                match (&status.held, &held) {
                    (None, Some(why)) => tracing::info!(peer, "{why}"),
                    (Some(_), None) => tracing::info!(
                        peer,
                        "the sync tunnel has a post-quantum key: sending secrets and configuration"
                    ),
                    _ => {}
                }
                status.held = held;
                // Tombstones only to a peer that reads them (#442): an
                // older one would store an empty secret.
                let tombstones = h.protocol >= 4;
                if status.held.is_none()
                    && let Err(e) =
                        send_secrets(core, events, link, tombstones, &mut status.secrets_sent).await
                {
                    tracing::warn!(peer, error = %e, "sending secrets to the peer failed");
                    status.last_error = Some(e);
                }
                let pv = view_of(&h);
                let state = sync_state(&local, Some(&pv));
                // Protocol 2 peers run what we push pending until we
                // confirm it over the tunnel.
                let gated = h.protocol >= 2;
                // The peer's sync-link change, in doubt here: do as the
                // peer decided. Its decision record says so; without one,
                // only a lineage that still holds the change proves it was
                // kept (history may be pruned: absence proves nothing).
                if let Some((id, hash, _)) = &doubt {
                    status.doubt_since = Some(std::time::Instant::now());
                    let decided = h
                        .link_decision
                        .as_ref()
                        .filter(|d| d.id == *id as i64 && d.hash == *hash)
                        .map(|d| d.kept)
                        .or_else(|| {
                            (!h.pending
                                && h.lineage
                                    .iter()
                                    .any(|e| e.id == *id as i64 && e.hash == *hash))
                            .then_some(true)
                        });
                    if let Some(kept) = decided
                        && let Err(e) =
                            with_core_raw(core, events, move |c| c.resolve_in_doubt(kept)).await
                    {
                        tracing::error!(error = %e, "cannot follow the peer's decision");
                    }
                }
                // Nothing pending there: it followed our last sync-link
                // decision, if we made one.
                if !h.pending {
                    let _ = with_core_raw(core, events, |c| c.peer_followed()).await;
                }
                if state == SyncState::PeerBehind
                    && status.held.is_none()
                    && pending.is_none()
                    && !h.pending
                    && let Err(e) = push_missing(core, events, link, &local, &pv, gated).await
                {
                    tracing::warn!(peer, error = %e, "push to peer failed: {e}");
                    status.last_error = Some(e);
                }
                // Paired with the same content under unrelated histories:
                // the node with the lower id takes the peer's generation,
                // which runs nothing new, so the next change is pushed
                // rather than reported as divergence (#101).
                if state == SyncState::InSync
                    && pending.is_none()
                    && doubt.is_none()
                    && !h.pending
                    && adopt_peer_base(&local, &pv)
                {
                    match adopt_common_base(core, events, link, pv.active, &local.desired).await {
                        Ok(true) => tracing::info!(
                            id = pv.active,
                            peer,
                            "took the peer's generation as the pair's common base"
                        ),
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(peer, error = %e, "taking the peer's generation failed");
                            status.last_error = Some(e);
                        }
                    }
                }
                // The peer runs our generation, waiting for our confirmation
                // (a first attempt failed, or this node restarted): confirm.
                if gated && h.pending && pv.active == local.active && pv.desired == local.desired {
                    match confirm_pushed(link, local.active).await {
                        Ok(()) => {
                            let id = local.active;
                            let _ =
                                with_core_raw(core, events, move |c| c.peer_confirmed(id)).await;
                        }
                        Err(e) => {
                            tracing::info!(peer, error = %e, "the peer has not confirmed our generation yet");
                        }
                    }
                }
                status.state = Some(state);
                status.peer_view = Some(pv);
            }
            Err(e) => {
                // What it last said it reads holds while it is out of
                // reach (#224): a rolled-back peer refuses what it cannot
                // read when it is reached.
                // In doubt and the peer is not on this link: after a while,
                // look for it on the other one.
                if doubt.is_some() {
                    let since = *status
                        .doubt_since
                        .get_or_insert_with(std::time::Instant::now);
                    if since.elapsed() >= IN_DOUBT_SWITCH {
                        if let Err(e) =
                            with_core_raw(core, events, |c| c.alternate_in_doubt()).await
                        {
                            tracing::error!(error = %e, "cannot switch sync links");
                        }
                        status.doubt_since = Some(std::time::Instant::now());
                    }
                }
                // Resend everything once it is back (it may be a new node).
                status.secrets_sent.clear();
                status.held = None;
                status.state = Some(SyncState::PeerUnreachable);
                status.last_error = Some(e);
            }
        }
    }
    let checks = set_checks(&status);
    {
        // The role belongs to the keepalived reader, which may have moved
        // it while this pass was talking to the peer: keep its value.
        let mut p = pair.lock().unwrap_or_else(|p| p.into_inner());
        status.role = p.role.take();
        status.reach = std::mem::take(&mut p.reach);
        status.delegated = std::mem::take(&mut p.delegated);
        if status.peer_delegated.is_none() {
            status.peer_delegated = p.peer_delegated.take();
        }
        *p = status;
    }
    let _ = with_core_raw(core, events, move |c| {
        c.set_extra_checks(checks);
        Ok(())
    })
    .await;
    Ok(())
}

/// Deliver cluster secrets whose versions the peer has not had from us.
async fn send_secrets(
    core: &Core,
    events: &broadcast::Sender<Value>,
    link: Link,
    tombstones: bool,
    sent: &mut Vec<(String, u64, bool)>,
) -> Result<(), String> {
    let mut now = with_core_raw(core, events, |c| c.cluster_versions())
        .await
        .map_err(|e| e.to_string())?;
    if !tombstones {
        now.retain(|(_, _, removed)| !removed);
    }
    if now.is_empty() || now == *sent {
        return Ok(());
    }
    let shared = with_core_raw(core, events, move |c| {
        let mut v = c.cluster_secrets()?;
        if tombstones {
            v.extend(c.cluster_tombstones());
        }
        Ok(v)
    })
    .await
    .map_err(|e| e.to_string())?;
    let secrets: Vec<PeerSecret> = shared
        .into_iter()
        .map(|s| PeerSecret {
            name: s.info.name,
            version: s.info.version as i64,
            updated: s.info.updated,
            value: hex::encode(s.value),
            removed: s.removed.then_some(true),
        })
        .collect();
    let mut conn = connect(link).await?;
    bounded("put secrets", CALL_TIMEOUT, conn.put_secrets(secrets)).await?;
    *sent = now;
    Ok(())
}

/// Confirm a generation the peer runs pending from our push. A new
/// connection: it proves the sync tunnel still works after the change.
async fn confirm_pushed(link: Link, id: u64) -> Result<(), String> {
    let mut conn = connect(link).await?;
    bounded("confirm", CALL_TIMEOUT, conn.confirm(id as i64)).await?;
    tracing::info!(id, "the peer confirmed our generation");
    Ok(())
}

/// Refuse to take a generation or secrets from the peer, or to hand it a
/// generation, while this node's tunnel has no post-quantum key (#512),
/// as the peer should have held them: a 0.12 peer doesn't. Until the peer's hello says what it reads, it is
/// taken to run Rosenpass.
async fn refuse_held_here(core: &Core, events: &broadcast::Sender<Value>) -> Result<(), PeerError> {
    let held = with_core_raw(core, events, |c| {
        let Some(doc) = c.live_document()? else {
            return Ok(None);
        };
        let node = c.node().to_string();
        let reads = doc
            .peer_of(&node)
            .and_then(|p| c.peer_reads_of(p))
            .unwrap_or(u32::MAX);
        Ok(crate::rosenpass::hold(&doc, &node, reads))
    })
    .await
    .map_err(peer_error)?;
    match held {
        Some(why) => Err(PeerError::Rejected {
            message: format!("not yet: {why}"),
        }),
        None => Ok(()),
    }
}

/// The schema revision the peer reads, from its hello. One that does not
/// say reads revision 1 only.
fn reads_of(h: &HelloReply) -> u32 {
    h.schema
        .map_or(1, |s| s.clamp(1, i64::from(u32::MAX)) as u32)
}

/// Refuse to move a generation either way while the tunnel has no
/// post-quantum key (#512): it would run without the secrets, which wait
/// for the key too.
fn refuse_held(
    doc: Option<&sparewall_config::Document>,
    node: &str,
    h: &HelloReply,
) -> Result<(), String> {
    match doc.and_then(|d| crate::rosenpass::hold(d, node, reads_of(h))) {
        Some(why) => Err(format!("{why}; try again once it has one")),
        None => Ok(()),
    }
}

async fn hello(link: Link, node: &str) -> Result<HelloReply, String> {
    let mut conn = connect(link).await?;
    let r = tokio::time::timeout(Duration::from_secs(5), conn.hello(node, PEER_PROTOCOL))
        .await
        .map_err(|_| "hello timed out".to_string())?
        .map_err(|e| e.to_string())?;
    r.map_err(|e| e.to_string())
}

async fn push_missing(
    core: &Core,
    events: &broadcast::Sender<Value>,
    link: Link,
    local: &NodeView,
    peer: &NodeView,
    gated: bool,
) -> Result<(), String> {
    let Some(plan) = push_plan(local, peer.active, &peer.desired) else {
        return Ok(());
    };
    let mut conn = connect(link).await?;
    // Only the last generation runs on the peer; the ones before it are
    // history (after a rollback, one of them is what was rolled back).
    let last = plan.last().copied();
    for id in plan {
        let (g, config) = with_core_raw(core, events, move |c| {
            Ok((c.generation(id)?, c.document_value(id)?))
        })
        .await
        .map_err(|e| e.to_string())?;
        tracing::info!(id, peer = %peer.node, "pushing generation to the peer");
        let activate = (Some(id) != last).then_some(false);
        let gate = (gated && Some(id) == last).then_some(true);
        bounded(
            "push",
            PUSH_TIMEOUT,
            conn.push(&to_peer(&g), &config, None, activate, gate),
        )
        .await?;
    }
    if gated
        && let Some(id) = last
        && let Err(e) = confirm_pushed(link, id).await
    {
        // Retried on each sync pass until the peer's deadline.
        tracing::info!(id, error = %e, "the peer has not confirmed generation yet");
    }
    Ok(())
}

/// Push a staged change to the sync link ([`sparewall_core::ApplyResult`]
/// `staged`) through the current link, before it runs here. The peer runs
/// it pending; once this node runs it too, the sync loop confirms it over
/// the new link. If the new link never works, both revert to the old one.
/// How a push of a sync-link change ended.
#[derive(Debug)]
pub enum PushFirst {
    /// The peer took it.
    Taken,
    /// Sent, but the reply never came: the peer switches to the new link
    /// as it runs the change, which can cut the reply off. Whether it took
    /// it is settled by its confirmation over the new link (or, without
    /// one, by this node reverting at its deadline).
    Unknown(String),
}

/// How long to wait for the peer's reply to the push: it validates and
/// checks the change with the providers' own checkers first.
/// The peer answers before running the change, so this is only for a
/// reply lost anyway.
const PUSH_FIRST_REPLY: Duration = Duration::from_secs(15);

pub async fn push_first(
    core: &Core,
    events: &broadcast::Sender<Value>,
    id: u64,
) -> Result<PushFirst, String> {
    let (doc, node, g, config) = with_core_raw(core, events, move |c| {
        Ok((
            c.active_document()?,
            c.node().to_string(),
            c.generation(id)?,
            c.document_value(id)?,
        ))
    })
    .await
    .map_err(|e| e.to_string())?;
    let (own, peer, name) = doc
        .as_ref()
        .and_then(|d| tunnel_addrs(d, &node))
        .ok_or("this node is not paired")?;
    let link = Link { own, peer };
    let h = hello(link, &node).await?;
    refuse_held(doc.as_ref(), &node, &h)?;
    if h.protocol < 3 {
        return Err(format!(
            "{name} cannot take a sync-link change first (an older release); upgrade it, \
             or apply the change on both nodes with --allow-diverge"
        ));
    }
    tracing::info!(id, peer = %name, "pushing a sync-link change to the peer first");
    let mut conn = connect(link).await?;
    let reply = tokio::time::timeout(
        PUSH_FIRST_REPLY,
        conn.push(&to_peer(&g), &config, None, None, Some(true)),
    )
    .await;
    match reply {
        Ok(Ok(Ok(_))) => Ok(PushFirst::Taken),
        // The peer answered: it refused the change.
        Ok(Ok(Err(e))) => Err(e.to_string()),
        Ok(Err(e)) => Ok(PushFirst::Unknown(e.to_string())),
        Err(_) => Ok(PushFirst::Unknown("no reply".into())),
    }
}

/// `sync --from <node>`: take the peer's active generation.
pub async fn take_from_peer(
    core: &Core,
    events: &broadcast::Sender<Value>,
) -> Result<Generation, String> {
    let (doc, node) = with_core_raw(core, events, |c| {
        Ok((c.active_document()?, c.node().to_string()))
    })
    .await
    .map_err(|e| e.to_string())?;
    let (own, peer, _) = doc
        .as_ref()
        .and_then(|d| tunnel_addrs(d, &node))
        .ok_or("this node is not paired")?;
    let link = Link { own, peer };
    refuse_held(doc.as_ref(), &node, &hello(link, &node).await?)?;
    let mut conn = connect(link).await?;
    let f = bounded("fetch", CALL_TIMEOUT, conn.fetch(None)).await?;
    let g = from_peer(&f.generation);
    let g2 = g.clone();
    // This node asked for it, through the tunnel it is reached by.
    with_core_raw(core, events, move |c| {
        c.adopt(&g2, f.config, PeerGate::Immediate)
    })
    .await
    .map_err(|e| e.to_string())?;
    Ok(g)
}

/// Take the peer's generation `id` as the pair's common base, only if it
/// still holds `hash`, the content this node runs, and this node still
/// runs it with nothing pending: either side may have changed since the
/// views were compared, and a change must never be taken this way.
/// Whether it was taken.
async fn adopt_common_base(
    core: &Core,
    events: &broadcast::Sender<Value>,
    link: Link,
    id: u64,
    hash: &str,
) -> Result<bool, String> {
    let mut conn = connect(link).await?;
    let f = bounded("fetch", CALL_TIMEOUT, conn.fetch(Some(id as i64))).await?;
    let g = from_peer(&f.generation);
    if g.id != id || g.hash != hash {
        return Ok(false);
    }
    let hash = hash.to_string();
    with_core_raw(core, events, move |c| {
        if c.state()?.pending.is_some() || c.view()?.desired != hash {
            return Ok(false);
        }
        // The content runs here already: installing it changes nothing.
        c.adopt(&g, f.config, PeerGate::Immediate).map(|()| true)
    })
    .await
    .map_err(|e| e.to_string())
}

/// `sync --from <this node>`: make the peer adopt this node's generation.
pub async fn give_to_peer(
    core: &Core,
    events: &broadcast::Sender<Value>,
) -> Result<Generation, String> {
    let (doc, node, active) = with_core_raw(core, events, |c| {
        Ok((c.active_document()?, c.node().to_string(), c.active()?))
    })
    .await
    .map_err(|e| e.to_string())?;
    let (own, peer, _) = doc
        .as_ref()
        .and_then(|d| tunnel_addrs(d, &node))
        .ok_or("this node is not paired")?;
    let link = Link { own, peer };
    let (g, config) = with_core_raw(core, events, move |c| {
        Ok((c.generation(active)?, c.document_value(active)?))
    })
    .await
    .map_err(|e| e.to_string())?;
    let h = hello(link, &node).await?;
    refuse_held(doc.as_ref(), &node, &h)?;
    let gated = h.protocol >= 2;
    let mut conn = connect(link).await?;
    bounded(
        "push",
        PUSH_TIMEOUT,
        conn.push(
            &to_peer(&g),
            &config,
            Some(true),
            None,
            gated.then_some(true),
        ),
    )
    .await?;
    if gated && let Err(e) = confirm_pushed(link, g.id).await {
        // Retried on each sync pass until the peer's deadline.
        tracing::info!(id = g.id, error = %e, "the peer has not confirmed generation yet");
    }
    Ok(g)
}

/// Ask the peer whether it is reachable, for gating changes.
pub fn reachable(pair: &Pair) -> (bool, bool, Option<SyncState>) {
    let p = pair.lock().unwrap_or_else(|p| p.into_inner());
    (p.paired, p.reachable, p.state.clone())
}

/// Whether this node may stage, or (with what it `staged`) reboot, on the
/// peer's word: only as the standby, known to be (#454). Never the node
/// holding the gateway addresses, or one whose role isn't known yet.
fn standby_only(role: Option<&str>, staged: Option<&str>) -> Result<(), String> {
    if role == Some("BACKUP") {
        return Ok(());
    }
    let role = role.unwrap_or("of unknown role");
    Err(match staged {
        None => format!("this node is {role}, not BACKUP: the roles moved during the run"),
        Some(s) => format!(
            "staged {s}, but this node became {role} meanwhile: not rebooting it; it boots the new image at its next reboot"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// #454, review of #458: the peer stages and reboots only as BACKUP,
    /// and checks again after staging.
    #[test]
    fn only_the_standby_stages_and_reboots() {
        assert!(standby_only(Some("BACKUP"), None).is_ok());
        assert!(standby_only(Some("BACKUP"), Some("img@sha256:new")).is_ok());
        for role in [Some("MASTER"), Some("FAULT"), None] {
            let e = standby_only(role, None).unwrap_err();
            assert!(e.contains("roles moved"), "{e}");
            let e = standby_only(role, Some("img@sha256:new")).unwrap_err();
            assert!(
                e.contains("not rebooting") && e.contains("img@sha256:new"),
                "{e}"
            );
        }
    }

    /// #419: a call the peer never answers ends, as unreachable.
    #[tokio::test]
    async fn a_peer_call_that_never_returns_times_out() {
        let call = std::future::pending::<zlink::Result<Result<(), PeerError>>>();
        let t0 = std::time::Instant::now();
        let e = bounded("fetch", Duration::from_millis(50), call)
            .await
            .unwrap_err();
        assert!(e.contains("timed out"), "{e}");
        assert!(t0.elapsed() < Duration::from_secs(5));
    }
}
