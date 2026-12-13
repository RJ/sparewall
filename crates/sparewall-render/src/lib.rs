//! Renderers: pure functions from a document (and a node name) to the files
//! each daemon reads. Nothing here touches the system; `sparewall-core`
//! installs the files and reloads daemons.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use sparewall_config::Document;
use sparewall_config::identity::Identity;

pub mod chrony;
pub mod conntrackd;
mod ini;
pub mod kea;
pub mod keepalived;
pub mod logging;
pub mod metrics;
pub mod networkd;
pub mod nft;
pub mod rosenpass;
pub mod ssh;
pub mod sysctl;
pub mod unbound;
pub mod web;

/// Where secrets and node keys are made available to daemons at runtime.
/// Where networkd reads WireGuard private keys: its own runtime directory,
/// whose SELinux label lets it read them (it cannot read /var/lib).
pub const KEY_DIR: &str = "/run/systemd/network";
/// networkd's copy of the sync tunnel key.
pub const SYNC_KEY_RUNTIME: &str = "/run/systemd/network/sparewall-sync.key";
/// The sync tunnel's preshared key, as networkd reads it (#497): the key
/// Rosenpass last exchanged, or all zeros (WireGuard's "none") until the
/// first exchange. The coordinator keeps it, and the tunnel's live key,
/// in step.
pub const SYNC_PSK_RUNTIME: &str = "/run/systemd/network/sparewall-sync.psk";
/// WireGuard's "no preshared key".
pub const ZERO_KEY: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
/// The file (in [`KEY_DIR`]) networkd reads a remote-access instance's
/// server key from. The renderer and the coordinator, which installs it,
/// must agree on it.
pub fn vpn_key_file(instance: &str) -> String {
    format!("sparewall-vpn-{instance}.key")
}

/// The file (in [`KEY_DIR`]) networkd reads a remote-access peer's
/// preshared key from.
pub fn vpn_psk_file(instance: &str, peer: &str) -> String {
    format!("sparewall-vpn-{instance}-{peer}.psk")
}

/// The files (in [`KEY_DIR`]) networkd reads a VPN client's private and
/// preshared keys from (#149).
pub fn vpn_client_key_file(client: &str) -> String {
    format!("sparewall-vpnc-{client}.key")
}

pub fn vpn_client_psk_file(client: &str) -> String {
    format!("sparewall-vpnc-{client}.psk")
}

/// Where the coordinator puts secrets for daemons other than networkd
/// (rsyslog's client certificate), root's alone, in tmpfs.
pub const SECRETS_DIR: &str = "/run/sparewall/secrets";

/// The sync tunnel's private key (node secret); the master copy.
pub const SYNC_KEY_FILE: &str = "/var/lib/sparewall/keys/sync.key";

/// Subsystems of a rendering, used to decide what to reload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Subsystem {
    Networkd,
    Nft,
    Sysctl,
    Keepalived,
    Conntrackd,
    Dhcp,
    Dns,
    Ntp,
    Logging,
    Ssh,
    Https,
    Web,
    Metrics,
    Rosenpass,
}

impl Subsystem {
    /// The directory (relative to a generation's `rendered/`) holding this
    /// subsystem's files.
    pub fn dir(self) -> &'static str {
        match self {
            Subsystem::Networkd => "network",
            Subsystem::Nft => "nftables",
            Subsystem::Sysctl => "sysctl",
            Subsystem::Keepalived => "keepalived",
            Subsystem::Conntrackd => "conntrackd",
            Subsystem::Dhcp => "dhcp",
            Subsystem::Dns => "dns",
            Subsystem::Ntp => "ntp",
            Subsystem::Logging => "logging",
            Subsystem::Ssh => "ssh",
            Subsystem::Https => "https",
            Subsystem::Web => "web",
            Subsystem::Metrics => "metrics",
            Subsystem::Rosenpass => "rosenpass",
        }
    }

    pub fn all() -> &'static [Subsystem] {
        &[
            Subsystem::Networkd,
            Subsystem::Nft,
            Subsystem::Sysctl,
            Subsystem::Keepalived,
            Subsystem::Conntrackd,
            Subsystem::Dhcp,
            Subsystem::Dns,
            Subsystem::Ntp,
            Subsystem::Logging,
            Subsystem::Ssh,
            Subsystem::Https,
            Subsystem::Web,
            Subsystem::Metrics,
            Subsystem::Rosenpass,
        ]
    }
}

/// Everything rendered for one node and one generation.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rendered {
    /// Relative path (`network/10-sparewall-uplink.link`) to content.
    pub files: BTreeMap<String, String>,
    /// Facts the apply step needs that are not files.
    pub meta: Meta,
}

/// A service a provider runs, and how the coordinator manages it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Service {
    /// Provider name, e.g. `kea`.
    pub provider: String,
    /// The systemd unit (a Quadlet container or a host service).
    pub unit: String,
    /// The files this service reads.
    pub subsystem: Subsystem,
    /// Whether a config change can be applied with a reload rather than a
    /// restart.
    pub reload: bool,
    /// A digest of settings a reload doesn't apply, for a service that
    /// otherwise reloads: when it changes, the service is restarted.
    /// Unbound sets up its outgoing TLS (`dns.tls_forwarders`' trust)
    /// only when it starts (#356).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart_key: Option<String>,
    /// A management service, which carries no traffic: down, it degrades
    /// health but never fails it, so it cannot cause a failover.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub management: bool,
    /// How to dry-run the rendered files with the daemon's own checker.
    pub check: Option<CheckSpec>,
}

/// A config test: run `command` with the subsystem's files available at
/// `mount`, either inside the provider's container image (`container`, the
/// Quadlet that names the image) or on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSpec {
    pub container: Option<String>,
    pub mount: String,
    pub command: Vec<String>,
    /// Files to check in place of the rendered ones, where the checker
    /// would reject something only true at runtime (e.g. a VLAN interface
    /// that does not exist until the change is applied).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub overrides: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Meta {
    /// nft sets filled by networkd, which a reload must not delete.
    pub preserved_sets: Vec<String>,
    /// For each preserved set, the link whose reconfigure refills it.
    pub set_links: BTreeMap<String, String>,
    /// Interfaces that carry traffic: if one is down or missing the node
    /// is not ready (health failed, so VRRP moves the gateway addresses).
    pub required_links: Vec<String>,
    /// Interfaces that carry only replication: the sync network, and a
    /// port carrying nothing else. Losing one degrades health (the pair
    /// stops replicating) but never fails it, so it cannot move the
    /// gateway addresses.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replication_links: Vec<String>,
    /// Interfaces that carry gateway addresses.
    pub vip_links: Vec<String>,
    /// Bonds, by name, with the number of members configured: one with
    /// fewer members up has lost its redundancy (health degraded).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bonds: BTreeMap<String, usize>,
    /// Services this generation runs, by role (`dhcp`, `dns`, `ntp`).
    pub services: BTreeMap<String, Service>,
    /// Static SSH addresses, excluding loopback. None means all addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_addresses: Option<Vec<IpAddr>>,
    /// Static HTTPS addresses, excluding loopback. None means all addresses.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https_addresses: Option<Vec<IpAddr>>,
    /// Bootstrap mode (generation 0).
    pub bootstrap: bool,
    /// The node's time zone (#331), an IANA name; None is UTC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

impl Rendered {
    fn add(&mut self, sub: Subsystem, name: impl AsRef<str>, content: String) {
        self.files
            .insert(format!("{}/{}", sub.dir(), name.as_ref()), content);
    }

    /// Files belonging to one subsystem, by file name.
    pub fn subsystem(&self, sub: Subsystem) -> BTreeMap<&str, &str> {
        let prefix = format!("{}/", sub.dir());
        self.files
            .iter()
            .filter_map(|(k, v)| k.strip_prefix(&prefix).map(|n| (n, v.as_str())))
            .collect()
    }

    /// Subsystems whose files or coordinator listener bindings differ.
    pub fn changed(&self, other: &Rendered) -> Vec<Subsystem> {
        Subsystem::all()
            .iter()
            .copied()
            .filter(|s| match s {
                Subsystem::Https => self.meta.https_addresses != other.meta.https_addresses,
                _ => self.subsystem(*s) != other.subsystem(*s),
            })
            .collect()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("node {0:?} is not in cluster.nodes")]
    UnknownNode(String),
    #[error("{0}")]
    Invalid(String),
}

/// Render a validated document for one node.
pub fn render(doc: &Document, node: &str) -> Result<Rendered, Error> {
    if !doc.cluster.nodes.iter().any(|n| n == node) {
        return Err(Error::UnknownNode(node.to_string()));
    }
    let mut out = Rendered::default();
    networkd::render(doc, node, &mut out)?;
    nft::render(doc, node, &mut out)?;
    sysctl::render(doc, node, &mut out);
    kea::render(doc, node, &mut out)?;
    unbound::render(doc, node, &mut out)?;
    chrony::render(doc, node, &mut out);
    keepalived::render(doc, node, &mut out);
    conntrackd::render(doc, node, &mut out);
    logging::render(doc, &mut out);
    let listen = &doc.management.listen;
    let addresses = |service: &str, networks: Option<&[String]>| {
        let Some(networks) = networks else {
            return Ok(None);
        };
        let addresses = doc.management_addresses(node, networks);
        if addresses.is_empty() || addresses.iter().any(IpAddr::is_unspecified) {
            return Err(Error::Invalid(format!(
                "management.listen.{service}: expected static addresses for {node}"
            )));
        }
        Ok(Some(addresses))
    };
    out.meta.ssh_addresses = addresses("ssh", listen.ssh.as_deref())?;
    out.meta.https_addresses = addresses("https", listen.https.as_deref())?;
    ssh::render(doc, &mut out);
    web::render(doc, &mut out);
    metrics::render(doc, node, &mut out);
    rosenpass::render(doc, node, &mut out);
    out.meta.timezone = doc.timezone.clone();
    Ok(out)
}

/// Render the built-in bootstrap configuration from the node identity: only
/// the management port up, SSH on it, all forwarding dropped.
pub fn render_bootstrap(id: &Identity) -> Rendered {
    let mut out = Rendered::default();
    networkd::render_bootstrap(id, &mut out);
    nft::render_bootstrap(id, &mut out);
    sysctl::render_bootstrap(&mut out);
    chrony::render_bootstrap(&mut out);
    ssh::render_bootstrap(&mut out);
    out.meta.bootstrap = true;
    out
}

pub(crate) const HEADER: &str =
    "# Generated by sparewalld. Do not edit: change the configuration document instead.\n";
