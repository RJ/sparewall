//! Health levels and checks (design: "Health endpoints").

use serde::{Deserialize, Serialize};

/// `ok` and `degraded` mean the node can carry traffic; only `failed`
/// lowers VRRP priority.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Degraded,
    Failed,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Ok => "ok",
            Level::Degraded => "degraded",
            Level::Failed => "failed",
        }
    }

    /// The HTTP status for `/readyz`.
    pub fn http_status(self) -> u16 {
        match self {
            Level::Ok | Level::Degraded => 200,
            Level::Failed => 503,
        }
    }
}

/// Checks whose `degraded` doesn't make a node unfit to hold the gateway
/// addresses, or to be upgraded (#452): an outside service's answer
/// (blocklists, DNS filters, certificates, dynamic DNS, backups, the NTS
/// probe), the host's crypto policy (#499: the peer's is likely the
/// same), a device set filled by its own device, a management-only unit
/// (`services` is degraded only for those; a data-plane one fails), a
/// condition only an upgrade clears (SELinux) or only a rebuild does
/// (`verified-boot`: a disk that can't hold fs-verity), or the peer's
/// fault seen from here (`reach`: the peer doesn't answer). `dns-tls` gates: a node
/// whose resolver can't answer is no target. Every other check, and any
/// new one, gates.
pub const ADVISORY: &[&str] = &[
    "backup",
    "blocklists",
    "crypto-policy",
    "ddns",
    "devices",
    "dns-filters",
    "log-forwarding",
    "ntp-nts",
    "reach",
    "schedules",
    "seed",
    "selinux",
    "services",
    "shaping",
    "tls",
    "upgrade",
    "verified-boot",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Check {
    pub name: String,
    pub level: Level,
    pub message: String,
}

impl Check {
    pub fn new(name: &str, level: Level, message: impl Into<String>) -> Self {
        Check {
            name: name.to_string(),
            level,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    pub level: Level,
    pub checks: Vec<Check>,
}

impl Health {
    /// The level the gates go by (#452): failover's default and the
    /// scheduled upgrade's. A degraded check that says nothing about
    /// holding the gateway addresses or being upgraded ([`ADVISORY`]) is
    /// left out; a failed one never is.
    pub fn gate_level(&self) -> Level {
        self.checks
            .iter()
            .map(|c| match c.level {
                Level::Degraded if ADVISORY.contains(&c.name.as_str()) => Level::Ok,
                l => l,
            })
            .max()
            .unwrap_or(Level::Ok)
    }

    pub fn from_checks(checks: Vec<Check>) -> Self {
        let level = checks.iter().map(|c| c.level).max().unwrap_or(Level::Ok);
        Health { level, checks }
    }

    pub fn check(&self, name: &str) -> Option<&Check> {
        self.checks.iter().find(|c| c.name == name)
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;

    /// #452: the gates' level leaves out degraded advisory checks only.
    #[test]
    fn the_gate_level_leaves_out_advisory_degradations() {
        let h = |checks: Vec<Check>| Health::from_checks(checks).gate_level();
        let c = |n: &str, l| Check::new(n, l, "");
        assert_eq!(h(vec![]), Level::Ok);
        assert_eq!(
            h(vec![
                c("blocklists", Level::Degraded),
                c("selinux", Level::Degraded)
            ]),
            Level::Ok
        );
        assert_eq!(h(vec![c("links", Level::Degraded)]), Level::Degraded);
        assert_eq!(
            h(vec![c("tls", Level::Failed)]),
            Level::Failed,
            "failed always gates"
        );
        assert_eq!(
            h(vec![c("something-new", Level::Degraded)]),
            Level::Degraded
        );
    }
}
