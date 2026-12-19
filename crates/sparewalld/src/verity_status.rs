//! What `sparewall-verity-ready` found (#526), in the file the
//! coordinator reads for the `verified-boot` health check. The two share
//! this file.

use serde::{Deserialize, Serialize};

/// Where the readiness step writes its result.
pub const PATH: &str = "/var/lib/sparewall/verity.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    /// The repository asks ostree for fs-verity on what it writes, and
    /// every content object has it.
    Ready,
    /// The root filesystem can't hold fs-verity: XFS, or ext4 made
    /// without the `verity` feature. Only a rebuild changes that.
    Unsupported,
    /// The step couldn't finish; it tries again at the next boot.
    Incomplete,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub state: State,
    /// The root filesystem's type, as statfs names it.
    pub filesystem: String,
    /// Content objects in the repository, and how many have fs-verity.
    pub objects: u64,
    pub verity: u64,
    /// fs-verity turned on by this run.
    pub enabled: u64,
    /// Why it isn't ready; empty when it is.
    #[serde(default)]
    pub reason: String,
    /// When it ran (seconds since the epoch).
    pub at: i64,
}
