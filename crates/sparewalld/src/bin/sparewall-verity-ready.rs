//! The body of `sparewall-verity-ready.service` (#526): make an ext4
//! node ready for verified boot (#327), at every boot, in place.
//!
//! An image that requires fs-verity (`[composefs] enabled = verity`)
//! boots only if every ostree content object has it; one without it
//! stops the boot in the initramfs, with no rollback (#328). So, on a
//! root filesystem that can hold fs-verity:
//!
//! 1. fs-verity (SHA-256, 4 KiB blocks) is turned on for every content
//!    object that lacks it, with `fsverity enable`. ostree has no
//!    command for this.
//! 2. `ex-integrity.fsverity` is set in the repository's config, so
//!    ostree turns it on for every object it writes from then on.
//!
//! Most objects are done without locks: one under objects/ is already
//! complete, and bootc takes the sysroot's lock even for `bootc status`,
//! so holding it through minutes of work would stall the coordinator.
//! The last pass (what arrived or failed meanwhile) and the config are
//! done holding the sysroot's and the repository's locks, as bootc and
//! ostree take them, so no upgrade writes an object without fs-verity
//! in between. `/sysroot` is read-only; the unit gives this a mount
//! namespace of its own, where it is remounted read-write.
//!
//! XFS has no fs-verity, and ext4 made without the `verity` feature
//! can't have it: those are only reported, and nothing is changed. What
//! it found goes to [`verity_status::PATH`], for the coordinator's
//! `verified-boot` check. Failing to finish isn't a failure of the unit:
//! it says why there, and tries again at the next boot. A node already
//! ready is only scanned (a stat of each object) and nothing is written
//! to the repository.

use std::fs::File;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::time::{Duration, Instant};

use rustix::fs::{AtFlags, FileType, FlockOperation, StatxAttributes, StatxFlags};
use rustix::io::Errno;

#[path = "../verity_status.rs"]
mod verity_status;
use verity_status::{State, Status};

const SYSROOT: &str = "/sysroot";
const REPO: &str = "/sysroot/ostree/repo";
/// bootc and `ostree admin` hold this for a whole upgrade.
const SYSROOT_LOCK: &str = "/sysroot/ostree/lock";
/// ostree's writers hold this one shared, for each transaction.
const REPO_LOCK: &str = "/sysroot/ostree/repo/.lock";
/// How long to wait for an upgrade to let go of the locks.
const LOCK_WAIT: Duration = Duration::from_secs(30 * 60);

const EXT4_SUPER_MAGIC: i64 = 0xEF53;

/// The repository's content objects (`objects/xx/….file`): regular
/// files, by path, and whether each has fs-verity.
fn scan(repo: &Path) -> std::io::Result<Vec<(PathBuf, bool)>> {
    let mut out = Vec::new();
    for d in std::fs::read_dir(repo.join("objects"))? {
        let d = d?;
        if !d.file_type()?.is_dir() {
            continue;
        }
        // A prune may remove what was just listed: gone isn't an error.
        let files = match std::fs::read_dir(d.path()) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            r => r?,
        };
        for f in files {
            let p = f?.path();
            if p.extension().is_none_or(|e| e != "file") {
                continue;
            }
            let st = match rustix::fs::statx(
                rustix::fs::CWD,
                &p,
                AtFlags::SYMLINK_NOFOLLOW,
                StatxFlags::TYPE,
            ) {
                Err(Errno::NOENT) => continue,
                r => r?,
            };
            // A symbolic link's object is the link itself.
            if FileType::from_raw_mode(st.stx_mode.into()) != FileType::RegularFile {
                continue;
            }
            let verity = st.stx_attributes.contains(StatxAttributes::VERITY);
            out.push((p, verity));
        }
    }
    Ok(out)
}

/// Whether the config asks for fs-verity: `fsverity` under
/// `[ex-integrity]` true (or `yes` or `1`, as ostree also reads it).
/// GLib merges groups of the same name and the last value of a key
/// wins, so this reads them all and keeps the last.
fn config_asks(config: &str) -> bool {
    let mut section = "";
    let mut asks = false;
    for l in config.lines().map(str::trim) {
        if let Some(s) = l.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim();
        } else if section == "ex-integrity"
            && let Some((k, v)) = l.split_once('=')
            && k.trim() == "fsverity"
        {
            asks = matches!(v.trim(), "true" | "yes" | "1");
        }
    }
    asks
}

/// Why `fsverity enable` failed on one object.
enum Refused {
    /// The filesystem can't hold fs-verity.
    Unsupported,
    Other(String),
}

fn enable(path: &Path) -> Result<(), Refused> {
    let out = Command::new("fsverity")
        .args(["enable", "--hash-alg=sha256", "--block-size=4096"])
        .arg(path)
        .output()
        .map_err(|e| Refused::Other(format!("fsverity: {e}")))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr);
    let err = err.trim();
    // EOPNOTSUPP from ext4 made without the feature; ENOTTY from a
    // filesystem with no fs-verity at all.
    if err.contains("Operation not supported") || err.contains("Inappropriate ioctl") {
        Err(Refused::Unsupported)
    } else if err.contains("File exists") {
        // Turned on since the scan.
        Ok(())
    } else {
        Err(Refused::Other(err.to_string()))
    }
}

/// An exclusive lock on `path`, as ostree's are taken (fcntl record
/// locks conflict with its open file description ones), waited for until
/// `until`. The lock lasts as long as the file stays open.
fn lock(path: &str, until: Instant) -> Result<File, String> {
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|e| format!("cannot open {path}: {e}"))?;
    let mut said = false;
    loop {
        match rustix::fs::fcntl_lock(&f, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(f),
            Err(Errno::AGAIN | Errno::ACCESS) if Instant::now() < until => {
                if !said {
                    println!("waiting for {path}: an upgrade is writing to the repository");
                    said = true;
                }
                std::thread::sleep(Duration::from_secs(5));
            }
            Err(Errno::AGAIN | Errno::ACCESS) => {
                return Err(format!(
                    "{path} stayed locked for {} minutes: an upgrade was writing to the repository",
                    LOCK_WAIT.as_secs() / 60
                ));
            }
            Err(e) => return Err(format!("cannot lock {path}: {e}")),
        }
    }
}

fn run_ok(cmd: &mut Command) -> Result<(), String> {
    let out = cmd.output().map_err(|e| format!("{cmd:?}: {e}"))?;
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "{cmd:?}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// The filesystem's name, for a message.
fn fs_name(magic: i64) -> String {
    match magic {
        EXT4_SUPER_MAGIC => "ext4".into(),
        0x5846_5342 => "xfs".into(),
        0x9123_683E => "btrfs".into(),
        m => format!("filesystem type {m:#x}"),
    }
}

struct Run {
    filesystem: String,
    enabled: u64,
}

impl Run {
    fn status(&self, state: State, reason: impl Into<String>) -> Status {
        // Counted again, as it is now; an unreadable repository counts
        // nothing.
        let objects = scan(Path::new(REPO)).unwrap_or_default();
        Status {
            state,
            filesystem: self.filesystem.clone(),
            objects: objects.len() as u64,
            verity: objects.iter().filter(|(_, v)| *v).count() as u64,
            enabled: self.enabled,
            reason: reason.into(),
            at: now(),
        }
    }
}

/// Turns fs-verity on for each object in `objects` that lacks it,
/// counting them in `run` and noting failures in `failed`. `Err` once
/// the first object shows the filesystem can't hold it at all (`had`:
/// some object already has it, so it can).
fn enable_all(
    run: &mut Run,
    objects: &[(PathBuf, bool)],
    had: bool,
    failed: &mut Vec<String>,
) -> Result<(), Status> {
    for (p, _) in objects.iter().filter(|(_, v)| !v) {
        match enable(p) {
            Ok(()) => run.enabled += 1,
            // The filesystem was made without the feature; the first
            // object says so for all of them.
            Err(Refused::Unsupported) if run.enabled == 0 && !had => {
                return Err(run.status(
                    State::Unsupported,
                    "the root filesystem is ext4 made without the verity feature",
                ));
            }
            Err(e) => {
                let e = match e {
                    Refused::Unsupported => "fs-verity not supported".into(),
                    Refused::Other(e) => e,
                };
                failed.push(format!("{}: {e}", p.display()));
            }
        }
    }
    Ok(())
}

fn ready() -> Status {
    let mut run = Run {
        filesystem: String::new(),
        enabled: 0,
    };
    let magic = match rustix::fs::statfs(REPO) {
        Ok(s) => s.f_type,
        Err(e) => return run.status(State::Incomplete, format!("cannot stat {REPO}: {e}")),
    };
    run.filesystem = fs_name(magic);
    if magic != EXT4_SUPER_MAGIC {
        return run.status(
            State::Unsupported,
            format!(
                "the root filesystem is {}, which has no fs-verity",
                run.filesystem
            ),
        );
    }
    let config = std::fs::read_to_string(Path::new(REPO).join("config")).unwrap_or_default();
    let asks = config_asks(&config);
    let objects = match scan(Path::new(REPO)) {
        Ok(o) => o,
        Err(e) => return run.status(State::Incomplete, format!("cannot read {REPO}: {e}")),
    };
    if asks && objects.iter().all(|(_, v)| *v) {
        return run.status(State::Ready, "");
    }

    if let Err(e) = run_ok(Command::new("mount").args(["-o", "remount,bind,rw", SYSROOT])) {
        return run.status(State::Incomplete, e);
    }
    let started = Instant::now();
    let mut had = objects.iter().any(|(_, v)| *v);
    // Most of the work, without the locks: bootc takes the sysroot's for
    // `bootc status` too, and a first pass over a whole repository takes
    // minutes. An object is complete once it's under objects/ (ostree
    // writes it elsewhere and links it in), so turning fs-verity on needs
    // no lock; one pruned meanwhile just fails here. What fails is tried
    // again below.
    let mut ignored = Vec::new();
    if let Err(s) = enable_all(&mut run, &objects, had, &mut ignored) {
        return s;
    }
    had |= run.enabled > 0;
    // bootc's order: the sysroot, then the repository. Held until the
    // config asks for fs-verity, so no upgrade writes an object between
    // the last one turned on here and ostree's own from then on. Only
    // what arrived or failed since is left, so they're held briefly.
    let until = Instant::now() + LOCK_WAIT;
    let _sysroot = match lock(SYSROOT_LOCK, until) {
        Ok(l) => l,
        Err(e) => return run.status(State::Incomplete, e),
    };
    let _repo = match lock(REPO_LOCK, until) {
        Ok(l) => l,
        Err(e) => return run.status(State::Incomplete, e),
    };
    // Again, under the locks: an upgrade may have written since.
    let objects = match scan(Path::new(REPO)) {
        Ok(o) => o,
        Err(e) => return run.status(State::Incomplete, format!("cannot read {REPO}: {e}")),
    };
    let mut failed = Vec::new();
    if let Err(s) = enable_all(&mut run, &objects, had, &mut failed) {
        return s;
    }
    let failures = failed.len();
    if run.enabled > 0 {
        println!(
            "turned on fs-verity for {} objects in {:.1} s",
            run.enabled,
            started.elapsed().as_secs_f64()
        );
    }
    // Only once the filesystem has shown it takes fs-verity: ostree
    // fails every write on one that doesn't, once this is set. Written
    // here, under the locks, not with `ostree config set`, which might
    // wait for the repository's lock itself. Set even when some objects
    // failed: new ones then arrive with fs-verity (at the cost of their
    // Merkle trees' space), and the result below stays Incomplete.
    if !asks
        && (had || run.enabled > 0)
        && let Err(e) = ask_for_verity(Path::new(REPO))
    {
        return run.status(
            State::Incomplete,
            format!("cannot set ex-integrity.fsverity in {REPO}/config: {e}"),
        );
    }
    if failures > 0 {
        return run.status(
            State::Incomplete,
            format!(
                "cannot turn on fs-verity for {failures} objects: {}{}",
                failed[..failures.min(3)].join("; "),
                if failures > 3 { "; …" } else { "" }
            ),
        );
    }
    let s = run.status(State::Ready, "");
    if s.verity < s.objects {
        return Status {
            state: State::Incomplete,
            reason: format!(
                "{} objects lack fs-verity after this run; the next boot tries again",
                s.objects - s.verity
            ),
            ..s
        };
    }
    s
}

/// `config` with `fsverity=true` under `[ex-integrity]`, everything
/// else as it was. Every `fsverity` key in every `[ex-integrity]` group
/// goes (GLib merges same-named groups, last value winning), and the one
/// `fsverity=true` heads the first such group.
fn with_verity(config: &str) -> String {
    let mut out = String::new();
    let mut section = String::new();
    let mut done = false;
    for l in config.lines() {
        let t = l.trim();
        if let Some(s) = t.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            section = s.trim().to_owned();
            out.push_str(l);
            out.push('\n');
            if section == "ex-integrity" && !done {
                out.push_str("fsverity=true\n");
                done = true;
            }
            continue;
        }
        if section == "ex-integrity"
            && t.split_once('=')
                .is_some_and(|(k, _)| k.trim() == "fsverity")
        {
            continue;
        }
        out.push_str(l);
        out.push('\n');
    }
    if !done {
        if !out.is_empty() && !out.ends_with("\n\n") {
            out.push('\n');
        }
        out.push_str("[ex-integrity]\nfsverity=true\n");
    }
    out
}

/// Set `ex-integrity.fsverity`, replacing the config atomically.
fn ask_for_verity(repo: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = repo.join("config");
    let old = std::fs::read_to_string(&path)?;
    let mode = std::fs::metadata(&path)?.permissions().mode() & 0o7777;
    let tmp = repo.join(".config.sparewall-tmp");
    // A leftover from a run that died keeps its own mode, and the umask
    // trims a new one's: set the mode outright.
    match std::fs::remove_file(&tmp) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)?;
    f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    f.write_all(with_verity(&old).as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, &path)?;
    File::open(repo)?.sync_all()
}

fn write(s: &Status) -> std::io::Result<()> {
    let path = Path::new(verity_status::PATH);
    let tmp = path.with_extension("json.tmp");
    let mut f = File::create(&tmp)?;
    f.write_all(serde_json::to_string(s)?.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, path)
}

fn main() -> ExitCode {
    let s = ready();
    match s.state {
        State::Ready => println!(
            "ready for verified boot: {}, fs-verity on all {} objects",
            s.filesystem, s.objects
        ),
        State::Unsupported => println!("not ready for verified boot: {}", s.reason),
        State::Incomplete => println!(
            "not ready for verified boot yet ({} of {} objects have fs-verity): {}",
            s.verity, s.objects, s.reason
        ),
    }
    if let Err(e) = write(&s) {
        eprintln!("cannot write {}: {e}", verity_status::PATH);
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_config_as_ostree_does() {
        assert!(config_asks(
            "[core]\nrepo_version=1\nmode=bare\n\n[ex-integrity]\nfsverity=true\n"
        ));
        assert!(config_asks(
            "[ex-integrity]\ncomposefs=true\n fsverity = yes \n"
        ));
        assert!(!config_asks("[core]\nmode=bare\n"));
        assert!(!config_asks("[ex-integrity]\nfsverity=false\n"));
        // The key in another section isn't it.
        assert!(!config_asks("[core]\nfsverity=true\n[ex-integrity]\n"));
        // Same-named groups merge; the last value wins.
        assert!(!config_asks(
            "[ex-integrity]\nfsverity=true\n[core]\nmode=bare\n[ex-integrity]\nfsverity=false\n"
        ));
        assert!(config_asks(
            "[ex-integrity]\nfsverity=false\n[ex-integrity]\nfsverity=1\n"
        ));
    }

    #[test]
    fn clears_every_group_of_the_same_name() {
        let c = "[ex-integrity]\ncomposefs=true\n\n[core]\nmode=bare\n\n[ex-integrity]\nfsverity=false\nother=x\n";
        let w = with_verity(c);
        assert!(config_asks(&w), "{w}");
        assert_eq!(w.matches("fsverity").count(), 1, "{w}");
        assert!(
            w.starts_with("[ex-integrity]\nfsverity=true\ncomposefs=true\n"),
            "{w}"
        );
        assert!(w.contains("[core]\nmode=bare\n"), "{w}");
        assert!(w.ends_with("[ex-integrity]\nother=x\n"), "{w}");
    }

    #[test]
    fn adds_the_key_and_keeps_the_rest() {
        let c = "[core]\nrepo_version=1\nmode=bare\n";
        let w = with_verity(c);
        assert_eq!(
            w,
            "[core]\nrepo_version=1\nmode=bare\n\n[ex-integrity]\nfsverity=true\n"
        );
        assert!(config_asks(&w));
        let c = "[core]\nmode=bare\n\n[ex-integrity]\ncomposefs=true\nfsverity=false\n\n[remote \"x\"]\nurl=y\n";
        let w = with_verity(c);
        assert!(config_asks(&w), "{w}");
        assert!(w.contains("composefs=true\n"), "{w}");
        assert!(!w.contains("fsverity=false"), "{w}");
        assert!(w.contains("[remote \"x\"]\nurl=y\n"), "{w}");
        assert_eq!(w.matches("fsverity").count(), 1, "{w}");
    }

    #[test]
    fn writes_the_config_in_place() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join("config"), "[core]\nmode=bare\n").unwrap();
        ask_for_verity(d.path()).unwrap();
        let c = std::fs::read_to_string(d.path().join("config")).unwrap();
        assert!(config_asks(&c), "{c}");
        assert!(c.starts_with("[core]\nmode=bare\n"), "{c}");
        assert!(!d.path().join(".config.sparewall-tmp").exists());
    }

    #[test]
    fn keeps_the_mode_past_a_leftover() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let config = d.path().join("config");
        std::fs::write(&config, "[core]\nmode=bare\n").unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o664)).unwrap();
        let left = d.path().join(".config.sparewall-tmp");
        std::fs::write(&left, "junk").unwrap();
        std::fs::set_permissions(&left, std::fs::Permissions::from_mode(0o600)).unwrap();
        ask_for_verity(d.path()).unwrap();
        let mode = std::fs::metadata(&config).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o664);
        assert!(config_asks(&std::fs::read_to_string(&config).unwrap()));
    }

    #[test]
    fn scans_content_objects_only() {
        let d = tempfile::tempdir().unwrap();
        let o = d.path().join("objects/ab");
        std::fs::create_dir_all(&o).unwrap();
        std::fs::write(o.join("cd.file"), "x").unwrap();
        std::fs::write(o.join("ef.dirtree"), "x").unwrap();
        std::os::unix::fs::symlink("cd.file", o.join("01.file")).unwrap();
        std::fs::write(d.path().join("objects/stray"), "x").unwrap();
        let found = scan(d.path()).unwrap();
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].0.ends_with("ab/cd.file"));
        // tmpfs has no fs-verity.
        assert!(!found[0].1);
    }

    #[test]
    fn names_filesystems() {
        assert_eq!(fs_name(0xEF53), "ext4");
        assert_eq!(fs_name(0x5846_5342), "xfs");
    }
}
