//! What ipv6ddns does as root at start, and how it stops being root.
//!
//! ipv6ddns starts as root, reads its configuration and every secret it names, and takes ownership
//! of its state folder. Then, on Linux, it gives up root for good before opening a socket or
//! reading a byte from the network: it becomes the user it runs as (65532 unless `--user` says
//! otherwise), with only the capabilities its configuration needs, none it could regain, and no way
//! to gain more by running a program. Everything a client, router or server sends is handled by
//! that user alone.
//!
//! This is the same wherever it runs on Linux: a container, a package's service, the Home Assistant
//! app, or the binary started by hand. Other systems have no capabilities to keep, and their
//! discovery needs root to open raw network devices, so there it stays as it was started.

use std::path::{Path, PathBuf};

use config::Config;

/// The user ipv6ddns runs as without `--user`: the one single-program images use, like distroless's
/// nonroot, which no system gives a login.
pub const DEFAULT_USER: &str = "65532:65532";

/// Who ipv6ddns becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunAs {
    pub uid: u32,
    pub gid: u32,
    /// The user's name, when given by name: its groups are kept too.
    pub name: Option<String>,
    /// As given to `--user`, for messages.
    pub written: String,
}

impl RunAs {
    /// From `--user`: a user name, whose uid and group come from the system's users, or a uid, with
    /// a gid after a colon or the same number without one. Never root or its group: that would give
    /// nothing up.
    pub fn parse(written: &str) -> Result<Self, String> {
        let (user, group) = match written.split_once(':') {
            Some((user, group)) => (user, Some(group)),
            None => (written, None),
        };
        let (uid, named_gid, name) = match user.parse::<u32>() {
            Ok(uid) => (uid, None, None),
            Err(_) => {
                let (uid, gid) = lookup(user)?;
                (uid, Some(gid), Some(user.to_string()))
            }
        };
        let gid = match group {
            Some(group) => group.parse::<u32>().map_err(|_| {
                format!("--user {written}: the group after the colon must be a number, such as 65532:65532")
            })?,
            None => named_gid.unwrap_or(uid),
        };
        if uid == 0 || gid == 0 {
            return Err(format!(
                "--user {written}: that is root or root's group, which ipv6ddns drops at start: give it a user of its own, such as {DEFAULT_USER}"
            ));
        }
        Ok(Self {
            uid,
            gid,
            name,
            written: written.to_string(),
        })
    }
}

/// The uid and gid of a system user, by name.
#[cfg(unix)]
fn lookup(name: &str) -> Result<(u32, u32), String> {
    match nix::unistd::User::from_name(name) {
        Ok(Some(user)) => Ok((user.uid.as_raw(), user.gid.as_raw())),
        Ok(None) => Err(format!(
            "--user {name}: no such user on this system: create it, or give a uid and gid, such as {DEFAULT_USER}"
        )),
        Err(error) => Err(format!(
            "--user {name}: can't read the system's users: {error}"
        )),
    }
}

#[cfg(not(unix))]
fn lookup(name: &str) -> Result<(u32, u32), String> {
    Err(format!("--user {name}: no such user on this system"))
}

/// Name patterns of the files ipv6ddns kept beside the configuration before 0.35, where `state` is
/// now.
const BEFORE: &[(&str, &str)] = &[
    ("push-", ".json"),
    ("names-", ".json"),
    ("challenges-", ".json"),
];

/// And the exact names of those files that aren't patterns: another file that merely starts the
/// same way, such as blocklists.txt, belongs to the user.
const BEFORE_NAMED: &[&str] = &[
    "homeassistant.state",
    "homeassistant.state.lock",
    "blocklists",
];

/// Prepares the state folder. When `state_dir` isn't set and the folder doesn't exist yet, it moves
/// in what ipv6ddns before 0.35 kept beside the configuration. It creates the folder, readable by
/// its owner only, and returns what it did, for the log.
pub fn prepare_state(config: &Config, folder: &Path) -> Result<Vec<String>, String> {
    let state = &config.state_dir;
    let mut done = Vec::new();
    let mut moving: Vec<PathBuf> = Vec::new();
    if !config.state_dir_written && !state.exists() {
        if let Ok(entries) = std::fs::read_dir(folder) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if BEFORE_NAMED.contains(&name.as_str())
                    || BEFORE.iter().any(|(start, end)| {
                        name.starts_with(start)
                            && name.ends_with(end)
                            && name.len() > start.len() + end.len()
                    })
                {
                    moving.push(entry.path());
                }
            }
        }
        // The certificates ipv6ddns obtained over ACME, and the files kept beside each: in their
        // own folders under tls, or where their certificate and key say, relative to the state
        // folder.
        for files in config.certificates.values() {
            if files.acme.is_none() {
                continue;
            }
            let beside = |end: &str| {
                let mut file = files.certificate.as_os_str().to_owned();
                file.push(end);
                PathBuf::from(file)
            };
            let account = files
                .certificate
                .parent()
                .map(|parent| parent.join(config::ACME_ACCOUNT_KEY));
            for file in [
                Some(files.certificate.clone()),
                Some(files.key.clone()),
                Some(beside(".directory")),
                Some(beside(".challenges")),
                account,
            ]
            .into_iter()
            .flatten()
            {
                if let Ok(inside) = file.strip_prefix(state) {
                    let before = folder.join(inside);
                    if before.is_file() && !moving.contains(&before) {
                        moving.push(before);
                    }
                }
            }
        }
        moving.sort();
    }
    make_folder(state)?;
    for from in moving {
        // Its place beside the configuration maps to the same place in the state folder.
        let Ok(inside) = from.strip_prefix(folder) else {
            continue;
        };
        let to = state.join(inside);
        if let Some(parent) = to.parent() {
            make_folder(parent)?;
        }
        std::fs::rename(&from, &to).map_err(|error| {
            format!(
                "can't move {} to {}, the new state folder: {error}. Move it by hand, or set state_dir to the configuration's folder",
                from.display(),
                to.display()
            )
        })?;
        done.push(format!("{} moved to {}", from.display(), to.display()));
        // A tls folder the move left empty is removed too.
        let mut above = from.parent();
        while let Some(parent) = above
            && parent != folder
            && std::fs::remove_dir(parent).is_ok()
        {
            above = parent.parent();
        }
    }
    Ok(done)
}

/// Creates the folder and its parents; the folder itself is readable by its owner only.
fn make_folder(folder: &Path) -> Result<(), String> {
    if folder.is_dir() {
        return Ok(());
    }
    let failed =
        |error: std::io::Error| format!("state_dir: can't create {}: {error}", folder.display());
    // Parents get the system's default mode: if they were closed to others, the user ipv6ddns runs
    // as could not reach the state folder.
    if let Some(above) = folder.parent() {
        std::fs::create_dir_all(above).map_err(failed)?;
    }
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    match builder.create(folder) {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && folder.is_dir() => {
            Ok(())
        }
        made => made.map_err(failed),
    }
}

/// The ports the configuration's listeners open.
pub fn ports(config: &Config) -> Vec<u16> {
    let mut ports: Vec<u16> = config
        .listeners
        .values()
        .flat_map(|listener| listener.listen.iter().map(|entry| entry.port))
        .collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

/// What was given up, for the log.
#[derive(Debug)]
pub struct GivenUp {
    pub uid: u32,
    pub gid: u32,
    /// The capabilities kept, such as `CAP_NET_RAW`.
    pub kept: Vec<String>,
    /// The files and folders in the state folder handed to the user.
    pub owned: usize,
    /// Those left unchanged, and why.
    pub left: Vec<String>,
}

#[cfg(target_os = "linux")]
pub use linux::{give_up, ready};

#[cfg(target_os = "linux")]
mod linux {
    use std::collections::HashSet;
    use std::os::fd::{AsFd, OwnedFd};
    use std::path::Path;

    use caps::{CapSet, Capability};
    use config::Config;
    use std::os::unix::ffi::OsStrExt;

    use nix::dir::Dir;
    use nix::fcntl::{AtFlags, OFlag, openat};
    use nix::sys::stat::{Mode, SFlag, fstat};
    use nix::unistd::{Gid, Uid, fchownat, getgrouplist, setgroups, setresgid, setresuid};

    use super::{GivenUp, RunAs, ports};

    /// Gives up root for good: see the module documentation. `config_path` is the configuration
    /// file, which the state folder must not contain. It runs while the process has a single
    /// thread: capabilities are per thread, and any thread started earlier would keep root's.
    pub fn give_up(config: &Config, config_path: &Path, run_as: &RunAs) -> Result<GivenUp, String> {
        ready(config, config_path, run_as)?;
        apart(config, config_path)?;
        let (owned, left) = own(&config.state_dir, run_as)?;
        drop_to(config, run_as, owned, left)
    }

    /// Whether root can be given up, checked before anything is done as root, such as moving old
    /// files into the state folder. What [`give_up`] would refuse later is refused here, with
    /// nothing changed: missing capabilities, the user's groups, and a state folder that is a
    /// system folder or holds a file root reads, even though it doesn't exist yet.
    pub fn ready(config: &Config, config_path: &Path, run_as: &RunAs) -> Result<(), String> {
        if !Uid::effective().is_root() {
            return Err(format!(
                "ipv6ddns must start as root, and switches at once to the user it runs as, {}: start it as root, as its service, its image and the Home Assistant app do. It is running as uid {}",
                run_as.written,
                Uid::effective()
            ));
        }
        let threads = threads();
        if threads != Some(1) {
            return Err(format!(
                "can't drop root for every thread: the process already has {} threads",
                threads.map_or_else(|| "an unknown number".to_string(), |n| n.to_string())
            ));
        }
        has(&needed(config))?;
        groups(run_as)?;
        // A state folder not created yet is located through its nearest existing parent: beyond
        // that, nothing can link elsewhere.
        if let Some(state) = resolved(&config.state_dir) {
            apart_at(&state, config, config_path)?;
        }
        Ok(())
    }

    /// The capabilities kept: always those for discovery's NDP and ARP sockets, plus binding low
    /// ports when a listener uses a port below the first one the kernel lets any user open. Returns
    /// that first port too, for messages.
    fn needed(config: &Config) -> (HashSet<Capability>, u32) {
        let mut needed = HashSet::from([Capability::CAP_NET_RAW]);
        let unprivileged = std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .ok()
            .and_then(|text| text.trim().parse::<u32>().ok())
            .unwrap_or(1024);
        if ports(config)
            .iter()
            .any(|port| u32::from(*port) < unprivileged)
        {
            needed.insert(Capability::CAP_NET_BIND_SERVICE);
        }
        (needed, unprivileged)
    }

    /// The capabilities to keep must be present: a container started without them can't give
    /// discovery its sockets, or a listener its port.
    fn has((needed, unprivileged): &(HashSet<Capability>, u32)) -> Result<(), String> {
        let permitted = caps::read(None, CapSet::Permitted).map_err(|error| {
            format!("can't drop root: setting the permitted capabilities failed: {error}")
        })?;
        let mut missing: Vec<String> = needed
            .difference(&permitted)
            .map(ToString::to_string)
            .collect();
        if !missing.is_empty() {
            missing.sort();
            return Err(format!(
                "it was started without {}, which it needs: discovery needs CAP_NET_RAW, and a port under {unprivileged} needs CAP_NET_BIND_SERVICE. Grant them, such as with cap_add in Docker",
                missing.join(" and ")
            ));
        }
        Ok(())
    }

    /// The groups the user keeps. A user given by name keeps the groups the system gives it, such
    /// as ssl-cert for certificate keys; one given by number keeps only its own. Root's group is
    /// refused.
    fn groups(run_as: &RunAs) -> Result<Vec<Gid>, String> {
        let failed = |error: &dyn std::fmt::Display| {
            format!("can't drop root: setting the groups failed: {error}")
        };
        let groups = match &run_as.name {
            Some(name) => {
                let name = std::ffi::CString::new(name.as_str()).map_err(|error| failed(&error))?;
                getgrouplist(&name, Gid::from_raw(run_as.gid)).map_err(|error| failed(&error))?
            }
            None => Vec::new(),
        };
        if groups.iter().any(|group| group.as_raw() == 0) {
            return Err(format!(
                "--user {}: the user is in root's group, which ipv6ddns drops at start: remove it from that group",
                run_as.written
            ));
        }
        Ok(groups)
    }

    #[cfg(test)]
    #[test]
    fn a_folder_not_made_yet_is_where_its_nearest_one_that_is_says() {
        let tmp = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let link = tmp.join(format!("ipv6ddns-resolved-{}", std::process::id()));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/etc", &link).unwrap();
        assert_eq!(
            resolved(&link.join("ipv6ddns/state")),
            Some(Path::new("/etc/ipv6ddns/state").to_path_buf())
        );
        assert_eq!(resolved(&link.join("nowhere/../state")), None);
        std::fs::remove_file(&link).unwrap();
    }

    /// The full path of a folder that may not exist yet: its nearest existing parent, in full, plus
    /// the rest as written. None if the rest goes up, with `..`.
    fn resolved(path: &Path) -> Option<std::path::PathBuf> {
        let mut rest = Vec::new();
        let mut at = path;
        loop {
            if let Ok(full) = std::fs::canonicalize(at) {
                let mut full = full;
                for name in rest.iter().rev() {
                    full.push(name);
                }
                return Some(full);
            }
            match at.components().next_back()? {
                std::path::Component::Normal(name) => rest.push(name.to_owned()),
                _ => return None,
            }
            at = at.parent()?;
        }
    }

    fn drop_to(
        config: &Config,
        run_as: &RunAs,
        owned: usize,
        left: Vec<String>,
    ) -> Result<GivenUp, String> {
        let wanted = needed(config);
        let needed = &wanted.0;

        let failed =
            |what: &str, error: &dyn std::fmt::Display| format!("can't drop root: {what}: {error}");
        // While still root, with CAP_SETPCAP: no capability it doesn't keep can come back, not even
        // through a program it runs. A container started with fewer capabilities may lack
        // CAP_SETPCAP to do this; then whatever is left in the bounding set can't be gained anyway
        // by a non-root user whose permitted set is what it keeps and who runs no program with
        // more.
        let can_drop =
            caps::has_cap(None, CapSet::Effective, Capability::CAP_SETPCAP).unwrap_or(false);
        for capability in caps::all() {
            if can_drop
                && !needed.contains(&capability)
                && caps::has_cap(None, CapSet::Bounding, capability).unwrap_or(false)
            {
                caps::drop(None, CapSet::Bounding, capability).map_err(|error| {
                    failed(
                        &format!("removing {capability} from the bounding set"),
                        &error,
                    )
                })?;
            }
        }
        caps::clear(None, CapSet::Ambient).map_err(|error| failed("the ambient set", &error))?;
        has(&wanted)?;
        caps::clear(None, CapSet::Inheritable)
            .map_err(|error| failed("the inheritable set", &error))?;
        // Kept across the user change, which would otherwise clear them all, and then left alone.
        nix::sys::prctl::set_keepcaps(true).map_err(|error| failed("keeping them", &error))?;
        let (uid, gid) = (Uid::from_raw(run_as.uid), Gid::from_raw(run_as.gid));
        let groups = groups(run_as)?;
        setgroups(&groups).map_err(|error| failed("its groups", &error))?;
        setresgid(gid, gid, gid).map_err(|error| failed("its group", &error))?;
        setresuid(uid, uid, uid).map_err(|error| failed("its user", &error))?;
        nix::sys::prctl::set_keepcaps(false).map_err(|error| failed("keeping them", &error))?;
        caps::set(None, CapSet::Permitted, needed)
            .map_err(|error| failed("the permitted set", &error))?;
        caps::set(None, CapSet::Effective, needed)
            .map_err(|error| failed("the effective set", &error))?;
        nix::sys::prctl::set_no_new_privs().map_err(|error| failed("no new privileges", &error))?;

        // What was given up stays given up.
        if setresuid(Uid::from_raw(0), Uid::from_raw(0), Uid::from_raw(0)).is_ok()
            || Uid::current() != uid
            || Uid::effective() != uid
        {
            return Err("can't drop root: it could be regained".into());
        }
        // The state folder, accessed as that user: a parent folder may be closed to it.
        let probe = config.state_dir.join(".ipv6ddns-can-write");
        std::fs::write(&probe, b"")
            .and_then(|()| std::fs::remove_file(&probe))
            .map_err(|error| {
                format!(
                    "state_dir: {} isn't writable by the user ipv6ddns runs as, {}: {error}. A parent folder may be closed to that user: open it with chmod o+x, or choose a state_dir the user can reach",
                    config.state_dir.display(),
                    run_as.written
                )
            })?;
        let mut kept: Vec<String> = needed.iter().map(ToString::to_string).collect();
        kept.sort();
        Ok(GivenUp {
            uid: run_as.uid,
            gid: run_as.gid,
            kept,
            owned,
            left,
        })
    }

    /// The process's thread count, from its status.
    fn threads() -> Option<usize> {
        std::fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))?
            .trim()
            .parse()
            .ok()
    }

    /// Folders that can't be the state folder: system folders, which would be handed to the user
    /// with all their contents.
    const SYSTEM: &[&str] = &[
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt",
        "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/var/lib",
        "/var/tmp",
    ];

    /// Refuses a state folder that holds a file root reads at start: the configuration, and the
    /// files its `${file:}` and `identity_file` name. The user ipv6ddns runs as owns the folder's
    /// contents, and could swap in its own file, or a link to one of root's, before the next start.
    /// A file counts as being in its folder, not where it links to.
    fn apart(config: &Config, config_path: &Path) -> Result<(), String> {
        let state = std::fs::canonicalize(&config.state_dir)
            .map_err(|error| format!("state_dir: {}: {error}", config.state_dir.display()))?;
        apart_at(&state, config, config_path)
    }

    /// [`apart`], for the full path of the state folder.
    fn apart_at(state: &Path, config: &Config, config_path: &Path) -> Result<(), String> {
        let state = state.to_path_buf();
        if SYSTEM.iter().any(|system| state == Path::new(system)) {
            return Err(format!(
                "state_dir: {} is a system folder, and would be handed to the user ipv6ddns runs as: use a folder of its own, such as the default, state, beside the configuration",
                state.display()
            ));
        }
        let place = |file: &Path| -> Option<std::path::PathBuf> {
            let parent = match file.parent() {
                Some(parent) if !parent.as_os_str().is_empty() => parent,
                _ => Path::new("."),
            };
            Some(std::fs::canonicalize(parent).ok()?.join(file.file_name()?))
        };
        for file in
            std::iter::once(config_path).chain(config.files_read.iter().map(|f| f.as_path()))
        {
            if let Some(place) = place(file)
                && place.starts_with(&state)
            {
                return Err(format!(
                    "state_dir: {} holds {}, which ipv6ddns reads as root at start, while the user it runs as owns the folder's contents: use a folder of its own, such as the default, state, beside the configuration, and keep the file out of it",
                    state.display(),
                    file.display()
                ));
            }
        }
        Ok(())
    }

    /// Hands the state folder and its contents to the user: each through its open handle, never by
    /// path, and never through a link. Links are left as they are, and so are files with more than
    /// one name: what an earlier user put there may point at a root-owned file elsewhere, which
    /// would then become that user's. A folder already owned by the user is left alone: ipv6ddns
    /// wrote all of it as that user, and root needs no right to read it.
    fn own(state: &Path, run_as: &RunAs) -> Result<(usize, Vec<String>), String> {
        let (uid, gid) = (Uid::from_raw(run_as.uid), Gid::from_raw(run_as.gid));
        // A handle that reads nothing first: root without CAP_DAC_OVERRIDE, as its service and
        // container start it, can't read the folder it handed to the user at the last start.
        let top = nix::fcntl::open(
            state,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            format!(
                "state_dir: can't open {} as a folder (links aren't followed): {error}",
                state.display()
            )
        })?;
        let stat = fstat(top.as_fd()).map_err(|error| error.to_string())?;
        if stat.st_uid == uid.as_raw() && stat.st_gid == gid.as_raw() {
            return Ok((0, Vec::new()));
        }
        let readable = openat(
            top.as_fd(),
            ".",
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            format!(
                "state_dir: {} belongs to another user, uid {}, and can't be read to hand it to {}: {error}. Make it owned by that user, or by root",
                state.display(),
                stat.st_uid,
                run_as.written
            )
        })?;
        // A folder is handed to the user with its contents only when it is private (as ipv6ddns,
        // systemd's StateDirectory and OpenRC create it) or empty (like a new volume). A state_dir
        // set by mistake, such as a shared folder, is refused before anything in it changes.
        if stat.st_mode & 0o077 != 0 && !names(&readable)?.is_empty() {
            return Err(format!(
                "state_dir: {} isn't private (mode {:o}) and has files in it: ipv6ddns hands a folder and its contents to its user, {}, only when its mode is 700 or it is empty, so that a shared folder isn't taken over. If the folder is ipv6ddns's own, chmod 700 it",
                state.display(),
                stat.st_mode & 0o7777,
                run_as.written
            ));
        }
        let (mut owned, mut left) = (0, Vec::new());
        walk(
            readable,
            state,
            stat.st_dev,
            uid,
            gid,
            &mut owned,
            &mut left,
            0,
        )
        .map_err(|error| {
            format!(
                "state_dir: can't hand {} to the user {}: {error}",
                state.display(),
                run_as.written
            )
        })?;
        Ok((owned, left))
    }

    /// The deepest the state folder goes: ipv6ddns creates two levels, such as
    /// `tls/<certificate>/`.
    const DEEPEST: usize = 8;

    /// Hands a file or folder to the user, through a handle that reads nothing.
    fn chown(file: &OwnedFd, uid: Uid, gid: Gid) -> Result<(), String> {
        fchownat(
            file.as_fd(),
            "",
            Some(uid),
            Some(gid),
            AtFlags::AT_EMPTY_PATH,
        )
        .map_err(|error| error.to_string())
    }

    /// The names in a folder, through a handle that can read it.
    fn names(folder: &OwnedFd) -> Result<Vec<std::ffi::OsString>, String> {
        let dup = folder
            .as_fd()
            .try_clone_to_owned()
            .map_err(|error| error.to_string())?;
        let mut dir = Dir::from_fd(dup).map_err(|error| error.to_string())?;
        Ok(dir
            .iter()
            .flatten()
            .map(|entry| std::ffi::OsStr::from_bytes(entry.file_name().to_bytes()).to_owned())
            .filter(|name| name != "." && name != "..")
            .collect())
    }

    /// Only failures on the top folder stop the start: anything inside that fails is left as it is,
    /// and the log says which and why.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        folder: OwnedFd,
        path: &Path,
        device: u64,
        uid: Uid,
        gid: Gid,
        owned: &mut usize,
        left: &mut Vec<String>,
        depth: usize,
    ) -> Result<(), String> {
        // The folder is handed over last, after its contents: root without CAP_DAC_OVERRIDE can't
        // look into a mode-700 folder it no longer owns.
        let stat = fstat(folder.as_fd()).map_err(|error| error.to_string())?;
        if depth < DEEPEST {
            walk_in(&folder, path, device, uid, gid, owned, left, depth)?;
        } else {
            left.push(format!(
                "{}: more than {DEEPEST} folders deep",
                path.display()
            ));
        }
        if stat.st_uid != uid.as_raw() || stat.st_gid != gid.as_raw() {
            chown(&folder, uid, gid)?;
            *owned += 1;
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_in(
        folder: &OwnedFd,
        path: &Path,
        device: u64,
        uid: Uid,
        gid: Gid,
        owned: &mut usize,
        left: &mut Vec<String>,
        depth: usize,
    ) -> Result<(), String> {
        let names = names(folder)?;
        for name in names {
            let at = path.join(&name);
            // A handle that reads nothing, and for a link, the link itself.
            let file = match openat(
                folder.as_fd(),
                name.as_os_str(),
                OFlag::O_PATH | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::empty(),
            ) {
                Ok(file) => file,
                Err(error) => {
                    left.push(format!("{}: {error}", at.display()));
                    continue;
                }
            };
            let stat = match fstat(file.as_fd()) {
                Ok(stat) => stat,
                Err(error) => {
                    left.push(format!("{}: {error}", at.display()));
                    continue;
                }
            };
            let kind = SFlag::from_bits_truncate(stat.st_mode) & SFlag::S_IFMT;
            if stat.st_dev != device {
                // Whatever is mounted in it belongs to someone else.
                left.push(format!("{}: on another file system", at.display()));
            } else if kind == SFlag::S_IFDIR {
                // Reopened for reading: the folder there now is the one handed to the user, since
                // walk looks at it again.
                let walked = openat(
                    folder.as_fd(),
                    name.as_os_str(),
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                    Mode::empty(),
                )
                .map_err(|error| error.to_string())
                .and_then(|inner| walk(inner, &at, device, uid, gid, owned, left, depth + 1));
                if let Err(error) = walked {
                    left.push(format!("{}: {error}", at.display()));
                }
            } else if kind == SFlag::S_IFREG && stat.st_nlink == 1 {
                if stat.st_uid != uid.as_raw() || stat.st_gid != gid.as_raw() {
                    match chown(&file, uid, gid) {
                        Ok(()) => *owned += 1,
                        Err(error) => left.push(format!("{}: {error}", at.display())),
                    }
                }
            } else {
                left.push(format!(
                    "{}: {}",
                    at.display(),
                    if kind == SFlag::S_IFREG {
                        "a file with more than one name (a hard link)"
                    } else if kind == SFlag::S_IFLNK {
                        "a link"
                    } else {
                        "neither a file nor a folder"
                    }
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_files_of_before_move_into_state_once_and_the_configurations_own_stay() {
        let folder = std::env::temp_dir().join(format!("ipv6ddns-state-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(folder.join("blocklists")).unwrap();
        std::fs::create_dir_all(folder.join("tls/lan")).unwrap();
        std::fs::create_dir_all(folder.join("mine")).unwrap();
        for file in [
            "push-wan.json",
            "names-key,lan.json",
            "homeassistant.state",
            "blocklists/abc.txt",
            "tls/lan/fullchain.pem",
            "tls/lan/acme-account.key",
            "own.pem",
            "own.pem.directory",
            "own.key",
            "acme-account.key",
            "mine/cert.pem",
            "mine/key.pem",
            "cloudflare_token",
            "push-notes.txt",
            "blocklists.txt",
            "homeassistant.state.bak",
        ] {
            std::fs::write(folder.join(file), "x").unwrap();
        }
        let text = r#"
certificates:
  lan:
    acme:
      names: [dns]
      zone: z
  own:
    certificate: own.pem
    key: own.key
    acme:
      names: [own]
      zone: z
  given:
    certificate: mine/cert.pem
    key: mine/key.pem
listeners:
  a:
    listen: [tls://127.0.0.1]
    tls: lan
  b:
    listen: [tls://127.0.0.2]
    tls: own
  c:
    listen: [tls://127.0.0.3]
    tls: given
resolvers:
  r:
    listeners: [a, b, c]
    upstream: [9.9.9.9]
zones:
  z:
    provider: cloudflare
    token: abc
    zone: example.com
"#;
        let config = config::load(
            text,
            &config::Sources {
                variable: Box::new(|_| None),
                folder: folder.clone(),
            },
        )
        .unwrap_or_else(|problems| panic!("{problems:#?}"));
        assert_eq!(config.state_dir, folder.join("state"));
        let said = prepare_state(&config, &folder).unwrap();
        let state = folder.join("state");
        for moved in [
            "push-wan.json",
            "names-key,lan.json",
            "homeassistant.state",
            "blocklists/abc.txt",
            "tls/lan/fullchain.pem",
            "tls/lan/acme-account.key",
            "own.pem",
            "own.pem.directory",
            "own.key",
            "acme-account.key",
        ] {
            assert!(state.join(moved).exists(), "{moved} in state: {said:?}");
            assert!(!folder.join(moved).exists(), "{moved} left");
        }
        // The configuration's own files, and a supplied certificate, aren't ipv6ddns's to move.
        for stays in [
            "mine/cert.pem",
            "cloudflare_token",
            "push-notes.txt",
            "blocklists.txt",
            "homeassistant.state.bak",
        ] {
            assert!(folder.join(stays).exists(), "{stays} moved");
        }
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&state).unwrap().permissions()
            ) & 0o777,
            0o700
        );
        // Only once: an existing state folder receives nothing more.
        std::fs::write(folder.join("push-late.json"), "x").unwrap();
        assert!(prepare_state(&config, &folder).unwrap().is_empty());
        assert!(folder.join("push-late.json").exists());
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn the_user_is_a_number_a_pair_or_a_name_and_never_root() {
        assert_eq!(
            RunAs::parse("65532:65532").map(|run| (run.uid, run.gid)),
            Ok((65532, 65532))
        );
        assert_eq!(
            RunAs::parse("1000").map(|run| (run.uid, run.gid)),
            Ok((1000, 1000))
        );
        assert_eq!(
            RunAs::parse("1000:100").map(|run| (run.uid, run.gid)),
            Ok((1000, 100))
        );
        for root in ["0", "0:0", "1000:0", "root"] {
            let error = RunAs::parse(root).unwrap_err();
            assert!(error.contains("root"), "{root}: {error}");
        }
        assert!(RunAs::parse("1000:staff").unwrap_err().contains("a number"));
        #[cfg(unix)]
        assert!(
            RunAs::parse("no-such-user-of-ipv6ddns")
                .unwrap_err()
                .contains("no such user")
        );
    }
}
