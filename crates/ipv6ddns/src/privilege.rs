//! What ipv6ddns does as root at its start, and the end of it.
//!
//! ipv6ddns starts as root, reads its configuration and every secret it names, makes its state
//! folder its own, and then, on Linux, gives root up for good before it opens a socket or
//! takes a byte from the network: it becomes the user it runs as, 65532 unless `--user` says
//! another, with the capabilities its configuration needs and no other, none it could get
//! back, and no way to gain more by running a program. Everything a client, a router or a
//! server sends is handled by that user alone.
//!
//! The same everywhere it runs on Linux: a container, a package's service, Home Assistant's
//! app, the binary started by hand. Other systems have no capabilities to keep, and their
//! discovery needs root to open the network's raw devices: there it stays as it was started.

use std::path::{Path, PathBuf};

use config::Config;

/// The user ipv6ddns runs as without `--user`: the one images of a single program use, as
/// distroless's nonroot, which no system gives a login.
pub const DEFAULT_USER: &str = "65532:65532";

/// Who ipv6ddns becomes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunAs {
    pub uid: u32,
    pub gid: u32,
    /// The user's name, of one given by name: its groups are kept too.
    pub name: Option<String>,
    /// As `--user` gave it, for what is said of it.
    pub written: String,
}

impl RunAs {
    /// Of `--user`: a user's name, which the system's users give the uid and the group of, or
    /// a uid, with a gid after a colon or the same number without one. Never root's, nor its
    /// group's: that would give nothing up.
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
                format!("--user {written}: the group after the colon is a number, as 65532:65532")
            })?,
            None => named_gid.unwrap_or(uid),
        };
        if uid == 0 || gid == 0 {
            return Err(format!(
                "--user {written}: that is root, or root's group, which ipv6ddns gives up at its start: give a user of its own, as {DEFAULT_USER}"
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

/// The uid and gid of a user of the system, by its name.
#[cfg(unix)]
fn lookup(name: &str) -> Result<(u32, u32), String> {
    match nix::unistd::User::from_name(name) {
        Ok(Some(user)) => Ok((user.uid.as_raw(), user.gid.as_raw())),
        Ok(None) => Err(format!(
            "--user {name}: the system has no such user: create it, or give its number, as {DEFAULT_USER}"
        )),
        Err(error) => Err(format!(
            "--user {name}: the system's users can't be read: {error}"
        )),
    }
}

#[cfg(not(unix))]
fn lookup(name: &str) -> Result<(u32, u32), String> {
    Err(format!(
        "--user {name}: there are no such users on this system"
    ))
}

/// The files ipv6ddns kept beside the configuration before 0.35, where `state` is now: the
/// patterns of their names.
const BEFORE: &[(&str, &str)] = &[
    ("push-", ".json"),
    ("names-", ".json"),
    ("challenges-", ".json"),
];

/// And the names of those files that are no pattern: another file that begins as one of them,
/// as blocklists.txt, is the user's.
const BEFORE_NAMED: &[&str] = &[
    "homeassistant.state",
    "homeassistant.state.lock",
    "blocklists",
];

/// Makes the state folder ready: moves into it what an ipv6ddns of before 0.35 kept beside the
/// configuration, where `state_dir` is not written and the folder is not there yet, and
/// makes it, readable by its owner alone. It returns what it did, for the log.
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
        // The certificates ipv6ddns got by ACME, and what it keeps beside each: in their own
        // folders of tls, or where their certificate and key say, relative to the state folder.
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
        // Where it was, beside the configuration, is where it goes, in the state folder.
        let Ok(inside) = from.strip_prefix(folder) else {
            continue;
        };
        let to = state.join(inside);
        if let Some(parent) = to.parent() {
            make_folder(parent)?;
        }
        std::fs::rename(&from, &to).map_err(|error| {
            format!(
                "{} can't be moved to {}, the state folder now: {error}. Move it by hand, or write state_dir: with the configuration's folder's place",
                from.display(),
                to.display()
            )
        })?;
        done.push(format!("{} moved to {}", from.display(), to.display()));
        // A folder of tls the move left empty goes too.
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

/// Makes the folder and those above it, the folder itself readable by its owner alone.
fn make_folder(folder: &Path) -> Result<(), String> {
    if folder.is_dir() {
        return Ok(());
    }
    let failed =
        |error: std::io::Error| format!("state_dir: {} can't be made: {error}", folder.display());
    // Those above it as the system makes folders: closed to others, the user ipv6ddns runs as
    // could not reach the state folder in them.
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

/// The ports a listener of the configuration opens.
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
    /// The capabilities kept, as `CAP_NET_RAW`.
    pub kept: Vec<String>,
    /// The files and folders of the state folder made the user's.
    pub owned: usize,
    /// Those left as they were, and why.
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

    /// Gives root up, for good: see the module's page. `config_path` is the configuration's
    /// file, which the state folder must not hold. It runs while the process has one thread:
    /// capabilities are a thread's own, and each thread started before would keep root's.
    pub fn give_up(config: &Config, config_path: &Path, run_as: &RunAs) -> Result<GivenUp, String> {
        ready(config, config_path, run_as)?;
        apart(config, config_path)?;
        let (owned, left) = own(&config.state_dir, run_as)?;
        drop_to(config, run_as, owned, left)
    }

    /// Whether root can be given up: before anything is done as root, as the files of before
    /// moved into the state folder. What [`give_up`] would refuse later is refused here, with
    /// nothing changed: the capabilities it needs, the user's groups, and a state folder that
    /// is the system's or holds a file root reads, though it is not made yet.
    pub fn ready(config: &Config, config_path: &Path, run_as: &RunAs) -> Result<(), String> {
        if !Uid::effective().is_root() {
            return Err(format!(
                "ipv6ddns starts as root, and gives that up at once for the user it runs as, {}: start it as root, as its service, its image and Home Assistant's app do. It runs as uid {} now",
                run_as.written,
                Uid::effective()
            ));
        }
        let threads = threads();
        if threads != Some(1) {
            return Err(format!(
                "root can't be given up for every thread: the process has {} of them already",
                threads.map_or_else(|| "an unknown number".to_string(), |n| n.to_string())
            ));
        }
        has(&needed(config))?;
        groups(run_as)?;
        // A state folder not made yet is where its nearest folder that is says: past it,
        // nothing can link elsewhere.
        if let Some(state) = resolved(&config.state_dir) {
            apart_at(&state, config, config_path)?;
        }
        Ok(())
    }

    /// The capabilities kept: discovery's sockets, always, NDP's and ARP's; and the ports under
    /// the first one the kernel lets any user open, of a listener that has one. With that first
    /// port, for what is said.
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

    /// Those it keeps must be there to keep: a container started without them can't give
    /// discovery its sockets, nor a listener its port.
    fn has((needed, unprivileged): &(HashSet<Capability>, u32)) -> Result<(), String> {
        let permitted = caps::read(None, CapSet::Permitted)
            .map_err(|error| format!("root can't be given up: the permitted set: {error}"))?;
        let mut missing: Vec<String> = needed
            .difference(&permitted)
            .map(ToString::to_string)
            .collect();
        if !missing.is_empty() {
            missing.sort();
            return Err(format!(
                "it was started without {}, which it needs: discovery's sockets need CAP_NET_RAW, and a port under {unprivileged} CAP_NET_BIND_SERVICE. Give them to it, as cap_add in Docker",
                missing.join(" and ")
            ));
        }
        Ok(())
    }

    /// The groups the user keeps. A user given by name keeps the groups the system gives it,
    /// as ssl-cert for the keys of certificates; one given by number, none but its own. Root's
    /// group is refused.
    fn groups(run_as: &RunAs) -> Result<Vec<Gid>, String> {
        let failed =
            |error: &dyn std::fmt::Display| format!("root can't be given up: its groups: {error}");
        let groups = match &run_as.name {
            Some(name) => {
                let name = std::ffi::CString::new(name.as_str()).map_err(|error| failed(&error))?;
                getgrouplist(&name, Gid::from_raw(run_as.gid)).map_err(|error| failed(&error))?
            }
            None => Vec::new(),
        };
        if groups.iter().any(|group| group.as_raw() == 0) {
            return Err(format!(
                "--user {}: the user is of root's group, which ipv6ddns gives up at its start: take it out of that group",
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

    /// The path in full of a folder that may not be made yet: its nearest folder that is,
    /// in full, and the rest as it is written. None, of a rest that goes up, with `..`.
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

        let failed = |what: &str, error: &dyn std::fmt::Display| {
            format!("root can't be given up: {what}: {error}")
        };
        // While it is still root, with CAP_SETPCAP: none it doesn't keep can come back, not
        // even by a program it would run.
        // A container started with fewer capabilities may have no CAP_SETPCAP to do it with:
        // those left in the bounding set are none it can gain, as a user that is not root,
        // whose permitted set is what it keeps, and that runs no program with more.
        let can_drop =
            caps::has_cap(None, CapSet::Effective, Capability::CAP_SETPCAP).unwrap_or(false);
        for capability in caps::all() {
            if can_drop
                && !needed.contains(&capability)
                && caps::has_cap(None, CapSet::Bounding, capability).unwrap_or(false)
            {
                caps::drop(None, CapSet::Bounding, capability).map_err(|error| {
                    failed(&format!("{capability} out of the bounding set"), &error)
                })?;
            }
        }
        caps::clear(None, CapSet::Ambient).map_err(|error| failed("the ambient set", &error))?;
        has(&wanted)?;
        caps::clear(None, CapSet::Inheritable)
            .map_err(|error| failed("the inheritable set", &error))?;
        // Kept across the change of user, which would clear them all, and then left alone.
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
            return Err("root can't be given up: it could be taken back".into());
        }
        // The state folder, reached as that user: a folder above it may be closed to it.
        let probe = config.state_dir.join(".ipv6ddns-can-write");
        std::fs::write(&probe, b"")
            .and_then(|()| std::fs::remove_file(&probe))
            .map_err(|error| {
                format!(
                    "state_dir: {} can't be written by the user ipv6ddns runs as, {}: {error}. A folder above it may be closed to that user: open it to it, or give a state_dir it reaches",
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

    /// The process's threads, as its status says.
    fn threads() -> Option<usize> {
        std::fs::read_to_string("/proc/self/status")
            .ok()?
            .lines()
            .find_map(|line| line.strip_prefix("Threads:"))?
            .trim()
            .parse()
            .ok()
    }

    /// The folders a state folder can't be: those of the system, which would become the
    /// user's with all that is in them.
    const SYSTEM: &[&str] = &[
        "/", "/bin", "/boot", "/dev", "/etc", "/home", "/lib", "/lib64", "/media", "/mnt", "/opt",
        "/proc", "/root", "/run", "/sbin", "/srv", "/sys", "/tmp", "/usr", "/var", "/var/lib",
        "/var/tmp",
    ];

    /// Refuses a state folder that holds a file root reads at the start, the configuration
    /// and what its `${file:}` and `identity_file` name: the user ipv6ddns runs as owns what
    /// is in it, and could put a file of its own, or a link to one of root's, in its place for
    /// the next start. A file is where its folder is, and not where it links to.
    fn apart(config: &Config, config_path: &Path) -> Result<(), String> {
        let state = std::fs::canonicalize(&config.state_dir)
            .map_err(|error| format!("state_dir: {}: {error}", config.state_dir.display()))?;
        apart_at(&state, config, config_path)
    }

    /// [`apart`], of the state folder in full.
    fn apart_at(state: &Path, config: &Config, config_path: &Path) -> Result<(), String> {
        let state = state.to_path_buf();
        if SYSTEM.iter().any(|system| state == Path::new(system)) {
            return Err(format!(
                "state_dir: {} is a folder of the system, which would become the user's ipv6ddns runs as: give a folder of its own, as the default, state, beside the configuration",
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
                    "state_dir: {} holds {}, which ipv6ddns reads as root at its start, and the user it runs as owns what is in it: give a folder of its own, as the default, state, beside the configuration, and keep the file out of it",
                    state.display(),
                    file.display()
                ));
            }
        }
        Ok(())
    }

    /// Makes the state folder, and what is in it, the user's: each by its open file, never by
    /// its path, and never through a link. A link is left as it is, and so is a file of more
    /// than one name: what a user of before put there may name a file of root's elsewhere,
    /// which would become that user's. A folder already the user's is left as it is: ipv6ddns
    /// wrote all that is in it as that user, and root needs no right to read what it owns.
    fn own(state: &Path, run_as: &RunAs) -> Result<(usize, Vec<String>), String> {
        let (uid, gid) = (Uid::from_raw(run_as.uid), Gid::from_raw(run_as.gid));
        // A handle that reads nothing first: root, without CAP_DAC_OVERRIDE as its service and
        // its container start it, can't read the folder it gave its user at the last start.
        let top = nix::fcntl::open(
            state,
            OFlag::O_PATH | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(|error| {
            format!(
                "state_dir: {} can't be opened, as a folder and not a link: {error}",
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
                "state_dir: {} is another user's, uid {}, and can't be read to be made the user's, {}: {error}. Make it that user's, or root's",
                state.display(),
                stat.st_uid,
                run_as.written
            )
        })?;
        // A folder becomes the user's with what is in it only when it is private, as ipv6ddns,
        // systemd's StateDirectory and OpenRC make it, or empty, as a new volume: a state_dir
        // written by mistake, as a folder others use, is refused before anything in it changes.
        if stat.st_mode & 0o077 != 0 && !names(&readable)?.is_empty() {
            return Err(format!(
                "state_dir: {} is not private, of mode {:o}, and has files in it: ipv6ddns makes a folder its user's, {}, with what is in it, only when its mode is 700 or it is empty, so that a folder others use doesn't become it. If it is ipv6ddns's own: chmod 700 it",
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
                "state_dir: {} can't be made the user's, {}: {error}",
                state.display(),
                run_as.written
            )
        })?;
        Ok((owned, left))
    }

    /// How deep the state folder goes, at the most: ipv6ddns makes two levels, as
    /// `tls/<certificate>/`.
    const DEEPEST: usize = 8;

    /// Makes a file or a folder, of a handle that reads nothing, the user's.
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

    /// The names in a folder, of a handle that reads it.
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

    /// Only the top folder's failures stop the start: one of what is in it is left as it is,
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
        // The folder becomes the user's last, after what is in it: root, without
        // CAP_DAC_OVERRIDE, can't look into a folder of mode 700 that is no longer its own.
        let stat = fstat(folder.as_fd()).map_err(|error| error.to_string())?;
        if depth < DEEPEST {
            walk_in(&folder, path, device, uid, gid, owned, left, depth)?;
        } else {
            left.push(format!("{}: deeper than {DEEPEST} folders", path.display()));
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
            // A handle that reads nothing, and of a link the link itself.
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
                // What is mounted in it is another's to own.
                left.push(format!("{}: of another file system", at.display()));
            } else if kind == SFlag::S_IFDIR {
                // Opened again to be read: the folder that is there now is the one made the
                // user's, as walk looks at it again.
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
                        "a file of more than one name"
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
        // The configuration's own files, and a certificate given, are not ipv6ddns's to move.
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
        // Once: a state folder that is there takes nothing more.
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
