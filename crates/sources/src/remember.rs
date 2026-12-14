//! The addresses a source last told, kept in a file with `remember`, so that a start has them
//! at once: an `http` or `dns` source whose service is down at the start, or a source of Home
//! Assistant's before Home Assistant connects, keeps what it had, as it does while ipv6ddns
//! runs. The file is written when the addresses change, and at no other time.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};
use tracing::{info, warn};

/// What the file has.
#[derive(Default, Serialize, Deserialize)]
struct Told {
    #[serde(default)]
    addresses: BTreeSet<IpAddr>,
}

/// Where a source's addresses are kept.
#[derive(Debug)]
pub struct Remembered {
    name: String,
    file: PathBuf,
    /// Whether the last write failed: the log says it once, and again when one works.
    failing: AtomicBool,
}

impl Remembered {
    /// The file of the source of that name in the state folder: `source-<name>.json`.
    pub fn new(name: &str, folder: &Path) -> Self {
        Self {
            name: name.to_string(),
            file: folder.join(format!("source-{name}.json")),
            failing: AtomicBool::new(false),
        }
    }

    /// What the file has: none, of a file there is none of, or that can't be read, which the
    /// log says. A start goes on either way: the source tells its addresses again.
    pub fn read(&self) -> BTreeSet<IpAddr> {
        let name = &self.name;
        let text = match std::fs::read_to_string(&self.file) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return BTreeSet::new();
            }
            Err(error) => {
                warn!(source = %name, "source {name}: the file of what it told before, {}, can't be read, and is passed over: {error}", self.file.display());
                return BTreeSet::new();
            }
        };
        match serde_json::from_str::<Told>(&text) {
            Ok(told) => {
                let addresses: BTreeSet<IpAddr> =
                    told.addresses.iter().map(|ip| ip.to_canonical()).collect();
                if !addresses.is_empty() {
                    let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                    info!(source = %name, "source {name}: {} kept from before the restart, until it tells its addresses again", list.join(", "));
                }
                addresses
            }
            Err(error) => {
                warn!(source = %name, "source {name}: the file of what it told before, {}, is not as ipv6ddns writes it, and is passed over: {error}", self.file.display());
                BTreeSet::new()
            }
        }
    }

    /// Writes the addresses to the file. One that can't be written loses nothing now: only at
    /// the next restart, and the log says so.
    pub fn write(&self, addresses: &BTreeSet<IpAddr>) {
        let name = &self.name;
        let text = serde_json::to_string(&Told {
            addresses: addresses.clone(),
        })
        .unwrap_or_default();
        match crate::push::write_whole(&self.file, &text) {
            Ok(()) => {
                if self.failing.swap(false, Ordering::Relaxed) {
                    info!(source = %name, "source {name}: its file, {}, is written again", self.file.display());
                }
            }
            Err(error) => {
                if !self.failing.swap(true, Ordering::Relaxed) {
                    warn!(source = %name, "source {name}: what it told can't be kept in {}: {error}. A restart loses it until the source tells it again: is state_dir a folder ipv6ddns can write?", self.file.display());
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_written_is_read_again() {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-source-remember-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let kept = Remembered::new("wan", &folder);
        assert!(kept.read().is_empty(), "no file: nothing");
        let addresses: BTreeSet<IpAddr> = [
            "203.0.113.5".parse().unwrap(),
            "2001:db8::1".parse().unwrap(),
        ]
        .into();
        kept.write(&addresses);
        assert_eq!(Remembered::new("wan", &folder).read(), addresses);

        std::fs::write(folder.join("source-wan.json"), "not json").unwrap();
        assert!(
            kept.read().is_empty(),
            "a file it can't read is passed over"
        );
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
