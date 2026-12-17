//! Saves the table to a file, so that the next start finds what this one found: each host's
//! addresses, each way each was seen and when last, and the names, with their sources and expiry.
//!
//! The file stores wall-clock times, so the remaining lifetimes are recomputed at start, however
//! long ipv6ddns was stopped: what would have expired meanwhile is dropped, and what is restored
//! expires when it would have, unless seen again. An address not seen for most of its lifetime is
//! probed like any other.
//!
//! An address in an IPv6 network waits until the table knows that network, from a router
//! advertisement, a plugin or this machine's own addresses: a network that changed while ipv6ddns
//! was stopped never comes back, and its old addresses expire unseen.

use std::net::IpAddr;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::time::Instant;

use crate::model::{
    Claim, Effects, Event, Holder, Interface, Listing, NameOrigin, Origin, Protocol, Reporter,
    Sighting, Way, Whose,
};
use crate::table::Table;
use crate::{HostName, Mac};

/// The file format version: a file with another version is ignored.
const VERSION: u32 = 1;

/// The largest file read: the table's maximum addresses, each with a few records, and its maximum
/// names, fit many times over.
const LARGEST: u64 = 256 << 20;

/// What the table had, on this run's clock.
#[derive(Default, Debug)]
pub(crate) struct Memory {
    pub addresses: Vec<Seen>,
    pub names: Vec<Named>,
}

/// One way an address was seen, and when last.
#[derive(Clone, Debug)]
pub(crate) struct Seen {
    pub mac: Mac,
    pub ip: IpAddr,
    pub origin: Origin,
    pub last_seen: Instant,
}

/// A name, with what said it, and until when.
#[derive(Debug)]
pub(crate) struct Named {
    pub holder: Holder,
    pub name: HostName,
    pub origin: NameOrigin,
    pub expires: Instant,
}

#[derive(Serialize, Deserialize)]
struct File {
    version: u32,
    /// When it was written: milliseconds since 1970, wall clock. A start whose clock is behind
    /// that, such as before time sync, treats the file as written now: its contents last what they
    /// had left, and no longer.
    #[serde(default)]
    written: u64,
    #[serde(default)]
    addresses: Vec<FileSeen>,
    #[serde(default)]
    names: Vec<FileNamed>,
}

#[derive(Serialize, Deserialize)]
struct FileSeen {
    mac: String,
    ip: IpAddr,
    origin: FileOrigin,
    /// Milliseconds since 1970, wall clock.
    last_seen: u64,
}

#[derive(Serialize, Deserialize)]
struct FileNamed {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    address: Option<IpAddr>,
    name: String,
    origin: FileNameOrigin,
    /// Milliseconds since 1970, wall clock.
    expires: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum FileOrigin {
    Protocol {
        protocol: String,
        way: String,
        on: String,
    },
    Reported {
        by: String,
        kind: String,
        from: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on: Option<String>,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum FileNameOrigin {
    Protocol {
        protocol: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        on: Option<String>,
        /// For mDNS only, whether the name answered for an address. A file written before it was
        /// kept has none: an mDNS name read from one is left out, so it can't stand for the wrong
        /// source until it expires. The host says it again.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reverse: Option<bool>,
    },
    Reported {
        by: String,
        kind: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from: Option<String>,
    },
}

const PROTOCOLS: [Protocol; 11] = [
    Protocol::Ndp,
    Protocol::Ping,
    Protocol::Arp,
    Protocol::Mdns,
    Protocol::Llmnr,
    Protocol::Netbios,
    Protocol::Dhcp,
    Protocol::Lldp,
    Protocol::Ssdp,
    Protocol::Wsd,
    Protocol::Dns,
];
const WAYS: [Way; 3] = [Way::Announced, Way::Answered, Way::Heard];
const LISTINGS: [Listing; 3] = [Listing::Neighbors, Listing::Leases, Listing::Addresses];

fn protocol(name: &str) -> Option<Protocol> {
    PROTOCOLS.into_iter().find(|p| p.name() == name)
}

fn way(name: &str) -> Option<Way> {
    WAYS.into_iter().find(|w| w.name() == name)
}

fn listing(name: &str) -> Option<Listing> {
    LISTINGS.into_iter().find(|l| l.name() == name)
}

impl FileOrigin {
    /// None for this machine's own: the system reports them again at once.
    fn of(origin: &Origin) -> Option<Self> {
        Some(match origin {
            Origin::Protocol { protocol, way, on } => Self::Protocol {
                protocol: protocol.name().into(),
                way: way.name().into(),
                on: on.name().into(),
            },
            Origin::Reported { by, from, on } => Self::Reported {
                by: by.name.to_string(),
                kind: by.kind.to_string(),
                from: from.name().into(),
                on: on.as_ref().map(|on| on.name().into()),
            },
            Origin::Own { .. } => return None,
        })
    }

    fn origin(&self) -> Option<Origin> {
        Some(match self {
            Self::Protocol {
                protocol: p,
                way: w,
                on,
            } => Origin::Protocol {
                protocol: protocol(p)?,
                way: way(w)?,
                on: Interface::new(on),
            },
            Self::Reported { by, kind, from, on } => Origin::Reported {
                by: Reporter::plugin(by, kind),
                from: listing(from)?,
                on: on.as_deref().map(Interface::new),
            },
        })
    }
}

impl FileNameOrigin {
    fn of(origin: &NameOrigin) -> Self {
        match origin {
            NameOrigin::Protocol {
                protocol,
                on,
                reverse,
            } => Self::Protocol {
                protocol: protocol.name().into(),
                on: on.as_ref().map(|on| on.name().into()),
                reverse: (*protocol == Protocol::Mdns).then_some(*reverse),
            },
            NameOrigin::Reported { by, from } => Self::Reported {
                by: by.name.to_string(),
                kind: by.kind.to_string(),
                from: from.map(|from| from.name().into()),
            },
        }
    }

    fn origin(&self) -> Option<NameOrigin> {
        Some(match self {
            Self::Protocol {
                protocol: p,
                on,
                reverse,
            } => {
                let protocol = protocol(p)?;
                let reverse = match protocol {
                    Protocol::Mdns => (*reverse)?,
                    Protocol::Llmnr | Protocol::Dns => true,
                    _ => false,
                };
                NameOrigin::Protocol {
                    protocol,
                    on: on.as_deref().map(Interface::new),
                    reverse,
                }
            }
            Self::Reported { by, kind, from } => NameOrigin::Reported {
                by: Reporter::plugin(by, kind),
                from: match from {
                    Some(from) => Some(listing(from)?),
                    None => None,
                },
            },
        })
    }
}

/// The current wall-clock time, in milliseconds since 1970.
pub(crate) fn wall_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
        })
}

fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

/// The wall-clock time of instant `at`, given that `now` is `wall`.
fn to_wall(at: Instant, now: Instant, wall: u64) -> u64 {
    if at <= now {
        wall.saturating_sub(millis(now - at))
    } else {
        wall.saturating_add(millis(at - now))
    }
}

/// Wall-clock time `at` as an instant, given that `now` is `wall`: none if so long ago that this
/// run's clock can't represent it.
fn from_wall(at: u64, now: Instant, wall: u64) -> Option<Instant> {
    if at <= wall {
        now.checked_sub(Duration::from_millis(wall - at))
    } else {
        now.checked_add(Duration::from_millis(at - wall))
    }
}

impl Memory {
    /// The file's text, given that `now` is wall-clock `wall`.
    pub(crate) fn to_text(&self, now: Instant, wall: u64) -> String {
        let file = File {
            version: VERSION,
            written: wall,
            addresses: self
                .addresses
                .iter()
                .filter_map(|seen| {
                    Some(FileSeen {
                        mac: seen.mac.to_string(),
                        ip: seen.ip,
                        origin: FileOrigin::of(&seen.origin)?,
                        last_seen: to_wall(seen.last_seen, now, wall),
                    })
                })
                .collect(),
            names: self
                .names
                .iter()
                .map(|named| {
                    let (mac, address) = match named.holder {
                        Holder::Mac(mac) => (Some(mac.to_string()), None),
                        Holder::Address(ip) => (None, Some(ip)),
                    };
                    FileNamed {
                        mac,
                        address,
                        name: named.name.as_str().into(),
                        origin: FileNameOrigin::of(&named.origin),
                        expires: to_wall(named.expires, now, wall),
                    }
                })
                .collect(),
        };
        // Nothing in it can fail to serialize.
        serde_json::to_string(&file).unwrap_or_default()
    }

    /// A file's contents, on this run's clock, given that `now` is wall-clock `wall`. Entries that
    /// can't be read, such as a protocol from a later version, are skipped and counted.
    pub(crate) fn from_text(text: &str, now: Instant, wall: u64) -> Result<(Self, usize), String> {
        let file: File = serde_json::from_str(text).map_err(|error| error.to_string())?;
        if file.version != VERSION {
            return Err(format!(
                "it is version {}, and this ipv6ddns reads version {VERSION}",
                file.version
            ));
        }
        // The file can't have been written after the start: a clock behind its newest time is taken
        // to be at that time.
        let newest = file
            .addresses
            .iter()
            .map(|seen| seen.last_seen)
            .fold(file.written, u64::max);
        let wall = wall.max(newest);
        let mut memory = Self::default();
        let mut passed = 0;
        for seen in file.addresses {
            let read = (|| {
                Some(Seen {
                    mac: seen.mac.parse().ok()?,
                    ip: seen.ip.to_canonical(),
                    origin: seen.origin.origin()?,
                    last_seen: from_wall(seen.last_seen, now, wall)?,
                })
            })();
            match read {
                Some(seen) => memory.addresses.push(seen),
                None => passed += 1,
            }
        }
        for named in file.names {
            let read = (|| {
                let holder = match (&named.mac, named.address) {
                    (Some(mac), None) => Holder::Mac(mac.parse().ok()?),
                    (None, Some(ip)) => Holder::Address(ip.to_canonical()),
                    _ => return None,
                };
                Some(Named {
                    holder,
                    name: HostName::clean(&named.name)?,
                    origin: named.origin.origin()?,
                    expires: from_wall(named.expires, now, wall)?,
                })
            })();
            match read {
                Some(named) => memory.names.push(named),
                None => passed += 1,
            }
        }
        Ok((memory, passed))
    }
}

/// Reads the file: none if there is none.
pub(crate) fn read(file: &Path) -> Result<Option<String>, String> {
    use std::io::Read;
    let opened = match std::fs::File::open(file) {
        Ok(opened) => opened,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.to_string()),
    };
    let size = opened.metadata().map_err(|error| error.to_string())?.len();
    if size > LARGEST {
        return Err(format!("it has {size} bytes, more than {LARGEST}"));
    }
    let mut text = String::new();
    opened
        .take(LARGEST)
        .read_to_string(&mut text)
        .map_err(|error| error.to_string())?;
    Ok(Some(text))
}

/// Writes the file atomically: to a temporary file beside it, then renamed into place. Nobody else
/// reads it.
pub(crate) fn write(file: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let beside = file.with_extension("json.new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&beside).and_then(|mut written| {
        written.write_all(text.as_bytes())?;
        written.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&beside, file));
    // A failure leaves no temporary file behind.
    if result.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    result
}

/// What a start restores: the names at once, and the addresses as their networks become known.
#[derive(Default)]
pub(crate) struct Restore {
    waiting: Vec<Seen>,
}

impl Restore {
    /// Gives the table the unexpired names, and the addresses that need no known network; the rest
    /// wait for [`Restore::release`].
    pub(crate) fn start(memory: Memory, table: &mut Table, now: Instant) -> (Self, Effects) {
        let mut effects = Effects::default();
        for named in memory.names {
            let Some(left) = named.expires.checked_duration_since(now) else {
                continue;
            };
            if left.is_zero() {
                continue;
            }
            let whose = match named.holder {
                Holder::Mac(mac) => Whose::Mac(mac),
                Holder::Address(ip) => Whose::Address(ip),
            };
            effects.merge(table.apply(
                Event::Name(Claim {
                    name: named.name.as_str().into(),
                    origin: named.origin,
                    whose,
                    lifetime: Some(left),
                }),
                now,
            ));
        }
        let mut restore = Self {
            waiting: memory.addresses,
        };
        effects.merge(restore.release(table, now));
        (restore, effects)
    }

    /// Gives the table the addresses whose network it now knows, and drops those that expired while
    /// waiting.
    pub(crate) fn release(&mut self, table: &mut Table, now: Instant) -> Effects {
        let mut effects = Effects::default();
        if self.waiting.is_empty() {
            return effects;
        }
        let waiting = std::mem::take(&mut self.waiting);
        for seen in waiting {
            let Some(lifetime) = table.lifetime_of(seen.ip) else {
                continue;
            };
            let age = now.saturating_duration_since(seen.last_seen);
            if age >= lifetime {
                continue;
            }
            let ready = match seen.ip {
                IpAddr::V4(_) => true,
                IpAddr::V6(ip) => ip.is_unicast_link_local() || table.knows_network_of(seen.ip),
            };
            if !ready {
                self.waiting.push(seen);
                continue;
            }
            effects.merge(table.apply(
                Event::Seen(Sighting {
                    mac: seen.mac,
                    ip: seen.ip,
                    origin: seen.origin,
                    age,
                }),
                now,
            ));
        }
        effects
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.waiting.is_empty()
    }

    /// What a file write keeps: the table's contents, plus addresses still waiting for their
    /// network, which a stop before the network is known would otherwise lose.
    pub(crate) fn kept(&self, table: &Table) -> Memory {
        let mut memory = table.memory();
        memory.addresses.extend(self.waiting.iter().cloned());
        memory
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Advertised, Advertisement, Config, Network, Snapshot};

    const HOUR: Duration = Duration::from_secs(3600);

    fn mac(last: u8) -> Mac {
        Mac::new([0, 0x11, 0x22, 0x33, 0x44, last])
    }

    fn ndp() -> Origin {
        Origin::Protocol {
            protocol: Protocol::Ndp,
            way: Way::Answered,
            on: Interface::new("eth0"),
        }
    }

    fn seen(table: &mut Table, last: u8, ip: &str, origin: Origin, now: Instant) {
        table.apply(
            Event::Seen(Sighting::now(mac(last), ip.parse().unwrap(), origin)),
            now,
        );
    }

    fn named(table: &mut Table, last: u8, name: &str, now: Instant) {
        table.apply(
            Event::Name(Claim {
                name: name.into(),
                origin: NameOrigin::Protocol {
                    protocol: Protocol::Mdns,
                    on: Some(Interface::new("eth0")),
                    reverse: false,
                },
                whose: Whose::Mac(mac(last)),
                lifetime: None,
            }),
            now,
        );
    }

    /// A router on eth0 advertises the network.
    fn advertise(table: &mut Table, network: &str, now: Instant) {
        let (address, length) = network.split_once('/').unwrap();
        let network = Network::new(address.parse().unwrap(), length.parse().unwrap()).unwrap();
        table.apply(
            Event::Advertised(Advertisement {
                on: Interface::new("eth0"),
                from: "fe80::1".parse().unwrap(),
                mac: Some(mac(1)),
                router: true,
                managed: false,
                prefixes: vec![Advertised {
                    network,
                    on_link: true,
                    autonomous: true,
                    valid: Some(HOUR),
                    preferred: Some(HOUR),
                }],
            }),
            now,
        );
    }

    fn addresses(snapshot: &Snapshot) -> Vec<String> {
        snapshot
            .hosts
            .values()
            .flat_map(|host| host.addresses.keys().map(ToString::to_string))
            .collect()
    }

    /// The table saved to the file and restored, `later` after writing.
    fn again(table: &Table, now: Instant, later: Duration) -> Memory {
        let wall = 1_800_000_000_000;
        let text = table.memory().to_text(now, wall);
        let (memory, passed) = Memory::from_text(&text, now + later, wall + millis(later)).unwrap();
        assert_eq!(passed, 0, "{text}");
        memory
    }

    #[test]
    fn a_start_finds_the_hosts_and_their_names_again() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        seen(&mut before, 2, "192.168.1.2", ndp(), now);
        seen(&mut before, 2, "fe80::2", ndp(), now);
        named(&mut before, 2, "nas", now);
        let memory = again(&before, now, Duration::from_secs(600));

        let then = now + Duration::from_secs(600);
        let mut after = Table::new(Config::default());
        let (restore, _) = Restore::start(memory, &mut after, then);
        assert!(restore.is_empty());
        let snapshot = after.snapshot();
        let host = &snapshot.hosts[&mac(2)];
        assert_eq!(addresses(&snapshot), ["192.168.1.2", "fe80::2"]);
        assert!(host.names.keys().any(|name| name.as_str() == "nas"));
        // What was left of its hour: fifty minutes.
        let address = &host.addresses[&"192.168.1.2".parse::<IpAddr>().unwrap()];
        assert_eq!(address.expires, Some(now + HOUR));
    }

    #[test]
    fn a_name_keeps_whether_it_answered_for_an_address() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        seen(&mut before, 2, "192.168.1.2", ndp(), now);
        named(&mut before, 2, "esphome-builder", now);
        before.apply(
            Event::Name(Claim {
                name: "macmini".into(),
                origin: NameOrigin::Protocol {
                    protocol: Protocol::Mdns,
                    on: Some(Interface::new("eth0")),
                    reverse: true,
                },
                whose: Whose::Mac(mac(2)),
                lifetime: None,
            }),
            now,
        );
        let text = before.memory().to_text(now, 1_800_000_000_000);
        assert_eq!(text.matches("\"reverse\":true").count(), 1, "{text}");
        assert_eq!(text.matches("\"reverse\":false").count(), 1, "{text}");
        let memory = again(&before, now, Duration::from_secs(60));
        let mut after = Table::new(Config::default());
        Restore::start(memory, &mut after, now + Duration::from_secs(60));
        let snapshot = after.snapshot();
        let sources: Vec<(&str, &str)> = snapshot.hosts[&mac(2)]
            .names
            .values()
            .flat_map(|name| {
                name.said
                    .iter()
                    .map(|said| (name.name.as_str(), said.origin.source().name()))
            })
            .collect();
        assert_eq!(
            sources,
            [
                ("esphome-builder", "mdns_address"),
                ("macmini", "mdns_reverse")
            ]
        );
    }

    #[test]
    fn what_expired_while_it_was_stopped_is_not_taken() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        seen(&mut before, 2, "192.168.1.2", ndp(), now);
        named(&mut before, 2, "nas", now);
        let memory = again(&before, now, HOUR + Duration::from_secs(1));

        let then = now + HOUR + Duration::from_secs(1);
        let mut after = Table::new(Config::default());
        let (restore, _) = Restore::start(memory, &mut after, then);
        assert!(restore.is_empty());
        assert!(after.snapshot().hosts.is_empty());
    }

    #[test]
    fn an_address_of_a_network_waits_until_the_network_is_known() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        seen(&mut before, 2, "2001:db8:1::2", ndp(), now);
        seen(&mut before, 3, "2001:db8:9::3", ndp(), now);
        let memory = again(&before, now, Duration::from_secs(60));

        let then = now + Duration::from_secs(60);
        let mut after = Table::new(Config::default());
        let (mut restore, _) = Restore::start(memory, &mut after, then);
        assert!(after.snapshot().hosts.is_empty(), "no network is known yet");

        // The first one's network is advertised; the second's changed while stopped.
        advertise(&mut after, "2001:db8:1::/64", then);
        restore.release(&mut after, then);
        let snapshot = after.snapshot();
        assert!(snapshot.hosts.contains_key(&mac(2)));
        assert!(!snapshot.hosts.contains_key(&mac(3)));
        assert!(!restore.is_empty());

        // Never advertised again, it is dropped when its lifetime is over.
        restore.release(&mut after, now + HOUR);
        assert!(restore.is_empty());
    }

    #[test]
    fn an_address_that_waits_for_its_network_is_written_again() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        seen(&mut before, 2, "2001:db8:1::2", ndp(), now);
        let memory = again(&before, now, Duration::from_secs(60));

        // A start that knows no network yet, and a stop before it does.
        let then = now + Duration::from_secs(60);
        let after = Table::new(Config::default());
        let (restore, _) = Restore::start(memory, &mut Table::new(Config::default()), then);
        let kept = restore.kept(&after);
        assert_eq!(kept.addresses.len(), 1, "the next start still has it");
        assert_eq!(kept.addresses[0].last_seen, now);
    }

    #[test]
    fn a_clock_behind_the_file_stretches_nothing() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        seen(&mut before, 2, "192.168.1.2", ndp(), now);
        named(&mut before, 2, "nas", now);
        let wall = 1_800_000_000_000;
        let text = before.memory().to_text(now, wall);

        // A start a minute later, whose clock still says 1970: as if written at the start.
        let then = now + Duration::from_secs(60);
        let (memory, _) = Memory::from_text(&text, then, 1000).unwrap();
        assert_eq!(memory.addresses[0].last_seen, then);
        assert!(
            memory
                .names
                .iter()
                .all(|named| named.expires <= then + HOUR),
            "a name lasts what was left of it, and no longer"
        );
    }

    #[test]
    fn an_address_another_mac_took_since_stays_with_it() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        seen(&mut before, 2, "192.168.1.9", ndp(), now);
        let memory = again(&before, now, Duration::from_secs(60));

        let then = now + Duration::from_secs(60);
        let mut after = Table::new(Config::default());
        seen(&mut after, 3, "192.168.1.9", ndp(), then);
        Restore::start(memory, &mut after, then);
        let snapshot = after.snapshot();
        assert!(!snapshot.hosts.contains_key(&mac(2)));
        assert!(snapshot.hosts.contains_key(&mac(3)));
    }

    #[test]
    fn what_a_plugin_reported_is_kept_as_its_own() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        let reported = Origin::Reported {
            by: Reporter::plugin("router", "mikrotik"),
            from: Listing::Neighbors,
            on: None,
        };
        seen(&mut before, 2, "10.0.0.2", reported.clone(), now);
        let memory = again(&before, now, Duration::ZERO);
        assert_eq!(memory.addresses[0].origin, reported);
    }

    #[test]
    fn this_machines_own_addresses_are_left_out() {
        let now = Instant::now();
        let mut before = Table::new(Config::default());
        before.apply(
            Event::Own {
                mac: mac(7),
                ip: "192.168.1.7".parse().unwrap(),
                on: Interface::new("eth0"),
                temporary: false,
                prefix_len: 24,
            },
            now,
        );
        assert!(again(&before, now, Duration::ZERO).addresses.is_empty());
    }

    #[test]
    fn an_mdns_name_from_a_file_that_doesnt_say_how_it_was_said_is_left_out() {
        // Written before mDNS names kept whether they answered for an address: which source the
        // name stands for is unknown, so it isn't taken. A name of another protocol is.
        let now = Instant::now();
        let (memory, passed) = Memory::from_text(
            r#"{"version":1,"written":1000,"names":[
                {"mac":"00:11:22:33:44:02","name":"macmini","origin":{"type":"protocol","protocol":"mdns","on":"eth0"},"expires":3600000},
                {"mac":"00:11:22:33:44:02","name":"macmini","origin":{"type":"protocol","protocol":"llmnr","on":"eth0"},"expires":3600000}
            ]}"#,
            now,
            1000,
        )
        .unwrap();
        assert_eq!(passed, 1);
        let sources: Vec<&str> = memory
            .names
            .iter()
            .map(|named| named.origin.source().name())
            .collect();
        assert_eq!(sources, ["llmnr_reverse"]);
    }

    #[test]
    fn a_file_of_another_version_or_shape_is_refused() {
        let now = Instant::now();
        assert!(Memory::from_text(r#"{"version":2}"#, now, 0).is_err());
        assert!(Memory::from_text("not json", now, 0).is_err());
        let (memory, passed) = Memory::from_text(
            r#"{"version":1,"addresses":[{"mac":"00:11:22:33:44:02","ip":"192.168.1.2","origin":{"type":"protocol","protocol":"carrier-pigeon","way":"heard","on":"eth0"},"last_seen":0}]}"#,
            now,
            0,
        )
        .unwrap();
        assert!(memory.addresses.is_empty());
        assert_eq!(passed, 1);
    }

    #[test]
    fn the_file_is_written_whole() {
        let folder = std::env::temp_dir().join(format!(
            "ipv6ddns-remember-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("discovery.json");
        assert_eq!(read(&file).unwrap(), None);
        write(&file, "{}").unwrap();
        assert_eq!(read(&file).unwrap().as_deref(), Some("{}"));
        assert!(!folder.join("discovery.json.new").exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&file).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
