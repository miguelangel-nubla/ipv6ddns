//! Dynamic updates at work: each key's permissions, and where what it changes goes.
//!
//! - A challenge goes to the provider of its zone, as TXT records: each value added to, or
//!   removed from, what the name has there, so that another writer's values stay.
//! - The addresses of a name go to a push source: an update changes what the source has,
//!   whoever sent it, and what the update doesn't name stays.
//! - The names of the hosts of a zone go to the discovery, each to the host of its address.
//!   A name lasts a lease after its DHCP server last sent it, unless the server deletes it
//!   first: three times its TTL, as Kea's TTL is a third of the lease. It is kept in a file for
//!   a restart, and told the discovery once with what is left of it, which keeps it by its
//!   address for a host found later too.
//!
//! An update is of one permission, whole: the first of its key that holds all of it. What it
//! changes is written before it is answered, and one that can't be written changes nothing.
//!
//! Each value a key's challenges added is kept in a file, with when, and removed an hour
//! after, when its client did not: a restart between, or not.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
// A count of 64 bits where the processor has none, as ARMv5.
use portable_atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine;
use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::rdata::TXT;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinEncodable};
use providers::{Provider, Values};
use resolver::update::{Key, Signed, Store, Update};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{Mutex, Notify};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use values::Fqdn;

use crate::dns::{Allow, allows};

/// The record a DHCP server writes beside a client's name, to tell whose the name is: it has
/// no name of its own in the library.
const DHCID: RecordType = RecordType::Unknown(49);
/// How many updates of challenges a key may send in a minute.
const A_MINUTE: usize = 60;
/// How long a challenge stays after its client last sent it, when its client doesn't remove
/// it: an authority checks it within minutes.
pub const EXPIRY: Duration = Duration::from_secs(3600);
/// How long until a removal of one that failed is tried again.
const RETRY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });
/// How many times its TTL a DHCP server's name lasts after the server last sent it: a lease,
/// as Kea's TTL is a third of it, as RFC 4702 suggests.
const TTLS_A_LEASE: u32 = 3;
/// The least a DHCP server's name lasts: a TTL of zero says the answer is not to be cached,
/// not that the lease is over. A minute, as the discovery keeps a name at the least.
const SHORTEST_LEASE: Duration = Duration::from_secs(60);

/// What a key may change, and where it goes.
pub enum Grant {
    Challenges {
        /// The zone, as the configuration calls it, and the names as it spells them: the
        /// zone's own name is asked of its provider once.
        zone: String,
        spelled: Vec<String>,
        provider: Arc<dyn Provider>,
        resolved: tokio::sync::OnceCell<(Name, Vec<Name>)>,
        /// The values it added, each with when, kept in its file.
        written: Arc<Written>,
    },
    Addresses {
        origin: Name,
        name: Name,
        push: Arc<sources::Push>,
    },
    Names {
        origin: Name,
        reports: discovery::Reports,
        reporter: discovery::Reporter,
        /// Where its records are kept: none, of a test.
        file: Option<PathBuf>,
    },
}

impl Grant {
    /// The zone a client updates for it, and the names it holds: none of names, which holds
    /// every name of its zone.
    async fn scope(&self) -> Result<(Name, Option<Vec<Name>>), String> {
        match self {
            Self::Addresses { origin, name, .. } => Ok((origin.clone(), Some(vec![name.clone()]))),
            Self::Names { origin, .. } => Ok((origin.clone(), None)),
            Self::Challenges {
                zone,
                spelled,
                provider,
                resolved,
                ..
            } => {
                let found = resolved
                    .get_or_try_init(|| async {
                        let origin = provider.zone().await.map_err(|error| {
                            format!("the zone {zone} did not tell its name: {error}")
                        })?;
                        let mut names = Vec::new();
                        for name in spelled {
                            let full = config::names::in_zone(name, &origin)
                                .map_err(|error| format!("zones.{zone}: {error}"))?;
                            // A wildcard's challenge is that of the name it is under.
                            let of = full.as_str().trim_start_matches("*.");
                            let challenge = Name::from_ascii(format!("_acme-challenge.{of}."))
                                .map_err(|error| error.to_string())?
                                .to_lowercase();
                            if !names.contains(&challenge) {
                                names.push(challenge);
                            }
                        }
                        Ok::<_, String>((config::dns::name_of(&origin).to_lowercase(), names))
                    })
                    .await?;
                Ok((found.0.clone(), Some(found.1.clone())))
            }
        }
    }

    fn types(&self) -> &'static [RecordType] {
        match self {
            Self::Challenges { .. } => &[RecordType::TXT, RecordType::ANY],
            Self::Addresses { .. } => &[RecordType::A, RecordType::AAAA, RecordType::ANY],
            Self::Names { .. } => &[
                RecordType::A,
                RecordType::AAAA,
                DHCID,
                RecordType::TXT,
                RecordType::ANY,
            ],
        }
    }

    fn told(&self) -> &'static str {
        match self {
            Self::Challenges { .. } => "challenges",
            Self::Addresses { .. } => "addresses",
            Self::Names { .. } => "names",
        }
    }
}

/// What a permission of challenges added at its zone: each value, with when, kept in its file,
/// so that a restart still removes, at its time, what a client left. What the name has besides
/// is not the permission's, and only the provider knows it.
pub struct Written {
    file: PathBuf,
    /// The zone, as the configuration calls it: kept in the file too, so that one no
    /// permission uses any more has its values removed there.
    zone: String,
    expiry: Duration,
    /// Each name's values, each with the second, of the clock of the wall, it was added.
    added: std::sync::Mutex<BTreeMap<Name, BTreeMap<String, u64>>>,
    /// Told at each change, for the next removal to be counted again.
    wake: Notify,
}

/// The file of a permission of challenges.
#[derive(Default, Serialize, Deserialize)]
struct WrittenFile {
    zone: String,
    /// Each name's values, each with the second it was added.
    names: BTreeMap<String, BTreeMap<String, u64>>,
}

/// The value of a TXT record: its strings are one text.
fn text_of(text: &TXT) -> String {
    text.txt_data
        .iter()
        .map(|part| String::from_utf8_lossy(part))
        .collect()
}

/// The TXT records of those values, as a store has them.
fn records_of(owner: &Name, values: &BTreeSet<String>) -> Vec<Record> {
    values
        .iter()
        .filter_map(|value| TXT::try_new([value.as_bytes().to_vec()].into_iter()).ok())
        .map(|text| Record::from_rdata(owner.clone(), 0, RData::TXT(text)))
        .collect()
}

/// One change of TXT records at a time, in the whole process: a key's challenges and
/// ipv6ddns's own certificates may write one name, and each reads what it has before it writes.
static TEXTS: Mutex<()> = Mutex::const_new(());

/// The clients told of a refusal that needs no key, each kind once: anyone who reaches the
/// resolver can send one, from a forged address too. Past TOLD_MOST they are forgotten, and
/// a client still sending is told again.
static TOLD: std::sync::Mutex<BTreeSet<(IpAddr, Refusal)>> = std::sync::Mutex::new(BTreeSet::new());
const TOLD_MOST: usize = 4096;

/// A refusal that needs no key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Refusal {
    NotSignable,
    Unsigned,
    BadSignature,
}

/// Whether a client is to be told of that refusal: the first time.
fn first_told(client: IpAddr, refusal: Refusal) -> bool {
    let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
    if told.len() >= TOLD_MOST && !told.contains(&(client, refusal)) {
        told.clear();
    }
    told.insert((client, refusal))
}

/// The TXT values a name has at the provider, and whether they were read there: of one that
/// can't read them, as Duck DNS, they are `known`, what the caller wrote.
async fn texts_at(
    provider: &dyn Provider,
    name: &Fqdn,
    known: &BTreeSet<String>,
) -> Result<(BTreeSet<String>, bool), String> {
    match provider.texts(name).await {
        Ok(Some(values)) => Ok((values, true)),
        Ok(None) => Ok((known.clone(), false)),
        Err(error) => Err(error.to_string()),
    }
}

/// Adds `add` to the TXT values of a name, and takes `remove` out, keeping the others the
/// provider has: two writers of one name keep each other's values. Of a provider that can't
/// read them, `known` is taken as what the name has.
pub(crate) async fn change_texts(
    provider: &dyn Provider,
    name: &Fqdn,
    known: &BTreeSet<String>,
    add: &BTreeSet<String>,
    remove: &BTreeSet<String>,
) -> Result<(), String> {
    let _one = TEXTS.lock().await;
    change_texts_held(provider, name, known, add, remove).await
}

/// `change_texts`, of a caller that holds `TEXTS`.
async fn change_texts_held(
    provider: &dyn Provider,
    name: &Fqdn,
    known: &BTreeSet<String>,
    add: &BTreeSet<String>,
    remove: &BTreeSet<String>,
) -> Result<(), String> {
    let (had, read) = texts_at(provider, name, known).await?;
    let has: BTreeSet<String> = had
        .union(add)
        .filter(|value| !remove.contains(*value))
        .cloned()
        .collect();
    if read && has == had {
        return Ok(());
    }
    provider
        .set(name, &Values::Text(has))
        .await
        .map_err(|error| error.to_string())
}

/// Why an update of challenges changed nothing.
enum Failed {
    Prerequisite(ResponseCode),
    Write(String),
}

impl Written {
    /// Of that file, of the zone of that name, whose values are removed `expiry` after they
    /// were added.
    pub fn new(file: PathBuf, zone: &str, expiry: Duration) -> Arc<Self> {
        Arc::new(Self {
            file,
            zone: zone.to_string(),
            expiry,
            added: std::sync::Mutex::default(),
            wake: Notify::new(),
        })
    }

    fn added(&self) -> std::sync::MutexGuard<'_, BTreeMap<Name, BTreeMap<String, u64>>> {
        self.added.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The values of a name that it added.
    fn values(&self, name: &Name) -> BTreeSet<String> {
        self.added()
            .get(name)
            .map(|values| values.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Reads its file: none is nothing added.
    fn load(&self) -> Result<(), String> {
        let read = read_written(&self.file)?;
        let mut added = self.added();
        for (name, values) in read.names {
            if let Some(owner) = challenge_name(&name) {
                if !values.is_empty() {
                    added.insert(owner, values);
                }
            } else {
                return Err(format!(
                    "{}: {name} is no challenge's name. Remove it, and the TXT records of _acme-challenge its client left at the zone",
                    self.file.display()
                ));
            }
        }
        Ok(())
    }

    /// Writes its file, and tells of an error: what the zone has is the update's, whatever the
    /// file.
    fn save(&self) {
        let names: BTreeMap<String, BTreeMap<String, u64>> = self
            .added()
            .iter()
            .filter(|(_, values)| !values.is_empty())
            .map(|(name, values)| (name.to_ascii(), values.clone()))
            .collect();
        let done = if names.is_empty() {
            match std::fs::remove_file(&self.file) {
                Err(error) if error.kind() != std::io::ErrorKind::NotFound => Err(error),
                _ => Ok(()),
            }
        } else {
            let kept = WrittenFile {
                zone: self.zone.clone(),
                names,
            };
            serde_json::to_string_pretty(&kept)
                .map_err(std::io::Error::other)
                .and_then(|text| crate::acme::write_whole(&self.file, &text))
        };
        if let Err(error) = done {
            warn!(
                "the challenges can't be kept in {}: {error}. After a restart, one a client leaves stays at the zone. Is state_dir a folder ipv6ddns can write?",
                self.file.display()
            );
        }
    }

    /// Notes what an update made of a name, from `had` to `has`: the values added, at `now`,
    /// and those removed out. A value the provider was `read` not to have any more is out too.
    /// A value of its own `sent` again starts its time again, as a client that retries an
    /// authorization sends the same value: another writer's stays the other's.
    fn note(
        &self,
        name: &Name,
        had: &BTreeSet<String>,
        has: &BTreeSet<String>,
        sent: &BTreeSet<String>,
        read: bool,
        now: u64,
    ) {
        let mut added = self.added();
        let values = added.entry(name.clone()).or_default();
        if read {
            values.retain(|value, _| had.contains(value));
        }
        for value in has.difference(had) {
            values.insert(value.clone(), now);
        }
        for value in has.intersection(sent) {
            if let Some(at) = values.get_mut(value) {
                *at = now;
            }
        }
        for value in had.difference(has) {
            values.remove(value);
        }
        if values.is_empty() {
            added.remove(name);
        }
    }

    /// When the first of its values is to be removed.
    fn next(&self) -> Option<u64> {
        let expiry = self.expiry.as_secs();
        self.added()
            .values()
            .flat_map(BTreeMap::values)
            .map(|at| at + expiry)
            .min()
    }

    /// Removes what clients left, `expiry` after it was added, until `stop`: those values
    /// alone, from what the name has. A removal that fails is tried again a minute later:
    /// nothing else would remove it.
    async fn expire(
        self: Arc<Self>,
        key: String,
        provider: Arc<dyn Provider>,
        stop: CancellationToken,
    ) {
        loop {
            let wait = self
                .next()
                .map(|at| Duration::from_secs(at.saturating_sub(seconds_now())));
            // A wake between `next` and here is kept: every waker calls notify_one, whose
            // permit stays until this waits.
            tokio::select! {
                () = stop.cancelled() => return,
                () = self.wake.notified() => continue,
                () = async {
                    match wait {
                        Some(wait) => tokio::time::sleep(wait).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
            let now = seconds_now();
            let expiry = self.expiry.as_secs();
            let due_of = |name: &Name| -> BTreeSet<String> {
                self.added()
                    .get(name)
                    .map(|values| {
                        values
                            .iter()
                            .filter(|(_, at)| **at + expiry <= now)
                            .map(|(value, _)| value.clone())
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let names: Vec<Name> = self.added().keys().cloned().collect();
            for name in names {
                if due_of(&name).is_empty() {
                    continue;
                }
                // What is due is read again once no update can come between: one that took a
                // value out and wrote it again while this waited gave it a new time.
                let _one = TEXTS.lock().await;
                let due = due_of(&name);
                if due.is_empty() {
                    continue;
                }
                let result = match fqdn(&name) {
                    Some(full) => {
                        change_texts_held(
                            provider.as_ref(),
                            &full,
                            &self.values(&name),
                            &BTreeSet::new(),
                            &due,
                        )
                        .await
                    }
                    None => Ok(()),
                };
                let mut added = self.added();
                let Some(values) = added.get_mut(&name) else {
                    continue;
                };
                match result {
                    Ok(()) => {
                        values.retain(|value, _| !due.contains(value));
                        if values.is_empty() {
                            added.remove(&name);
                        }
                        info!(key = %key, "key {key}: the challenge of {name}, which its client left, is removed, an hour after it was written");
                    }
                    Err(error) => {
                        for value in &due {
                            values.insert(
                                value.clone(),
                                (now + RETRY.as_secs()).saturating_sub(expiry),
                            );
                        }
                        drop(added);
                        warn!(key = %key, "key {key}: the challenge of {name}, which its client left, could not be removed: {error}. It is tried again in a minute");
                    }
                }
            }
            self.save();
        }
    }
}

/// A challenge's name of a file, in lower case: none, of another name.
fn challenge_name(name: &str) -> Option<Name> {
    Name::from_ascii(name)
        .ok()
        .map(|owner| owner.to_lowercase())
        .filter(|owner| owner.to_ascii().starts_with("_acme-challenge."))
}

/// A file of challenges: none is one with nothing added.
fn read_written(file: &Path) -> Result<WrittenFile, String> {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(WrittenFile::default());
        }
        Err(error) => return Err(format!("{} can't be read: {error}", file.display())),
    };
    serde_json::from_str(&text).map_err(|error| {
        format!(
            "{} is not the challenges as ipv6ddns writes them: {error}. Remove it, and the TXT records of _acme-challenge its client left at the zone",
            file.display()
        )
    })
}

/// A name as a file's name has it: what a file can't have is `_`.
pub(crate) fn plain(text: &str) -> String {
    text.trim_end_matches('.')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The file of a permission of challenges: of its resolver, its key, its zone and its names,
/// which a short hash stands for. Another order of the permissions is the same file, and
/// other names another.
pub fn challenges_file(
    state_dir: &Path,
    resolver: &str,
    key: &str,
    zone: &str,
    names: &[String],
) -> PathBuf {
    use sha1::Digest;
    let names: BTreeSet<String> = names
        .iter()
        .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
        .collect();
    let digest = sha1::Sha1::digest(names.into_iter().collect::<Vec<_>>().join(",").as_bytes());
    let hash: String = digest[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    state_dir.join(format!(
        "challenges-{},{},{},{hash}.json",
        plain(resolver),
        plain(key),
        plain(zone)
    ))
}

/// Removes the files of challenges in `state_dir` that no permission uses: of a key or a
/// permission removed, or whose names changed. The values one lists are removed from its
/// zone first, when that is still one of `zones`; one that can't be is said, and its file kept
/// for the next start.
pub async fn remove_unused(
    state_dir: PathBuf,
    used: BTreeSet<PathBuf>,
    zones: indexmap::IndexMap<String, Arc<dyn Provider>>,
) {
    let Ok(entries) = std::fs::read_dir(&state_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with("challenges-") || !name.ends_with(".json") || used.contains(&file) {
            continue;
        }
        let mut removed = true;
        match read_written(&file) {
            Ok(read) => {
                for (name, values) in &read.names {
                    let values: BTreeSet<String> = values.keys().cloned().collect();
                    let Some(full) = challenge_name(name).as_ref().and_then(fqdn) else {
                        continue;
                    };
                    let Some(provider) = zones.get(&read.zone) else {
                        warn!(
                            "{}: no permission uses it, and its zone {} is not in zones any more: the TXT records of {full} it lists stay there, {}",
                            file.display(),
                            read.zone,
                            values.into_iter().collect::<Vec<_>>().join(", ")
                        );
                        continue;
                    };
                    if let Err(error) =
                        change_texts(provider.as_ref(), &full, &values, &BTreeSet::new(), &values)
                            .await
                    {
                        warn!(
                            "{}: no permission uses it, and the TXT records of {full} it lists could not be removed from the zone {}: {error}. It is tried again at the next start",
                            file.display(),
                            read.zone
                        );
                        removed = false;
                    }
                }
            }
            // One of another shape, as an older version wrote: what it lists is not known.
            Err(_) => info!(
                "{}: no permission uses it, and it is removed",
                file.display()
            ),
        }
        if removed && let Err(error) = std::fs::remove_file(&file) {
            warn!(
                "{} can't be removed: {error}. Is state_dir a folder ipv6ddns can write?",
                file.display()
            );
        }
    }
}

pub struct KeyAtWork {
    pub name: String,
    key: Key,
    /// Where it may be used from: none, of one that is used from where the resolver answers.
    allow: Option<Allow>,
    /// Each permission, with the names it keeps: none but of names, as a challenge's records
    /// are the provider's and the addresses the push source's.
    grants: Vec<(Grant, Arc<Held>)>,
    applied: AtomicU64,
    refused: AtomicU64,
    last: AtomicU64,
    /// When it last made the provider of a challenge write or read, within the minute.
    recent: std::sync::Mutex<VecDeque<Instant>>,
}

impl KeyAtWork {
    /// Whether it may make the provider of a challenge work once more this minute: an update
    /// and a read of the provider count alike.
    fn once_more(&self) -> bool {
        let mut recent = self
            .recent
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = Instant::now();
        while recent
            .front()
            .is_some_and(|at| now.duration_since(*at) > Duration::from_secs(60))
        {
            recent.pop_front();
        }
        if recent.len() >= A_MINUTE {
            return false;
        }
        recent.push_back(now);
        true
    }

    /// A key, with the challenges and the names its permissions kept before a restart.
    pub fn new(
        name: &str,
        secret: Vec<u8>,
        allow: Option<Allow>,
        grants: Vec<Grant>,
    ) -> Result<Self, String> {
        let mut with_stores = Vec::new();
        for grant in grants {
            let names = match &grant {
                Grant::Challenges { written, .. } => {
                    written.load()?;
                    Names::default()
                }
                Grant::Names {
                    origin,
                    file: Some(file),
                    ..
                } => load_names(file, origin)?,
                _ => Names::default(),
            };
            let held = Held {
                names: Mutex::new(names),
                wake: Notify::new(),
            };
            with_stores.push((grant, Arc::new(held)));
        }
        Ok(Self {
            name: name.to_string(),
            key: Key::new(name, secret)?,
            allow,
            grants: with_stores,
            applied: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            last: AtomicU64::new(0),
            recent: std::sync::Mutex::default(),
        })
    }

    /// The tasks that remove the challenges its clients left, and the names whose lease is
    /// over, until `stop`: one of each permission of challenges or of names.
    pub fn expiries(
        &self,
        stop: &CancellationToken,
    ) -> Vec<Pin<Box<dyn Future<Output = ()> + Send + 'static>>> {
        self.grants
            .iter()
            .filter_map(|(grant, held)| match grant {
                Grant::Challenges {
                    provider, written, ..
                } => Some(Box::pin(Arc::clone(written).expire(
                    self.name.clone(),
                    Arc::clone(provider),
                    stop.clone(),
                ))
                    as Pin<Box<dyn Future<Output = ()> + Send>>),
                Grant::Names {
                    reports,
                    reporter,
                    file,
                    ..
                } => Some(Box::pin(Arc::clone(held).expire(
                    self.name.clone(),
                    reports.clone(),
                    reporter.clone(),
                    file.clone(),
                    stop.clone(),
                ))),
                Grant::Addresses { .. } => None,
            })
            .collect()
    }
}

/// The keys of a resolver.
pub struct Updates {
    pub keys: Vec<KeyAtWork>,
    /// Where the keys without their own may be used from.
    pub allow: Option<Allow>,
}

/// What a message signed, or an update, came to.
pub enum Handled {
    /// It is answered: nothing more is done.
    Reply(Vec<u8>),
    /// A query of a key that is believed, about a name that is not the key's: it is answered
    /// as any other, and the answer signed with the key at that place.
    Sign(usize, Vec<u8>),
    /// It is no one's: answered as any other.
    No,
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn fqdn(name: &Name) -> Option<Fqdn> {
    name.to_ascii().trim_end_matches('.').parse().ok()
}

/// Whether a name is one a host can have: one label below the zone, and no wildcard. A DHCP
/// server sends no other, and any other is refused.
fn of_a_host(name: &Name, origin: &Name) -> bool {
    origin.zone_of(name)
        && name.iter().count() == origin.iter().count() + 1
        && name
            .iter()
            .next()
            .is_some_and(|label| !label.contains(&b'*'))
}

/// The host's own name: the name's first label.
fn host_of(name: &Name) -> String {
    name.iter()
        .next()
        .map(|label| String::from_utf8_lossy(label).to_lowercase())
        .unwrap_or_default()
}

/// The file of a permission of names: of its key and its zone.
pub fn names_file(state_dir: &Path, key: &str, zone: &Name) -> PathBuf {
    state_dir.join(format!(
        "names-{},{}.json",
        plain(key),
        plain(&zone.to_ascii())
    ))
}

/// The names a permission of names keeps: each name's records, and its lease.
#[derive(Default)]
struct Names {
    records: Store,
    leases: BTreeMap<Name, Lease>,
}

/// How long a name lasts: a lease after its server last sent it.
#[derive(Clone, Copy)]
struct Lease {
    /// The second, of the clock of the wall, the server last sent the name: what the file has.
    sent: u64,
    /// The TTL it was sent with.
    ttl: u32,
    until: tokio::time::Instant,
}

impl Lease {
    /// A name sent now, with that TTL.
    fn now(ttl: u32) -> Self {
        Self {
            sent: seconds_now(),
            ttl,
            until: tokio::time::Instant::now() + lease_of(ttl),
        }
    }

    /// What is left of it.
    fn left(&self) -> Duration {
        self.until
            .saturating_duration_since(tokio::time::Instant::now())
    }
}

/// How long a name sent with that TTL lasts: three times it, a minute at the least. A TTL with
/// its highest bit set is zero, as RFC 2181 has it. At most three times 2^31 seconds, which
/// an Instant holds whole.
fn lease_of(ttl: u32) -> Duration {
    let ttl = if ttl > i32::MAX.unsigned_abs() {
        0
    } else {
        ttl
    };
    (Duration::from_secs(u64::from(ttl)) * TTLS_A_LEASE).max(SHORTEST_LEASE)
}

/// What a permission holds: the names of a permission of names, and nothing of the others.
struct Held {
    names: Mutex<Names>,
    /// Told at each change, for the next expiry to be counted again.
    wake: Notify,
}

/// The names an update sends, each with its TTL: those it adds a record to. The TTL is that of
/// the addresses it adds, else of what it adds.
fn sent(read: &Update<'_>) -> BTreeMap<Name, u32> {
    let mut ttls: BTreeMap<Name, (Option<u32>, u32)> = BTreeMap::new();
    for record in read.changes {
        if record.dns_class != DNSClass::IN {
            continue;
        }
        let (of_address, any) = ttls.entry(record.name.to_lowercase()).or_default();
        *any = (*any).max(record.ttl);
        if matches!(record.record_type(), RecordType::A | RecordType::AAAA) {
            *of_address = Some(of_address.unwrap_or(0).max(record.ttl));
        }
    }
    ttls.into_iter()
        .map(|(name, (of_address, any))| (name, of_address.unwrap_or(any)))
        .collect()
}

/// A file of names: each name's records, as they go on the wire, in base64, and when its
/// server last sent it, with what TTL.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct NamesFile {
    names: BTreeMap<String, NameKept>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct NameKept {
    records: Vec<String>,
    sent: u64,
    ttl: u32,
}

/// The names a file kept, with what is left of their lease: none, without one. A name whose
/// lease ended before is left out.
fn load_names(file: &Path, origin: &Name) -> Result<Names, String> {
    let text = match std::fs::read_to_string(file) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Names::default());
        }
        Err(error) => return Err(format!("{} can't be read: {error}", file.display())),
    };
    let wrong = |what: &str| {
        format!(
            "{}: {what} is not what ipv6ddns writes there. Remove the file: the DHCP server's names come again as it sends them",
            file.display()
        )
    };
    let read: NamesFile = serde_json::from_str(&text).map_err(|error| wrong(&error.to_string()))?;
    let (now, wall) = (tokio::time::Instant::now(), seconds_now());
    let mut names = Names::default();
    for (name, kept) in read.names {
        let owner = Name::from_ascii(&name)
            .map_err(|_| wrong(&name))?
            .to_lowercase();
        if !of_a_host(&owner, origin) {
            return Err(wrong(&name));
        }
        let mut records = Vec::new();
        for record in kept.records {
            let read = base64::engine::general_purpose::STANDARD
                .decode(&record)
                .ok()
                .and_then(|bytes| Record::from_bytes(&bytes).ok())
                .filter(|read| read.name.to_lowercase() == owner)
                .ok_or_else(|| wrong(&record))?;
            records.push(read);
        }
        // A `sent` ahead of the clock (one set back since) counts as now: the name gets its
        // whole lease again, and never more.
        let left = lease_of(kept.ttl)
            .checked_sub(Duration::from_secs(wall.saturating_sub(kept.sent)))
            .filter(|left| !left.is_zero());
        let Some(left) = left.filter(|_| !records.is_empty()) else {
            continue;
        };
        names.records.insert(owner.clone(), records);
        let lease = Lease {
            sent: kept.sent,
            ttl: kept.ttl,
            until: now + left,
        };
        names.leases.insert(owner, lease);
    }
    Ok(names)
}

fn save_names(file: &Path, names: &Names) -> Result<(), String> {
    let mut kept = NamesFile::default();
    for (name, records) in &names.records {
        let mut all = Vec::new();
        for record in records {
            let bytes = record.to_bytes().map_err(|error| error.to_string())?;
            all.push(base64::engine::general_purpose::STANDARD.encode(bytes));
        }
        let lease = names.leases.get(name);
        let name_kept = NameKept {
            records: all,
            sent: lease.map_or_else(seconds_now, |lease| lease.sent),
            ttl: lease.map_or(0, |lease| lease.ttl),
        };
        kept.names.insert(name.to_string(), name_kept);
    }
    let text = serde_json::to_string(&kept).map_err(|error| error.to_string())?;
    // Synced before it is renamed: a power cut can't leave it empty, which would stop the start.
    crate::acme::write_whole(file, &text).map_err(|error| {
        format!(
            "the names can't be kept in {}: {error}. Is state_dir a folder ipv6ddns can write?",
            file.display()
        )
    })
}

/// The addresses of records.
fn addresses(records: &[Record]) -> Vec<IpAddr> {
    records
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
            _ => None,
        })
        .collect()
}

/// The records of a name at those addresses, as a store has them.
fn records_at(name: &Name, addresses: &BTreeSet<IpAddr>) -> Store {
    let records: Vec<Record> = addresses
        .iter()
        .map(|ip| {
            let data = match ip {
                IpAddr::V4(v4) => RData::A((*v4).into()),
                IpAddr::V6(v6) => RData::AAAA((*v6).into()),
            };
            Record::from_rdata(name.clone(), 0, data)
        })
        .collect();
    if records.is_empty() {
        Store::new()
    } else {
        Store::from([(name.clone(), records)])
    }
}

/// Tells the discovery a name, at each of its addresses, for what is left of its lease: the
/// host of each has it, now or when it is found.
async fn tell_name(
    reports: &discovery::Reports,
    reporter: &discovery::Reporter,
    name: &Name,
    records: &[Record],
    left: Duration,
) {
    // Zero would say goodbye: a lease just over goes by its expiry.
    if left.is_zero() {
        return;
    }
    for ip in addresses(records) {
        let claim = discovery::Claim {
            name: host_of(name),
            origin: discovery::NameOrigin::Reported {
                by: reporter.clone(),
                from: None,
            },
            whose: discovery::Whose::Address(ip),
            lifetime: Some(left),
        };
        reports.tell(discovery::Event::Name(claim)).await;
    }
}

/// Tells the discovery that a DHCP server no longer gives a name: it goes at once.
async fn untell_name(reports: &discovery::Reports, reporter: &discovery::Reporter, name: &Name) {
    let origin = discovery::NameOrigin::Reported {
        by: reporter.clone(),
        from: None,
    };
    reports
        .tell(discovery::Event::Unnamed {
            name: host_of(name),
            origin,
        })
        .await;
}

impl Held {
    /// Tells the discovery each name kept, for what is left of its lease, and takes each away
    /// when its lease is over, until `stop`: its server didn't send it again in time, nor
    /// delete it.
    async fn expire(
        self: Arc<Self>,
        key: String,
        reports: discovery::Reports,
        reporter: discovery::Reporter,
        file: Option<PathBuf>,
        stop: CancellationToken,
    ) {
        {
            let names = self.names.lock().await;
            for (name, records) in &names.records {
                if let Some(lease) = names.leases.get(name) {
                    tell_name(&reports, &reporter, name, records, lease.left()).await;
                }
            }
        }
        loop {
            let next = self
                .names
                .lock()
                .await
                .leases
                .values()
                .map(|lease| lease.until)
                .min();
            // A wake between `next` and here is kept: every waker calls notify_one, whose
            // permit stays until this waits.
            tokio::select! {
                () = stop.cancelled() => return,
                () = self.wake.notified() => continue,
                () = async {
                    match next {
                        Some(at) => tokio::time::sleep_until(at).await,
                        None => std::future::pending().await,
                    }
                } => {}
            }
            let mut names = self.names.lock().await;
            let now = tokio::time::Instant::now();
            let due: Vec<Name> = names
                .leases
                .iter()
                .filter(|(_, lease)| lease.until <= now)
                .map(|(name, _)| name.clone())
                .collect();
            if due.is_empty() {
                continue;
            }
            for name in &due {
                names.records.remove(name);
                names.leases.remove(name);
            }
            if let Some(file) = &file
                && let Err(error) = save_names(file, &names)
            {
                warn!(key = %key, "key {key}: {error}");
            }
            drop(names);
            for name in due {
                untell_name(&reports, &reporter, &name).await;
                info!(key = %key, "key {key}: the name {name} is removed: its DHCP server did not send it again within its lease, three times its TTL, nor delete it");
            }
        }
    }
}

impl Updates {
    fn keys(&self) -> Vec<Key> {
        self.keys.iter().map(|key| key.key.clone()).collect()
    }

    /// Takes a message of a client. `signable` is whether it came by a transport whose
    /// signatures are checked, `of_resolver` whether the client is one the resolver answers,
    /// and `limit` the most an answer over UDP has.
    pub async fn handle(
        &self,
        bytes: &[u8],
        message: &Message,
        client: IpAddr,
        signable: bool,
        of_resolver: bool,
        limit: Option<usize>,
    ) -> Handled {
        let update = message.metadata.op_code == OpCode::Update;
        let unsigned = |code: ResponseCode| {
            Handled::Reply(resolver::wire(
                &resolver::update::replied(message, code),
                limit,
            ))
        };
        // Before any key is looked at: a signature over HTTPS or QUIC is never believed.
        if message.signature.is_some() && !signable {
            if first_told(client, Refusal::NotSignable) {
                warn!(%client, "an update, or a signed query, came over HTTPS or QUIC, where signatures are not checked: it is refused, and others of this client are refused without a word. Send it over plain DNS, or DNS over TLS");
            }
            return unsigned(ResponseCode::Refused);
        }
        let now = seconds_now();
        let (at, mac) = match resolver::update::signed(bytes, message, &self.keys(), now) {
            Signed::No if update => {
                if first_told(client, Refusal::Unsigned) {
                    warn!(%client, "an update that is not signed is refused, and others of this client without a word: a client signs with a key of updates.keys");
                }
                return unsigned(ResponseCode::Refused);
            }
            Signed::No => return Handled::No,
            Signed::Refused(reply) => {
                if first_told(client, Refusal::BadSignature) {
                    warn!(%client, "a message signed with a key that is not known, a wrong signature, or a clock more than five minutes apart is refused, and others of this client without a word");
                }
                return Handled::Reply(reply);
            }
            Signed::By(at, mac) => (at, mac),
        };
        let key = &self.keys[at];
        let signed = |reply: &Message| {
            Handled::Reply(resolver::update::sign(
                reply,
                &key.key,
                mac.clone(),
                now,
                limit,
            ))
        };
        let refuse = |why: String| {
            key.refused.fetch_add(1, Ordering::Relaxed);
            warn!(key = %key.name, %client, "key {}: refused: {why}", key.name);
            signed(&resolver::update::replied(message, ResponseCode::Refused))
        };
        let allowed = match key.allow.as_ref().or(self.allow.as_ref()) {
            Some(allow) => allows(allow, client),
            None => of_resolver,
        };
        if !allowed {
            return refuse(format!("{client} is not where the key may be used from"));
        }
        if !update {
            return match self.about(key, message).await {
                Some(reply) => signed(&reply),
                None => Handled::Sign(at, mac),
            };
        }
        let read = match Update::read(message) {
            Ok(read) => read,
            Err(code) => {
                key.refused.fetch_add(1, Ordering::Relaxed);
                warn!(key = %key.name, %client, "key {}: an update that RFC 2136 doesn't allow, or of a name outside its zone: {code}", key.name);
                return signed(&resolver::update::replied(message, code));
            }
        };
        // The first permission that holds all of it: one message can't change records of two.
        let touched = read.touched();
        let mut granted = None;
        for (grant, held) in &key.grants {
            let (origin, names) = match grant.scope().await {
                Ok(scope) => scope,
                Err(error) => {
                    warn!(key = %key.name, "key {}: {error}", key.name);
                    continue;
                }
            };
            let holds = origin == read.zone
                && touched.iter().all(|(name, kind)| {
                    grant.types().contains(kind)
                        && match &names {
                            Some(names) => names.contains(name),
                            None => of_a_host(name, &origin),
                        }
                });
            if holds {
                granted = Some((grant, held));
                break;
            }
        }
        let Some((grant, held)) = granted else {
            return refuse(format!(
                "an update of the zone {} has a record that is of none of its permissions",
                read.zone
            ));
        };
        if matches!(grant, Grant::Challenges { .. }) && !key.once_more() {
            return refuse(format!(
                "more than {A_MINUTE} updates or reads of challenges in a minute"
            ));
        }
        let changed = match grant {
            Grant::Challenges {
                provider, written, ..
            } => change_challenges(provider.as_ref(), written, &read).await,
            Grant::Addresses { name, push, .. } => change_addresses(name, push, &read),
            Grant::Names {
                reports,
                reporter,
                file,
                ..
            } => change_names(held, reports, reporter, file.as_deref(), &read).await,
        };
        let changed = match changed {
            Ok(changed) => changed,
            Err(Failed::Prerequisite(code)) => {
                info!(key = %key.name, %client, "key {}: an update whose prerequisite doesn't hold: {code}", key.name);
                return signed(&resolver::update::replied(message, code));
            }
            Err(Failed::Write(error)) => {
                warn!(key = %key.name, %client, "key {}: an update could not be written, and changed nothing: {error}", key.name);
                return signed(&resolver::update::replied(message, ResponseCode::ServFail));
            }
        };
        key.applied.fetch_add(1, Ordering::Relaxed);
        key.last.store(now, Ordering::Relaxed);
        let names: Vec<String> = changed.iter().map(ToString::to_string).collect();
        info!(key = %key.name, %client, "key {}: an update of its {} changed {}", key.name, grant.told(), if names.is_empty() { "nothing".to_string() } else { names.join(", ") });
        signed(&resolver::update::replied(message, ResponseCode::NoError))
    }

    /// The answer, with authority, to a signed query about a name of the key's: how its
    /// client finds the zone to update. None, of any other name.
    async fn about(&self, key: &KeyAtWork, message: &Message) -> Option<Message> {
        let question = message.queries.first()?;
        let asked = question.name().to_lowercase();
        for (grant, held) in &key.grants {
            let Ok((origin, names)) = grant.scope().await else {
                continue;
            };
            if !origin.zone_of(&asked) {
                continue;
            }
            // A name of the key's, or one between it and the zone.
            let own = names.as_ref().is_none_or(|names| names.contains(&asked));
            let between = names
                .as_ref()
                .is_some_and(|names| names.iter().any(|name| asked.zone_of(name)));
            if !own && !between {
                continue;
            }
            let mut reply = resolver::update::replied(message, ResponseCode::NoError);
            reply.metadata.authoritative = true;
            reply.metadata.recursion_desired = message.metadata.recursion_desired;
            let soa = resolver::soa_of(&origin);
            let kind = question.query_type();
            if kind == RecordType::SOA {
                // The zone's SOA at the zone, and no data, with the SOA, below it.
                if asked == origin {
                    reply.answers.push(soa)
                } else {
                    reply.authorities.push(soa)
                }
                return Some(reply);
            }
            // Of another type, only a name the key may change is the key's: the names between
            // are the world's.
            if !own || asked == origin {
                continue;
            }
            let records: Vec<Record> = match grant {
                // What the name has at the provider, whoever wrote it.
                Grant::Challenges {
                    provider, written, ..
                } => match fqdn(&asked) {
                    Some(full) if kind == RecordType::TXT => {
                        if !key.once_more() {
                            key.refused.fetch_add(1, Ordering::Relaxed);
                            warn!(key = %key.name, "key {}: refused: more than {A_MINUTE} updates or reads of challenges in a minute", key.name);
                            return Some(resolver::update::replied(message, ResponseCode::Refused));
                        }
                        match texts_at(provider.as_ref(), &full, &written.values(&asked)).await {
                            Ok((values, _)) => records_of(&asked, &values),
                            Err(error) => {
                                warn!(key = %key.name, "key {}: the TXT records of {full} can't be read: {error}", key.name);
                                return Some(resolver::update::replied(
                                    message,
                                    ResponseCode::ServFail,
                                ));
                            }
                        }
                    }
                    _ => Vec::new(),
                },
                // What the push source has, whoever sent it.
                Grant::Addresses { name, push, .. } => records_at(name, &push.addresses())
                    .remove(&asked)
                    .unwrap_or_default(),
                Grant::Names { .. } => held
                    .names
                    .lock()
                    .await
                    .records
                    .get(&asked)
                    .cloned()
                    .unwrap_or_default(),
            };
            let records: Vec<Record> = records
                .into_iter()
                .filter(|record| record.record_type() == kind)
                .collect();
            if records.is_empty() {
                reply.authorities.push(soa);
            }
            reply.answers = records;
            return Some(reply);
        }
        None
    }

    /// A reply to a signed query that was answered as any other, signed with its key.
    pub fn sign(&self, at: usize, reply: &Message, mac: Vec<u8>, limit: Option<usize>) -> Vec<u8> {
        match self.keys.get(at) {
            Some(key) => resolver::update::sign(reply, &key.key, mac, seconds_now(), limit),
            None => resolver::wire(reply, limit),
        }
    }

    /// Each key, for `/status.json`.
    pub fn status(&self) -> Value {
        let keys: serde_json::Map<String, Value> = self
            .keys
            .iter()
            .map(|key| {
                let last = key.last.load(Ordering::Relaxed);
                let grants: Vec<&str> = key.grants.iter().map(|(grant, _)| grant.told()).collect();
                let value = json!({
                    "permissions": grants,
                    "applied": key.applied.load(Ordering::Relaxed),
                    "refused": key.refused.load(Ordering::Relaxed),
                    "last_update_seconds_ago": (last > 0).then(|| seconds_now().saturating_sub(last)),
                });
                (key.name.clone(), value)
            })
            .collect();
        Value::Object(keys)
    }
}

/// An update of challenges, made of what the provider has of each name it touches: its
/// prerequisites are checked against that, and each value it adds or deletes is added to it or
/// taken out of it, so that the values of another writer of the name stay. A deletion of all
/// of a name's TXT records, or of all its records, takes out the values this permission added:
/// the others are not the key's. Several names, of which one fails, put back those written
/// before it, so that nothing is changed, as far as the provider lets.
async fn change_challenges(
    provider: &dyn Provider,
    written: &Written,
    read: &Update<'_>,
) -> Result<BTreeSet<Name>, Failed> {
    let _one = TEXTS.lock().await;
    let mut had: BTreeMap<Name, (Fqdn, BTreeSet<String>, bool)> = BTreeMap::new();
    for (name, _) in read.touched() {
        if had.contains_key(&name) {
            continue;
        }
        let full = fqdn(&name)
            .ok_or_else(|| Failed::Write(format!("{name} is no name a provider takes")))?;
        let (values, was_read) = texts_at(provider, &full, &written.values(&name))
            .await
            .map_err(|error| Failed::Write(format!("the challenge of {full}: {error}")))?;
        had.insert(name, (full, values, was_read));
    }
    let store: Store = had
        .iter()
        .filter(|(_, (_, values, _))| !values.is_empty())
        .map(|(name, (_, values, _))| (name.clone(), records_of(name, values)))
        .collect();
    read.holds(&store).map_err(Failed::Prerequisite)?;
    let mut has: BTreeMap<Name, BTreeSet<String>> = had
        .iter()
        .map(|(name, (_, values, _))| (name.clone(), values.clone()))
        .collect();
    for record in read.changes {
        let name = record.name.to_lowercase();
        let Some(values) = has.get_mut(&name) else {
            continue;
        };
        match (record.dns_class, &record.data) {
            (DNSClass::IN, RData::TXT(text)) => {
                values.insert(text_of(text));
            }
            (DNSClass::NONE, RData::TXT(text)) => {
                values.remove(&text_of(text));
            }
            (DNSClass::ANY, _) => {
                let own = written.values(&name);
                values.retain(|value| !own.contains(value));
            }
            _ => {}
        }
    }
    let changed: BTreeSet<Name> = has
        .iter()
        .filter(|(name, values)| had[*name].1 != **values)
        .map(|(name, _)| name.clone())
        .collect();
    let mut done: Vec<&Name> = Vec::new();
    for name in &changed {
        let full = &had[name].0;
        if let Err(error) = provider.set(full, &Values::Text(has[name].clone())).await {
            for name in done {
                let (full, was, _) = &had[name];
                if let Err(error) = provider.set(full, &Values::Text(was.clone())).await {
                    warn!(
                        "the challenge of {full} could not be put back as it was before an update that failed: {error}. Its client is told the update failed, and removes it, or sends it again"
                    );
                }
            }
            return Err(Failed::Write(format!("the challenge of {full}: {error}")));
        }
        done.push(name);
    }
    let mut sent: BTreeMap<Name, BTreeSet<String>> = BTreeMap::new();
    for record in read.changes {
        if let (DNSClass::IN, RData::TXT(text)) = (record.dns_class, &record.data) {
            sent.entry(record.name.to_lowercase())
                .or_default()
                .insert(text_of(text));
        }
    }
    let now = seconds_now();
    for (name, (_, was, was_read)) in &had {
        let sent = sent.remove(name).unwrap_or_default();
        written.note(name, was, &has[name], &sent, *was_read, now);
    }
    written.save();
    written.wake.notify_one();
    Ok(changed)
}

/// An update of addresses, made of what the push source has, whoever sent it: a router's
/// `/nic/update` or a run before a restart. Its prerequisites are checked against that, and
/// what it adds or deletes changes it: what it doesn't name stays as it is.
fn change_addresses(
    name: &Name,
    push: &sources::Push,
    read: &Update<'_>,
) -> Result<BTreeSet<Name>, Failed> {
    let mut changed = BTreeSet::new();
    push.change(|before| {
        let mut store = records_at(name, before);
        read.holds(&store).map_err(Failed::Prerequisite)?;
        changed = read.apply(&mut store);
        let after = store
            .get(name)
            .map(|records| addresses(records).into_iter().collect())
            .unwrap_or_default();
        // The addresses it sends again start their lifetime again.
        let renewed: Vec<Record> = read
            .changes
            .iter()
            .filter(|record| record.dns_class == DNSClass::IN)
            .cloned()
            .collect();
        Ok((after, addresses(&renewed).into_iter().collect()))
    })?;
    Ok(changed)
}

/// An update of a DHCP server's names. What it changes is written to the file first, and one
/// that can't be written changes nothing. Each name it sends starts its lease again, of the TTL
/// it sends: its addresses are told the discovery for that long.
async fn change_names(
    held: &Held,
    reports: &discovery::Reports,
    reporter: &discovery::Reporter,
    file: Option<&Path>,
    read: &Update<'_>,
) -> Result<BTreeSet<Name>, Failed> {
    // One update of a permission at a time: what it changes is written before the next.
    let mut names = held.names.lock().await;
    read.holds(&names.records).map_err(Failed::Prerequisite)?;
    let mut records = names.records.clone();
    let changed = read.apply(&mut records);
    let mut leases = names.leases.clone();
    let sent = sent(read);
    for (name, ttl) in &sent {
        leases.insert(name.clone(), Lease::now(*ttl));
    }
    // Every name added has a lease, as each IN record is in `sent`, and none outlives its
    // records: the expiry of a lease takes both away.
    leases.retain(|name, _| records.contains_key(name));
    let after = Names { records, leases };
    if let Some(file) = file {
        save_names(file, &after).map_err(Failed::Write)?;
    }
    let before = std::mem::replace(&mut *names, after);
    let of = |store: &Store, name: &Name| store.get(name).cloned().unwrap_or_default();
    let told: BTreeSet<&Name> = changed.iter().chain(sent.keys()).collect();
    for name in told {
        let now = of(&names.records, name);
        let addresses_now = addresses(&now);
        // A name deleted, or that lost an address, goes at once: and comes again at the
        // addresses it still has.
        if addresses(&of(&before.records, name))
            .iter()
            .any(|ip| !addresses_now.contains(ip))
        {
            untell_name(reports, reporter, name).await;
        }
        if let Some(lease) = names.leases.get(name) {
            tell_name(reports, reporter, name, &now, lease.left()).await;
        }
    }
    drop(names);
    held.wake.notify_one();
    Ok(changed)
}

#[cfg(test)]
pub(crate) mod testing {
    use std::collections::{BTreeMap, BTreeSet};
    use std::sync::Mutex;

    use providers::{Error, Provider, Values};
    use values::Fqdn;

    /// A provider of the zone example.com that keeps the TXT records it is told, and fails
    /// when told to: at every name, or at one. A `blind` one can't read them, as Duck DNS.
    #[derive(Default)]
    pub struct Kept {
        pub texts: Mutex<BTreeMap<String, BTreeSet<String>>>,
        pub fails: Mutex<bool>,
        pub fails_at: Mutex<Option<String>>,
        pub blind: bool,
    }

    impl Kept {
        /// The TXT records of a name.
        pub fn of(&self, name: &str) -> Vec<String> {
            self.texts
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl Provider for Kept {
        async fn zone(&self) -> Result<Fqdn, Error> {
            Ok("example.com".parse().unwrap())
        }

        async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
            let at = self.fails_at.lock().unwrap().clone();
            if *self.fails.lock().unwrap() || at.is_some_and(|at| at == name.to_string()) {
                return Err(Error::new("the provider is down"));
            }
            if let Values::Text(texts) = values {
                self.texts
                    .lock()
                    .unwrap()
                    .insert(name.to_string(), texts.clone());
            }
            Ok(())
        }

        fn writes_text(&self) -> bool {
            true
        }

        async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
            Ok((!self.blind).then(|| {
                self.texts
                    .lock()
                    .unwrap()
                    .get(name.as_str())
                    .cloned()
                    .unwrap_or_default()
            }))
        }
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::rdata::{A, AAAA};
    use hickory_proto::rr::{DNSClass, TSigner};
    use tokio::sync::watch;

    use super::testing::Kept;
    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    /// A message of that operation about a zone or a name, signed as a client signs.
    fn signed(
        operation: OpCode,
        about: &str,
        kind: RecordType,
        changes: Vec<Record>,
        key: &str,
        secret: &[u8],
    ) -> Vec<u8> {
        use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
        let mut message = Message::new(77, MessageType::Query, operation);
        message.add_query(Query::query(name(about), kind));
        message.authorities = changes;
        let signer =
            TSigner::new(secret.to_vec(), TsigAlgorithm::HmacSha256, name(key), 300).unwrap();
        let (record, _) = signer.sign_message(&message, seconds_now()).unwrap();
        message.set_signature(record);
        message.to_vec().unwrap()
    }

    fn add(owner: &str, data: RData) -> Record {
        Record::from_rdata(name(owner), 300, data)
    }

    fn delete(owner: &str, kind: RecordType) -> Record {
        let mut record = Record::from_rdata(name(owner), 0, RData::Update0(kind));
        record.dns_class = DNSClass::ANY;
        record
    }

    fn text(value: &str) -> RData {
        RData::TXT(TXT::try_new([value.as_bytes().to_vec()].into_iter()).unwrap())
    }

    /// What a message came to: the code of its reply, its records, and whether it is signed.
    async fn send(updates: &Updates, bytes: &[u8], client: &str, signable: bool) -> String {
        let message = Message::from_vec(bytes).unwrap();
        match updates
            .handle(
                bytes,
                &message,
                client.parse().unwrap(),
                signable,
                true,
                None,
            )
            .await
        {
            Handled::No => "as any other".to_string(),
            Handled::Sign(..) => "as any other, signed".to_string(),
            Handled::Reply(reply) => {
                let reply = Message::from_vec(&reply).unwrap();
                let records: Vec<String> = reply
                    .answers
                    .iter()
                    .chain(&reply.authorities)
                    .map(|record| format!("{} {}", record.record_type(), record.name))
                    .collect();
                format!(
                    "{:?}{} [{}]",
                    reply.metadata.response_code,
                    if reply.signature.is_some() {
                        " signed"
                    } else {
                        ""
                    },
                    records.join(", ")
                )
            }
        }
    }

    /// The file of a test's challenges, in a folder of its own.
    fn kept_in(of: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-challenges-{of}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder.join("challenges-home,nas,public.json")
    }

    fn challenges(provider: &Arc<Kept>, of: &str) -> Updates {
        challenges_kept(provider, Written::new(kept_in(of), "public", EXPIRY))
    }

    fn challenges_kept(provider: &Arc<Kept>, written: Arc<Written>) -> Updates {
        let grant = Grant::Challenges {
            zone: "public".into(),
            spelled: vec!["nas.lan".into(), "*.lan".into()],
            provider: Arc::clone(provider) as Arc<dyn Provider>,
            resolved: tokio::sync::OnceCell::new(),
            written,
        };
        let allow: Allow = Arc::new(vec!["192.168.1.0/24".parse().unwrap()].into());
        Updates {
            keys: vec![KeyAtWork::new("nas", SECRET.to_vec(), Some(allow), vec![grant]).unwrap()],
            allow: None,
        }
    }

    #[tokio::test]
    async fn a_keys_allow_is_its_own_else_that_of_updates_else_the_resolvers() {
        let provider = Arc::new(Kept::default());
        let mut updates = challenges(&provider, "allow");
        let soa = signed(
            OpCode::Query,
            "_acme-challenge.nas.lan.example.com.",
            RecordType::SOA,
            vec![],
            "nas.",
            SECRET,
        );
        let message = Message::from_vec(&soa).unwrap();
        // Whether a client may use the key, and whether the resolver answers it.
        let used = async |updates: &Updates, client: &str, of_resolver: bool| match updates
            .handle(
                &soa,
                &message,
                client.parse().unwrap(),
                true,
                of_resolver,
                None,
            )
            .await
        {
            Handled::Reply(reply) => {
                Message::from_vec(&reply).unwrap().metadata.response_code != ResponseCode::Refused
            }
            _ => true,
        };
        // The key's own: wider than the resolver's, and narrower.
        assert!(used(&updates, "192.168.1.9", false).await);
        assert!(!used(&updates, "10.0.0.9", true).await);
        // Without it, that of updates.
        updates.keys[0].allow = None;
        updates.allow = Some(Arc::new(vec!["10.0.0.0/8".parse().unwrap()].into()));
        assert!(used(&updates, "10.0.0.9", false).await);
        assert!(!used(&updates, "192.168.1.9", true).await);
        // Without either, the resolver's.
        updates.allow = None;
        assert!(used(&updates, "192.168.1.9", true).await);
        assert!(!used(&updates, "192.168.1.9", false).await);
        let _ = std::fs::remove_dir_all(kept_in("allow").parent().unwrap());
    }

    #[tokio::test]
    async fn a_challenge_is_written_at_the_provider_before_it_is_answered() {
        let provider = Arc::new(Kept::default());
        let updates = challenges(&provider, "written");
        let challenge = "_acme-challenge.nas.lan.example.com.";
        let lan = "192.168.1.9";
        let update = |changes: Vec<Record>| {
            signed(
                OpCode::Update,
                "example.com.",
                RecordType::SOA,
                changes,
                "nas.",
                SECRET,
            )
        };

        // The client finds the zone first, with signed questions.
        let soa = |about: &str| {
            signed(
                OpCode::Query,
                about,
                RecordType::SOA,
                vec![],
                "nas.",
                SECRET,
            )
        };
        assert_eq!(
            send(&updates, &soa(challenge), lan, true).await,
            "NoError signed [SOA example.com.]",
            "no data, with the zone's SOA"
        );
        assert_eq!(
            send(&updates, &soa("lan.example.com."), lan, true).await,
            "NoError signed [SOA example.com.]",
            "a name between"
        );
        assert_eq!(
            send(&updates, &soa("example.com."), lan, true).await,
            "NoError signed [SOA example.com.]"
        );
        assert_eq!(
            send(&updates, &soa("www.example.com."), lan, true).await,
            "as any other, signed",
            "a name that is not the key's"
        );

        assert_eq!(
            send(
                &updates,
                &update(vec![add(challenge, text("token-1"))]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        assert_eq!(
            send(
                &updates,
                &update(vec![add(
                    "_ACME-challenge.nas.lan.example.com.",
                    text("token-2")
                )]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        let written = |provider: &Kept| {
            provider
                .texts
                .lock()
                .unwrap()
                .get("_acme-challenge.nas.lan.example.com")
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            written(&provider),
            ["token-1", "token-2"],
            "both of a certificate with two names of one challenge"
        );
        let txt = signed(
            OpCode::Query,
            challenge,
            RecordType::TXT,
            vec![],
            "nas.",
            SECRET,
        );
        assert_eq!(
            send(&updates, &txt, lan, true).await,
            format!("NoError signed [TXT {challenge}, TXT {challenge}]")
        );

        // The provider fails: nothing changed, here or there.
        *provider.fails.lock().unwrap() = true;
        assert_eq!(
            send(
                &updates,
                &update(vec![delete(challenge, RecordType::TXT)]),
                lan,
                true
            )
            .await,
            "ServFail signed []"
        );
        assert_eq!(
            send(&updates, &txt, lan, true).await.matches("TXT").count(),
            2
        );
        *provider.fails.lock().unwrap() = false;
        assert_eq!(
            send(
                &updates,
                &update(vec![delete(challenge, RecordType::TXT)]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        assert!(written(&provider).is_empty());
        assert_eq!(updates.status()["nas"]["applied"], 3);
    }

    fn update_of(changes: Vec<Record>) -> Vec<u8> {
        signed(
            OpCode::Update,
            "example.com.",
            RecordType::SOA,
            changes,
            "nas.",
            SECRET,
        )
    }

    #[tokio::test]
    async fn challenges_of_two_names_of_which_one_fails_put_back_the_other() {
        let provider = Arc::new(Kept::default());
        let file = kept_in("rollback");
        let updates = challenges_kept(&provider, Written::new(file.clone(), "public", EXPIRY));
        let (lan, nas) = (
            "_acme-challenge.lan.example.com",
            "_acme-challenge.nas.lan.example.com",
        );
        let lan_dot = format!("{lan}.");
        let nas_dot = format!("{nas}.");
        let both =
            |value: &str| update_of(vec![add(&lan_dot, text(value)), add(&nas_dot, text(value))]);
        assert_eq!(
            send(&updates, &both("old"), "192.168.1.9", true).await,
            "NoError signed []"
        );

        // The first is written, the second fails: the first is as it was.
        *provider.fails_at.lock().unwrap() = Some(nas.to_string());
        assert_eq!(
            send(&updates, &both("new"), "192.168.1.9", true).await,
            "ServFail signed []"
        );
        assert_eq!(provider.of(lan), ["old"]);
        assert_eq!(provider.of(nas), ["old"]);
        let kept = std::fs::read_to_string(&file).unwrap();
        assert!(!kept.contains("new"), "{kept}");

        // Of names that had none, it is none again.
        *provider.fails_at.lock().unwrap() = None;
        let removed = update_of(vec![
            delete(&lan_dot, RecordType::TXT),
            delete(&nas_dot, RecordType::TXT),
        ]);
        assert_eq!(
            send(&updates, &removed, "192.168.1.9", true).await,
            "NoError signed []"
        );
        assert!(!file.exists(), "the file of none is removed");
        *provider.fails_at.lock().unwrap() = Some(nas.to_string());
        assert_eq!(
            send(&updates, &both("new"), "192.168.1.9", true).await,
            "ServFail signed []"
        );
        assert!(provider.of(lan).is_empty());
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[tokio::test]
    async fn a_challenge_its_client_left_is_removed_after_its_time_a_restart_between_or_not() {
        let provider = Arc::new(Kept::default());
        let file = kept_in("expiry");
        let nas = "_acme-challenge.nas.lan.example.com";
        let stop = CancellationToken::new();
        let start = |expiry: Duration| {
            let updates = challenges_kept(&provider, Written::new(file.clone(), "public", expiry));
            for task in updates.keys[0].expiries(&stop) {
                tokio::spawn(task);
            }
            updates
        };
        let soon = |what: &'static str| {
            let provider = Arc::clone(&provider);
            async move {
                tokio::time::timeout(Duration::from_secs(10), async {
                    while !provider.of(nas).is_empty() {
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                })
                .await
                .unwrap_or_else(|_| panic!("{what}: the challenge is still there"));
            }
        };

        // Within the run: an update the client never takes back.
        let updates = start(Duration::from_secs(1));
        let left = update_of(vec![add(&format!("{nas}."), text("token"))]);
        assert_eq!(
            send(&updates, &left, "192.168.1.9", true).await,
            "NoError signed []"
        );
        assert_eq!(provider.of(nas), ["token"]);
        let kept = std::fs::read_to_string(&file).unwrap();
        assert!(kept.contains("token"), "{kept}");
        soon("within the run").await;
        assert!(!file.exists(), "the file of none is removed");
        let txt = signed(
            OpCode::Query,
            &format!("{nas}."),
            RecordType::TXT,
            vec![],
            "nas.",
            SECRET,
        );
        assert_eq!(
            send(&updates, &txt, "192.168.1.9", true).await,
            "NoError signed [SOA example.com.]",
            "nor is it answered"
        );

        // Across a restart: what was written an hour ago and more, by a run before.
        assert_eq!(
            send(&updates, &left, "192.168.1.9", true).await,
            "NoError signed []"
        );
        drop(updates);
        let mut kept: Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        kept["names"][&format!("{nas}.")]["token"] = json!(seconds_now() - 7200);
        std::fs::write(&file, kept.to_string()).unwrap();
        let updates = challenges_kept(&provider, Written::new(file.clone(), "public", EXPIRY));
        assert_eq!(
            send(&updates, &txt, "192.168.1.9", true).await,
            format!("NoError signed [TXT {nas}.]"),
            "what the run before wrote is the key's"
        );
        assert_eq!(provider.of(nas), ["token"]);
        for task in updates.keys[0].expiries(&stop) {
            tokio::spawn(task);
        }
        soon("after a restart").await;
        assert!(!file.exists());
        stop.cancel();
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    /// Waits until the provider has those values at the name, or panics after a while.
    async fn comes_to(provider: &Kept, at: &str, values: &[&str], what: &str) {
        let mut has = provider.of(at);
        for _ in 0..200 {
            if has == values {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            has = provider.of(at);
        }
        panic!("{what}: the provider has {has:?}, not {values:?}");
    }

    #[tokio::test]
    async fn an_expiry_removes_the_values_that_are_due_and_leaves_the_later_ones() {
        let at = "_acme-challenge.nas.example.com";
        let owner = name(&format!("{at}."));
        let provider = Arc::new(Kept::default());
        provider.texts.lock().unwrap().insert(
            at.to_string(),
            ["old", "new"].map(String::from).into_iter().collect(),
        );
        let file = kept_in("due");
        let written = Written::new(file.clone(), "public", Duration::from_secs(2));
        let now = seconds_now();
        let one = |value: &str| BTreeSet::from([value.to_string()]);
        written.note(
            &owner,
            &BTreeSet::new(),
            &one("old"),
            &BTreeSet::new(),
            false,
            now - 2,
        );
        written.note(
            &owner,
            &one("old"),
            &["old", "new"].map(String::from).into(),
            &BTreeSet::new(),
            false,
            now,
        );
        let stop = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&written).expire(
            "nas".into(),
            Arc::clone(&provider) as Arc<dyn Provider>,
            stop.clone(),
        ));
        comes_to(&provider, at, &["new"], "the older value is due").await;
        assert_eq!(written.values(&owner), one("new"));
        comes_to(&provider, at, &[], "then the later one").await;
        assert!(!file.exists(), "the file of none is removed");
        stop.cancel();
        task.await.unwrap();
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[tokio::test]
    async fn a_challenge_sent_again_starts_its_time_again() {
        let provider = Arc::new(Kept::default());
        let file = kept_in("again");
        let written = Written::new(file.clone(), "public", EXPIRY);
        let updates = challenges_kept(&provider, Arc::clone(&written));
        let nas = "_acme-challenge.nas.lan.example.com.";
        let owner = name(nas);
        let sent = update_of(vec![add(nas, text("token"))]);
        assert_eq!(
            send(&updates, &sent, "192.168.1.9", true).await,
            "NoError signed []"
        );
        let long_ago = seconds_now() - 3590;
        *written
            .added()
            .get_mut(&owner)
            .unwrap()
            .get_mut("token")
            .unwrap() = long_ago;
        assert_eq!(
            send(&updates, &sent, "192.168.1.9", true).await,
            "NoError signed []"
        );
        assert!(written.added()[&owner]["token"] > long_ago);
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[tokio::test]
    async fn a_value_written_again_while_its_removal_waited_stays() {
        let at = "_acme-challenge.nas.example.com";
        let owner = name(&format!("{at}."));
        let provider = Arc::new(Kept::default());
        let token = BTreeSet::from(["token".to_string()]);
        provider
            .texts
            .lock()
            .unwrap()
            .insert(at.to_string(), token.clone());
        let file = kept_in("again-waited");
        let written = Written::new(file.clone(), "public", Duration::from_secs(10));
        let none = BTreeSet::new();
        written.note(&owner, &none, &token, &none, false, seconds_now() - 10);
        // An update holds the lock: the removal, due, waits for it.
        let held = TEXTS.lock().await;
        let stop = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&written).expire(
            "nas".into(),
            Arc::clone(&provider) as Arc<dyn Provider>,
            stop.clone(),
        ));
        tokio::time::sleep(Duration::from_millis(200)).await;
        // Its client takes the value out and writes it again, now.
        written.note(&owner, &token, &none, &none, false, seconds_now());
        written.note(&owner, &none, &token, &token, false, seconds_now());
        drop(held);
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(provider.of(at), ["token"]);
        assert_eq!(written.values(&owner), token);
        stop.cancel();
        task.await.unwrap();
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[tokio::test]
    async fn an_expiry_that_fails_is_tried_again_until_it_is_done_and_not_after_the_stop() {
        let at = "_acme-challenge.nas.example.com";
        let owner = name(&format!("{at}."));
        let provider = Arc::new(Kept::default());
        let token = BTreeSet::from(["token".to_string()]);
        provider
            .texts
            .lock()
            .unwrap()
            .insert(at.to_string(), token.clone());
        *provider.fails.lock().unwrap() = true;
        let file = kept_in("retried");
        let written = Written::new(file.clone(), "public", Duration::from_secs(1));
        written.note(
            &owner,
            &BTreeSet::new(),
            &token,
            &BTreeSet::new(),
            false,
            seconds_now() - 1,
        );
        let stop = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&written).expire(
            "nas".into(),
            Arc::clone(&provider) as Arc<dyn Provider>,
            stop.clone(),
        ));
        // Failing past a retry or two: still the key's, to be removed.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert_eq!(provider.of(at), ["token"]);
        assert_eq!(written.values(&owner), token);
        *provider.fails.lock().unwrap() = false;
        comes_to(&provider, at, &[], "once the provider is back").await;
        assert!(written.values(&owner).is_empty());

        // After the stop, nothing is removed.
        stop.cancel();
        task.await.unwrap();
        written.note(
            &owner,
            &BTreeSet::new(),
            &token,
            &BTreeSet::new(),
            false,
            seconds_now() - 1,
        );
        provider
            .texts
            .lock()
            .unwrap()
            .insert(at.to_string(), token.clone());
        written.wake.notify_one();
        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert_eq!(provider.of(at), ["token"], "a removal after the stop");
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[tokio::test]
    async fn a_refusal_that_needs_no_key_is_told_once_a_client() {
        #[derive(Clone)]
        struct Writer(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let writer = Writer(Arc::default());
        let made = writer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || made.clone())
            .with_ansi(false)
            .finish();
        let _logged = tracing::subscriber::set_default(subscriber);
        let provider = Arc::new(Kept::default());
        let updates = challenges(&provider, "told-once");
        let mut unsigned = Message::new(1, MessageType::Query, OpCode::Update);
        unsigned.add_query(Query::query(name("example.com."), RecordType::SOA));
        let unsigned = unsigned.to_vec().unwrap();
        for client in ["192.0.2.71", "192.0.2.71", "192.0.2.71", "192.0.2.72"] {
            assert_eq!(send(&updates, &unsigned, client, true).await, "Refused []");
        }
        let log = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert_eq!(log.matches("not signed is refused").count(), 2, "{log}");
    }

    #[cfg(unix)]
    #[test]
    fn the_names_file_is_its_owners_alone() {
        use std::os::unix::fs::PermissionsExt;
        let file = kept_in("names-mode");
        save_names(&file, &Names::default()).unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    #[test]
    fn a_file_of_challenges_that_is_not_one_stops_the_start() {
        let file = kept_in("broken");
        std::fs::write(
            &file,
            r#"{"zone": "public", "names": {"www.example.com.": {"t": 1}}}"#,
        )
        .unwrap();
        let error = Written::new(file.clone(), "public", EXPIRY)
            .load()
            .err()
            .unwrap();
        assert!(
            error.contains("www.example.com. is no challenge's name. Remove it"),
            "{error}"
        );
        std::fs::write(&file, "not json").unwrap();
        let error = Written::new(file.clone(), "public", EXPIRY)
            .load()
            .err()
            .unwrap();
        assert!(
            error.contains("is not the challenges as ipv6ddns writes them"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(file.parent().unwrap());
    }

    fn remove_value(owner: &str, value: &str) -> Record {
        let mut record = add(owner, text(value));
        record.dns_class = DNSClass::NONE;
        record.ttl = 0;
        record
    }

    #[tokio::test]
    async fn two_writers_of_one_name_keep_each_others_values() {
        let provider = Arc::new(Kept::default());
        let nas = "_acme-challenge.nas.lan.example.com";
        let nas_dot = format!("{nas}.");
        let lan = "192.168.1.9";
        // Another writer's value, as ipv6ddns's own certificate's, and one a run before wrote
        // whose file is lost.
        provider.texts.lock().unwrap().insert(
            nas.to_string(),
            ["other".to_string(), "lost".to_string()].into(),
        );
        let updates = challenges(&provider, "two-writers");
        assert_eq!(
            send(
                &updates,
                &update_of(vec![add(&nas_dot, text("token"))]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        assert_eq!(provider.of(nas), ["lost", "other", "token"]);

        // The other writer adds and removes its own, as the built-in ACME does.
        let full: Fqdn = nas.parse().unwrap();
        let none = BTreeSet::new();
        let mine = BTreeSet::from(["mine".to_string()]);
        change_texts(provider.as_ref(), &full, &none, &mine, &none)
            .await
            .unwrap();
        assert_eq!(provider.of(nas), ["lost", "mine", "other", "token"]);
        change_texts(provider.as_ref(), &full, &none, &none, &mine)
            .await
            .unwrap();

        // A client's deletion of one value takes that one out.
        assert_eq!(
            send(
                &updates,
                &update_of(vec![remove_value(&nas_dot, "lost")]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        assert_eq!(provider.of(nas), ["other", "token"]);
        // A deletion of all of the name's TXT records takes out those the key added alone.
        assert_eq!(
            send(
                &updates,
                &update_of(vec![delete(&nas_dot, RecordType::TXT)]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        assert_eq!(provider.of(nas), ["other"]);
        assert!(
            !kept_in("two-writers").exists(),
            "nothing the key added is left"
        );

        // A prerequisite is of what the provider has: the other's value is there.
        let mut prerequisite = Record::from_rdata(name(&nas_dot), 0, text("other"));
        prerequisite.dns_class = DNSClass::IN;
        let mut message = Message::from_vec(&update_of(vec![add(&nas_dot, text("t2"))])).unwrap();
        message.signature = None;
        message.answers = vec![prerequisite];
        let signer = TSigner::new(
            SECRET.to_vec(),
            hickory_proto::rr::rdata::tsig::TsigAlgorithm::HmacSha256,
            name("nas."),
            300,
        )
        .unwrap();
        let (record, _) = signer.sign_message(&message, seconds_now()).unwrap();
        message.set_signature(record);
        assert_eq!(
            send(&updates, &message.to_vec().unwrap(), lan, true).await,
            "NoError signed []"
        );
        assert_eq!(provider.of(nas), ["other", "t2"]);
        let _ = std::fs::remove_dir_all(kept_in("two-writers").parent().unwrap());
    }

    #[tokio::test]
    async fn a_provider_that_cant_read_has_what_the_key_wrote() {
        let provider = Arc::new(Kept {
            blind: true,
            ..Kept::default()
        });
        let nas = "_acme-challenge.nas.lan.example.com";
        let nas_dot = format!("{nas}.");
        let updates = challenges(&provider, "blind");
        for value in ["a", "b"] {
            assert_eq!(
                send(
                    &updates,
                    &update_of(vec![add(&nas_dot, text(value))]),
                    "192.168.1.9",
                    true
                )
                .await,
                "NoError signed []"
            );
        }
        assert_eq!(provider.of(nas), ["a", "b"]);
        assert_eq!(
            send(
                &updates,
                &update_of(vec![remove_value(&nas_dot, "a")]),
                "192.168.1.9",
                true
            )
            .await,
            "NoError signed []"
        );
        assert_eq!(provider.of(nas), ["b"]);
        let _ = std::fs::remove_dir_all(kept_in("blind").parent().unwrap());
    }

    #[test]
    fn a_permissions_file_is_of_its_names_and_not_of_its_place() {
        let state = Path::new("/var/lib/ipv6ddns");
        let names = |of: &[&str]| of.iter().map(ToString::to_string).collect::<Vec<_>>();
        let file = challenges_file(state, "lan", "nas", "public", &names(&["nas.lan", "*.lan"]));
        assert_eq!(
            file,
            challenges_file(
                state,
                "lan",
                "nas",
                "public",
                &names(&["*.lan", "NAS.lan."])
            ),
            "the same names, in another order or spelling"
        );
        assert_ne!(
            file,
            challenges_file(state, "lan", "nas", "public", &names(&["nas.lan"]))
        );
        let file = file.file_name().unwrap().to_string_lossy().into_owned();
        assert!(file.starts_with("challenges-lan,nas,public,"), "{file}");
        assert_eq!(
            file.len(),
            "challenges-lan,nas,public,".len() + 8 + ".json".len()
        );
    }

    #[tokio::test]
    async fn the_files_no_permission_uses_are_removed_with_their_values() {
        let folder = kept_in("unused").parent().unwrap().to_path_buf();
        let provider = Arc::new(Kept::default());
        let nas = "_acme-challenge.nas.lan.example.com";
        provider.texts.lock().unwrap().insert(
            nas.to_string(),
            ["left".to_string(), "other".to_string()].into(),
        );
        let used = folder.join("challenges-lan,nas,public,00000000.json");
        let unused = folder.join("challenges-lan,old,public,11111111.json");
        let gone = folder.join("challenges-lan,old,removed,22222222.json");
        let older = folder.join("challenges-lan,nas,public.json");
        let shape = |zone: &str| {
            json!({"zone": zone, "names": {format!("{nas}."): {"left": 1}}}).to_string()
        };
        for file in [&used, &unused] {
            std::fs::write(file, shape("public")).unwrap();
        }
        std::fs::write(&gone, shape("removed")).unwrap();
        std::fs::write(&older, r#"{"names": {}}"#).unwrap();
        std::fs::write(folder.join("names-kea,lan.example.com.json"), "{}").unwrap();

        let zones = indexmap::IndexMap::from([(
            "public".to_string(),
            Arc::clone(&provider) as Arc<dyn Provider>,
        )]);
        remove_unused(folder.clone(), BTreeSet::from([used.clone()]), zones).await;
        assert!(used.exists());
        assert!(!unused.exists() && !gone.exists() && !older.exists());
        assert!(folder.join("names-kea,lan.example.com.json").exists());
        assert_eq!(provider.of(nas), ["other"], "its values alone are removed");
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn what_a_key_may_not_do_is_refused_and_changes_nothing() {
        let provider = Arc::new(Kept::default());
        let updates = challenges(&provider, "refused");
        let lan = "192.168.1.9";
        let update = |zone: &str, changes: Vec<Record>, secret: &[u8]| {
            signed(
                OpCode::Update,
                zone,
                RecordType::SOA,
                changes,
                "nas.",
                secret,
            )
        };
        let good = update(
            "example.com.",
            vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
            SECRET,
        );

        assert_eq!(
            send(&updates, &good, "203.0.113.5", true).await,
            "Refused signed []",
            "from where the key may not be used"
        );
        assert_eq!(
            send(&updates, &good, lan, false).await,
            "Refused []",
            "over a transport whose signatures are not checked"
        );
        let other = update(
            "example.com.",
            vec![add("_acme-challenge.www.example.com.", text("t"))],
            SECRET,
        );
        assert_eq!(
            send(&updates, &other, lan, true).await,
            "Refused signed []",
            "a name of none of its permissions"
        );
        let address = update(
            "example.com.",
            vec![add(
                "_acme-challenge.nas.lan.example.com.",
                RData::A(A("192.0.2.1".parse().unwrap())),
            )],
            SECRET,
        );
        assert_eq!(
            send(&updates, &address, lan, true).await,
            "Refused signed []",
            "a type of none"
        );
        let zone = update(
            "lan.example.com.",
            vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
            SECRET,
        );
        assert_eq!(
            send(&updates, &zone, lan, true).await,
            "Refused signed []",
            "a zone of none"
        );
        let outside = update(
            "example.com.",
            vec![add("_acme-challenge.nas.example.org.", text("t"))],
            SECRET,
        );
        assert_eq!(
            send(&updates, &outside, lan, true).await,
            "NotZone signed []"
        );
        assert_eq!(
            send(
                &updates,
                &update(
                    "example.com.",
                    vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
                    b"another-secret-of-thirty-two-byte"
                ),
                lan,
                true
            )
            .await,
            "NotAuth signed []"
        );
        let mut unsigned = Message::new(1, MessageType::Query, OpCode::Update);
        unsigned.add_query(Query::query(name("example.com."), RecordType::SOA));
        assert_eq!(
            send(&updates, &unsigned.to_vec().unwrap(), lan, true).await,
            "Refused []"
        );
        let mut query = Message::new(1, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(name("example.com."), RecordType::SOA));
        assert_eq!(
            send(&updates, &query.to_vec().unwrap(), lan, true).await,
            "as any other",
            "nothing changes for the rest of the network"
        );
        assert!(provider.texts.lock().unwrap().is_empty());

        // Past sixty updates of challenges in a minute, a key is refused.
        for _ in 0..A_MINUTE {
            assert_eq!(send(&updates, &good, lan, true).await, "NoError signed []");
        }
        assert_eq!(send(&updates, &good, lan, true).await, "Refused signed []");
    }

    #[tokio::test]
    async fn past_sixty_reads_of_a_challenge_in_a_minute_a_key_is_refused() {
        let provider = Arc::new(Kept::default());
        let updates = challenges(&provider, "reads");
        let txt = signed(
            OpCode::Query,
            "_acme-challenge.nas.lan.example.com.",
            RecordType::TXT,
            vec![],
            "nas.",
            SECRET,
        );
        for _ in 0..A_MINUTE {
            assert_eq!(
                send(&updates, &txt, "192.168.1.9", true).await,
                "NoError signed [SOA example.com.]"
            );
        }
        assert_eq!(
            send(&updates, &txt, "192.168.1.9", true).await,
            "Refused signed []"
        );
    }

    #[tokio::test]
    async fn a_keys_addresses_are_a_push_sources_and_a_dhcp_servers_names_the_hosts() {
        // The addresses of one name, to a push source.
        let folder = std::env::temp_dir().join(format!("ipv6ddns-updates-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let (tx, status) = watch::channel(sources::Status::default());
        let push = sources::Push::new(
            "vps",
            &serde_json::from_value(serde_json::json!({})).unwrap(),
            &folder,
            tx,
            Arc::new(Notify::new()),
        )
        .unwrap();
        // The names of a zone, to the hosts the discovery found.
        let stop = tokio_util::sync::CancellationToken::new();
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let mac = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let origin = discovery::Origin::Protocol {
            protocol: discovery::Protocol::Ndp,
            way: discovery::Way::Answered,
            on: discovery::Interface::new("eth0"),
        };
        reports
            .tell(discovery::Event::Seen(discovery::Sighting::now(
                mac,
                "fd00::55".parse().unwrap(),
                origin,
            )))
            .await;
        let grants = vec![
            Grant::Addresses {
                origin: name("example.com."),
                name: name("vps.example.com."),
                push: Arc::clone(&push),
            },
            Grant::Names {
                origin: name("lan.example.com."),
                reports: reports.clone(),
                reporter: discovery::Reporter::plugin("kea", "update"),
                file: Some(folder.join("names.json")),
            },
        ];
        let updates = Updates {
            keys: vec![KeyAtWork::new("vps", SECRET.to_vec(), None, grants).unwrap()],
            allow: None,
        };
        let update = |zone: &str, changes: Vec<Record>| {
            signed(
                OpCode::Update,
                zone,
                RecordType::SOA,
                changes,
                "vps.",
                SECRET,
            )
        };
        let told = |status: &watch::Receiver<sources::Status>| {
            status
                .borrow()
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };

        let first = update(
            "example.com.",
            vec![
                delete("vps.example.com.", RecordType::A),
                add(
                    "vps.example.com.",
                    RData::A(A("198.51.100.42".parse().unwrap())),
                ),
                add(
                    "vps.example.com.",
                    RData::AAAA(AAAA("2001:db8:2::42".parse().unwrap())),
                ),
            ],
        );
        assert_eq!(
            send(&updates, &first, "198.51.100.42", true).await,
            "NoError signed []"
        );
        assert_eq!(told(&status), ["198.51.100.42", "2001:db8:2::42"]);
        // Another IPv4 address: the IPv6 one stays, as the update says nothing of it.
        let second = update(
            "example.com.",
            vec![
                delete("vps.example.com.", RecordType::A),
                add(
                    "vps.example.com.",
                    RData::A(A("198.51.100.43".parse().unwrap())),
                ),
            ],
        );
        assert_eq!(
            send(&updates, &second, "198.51.100.42", true).await,
            "NoError signed []"
        );
        assert_eq!(told(&status), ["198.51.100.43", "2001:db8:2::42"]);
        let other = update(
            "example.com.",
            vec![add(
                "www.example.com.",
                RData::A(A("198.51.100.43".parse().unwrap())),
            )],
        );
        assert_eq!(
            send(&updates, &other, "198.51.100.42", true).await,
            "Refused signed []",
            "another name than the source's"
        );

        let lease = update(
            "lan.example.com.",
            vec![
                add(
                    "Laptop.lan.example.com.",
                    RData::AAAA(AAAA("fd00::55".parse().unwrap())),
                ),
                add(
                    "laptop.lan.example.com.",
                    RData::Unknown {
                        code: DHCID,
                        rdata: hickory_proto::rr::rdata::NULL::with(vec![0, 1, 2, 3]),
                    },
                ),
            ],
        );
        assert_eq!(
            send(&updates, &lease, "192.168.1.1", true).await,
            "NoError signed []"
        );
        let mut names_of_host = async |named: bool| {
            tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    let snapshot = hosts.now();
                    if let Some(host) = snapshot
                        .hosts
                        .get(&mac)
                        .filter(|host| host.names.is_empty() != named)
                    {
                        return host
                            .names
                            .values()
                            .map(|name| {
                                format!("{} by {}", name.name.as_str(), name.said[0].origin)
                            })
                            .collect::<Vec<_>>();
                    }
                    hosts.next().await;
                }
            })
            .await
            .unwrap()
        };
        let named = names_of_host(true).await;
        assert_eq!(named.len(), 1);
        assert!(named[0].starts_with("laptop by "), "{named:?}");

        // The names are kept for a restart, with their DHCID, which the server's next update
        // asks for.
        let kept = load_names(&folder.join("names.json"), &name("lan.example.com.")).unwrap();
        let kept: Vec<(String, RecordType)> = kept
            .records
            .values()
            .flatten()
            .map(|record| (record.name.to_string(), record.record_type()))
            .collect();
        assert_eq!(
            kept,
            [
                ("laptop.lan.example.com.".to_string(), RecordType::AAAA),
                ("laptop.lan.example.com.".to_string(), DHCID)
            ]
        );

        // A name of more than one label, or a wildcard, is no host's.
        for refused in [
            "laptop.office.lan.example.com.",
            "*.lan.example.com.",
            "lan.example.com.",
        ] {
            let other = update(
                "lan.example.com.",
                vec![add(refused, RData::AAAA(AAAA("fd00::56".parse().unwrap())))],
            );
            assert_eq!(
                send(&updates, &other, "192.168.1.1", true).await,
                "Refused signed []",
                "{refused}"
            );
        }

        // The lease released: the name goes at once, not when the discovery's lifetime ends.
        let released = update(
            "lan.example.com.",
            vec![delete("laptop.lan.example.com.", RecordType::ANY)],
        );
        assert_eq!(
            send(&updates, &released, "192.168.1.1", true).await,
            "NoError signed []"
        );
        assert!(names_of_host(false).await.is_empty());
        assert!(
            load_names(&folder.join("names.json"), &name("lan.example.com."))
                .unwrap()
                .records
                .is_empty()
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    /// An update of a zone, with those prerequisites, signed with a key as a client signs.
    fn update_with(
        zone: &str,
        prerequisites: Vec<Record>,
        changes: Vec<Record>,
        key: &str,
    ) -> Vec<u8> {
        use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
        let mut message = Message::new(77, MessageType::Query, OpCode::Update);
        message.add_query(Query::query(name(zone), RecordType::SOA));
        message.answers = prerequisites;
        message.authorities = changes;
        let signer =
            TSigner::new(SECRET.to_vec(), TsigAlgorithm::HmacSha256, name(key), 300).unwrap();
        let (record, _) = signer.sign_message(&message, seconds_now()).unwrap();
        message.set_signature(record);
        message.to_vec().unwrap()
    }

    /// A folder of the test's own, empty.
    fn folder_of(of: &str) -> PathBuf {
        let folder = std::env::temp_dir().join(format!("ipv6ddns-{of}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn push_in(folder: &Path) -> (Arc<sources::Push>, watch::Receiver<sources::Status>) {
        let (tx, status) = watch::channel(sources::Status::default());
        let push = sources::Push::new(
            "vps",
            &serde_json::from_value(json!({})).unwrap(),
            folder,
            tx,
            Arc::new(Notify::new()),
        )
        .unwrap();
        (push, status)
    }

    fn addresses_of(push: &Arc<sources::Push>) -> Updates {
        let grant = Grant::Addresses {
            origin: name("example.com."),
            name: name("vps.example.com."),
            push: Arc::clone(push),
        };
        Updates {
            keys: vec![KeyAtWork::new("vps", SECRET.to_vec(), None, vec![grant]).unwrap()],
            allow: None,
        }
    }

    fn told(status: &watch::Receiver<sources::Status>) -> Vec<String> {
        status
            .borrow()
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[tokio::test]
    async fn an_update_of_addresses_changes_what_the_source_has_and_leaves_the_rest() {
        let folder = folder_of("addresses");
        let (push, status) = push_in(&folder);
        let vps = "vps.example.com.";
        let v4 = |ip: &str| RData::A(A(ip.parse().unwrap()));
        let v6 = |ip: &str| RData::AAAA(AAAA(ip.parse().unwrap()));
        let update =
            |prerequisites, changes| update_with("example.com.", prerequisites, changes, "vps.");
        let client = "192.168.1.1";

        // The router's IPv4 address, as /nic/update takes it.
        push.update(&["198.51.100.42".parse().unwrap()], None);
        let updates = addresses_of(&push);
        // A signed question has it, and a prerequisite sees it.
        let a = signed(OpCode::Query, vps, RecordType::A, vec![], "vps.", SECRET);
        assert_eq!(
            send(&updates, &a, client, true).await,
            format!("NoError signed [A {vps}]")
        );
        let mut not_in_use = Record::from_rdata(name(vps), 0, RData::Update0(RecordType::ANY));
        not_in_use.dns_class = DNSClass::NONE;
        assert_eq!(
            send(
                &updates,
                &update(vec![not_in_use], vec![add(vps, v6("2001:db8:2::42"))]),
                client,
                true
            )
            .await,
            "YXDomain signed []"
        );
        assert_eq!(told(&status), ["198.51.100.42"], "nothing changed");

        // An update of the IPv6 address alone leaves the IPv4 one.
        let aaaa = |ip: &str| {
            update(
                vec![],
                vec![delete(vps, RecordType::AAAA), add(vps, v6(ip))],
            )
        };
        assert_eq!(
            send(&updates, &aaaa("2001:db8:2::42"), client, true).await,
            "NoError signed []"
        );
        assert_eq!(told(&status), ["198.51.100.42", "2001:db8:2::42"]);

        // After a restart too: the source's file has it.
        drop((updates, push, status));
        let (push, status) = push_in(&folder);
        let updates = addresses_of(&push);
        assert_eq!(
            send(&updates, &aaaa("2001:db8:2::43"), client, true).await,
            "NoError signed []"
        );
        assert_eq!(told(&status), ["198.51.100.42", "2001:db8:2::43"]);

        // A deletion of the A records, whose prerequisite is the IPv4 address there, takes
        // that one alone.
        let there = Record::from_rdata(name(vps), 0, v4("198.51.100.42"));
        assert_eq!(
            send(
                &updates,
                &update(vec![there], vec![delete(vps, RecordType::A)]),
                client,
                true
            )
            .await,
            "NoError signed []"
        );
        assert_eq!(told(&status), ["2001:db8:2::43"]);
        let _ = std::fs::remove_dir_all(&folder);
    }

    fn names_of(reports: &discovery::Reports, file: &Path) -> Result<KeyAtWork, String> {
        KeyAtWork::new(
            "kea",
            SECRET.to_vec(),
            None,
            vec![Grant::Names {
                origin: name("lan.example.com."),
                reports: reports.clone(),
                reporter: discovery::Reporter::plugin("kea", "update"),
                file: Some(file.to_path_buf()),
            }],
        )
    }

    /// A key at work, with its expiries until `stop`.
    fn at_work(key: KeyAtWork, stop: &CancellationToken) -> Updates {
        for task in key.expiries(stop) {
            tokio::spawn(task);
        }
        Updates {
            keys: vec![key],
            allow: None,
        }
    }

    /// A lease of a host's name, sent with that TTL, as Kea sends it at the lease and at each
    /// renewal.
    fn lease(host: &str, ip: &str, ttl: u32) -> Vec<u8> {
        let owner = format!("{host}.lan.example.com.");
        let mut record = add(&owner, RData::AAAA(AAAA(ip.parse().unwrap())));
        record.ttl = ttl;
        update_with(
            "lan.example.com.",
            vec![],
            vec![delete(&owner, RecordType::AAAA), record],
            "kea.",
        )
    }

    /// Whether the key has the name, as its server asks it.
    async fn has(updates: &Updates, host: &str) -> bool {
        let query = signed(
            OpCode::Query,
            &format!("{host}.lan.example.com."),
            RecordType::AAAA,
            vec![],
            "kea.",
            SECRET,
        );
        send(updates, &query, "192.168.1.1", true)
            .await
            .contains("AAAA")
    }

    /// A host the discovery found at that address.
    async fn found(reports: &discovery::Reports, last: u8, ip: &str) -> discovery::Mac {
        let mac = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, last]);
        reports
            .tell(discovery::Event::Seen(discovery::Sighting::now(
                mac,
                ip.parse().unwrap(),
                discovery::Origin::Protocol {
                    protocol: discovery::Protocol::Ndp,
                    way: discovery::Way::Answered,
                    on: discovery::Interface::new("eth0"),
                },
            )))
            .await;
        mac
    }

    /// Waits until the host has a name, or none.
    async fn named(hosts: &mut discovery::Hosts, mac: discovery::Mac, is: bool) {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if hosts
                    .now()
                    .hosts
                    .get(&mac)
                    .is_some_and(|host| host.names.is_empty() != is)
                {
                    return;
                }
                hosts.next().await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the host has a name: {}, not {is}", !is));
    }

    #[tokio::test(start_paused = true)]
    async fn a_dhcp_servers_name_lasts_a_lease_after_it_last_sent_it() {
        let folder = folder_of("lease");
        let file = names_file(&folder, "kea", &name("lan.example.com."));
        let stop = CancellationToken::new();
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let updates = at_work(names_of(&reports, &file).unwrap(), &stop);
        let mac = found(&reports, 0x55, "fd00::55").await;
        let client = "192.168.1.1";

        // A TTL of five minutes: a lease of fifteen, as Kea's TTL is a third of it.
        let start = tokio::time::Instant::now();
        assert_eq!(
            send(&updates, &lease("laptop", "fd00::55", 300), client, true).await,
            "NoError signed []"
        );
        named(&mut hosts, mac, true).await;
        tokio::time::sleep_until(start + Duration::from_secs(600)).await;
        assert!(has(&updates, "laptop").await);
        // Sent again, as Kea does at a renewal with ddns-update-on-renew: fifteen minutes more.
        assert_eq!(
            send(&updates, &lease("laptop", "fd00::55", 300), client, true).await,
            "NoError signed []"
        );
        tokio::time::sleep_until(start + Duration::from_secs(1499)).await;
        assert!(has(&updates, "laptop").await, "renewed");
        tokio::time::sleep_until(start + Duration::from_secs(1501)).await;
        assert!(!has(&updates, "laptop").await, "its lease is over");
        named(&mut hosts, mac, false).await;
        assert!(
            load_names(&file, &name("lan.example.com."))
                .unwrap()
                .records
                .is_empty()
        );

        // A TTL of zero lasts a minute.
        let start = tokio::time::Instant::now();
        assert_eq!(
            send(&updates, &lease("tv", "fd00::66", 0), client, true).await,
            "NoError signed []"
        );
        tokio::time::sleep_until(start + Duration::from_secs(59)).await;
        assert!(has(&updates, "tv").await);
        tokio::time::sleep_until(start + Duration::from_secs(61)).await;
        assert!(!has(&updates, "tv").await);

        // A deletion takes it at once.
        assert_eq!(
            send(&updates, &lease("printer", "fd00::77", 300), client, true).await,
            "NoError signed []"
        );
        assert!(has(&updates, "printer").await);
        let deleted = update_with(
            "lan.example.com.",
            vec![],
            vec![delete("printer.lan.example.com.", RecordType::ANY)],
            "kea.",
        );
        assert_eq!(
            send(&updates, &deleted, client, true).await,
            "NoError signed []"
        );
        assert!(!has(&updates, "printer").await);
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test(start_paused = true)]
    async fn a_restart_keeps_what_is_left_of_a_names_lease() {
        let folder = folder_of("lease-restart");
        let origin = name("lan.example.com.");
        let file = names_file(&folder, "kea/dhcp", &origin);
        assert_eq!(
            file.file_name().unwrap().to_string_lossy(),
            "names-kea_dhcp,lan.example.com.json"
        );
        let before = CancellationToken::new();
        let (reports, _, _, _) = discovery::start(discovery::Config::default(), before.clone());
        let updates = at_work(names_of(&reports, &file).unwrap(), &before);
        for (host, ip) in [("laptop", "fd00::55"), ("old", "fd00::56")] {
            assert_eq!(
                send(&updates, &lease(host, ip, 300), "192.168.1.1", true).await,
                "NoError signed []"
            );
        }
        drop(updates);
        before.cancel();
        // Sent ten minutes before the restart, and the other twenty, past its lease.
        let mut kept: Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        kept["names"]["laptop.lan.example.com."]["sent"] = json!(seconds_now() - 600);
        kept["names"]["old.lan.example.com."]["sent"] = json!(seconds_now() - 1200);
        std::fs::write(&file, kept.to_string()).unwrap();

        let stop = CancellationToken::new();
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let start = tokio::time::Instant::now();
        let updates = at_work(names_of(&reports, &file).unwrap(), &stop);
        assert!(
            !has(&updates, "old").await,
            "its lease ended before the start"
        );
        assert!(has(&updates, "laptop").await);
        // Told the discovery at the start: a host found after gets it.
        let mac = found(&reports, 0x55, "fd00::55").await;
        named(&mut hosts, mac, true).await;
        tokio::time::sleep_until(start + Duration::from_secs(290)).await;
        assert!(has(&updates, "laptop").await);
        tokio::time::sleep_until(start + Duration::from_secs(301)).await;
        assert!(!has(&updates, "laptop").await, "five minutes were left");
        named(&mut hosts, mac, false).await;

        // A file that is not what ipv6ddns writes stops the start, and says which.
        std::fs::write(
            &file,
            r#"{"names":{"a.b.lan.example.com.":{"records":[],"sent":0,"ttl":0}}}"#,
        )
        .unwrap();
        let Err(error) = names_of(&reports, &file) else {
            panic!("a file of a name of two labels was read");
        };
        assert!(error.contains("a.b.lan.example.com."), "{error}");
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_names_file_of_a_record_of_another_name_stops_the_start() {
        let folder = folder_of("names-other");
        let origin = name("lan.example.com.");
        let file = names_file(&folder, "kea", &origin);
        let other = add(
            "printer.lan.example.com.",
            RData::AAAA(AAAA("fd00::9".parse().unwrap())),
        );
        let bytes = base64::engine::general_purpose::STANDARD.encode(other.to_bytes().unwrap());
        let kept = json!({"names": {"laptop.lan.example.com.": {
            "records": [bytes],
            "sent": seconds_now(),
            "ttl": 300,
        }}});
        std::fs::write(&file, kept.to_string()).unwrap();
        let Err(error) = load_names(&file, &origin) else {
            panic!("a record of printer was read as laptop's");
        };
        assert!(
            error.contains("is not what ipv6ddns writes there. Remove the file"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_lease_is_three_ttls_a_minute_at_the_least() {
        assert_eq!(lease_of(300), Duration::from_secs(900));
        assert_eq!(lease_of(0), SHORTEST_LEASE);
        assert_eq!(lease_of(10), SHORTEST_LEASE);
        assert_eq!(lease_of(u32::MAX), SHORTEST_LEASE, "as RFC 2181's zero");
        assert_eq!(
            lease_of(i32::MAX.unsigned_abs()),
            Duration::from_secs(3 * u64::from(i32::MAX.unsigned_abs()))
        );
    }

    /// A key of challenges and of addresses, and another key of addresses alone.
    fn of_two_permissions(provider: &Arc<Kept>, of: &str) -> (Updates, PathBuf) {
        let folder = folder_of(of);
        let (push, _) = push_in(&folder);
        let mut updates = challenges(provider, of);
        let challenges = updates.keys.remove(0).grants.remove(0).0;
        let addresses = |name_of: &str| Grant::Addresses {
            origin: name("example.com."),
            name: name(name_of),
            push: Arc::clone(&push),
        };
        updates.keys = vec![
            KeyAtWork::new(
                "nas",
                SECRET.to_vec(),
                None,
                vec![challenges, addresses("nas.lan.example.com.")],
            )
            .unwrap(),
            KeyAtWork::new(
                "other",
                SECRET.to_vec(),
                None,
                vec![addresses("other.example.com.")],
            )
            .unwrap(),
        ];
        (updates, folder)
    }

    #[tokio::test]
    async fn an_update_goes_to_the_permission_that_holds_all_of_it_and_is_counted() {
        let provider = Arc::new(Kept::default());
        let (updates, folder) = of_two_permissions(&provider, "two-permissions");
        let lan = "192.168.1.9";
        let challenge = "_acme-challenge.nas.lan.example.com.";
        let address = add(
            "nas.lan.example.com.",
            RData::A(A("192.0.2.7".parse().unwrap())),
        );
        let update = |changes| update_with("example.com.", vec![], changes, "nas.");

        assert_eq!(
            send(&updates, &update(vec![address.clone()]), lan, true).await,
            "NoError signed []",
            "an address, of the permission of addresses"
        );
        assert_eq!(
            send(
                &updates,
                &update(vec![add(challenge, text("t"))]),
                lan,
                true
            )
            .await,
            "NoError signed []",
            "a challenge, of the permission of challenges"
        );
        assert_eq!(
            send(
                &updates,
                &update(vec![add(challenge, text("u")), address.clone()]),
                lan,
                true
            )
            .await,
            "Refused signed []",
            "both in one: of no one permission"
        );
        assert_eq!(
            send(
                &updates,
                &update(vec![
                    add(challenge, text("in")),
                    add(
                        "www.example.com.",
                        RData::A(A("192.0.2.1".parse().unwrap()))
                    ),
                ]),
                lan,
                true
            )
            .await,
            "Refused signed []",
            "one of two out of its permissions: none applied"
        );
        assert_eq!(provider.of("_acme-challenge.nas.lan.example.com"), ["t"]);

        // The status counts both, of the key that sent them.
        let status = updates.status();
        assert_eq!(status["nas"]["applied"], 2);
        assert_eq!(status["nas"]["refused"], 2);
        assert!(status["nas"]["last_update_seconds_ago"].is_u64());
        assert_eq!(status["other"]["applied"], 0);
        assert!(status["other"]["last_update_seconds_ago"].is_null());

        // Past the limit of challenges in a minute, those are refused and addresses not.
        for _ in 1..A_MINUTE {
            assert_eq!(
                send(
                    &updates,
                    &update(vec![add(challenge, text("t"))]),
                    lan,
                    true
                )
                .await,
                "NoError signed []"
            );
        }
        assert_eq!(
            send(
                &updates,
                &update(vec![add(challenge, text("t"))]),
                lan,
                true
            )
            .await,
            "Refused signed []",
            "past the limit"
        );
        assert_eq!(
            send(&updates, &update(vec![address.clone()]), lan, true).await,
            "NoError signed []",
            "the permission of addresses has no limit"
        );
        // As the minute moves, it is allowed again.
        if let Some(earlier) = Instant::now().checked_sub(Duration::from_secs(61)) {
            for at in updates.keys[0].recent.lock().unwrap().iter_mut() {
                *at = earlier;
            }
            assert_eq!(
                send(
                    &updates,
                    &update(vec![add(challenge, text("t"))]),
                    lan,
                    true
                )
                .await,
                "NoError signed []",
                "a minute later"
            );
        }
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir_all(kept_in("two-permissions").parent().unwrap());
    }

    #[tokio::test]
    async fn a_signed_query_is_answered_from_its_own_keys_permission_alone() {
        let provider = Arc::new(Kept::default());
        let (updates, folder) = of_two_permissions(&provider, "signed-queries");
        let lan = "192.168.1.9";
        let challenge = "_acme-challenge.nas.lan.example.com.";
        let update = update_with(
            "example.com.",
            vec![],
            vec![add(challenge, text("token"))],
            "nas.",
        );
        assert_eq!(
            send(&updates, &update, lan, true).await,
            "NoError signed []"
        );
        let query = |about: &str, kind: RecordType, key: &str| {
            signed(OpCode::Query, about, kind, vec![], key, SECRET)
        };
        // The zone's SOA at its apex is an answer, with authority.
        let bytes = query("example.com.", RecordType::SOA, "nas.");
        let message = Message::from_vec(&bytes).unwrap();
        let Handled::Reply(reply) = updates
            .handle(&bytes, &message, lan.parse().unwrap(), true, true, None)
            .await
        else {
            panic!("not answered")
        };
        let reply = Message::from_vec(&reply).unwrap();
        assert!(reply.metadata.authoritative);
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].record_type(), RecordType::SOA);
        assert!(reply.authorities.is_empty());
        // The TXT its permission holds, to its key alone.
        assert_eq!(
            send(
                &updates,
                &query(challenge, RecordType::TXT, "nas."),
                lan,
                true
            )
            .await,
            format!("NoError signed [TXT {challenge}]")
        );
        assert_eq!(
            send(
                &updates,
                &query(challenge, RecordType::TXT, "other."),
                lan,
                true
            )
            .await,
            "as any other, signed",
            "signed by another key"
        );
        let mut unsigned = Message::new(1, MessageType::Query, OpCode::Query);
        unsigned.add_query(Query::query(name(challenge), RecordType::TXT));
        assert_eq!(
            send(&updates, &unsigned.to_vec().unwrap(), lan, true).await,
            "as any other",
            "unsigned"
        );
        let _ = std::fs::remove_dir_all(&folder);
        let _ = std::fs::remove_dir_all(kept_in("signed-queries").parent().unwrap());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn twenty_concurrent_updates_of_one_challenge_lose_none() {
        let provider = Arc::new(Kept::default());
        let updates = Arc::new(challenges(&provider, "concurrent"));
        let challenge = "_acme-challenge.nas.lan.example.com.";
        let tasks: Vec<_> = (0..20)
            .map(|i| {
                let updates = Arc::clone(&updates);
                let bytes = update_of(vec![add(challenge, text(&format!("value-{i:02}")))]);
                tokio::spawn(async move { send(&updates, &bytes, "192.168.1.9", true).await })
            })
            .collect();
        for task in tasks {
            assert_eq!(task.await.unwrap(), "NoError signed []");
        }
        let want: Vec<String> = (0..20).map(|i| format!("value-{i:02}")).collect();
        assert_eq!(provider.of("_acme-challenge.nas.lan.example.com"), want);
        let _ = std::fs::remove_dir_all(kept_in("concurrent").parent().unwrap());
    }

    #[tokio::test]
    async fn any_update_applied_stays_within_its_permissions_names_and_types() {
        let provider = Arc::new(Kept::default());
        let updates = challenges(&provider, "fuzzed");
        // Updates as a fuzzer makes them, the same at each run: a xorshift of a fixed seed.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut below = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        let names = [
            "_acme-challenge.nas.lan.example.com.",
            "_acme-challenge.lan.example.com.",
            "_acme-challenge.www.example.com.",
            "_acme-challenge.nas.lan.example.org.",
            "nas.lan.example.com.",
            "example.com.",
        ];
        let zones = ["example.com.", "lan.example.com.", "com."];
        let mut applied = 0;
        for _ in 0..2000 {
            let changes: Vec<Record> = (0..1 + below(3))
                .map(|_| {
                    let owner = names[below(names.len())];
                    let data = match below(3) {
                        0 => text(&format!("v{}", below(4))),
                        1 => RData::A(A("192.0.2.1".parse().unwrap())),
                        _ => RData::Update0(RecordType::TXT),
                    };
                    let mut record = add(owner, data);
                    record.dns_class = [DNSClass::IN, DNSClass::NONE, DNSClass::ANY][below(3)];
                    record
                })
                .collect();
            let bytes = signed(
                OpCode::Update,
                zones[below(zones.len())],
                RecordType::SOA,
                changes,
                "nas.",
                SECRET,
            );
            updates.keys[0].recent.lock().unwrap().clear();
            if send(&updates, &bytes, "192.168.1.9", true)
                .await
                .starts_with("NoError")
            {
                applied += 1;
            }
        }
        assert!(applied > 20, "only {applied} applied");
        for written in provider.texts.lock().unwrap().keys() {
            assert!(
                written.starts_with("_acme-challenge.") && written.ends_with(".lan.example.com"),
                "{written}"
            );
        }
        let _ = std::fs::remove_dir_all(kept_in("fuzzed").parent().unwrap());
    }
}
