//! Dynamic updates in action: each key's permissions, and where its changes go.
//!
//! - A challenge goes to its zone's provider, as TXT records: each value is added to, or
//!   removed from, what the name has there, so other writers' values stay.
//! - A name's addresses go to a push source: an update changes what the source has, whoever
//!   sent it, and what the update doesn't mention stays.
//! - Host names in a zone go to discovery, each to the host at its address. A name lasts one
//!   lease after its DHCP server last sent it, unless the server deletes it first: three times
//!   its TTL, since Kea's TTL is a third of the lease. It is kept in a file across restarts, and
//!   given to discovery once with its remaining time, which keeps it by address for a host
//!   found later too.
//!
//! An update falls under one permission as a whole: the first of its key's permissions that covers
//! all of it. Its changes are written before it is answered, and one that can't be written changes
//! nothing.
//!
//! Each value a key's challenges added is kept in a file with when it was added, and removed an
//! hour later if its client didn't remove it, whether or not there was a restart in between.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, PoisonError};
// A 64-bit counter where the processor has no 64-bit atomics, such as ARMv5.
use portable_atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use crate::files::seconds_now;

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

/// The record a DHCP server writes beside a client's name to say whose name it is: the library has
/// no name for it.
const DHCID: RecordType = RecordType::Unknown(49);
/// How many challenge updates a key may send per minute.
const A_MINUTE: usize = 60;
/// How long a challenge stays after its client last sent it, if the client doesn't remove it: an
/// authority checks within minutes.
pub const EXPIRY: Duration = Duration::from_secs(3600);
/// How long until a failed removal is retried.
const RETRY: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 60 });
/// How many times its TTL a DHCP server's name lasts after the server last sent it: one lease,
/// since Kea's TTL is a third of it, as RFC 4702 suggests.
const TTLS_A_LEASE: u32 = 3;
/// The shortest a DHCP server's name lasts: a TTL of zero means the answer must not be cached, not
/// that the lease is over. A minute, since discovery keeps a name at least that long.
const SHORTEST_LEASE: Duration = Duration::from_secs(60);

/// What a key may change, and where the change goes.
pub enum Grant {
    Challenges {
        /// The zone's configuration name, and the names as spelled there: the zone's own full name
        /// is fetched from its provider once.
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
        /// Where its records are kept; none in a test.
        file: Option<PathBuf>,
    },
}

impl Grant {
    /// The zone a client updates through it, and the names it covers; no names means every name in
    /// the zone.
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
                            format!("the zone {zone} didn't report its name: {error}")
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

/// What a challenge permission added in its zone: each value, with when, kept in its file so a
/// restart still removes what a client left behind, on time. Anything else the name has isn't the
/// permission's, and only the provider knows it.
pub struct Written {
    file: PathBuf,
    /// The zone's configuration name, kept in the file too, so that the values of a file no
    /// permission uses any more are removed there.
    zone: String,
    expiry: Duration,
    /// Each name's values, each with the wall-clock second it was added.
    added: std::sync::Mutex<BTreeMap<Name, BTreeMap<String, u64>>>,
    /// Notified at each change, so the next removal is rescheduled.
    wake: Notify,
}

/// The file of a challenge permission.
#[derive(Default, Serialize, Deserialize)]
struct WrittenFile {
    zone: String,
    /// Each name's values, each with the second it was added.
    names: BTreeMap<String, BTreeMap<String, u64>>,
}

/// A TXT record's value: its strings joined into one text.
fn text_of(text: &TXT) -> String {
    text.txt_data
        .iter()
        .map(|part| String::from_utf8_lossy(part))
        .collect()
}

/// The TXT records for those values, as a store holds them.
fn records_of(owner: &Name, values: &BTreeSet<String>) -> Vec<Record> {
    values
        .iter()
        .filter_map(|value| TXT::try_new([value.as_bytes().to_vec()].into_iter()).ok())
        .map(|text| Record::from_rdata(owner.clone(), 0, RData::TXT(text)))
        .collect()
}

/// One TXT change at a time across the process: a key's challenges and ipv6ddns's own certificates
/// may write the same name, and each reads what it has before writing.
static TEXTS: Mutex<()> = Mutex::const_new(());

/// The clients told about a refusal that needs no key, once per kind: anyone who reaches the
/// resolver can trigger one, from a forged address too. Past TOLD_MOST they are forgotten, and a
/// client still sending is told again.
static TOLD: std::sync::Mutex<BTreeSet<(IpAddr, Refusal)>> = std::sync::Mutex::new(BTreeSet::new());
const TOLD_MOST: usize = 4096;

/// A refusal that needs no key.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Refusal {
    NotSignable,
    Unsigned,
    BadSignature,
}

/// Whether a client should be told about that refusal: only the first time.
fn first_told(client: IpAddr, refusal: Refusal) -> bool {
    let mut told = TOLD.lock().unwrap_or_else(PoisonError::into_inner);
    if told.len() >= TOLD_MOST && !told.contains(&(client, refusal)) {
        told.clear();
    }
    told.insert((client, refusal))
}

/// A name's TXT values at the provider, and whether they were read there. For a provider that can't
/// read them, such as Duck DNS, they are `known`, what the caller wrote.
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

/// Adds `add` to a name's TXT values and removes `remove`, keeping the others the provider has, so
/// two writers of one name keep each other's values. For a provider that can't read them, `known`
/// is taken as what the name has.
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

/// `change_texts`, for a caller already holding `TEXTS`.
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
    /// From that file, for the zone with that name, whose values are removed `expiry` after they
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

    /// The values it added to a name.
    fn values(&self, name: &Name) -> BTreeSet<String> {
        self.added()
            .get(name)
            .map(|values| values.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// Reads its file; no file means nothing added.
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
                    "{}: {name} isn't a challenge name. Remove the file, and the _acme-challenge TXT records its client left in the zone",
                    self.file.display()
                ));
            }
        }
        Ok(())
    }

    /// Writes its file, and reports an error: what the zone has follows the update, whatever
    /// happens to the file.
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
                .and_then(|text| crate::files::write_whole(&self.file, &text))
        };
        if let Err(error) = done {
            warn!(
                "can't save the challenges in {}: {error}. After a restart, any a client leaves behind stay in the zone. Is state_dir a folder ipv6ddns can write?",
                self.file.display()
            );
        }
    }

    /// Records what an update did to a name, from `had` to `has`: values added, at `now`, and
    /// values removed. A value the provider was `read` not to have any more is removed too. Its own
    /// value `sent` again restarts its timer, as a client retrying an authorization sends the same
    /// value; another writer's value stays theirs.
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

    /// How long from `now` until the first of its values is due for removal: at most `expiry`, and
    /// the times are read again then. A clock behind the file's times, as at a start before NTP,
    /// would otherwise make it a sleep of years, which the clock set right later doesn't shorten.
    fn wait(&self, now: u64) -> Option<Duration> {
        let expiry = self.expiry.as_secs();
        self.added()
            .values()
            .flat_map(BTreeMap::values)
            .map(|at| at.saturating_add(expiry))
            .min()
            .map(|due| Duration::from_secs(due.saturating_sub(now)).min(self.expiry))
    }

    /// Removes what clients left, `expiry` after it was added, until `stop`: only those values,
    /// from what the name has. A failed removal is retried a minute later, since nothing else would
    /// remove it.
    async fn expire(
        self: Arc<Self>,
        key: String,
        provider: Arc<dyn Provider>,
        stop: CancellationToken,
    ) {
        loop {
            let wait = self.wait(seconds_now());
            // A wake-up between `wait` and here isn't lost: every waker calls notify_one, whose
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
                // What is due is reread once no update can come in between: one that removed a
                // value and wrote it again while this waited gave it a new time.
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
                        info!(key = %key, "key {key}: removed the challenge for {name} that its client left behind, an hour after it was written");
                    }
                    Err(error) => {
                        for value in &due {
                            values.insert(
                                value.clone(),
                                (now + RETRY.as_secs()).saturating_sub(expiry),
                            );
                        }
                        drop(added);
                        warn!(key = %key, "key {key}: can't remove the challenge for {name} that its client left behind: {error}. Retrying in a minute");
                    }
                }
            }
            self.save();
        }
    }
}

/// A challenge name from a file, in lower case; none for any other name.
fn challenge_name(name: &str) -> Option<Name> {
    Name::from_ascii(name)
        .ok()
        .map(|owner| owner.to_lowercase())
        .filter(|owner| owner.to_ascii().starts_with("_acme-challenge."))
}

/// A challenge file; no file means nothing added.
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
            "{} isn't a challenge file written by ipv6ddns: {error}. Remove it, and the _acme-challenge TXT records its client left in the zone",
            file.display()
        )
    })
}

/// A name as used in a file name: characters a file name can't have become `_`.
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

/// The file of a challenge permission: named after its resolver, its key, its zone and its names,
/// which a short hash stands for. A different order of the permission's names gives the same file,
/// and different names a different one.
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

/// Removes the challenge files in `state_dir` that no permission uses, from a key or permission
/// that was removed, or whose names changed. The values a file lists are removed from its zone
/// first, if that is still one of `zones`; if that fails, it is reported and the file is kept for
/// the next start.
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
                            "{}: no permission uses it, and its zone {} is no longer in zones: the TXT records of {full} it lists stay there, {}",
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
                            "{}: no permission uses it, but the TXT records of {full} it lists can't be removed from the zone {}: {error}. Retrying at the next start",
                            file.display(),
                            read.zone
                        );
                        removed = false;
                    }
                }
            }
            // A file in another format, as an older version wrote it: what it lists is unknown.
            Err(_) => info!(
                "{}: no permission uses it, so it is removed",
                file.display()
            ),
        }
        if removed && let Err(error) = std::fs::remove_file(&file) {
            warn!(
                "can't remove {}: {error}. Is state_dir a folder ipv6ddns can write?",
                file.display()
            );
        }
    }
}

pub struct KeyAtWork {
    pub name: String,
    key: Key,
    /// Where it may be used from; none means wherever the resolver answers.
    allow: Option<Allow>,
    /// Each permission, with the names it keeps; only name permissions keep any, since challenge
    /// records belong to the provider and addresses to the push source.
    grants: Vec<(Grant, Arc<Held>)>,
    applied: AtomicU64,
    refused: AtomicU64,
    last: AtomicU64,
    /// When, within the last minute, it last made a challenge provider write or read.
    recent: std::sync::Mutex<VecDeque<Instant>>,
}

impl KeyAtWork {
    /// Whether it may make a challenge provider work once more this minute: an update and a
    /// provider read count the same.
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

    /// A key, with the challenges and names its permissions kept from before a restart.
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

    /// The tasks that remove the challenges its clients left and the names whose lease ended, until
    /// `stop`: one per challenge or name permission.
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
    /// Where keys without their own `allow` may be used from.
    pub allow: Option<Allow>,
}

/// What a signed message, or an update, resulted in.
pub enum Handled {
    /// It is answered; nothing more is done.
    Reply(Vec<u8>),
    /// A query signed with a trusted key, about a name that isn't the key's: answered like any
    /// other, with the answer signed with the key at that point.
    Sign(usize, Vec<u8>),
    /// It belongs to no key: answered like any other.
    No,
}

fn fqdn(name: &Name) -> Option<Fqdn> {
    name.to_ascii().trim_end_matches('.').parse().ok()
}

/// Whether a name can be a host's: one label below the zone, and no wildcard. A DHCP server sends
/// nothing else, and anything else is refused.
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

/// The file of a name permission: named after its key and its zone.
pub fn names_file(state_dir: &Path, key: &str, zone: &Name) -> PathBuf {
    state_dir.join(format!(
        "names-{},{}.json",
        plain(key),
        plain(&zone.to_ascii())
    ))
}

/// The names a name permission keeps: each name's records, and its lease.
#[derive(Default)]
struct Names {
    records: Store,
    leases: BTreeMap<Name, Lease>,
}

/// How long a name lasts: one lease after its server last sent it.
#[derive(Clone, Copy)]
struct Lease {
    /// The wall-clock second the server last sent the name, as stored in the file.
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

    /// What remains of it.
    fn left(&self) -> Duration {
        self.until
            .saturating_duration_since(tokio::time::Instant::now())
    }
}

/// How long a name sent with that TTL lasts: three times the TTL, at least a minute. A TTL with its
/// highest bit set counts as zero, per RFC 2181. At most three times 2^31 seconds, which an Instant
/// can hold.
fn lease_of(ttl: u32) -> Duration {
    let ttl = if ttl > i32::MAX.unsigned_abs() {
        0
    } else {
        ttl
    };
    (Duration::from_secs(u64::from(ttl)) * TTLS_A_LEASE).max(SHORTEST_LEASE)
}

/// What a permission holds: names for a name permission, nothing for the others.
struct Held {
    names: Mutex<Names>,
    /// Notified at each change, so the next expiry is rescheduled.
    wake: Notify,
}

/// The names an update sends, each with its TTL: those it adds a record to. The TTL is that of the
/// addresses it adds, or else of whatever it adds.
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

/// A names file: each name's records, in wire format and base64, and when its server last sent it,
/// with what TTL.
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

/// The names a file kept, with what remains of their lease; none without a file. A name whose lease
/// has already ended is left out.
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
            "{}: {what} isn't what ipv6ddns writes there. Remove the file: the DHCP server's names come back as it sends them again",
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
        // A `sent` time in the future (after the clock was set back) counts as now: the name gets
        // its full lease again, and never more.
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
    // Synced before renaming: a power cut can't leave it empty, which would stop the start.
    crate::files::write_whole(file, &text).map_err(|error| {
        format!(
            "can't save the names in {}: {error}. Is state_dir a folder ipv6ddns can write?",
            file.display()
        )
    })
}

/// The addresses in records.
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

/// A name's records for those addresses, as a store holds them.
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

/// Gives discovery a name at each of its addresses, for the rest of its lease: the host at each
/// address gets it, now or when it is found.
async fn tell_name(
    reports: &discovery::Reports,
    reporter: &discovery::Reporter,
    name: &Name,
    records: &[Record],
    left: Duration,
) {
    // Zero would mean goodbye: a lease that just ended goes through its expiry instead.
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

/// Tells discovery that a DHCP server no longer gives a name: it goes at once.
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
    /// Gives discovery each kept name for the rest of its lease, and withdraws each when its lease
    /// ends, until `stop`: its server neither sent it again in time nor deleted it.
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
            // A wake-up between `next` and here isn't lost: every waker calls notify_one, whose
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
                info!(key = %key, "key {key}: removed the name {name}: its DHCP server neither renewed nor deleted it within its lease, three times its TTL");
            }
        }
    }
}

impl Updates {
    fn keys(&self) -> Vec<Key> {
        self.keys.iter().map(|key| key.key.clone()).collect()
    }

    /// Takes a client's message. `signable` says whether it came over a transport whose signatures
    /// are checked, `of_resolver` whether the resolver answers this client, and `limit` is the
    /// largest UDP answer.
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
        // Before any key is looked up: a signature over HTTPS or QUIC is never trusted.
        if message.signature.is_some() && !signable {
            if first_told(client, Refusal::NotSignable) {
                warn!(%client, "refused an update or signed query over HTTPS or QUIC, where signatures aren't checked; further ones from this client are refused silently. Send it over plain DNS or DNS over TLS");
            }
            return unsigned(ResponseCode::Refused);
        }
        let now = seconds_now();
        let (at, mac) = match resolver::update::signed(bytes, message, &self.keys(), now) {
            Signed::No if update => {
                if first_told(client, Refusal::Unsigned) {
                    warn!(%client, "refused an unsigned update; further ones from this client are refused silently. A client must sign with a key from updates.keys");
                }
                return unsigned(ResponseCode::Refused);
            }
            Signed::No => return Handled::No,
            Signed::Refused(reply) => {
                if first_told(client, Refusal::BadSignature) {
                    warn!(%client, "refused a message with an unknown key, a wrong signature, or a clock more than five minutes off; further ones from this client are refused silently");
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
            return refuse(format!("{client} isn't allowed to use the key"));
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
                warn!(key = %key.name, %client, "key {}: an update RFC 2136 doesn't allow, or for a name outside its zone: {code}", key.name);
                return signed(&resolver::update::replied(message, code));
            }
        };
        // The first permission that covers all of it: one message can't change records under two.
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
                "an update of the zone {} has a record none of its permissions allow",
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
                warn!(key = %key.name, %client, "key {}: an update failed to write, and changed nothing: {error}", key.name);
                return signed(&resolver::update::replied(message, ResponseCode::ServFail));
            }
        };
        key.applied.fetch_add(1, Ordering::Relaxed);
        key.last.store(now, Ordering::Relaxed);
        let names: Vec<String> = changed.iter().map(ToString::to_string).collect();
        info!(key = %key.name, %client, "key {}: an update of its {} changed {}", key.name, grant.told(), if names.is_empty() { "nothing".to_string() } else { names.join(", ") });
        signed(&resolver::update::replied(message, ResponseCode::NoError))
    }

    /// The authoritative answer to a signed query about one of the key's names: how its client
    /// finds the zone to update. None for any other name.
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
            // One of the key's names, or a name between it and the zone.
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
                // The zone's SOA at the apex, and no data, with the SOA, below it.
                if asked == origin {
                    reply.answers.push(soa)
                } else {
                    reply.authorities.push(soa)
                }
                return Some(reply);
            }
            // For other types, only a name the key may change is the key's: the names in between
            // belong to everyone.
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
                                warn!(key = %key.name, "key {}: can't read the TXT records of {full}: {error}", key.name);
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

    /// A reply to a signed query that was answered like any other, signed with its key.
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

/// A challenge update, applied to what the provider has for each name it touches: its prerequisites
/// are checked against that, and each value it adds or deletes is added to or removed from it, so
/// another writer's values for the name stay. Deleting all of a name's TXT records, or all its
/// records, removes only the values this permission added: the others aren't the key's. With
/// several names, if one fails, those written before it are restored, so nothing changes, as far as
/// the provider allows.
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
            .ok_or_else(|| Failed::Write(format!("{name} isn't a name a provider accepts")))?;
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
                        "can't restore the challenge for {full} after a failed update: {error}. Its client is told the update failed, and removes it or sends it again"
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

/// An address update, applied to what the push source has, whoever sent it: a router's
/// `/nic/update`, or a run before a restart. Its prerequisites are checked against that, and what
/// it adds or deletes changes it; what it doesn't mention stays.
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
        // Addresses sent again restart their lifetime.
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

/// An update of a DHCP server's names. Its changes are written to the file first, and one that
/// can't be written changes nothing. Each name it sends restarts its lease, from the TTL sent: its
/// addresses are given to discovery for that long.
async fn change_names(
    held: &Held,
    reports: &discovery::Reports,
    reporter: &discovery::Reporter,
    file: Option<&Path>,
    read: &Update<'_>,
) -> Result<BTreeSet<Name>, Failed> {
    // One update per permission at a time: its changes are written before the next.
    let mut names = held.names.lock().await;
    read.holds(&names.records).map_err(Failed::Prerequisite)?;
    let mut records = names.records.clone();
    let changed = read.apply(&mut records);
    let mut leases = names.leases.clone();
    let sent = sent(read);
    for (name, ttl) in &sent {
        leases.insert(name.clone(), Lease::now(*ttl));
    }
    // Every name added has a lease, since each IN record is in `sent`, and none outlives its
    // records: a lease's expiry removes both.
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
        // A name deleted, or one that lost an address, goes at once, and comes back at the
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

    /// A provider for the zone example.com that keeps the TXT records it is given, and fails on
    /// request: at every name, or at one. A `blind` one can't read them, like Duck DNS.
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
#[path = "updates_tests.rs"]
mod tests;
