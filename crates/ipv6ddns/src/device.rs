//! ipv6ddns as a Home Assistant device: its identity and key, its entities built from the program's
//! state, and what its clients tell it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use base64::Engine;
use esphome::{Device, Entities, Entity, Kind, Server, State as Now, SubDevice, Told};
use serde::{Deserialize, Serialize};
use sha1::{Digest, Sha1};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::app::State;

/// How often the entities are rebuilt from the state.
const AGAIN: Duration = Duration::from_secs(2);
/// How long after the start the entity list may grow while Home Assistant is connected: it
/// reconnects within seconds of a restart, before the names are known, and would otherwise see none
/// of them until its next connection.
const SETTLING: Duration = Duration::from_secs(60);
/// The shortest interval between entity list growths while settling, since each one disconnects
/// Home Assistant.
const SETTLING_EVERY: Duration = Duration::from_secs(10);
/// The longest a Home Assistant state can be.
const LONGEST: usize = 255;
/// How many connections a device listener holds at once; past that, a new one is dropped on
/// arrival. Home Assistant needs one, and a client may stay as long as it pings.
const PLACES: usize = 32;
/// The file holding the device's identity and the key Home Assistant gave it, in the state folder.
pub const STATE_FILE: &str = "homeassistant.state";

/// The contents of the state file.
#[derive(Default, Serialize, Deserialize)]
struct Kept {
    mac: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key: Option<String>,
}

/// Whether a state file is in 0.31's format: an identity and the key, without a MAC.
fn of_0_31(text: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(text)
        .is_ok_and(|kept| kept.get("identity").is_some() && kept.get("mac").is_none())
}

/// A locally administered unicast MAC made from those bytes: no vendor's, and not a group.
fn mac_of(bytes: &[u8]) -> String {
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&bytes[..6]);
    mac[0] = (mac[0] & 0xfc) | 0x02;
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn random() -> Vec<u8> {
    use std::hash::{BuildHasher, Hasher};
    let one = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
            .to_be_bytes()
    };
    [one(), one()].concat()
}

/// Who the device is, and the key it uses.
pub struct Identity {
    pub mac: String,
    pub key: Option<[u8; 32]>,
    /// The state file, for a device whose key Home Assistant provides; none for a device with its
    /// own key, which writes nothing.
    pub file: Option<PathBuf>,
    /// The lock of the state file, held while the program runs.
    _lock: Option<std::fs::File>,
}

impl Identity {
    /// The device's identity: from its key, or from its state file, which is created at the first
    /// start and locked while the program runs, since each instance needs its own.
    pub fn of(settings: &config::HomeAssistant, state_dir: &Path) -> Result<Self, String> {
        if let Some(key) = settings.key {
            return Ok(Self {
                mac: mac_of(&Sha1::digest(key)),
                key: Some(key),
                file: None,
                _lock: None,
            });
        }
        let file = state_dir.join(STATE_FILE);
        std::fs::create_dir_all(state_dir).map_err(|error| {
            format!(
                "can't create the state folder {}: {error}",
                state_dir.display()
            )
        })?;
        let lock_file = state_dir.join(format!("{STATE_FILE}.lock"));
        let lock = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(&lock_file)
            .map_err(|error| {
                format!(
                    "can't create {}: {error}. Is state_dir a folder ipv6ddns can write?",
                    lock_file.display()
                )
            })?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => {
                return Err(format!(
                    "{} is in use by another running instance: each instance is its own device and needs its own state folder. Give this one another state_dir, or its own key",
                    file.display()
                ));
            }
            Err(std::fs::TryLockError::Error(error)) => {
                return Err(format!("can't lock {}: {error}", lock_file.display()));
            }
        }
        let made = || -> Result<Kept, String> {
            let made = Kept {
                mac: mac_of(&random()),
                key: None,
            };
            let text = serde_json::to_string(&made).map_err(|error| error.to_string())?;
            crate::files::write_whole(&file, &text).map_err(|error| {
                format!(
                    "can't write {}: {error}. Is state_dir a folder ipv6ddns can write?",
                    file.display()
                )
            })?;
            Ok(made)
        };
        let kept: Kept = match std::fs::read_to_string(&file) {
            Ok(text) => match serde_json::from_str(&text) {
                Ok(kept) => kept,
                // 0.31 kept an identity that included the MAC: the 0.32 device is new to Home
                // Assistant anyway, so it is created as on a first start.
                Err(_) if of_0_31(&text) => {
                    tracing::warn!(file = %file.display(), "the state file is from ipv6ddns 0.31: the device is new, and Home Assistant must add it again");
                    made()?
                }
                Err(error) => {
                    return Err(format!(
                        "{} isn't in the format ipv6ddns writes: {error}. Remove it; the device is then new, and Home Assistant must add it again",
                        file.display()
                    ));
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => made()?,
            Err(error) => return Err(format!("{} can't be read: {error}", file.display())),
        };
        let key = kept
            .key
            .as_deref()
            .and_then(|key| base64::engine::general_purpose::STANDARD.decode(key).ok())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok());
        Ok(Self {
            mac: kept.mac,
            key,
            file: Some(file),
            _lock: Some(lock),
        })
    }

    /// Stores the key Home Assistant gave the device, or that it has none again.
    fn keep(&self, key: Option<[u8; 32]>) -> std::io::Result<()> {
        let Some(file) = &self.file else {
            return Ok(());
        };
        let kept = Kept {
            mac: self.mac.clone(),
            key: key.map(|key| base64::engine::general_purpose::STANDARD.encode(key)),
        };
        crate::files::write_whole(
            file,
            &serde_json::to_string(&kept).map_err(std::io::Error::other)?,
        )
    }
}

/// An id in entity form: lower-case letters, digits and underscores.
fn plain(text: &str) -> String {
    text.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// A name's addresses as one state: the first ones that fit, and a count of the rest.
pub fn addresses(all: &[IpAddr]) -> String {
    let told: Vec<String> = all.iter().map(ToString::to_string).collect();
    let whole = told.join(", ");
    if whole.len() <= LONGEST {
        return whole;
    }
    for shown in (0..told.len()).rev() {
        let text = format!("{}, +{} more", told[..shown].join(", "), told.len() - shown);
        if text.len() <= LONGEST {
            return text;
        }
    }
    format!("+{} more", told.len())
}

/// A zone's name, as an entity reports it.
struct Of {
    /// The zone's configuration name, and the full name.
    zone: String,
    name: String,
    addresses: Vec<IpAddr>,
    /// The wall-clock second it was last written, and whether that failed; none for a resolver
    /// zone, which writes nothing.
    updated: Option<Option<u64>>,
    failed: bool,
}

/// The id a zone's sub-device gets from its key alone: FNV-1, like an entity's key.
fn zone_hash(zone: &str) -> u32 {
    zone.bytes().fold(2_166_136_261u32, |hash, byte| {
        hash.wrapping_mul(16_777_619) ^ u32::from(byte)
    })
}

/// Each zone's sub-device id: derived from the zone's key, so the same at every start, never 0 (the
/// device's own), and unique to one zone. When two zones' keys give the same id, the first by key
/// gets it and the other gets the next free one: Home Assistant identifies a sub-device by its id,
/// and would merge the two.
fn zone_ids<'a>(
    zones: impl IntoIterator<Item = &'a str>,
    hash: impl Fn(&str) -> u32,
) -> BTreeMap<String, u32> {
    let zones: std::collections::BTreeSet<&str> = zones.into_iter().collect();
    // Each zone's own id first, so the next free id is never another zone's own.
    let mut taken = std::collections::BTreeSet::new();
    let mut ids = BTreeMap::new();
    let mut later = Vec::new();
    for zone in zones {
        let id = hash(zone).max(1);
        if taken.insert(id) {
            ids.insert(zone.to_string(), id);
        } else {
            later.push((zone, id));
        }
    }
    for (zone, mut id) in later {
        while !taken.insert(id) {
            id = id.wrapping_add(1).max(1);
        }
        ids.insert(zone.to_string(), id);
    }
    ids
}

/// A zone's sub-device in Home Assistant, holding its names. Home Assistant identifies an entity by
/// its sub-device and name, and a name belongs to one zone, so a name in two zones is two entities,
/// one per zone. Its name combines the device's and the zone's, so two instances with a zone of the
/// same key are two devices.
fn zone_device(device: &str, zone: &str, id: u32) -> SubDevice {
    SubDevice {
        id,
        name: format!("{device} {zone}"),
    }
}

/// The configured zones: provider zones and those the resolvers answer.
pub fn configured_zones(config: &config::Config) -> Vec<String> {
    config
        .zones
        .keys()
        .chain(config.local_zones.keys())
        .cloned()
        .collect()
}

/// The sub-device of every configured zone, listed by the device from its start: Home Assistant
/// removes an unlisted one, with its entities and their settings, and a connection may arrive
/// before a zone's names are known.
fn zone_devices(friendly_name: &str, zones: &[String]) -> Vec<SubDevice> {
    zone_ids(zones.iter().map(String::as_str), zone_hash)
        .into_iter()
        .map(|(zone, id)| zone_device(friendly_name, &zone, id))
        .collect()
}

/// The entities for the current state.
pub fn entities(state: &State) -> Vec<(Entity, Now)> {
    let (now, wall) = (
        tokio::time::Instant::now(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    );
    let mut names: Vec<Of> = Vec::new();
    for (zone, (_, status)) in &state.zones {
        for name in &status.borrow().names {
            names.push(Of {
                zone: zone.clone(),
                name: name.name.to_string(),
                addresses: name.wanted.clone(),
                updated: Some(
                    name.updated
                        .map(|at| wall.saturating_sub(now.saturating_duration_since(at).as_secs())),
                ),
                failed: name.error.is_some(),
            });
        }
    }
    // The resolver zones: each one's names once, even if two resolvers answer it.
    let locals: BTreeMap<String, String> = state
        .config
        .iter()
        .flat_map(|config| config.local_zones.iter())
        .map(|(key, zone)| (zone.zone.to_string(), key.clone()))
        .collect();
    for runtime in state.resolvers.values() {
        for (origin, hosts) in runtime.zones(std::time::Instant::now()) {
            let zone = locals.get(&origin).cloned().unwrap_or(origin);
            for (name, of) in hosts {
                if !names
                    .iter()
                    .any(|known| known.zone == zone && known.name == name)
                {
                    names.push(Of {
                        zone: zone.clone(),
                        name,
                        addresses: of,
                        updated: None,
                        failed: false,
                    });
                }
            }
        }
    }
    // Two names with the same id, such as a-b and a.b in a zone, are distinguished by a hash of
    // each.
    let mut ids: BTreeMap<String, usize> = BTreeMap::new();
    for of in &names {
        *ids.entry(plain(&format!("{}_{}", of.zone, of.name)))
            .or_default() += 1;
    }
    // The device's name, as Home Assistant shows it.
    let device = state
        .config
        .as_ref()
        .and_then(|config| config.homeassistant.as_ref())
        .map_or("ipv6ddns", |settings| settings.friendly_name.as_str());
    // Every zone gets its id, with or without names, so a zone's id doesn't depend on which zones
    // have names now.
    let zone_ids = zone_ids(
        state
            .zones
            .keys()
            .chain(locals.values())
            .map(String::as_str)
            .chain(names.iter().map(|of| of.zone.as_str())),
        zone_hash,
    );
    let mut out = Vec::new();
    for of in &names {
        let mut id = plain(&format!("{}_{}", of.zone, of.name));
        if ids.get(&id).is_some_and(|count| *count > 1) {
            let hash = Sha1::digest(format!("{}/{}", of.zone, of.name));
            id = format!(
                "{id}_{:02x}{:02x}{:02x}{:02x}",
                hash[0], hash[1], hash[2], hash[3]
            );
        }
        // A name's update result is a diagnostic, beside its addresses, which are its state.
        let entity = |suffix: &str, shown: &str, kind: Kind, diagnostic: bool| Entity {
            id: format!("{id}_{suffix}"),
            name: format!("{} {shown}", of.name),
            kind,
            diagnostic,
            // One per name: Home Assistant adds them disabled, and the user enables the ones they
            // want.
            disabled_by_default: true,
            device: Some(zone_device(device, &of.zone, zone_ids[&of.zone])),
        };
        out.push((
            entity(
                "addresses",
                "addresses",
                Kind::Text {
                    device_class: "",
                    icon: "mdi:ip-network",
                },
                false,
            ),
            Now::Text(addresses(&of.addresses)),
        ));
        if let Some(updated) = of.updated {
            let when = updated.map_or(Now::None, |at| {
                Now::Text(crate::report::date(i64::try_from(at).unwrap_or(0)))
            });
            out.push((
                entity(
                    "last_update",
                    "last update",
                    Kind::Text {
                        device_class: "timestamp",
                        icon: "",
                    },
                    true,
                ),
                when,
            ));
            out.push((
                entity("update", "update", Kind::Problem, true),
                Now::On(of.failed),
            ));
        }
    }
    let hosts = state.hosts.now().hosts.len();
    out.push((
        Entity {
            id: "discovered_hosts".into(),
            name: "Discovered hosts".into(),
            kind: Kind::Count {
                unit: "hosts",
                icon: "mdi:lan",
            },
            diagnostic: true,
            disabled_by_default: false,
            device: None,
        },
        Now::Number(hosts as f32),
    ));
    out.extend(problems(&crate::report::problems(state)));
    out.extend(alarms(&state.guarded.borrow()));
    out.push((
        Entity {
            id: "update_now".into(),
            name: "Update now".into(),
            kind: Kind::Button {
                icon: "mdi:refresh",
            },
            diagnostic: false,
            disabled_by_default: false,
            device: None,
        },
        Now::None,
    ));
    out
}

/// What is wrong, as the report's first section has it: a problem, on while anything fails, and a
/// count of each kind, which is 0 when there is none, so each always has a number.
fn problems(now: &crate::report::Problems) -> Vec<(Entity, Now)> {
    let entity = |id: &str, name: &str, kind: Kind| Entity {
        id: id.to_string(),
        name: name.to_string(),
        kind,
        diagnostic: false,
        disabled_by_default: false,
        device: None,
    };
    let count = |id: &str, name: &str, unit: &'static str, icon: &'static str, n: usize| {
        (
            entity(id, name, Kind::Count { unit, icon }),
            Now::Number(n as f32),
        )
    };
    vec![
        (
            entity("problems", "Problems", Kind::Problem),
            Now::On(now.failing > 0),
        ),
        count(
            "problems_failing",
            "Problems failing",
            "failing",
            "mdi:alert-circle-outline",
            now.failing,
        ),
        count(
            "problems_alarms_ended",
            "Problems alarms ended",
            "alarms",
            "mdi:shield-check-outline",
            now.ended(),
        ),
        count(
            "problems_warnings",
            "Problems warnings",
            "warnings",
            "mdi:alert-outline",
            now.warnings(),
        ),
    ]
}

/// The guard's entities, when it runs: a problem sensor per alarm kind, on while an alarm of that
/// kind is active, and the last alarm's text.
fn alarms(guarded: &discovery::guard::Guarded) -> Vec<(Entity, Now)> {
    if !guarded.enabled {
        return Vec::new();
    }
    let entity = |id: String, name: &str, kind: Kind| Entity {
        id,
        name: name.to_string(),
        kind,
        diagnostic: false,
        disabled_by_default: false,
        device: None,
    };
    let mut out: Vec<(Entity, Now)> = discovery::guard::Kind::ALL
        .iter()
        .map(|of| {
            let on = guarded
                .alarms
                .iter()
                .any(|alarm| alarm.kind == *of && alarm.active);
            (
                entity(format!("alarm_{}", of.name()), of.title(), Kind::Problem),
                Now::On(on),
            )
        })
        .collect();
    // The alarms are newest first: active ones, then ended ones.
    let last = guarded
        .alarms
        .iter()
        .max_by_key(|alarm| alarm.last)
        .map_or_else(
            || "none".to_string(),
            |alarm| {
                let ended = if alarm.active { "" } else { " (ended)" };
                let text = format!("{}{ended}: {}", alarm.kind.title(), alarm.text);
                // A Home Assistant state is at most 255 characters.
                text.chars().take(255).collect()
            },
        );
    out.push((
        entity(
            "last_alarm".to_string(),
            "Last alarm",
            Kind::Text {
                device_class: "",
                icon: "mdi:shield-alert-outline",
            },
        ),
        Now::Text(last),
    ));
    out
}

/// What the device is built from, out of the configuration.
pub struct Made {
    pub server: Arc<Server>,
    entities: watch::Sender<Entities>,
    told: mpsc::Receiver<Told>,
    identity: Identity,
    /// Whether a client with the key is connected: Home Assistant sources wait for it.
    pub connected: watch::Sender<bool>,
}

/// Creates the device, before anything serves it.
pub fn make(
    settings: &config::HomeAssistant,
    state_dir: &Path,
    wanted: Vec<(String, String)>,
    zones: &[String],
) -> Result<Made, String> {
    let identity = Identity::of(settings, state_dir)?;
    let (entities, entities_rx) = watch::channel(Entities::default());
    let (told_tx, told) = mpsc::channel(64);
    let server = Arc::new(Server {
        device: Device {
            name: settings.name.clone(),
            friendly_name: settings.friendly_name.clone(),
            mac: identity.mac.clone(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            devices: zone_devices(&settings.friendly_name, zones),
        },
        entities: entities_rx,
        wanted,
        key: RwLock::new(identity.key),
        provisioning: settings.key.is_none(),
        told: told_tx,
        trusted: AtomicUsize::new(0),
    });
    let (connected, _) = watch::channel(false);
    info!(mac = %identity.mac, "the Home Assistant device is {} ({}){}", settings.name, identity.mac, if settings.key.is_none() && identity.key.is_none() { ": waiting for Home Assistant to give it its key" } else { "" });
    Ok(Made {
        server,
        entities,
        told,
        identity,
        connected,
    })
}

/// The entities to show, given those that exist `now`: the ones already shown, in their order, each
/// with its current state or none for a name that went; and, when the list `may_grow`, the new ones
/// after them. An entity is never removed while ipv6ddns runs: Home Assistant would have to
/// reconnect and would show it as gone, though a departed name often comes back.
fn kept(shown: &mut Vec<Entity>, now: Vec<(Entity, Now)>, may_grow: bool) -> Vec<(Entity, Now)> {
    let mut states: BTreeMap<String, (Entity, Now)> = now
        .into_iter()
        .map(|(entity, state)| (entity.id.clone(), (entity, state)))
        .collect();
    let mut out: Vec<(Entity, Now)> = shown
        .iter()
        .map(|entity| match states.remove(&entity.id) {
            Some((_, state)) => (entity.clone(), state),
            None => (entity.clone(), Now::None),
        })
        .collect();
    if may_grow {
        for (entity, state) in states.into_values() {
            shown.push(entity.clone());
            out.push((entity, state));
        }
    }
    out
}

/// Whether the shown entities may take in new ones: only while no client with the key is connected.
/// Home Assistant reads the list only when it connects, so adding an entity while it is connected
/// would mean disconnecting it; new entities wait for its next connection instead, such as after
/// either side restarts. While `settling`, after the start, they are taken in at most every
/// [`SETTLING_EVERY`]: Home Assistant reconnects within seconds of a restart, before the names are
/// known.
fn may_grow(new: bool, unseen: bool, settling: bool, grown: Option<Duration>) -> bool {
    new && (unseen || settling && grown.is_none_or(|since| since >= SETTLING_EVERY))
}

/// Keeps the device's entities in line with the state, and does what its clients ask, until `stop`.
pub async fn run(
    made: Made,
    state: State,
    watched: Vec<Arc<sources::homeassistant::Entity>>,
    stop: CancellationToken,
) {
    let Made {
        server,
        entities,
        mut told,
        identity,
        connected,
    } = made;
    let mut shown: Vec<Entity> = Vec::new();
    let mut grown: Option<tokio::time::Instant> = None;
    loop {
        let all = self::entities(&state);
        let new = all
            .iter()
            .any(|(entity, _)| !shown.iter().any(|known| known.id == entity.id));
        let unseen = server.trusted.load(std::sync::atomic::Ordering::SeqCst) == 0;
        let settling = state.started.elapsed() < SETTLING;
        let may_grow = may_grow(new, unseen, settling, grown.map(|at| at.elapsed()));
        if may_grow {
            grown = Some(tokio::time::Instant::now());
        }
        let now = Arc::new(kept(&mut shown, all, may_grow));
        entities.send_if_modified(|current| {
            let differs = *current != now;
            if differs {
                *current = Arc::clone(&now);
            }
            differs
        });
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(AGAIN) => {}
            event = told.recv() => match event {
                None => return,
                Some(Told::Pressed(button)) if button == "update_now" => {
                    info!("Home Assistant asked to write every name again now");
                    state.ask_update();
                }
                Some(Told::Pressed(_)) => {}
                Some(Told::State { entity, attribute, state: value }) => {
                    for source in watched.iter().filter(|source| source.entity == entity && source.attribute == attribute) {
                        source.tell(&value);
                    }
                }
                // The count is read now: of two connections that came and went together, the last
                // one to report need not be the last.
                Some(Told::Connected(_)) => {
                    let count = server.trusted.load(std::sync::atomic::Ordering::SeqCst);
                    connected.send_if_modified(|was| {
                        let now = count > 0;
                        let differs = *was != now;
                        *was = now;
                        differs
                    });
                }
                Some(Told::Key(key)) => {
                    match identity.keep(key) {
                        Ok(()) if key.is_some() => info!("Home Assistant gave the device its key: from now on, only it can connect"),
                        Ok(()) => info!("the device's key was removed: waiting for Home Assistant to give it a new one"),
                        Err(error) => warn!("can't save the key Home Assistant gave the device in its state file: {error}. A restart loses it, and Home Assistant must add the device again"),
                    }
                }
            },
        }
    }
}

/// Serves the device's connections on a socket until `stop`. A client outside the listener's
/// allowed clients is not accepted, nor one past the listener's limit.
pub async fn serve(
    listener: TcpListener,
    server: Arc<Server>,
    allow: Option<crate::dns::Allow>,
    stop: CancellationToken,
) {
    let places = Arc::new(tokio::sync::Semaphore::new(PLACES));
    loop {
        let (stream, from) = tokio::select! {
            () = stop.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    debug!(%error, "accepting a connection to the device failed");
                    // Out of file descriptors, for example: retried at once, it would fail at once
                    // again.
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(Duration::from_millis(100)) => {}
                    }
                    continue;
                }
            },
        };
        if allow
            .as_ref()
            .is_some_and(|allow| !crate::dns::allows(allow, from.ip()))
        {
            debug!(%from, "refused a connection to the device from a client outside its listener's allow");
            continue;
        }
        let Ok(place) = Arc::clone(&places).try_acquire_owned() else {
            debug!(%from, "refused a connection to the device: all {PLACES} connections are in use");
            continue;
        };
        let (server, stop) = (Arc::clone(&server), stop.clone());
        tokio::spawn(async move {
            let _place = place;
            tokio::select! {
                () = stop.cancelled() => {}
                () = esphome::serve(stream, server) => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_listener_lets_go_a_connection_past_its_places() {
        use tokio::io::AsyncReadExt;
        let (_entities, entities) = watch::channel(Entities::default());
        let (told, _told) = mpsc::channel(64);
        let server = Arc::new(Server {
            device: Device {
                name: "ipv6ddns".into(),
                friendly_name: "ipv6ddns".into(),
                mac: "02:11:22:33:44:55".into(),
                version: "0".into(),
                devices: Vec::new(),
            },
            entities,
            wanted: Vec::new(),
            key: RwLock::new(Some([7; 32])),
            provisioning: false,
            told,
            trusted: AtomicUsize::new(0),
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve(listener, server, None, stop.clone()));
        // Silent clients hold their slots until their handshake times out.
        let mut held = Vec::new();
        for _ in 0..PLACES {
            held.push(tokio::net::TcpStream::connect(at).await.unwrap());
        }
        let mut past = tokio::net::TcpStream::connect(at).await.unwrap();
        let read = tokio::time::timeout(Duration::from_secs(5), past.read(&mut [0; 1])).await;
        assert!(matches!(read, Ok(Ok(0))), "{read:?}");
        stop.cancel();
    }

    #[test]
    fn each_zone_is_a_sub_device_of_its_own() {
        // Home Assistant builds an entity's unique id from its sub-device and name: a name in two
        // zones is two entities only if the zones are two sub-devices.
        let ids = zone_ids(["lan", "local"], zone_hash);
        assert_ne!(ids["lan"], ids["local"]);
        assert_ne!(ids["lan"], 0, "0 is the device itself");
        assert_eq!(
            ids,
            zone_ids(["local", "lan", "lan"], zone_hash),
            "the same at every start"
        );
        // A zone's id is its own, whatever other zones exist.
        assert_eq!(zone_ids(["lan"], zone_hash)["lan"], ids["lan"]);
        // Named after the device, as its user named it.
        assert_eq!(zone_device("ipv6ddns", "lan", 5).name, "ipv6ddns lan");
        assert_eq!(zone_device("DDNS home", "lan", 5).name, "DDNS home lan");
    }

    #[test]
    fn two_zones_whose_keys_give_one_id_are_two_sub_devices() {
        // Home Assistant identifies a sub-device by its id: with one id, the two zones would be one
        // device, and a name in both would be one entity.
        let ids = zone_ids(["a", "b", "c"], |_| 7);
        assert_eq!((ids["a"], ids["b"], ids["c"]), (7, 8, 9));
        // The next free id is not another zone's own.
        let ids = zone_ids(["a", "b", "c"], |zone| if zone == "c" { 8 } else { 7 });
        assert_eq!((ids["a"], ids["b"], ids["c"]), (7, 9, 8));
        // Never 0, the device's own, even when the hash is 0 or the maximum.
        let ids = zone_ids(
            ["a", "b", "c"],
            |zone| if zone == "a" { 0 } else { u32::MAX },
        );
        assert_eq!((ids["a"], ids["b"], ids["c"]), (1, u32::MAX, 2));
    }

    #[test]
    fn new_entities_wait_while_home_assistant_is_connected() {
        assert!(may_grow(true, true, false, None));
        assert!(
            !may_grow(true, false, false, None),
            "connected: it would be let go"
        );
        assert!(!may_grow(false, true, false, None));
        // After a start, Home Assistant connects before the names are known: they are taken in
        // while it is connected, but no more often than every SETTLING_EVERY.
        assert!(may_grow(true, false, true, None));
        assert!(!may_grow(true, false, true, Some(SETTLING_EVERY / 2)));
        assert!(may_grow(true, false, true, Some(SETTLING_EVERY)));
        assert!(!may_grow(false, false, true, None));
    }

    #[test]
    fn every_configured_zone_is_a_sub_device_from_the_start() {
        // Home Assistant removes an unlisted sub-device, with the entities a user enabled: the
        // zones' sub-devices are listed before their names are known.
        let zones = ["office".to_string(), "home".to_string()];
        let devices = zone_devices("DDNS", &zones);
        let names: Vec<&str> = devices.iter().map(|device| device.name.as_str()).collect();
        assert_eq!(names, ["DDNS home", "DDNS office"]);
        // With the ids the zones' entities have.
        let ids = zone_ids(zones.iter().map(String::as_str), zone_hash);
        assert!(
            devices
                .iter()
                .all(|device| ids.values().any(|id| *id == device.id))
        );
    }

    #[test]
    fn an_entity_stays_while_ipv6ddns_runs_and_new_ones_wait_their_turn() {
        let entity = |id: &str| Entity {
            id: id.into(),
            name: id.into(),
            kind: Kind::Text {
                device_class: "",
                icon: "",
            },
            diagnostic: false,
            disabled_by_default: false,
            device: None,
        };
        let text = |text: &str| Now::Text(text.into());
        let ids = |of: &[(Entity, Now)]| -> Vec<String> {
            of.iter().map(|(entity, _)| entity.id.clone()).collect()
        };
        let mut shown = Vec::new();
        let first = kept(
            &mut shown,
            vec![(entity("nas"), text("a")), (entity("tv"), text("b"))],
            true,
        );
        assert_eq!(ids(&first), ["nas", "tv"]);
        // The tv left and a phone arrived while the list may not grow: the tv stays, with no state,
        // and the phone waits.
        let then = kept(
            &mut shown,
            vec![(entity("phone"), text("c")), (entity("nas"), text("a2"))],
            false,
        );
        assert_eq!(
            then,
            [(entity("nas"), text("a2")), (entity("tv"), Now::None)]
        );
        // Once it may grow, the phone comes after the existing ones.
        let later = kept(
            &mut shown,
            vec![(entity("phone"), text("c")), (entity("tv"), text("b"))],
            true,
        );
        assert_eq!(
            later,
            [
                (entity("nas"), Now::None),
                (entity("tv"), text("b")),
                (entity("phone"), text("c"))
            ]
        );
    }

    #[tokio::test]
    async fn two_names_of_one_id_each_get_a_hash_and_the_others_keep_theirs() {
        use tokio::sync::watch;
        let name = |text: &str| crate::reconcile::NameStatus {
            name: text.parse().unwrap(),
            tasks: vec!["lan".into()],
            wanted: vec!["2001:db8::1".parse().unwrap()],
            error: None,
            updated: None,
            updates: 0,
            failures: 0,
            due: None,
            waits: None,
            writing: false,
        };
        let zone = crate::zone::ZoneStatus {
            zone: Some("lan.example.com".parse().unwrap()),
            error: None,
            names: vec![
                name("a-b.lan.example.com"),
                name("a.b.lan.example.com"),
                name("nas.lan.example.com"),
            ],
        };
        let mut state = State::empty();
        state.zones.insert(
            "lan".into(),
            ("technitium", watch::channel(Arc::new(zone)).1),
        );
        let ids = || -> Vec<String> {
            entities(&state)
                .into_iter()
                .map(|(entity, _)| entity.id)
                .filter(|id| id.ends_with("_addresses"))
                .collect()
        };
        let first = ids();
        assert_eq!(first.len(), 3, "{first:?}");
        let plain_id = "lan_a_b_lan_example_com";
        for id in &first[..2] {
            assert!(
                id.starts_with(&format!("{plain_id}_")) && id.len() == plain_id.len() + 9 + 10,
                "{id}"
            );
        }
        assert_ne!(first[0], first[1]);
        assert_eq!(first[2], "lan_nas_lan_example_com_addresses");
        assert_eq!(ids(), first, "the same at each look");
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_wrong_is_a_problem_and_a_count_of_each_kind_which_is_0_when_there_is_none() {
        let shown = |state: &State| -> Vec<(String, Now)> {
            problems(&crate::report::problems(state))
                .into_iter()
                .map(|(entity, now)| (entity.id, now))
                .collect()
        };
        let mut state = State::empty();
        // Nothing wrong: every count is there, at 0.
        assert_eq!(
            shown(&state),
            [
                ("problems".to_string(), Now::On(false)),
                ("problems_failing".to_string(), Now::Number(0.0)),
                ("problems_alarms_ended".to_string(), Now::Number(0.0)),
                ("problems_warnings".to_string(), Now::Number(0.0)),
            ]
        );
        // They are among the device's entities whether or not the guard runs.
        let ids: Vec<String> = entities(&state)
            .into_iter()
            .map(|(entity, _)| entity.id)
            .collect();
        for id in [
            "problems",
            "problems_failing",
            "problems_alarms_ended",
            "problems_warnings",
        ] {
            assert!(ids.iter().any(|known| known == id), "{id} in {ids:?}");
        }
        // An alarm that goes on fails; one that ended and a warning are counted apart, and are
        // not a problem by themselves.
        let at = std::time::SystemTime::now();
        let alarm = |kind, subject: &str, active| {
            discovery::guard::Alarm::example(kind, subject, Some("eth0"), "seen", at, 1, active)
        };
        let guarded = |alarms| {
            watch::channel(Arc::new(discovery::guard::Guarded {
                enabled: true,
                alarms,
                ..Default::default()
            }))
            .1
        };
        state.guarded = guarded(vec![alarm(
            discovery::guard::Kind::Conflict,
            "192.168.1.9",
            false,
        )]);
        state
            .events
            .warn("there is a push source, and no web server");
        assert_eq!(
            shown(&state),
            [
                ("problems".to_string(), Now::On(false)),
                ("problems_failing".to_string(), Now::Number(0.0)),
                ("problems_alarms_ended".to_string(), Now::Number(1.0)),
                ("problems_warnings".to_string(), Now::Number(1.0)),
            ]
        );
        state.guarded = guarded(vec![
            alarm(discovery::guard::Kind::RogueRouter, "fe80::66", true),
            alarm(discovery::guard::Kind::Conflict, "192.168.1.9", false),
        ]);
        assert_eq!(
            shown(&state),
            [
                ("problems".to_string(), Now::On(true)),
                ("problems_failing".to_string(), Now::Number(1.0)),
                ("problems_alarms_ended".to_string(), Now::Number(1.0)),
                ("problems_warnings".to_string(), Now::Number(1.0)),
            ]
        );
    }

    #[test]
    fn the_guard_has_a_problem_of_each_kind_of_alarm_and_the_last_alarms_text() {
        let at = std::time::SystemTime::UNIX_EPOCH + Duration::from_secs(1_765_000_000);
        let alarm = |kind, subject: &str, active, later: u64| {
            discovery::guard::Alarm::example(
                kind,
                subject,
                Some("eth0"),
                &format!("{subject} was seen"),
                at + Duration::from_secs(later),
                1,
                active,
            )
        };
        let mut guarded = discovery::guard::Guarded {
            enabled: true,
            alarms: vec![
                alarm(discovery::guard::Kind::RogueRouter, "fe80::66", true, 0),
                alarm(discovery::guard::Kind::Conflict, "192.168.1.9", false, 5),
            ],
            ..Default::default()
        };
        let shown: Vec<(String, Now)> = alarms(&guarded)
            .into_iter()
            .map(|(entity, now)| (entity.id, now))
            .collect();
        assert_eq!(
            shown,
            [
                ("alarm_rogue_router".to_string(), Now::On(true)),
                ("alarm_rogue_dhcp".to_string(), Now::On(false)),
                ("alarm_spoofed_address".to_string(), Now::On(false)),
                ("alarm_address_conflict".to_string(), Now::On(false)),
                (
                    "last_alarm".to_string(),
                    Now::Text("Address conflict (ended): 192.168.1.9 was seen".to_string())
                ),
            ]
        );
        guarded.enabled = false;
        assert!(alarms(&guarded).is_empty());
    }

    #[test]
    fn a_names_addresses_are_one_state_of_255_characters_at_the_most() {
        let few: Vec<IpAddr> = ["192.168.1.9", "2001:db8::1"]
            .iter()
            .map(|ip| ip.parse().unwrap())
            .collect();
        assert_eq!(addresses(&few), "192.168.1.9, 2001:db8::1");
        let many: Vec<IpAddr> = (0..12)
            .map(|i| {
                format!("2001:db8:1234:5678:9abc:def0:1234:{i:x}")
                    .parse()
                    .unwrap()
            })
            .collect();
        let told = addresses(&many);
        assert!(told.len() <= 255 && told.ends_with(" more"), "{told}");
        let shown = told.matches("2001:").count();
        assert!(told.ends_with(&format!("+{} more", 12 - shown)), "{told}");
        // With the longest addresses, and many of them: the first is always shown, and the state
        // never starts empty.
        let longest: Vec<IpAddr> = (0..1000u32)
            .map(|i| {
                IpAddr::from(std::net::Ipv6Addr::new(
                    0xffff,
                    0xffff,
                    0xffff,
                    0xffff,
                    0xffff,
                    0xffff,
                    0xffff,
                    i as u16 | 0xf000,
                ))
            })
            .collect();
        let told = addresses(&longest);
        assert!(told.len() <= 255 && told.starts_with("ffff:"), "{told}");
        assert_eq!(addresses(&[]), "");
    }

    #[test]
    fn the_identity_is_of_the_key_or_of_the_state_file_which_one_instance_holds() {
        let settings = |key: Option<[u8; 32]>| config::HomeAssistant {
            listeners: vec!["lan".into()],
            name: "ipv6ddns".into(),
            friendly_name: "ipv6ddns".into(),
            key,
            announce: true,
        };
        let folder = std::env::temp_dir().join(format!("ipv6ddns-device-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        // From a key: the same MAC every time, no vendor's, and nothing written.
        let one = Identity::of(&settings(Some([7; 32])), &folder).unwrap();
        assert_eq!(
            one.mac,
            Identity::of(&settings(Some([7; 32])), &folder).unwrap().mac
        );
        assert_ne!(
            one.mac,
            Identity::of(&settings(Some([8; 32])), &folder).unwrap().mac
        );
        assert_eq!(u8::from_str_radix(&one.mac[..2], 16).unwrap() & 0x03, 0x02);
        assert!(!folder.exists());

        // From the state file: created at the first start, and the same at the next.
        let first = Identity::of(&settings(None), &folder).unwrap();
        assert_eq!(first.key, None);
        let error = Identity::of(&settings(None), &folder).err().unwrap();
        assert!(
            error.contains("is in use by another running instance"),
            "{error}"
        );
        first.keep(Some([9; 32])).unwrap();
        let mac = first.mac.clone();
        drop(first);
        let again = Identity::of(&settings(None), &folder).unwrap();
        assert_eq!(
            (again.mac.as_str(), again.key),
            (mac.as_str(), Some([9; 32]))
        );
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(folder.join(STATE_FILE))
                    .unwrap()
                    .permissions()
            ) & 0o777,
            0o600
        );
        drop(again);

        // A truncated file is an error, and is kept: a new identity would be a new device to Home
        // Assistant.
        let text = std::fs::read_to_string(folder.join(STATE_FILE)).unwrap();
        let short = &text[..text.len() / 2];
        std::fs::write(folder.join(STATE_FILE), short).unwrap();
        let error = Identity::of(&settings(None), &folder).err().unwrap();
        assert!(
            error.contains("isn't in the format ipv6ddns writes"),
            "{error}"
        );
        assert_eq!(
            std::fs::read_to_string(folder.join(STATE_FILE)).unwrap(),
            short
        );

        // 0.31's file, with an identity and the key Home Assistant gave, is replaced: the device is
        // new, with no key yet.
        std::fs::write(
            folder.join(STATE_FILE),
            r#"{"identity":"NeOz+SyXL3FmBhfU2rnS7ms68pyAReQNz5mslraoue4=","key":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk="}"#,
        )
        .unwrap();
        let new = Identity::of(&settings(None), &folder).unwrap();
        assert_eq!(new.key, None);
        let text = std::fs::read_to_string(folder.join(STATE_FILE)).unwrap();
        assert!(
            text.contains(&new.mac) && !text.contains("identity"),
            "{text}"
        );
        drop(new);
        let _ = std::fs::remove_dir_all(&folder);
    }
}
