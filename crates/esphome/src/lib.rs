//! A device of ESPHome's native API, as Home Assistant's ESPHome integration speaks it: what
//! it is, the entities it has, and a server of its connections. It knows nothing of what the
//! entities are of.

pub mod frame;
pub mod messages;
mod serve;

use std::sync::{Arc, RwLock};

use tokio::sync::{mpsc, watch};

pub use serve::serve;

/// The device, as Home Assistant shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Its name on the network: small letters, digits and hyphens.
    pub name: String,
    /// The name Home Assistant shows.
    pub friendly_name: String,
    /// By which Home Assistant knows it for good, as `02:11:22:33:44:55`.
    pub mac: String,
    pub version: String,
    /// The sub-devices it always has, with entities or not yet. Home Assistant removes a
    /// sub-device its information doesn't list, and the entities of it with their settings: one
    /// listed only while it has entities would be lost to a connection that came before them.
    pub devices: Vec<SubDevice>,
}

/// What an entity is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A text, with the class of what it tells, as `timestamp`, or none.
    Text {
        device_class: &'static str,
        icon: &'static str,
    },
    /// Whether there is a problem.
    Problem,
    /// A count, with what it counts.
    Count {
        unit: &'static str,
        icon: &'static str,
    },
    Button {
        icon: &'static str,
    },
}

/// An entity of the device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entity {
    /// By which the device knows it, and Home Assistant with the device: it never changes.
    pub id: String,
    /// The name Home Assistant shows after the device's.
    pub name: String,
    pub kind: Kind,
    /// Whether it tells of the device itself, and not of what it is for.
    pub diagnostic: bool,
    /// Whether Home Assistant adds it turned off, for its user to turn on: of entities there
    /// are many of, of which a user wants a few.
    pub disabled_by_default: bool,
    /// The sub-device it is of, in Home Assistant: none, of the device itself. Home Assistant
    /// knows an entity by its sub-device and its name, so two sub-devices may have entities of
    /// one name.
    pub device: Option<SubDevice>,
}

/// A device of the device's own, which Home Assistant shows apart, as linked to it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubDevice {
    /// Not 0, which is the device itself: the same at every start.
    pub id: u32,
    pub name: String,
}

impl Entity {
    /// The number a state and a command name it by: of its id, the same at every start.
    pub fn key(&self) -> u32 {
        // FNV-1, as ESPHome makes an entity's key of its id.
        self.id.bytes().fold(2_166_136_261u32, |hash, byte| {
            hash.wrapping_mul(16_777_619) ^ u32::from(byte)
        })
    }
}

/// What an entity is now.
#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Text(String),
    On(bool),
    Number(f32),
    /// It has no value yet. A button never has one.
    None,
}

/// The entities, each with what it is now.
pub type Entities = Arc<Vec<(Entity, State)>>;

/// What a client asked of the device, or did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Told {
    /// The button of that id was pressed.
    Pressed(String),
    /// The state of an entity of Home Assistant's, or of its attribute.
    State {
        entity: String,
        attribute: String,
        state: String,
    },
    /// A client that has the key came, or went: how many there were then. Of two that came
    /// and went together, the number told last need not be the last: `Server::trusted` is.
    Connected(usize),
    /// The key to keep from now on: none, to be without one again.
    Key(Option<[u8; 32]>),
}

/// What every connection of a device shares.
pub struct Server {
    pub device: Device,
    pub entities: watch::Receiver<Entities>,
    /// The states of Home Assistant's the device asks for: each an entity, and an attribute
    /// or none.
    pub wanted: Vec<(String, String)>,
    /// The key its clients speak with. None, of a device that waits for Home Assistant to give
    /// it one: its connections are plain then, and can do nothing but give the key.
    pub key: RwLock<Option<[u8; 32]>>,
    /// Whether a client may give the device its key. A device without a key is meant to have
    /// this on: without it, its clients connect plainly and can do nothing.
    pub provisioning: bool,
    pub told: mpsc::Sender<Told>,
    /// How many clients that have the key are connected.
    pub trusted: std::sync::atomic::AtomicUsize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entitys_key_is_esphomes_hash_of_its_id() {
        let entity = |id: &str| Entity {
            id: id.into(),
            name: String::new(),
            kind: Kind::Problem,
            diagnostic: false,
            disabled_by_default: false,
            device: None,
        };
        // FNV-1 of "addresses", as ESPHome's fnv1_hash gives it. Go's ipv6ddns took FNV-1a.
        assert_eq!(entity("addresses").key(), 0xb79c_71db);
        assert_ne!(entity("addresses").key(), entity("hosts").key());
    }
}
