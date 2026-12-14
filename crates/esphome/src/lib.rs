//! A device speaking ESPHome's native API, as Home Assistant's ESPHome integration uses it:
//! its identity, its entities, and a server for its connections. It knows nothing about what
//! the entities represent.

pub mod frame;
pub mod messages;
mod serve;

use std::sync::{Arc, RwLock};

use tokio::sync::{mpsc, watch};

pub use serve::serve;

/// The device, as Home Assistant shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// Its name on the network: lower-case letters, digits and hyphens.
    pub name: String,
    /// The name Home Assistant shows.
    pub friendly_name: String,
    /// Its permanent identity in Home Assistant, such as `02:11:22:33:44:55`.
    pub mac: String,
    pub version: String,
    /// The sub-devices it always lists, whether or not they have entities yet. Home Assistant
    /// removes a sub-device missing from the device information, with its entities and their
    /// settings, so one listed only while it has entities would be lost on an early connection.
    pub devices: Vec<SubDevice>,
}

/// An entity's kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A text, with an optional device class such as `timestamp`.
    Text {
        device_class: &'static str,
        icon: &'static str,
    },
    /// Whether there is a problem.
    Problem,
    /// A count, with its unit.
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
    /// Its id within the device, which Home Assistant also uses: it never changes.
    pub id: String,
    /// The name Home Assistant shows after the device's.
    pub name: String,
    pub kind: Kind,
    /// Whether it is about the device itself rather than what the device is for.
    pub diagnostic: bool,
    /// Whether Home Assistant adds it disabled, for the user to enable: for entities that come
    /// in large numbers, of which a user wants only a few.
    pub disabled_by_default: bool,
    /// The sub-device it belongs to in Home Assistant; `None` for the device itself. Home
    /// Assistant identifies an entity by sub-device and name, so two sub-devices may have
    /// entities with the same name.
    pub device: Option<SubDevice>,
}

/// A sub-device, which Home Assistant shows separately, linked to the device.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct SubDevice {
    /// Not 0, which is the device itself; stable across restarts.
    pub id: u32,
    pub name: String,
}

impl Entity {
    /// The key that states and commands use for it: derived from its id, stable across restarts.
    pub fn key(&self) -> u32 {
        // FNV-1, as ESPHome derives an entity's key from its id.
        self.id.bytes().fold(2_166_136_261u32, |hash, byte| {
            hash.wrapping_mul(16_777_619) ^ u32::from(byte)
        })
    }
}

/// An entity's current state.
#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Text(String),
    On(bool),
    Number(f32),
    /// No value yet. A button never has one.
    None,
}

/// The entities, each with its current state.
pub type Entities = Arc<Vec<(Entity, State)>>;

/// What a client requested or did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Told {
    /// The button with that id was pressed.
    Pressed(String),
    /// The state of a Home Assistant entity, or of one of its attributes.
    State {
        entity: String,
        attribute: String,
        state: String,
    },
    /// A client with the key connected or disconnected: how many there were then. When two
    /// change at once, the last number reported may be stale; `Server::trusted` is current.
    Connected(usize),
    /// The key to keep from now on; `None` to go back to having none.
    Key(Option<[u8; 32]>),
}

/// What all of a device's connections share.
pub struct Server {
    pub device: Device,
    pub entities: watch::Receiver<Entities>,
    /// The Home Assistant states the device subscribes to: each an entity, with an optional
    /// attribute.
    pub wanted: Vec<(String, String)>,
    /// The key clients connect with. `None` while waiting for Home Assistant to provide one: until
    /// then, connections can do nothing but provide the key.
    pub key: RwLock<Option<[u8; 32]>>,
    /// Whether a client may provide the device's key. A device without a key should have this on;
    /// otherwise its clients connect unencrypted and can do nothing.
    pub provisioning: bool,
    pub told: mpsc::Sender<Told>,
    /// How many clients with the key are connected.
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
        // FNV-1 of "addresses", as ESPHome's fnv1_hash computes it. The Go version used FNV-1a.
        assert_eq!(entity("addresses").key(), 0xb79c_71db);
        assert_ne!(entity("addresses").key(), entity("hosts").key());
    }
}
