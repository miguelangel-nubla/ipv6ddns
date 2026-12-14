//! The configuration of ipv6ddns: its types, and how a file is read into them.
//!
//! [`load`] reads a file's text. What it returns is valid: every value is of a type that only
//! a valid text makes, and what one key says of another was checked.

pub mod alerts;
pub mod dns;
pub mod filter;
mod load;
pub mod names;
pub mod schema;
mod secrets;
pub mod yaml;

use std::time::Duration;

use indexmap::IndexMap;

pub use dns::{
    ACME_ACCOUNT_KEY, Acme, Announce, At, Certificate, Clients, Entry, Listener, ListenerAllow,
    LocalZone, Permission, Resolver, Scheme, Transport, UpdateKey, Updates, Upstream, UpstreamHost,
};
pub use filter::Filter;
pub use load::{Problem, load};
pub use names::NameSpec;
pub use secrets::Sources;

/// A configuration.
#[derive(Clone, Debug)]
pub struct Config {
    pub log: Log,
    pub discovery: discovery::Settings,
    /// The zones the names are written in, by the name the tasks call each.
    pub zones: IndexMap<String, Zone>,
    /// The zones the resolvers answer, of the provider `resolver`, by the name the tasks call
    /// each.
    pub local_zones: IndexMap<String, LocalZone>,
    /// Where the servers listen, by the name the servers call each.
    pub listeners: IndexMap<String, Listener>,
    pub resolvers: IndexMap<String, Resolver>,
    /// The lists of names to block, by the name the resolvers call each.
    pub blocklists: IndexMap<String, dns::Blocklist>,
    /// The certificates the encrypted entries show, by the name the listeners call each.
    pub certificates: IndexMap<String, Certificate>,
    pub tasks: IndexMap<String, Task>,
    /// What asks a router for the hosts it knows, by the name the report calls each.
    pub plugins: IndexMap<String, Plugin>,
    /// What gives addresses that are not found on the network, by the name the tasks call each.
    pub sources: IndexMap<String, Source>,
    pub web: Option<Web>,
    /// The device of Home Assistant: none, without the block.
    pub homeassistant: Option<HomeAssistant>,
    /// Where the guard's alarms are sent: what it allows is the discovery's.
    pub alerts: alerts::Alerts,
    /// The folder of the files ipv6ddns writes and reads back at its start: `state` in the
    /// configuration's, without `state_dir`.
    pub state_dir: std::path::PathBuf,
    /// Whether `state_dir` was written: without it, the files ipv6ddns kept beside the
    /// configuration before 0.35 are moved into `state`.
    pub state_dir_written: bool,
    /// The files the configuration's `${file:}` read, as root at the start: none of them may
    /// be in the state folder, which the user ipv6ddns runs as owns.
    pub files_read: Vec<std::path::PathBuf>,
}

impl Config {
    /// Reads the private keys of the SSH logins, each `identity_file`, relative to `folder`,
    /// the configuration's: once, at the start, while ipv6ddns still has the rights to, so that
    /// nothing that runs after reads the file. What can't be read is said at its key.
    pub fn read_keys(&mut self, folder: &std::path::Path) -> Vec<String> {
        let mut problems = Vec::new();
        let plugins = self.plugins.iter_mut().map(|(name, plugin)| {
            (
                format!("plugins.{name}"),
                plugin.settings.identity_file_mut(),
            )
        });
        let zones = self
            .zones
            .iter_mut()
            .map(|(name, zone)| (format!("zones.{name}"), zone.settings.identity_file_mut()));
        let mut read = Vec::new();
        for (at, file) in plugins.chain(zones) {
            if let Some(file) = file {
                read.push(folder.join(&file.path));
                if let Err(error) = file.read(folder) {
                    problems.push(format!("{at}.identity_file: {error}"));
                }
            }
        }
        self.files_read.extend(read);
        problems
    }
}

/// A plugin: a router, and how often it is read.
#[derive(Clone, Debug)]
pub struct Plugin {
    pub settings: plugins::Settings,
    pub every: Duration,
}

/// A source of addresses.
#[derive(Clone, Debug)]
pub struct Source {
    pub settings: sources::Settings,
}

/// A zone at a provider, with the access to it.
#[derive(Clone, Debug)]
pub struct Zone {
    pub settings: providers::Settings,
    /// How long a name's addresses must stay as they are before they are written: an address
    /// that comes and goes within it is never written.
    pub debounce: Duration,
    /// How long after an update that failed the next one is tried.
    pub retry: Duration,
    /// Whether the names written are kept in the state folder, and those that nothing has a
    /// lifetime of the discovery after a start are removed.
    pub remove_orphans: bool,
}

/// A task: which addresses of which hosts, and the names that get them.
#[derive(Clone, Debug)]
pub struct Task {
    /// The addresses it takes: those any of these filters matches.
    pub hosts: Vec<Filter>,
    /// The sources whose addresses it takes too: they go to the names written as they are.
    pub sources: Vec<String>,
    /// The names that get them, by zone.
    pub names: IndexMap<String, Vec<NameSpec>>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogLevel {
    Debug,
    #[default]
    Info,
    Warn,
    Error,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogFormat {
    /// Text on a terminal, and JSON otherwise.
    #[default]
    Auto,
    Text,
    Json,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Log {
    pub level: LogLevel,
    pub format: LogFormat,
}

/// The device ipv6ddns is in Home Assistant, by its ESPHome integration.
#[derive(Clone)]
pub struct HomeAssistant {
    /// The listeners Home Assistant connects on: their entries of `esphome://`.
    pub listeners: Vec<String>,
    /// Its name on the network, which each instance needs its own of.
    pub name: String,
    /// The name Home Assistant shows.
    pub friendly_name: String,
    /// The key its clients speak with: none, of a device Home Assistant gives its key, which
    /// is kept in `homeassistant.state` of the state folder.
    pub key: Option<[u8; 32]>,
    /// Whether it announces itself, so that Home Assistant finds it.
    pub announce: bool,
}

/// Without the key, which no dump of the configuration shows.
impl std::fmt::Debug for HomeAssistant {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HomeAssistant")
            .field("listeners", &self.listeners)
            .field("name", &self.name)
            .field("friendly_name", &self.friendly_name)
            .field("key", &self.key.map(|_| "[hidden]"))
            .field("announce", &self.announce)
            .finish()
    }
}

/// The web server: the report, and `/status.json`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Web {
    /// The listeners it answers on: their entries of `http://`.
    pub listeners: Vec<String>,
}
