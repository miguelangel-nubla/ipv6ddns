//! The configuration of ipv6ddns: its types, and how a file is loaded into them.
//!
//! [`load`] reads a file's text and returns a valid configuration: every value has a type that
//! only valid text can build, and the references between keys have been checked.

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
    /// The zones names are written to, by the name tasks use for them.
    pub zones: IndexMap<String, Zone>,
    /// The zones the resolvers answer (provider `resolver`), by the name tasks use for them.
    pub local_zones: IndexMap<String, LocalZone>,
    /// Where the servers listen, by the name the servers use for them.
    pub listeners: IndexMap<String, Listener>,
    pub resolvers: IndexMap<String, Resolver>,
    /// The blocklists, by the name resolvers use for them.
    pub blocklists: IndexMap<String, dns::Blocklist>,
    /// The certificates encrypted entries show, by the name listeners use for them.
    pub certificates: IndexMap<String, Certificate>,
    pub tasks: IndexMap<String, Task>,
    /// The plugins that read hosts from routers, by the name the report shows.
    pub plugins: IndexMap<String, Plugin>,
    /// The sources of addresses not found on the network, by the name tasks use for them.
    pub sources: IndexMap<String, Source>,
    pub web: Option<Web>,
    /// Home Assistant's device: `None` without the block.
    pub homeassistant: Option<HomeAssistant>,
    /// Where the guard's alarms are sent. What it allows is in the discovery settings.
    pub alerts: alerts::Alerts,
    /// The folder for the files ipv6ddns writes and reads back at start. Without `state_dir`,
    /// `state` in the configuration's folder.
    pub state_dir: std::path::PathBuf,
    /// Whether `state_dir` was written. Without it, files kept beside the configuration before
    /// 0.35 are moved into `state`.
    pub state_dir_written: bool,
    /// The files read by `${file:}`, as root at start. None may be in the state folder, which
    /// belongs to the user ipv6ddns runs as.
    pub files_read: Vec<std::path::PathBuf>,
}

impl Config {
    /// Reads each SSH login's `identity_file`, relative to `folder`, the configuration's folder.
    /// This happens once, at start, while ipv6ddns still has the rights, so nothing reads the
    /// file later. A key that can't be read is reported at its key.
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

/// A zone at a provider, with its credentials.
#[derive(Clone, Debug)]
pub struct Zone {
    pub settings: providers::Settings,
    /// How long a name's addresses must stay unchanged before they are written, so an address
    /// that comes and goes within it is never written.
    pub debounce: Duration,
    /// How long to wait after a failed update before trying again.
    pub retry: Duration,
    /// Whether the names written are saved in the state folder, so that names nothing has
    /// claimed within one discovery lifetime after a start are removed.
    pub remove_orphans: bool,
}

/// A task: which hosts' addresses it takes, and the names that get them.
#[derive(Clone, Debug)]
pub struct Task {
    /// The addresses it takes: those any of these filters match.
    pub hosts: Vec<Filter>,
    /// Sources whose addresses it also takes, unfiltered.
    pub sources: Vec<String>,
    /// The names that get them, by zone.
    pub names: IndexMap<String, Vec<NameSpec>>,
}

impl Task {
    /// The services of a host that `{service}` and `{instance}` make names of: those the
    /// task's `service` filters select, or every one when a filter has no `service`. The filters
    /// count together, whichever took the host: hosts named by different services go in a task each.
    pub fn services<'a>(
        &'a self,
        host: &'a discovery::Host,
    ) -> impl Iterator<Item = &'a discovery::Announced> + 'a {
        let any = self.hosts.iter().any(|filter| filter.service.is_none());
        host.services
            .iter()
            .map(|offered| &offered.service)
            .filter(move |service| {
                any || self
                    .hosts
                    .iter()
                    .filter_map(|filter| filter.service.as_ref())
                    .any(|filter| filter.takes(service))
            })
    }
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

/// ipv6ddns as a device in Home Assistant, through its ESPHome integration.
#[derive(Clone)]
pub struct HomeAssistant {
    /// The listeners Home Assistant connects to: their `esphome://` entries.
    pub listeners: Vec<String>,
    /// Its name on the network, which must be unique per instance.
    pub name: String,
    /// The name Home Assistant shows.
    pub friendly_name: String,
    /// The key clients connect with. `None` when Home Assistant provides the key, which is then
    /// kept in `homeassistant.state` in the state folder.
    pub key: Option<[u8; 32]>,
    /// Whether it announces itself, so Home Assistant can find it.
    pub announce: bool,
}

/// Leaves out the key, so no dump of the configuration shows it.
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
    /// The listeners it answers on: their `http://` entries.
    pub listeners: Vec<String>,
}
