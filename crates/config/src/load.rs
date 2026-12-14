//! Reading a configuration's text into its types, with every problem said where it is.

use std::fmt;
use std::net::SocketAddr;
use std::time::Duration;

use discovery::links::Selection;
use indexmap::IndexMap;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value};
use values::Span;

use crate::filter::Filter;
use crate::names::{NameSpec, in_zone};
use crate::secrets::{Sources, expand};
use crate::{Config, Log, LogFormat, LogLevel, Plugin, Source, Task, Web, Zone};

/// Something wrong in a configuration: where, and what, with what to write instead.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Problem {
    /// The key it is at, as `tasks.nas.names.lan[0]`: empty, of the file as a whole.
    pub path: String,
    /// The line of the file, when the reader tells it.
    pub line: Option<u64>,
    pub message: String,
}

impl Problem {
    pub(crate) fn at(path: &str, message: impl Into<String>) -> Self {
        Self {
            path: path.to_string(),
            line: None,
            message: message.into(),
        }
    }
}

impl Problem {
    /// The problem a part says at a key of its own, as `key: what is wrong`: at that key
    /// under this one.
    fn with_inner(mut self, said: &str) -> Self {
        match said.split_once(": ") {
            Some((key, message)) if !key.contains(' ') => {
                self.path = format!("{}.{key}", self.path);
                self.message = message.to_string();
            }
            _ => self.message = said.to_string(),
        }
        self
    }
}

/// Where the problem is first, then what is wrong.
impl fmt::Display for Problem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.path.is_empty(), self.line) {
            (false, _) => write!(f, "{}: {}", self.path, self.message),
            (true, Some(line)) => write!(f, "line {line}: {}", self.message),
            (true, None) => f.write_str(&self.message),
        }
    }
}

/// The keys of a configuration, each with what it is: the reference's words for it.
pub(crate) const TOP: &[(&str, &str)] = &[
    ("log", "What the log says, and how it is written."),
    (
        "discovery",
        "How the hosts of the network are found: on which interfaces, by which protocols, and for how long an address is kept.",
    ),
    (
        "plugins",
        "Routers that tell the hosts they know of, from their tables of neighbors and of DHCP leases: by a name of your choice.",
    ),
    (
        "sources",
        "Addresses that come from elsewhere than a host, as the network's public IPv4: by a name of your choice, which tasks name.",
    ),
    (
        "zones",
        "The DNS zones names are kept in: each at a provider, or answered by ipv6ddns's own resolvers. By a name of your choice, which tasks name.",
    ),
    (
        "listeners",
        "Where the resolvers, the web server and Home Assistant's device listen: each a list of addresses, by a name of your choice.",
    ),
    (
        "resolvers",
        "DNS servers for the clients of the network: each answers the zones of the provider resolver, and asks its upstream servers for every other name.",
    ),
    (
        "blocklists",
        "Lists of names that resolvers answer as blocked, of ads, trackers or malware: by a name of your choice, which a resolver's block names.",
    ),
    (
        "certificates",
        "The certificates the encrypted listeners show: of files, or got from Let's Encrypt by ACME. By a name of your choice.",
    ),
    (
        "tasks",
        "Which hosts' addresses go to which names: by a name of your choice. A task without hosts takes those of its sources alone.",
    ),
    (
        "web",
        "The web server: the report, /status.json, /metrics, and and /nic/update and /push/<source> for the push sources.",
    ),
    (
        "homeassistant",
        "Makes ipv6ddns a device of Home Assistant's ESPHome integration, which shows each name, its addresses and its problems.",
    ),
    (
        "alerts",
        "The guard of the network, which the discovery runs: alarms of a rogue router advertisement, a rogue DHCP server, an address answered for from a MAC that isn't its own, as ARP and NDP spoofing do, and two hosts that claim one address. What it allows, and where its alarms are sent besides the log, the report and Home Assistant.",
    ),
    (
        "state_dir",
        "The folder where ipv6ddns keeps what it writes: certificates, keys, blocklists' copies, and the push sources' addresses. Relative to the configuration's folder, unless absolute. Default: state, in the configuration's folder. On Linux it is made the user's ipv6ddns runs as: it must be private, of mode 700, or empty, and hold no file root reads at the start, as the configuration.",
    ),
];

/// How often a plugin reads its router, when it doesn't say.
const EVERY: Duration = Duration::from_secs(60);

const DEBOUNCE: Duration = Duration::from_secs(10);
const RETRY: Duration = Duration::from_secs(60);

/// Reads a configuration. It returns every problem it finds, not the first alone, but for
/// what can't be told past a first one: the YAML itself.
pub fn load(text: &str, sources: &Sources) -> Result<Config, Vec<Problem>> {
    let mut tree = crate::yaml::tree(text).map_err(|error| {
        vec![Problem {
            path: String::new(),
            line: error.line,
            message: format!("the file is not YAML: {}", error.message),
        }]
    })?;
    let mut problems = Vec::new();
    let mut files_read = Vec::new();
    expand(&mut tree, "", sources, &mut problems, &mut files_read);

    let mut top = match tree {
        Value::Object(map) => map,
        // An empty file is a configuration with nothing in it: the discovery alone.
        Value::Null => Map::new(),
        _ => {
            return Err(vec![Problem::at(
                "",
                "the file is not a configuration: it has keys at its start, as zones: and tasks:",
            )]);
        }
    };
    for key in top
        .keys()
        .filter(|key| !TOP.iter().any(|(known, _)| known == key))
    {
        problems.push(Problem::at(
            key,
            format!(
                "there is no such key: the keys of a configuration are {}",
                TOP.iter()
                    .map(|(key, _)| *key)
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }

    let log: LogSection = section(&mut top, "log", &mut problems).unwrap_or_default();
    let discovery: DiscoverySection =
        section(&mut top, "discovery", &mut problems).unwrap_or_default();
    // A section whose settings are wrong still uses the listeners and the lists it names: they
    // have no second problem for it.
    let web_listeners = written_names(top.get("web"), "listeners");
    let device_listeners = written_names(top.get("homeassistant"), "listeners");
    let device_written = !matches!(top.get("homeassistant"), None | Some(Value::Null));
    let (resolver_listeners, resolver_lists) = match top.get("resolvers") {
        Some(Value::Object(map)) => (
            map.values()
                .flat_map(|resolver| written_names(Some(resolver), "listeners"))
                .collect(),
            map.values()
                .flat_map(|resolver| written_names(resolver.get("block"), "lists"))
                .collect(),
        ),
        _ => (Vec::new(), Vec::new()),
    };
    let web: Option<WebSection> = section(&mut top, "web", &mut problems);
    // A filter that names a plugin whose settings are wrong has no second problem for it.
    let written_plugins: Vec<String> = match top.get("plugins") {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        _ => Vec::new(),
    };
    let plugins = plugins(top.remove("plugins"), &mut problems);
    // From the configuration's folder, when it doesn't start at the root: its folder state,
    // without it, apart from the configuration, which the user ipv6ddns runs as must not
    // be able to replace.
    let state_dir_written = top.contains_key("state_dir");
    let state_dir = match top.remove("state_dir") {
        None => sources.folder.join("state"),
        Some(Value::String(folder)) if !folder.trim().is_empty() => sources.folder.join(folder),
        Some(_) => {
            problems.push(Problem::at("state_dir", "not a folder: write the path of the folder ipv6ddns keeps its files in, as /var/lib/ipv6ddns"));
            sources.folder.clone()
        }
    };
    // A task that names a source whose settings are wrong has no second problem for it.
    let written: Vec<String> = match top.get("sources") {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        _ => Vec::new(),
    };
    let given = given(top.remove("sources"), &mut problems);
    // An allow that names a task whose settings are wrong has no second problem for it.
    let written_tasks: Vec<String> = match top.get("tasks") {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        _ => Vec::new(),
    };
    let listeners = crate::dns::listeners(top.remove("listeners"), &written_tasks, &mut problems);
    let blocklists = crate::dns::blocklists(top.remove("blocklists"), &mut problems);
    let resolvers = crate::dns::resolvers(
        top.remove("resolvers"),
        &listeners,
        &blocklists,
        &written_tasks,
        &mut problems,
    );
    // The tasks an allow names, which need no names of their own.
    let admitted: Vec<String> = crate::dns::admitted_tasks(listeners.values(), resolvers.values())
        .into_iter()
        .collect();
    // A task an allow names wrong may be any of them: none has a second problem for it.
    let admitted = if admitted.iter().any(|task| !written_tasks.contains(task)) {
        written_tasks.clone()
    } else {
        admitted
    };
    for name in blocklists.keys() {
        if !resolver_lists.contains(name) {
            problems.push(Problem::at(
                &format!("blocklists.{name}"),
                "no resolver uses it: name it in a resolver's block.lists, or leave it out",
            ));
        }
    }
    let mut local = Vec::new();
    let zones = zones(top.remove("zones"), &mut local, &mut problems);
    let local_zones = crate::dns::zones(local, &resolvers, &mut problems);
    let written_certificates: Vec<String> = match top.get("certificates") {
        Some(Value::Object(map)) => map.keys().cloned().collect(),
        _ => Vec::new(),
    };
    let certificates = crate::dns::certificates(
        top.remove("certificates"),
        &sources.folder,
        &state_dir,
        &mut problems,
    );
    crate::dns::loops(&resolvers, &local_zones, &mut problems);
    {
        // Each zone of a provider, with whether it writes TXT records; and each push source,
        // with whether it has a password.
        let http = providers::Http::new().ok();
        let of_providers: IndexMap<String, (Option<values::Fqdn>, bool)> = zones
            .iter()
            .map(|(name, zone)| {
                let writes = http
                    .as_ref()
                    .and_then(|http| zone.settings.build(http).ok())
                    .is_some_and(|provider| provider.writes_text());
                (name.clone(), (zone.settings.zone().cloned(), writes))
            })
            .collect();
        let pushes: IndexMap<String, bool> = given
            .iter()
            .filter_map(|(name, source)| match &source.settings {
                sources::Settings::Push(push) => Some((name.clone(), push.password.is_some())),
                _ => None,
            })
            .collect();
        crate::dns::permissions(
            &resolvers,
            &of_providers,
            &pushes,
            &certificates,
            &mut problems,
        );
    }
    // Each zone a task may name, with the name of the zone where it is known already.
    let mut origins: IndexMap<String, Option<values::Fqdn>> = zones
        .iter()
        .map(|(name, zone)| (name.clone(), zone.settings.zone().cloned()))
        .collect();
    origins.extend(
        local_zones
            .iter()
            .map(|(name, zone)| (name.clone(), Some(zone.zone.clone()))),
    );
    let kinds: Vec<(String, Option<&'static str>)> = written
        .iter()
        .map(|name| {
            (
                name.clone(),
                given.get(name).map(|source| source.settings.kind()),
            )
        })
        .collect();
    let tasks = tasks(
        top.remove("tasks"),
        &origins,
        &written,
        &kinds,
        &written_plugins,
        &admitted,
        &mut problems,
    );
    let web = web.and_then(|web| listen(web, &listeners, &mut problems));
    let device: Option<HomeAssistantSection> = section(&mut top, "homeassistant", &mut problems);
    let device = device.and_then(|device| homeassistant(device, &listeners, &mut problems));
    // A source that reads an entity of Home Assistant's needs the device that asks for it.
    if !device_written {
        for (name, source) in &given {
            if matches!(source.settings, sources::Settings::HomeAssistant(_)) {
                problems.push(Problem::at(&format!("sources.{name}"), "it reads an entity of Home Assistant's, and there is no device that asks for it: write the homeassistant: block, with its listeners and its key"));
            }
        }
    }
    let own_allow: Vec<String> = resolvers
        .values()
        .filter(|resolver| resolver.allow.is_some())
        .flat_map(|resolver| resolver.listeners.iter().cloned())
        .collect();
    crate::dns::check(
        &listeners,
        &resolver_listeners,
        &web_listeners,
        &device_listeners,
        &certificates,
        &written_certificates,
        &mut problems,
    );
    crate::dns::apart(
        &listeners,
        &resolver_listeners,
        &web_listeners,
        &device_listeners,
        &own_allow,
        &mut problems,
    );
    // A zone's records are of the names no task publishes.
    for (name, zone) in &local_zones {
        for (task_name, task) in &tasks {
            for spec in task
                .names
                .get(name)
                .into_iter()
                .flatten()
                .filter(|spec| !spec.is_template())
            {
                let Ok(full) = in_zone(spec.as_str(), &zone.zone) else {
                    continue;
                };
                if zone.records.contains_key(&crate::dns::name_of(&full)) {
                    problems.push(Problem::at(&format!("zones.{name}.records"), format!("{full} is a name of the task {task_name}, which gives its addresses: records are of other names")));
                }
            }
        }
    }
    let solicit = discovery.solicit.ipv6;
    let remember = discovery.remember;
    let mut discovery = discovery.settings(&mut problems);
    let alerts_section: crate::alerts::AlertsSection =
        section(&mut top, "alerts", &mut problems).unwrap_or_default();
    let (guarding, alerts) = alerts_section.read(&mut problems);
    discovery.guard = guarding;
    if remember {
        discovery.remember = Some(state_dir.join("discovery.json"));
    }
    if solicit {
        let mut macs: Vec<discovery::Mac> = tasks
            .values()
            .flat_map(|task| task.hosts.iter().flat_map(Filter::solicited))
            .collect();
        macs.sort_unstable();
        macs.dedup();
        if macs.is_empty() {
            problems.push(Problem::at("discovery.solicit.ipv6", "no filter asks for a stable address to solicit: name a MAC and the kind eui64 in a task's filter, as - mac: 00:11:22:33:44:55 with address: type: [eui64], or leave it out"));
        }
        discovery.solicit = macs;
    }

    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(Config {
        log: Log {
            level: log.level,
            format: log.format,
        },
        discovery,
        zones,
        local_zones,
        listeners,
        resolvers,
        blocklists,
        certificates,
        tasks,
        plugins,
        sources: given,
        web,
        homeassistant: device,
        alerts,
        state_dir,
        state_dir_written,
        files_read,
    })
}

#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct LogSection {
    /// What is logged: `debug`, `info`, `warn` or `error`, each with those after it.
    #[serde(default)]
    level: LogLevel,
    /// `text`, `json`, or `auto`: text on a terminal, and JSON otherwise.
    #[serde(default)]
    format: LogFormat,
}

#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiscoverySection {
    /// The interfaces the discovery runs on, each a name or a pattern of names, as `eth*` or
    /// `wlan[0-9]`. Without it, all of them but the bridges and virtual cables of containers
    /// and virtual machines, as `docker*`, `br-` and twelve hex digits, `veth*`, `cni*`,
    /// `podman*` and `virbr*`: name one here to have it.
    #[serde(default)]
    interfaces: Vec<String>,
    /// The interfaces it doesn't run on, each a name or a pattern of names, as `docker*`.
    #[serde(default)]
    exclude_interfaces: Vec<String>,
    /// How long an address stays after it was last seen.
    #[serde(default)]
    lifetime: Option<Span>,
    /// How often every host is asked for again: a third of the lifetime, without it.
    #[serde(default)]
    rediscover: Option<Span>,
    /// Whether this machine looks for the IPv4 hosts itself: asks every address of its networks
    /// over ARP, hears ARP, and asks their names over IPv4. Off by default. The IPv4 addresses
    /// told otherwise are kept either way: by the system's own neighbor table, a plugin's
    /// neighbors and leases, and a DHCP server's updates.
    #[serde(default)]
    ipv4: bool,
    /// The DNS servers asked for the name of an address: each an address, with a port or
    /// without, as `192.168.1.1` or `[fd00::1]:5353`.
    #[serde(default)]
    name_servers: Vec<String>,
    /// Asking for addresses that no traffic shows.
    #[serde(default)]
    solicit: SolicitSection,
    /// Whether the hosts found are kept in `discovery.json` of `state_dir`, so that a restart
    /// finds them again at once, each for what is left of its lifetime. Off by default: it
    /// writes the file every five minutes, and at the stop.
    #[serde(default)]
    remember: bool,
}

/// Asking for addresses that no traffic shows.
#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct SolicitSection {
    /// Whether each host's stable IPv6 address, the one made of its MAC, is asked for every
    /// minute, in each network: of the hosts of each filter that names a MAC and asks for the
    /// kind `eui64`. A host that sends from its privacy addresses alone never shows it, and no
    /// router lists it. Off by default. (IPv4 has no switch: the discovery asks every address
    /// of a local network of a /22 or smaller, and in a larger one the 256 around this
    /// machine's own.)
    #[serde(default)]
    ipv6: bool,
}

impl DiscoverySection {
    fn settings(self, problems: &mut Vec<Problem>) -> discovery::Settings {
        let mut settings = discovery::Settings {
            ipv4: self.ipv4,
            ..discovery::Settings::default()
        };
        if let Some(lifetime) = self.lifetime {
            if lifetime.0 < Duration::from_secs(30) {
                problems.push(Problem::at("discovery.lifetime", "less than 30 seconds is too short a time to ask a host again in before it expires: write 30s at the least, as lifetime: 1h"));
            }
            settings.table.ipv6 = Some(lifetime.0);
            settings.table.ipv4 = Some(lifetime.0);
            settings.table.names = Some(lifetime.0);
            settings.rediscover = lifetime.0 / 3;
        }
        if let Some(rediscover) = self.rediscover {
            if rediscover.0 < Duration::from_secs(1) {
                problems.push(Problem::at("discovery.rediscover", "less than a second floods the network with questions: write a second at the least, as rediscover: 20m"));
            }
            settings.rediscover = rediscover.0;
        }
        for (at, server) in self.name_servers.iter().enumerate() {
            let address = server
                .parse::<SocketAddr>()
                .or_else(|_| server.parse().map(|ip| SocketAddr::new(ip, 53)));
            match address {
                Ok(address) => settings.name_servers.push(address),
                Err(_) => problems.push(Problem::at(
                    &format!("discovery.name_servers[{at}]"),
                    format!("{server} is not the address of a server: write an IP address, with a port or without, as 192.168.1.1 or [fd00::1]:5353"),
                )),
            }
        }
        for (key, patterns) in [
            ("interfaces", &self.interfaces),
            ("exclude_interfaces", &self.exclude_interfaces),
        ] {
            for (at, pattern) in patterns.iter().enumerate() {
                if let Err(wrong) = discovery::links::check(pattern) {
                    problems.push(Problem::at(
                        &format!("discovery.{key}[{at}]"),
                        format!("{pattern} is not a name or a pattern of names: {wrong}"),
                    ));
                }
            }
        }
        for name in self
            .interfaces
            .iter()
            .filter(|name| self.exclude_interfaces.contains(name))
        {
            problems.push(Problem::at(
                "discovery.exclude_interfaces",
                format!("{name} is in interfaces too: write it in one of the two"),
            ));
        }
        settings.interfaces = Selection {
            only: self.interfaces,
            except: self.exclude_interfaces,
        };
        settings
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct HomeAssistantSection {
    /// The listeners Home Assistant connects to the device on, each one of `listeners`, whose
    /// addresses are of the scheme `esphome://`, as `esphome://192.168.1.0/24`.
    #[serde(default)]
    listeners: Vec<String>,
    /// The device's name, of lower-case letters, digits and hyphens: the one Home Assistant
    /// finds. Default: ipv6ddns.
    #[serde(default)]
    name: Option<String>,
    /// The name Home Assistant shows. Default: the name.
    #[serde(default)]
    friendly_name: Option<String>,
    /// The key the connection is encrypted with: 32 bytes in base64, as
    /// `openssl rand -base64 32` makes them. Home Assistant asks for it when it adds the device.
    #[serde(default)]
    key: Option<values::Secret>,
    /// In place of `key`: Home Assistant gives the device its key when it adds it, and it is
    /// kept in `state_dir`.
    #[serde(default)]
    key_provisioning: bool,
    /// Whether the device is announced by mDNS, for Home Assistant to find it by itself.
    /// Default: true.
    #[serde(default)]
    announce: Option<bool>,
}

fn homeassistant(
    section: HomeAssistantSection,
    listeners: &IndexMap<String, crate::Listener>,
    problems: &mut Vec<Problem>,
) -> Option<crate::HomeAssistant> {
    if section.listeners.is_empty() {
        problems.push(Problem::at("homeassistant.listeners", "it is missing: write the listeners where Home Assistant connects to the device, each one of listeners:, whose entries are as esphome://192.168.1.0/24, the network Home Assistant is on"));
    }
    for (i, listener) in section.listeners.iter().enumerate() {
        if !listeners.contains_key(listener) {
            let all: Vec<&str> = listeners.keys().map(String::as_str).collect();
            let which = if all.is_empty() {
                "there are no listeners: write one under listeners:".to_string()
            } else {
                format!("the listeners are {}", all.join(", "))
            };
            problems.push(Problem::at(
                &format!("homeassistant.listeners[{i}]"),
                format!("there is no listener {listener}: {which}"),
            ));
        }
    }
    let name = section.name.unwrap_or_else(|| "ipv6ddns".to_string());
    if name.is_empty()
        || name.len() > 31
        || !name
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        || name.starts_with('-')
        || name.ends_with('-')
    {
        problems.push(Problem::at("homeassistant.name", format!("{name:?} is not a name of a device on the network: write small letters, digits and hyphens, 31 at the most, as ipv6ddns-guests")));
    }
    // The key in one of two ways, and one alone.
    let key = match (&section.key, section.key_provisioning) {
        (Some(_), true) => {
            problems.push(Problem::at("homeassistant.key", "it is there, and so is key_provisioning: write one of the two: your own key, or the one Home Assistant gives the device"));
            None
        }
        (None, false) => {
            problems.push(Problem::at("homeassistant.key", "it is missing, and so is key_provisioning: the device needs its key in one of two ways. key: your own, made with openssl rand -base64 32, written here or read from a file or the environment, as ${file:homeassistant.key}. Or key_provisioning: true: Home Assistant gives the key when it adds the device, and it is kept in homeassistant.state of the state folder"));
            None
        }
        (None, true) => None,
        (Some(secret), false) => {
            use base64::Engine;
            match base64::engine::general_purpose::STANDARD
                .decode(secret.expose().trim())
                .ok()
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            {
                Some(key) if key != [0u8; 32] => Some(key),
                _ => {
                    problems.push(Problem::at("homeassistant.key", "it is not the base64 of 32 bytes: write one made with openssl rand -base64 32"));
                    None
                }
            }
        }
    };
    Some(crate::HomeAssistant {
        listeners: section.listeners,
        friendly_name: section.friendly_name.unwrap_or_else(|| name.clone()),
        name,
        key,
        announce: section.announce.unwrap_or(true),
    })
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebSection {
    /// The listeners the web server answers on: their entries of `http://`.
    #[serde(default)]
    listeners: Vec<String>,
}

fn listen(
    web: WebSection,
    listeners: &IndexMap<String, crate::Listener>,
    problems: &mut Vec<Problem>,
) -> Option<Web> {
    if web.listeners.is_empty() {
        problems.push(Problem::at("web.listeners", "it is empty: write the listeners where the web server answers, each one of listeners:, whose entries are as http://8053, or leave web: out for no web server"));
    }
    for (i, listener) in web.listeners.iter().enumerate() {
        if !listeners.contains_key(listener) {
            let all: Vec<&str> = listeners.keys().map(String::as_str).collect();
            let which = if all.is_empty() {
                "there are no listeners: write one under listeners:".to_string()
            } else {
                format!("the listeners are {}", all.join(", "))
            };
            problems.push(Problem::at(
                &format!("web.listeners[{i}]"),
                format!("there is no listener {listener}: {which}"),
            ));
        }
    }
    Some(Web {
        listeners: web.listeners,
    })
}

/// What every zone at a provider takes, beside its provider's settings.
#[derive(Deserialize, schemars::JsonSchema)]
pub(crate) struct ZoneCommon {
    /// How long a change waits for others, to send them to the provider together. Default: 10s.
    #[serde(default)]
    debounce: Option<Span>,
    /// How long after an update that failed it is tried again. Default: 1m.
    #[serde(default)]
    retry: Option<Span>,
    /// Whether the names this instance wrote addresses for are kept in `state_dir`, so that a
    /// start removes the records of those that nothing has any more, once the discovery's
    /// lifetime has passed without a host having them again. Off by default. Not for a zone
    /// whose names another instance of ipv6ddns keeps too: it would remove that one's records.
    #[serde(default)]
    remove_orphans: bool,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct PluginCommon {
    /// How often the router is read.
    #[serde(default)]
    every: Option<Span>,
}

fn plugins(value: Option<Value>, problems: &mut Vec<Problem>) -> IndexMap<String, Plugin> {
    let mut plugins = IndexMap::new();
    let Some(map) = named(value, "plugins", "a plugin", problems) else {
        return plugins;
    };
    for (name, value) in map {
        let path = format!("plugins.{name}");
        let Value::Object(mut settings) = value else {
            problems.push(Problem::at(&path, "not the settings of a plugin: write its type and what the type needs, as type: linux"));
            continue;
        };
        let common = Value::Object(
            settings
                .iter()
                .filter(|(key, _)| key.as_str() == "every")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
        settings.retain(|key, _| key.as_str() != "every");
        let common: Option<PluginCommon> = typed(common, &path, problems);
        let kind = match settings.remove("type") {
            Some(Value::String(kind)) => kind,
            Some(_) => String::new(),
            None => {
                problems.push(Problem::at(
                    &format!("{path}.type"),
                    format!(
                        "it is missing: write the plugin's type, one of {}",
                        plugins::TYPES.join(", ")
                    ),
                ));
                continue;
            }
        };
        // `reported.by` takes a plugin's name, a type of plugin and kernel alike: a name that is
        // one of the others would match more than the plugin it names.
        if name == "kernel" || (plugins::TYPES.contains(&name.as_str()) && name != kind) {
            problems.push(Problem::at(&path, format!("{name} is the name, in reported.by, of {}: name the plugin otherwise, as router", if name == "kernel" { "this machine's own neighbors".to_string() } else { format!("every plugin of type {name}") })));
            continue;
        }
        if settings.contains_key("own_addresses")
            && plugins::TYPES.contains(&kind.as_str())
            && !plugins::OWN_ADDRESSES.contains(&kind.as_str())
        {
            problems.push(Problem::at(
                &format!("{path}.own_addresses"),
                format!(
                    "a plugin of type {kind} can't read its router's own addresses: it reads a controller, not its gateway. Those of type {} can",
                    plugins::OWN_ADDRESSES.join(", ")
                ),
            ));
            continue;
        }
        let mut track = serde_path_to_error::Track::new();
        let reader = serde_path_to_error::Deserializer::new(Value::Object(settings), &mut track);
        let read = match plugins::Settings::read(&kind, reader) {
            Some(Ok(read)) => Some(read),
            Some(Err(error)) => {
                problems.push(problem_at(
                    &path,
                    &track.path().to_string(),
                    &error.to_string(),
                ));
                None
            }
            None => {
                problems.push(Problem::at(
                    &format!("{path}.type"),
                    format!(
                        "{kind:?} is no type of plugin: write one of {}",
                        plugins::TYPES.join(", ")
                    ),
                ));
                None
            }
        };
        let (Some(common), Some(read)) = (common, read) else {
            continue;
        };
        if let Err(error) = read.check() {
            problems.push(Problem::at(&path, "").with_inner(&error));
            continue;
        }
        let every = common.every.map_or(EVERY, |span| span.0);
        if every < Duration::from_secs(5) {
            problems.push(Problem::at(&format!("{path}.every"), "less than 5 seconds logs in to the router again and again without a pause: write 5s at the least, as every: 1m"));
        }
        for virtual_mac in read.virtual_macs() {
            let other = plugins
                .iter()
                .find(|(_, plugin): &(&String, &Plugin)| {
                    plugin.settings.virtual_macs().contains(&virtual_mac)
                })
                .map(|(other, _)| other.clone());
            if let Some(other) = other {
                problems.push(Problem::at(
                    &format!("{path}.own_addresses.virtual_macs"),
                    format!("{virtual_mac} is a virtual MAC of plugin {other} too: the addresses of two routers would be one host's. Give each its own"),
                ));
            }
        }
        plugins.insert(
            name,
            Plugin {
                settings: read,
                every,
            },
        );
    }
    plugins
}

/// The sources of addresses, of `sources:`.
fn given(value: Option<Value>, problems: &mut Vec<Problem>) -> IndexMap<String, Source> {
    let mut sources = IndexMap::new();
    let Some(map) = named(value, "sources", "a source", problems) else {
        return sources;
    };
    for (name, value) in map {
        let path = format!("sources.{name}");
        // Its name is in the name of its file in the state folder: push-<name>.json, or
        // source-<name>.json with remember.
        if name.contains(['/', '\\', '\0']) {
            problems.push(Problem::at(&path, "a source's name has no / or \\: it names its file in the state folder. Name it as wan or office_ipv6"));
            continue;
        }
        let Value::Object(mut settings) = value else {
            problems.push(Problem::at(&path, "not the settings of a source: write its type and what the type needs, as type: dns"));
            continue;
        };
        let kind = match settings.remove("type") {
            Some(Value::String(kind)) => kind,
            Some(_) => String::new(),
            None => {
                problems.push(Problem::at(
                    &format!("{path}.type"),
                    format!(
                        "it is missing: write the source's type, one of {}",
                        sources::TYPES.join(", ")
                    ),
                ));
                continue;
            }
        };
        let mut track = serde_path_to_error::Track::new();
        let reader = serde_path_to_error::Deserializer::new(Value::Object(settings), &mut track);
        let read = match sources::Settings::read(&kind, reader) {
            Some(Ok(read)) => read,
            Some(Err(error)) => {
                problems.push(problem_at(
                    &path,
                    &track.path().to_string(),
                    &error.to_string(),
                ));
                continue;
            }
            // A program of the configuration's ran with the program's rights and secrets: what
            // it found is put at /push/<source> now, by what runs it.
            None if kind == "command" => {
                problems.push(Problem::at(
                    &format!("{path}.type"),
                    "command sources are gone: ipv6ddns runs no program. Make the source type: push, and send what the script prints to its /push/<source>, from cron or a timer, as docs/migration.md says under \"Upgrading to 0.35\"",
                ));
                continue;
            }
            None => {
                problems.push(Problem::at(
                    &format!("{path}.type"),
                    format!(
                        "{kind:?} is no type of source: write one of {}",
                        sources::TYPES.join(", ")
                    ),
                ));
                continue;
            }
        };
        if let Err(error) = read.check() {
            problems.push(Problem::at(&path, "").with_inner(&error));
            continue;
        }
        // The router sends the name as its hostname, where a comma is between several. The name
        // is also in its file's, push-<name>.json: no folder of its own, and one file for each.
        if read.kind() == "push" {
            if name.contains([',', '/', '\\'])
                || name.trim() != name
                || name.is_empty()
                || name == "."
                || name == ".."
            {
                problems.push(Problem::at(&path, "the name of a push source is the hostname its router sends: it has no comma, no slash, no backslash and no space around it"));
                continue;
            }
            if let Some((other, _)) = sources.iter().find(|(other, source): &(&String, &Source)| {
                source.settings.kind() == "push" && other.to_lowercase() == name.to_lowercase()
            }) {
                problems.push(Problem::at(&path, format!("the push sources {other} and {name} differ in case alone, and a folder that tells no case apart would keep them in one file: name them apart")));
                continue;
            }
        }
        sources.insert(name, Source { settings: read });
    }
    sources
}

fn zones(
    value: Option<Value>,
    local: &mut Vec<(String, Map<String, Value>)>,
    problems: &mut Vec<Problem>,
) -> IndexMap<String, Zone> {
    let mut zones = IndexMap::new();
    let Some(map) = named(value, "zones", "a zone", problems) else {
        return zones;
    };
    for (name, value) in map {
        let path = format!("zones.{name}");
        let Value::Object(mut settings) = value else {
            problems.push(Problem::at(&path, "not the settings of a zone: write its provider and what the provider needs, as provider: cloudflare"));
            continue;
        };
        // A zone the resolvers answer is read with them.
        if settings.get("provider").and_then(Value::as_str) == Some("resolver") {
            settings.remove("provider");
            local.push((name, settings));
            continue;
        }
        // Records of its own are a resolver zone's: one at a provider gets a name of fixed
        // addresses from a static source, which is said here, where it is looked for.
        if settings.remove("records").is_some() {
            problems.push(Problem::at(&format!("{path}.records"), "a zone at a provider has no records of its own, as a zone of the resolver has: a name with fixed addresses there is a task's, whose source is of type static, with the addresses"));
        }
        // What every zone has, taken out of what its provider reads.
        let common = Value::Object(
            settings
                .iter()
                .filter(|(key, _)| matches!(key.as_str(), "debounce" | "retry" | "remove_orphans"))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        );
        settings.retain(|key, _| !matches!(key.as_str(), "debounce" | "retry" | "remove_orphans"));
        let common: Option<ZoneCommon> = typed(common, &path, problems);
        if !settings.contains_key("provider") {
            problems.push(Problem::at(
                &format!("{path}.provider"),
                format!(
                    "it is missing: write the zone's provider, one of {}, or resolver",
                    providers::PROVIDERS.join(", ")
                ),
            ));
            continue;
        }
        let named = match settings.remove("provider") {
            Some(Value::String(name)) => name,
            _ => String::new(),
        };
        let mut track = serde_path_to_error::Track::new();
        let reader = serde_path_to_error::Deserializer::new(Value::Object(settings), &mut track);
        let provider = match providers::Settings::read(&named, reader) {
            Some(Ok(provider)) => Some(provider),
            Some(Err(error)) => {
                problems.push(problem_at(
                    &path,
                    &track.path().to_string(),
                    &error.to_string(),
                ));
                None
            }
            None => {
                problems.push(Problem::at(
                    &format!("{path}.provider"),
                    format!(
                        "{named:?} is no provider: write one of {}, or resolver",
                        providers::PROVIDERS.join(", ")
                    ),
                ));
                None
            }
        };
        let (Some(common), Some(provider)) = (common, provider) else {
            continue;
        };
        let retry = common.retry.map_or(RETRY, |span| span.0);
        if retry < Duration::from_secs(1) {
            problems.push(Problem::at(&format!("{path}.retry"), "less than a second asks a provider that fails again and again without a pause: write a second at the least, as retry: 1m"));
        }
        zones.insert(
            name,
            Zone {
                settings: provider,
                debounce: common.debounce.map_or(DEBOUNCE, |span| span.0),
                retry,
                remove_orphans: common.remove_orphans,
            },
        );
    }
    // What the settings' types can't say, as a TTL the provider refuses: said by making it.
    if let Ok(http) = providers::Http::new() {
        for (name, zone) in &zones {
            if let Err(message) = zone.settings.build(&http) {
                let (key, message) = message.split_once(": ").unwrap_or(("", &message));
                problems.push(Problem::at(&format!("zones.{name}.{key}"), message));
            }
        }
    }
    zones
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct TaskSection {
    /// The addresses the task takes: those any of these filters matches.
    #[serde(default)]
    hosts: Vec<Filter>,
    /// The sources whose addresses it takes too.
    #[serde(default)]
    sources: Vec<String>,
    /// The names that get them, by zone. A task that an `allow` names may have none: it then
    /// only says whose addresses those are.
    #[serde(default)]
    names: IndexMap<String, Vec<NameSpec>>,
}

fn tasks(
    value: Option<Value>,
    zones: &IndexMap<String, Option<values::Fqdn>>,
    sources: &[String],
    // Each source written, with its type where its settings are right.
    kinds: &[(String, Option<&'static str>)],
    // Each plugin written.
    plugins: &[String],
    // The tasks an allow names.
    admitted: &[String],
    problems: &mut Vec<Problem>,
) -> IndexMap<String, Task> {
    let mut tasks = IndexMap::new();
    let Some(map) = named(value, "tasks", "a task", problems) else {
        return tasks;
    };
    for (name, value) in map {
        let path = format!("tasks.{name}");
        let Some(task) = typed::<TaskSection>(value, &path, problems) else {
            continue;
        };
        if task.hosts.is_empty() && task.sources.is_empty() {
            problems.push(Problem::at(&format!("{path}.hosts"), "it is empty, and so is sources, so the task takes no address: write a filter, as - mac: 00:11:22:33:44:55, or a source of sources:"));
        }
        for (i, source) in task.sources.iter().enumerate() {
            if !sources.contains(source) {
                let all: Vec<&str> = sources.iter().map(String::as_str).collect();
                let which = if all.is_empty() {
                    "there are no sources: write one under sources:".to_string()
                } else {
                    format!("the sources are {}", all.join(", "))
                };
                problems.push(Problem::at(
                    &format!("{path}.sources[{i}]"),
                    format!("there is no source {source}: {which}"),
                ));
            }
        }
        for (i, filter) in task.hosts.iter().enumerate() {
            let Some(prefix) = &filter.address.prefix else {
                continue;
            };
            for (k, plugin) in prefix.plugin.iter().enumerate() {
                if plugins.iter().any(|name| name == plugin) {
                    continue;
                }
                let mut at = format!("{path}.hosts[{i}].address.prefix.plugin");
                if prefix.plugin.len() > 1 {
                    at.push_str(&format!("[{k}]"));
                }
                let which = if plugins.is_empty() {
                    "there are no plugins: write one under plugins:".to_string()
                } else {
                    format!("the plugins are {}", plugins.join(", "))
                };
                problems.push(Problem::at(
                    &at,
                    format!("there is no plugin {plugin}: {which}"),
                ));
            }
            let Some(source) = &prefix.source else {
                continue;
            };
            let at = format!("{path}.hosts[{i}].address.prefix.source");
            match kinds.iter().find(|(name, _)| name == source) {
                None => problems.push(Problem::at(&at, format!("there is no source {source}: write the name of a push source of sources:"))),
                Some((_, Some(kind))) if *kind != "push" => problems.push(Problem::at(&at, format!("the source {source} is of type {kind}, which has no prefix: only a push source has one, sent by its router"))),
                Some(_) => {}
            }
        }
        for (i, filter) in task.hosts.iter().enumerate() {
            let address = &filter.address;
            for (key, ways) in [("seen", &address.seen), ("not_seen", &address.not_seen)] {
                for (j, way) in ways.iter().enumerate() {
                    let Some(reported) = &way.reported else {
                        continue;
                    };
                    for (k, by) in reported.by.iter().enumerate() {
                        let mut at = format!("{path}.hosts[{i}].address.{key}[{j}].reported.by");
                        if reported.by.len() > 1 {
                            at.push_str(&format!("[{k}]"));
                        }
                        if let Some(problem) = reporter(by, plugins) {
                            problems.push(Problem::at(&at, problem));
                        }
                    }
                }
            }
        }
        // A source has no host, which a template takes its name of.
        if !task.sources.is_empty()
            && !task.names.is_empty()
            && task.names.values().flatten().all(NameSpec::is_template)
        {
            problems.push(Problem::at(&format!("{path}.sources"), "the task's names are all templates, which a host fills in, and a source has no host: so its addresses would go to no name. Write a name as it is, as - www"));
        }
        if task.names.is_empty() && !admitted.contains(&name) {
            problems.push(Problem::at(&format!("{path}.names"), "it is empty, so the task writes no name, and no allow names it: write a zone of zones:, and under it the names, each after a dash, or name the task in an allow, as - task: nas"));
        }
        for (zone, names) in &task.names {
            let path = format!("{path}.names.{zone}");
            let Some(known) = zones.get(zone) else {
                let all: Vec<&str> = zones.keys().map(String::as_str).collect();
                let which = if all.is_empty() {
                    "there are no zones: write one under zones:".to_string()
                } else {
                    format!("the zones are {}", all.join(", "))
                };
                problems.push(Problem::at(
                    &path,
                    format!("there is no zone {zone}: {which}"),
                ));
                continue;
            };
            if names.is_empty() {
                problems.push(Problem::at(&path, "it is empty: write the names the task has in this zone, as - nas, or - \"@\" for the zone itself"));
            }
            for (i, spec) in names.iter().enumerate() {
                // A name written as it is is tried in its zone now, where the zone is known.
                if let (false, Some(origin)) = (spec.is_template(), known.as_ref())
                    && let Err(message) = in_zone(spec.as_str(), origin)
                {
                    problems.push(Problem::at(&format!("{path}[{i}]"), message));
                }
            }
        }
        tasks.insert(
            name,
            Task {
                hosts: task.hosts,
                sources: task.sources,
                names: task.names,
            },
        );
    }
    tasks
}

/// What is wrong with a reporter that a filter's `reported.by` names: none, of a plugin by the
/// name `plugins:` gives it, of a type of plugin, for every plugin of it, or of `kernel`, this
/// machine's own.
fn reporter(by: &str, plugins: &[String]) -> Option<String> {
    if by == "kernel" || plugins.iter().any(|name| name == by) || plugins::TYPES.contains(&by) {
        return None;
    }
    let types = plugins::TYPES.join(", ");
    Some(if plugins.is_empty() {
        format!(
            "{by:?} is no plugin: write a type of plugin, one of {types}, for every plugin of it, or kernel for this machine's own"
        )
    } else {
        format!(
            "{by:?} is no plugin: write a plugin's name, one of {}; a type of plugin, one of {types}, for every plugin of it; or kernel for this machine's own",
            plugins.join(", ")
        )
    })
}

/// The value of a key that is a map of names, as `zones:` is.
pub(crate) fn named(
    value: Option<Value>,
    key: &str,
    one: &str,
    problems: &mut Vec<Problem>,
) -> Option<Map<String, Value>> {
    match value {
        None | Some(Value::Null) => None,
        Some(Value::Object(map)) => Some(map),
        Some(_) => {
            problems.push(Problem::at(
                key,
                format!("not a list by name: write a name for each, and under it what {one} has"),
            ));
            None
        }
    }
}

/// The names a section's key gives, one or a list, as written, whether or not the rest of the
/// section is right.
fn written_names(section: Option<&Value>, key: &str) -> Vec<String> {
    match section.and_then(|section| section.get(key)) {
        Some(Value::String(name)) => vec![name.clone()],
        Some(Value::Array(names)) => names
            .iter()
            .filter_map(|name| name.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

/// Takes a key out of the top of the file and reads it as its type.
fn section<T: DeserializeOwned>(
    top: &mut Map<String, Value>,
    key: &str,
    problems: &mut Vec<Problem>,
) -> Option<T> {
    match top.remove(key) {
        None | Some(Value::Null) => None,
        Some(value) => typed(value, key, problems),
    }
}

/// Reads a value as a type: what is wrong is a problem at its key, under `path`.
pub(crate) fn typed<T: DeserializeOwned>(
    value: Value,
    path: &str,
    problems: &mut Vec<Problem>,
) -> Option<T> {
    match serde_path_to_error::deserialize::<_, T>(value) {
        Ok(read) => Some(read),
        Err(error) => {
            problems.push(problem_at(
                path,
                &error.path().to_string(),
                &error.inner().to_string(),
            ));
            None
        }
    }
}

/// The problem that serde says in `message`, at the key `inner` under `path`.
fn problem_at(path: &str, inner: &str, message: &str) -> Problem {
    let mut at = match inner {
        "." | "" => path.to_string(),
        inner if inner.starts_with('[') => format!("{path}{inner}"),
        inner => format!("{path}.{inner}"),
    };
    let message = reword(message, &mut at);
    Problem::at(&at, message)
}

/// serde's words for what is wrong, in this program's: with the key of what is unknown or
/// missing added to where the problem is.
fn reword(message: &str, path: &mut String) -> String {
    let quoted = |text: &str| text.split('`').nth(1).map(str::to_string);
    let listed = |text: &str| {
        text.split_once("expected ")
            .map(|(_, list)| {
                list.trim_start_matches("one of ")
                    .replace('`', "")
                    .replace(" or ", ", ")
            })
            .unwrap_or_default()
    };
    if message.starts_with("unknown field `prefix_source`") {
        if !path.ends_with(".prefix_source") {
            path.push_str(".prefix_source");
        }
        return "prefix_source is now source under prefix: write prefix: and, under it, source: with the source's name. No address is in it until the router sends its prefix, and no IPv4 address".to_string();
    }
    if message.starts_with("unknown field")
        && let Some(key) = quoted(message)
    {
        // Where the reader followed the key itself, the path has it already.
        if !path.ends_with(&format!(".{key}")) {
            path.push_str(&format!(".{key}"));
        }
        return format!(
            "there is no such key here: the keys are {}",
            listed(message)
        );
    }
    if message.starts_with("missing field")
        && let Some(key) = quoted(message)
    {
        path.push_str(&format!(".{key}"));
        return "it is missing".to_string();
    }
    if message.starts_with("unknown variant")
        && let Some(value) = quoted(message)
    {
        return format!("{value:?} is none of: {}", listed(message));
    }
    if let Some(rest) = message.strip_prefix("invalid type: ")
        && let Some((found, expected)) = rest.split_once(", expected ")
    {
        // A section's own reader expects its Rust type, which says nothing to who wrote it.
        if expected.starts_with("struct ") {
            return format!(
                "{found} is written where its keys are expected, each on a line of its own under it"
            );
        }
        // `found` may be a password written as a number, as "integer `1234`". It is the file's
        // own text, said to its owner at the start alone; a secret from `${...}` is text always,
        // so it never comes here.
        return format!("{found} is written where {expected} is expected");
    }
    message.to_string()
}
