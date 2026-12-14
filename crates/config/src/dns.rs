//! The listeners, the resolvers and the zones they answer: their types, and how they are read.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use indexmap::IndexMap;
use resolver::{Name, PrivateReverse, Record};
use serde::Deserialize;
use serde_json::{Map, Value};
use values::{Fqdn, Prefix, Span};

use crate::load::{Problem, named, typed};

/// What an entry of a listener serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scheme {
    /// Plain DNS, over UDP and TCP, for a resolver.
    Dns,
    /// HTTP, for the web server.
    Http,
    /// DNS over TLS, for a resolver.
    Tls,
    /// HTTPS: DNS over HTTPS at `/dns-query`, for a resolver, and every other path for the web
    /// server.
    Https,
    /// DNS over QUIC, over UDP, for a resolver.
    Quic,
    /// ESPHome's native API, for the device of Home Assistant.
    Esphome,
}

impl Scheme {
    pub fn name(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Http => "http",
            Self::Tls => "tls",
            Self::Https => "https",
            Self::Quic => "quic",
            Self::Esphome => "esphome",
        }
    }

    fn port(self) -> u16 {
        match self {
            Self::Dns => 53,
            Self::Http => 8053,
            Self::Tls | Self::Quic => 853,
            Self::Https => 443,
            Self::Esphome => 6053,
        }
    }

    /// Whether its clients are shown a certificate.
    pub fn encrypted(self) -> bool {
        matches!(self, Self::Tls | Self::Https | Self::Quic)
    }

    /// Whether a resolver serves it, and whether the web server does.
    pub fn of_resolver(self) -> bool {
        !matches!(self, Self::Http | Self::Esphome)
    }

    pub fn of_web(self) -> bool {
        matches!(self, Self::Http | Self::Https)
    }
}

/// Where an entry listens.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum At {
    /// Every address of the machine.
    Every,
    Address(IpAddr),
    /// Each of the machine's addresses in this network.
    Network(Prefix),
    /// Each of the machine's addresses a host name resolves to: looked up again as the
    /// machine's addresses are read again.
    Host(String),
}

/// An entry of a listener, as `dns://192.168.1.0/24`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub scheme: Scheme,
    pub at: At,
    pub port: u16,
    /// As it is written, for what is said of it.
    pub written: String,
}

/// The clients an `allow` admits: networks and addresses as written, and the addresses tasks
/// take, as they are at each moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Clients {
    pub networks: Vec<Prefix>,
    /// The tasks whose addresses it admits, each one of `tasks`.
    pub tasks: Vec<String>,
}

/// The clients a listener's servers answer: none written, of each, is every client.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ListenerAllow {
    /// The resolver's: its own `allow` replaces it.
    pub dns: Option<Clients>,
    /// The web server's.
    pub web: Option<Clients>,
    /// Home Assistant's device's.
    pub homeassistant: Option<Clients>,
    /// Whether it was written of each server apart, as `allow: {dns: …, web: …}`, and not as
    /// one list for all of them.
    pub apart: bool,
}

/// The tasks some `allow` names, of the listeners and the resolvers, each once.
pub fn admitted_tasks<'a>(
    listeners: impl IntoIterator<Item = &'a Listener>,
    resolvers: impl IntoIterator<Item = &'a Resolver>,
) -> std::collections::BTreeSet<String> {
    let of_listeners = listeners.into_iter().flat_map(|listener| {
        let allow = &listener.allow;
        [&allow.dns, &allow.web, &allow.homeassistant]
    });
    let of_resolvers = resolvers.into_iter().flat_map(|resolver| {
        [&resolver.allow, &resolver.updates.allow]
            .into_iter()
            .chain(resolver.updates.keys.values().map(|key| &key.allow))
    });
    of_listeners
        .chain(of_resolvers)
        .flatten()
        .flat_map(|clients| clients.tasks.iter().cloned())
        .collect()
}

/// Where servers listen, and the clients they answer there.
#[derive(Clone, Debug)]
pub struct Listener {
    pub listen: Vec<Entry>,
    /// The clients its servers answer: a resolver's own replaces them for DNS.
    pub allow: ListenerAllow,
    /// The certificate of its encrypted entries, one of `certificates`.
    pub tls: Option<String>,
    /// The name its clients ask in the TLS handshake, which tells it from the other listeners
    /// of the same address and port.
    pub server_name: Option<Fqdn>,
    /// Whether its encrypted DNS is told in router advertisements, and where.
    pub announce: Option<Announce>,
}

/// Where a listener's encrypted DNS is told in router advertisements (DNR, RFC 9463): what is
/// not written is the listener's own.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Announce {
    /// The interfaces, by name: none, those of the listener's IPv6 addresses.
    pub interfaces: Vec<String>,
    /// The addresses told: none, the listener's own on each interface.
    pub addresses: Vec<Ipv6Addr>,
}

struct AnnounceSchema;

impl schemars::JsonSchema for AnnounceSchema {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Announce".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": "boolean" },
                {
                    "type": "object",
                    "properties": {
                        "interfaces": {
                            "description": "The interfaces it is told on, by name, each one discovery runs on. Without them, each interface where the listener has an IPv6 address.",
                            "anyOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }]
                        },
                        "addresses": {
                            "description": "The IPv6 addresses told, where the clients reach the resolver, as an address several machines share. Without them, the listener's own on each interface: its ULA, or else its global one, never a temporary or link-local one.",
                            "anyOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }]
                        }
                    },
                    "additionalProperties": false
                }
            ]
        })
    }
}

/// `announce`, as it is written: `true`, `false`, or where.
fn announce(value: Option<Value>, path: &str, problems: &mut Vec<Problem>) -> Option<Announce> {
    let shape = "write true, or where: interfaces and addresses, as interfaces: [eth0]";
    match value? {
        Value::Bool(false) | Value::Null => None,
        Value::Bool(true) => Some(Announce::default()),
        Value::Object(map) => {
            let mut announce = Announce::default();
            for (key, value) in map {
                let at = format!("{path}.{key}");
                let texts: Vec<Option<String>> = OneOrMany::of(value)
                    .0
                    .into_iter()
                    .map(|one| one.as_str().map(str::to_string))
                    .collect();
                match key.as_str() {
                    "interfaces" => {
                        for (i, text) in texts.into_iter().enumerate() {
                            match text.filter(|name| !name.trim().is_empty()) {
                                Some(name) => announce.interfaces.push(name.trim().to_string()),
                                None => problems.push(Problem::at(
                                    &format!("{at}[{i}]"),
                                    "write an interface's name, as eth0",
                                )),
                            }
                        }
                    }
                    "addresses" => {
                        for (i, text) in texts.into_iter().enumerate() {
                            let at = format!("{at}[{i}]");
                            match text.as_deref().map(str::trim).map(str::parse::<Ipv6Addr>) {
                                Some(Ok(ip)) if ip.is_unicast_link_local() || ip.is_multicast() || ip.is_loopback() || ip.is_unspecified() => {
                                    problems.push(Problem::at(&at, format!("{ip} is no address a client reaches the resolver at from its network: write a global or a ULA one, as fd00::53")));
                                }
                                Some(Ok(ip)) => announce.addresses.push(ip),
                                _ => problems.push(Problem::at(&at, "write an IPv6 address, as fd00::53: router advertisements tell IPv6 ones alone")),
                            }
                        }
                    }
                    other => problems.push(Problem::at(
                        &at,
                        format!("{other} is no key of announce: {shape}"),
                    )),
                }
            }
            Some(announce)
        }
        _ => {
            problems.push(Problem::at(path, shape));
            None
        }
    }
}

/// An `allow` written by server has the clients of each server that uses the listener, and of
/// no other: a server left out would answer everyone, which is the default of no `allow` at
/// all, and not what writing one says.
pub(crate) fn apart(
    listeners: &IndexMap<String, Listener>,
    // The listeners each server names, as written, also of a server whose settings are wrong.
    resolvers: &[String],
    web: &[String],
    device: &[String],
    // The listeners of a resolver that has an allow of its own.
    own_allow: &[String],
    problems: &mut Vec<Problem>,
) {
    for (name, listener) in listeners.iter().filter(|(_, l)| l.allow.apart) {
        let (of_resolver, of_web, of_device) = (
            resolvers.contains(name),
            web.contains(name),
            device.contains(name),
        );
        // A listener no server uses has its problem already.
        if !of_resolver && !of_web && !of_device {
            continue;
        }
        let at = format!("listeners.{name}.allow");
        let allow = &listener.allow;
        match (allow.dns.is_some(), of_resolver, own_allow.contains(name)) {
            (true, false, _) => problems.push(Problem::at(&format!("{at}.dns"), "no resolver uses the listener: leave dns out")),
            (true, true, true) => problems.push(Problem::at(&format!("{at}.dns"), "the resolver has an allow of its own, which replaces this one for DNS: write the clients in one of the two, and leave the other out")),
            (false, true, false) => problems.push(Problem::at(&at, "a resolver uses the listener, and allow has no dns: write its clients, as dns: [192.168.1.0/24], or write allow as one list for all the servers")),
            _ => {}
        }
        match (allow.web.is_some(), of_web) {
            (true, false) => problems.push(Problem::at(&format!("{at}.web"), "the web server doesn't use the listener: leave web out")),
            (false, true) => problems.push(Problem::at(&at, "the web server uses the listener, and allow has no web: write its clients, as web: [192.168.1.0/24], or write allow as one list for all the servers")),
            _ => {}
        }
        match (allow.homeassistant.is_some(), of_device) {
            (true, false) => problems.push(Problem::at(&format!("{at}.homeassistant"), "the device of Home Assistant doesn't use the listener: leave homeassistant out")),
            (false, true) => problems.push(Problem::at(&at, "the device of Home Assistant uses the listener, and allow has no homeassistant: write its clients, as homeassistant: [192.168.1.0/24], or write allow as one list for all the servers")),
            _ => {}
        }
    }
}

/// The file of the ACME account's key, beside each certificate got by ACME.
pub const ACME_ACCOUNT_KEY: &str = "acme-account.key";

/// A certificate, of files: with its chain, and its private key, in PEM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub certificate: std::path::PathBuf,
    pub key: std::path::PathBuf,
    /// How ipv6ddns gets it by itself, and renews it: none, of files that are given.
    pub acme: Option<Acme>,
}

/// A certificate got from an authority that speaks ACME, as Let's Encrypt, by the DNS
/// challenge.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// The names it is for, relative to the zone: a wildcard is one too.
    pub names: Vec<String>,
    /// The zone that writes the challenge's record, one of `zones`, of a provider that
    /// writes TXT records.
    pub zone: String,
    /// An address the authority may write to about the account.
    #[serde(default)]
    pub email: Option<String>,
    /// The authority: Let's Encrypt, without it. A certificate got from another directory,
    /// as the staging one, is asked for again at the start.
    #[serde(default = "lets_encrypt")]
    pub directory: String,
    /// The certificate that signs the directory's own, of an authority of your own: as the
    /// system trusts certificates, without it.
    #[serde(default)]
    pub root: Option<std::path::PathBuf>,
}

fn lets_encrypt() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}

/// How an upstream server is asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Plain DNS: UDP, and TCP for what doesn't fit.
    Plain,
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS, at that path.
    Https(String),
}

/// A server a resolver asks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    /// An address, or a host name that `bootstrap` looks up.
    pub host: UpstreamHost,
    pub port: u16,
    pub transport: Transport,
    pub written: String,
}

/// The servers as they are shown to whoever reads the report, `/status.json` or `/metrics`: a
/// path of DNS over HTTPS other than `/dns-query` may be an account's own, as NextDNS's
/// `https://dns.nextdns.io/<id>`, so it is hidden. Two that are then shown alike are numbered
/// from the second, so that a metric's series is once.
pub fn shown(servers: &[Upstream]) -> Vec<String> {
    let mut shown: Vec<String> = Vec::new();
    for server in servers {
        let text = match &server.transport {
            Transport::Https(path) if path != "/dns-query" => {
                let host = server
                    .written
                    .split_once("://")
                    .map_or("", |(_, rest)| rest);
                let host = host.split_once('/').map_or(host, |(host, _)| host);
                format!("https://{host}/<hidden>")
            }
            _ => server.written.clone(),
        };
        let alike = shown
            .iter()
            .filter(|other| other.split(" (").next() == Some(text.as_str()))
            .count();
        shown.push(if alike == 0 {
            text
        } else {
            format!("{text} ({})", alike + 1)
        });
    }
    shown
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpstreamHost {
    Address(IpAddr),
    Name(String),
}

/// A resolver: where it answers, whom, and whom it asks.
#[derive(Clone, Debug)]
pub struct Resolver {
    pub listeners: Vec<String>,
    /// The clients it answers, on all its listeners: without it, each listener's.
    pub allow: Option<Clients>,
    pub upstream: Vec<Upstream>,
    /// The servers that look up an upstream given by host name, and nothing else.
    pub bootstrap: Vec<SocketAddr>,
    /// How it keeps its upstream servers' answers.
    pub cache: resolver::Policy,
    /// Its own records, of names outside its zones.
    pub records: BTreeMap<Name, Vec<Record>>,
    pub private_reverse: PrivateReverse,
    /// The domains asked of servers of their own.
    pub forward: Vec<Forward>,
    pub block: Option<Block>,
    pub updates: Updates,
}

/// A domain whose names, and those below it, are asked of servers of its own.
#[derive(Clone, Debug)]
pub struct Forward {
    pub domain: Name,
    pub upstream: Vec<Upstream>,
}

/// The names a resolver answers as blocked.
#[derive(Clone, Debug)]
pub struct Block {
    /// The lists, each one of `blocklists`.
    pub lists: Vec<String>,
    /// The names never blocked, each with every name below it.
    pub allow: Vec<Name>,
    pub answer: resolver::BlockedAnswer,
    pub ttl: Duration,
}

/// A list of names that others keep, downloaded every so often.
#[derive(Clone, Debug)]
pub struct Blocklist {
    pub url: String,
    pub every: Duration,
}

/// A zone that resolvers answer, from memory.
#[derive(Clone, Debug)]
pub struct LocalZone {
    pub zone: Fqdn,
    pub ttl: Duration,
    /// The resolvers that answer it.
    pub resolvers: Vec<String>,
    pub records: BTreeMap<Name, Vec<Record>>,
}

/// One, or a list: a key with one value needs no dash.
struct OneOrMany(Vec<Value>);

impl<'de> Deserialize<'de> for OneOrMany {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Ok(match Value::deserialize(deserializer)? {
            Value::Array(many) => Self(many),
            Value::Null => Self(Vec::new()),
            one => Self(vec![one]),
        })
    }
}

/// A key written with nothing after it, as when every entry of its list is commented out, is
/// given and empty, which is refused: not left out, which would be the default, wider reading.
fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<OneOrMany>, D::Error> {
    OneOrMany::deserialize(d).map(Some)
}

/// As `given`, for a list.
fn given_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Option::<Vec<String>>::deserialize(d).map(|list| Some(list.unwrap_or_default()))
}

/// An unquoted `null` is YAML's null, and is the answer of that name, as the pages write it.
fn null_answer<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<BlockedAnswerSetting>, D::Error> {
    Option::<BlockedAnswerSetting>::deserialize(d)
        .map(|answer| Some(answer.unwrap_or(BlockedAnswerSetting::Null)))
}

impl schemars::JsonSchema for OneOrMany {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "OneOrMany".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "anyOf": [
                { "type": ["string", "number"] },
                { "type": "array", "items": { "type": ["string", "number"] } }
            ]
        })
    }
}

/// The schema of an `allow`: a client, or a list of them, each a network, an address, or a
/// task.
struct ClientsSchema;

impl schemars::JsonSchema for ClientsSchema {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Clients".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let client = serde_json::json!({
            "anyOf": [
                { "type": ["string", "number"] },
                {
                    "type": "object",
                    "properties": {
                        "task": {
                            "type": "string",
                            "description": "A task, one of `tasks`: the addresses it takes now, of its hosts and its sources. While it takes none, as after a start until the discovery finds its hosts, it admits no one."
                        }
                    },
                    "required": ["task"],
                    "additionalProperties": false
                }
            ]
        });
        schemars::json_schema!({
            "anyOf": [client.clone(), { "type": "array", "items": client }]
        })
    }
}

/// The schema of a listener's `allow`: the clients of all its servers, or of each apart.
struct ListenerAllowSchema;

impl schemars::JsonSchema for ListenerAllowSchema {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ListenerAllow".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let clients = generator.subschema_for::<ClientsSchema>();
        schemars::json_schema!({
            "anyOf": [
                clients,
                {
                    "type": "object",
                    "properties": {
                        "dns": with(&clients, "The clients the resolver answers on the listener, DNS over HTTPS included. Written when a resolver uses the listener and has no `allow` of its own."),
                        "web": with(&clients, "The clients the web server answers on the listener. Written when the web server uses it."),
                        "homeassistant": with(&clients, "The clients Home Assistant's device answers on the listener. Written when the device uses it.")
                    },
                    "minProperties": 1,
                    "additionalProperties": false
                }
            ]
        })
    }
}

/// A schema, with its description.
fn with(schema: &schemars::Schema, description: &str) -> schemars::Schema {
    let mut schema = schemars::json_schema!({ "allOf": [schema] });
    schema.insert("description".into(), description.into());
    schema
}

/// As `given`, of any value.
fn given_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

impl OneOrMany {
    /// As it is read from the file.
    fn of(value: Value) -> Self {
        match value {
            Value::Array(many) => Self(many),
            Value::Null => Self(Vec::new()),
            one => Self(vec![one]),
        }
    }

    fn texts(self) -> Vec<String> {
        self.0
            .into_iter()
            .map(|value| match value {
                Value::String(text) => text,
                Value::Number(number) => number.to_string().trim_end_matches(".0").to_string(),
                other => other.to_string(),
            })
            .collect()
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// Where servers listen: a resolver, the web server, or Home Assistant's device, each naming
/// the listeners it serves on.
pub(crate) struct ListenerSection {
    /// The addresses, each a URL of its scheme: `dns://`, `tls://`, `https://` and `quic://` for
    /// a resolver, `http://` and `https://` for the web server, `esphome://` for Home
    /// Assistant's device. Each at an address, a network, as `dns://192.168.1.0/24` for the
    /// machine's address in it, a host name, or a port alone, as `dns://53` for every address; with
    /// the scheme's port without one: 53, 853, 443, 8053 and 6053.
    listen: OneOrMany,
    /// The clients its servers answer: the web server's, Home Assistant's device's and the
    /// resolver's. Each a network, as `192.168.1.0/24`, an address, or `task:` and a task's name,
    /// for the addresses it takes now. Or the clients of each server apart, by `dns`, `web` and
    /// `homeassistant`, one for each server that uses the listener. A resolver's own `allow`
    /// replaces it for DNS. Without any, every client that reaches it: `listen` says where that
    /// is.
    #[serde(default, deserialize_with = "given_value")]
    #[schemars(with = "Option<ListenerAllowSchema>")]
    allow: Option<Value>,
    /// The certificate its encrypted addresses show, one of `certificates`.
    #[serde(default)]
    tls: Option<String>,
    /// The name its clients ask for in the TLS handshake, which tells it from the other
    /// listeners on the same address and port.
    #[serde(default)]
    server_name: Option<Fqdn>,
    /// Tell the devices of the network the resolver's encrypted DNS of this listener, in router
    /// advertisements, by Discovery of Network-designated Resolvers (DNR, RFC 9463): `true`,
    /// with the interfaces of the listener's IPv6 addresses and its own addresses there, or
    /// `interfaces` and `addresses` written. Its name, protocols, ports and the path of DNS over
    /// HTTPS are those of its entries and its certificate. A device takes it as a router's, and
    /// checks the certificate for that name: on Linux and macOS, as ipv6ddns's discovery sends
    /// it, with the capability CAP_NET_RAW.
    #[serde(default, deserialize_with = "given_value")]
    #[schemars(with = "Option<AnnounceSchema>")]
    announce: Option<Value>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A certificate: of files, or got from Let's Encrypt by ACME and renewed.
pub(crate) struct CertificateSection {
    /// The file of the certificate with its chain, in PEM, as Let's Encrypt's `fullchain.pem`:
    /// relative to the configuration's folder, unless absolute. With `acme`, where it is
    /// written, relative to `state_dir`: without it, `tls/<name>/fullchain.pem` there.
    #[serde(default)]
    certificate: Option<String>,
    /// The file of its private key, in PEM, as Let's Encrypt's `privkey.pem`: as `certificate`
    /// is.
    #[serde(default)]
    key: Option<String>,
    /// Get it, and renew it, from an authority that speaks ACME, by the DNS challenge.
    #[serde(default)]
    acme: Option<Acme>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A DNS server for the clients of the network.
pub(crate) struct ResolverSection {
    /// The listeners it answers on, each one of `listeners`.
    #[serde(default)]
    listeners: Vec<String>,
    /// The clients it answers with DNS, on all its listeners: each a network, as
    /// `192.168.1.0/24`, an address, or `task:` and a task's name, for the addresses it takes
    /// now. Without it, each listener's. It replaces theirs, wider or narrower; the web server
    /// keeps the listener's.
    #[serde(default, deserialize_with = "given")]
    #[schemars(with = "Option<ClientsSchema>")]
    allow: Option<OneOrMany>,
    /// The servers it asks for every name outside its zones, in order: each an address, as
    /// `1.1.1.1`, or a URL, as `tls://one.one.one.one` or `https://dns.google/dns-query`.
    #[serde(default)]
    upstream: Option<OneOrMany>,
    /// The servers that look up an upstream given by host name, and nothing else: each an
    /// address.
    #[serde(default)]
    bootstrap: Option<OneOrMany>,
    /// How it keeps the answers of its upstream servers.
    #[serde(default)]
    cache: Option<CacheSection>,
    /// Its own records, of names outside its zones, each written in full, as
    /// `www.example.com. CNAME nas.lan.example.com.`.
    #[serde(default)]
    records: Vec<String>,
    /// The reverse names of private addresses it has no name for: `answer`, that there is no
    /// such name, as RFC 6303 asks, or `forward`, to its upstream. Default: answer.
    #[serde(default)]
    private_reverse: Option<PrivateReverseSetting>,
    /// Domains whose names, and those below them, are asked of servers of their own, as a
    /// company's of its VPN.
    #[serde(default)]
    forward: Vec<ForwardSection>,
    /// The names it answers as blocked, of the lists of `blocklists`.
    #[serde(default)]
    block: Option<BlockSection>,
    /// Dynamic updates (RFC 2136), signed with TSIG keys: of a DHCP server's names, of a
    /// router's address, or of an ACME client's challenge.
    #[serde(default)]
    updates: Option<UpdatesSection>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// The dynamic updates a resolver takes.
pub(crate) struct UpdatesSection {
    /// Where the keys may be used from, each a network, an address, or `task:` and a task's
    /// name: a key's own replaces it. Without either, the clients the resolver answers. It may
    /// be wider than those: a client outside them can use a key, and is refused every other
    /// query.
    #[serde(default, deserialize_with = "given")]
    #[schemars(with = "Option<ClientsSchema>")]
    allow: Option<OneOrMany>,
    /// The TSIG keys, by their name, which the client signs with.
    #[serde(default)]
    keys: IndexMap<String, KeySection>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A TSIG key, of HMAC-SHA256, and what it may change.
pub(crate) struct KeySection {
    /// The key, in base64, as `tsig-keygen` or `openssl rand -base64 32` makes it.
    secret: values::Secret,
    /// Where it may be used from, each a network, an address, or `task:` and a task's name,
    /// wider or narrower than that of `updates`: without it, that of `updates`.
    #[serde(default, deserialize_with = "given")]
    #[schemars(with = "Option<ClientsSchema>")]
    allow: Option<OneOrMany>,
    /// What it may change: each one of `challenges`, `addresses` and `names`.
    #[serde(default)]
    permissions: Vec<Permission>,
}

/// What a key may change: one kind each.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Permission {
    /// The TXT records of the DNS challenge, `_acme-challenge` of each name, written at the
    /// provider of a zone.
    Challenges {
        /// The zone, one of `zones`, of a provider that writes TXT records.
        zone: String,
        /// The names a certificate may be asked for, relative to the zone.
        names: Vec<String>,
    },
    /// The A and AAAA records of one name, which become the addresses of a push source.
    Addresses {
        /// The source the addresses go to, one of `sources`, of type push.
        source: String,
        /// The DNS zone the client updates, as `example.com`.
        zone: Fqdn,
        /// The name the client updates, in that zone: the source's, without it.
        #[serde(default)]
        name: Option<String>,
    },
    /// The names of the hosts of a zone, with their addresses, which go to the hosts the
    /// discovery found: as a DHCP server sends them.
    Names {
        /// The DNS zone the server updates, as `lan.example.com`.
        zone: Fqdn,
    },
}

/// The keys of dynamic updates of a resolver.
#[derive(Clone, Debug, Default)]
pub struct Updates {
    /// Where the keys may be used from: a key's own replaces it, and the resolver's is used
    /// without either.
    pub allow: Option<Clients>,
    pub keys: IndexMap<String, UpdateKey>,
}

#[derive(Clone)]
pub struct UpdateKey {
    /// The key itself, as its bytes.
    pub secret: Vec<u8>,
    pub allow: Option<Clients>,
    pub permissions: Vec<Permission>,
}

/// Without the secret, which no dump of the configuration shows.
impl std::fmt::Debug for UpdateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpdateKey")
            .field("secret", &"[hidden]")
            .field("allow", &self.allow)
            .field("permissions", &self.permissions)
            .finish()
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A domain asked of servers of its own.
pub(crate) struct ForwardSection {
    /// The domain, as `corp.example.com`: it, and every name below it.
    domain: String,
    /// The servers asked for it, as a resolver's `upstream` is written.
    #[serde(default)]
    upstream: Option<OneOrMany>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// The names a resolver answers as blocked.
pub(crate) struct BlockSection {
    /// The lists, each one of `blocklists`.
    #[serde(default)]
    lists: Vec<String>,
    /// The names never blocked, each with every name below it, as `school.example.com`.
    #[serde(default)]
    allow: Vec<String>,
    /// How a blocked name is answered: `nxdomain`, that there is no such name, or `null`, the
    /// addresses `0.0.0.0` and `::`. Default: nxdomain.
    #[serde(default, deserialize_with = "null_answer")]
    answer: Option<BlockedAnswerSetting>,
    /// How long a client keeps a blocked answer, from a second to a day. Default: 1m.
    #[serde(default)]
    ttl: Option<Span>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// The cache of a resolver's upstream answers.
pub(crate) struct CacheSection {
    /// How many answers it keeps, the stale with the rest: 0 for none. Default: 10000.
    #[serde(default)]
    // Only compared with how many are kept: nothing is set aside for it, however large.
    size: Option<usize>,
    /// Whether an answer asked in the last tenth of its TTL, of 10 seconds or more, is asked
    /// again behind it, so that it doesn't end while it is used. Default: true.
    #[serde(default)]
    prefetch: Option<bool>,
    /// Answers kept after their TTL ends, to tell when upstream fails (RFC 8767).
    #[serde(default)]
    stale: Option<StaleSection>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// Answers kept stale: of records only, never that there is no such name or no data.
pub(crate) struct StaleSection {
    /// How long an answer is kept after it ends, up to 7d: 0 for not at all. Default: 1d.
    #[serde(default)]
    keep: Option<Span>,
    /// The TTL a stale answer is told with, from 1s to 5m: how long a client may keep it,
    /// so how long one that went out of date can be used. Default: 30s, as RFC 8767 advises.
    #[serde(default)]
    ttl: Option<Span>,
    /// When one is told, with the TTL above: `on_failure`, when upstream fails or is
    /// slower than 1.8 seconds, or `at_once`, while upstream is asked behind it. Default:
    /// on_failure.
    #[serde(default)]
    answer: Option<StaleAnswerSetting>,
}

#[derive(Clone, Copy, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum StaleAnswerSetting {
    OnFailure,
    AtOnce,
}

/// The cache of a resolver, as it is written.
fn cache(
    section: Option<CacheSection>,
    path: &str,
    problems: &mut Vec<Problem>,
) -> resolver::Policy {
    let default = resolver::Policy::default();
    let Some(section) = section else {
        return default;
    };
    let stale = section.stale.unwrap_or(StaleSection {
        keep: None,
        ttl: None,
        answer: None,
    });
    let stale_ttl = stale.ttl.map_or(default.stale_ttl, |span| {
        let seconds = span.0.as_secs();
        if !(1..=300).contains(&seconds) || span.0.subsec_nanos() != 0 {
            problems.push(Problem::at(
                &format!("{path}.cache.stale.ttl"),
                "a stale answer's TTL is of whole seconds from 1s to 5m, as ttl: 30s",
            ));
        }
        u32::try_from(seconds.clamp(1, 300)).unwrap_or(30)
    });
    let keep = stale.keep.map_or(default.keep, |span| span.0);
    if keep > Duration::from_secs(7 * 86400) {
        problems.push(Problem::at(
            &format!("{path}.cache.stale.keep"),
            "more than 7 days is longer than an answer that ended is any use: write a day or a few, as keep: 1d, or 0 for none",
        ));
    }
    let answer = match stale.answer {
        Some(StaleAnswerSetting::AtOnce) => resolver::StaleAnswer::AtOnce,
        _ => resolver::StaleAnswer::OnFailure,
    };
    if keep.is_zero() && answer == resolver::StaleAnswer::AtOnce {
        problems.push(Problem::at(
            &format!("{path}.cache.stale.answer"),
            "with keep: 0 nothing is kept stale to answer: leave answer out, or keep answers a while, as keep: 1d",
        ));
    }
    resolver::Policy {
        size: section.size.unwrap_or(default.size),
        prefetch: section.prefetch.unwrap_or(default.prefetch),
        keep,
        answer,
        stale_ttl,
    }
}

#[derive(Clone, Copy, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum BlockedAnswerSetting {
    Nxdomain,
    Null,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A list of names that others keep, as Hagezi's or OISD's: a name a line, a hosts file, or
/// AdGuard's rules of domains, as `||ads.example.com^`.
pub(crate) struct BlocklistSection {
    /// Where it is downloaded from, a URL of `http://` or `https://`.
    url: String,
    /// How often it is downloaded again, an hour at the least. Default: 24h.
    #[serde(default)]
    every: Option<Span>,
}

#[derive(Clone, Copy, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum PrivateReverseSetting {
    Answer,
    Forward,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A zone that ipv6ddns's own resolvers answer, from memory: an update takes effect at once,
/// and never fails.
pub(crate) struct ZoneSection {
    /// The zone, as `lan.example.com`.
    zone: Fqdn,
    /// The TTL of its records. Default: 1m.
    #[serde(default)]
    ttl: Option<Span>,
    /// The resolvers that answer it, each one of `resolvers`: without it, every one.
    #[serde(default, deserialize_with = "given_list")]
    resolvers: Option<Vec<String>>,
    /// Its own records, beside the tasks' names: relative to the zone, or in full within it,
    /// as `printer A 192.168.1.20` or `_ipp._tcp SRV 0 0 631 printer`.
    #[serde(default)]
    records: Vec<String>,
}

/// A port: digits alone, with no sign, and not 0.
fn port_of(text: &str) -> Option<u16> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
        .filter(|port| *port != 0)
}

/// A host and a port as they are written, with the port of the scheme without one: `host`,
/// `host:port`, `[v6]`, `[v6]:port` or a bare IPv6 address.
fn host_and_port(text: &str, port: u16) -> Option<(String, u16)> {
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Some((ip.to_string(), port));
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(port) => port_of(port)?,
            None if after.is_empty() => port,
            None => return None,
        };
        return host.parse::<IpAddr>().ok().map(|ip| (ip.to_string(), port));
    }
    match text.rsplit_once(':') {
        Some((host, port)) => Some((host.to_string(), port_of(port)?)),
        None => Some((text.to_string(), port)),
    }
}

/// Whether a text can be the name of a host.
fn is_host_name(text: &str) -> bool {
    !text.is_empty()
        && text.parse::<Fqdn>().is_ok()
        && text.chars().any(|c| c.is_ascii_alphabetic())
}

fn entry(text: &str) -> Result<Entry, String> {
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err(format!(
            "{text:?} has no scheme: write it as dns://, tls://, quic://, https:// or http://, as dns://{text}"
        ));
    };
    let scheme = match scheme {
        "dns" => Scheme::Dns,
        "http" => Scheme::Http,
        "tls" => Scheme::Tls,
        "https" => Scheme::Https,
        "quic" => Scheme::Quic,
        "esphome" => Scheme::Esphome,
        other => {
            return Err(format!(
                "{text:?} has the scheme {other}, which is none: write dns://, tls://, quic://, https://, http:// or esphome://"
            ));
        }
    };
    let wrong = || {
        format!(
            "{text:?} is not where to listen: write a network, as {0}://192.168.1.0/24, an address, as {0}://192.168.1.2 or {0}://[fd00::2]:5353, a host name, or a port alone, as {0}://{1}",
            scheme.name(),
            scheme.port()
        )
    };
    let written = text.to_string();
    if rest.bytes().all(|b| b.is_ascii_digit()) {
        let port = port_of(rest).ok_or_else(wrong)?;
        return Ok(Entry {
            scheme,
            at: At::Every,
            port,
            written,
        });
    }
    // A network, with a port after it or without.
    if rest.contains('/') {
        let (network, port) = match rest.rsplit_once(':') {
            Some((network, port)) if !port.contains(['/', ']']) && network.contains('/') => {
                (network, port_of(port).ok_or_else(wrong)?)
            }
            _ => (rest, scheme.port()),
        };
        let network = network.trim_start_matches('[').replace("]/", "/");
        let prefix: Prefix = network.parse().map_err(|_| wrong())?;
        return Ok(Entry {
            scheme,
            at: At::Network(prefix),
            port,
            written,
        });
    }
    let (host, port) = host_and_port(rest, scheme.port()).ok_or_else(wrong)?;
    let at = match host.parse::<IpAddr>() {
        Ok(ip) => At::Address(ip),
        Err(_) if is_host_name(&host) => At::Host(host),
        Err(_) => return Err(wrong()),
    };
    Ok(Entry {
        scheme,
        at,
        port,
        written,
    })
}

/// The clients of an `allow`: networks, addresses, and tasks, each one of `tasks`, as written.
/// One given empty is an error, and not the default: as `allow: ${ALLOWED}` of a variable that
/// is empty.
fn clients(
    given: Option<OneOrMany>,
    path: &str,
    tasks: &[String],
    problems: &mut Vec<Problem>,
) -> Option<Clients> {
    let given: Vec<(usize, Value)> = given?
        .0
        .into_iter()
        .enumerate()
        .filter(|(_, value)| !matches!(value, Value::String(text) if text.trim().is_empty()))
        .collect();
    if given.is_empty() {
        problems.push(Problem::at(path, "it is empty: write the clients, as - 192.168.1.0/24, or leave allow out for the default"));
        return None;
    }
    let mut clients = Clients::default();
    for (i, value) in given {
        let at = format!("{path}[{i}]");
        let text = match value {
            Value::String(text) => text,
            Value::Number(number) => number.to_string().trim_end_matches(".0").to_string(),
            Value::Object(map) if map.contains_key("task") => {
                match (map.len(), map.get("task")) {
                    (1, Some(Value::String(task))) if !task.trim().is_empty() => {
                        let task = task.trim();
                        // Kept when there is no such task, as the configuration isn't run then:
                        // the task meant has no second problem for it.
                        clients.tasks.push(task.to_string());
                        if !tasks.iter().any(|known| known == task) {
                            let which = if tasks.is_empty() {
                                "there are no tasks: write one under tasks:".to_string()
                            } else {
                                format!("the tasks are {}", tasks.join(", "))
                            };
                            problems.push(Problem::at(
                                &format!("{at}.task"),
                                format!("there is no task {task}: {which}"),
                            ));
                        }
                    }
                    (1, _) => problems.push(Problem::at(&format!("{at}.task"), "it is the name of a task, whose addresses are admitted: write it as task: nas")),
                    _ => problems.push(Problem::at(&at, "a task is written alone: write task: and its name, as task: nas, and each other client as an entry of its own")),
                }
                continue;
            }
            other => {
                problems.push(Problem::at(&at, format!("{other} is not a client: write a network, as 192.168.1.0/24, an address, as 192.168.1.9, or task: and a task's name, as task: nas")));
                continue;
            }
        };
        let parsed = text.parse::<Prefix>().ok().or_else(|| {
            let ip: IpAddr = text.parse().ok()?;
            Prefix::new(ip, if ip.is_ipv4() { 32 } else { 128 })
        });
        match parsed {
            Some(prefix) => clients.networks.push(prefix),
            None => problems.push(Problem::at(&at, format!("{text:?} is not a network, an address or a task: write it as 192.168.1.0/24, fd00::/64, 192.168.1.9 or task: nas"))),
        }
    }
    Some(clients)
}

/// The clients of a listener's servers: one list for all of them, or by server, as
/// `allow: {dns: …, web: …}`.
fn listener_allow(
    given: Option<Value>,
    path: &str,
    tasks: &[String],
    problems: &mut Vec<Problem>,
) -> ListenerAllow {
    let Some(given) = given else {
        return ListenerAllow::default();
    };
    match given {
        Value::Object(map) if !map.contains_key("task") => {
            let mut allow = ListenerAllow {
                apart: true,
                ..ListenerAllow::default()
            };
            if map.is_empty() {
                problems.push(Problem::at(path, "it is empty: write the clients, as - 192.168.1.0/24, or leave allow out for the default"));
            }
            for (server, value) in map {
                let at = format!("{path}.{server}");
                let of = clients(Some(OneOrMany::of(value)), &at, tasks, problems);
                match server.as_str() {
                    "dns" => allow.dns = of,
                    "web" => allow.web = of,
                    "homeassistant" => allow.homeassistant = of,
                    _ => problems.push(Problem::at(&at, "it is not a server of a listener: write dns, web or homeassistant, each with its clients, or write allow as one list for all the servers, as - 192.168.1.0/24")),
                }
            }
            allow
        }
        one_or_many => {
            let of = clients(Some(OneOrMany::of(one_or_many)), path, tasks, problems);
            ListenerAllow {
                dns: of.clone(),
                web: of.clone(),
                homeassistant: of,
                apart: false,
            }
        }
    }
}

pub(crate) fn listeners(
    value: Option<Value>,
    // Each task written, which an allow may name.
    tasks: &[String],
    problems: &mut Vec<Problem>,
) -> IndexMap<String, Listener> {
    let mut listeners = IndexMap::new();
    let Some(map) = named(value, "listeners", "a listener", problems) else {
        return listeners;
    };
    for (name, value) in map {
        let path = format!("listeners.{name}");
        let Some(section) = typed::<ListenerSection>(value, &path, problems) else {
            continue;
        };
        let mut listen = Vec::new();
        let texts = section.listen.texts();
        if texts.is_empty() {
            problems.push(Problem::at(
                &format!("{path}.listen"),
                "it is empty: write where to listen, as - dns://192.168.1.0/24",
            ));
        }
        for (i, text) in texts.iter().enumerate() {
            match entry(text.trim()) {
                Ok(entry) => listen.push(entry),
                Err(message) => problems.push(Problem::at(&format!("{path}.listen[{i}]"), message)),
            }
        }
        let allow = listener_allow(section.allow, &format!("{path}.allow"), tasks, problems);
        let announce = announce(section.announce, &format!("{path}.announce"), problems);
        listeners.insert(
            name,
            Listener {
                listen,
                allow,
                tls: section.tls,
                server_name: section.server_name,
                announce,
            },
        );
    }
    listeners
}

fn upstream(text: &str) -> Result<Upstream, String> {
    let (transport, rest, port) = match text.split_once("://") {
        None => (Transport::Plain, text, 53),
        Some(("tls", rest)) => {
            if rest.contains('/') {
                return Err(format!(
                    "{text:?}: DNS over TLS takes a host, with a port or without, and no path: a path is of https://"
                ));
            }
            (Transport::Tls, rest, 853)
        }
        Some(("https", rest)) => {
            let (host, path) = match rest.split_once('/') {
                Some((host, path)) if !path.is_empty() => (host, format!("/{path}")),
                _ => {
                    return Err(format!(
                        "{text:?}: DNS over HTTPS needs a path, as https://dns.example.net/dns-query"
                    ));
                }
            };
            (Transport::Https(path), host, 443)
        }
        Some((other, _)) => {
            return Err(format!(
                "{text:?} has the scheme {other}, which is none: write plain DNS, as 1.1.1.1 or dns.example.net; tls:// for DNS over TLS, as tls://1.1.1.1; or https:// for DNS over HTTPS, as https://dns.example.net/dns-query"
            ));
        }
    };
    if transport != Transport::Plain && text.contains(['?', '#', '@']) {
        return Err(format!(
            "{text:?}: an encrypted server is a host, with a port or without, and for https:// a path: no user, query or fragment"
        ));
    }
    let wrong = || match transport {
        Transport::Plain => format!(
            "{text:?} is not a server: write an address or a host name, with a port or without, as 192.168.1.1, 1.1.1.1:53 or [2606:4700:4700::1111]"
        ),
        _ => format!(
            "{text:?}: the host must be an address or a host name, with a port from 1 to 65535 or without, as tls://1.1.1.1, tls://[2606:4700:4700::1111]:853 or tls://dns.example.net"
        ),
    };
    let (host, port) = host_and_port(rest, port).ok_or_else(wrong)?;
    let host = match host.parse::<IpAddr>() {
        Ok(ip) => UpstreamHost::Address(ip),
        Err(_) if is_host_name(&host) => UpstreamHost::Name(host),
        Err(_) => return Err(wrong()),
    };
    Ok(Upstream {
        host,
        port,
        transport,
        written: text.to_string(),
    })
}

/// The certificates, of `certificates:`. The files of each are from the configuration's
/// folder, when they don't start at the root.
pub(crate) fn certificates(
    value: Option<Value>,
    folder: &std::path::Path,
    state_dir: &std::path::Path,
    problems: &mut Vec<Problem>,
) -> IndexMap<String, Certificate> {
    let mut certificates: IndexMap<String, Certificate> = IndexMap::new();
    let Some(map) = named(value, "certificates", "a certificate", problems) else {
        return certificates;
    };
    for (name, value) in map {
        let path = format!("certificates.{name}");
        let Some(section) = typed::<CertificateSection>(value, &path, problems) else {
            continue;
        };
        let new = match (
            section.certificate.filter(|text| !text.trim().is_empty()),
            section.key.filter(|text| !text.trim().is_empty()),
            section.acme,
        ) {
            (Some(certificate), Some(key), acme) => Certificate {
                certificate: if acme.is_some() {
                    state_dir.join(certificate)
                } else {
                    folder.join(certificate)
                },
                key: if acme.is_some() {
                    state_dir.join(key)
                } else {
                    folder.join(key)
                },
                acme,
            },
            // What is got is kept in the state folder, without files written.
            (None, None, Some(acme)) => Certificate {
                certificate: state_dir.join("tls").join(&name).join("fullchain.pem"),
                key: state_dir.join("tls").join(&name).join("privkey.pem"),
                acme: Some(acme),
            },
            (None, None, None) => {
                problems.push(Problem::at(&path, "it has no files: write certificate, the file of the certificate with its chain, and key, that of its private key, as certificate: fullchain.pem and key: privkey.pem, or acme, for ipv6ddns to get one"));
                continue;
            }
            _ => {
                problems.push(Problem::at(&path, "it has one of certificate and key, and not the other: write the two files, or neither with acme"));
                continue;
            }
        };
        if let Some(acme) = &new.acme {
            if acme.names.is_empty() {
                problems.push(Problem::at(&format!("{path}.acme.names"), "it is empty: write the names the certificate is for, relative to the zone, as - dns.lan"));
            }
            if !reqwest_url(&acme.directory) || !acme.directory.starts_with("https://") {
                problems.push(Problem::at(&format!("{path}.acme.directory"), format!("{:?} is not the URL of an authority's directory, of https://: write it as https://acme-staging-v02.api.letsencrypt.org/directory, or leave it out for Let's Encrypt", acme.directory)));
            }
        }
        if new.acme.is_some() {
            let account = new
                .certificate
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .join(ACME_ACCOUNT_KEY);
            if new.certificate == account || new.key == account {
                problems.push(Problem::at(&path, format!("{ACME_ACCOUNT_KEY} beside the certificate is the file of the ACME account's key: name the certificate and its key otherwise")));
                continue;
            }
        }
        let files = |one: &Certificate| [one.certificate.clone(), one.key.clone()];
        if let Some((other, _)) = certificates
            .iter()
            .find(|(_, other)| files(other).iter().any(|file| files(&new).contains(file)))
        {
            problems.push(Problem::at(&path, format!("it has a file of certificates.{other}: two certificates can't share a file, so name the one certificate in both listeners")));
            continue;
        }
        if new.certificate == new.key {
            problems.push(Problem::at(
                &path,
                "its certificate and its key are one file: write the two files",
            ));
            continue;
        }
        certificates.insert(name, new);
    }
    certificates
}

/// A name of DNS written alone: with no scheme, port, path or wildcard.
fn plain_name(text: &str) -> Option<Name> {
    let text = text.trim();
    (!text.contains(['/', ':', '*', ' ']) && text.parse::<Fqdn>().is_ok())
        .then(|| Name::from_ascii(format!("{}.", text.trim_end_matches('.'))).ok())
        .flatten()
        .map(|name| name.to_lowercase())
}

pub(crate) fn blocklists(
    value: Option<Value>,
    problems: &mut Vec<Problem>,
) -> IndexMap<String, Blocklist> {
    let mut lists: IndexMap<String, Blocklist> = IndexMap::new();
    let Some(map) = named(value, "blocklists", "a blocklist", problems) else {
        return lists;
    };
    for (name, value) in map {
        // Any name: its copy in state_dir is named after its URL.
        let path = format!("blocklists.{name}");
        let Some(section) = typed::<BlocklistSection>(value, &path, problems) else {
            continue;
        };
        let parsed = reqwest_url(&section.url);
        if !parsed {
            problems.push(Problem::at(&format!("{path}.url"), format!("{:?} is not a URL of http:// or https://: write it as https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", section.url)));
        }
        let every = section
            .every
            .map_or(Duration::from_secs(86400), |span| span.0);
        if every < Duration::from_secs(3600) {
            problems.push(Problem::at(&format!("{path}.every"), "less than an hour is more often than a list's server takes, and lists change daily: write an hour at the least, as every: 24h"));
        }
        lists.insert(
            name,
            Blocklist {
                url: section.url,
                every,
            },
        );
    }
    lists
}

/// Whether a text is a URL of the web, with a host.
fn reqwest_url(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once("://") else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    matches!(scheme, "http" | "https") && !host.is_empty() && !text.contains(char::is_whitespace)
}

pub(crate) fn resolvers(
    value: Option<Value>,
    listeners: &IndexMap<String, Listener>,
    blocklists: &IndexMap<String, Blocklist>,
    // Each task written, which an allow may name.
    tasks: &[String],
    problems: &mut Vec<Problem>,
) -> IndexMap<String, Resolver> {
    let mut resolvers = IndexMap::new();
    let Some(map) = named(value, "resolvers", "a resolver", problems) else {
        return resolvers;
    };
    for (name, value) in map {
        let path = format!("resolvers.{name}");
        let Some(section) = typed::<ResolverSection>(value, &path, problems) else {
            continue;
        };
        if section.listeners.is_empty() {
            problems.push(Problem::at(&format!("{path}.listeners"), "it is missing: write the listeners where the resolver answers, each one of listeners:, whose entries are as dns://192.168.1.2"));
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
                    &format!("{path}.listeners[{i}]"),
                    format!("there is no listener {listener}: {which}"),
                ));
            }
        }
        let mut servers = Vec::new();
        let texts = section.upstream.map(OneOrMany::texts).unwrap_or_default();
        if texts.is_empty() {
            problems.push(Problem::at(&format!("{path}.upstream"), "it is missing: write one or more servers to ask about the names that are not the resolver's own, as - 192.168.1.1 or - 1.1.1.1:53. Without them it answers no other name"));
        }
        for (i, text) in texts.iter().enumerate() {
            match upstream(text.trim()) {
                Ok(server) => servers.push(server),
                Err(message) => {
                    problems.push(Problem::at(&format!("{path}.upstream[{i}]"), message))
                }
            }
        }
        let mut bootstrap = Vec::new();
        let given = section.bootstrap.map(OneOrMany::texts);
        for (i, text) in given.iter().flatten().enumerate() {
            let parsed = host_and_port(text.trim(), 53)
                .and_then(|(host, port)| Some(SocketAddr::new(host.parse().ok()?, port)));
            match parsed {
                Some(address) => bootstrap.push(address),
                None => problems.push(Problem::at(&format!("{path}.bootstrap[{i}]"), format!("{text:?} is not an address, with a port or without, as 192.168.1.1, 1.1.1.1:53 or [2001:db8::1]:53: the servers of bootstrap are not looked up"))),
            }
        }
        let mut forward: Vec<Forward> = Vec::new();
        for (i, section) in section.forward.into_iter().enumerate() {
            let at = format!("{path}.forward[{i}]");
            let Some(domain) = plain_name(&section.domain) else {
                problems.push(Problem::at(&format!("{at}.domain"), format!("{:?} is not a domain: write the name alone, as lan.example.com or 3.2.10.in-addr.arpa, with no scheme, port, path or wildcard", section.domain)));
                continue;
            };
            if let Some(before) = forward.iter().position(|other| other.domain == domain) {
                problems.push(Problem::at(&format!("{at}.domain"), format!("{} is forwarded already, by {path}.forward[{before}]: write each domain once, with all of its servers in its upstream", section.domain)));
                continue;
            }
            let texts = section.upstream.map(OneOrMany::texts).unwrap_or_default();
            if texts.is_empty() {
                problems.push(Problem::at(&format!("{at}.upstream"), format!("it is missing: write one or more servers to ask about the names of {}, as - 10.2.3.204. Without them, leave the domain out: its names are asked of the resolver's upstream", section.domain)));
            }
            let mut of_domain = Vec::new();
            for (j, text) in texts.iter().enumerate() {
                match upstream(text.trim()) {
                    Ok(server) => of_domain.push(server),
                    Err(message) => {
                        problems.push(Problem::at(&format!("{at}.upstream[{j}]"), message))
                    }
                }
            }
            forward.push(Forward {
                domain,
                upstream: of_domain,
            });
        }
        let block = section.block.map(|block| {
            let at = format!("{path}.block");
            if block.lists.is_empty() {
                problems.push(Problem::at(&format!("{at}.lists"), "it is missing: write the blocklists whose names the resolver answers as blocked, each one of blocklists:"));
            }
            for (i, list) in block.lists.iter().enumerate() {
                if !blocklists.contains_key(list) {
                    let all: Vec<&str> = blocklists.keys().map(String::as_str).collect();
                    let which = if all.is_empty() { "there are no blocklists: write one under blocklists:".to_string() } else { format!("the blocklists are {}", all.join(", ")) };
                    problems.push(Problem::at(&format!("{at}.lists[{i}]"), format!("there is no blocklist {list}: {which}")));
                }
            }
            let mut never = Vec::new();
            for (i, text) in block.allow.iter().enumerate() {
                match plain_name(text) {
                    Some(name) => never.push(name),
                    None => problems.push(Problem::at(&format!("{at}.allow[{i}]"), format!("{text:?} is not a name, as school.example.com, which is answered with every name below it. A name of other letters is written in punycode, as xn--bcher-kva.example"))),
                }
            }
            let ttl = block.ttl.map_or(Duration::from_secs(60), |span| span.0);
            if ttl < Duration::from_secs(1) || ttl > Duration::from_secs(86400) {
                problems.push(Problem::at(&format!("{at}.ttl"), "the TTL of a blocked answer is from a second to a day: write it as ttl: 1m"));
            }
            Block {
                lists: block.lists,
                allow: never,
                answer: match block.answer {
                    Some(BlockedAnswerSetting::Null) => resolver::BlockedAnswer::Null,
                    _ => resolver::BlockedAnswer::NxDomain,
                },
                ttl,
            }
        });
        let mut updates = Updates::default();
        if let Some(section) = section.updates {
            let at = format!("{path}.updates");
            updates.allow = clients(section.allow, &format!("{at}.allow"), tasks, problems);
            if section.keys.is_empty() {
                problems.push(Problem::at(&format!("{at}.keys"), "it is empty: write the keys that may send updates, each with its secret and its permissions, or leave updates out"));
            }
            for (key_name, key) in section.keys {
                let at = format!("{at}.keys.{key_name}");
                let Some(name) = plain_name(&key_name) else {
                    problems.push(Problem::at(&at, "the name of a key is the name its client signs with, a name of DNS: write it with letters, digits, hyphens and dots, as nas"));
                    continue;
                };
                // A name of DNS has no case: NAS is the key nas.
                if let Some(other) = updates
                    .keys
                    .keys()
                    .find(|other| plain_name(other).as_ref() == Some(&name))
                {
                    problems.push(Problem::at(&at, format!("it is the key {other} already, as the name of a key has no case: write each key once")));
                    continue;
                }
                use base64::Engine;
                let secret = match base64::engine::general_purpose::STANDARD
                    .decode(key.secret.expose().trim())
                {
                    Ok(bytes) if bytes.len() >= 16 => bytes,
                    Ok(_) => {
                        problems.push(Problem::at(&format!("{at}.secret"), "it is shorter than 16 bytes, which is no secret: write the one tsig-keygen -a hmac-sha256 makes"));
                        continue;
                    }
                    Err(_) => {
                        problems.push(Problem::at(&format!("{at}.secret"), "it is not base64: write the secret as tsig-keygen -a hmac-sha256 prints it, after secret"));
                        continue;
                    }
                };
                if key.permissions.is_empty() {
                    problems.push(Problem::at(&format!("{at}.permissions"), "it is empty, so the key may change nothing: write what it may, as - challenges:, - addresses: or - names:"));
                }
                let key_allow = clients(key.allow, &format!("{at}.allow"), tasks, problems);
                updates.keys.insert(
                    key_name,
                    UpdateKey {
                        secret,
                        allow: key_allow,
                        permissions: key.permissions,
                    },
                );
            }
        }
        let by_name: Vec<&Upstream> = servers
            .iter()
            .chain(forward.iter().flat_map(|forward| &forward.upstream))
            .filter(|server| matches!(server.host, UpstreamHost::Name(_)))
            .collect();
        match (by_name.first(), given.is_some()) {
            (Some(server), false) => problems.push(Problem::at(
                &format!("{path}.upstream"),
                format!("{:?} is a host name, and there is no bootstrap to look it up: write bootstrap, the servers asked for that alone, as bootstrap: 9.9.9.9. The system's resolver is not asked, as it may be this one", server.written),
            )),
            (None, true) if !servers.is_empty() => problems.push(Problem::at(&format!("{path}.bootstrap"), "it only looks up the upstream servers given by host name, and every one here is an address: leave it out")),
            _ => {}
        }
        let records = match resolver::parse_records(&section.records, None, 60) {
            Ok(records) => records,
            Err(message) => {
                problems.push(Problem::at(&format!("{path}.records"), message));
                BTreeMap::new()
            }
        };
        let allow = clients(section.allow, &format!("{path}.allow"), tasks, problems);
        let cache = cache(section.cache, &path, problems);
        resolvers.insert(
            name,
            Resolver {
                listeners: section.listeners,
                allow,
                upstream: servers,
                bootstrap,
                cache,
                records,
                private_reverse: match section.private_reverse {
                    Some(PrivateReverseSetting::Forward) => PrivateReverse::Forward,
                    _ => PrivateReverse::Answer,
                },
                forward,
                block,
                updates,
            },
        );
    }
    // A listener has one resolver at the most.
    let mut of: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, resolver) in &resolvers {
        for listener in &resolver.listeners {
            if let Some(other) = of.insert(listener, name)
                && other != name
            {
                problems.push(Problem::at(&format!("resolvers.{name}.listeners"), format!("the listener {listener} is the resolver {other}'s already: a listener has one resolver, so give this one a listener of its own")));
            }
        }
    }
    resolvers
}

/// The DNS name of a zone, as the resolver's crate has names.
pub fn name_of(zone: &Fqdn) -> Name {
    Name::from_ascii(zone.with_dot()).unwrap_or_else(|_| Name::root())
}

/// The zones of the provider `resolver`: each with the settings left once its provider was
/// taken out, and whether it had a debounce or a retry, which mean nothing there.
pub(crate) fn zones(
    raw: Vec<(String, Map<String, Value>)>,
    resolvers: &IndexMap<String, Resolver>,
    problems: &mut Vec<Problem>,
) -> IndexMap<String, LocalZone> {
    let mut zones: IndexMap<String, LocalZone> = IndexMap::new();
    for (name, mut settings) in raw {
        let path = format!("zones.{name}");
        for key in ["debounce", "retry"] {
            if settings.remove(key).is_some() {
                problems.push(Problem::at(&format!("{path}.{key}"), "a zone of a resolver has none: a change is answered at once, and nothing can fail. Leave it out"));
            }
        }
        if settings.remove("remove_orphans").is_some() {
            problems.push(Problem::at(&format!("{path}.remove_orphans"), "a zone of a resolver has none: its names are in memory, and a restart leaves none behind. Leave it out"));
        }
        if resolvers.is_empty() {
            problems.push(Problem::at(&path, "the provider resolver is a zone that the resolvers answer, and there are none: write one under resolvers:, with its listeners and its upstream"));
            continue;
        }
        let Some(section) = typed::<ZoneSection>(Value::Object(settings), &path, problems) else {
            continue;
        };
        let all: Vec<&str> = resolvers.keys().map(String::as_str).collect();
        let answering = match section.resolvers {
            None => resolvers.keys().cloned().collect(),
            Some(given) => {
                if given.is_empty() {
                    problems.push(Problem::at(&format!("{path}.resolvers"), format!("it is empty: write the resolvers that answer the zone, of {}, or leave it out for all of them", all.join(", "))));
                }
                for (i, resolver) in given.iter().enumerate() {
                    if !resolvers.contains_key(resolver) {
                        problems.push(Problem::at(
                            &format!("{path}.resolvers[{i}]"),
                            format!(
                                "there is no resolver {resolver}: the resolvers are {}",
                                all.join(", ")
                            ),
                        ));
                    } else if given[..i].contains(resolver) {
                        problems.push(Problem::at(
                            &format!("{path}.resolvers[{i}]"),
                            format!("{resolver} is written twice: write each resolver once"),
                        ));
                    }
                }
                given
            }
        };
        let ttl = section.ttl.map_or(Duration::from_secs(60), |span| span.0);
        if ttl < Duration::from_secs(1) || ttl > Duration::from_secs(86400 * 7) {
            problems.push(Problem::at(
                &format!("{path}.ttl"),
                "a TTL is from a second to a week: write it as ttl: 1m",
            ));
        }
        let origin = name_of(&section.zone);
        let records = match resolver::parse_records(
            &section.records,
            Some(&origin),
            u32::try_from(ttl.as_secs()).unwrap_or(60),
        ) {
            Ok(records) => records,
            Err(message) => {
                problems.push(Problem::at(&format!("{path}.records"), message));
                BTreeMap::new()
            }
        };
        let mut twice = false;
        for (other_name, other) in &zones {
            if other.zone == section.zone
                && let Some(both) = answering
                    .iter()
                    .find(|resolver| other.resolvers.contains(resolver))
            {
                problems.push(Problem::at(&path, format!("it is the zone {} of the resolver {both}, as zones.{other_name} is: a zone of a resolver is written once", section.zone)));
                twice = true;
            }
        }
        // A resolver's own records are of names outside its zones.
        for resolver_name in answering.iter().filter(|_| !twice) {
            let own = resolvers
                .get(resolver_name)
                .into_iter()
                .flat_map(|resolver| resolver.records.keys());
            if let Some(inside) = own.into_iter().find(|record| origin.zone_of(record)) {
                problems.push(Problem::at(&format!("resolvers.{resolver_name}.records"), format!("{inside} is of the zone {}, of zones.{name}: write it in that zone's records", section.zone)));
            }
        }
        zones.insert(
            name,
            LocalZone {
                zone: section.zone,
                ttl,
                resolvers: answering,
                records,
            },
        );
    }
    zones
}

/// CNAMEs that lead back to where they began, among the records one resolver answers: its own
/// and those of its zones.
pub(crate) fn loops(
    resolvers: &IndexMap<String, Resolver>,
    zones: &IndexMap<String, LocalZone>,
    problems: &mut Vec<Problem>,
) {
    for (name, resolver) in resolvers {
        let all = zones
            .values()
            .filter(|zone| zone.resolvers.contains(name))
            .flat_map(|zone| zone.records.iter())
            .chain(resolver.records.iter());
        let owners: std::collections::BTreeSet<&Name> =
            all.clone().map(|(owner, _)| owner).collect();
        let targets: BTreeMap<Name, Name> = all
            .filter_map(|(owner, records)| {
                records.iter().find_map(|record| match &record.data {
                    resolver::RData::CNAME(target) => {
                        Some((owner.clone(), target.0.to_lowercase()))
                    }
                    _ => None,
                })
            })
            .collect();
        // The CNAME a name is answered with: its own, or a wildcard's above it when the name has
        // nothing of its own, as the resolver answers.
        let cname_of = |name: &Name| -> Option<&Name> {
            if let Some((owner, _)) = targets.get_key_value(name) {
                return Some(owner);
            }
            if owners.contains(name) {
                return None;
            }
            let mut above = name.base_name();
            while !above.is_root() {
                let star = Name::from_ascii("*").ok()?.append_domain(&above).ok()?;
                if let Some((owner, _)) = targets.get_key_value(&star) {
                    return Some(owner);
                }
                if owners.iter().any(|other| above.zone_of(other)) {
                    return None;
                }
                above = above.base_name();
            }
            None
        };
        for start in targets.keys() {
            let mut path = vec![start.clone()];
            let mut at = start;
            while let Some(next) = targets.get(at) {
                path.push(next.clone());
                let Some(owner) = cname_of(next) else {
                    break;
                };
                if owner == start {
                    // Said once, at the first name of the loop in their order.
                    if path.iter().min() == Some(start) {
                        let told: Vec<String> = path.iter().map(ToString::to_string).collect();
                        problems.push(Problem::at(
                            &format!("resolvers.{name}"),
                            format!(
                                "the CNAMEs {} are a loop: a name of it has no answer",
                                told.join(" -> ")
                            ),
                        ));
                    }
                    break;
                }
                if path.len() > targets.len() + 1 {
                    break;
                }
                at = owner;
            }
        }
    }
}

/// What a key's permissions say of the zones and the sources. `zones` are those of a
/// provider, each with whether it writes TXT records, and `pushes` the push sources, each
/// with whether it has a password.
pub(crate) fn permissions(
    resolvers: &IndexMap<String, Resolver>,
    zones: &IndexMap<String, (Option<Fqdn>, bool)>,
    pushes: &IndexMap<String, bool>,
    certificates: &IndexMap<String, Certificate>,
    problems: &mut Vec<Problem>,
) {
    // Each name a key may change, with where it is written: one key alone may change it.
    let mut taken: BTreeMap<String, String> = BTreeMap::new();
    let mut fed: Vec<&str> = Vec::new();
    // The challenges of ipv6ddns's own certificates first: no key may change those.
    for (name, certificate) in certificates {
        let Some(acme) = &certificate.acme else {
            continue;
        };
        let at = format!("certificates.{name}.acme");
        match zones.get(&acme.zone) {
            None => {
                let all: Vec<&str> = zones.keys().map(String::as_str).collect();
                problems.push(Problem::at(&format!("{at}.zone"), format!("there is no zone {} of a provider: the zones are {}", acme.zone, all.join(", "))));
            }
            Some((_, false)) => problems.push(Problem::at(&format!("{at}.zone"), format!("the provider of the zone {} writes no TXT records, which a challenge is: write a zone of a provider that does", acme.zone))),
            Some((origin, true)) => {
                for (j, spelled) in acme.names.iter().enumerate() {
                    match origin.as_ref().map(|origin| crate::names::in_zone(spelled, origin)) {
                        Some(Err(message)) => problems.push(Problem::at(&format!("{at}.names[{j}]"), message)),
                        Some(Ok(full)) => {
                            // A wildcard's challenge is that of the name it is under.
                            let of = full.as_str().trim_start_matches("*.").to_ascii_lowercase();
                            taken.insert(format!("_acme-challenge.{of}"), at.clone());
                        }
                        None => {}
                    }
                }
            }
        }
    }
    // The names of a zone a key keeps, by the key's name: they are kept in one file of the
    // key and the zone, which two resolvers would each rewrite with their own names.
    let mut kept: BTreeMap<(String, String), String> = BTreeMap::new();
    for (resolver_name, resolver) in resolvers {
        for (key_name, key) in &resolver.updates.keys {
            for (i, permission) in key.permissions.iter().enumerate() {
                let at =
                    format!("resolvers.{resolver_name}.updates.keys.{key_name}.permissions[{i}]");
                let mut names: Vec<String> = Vec::new();
                match permission {
                    Permission::Challenges { zone, names: of } => {
                        let at = format!("{at}.challenges");
                        match zones.get(zone) {
                            None => {
                                let all: Vec<&str> = zones.keys().map(String::as_str).collect();
                                problems.push(Problem::at(&format!("{at}.zone"), format!("there is no zone {zone} of a provider: the zones are {}", all.join(", "))));
                            }
                            Some((_, false)) => problems.push(Problem::at(&format!("{at}.zone"), format!("the provider of the zone {zone} writes no TXT records, which a challenge is: write a zone of a provider that does"))),
                            Some((origin, true)) => {
                                for (j, name) in of.iter().enumerate() {
                                    match origin.as_ref().map(|origin| crate::names::in_zone(name, origin)) {
                                        Some(Err(message)) => problems.push(Problem::at(&format!("{at}.names[{j}]"), message)),
                                        Some(Ok(full)) => names.push(format!("_acme-challenge.{}", full.as_str().trim_start_matches("*.").to_ascii_lowercase())),
                                        // A zone whose name its provider tells: checked when it does.
                                        None => names.push(format!("_acme-challenge.{name} of zones.{zone}")),
                                    }
                                }
                            }
                        }
                        if of.is_empty() {
                            problems.push(Problem::at(&format!("{at}.names"), "it is empty: write the names a certificate may be asked for, relative to the zone, as - nas.lan"));
                        }
                    }
                    Permission::Addresses { source, zone, name } => {
                        let at = format!("{at}.addresses");
                        if !pushes.contains_key(source) {
                            let all: Vec<&str> = pushes.keys().map(String::as_str).collect();
                            let which = if all.is_empty() {
                                "there are no push sources: write one under sources:, with type: push".to_string()
                            } else {
                                format!("the push sources are {}", all.join(", "))
                            };
                            problems.push(Problem::at(
                                &format!("{at}.source"),
                                format!("there is no push source {source}: {which}"),
                            ));
                        }
                        fed.push(source);
                        match crate::names::in_zone(name.as_deref().unwrap_or(source), zone) {
                            Ok(full) => names.push(full.to_string()),
                            Err(message) => {
                                problems.push(Problem::at(&format!("{at}.name"), message))
                            }
                        }
                    }
                    Permission::Names { zone } => {
                        let of = zone.as_str().trim_end_matches('.').to_ascii_lowercase();
                        match kept.get(&(key_name.clone(), of.clone())) {
                            Some(other) if other != resolver_name => problems.push(Problem::at(&format!("{at}.names.zone"), format!("the key {key_name} of the resolver {other} keeps the names of {zone} already: give this key another name"))),
                            _ => {
                                kept.insert((key_name.clone(), of), resolver_name.clone());
                            }
                        }
                    }
                }
                for name in names {
                    let lower = name.to_ascii_lowercase();
                    match taken.get(&lower) {
                        Some(other) if *other != at => problems.push(Problem::at(&at, format!("{name} is what {other} may change already: a name is changed by one key alone"))),
                        _ => {
                            taken.insert(lower, at.clone());
                        }
                    }
                }
            }
        }
    }
    // A push source takes a router's updates by its password, or a key's: one with neither
    // takes none.
    for (name, has_password) in pushes {
        if !has_password && !fed.contains(&name.as_str()) {
            problems.push(Problem::at(&format!("sources.{name}.password"), "it is missing, and no key's permission of addresses names the source: write the password its router sends, or such a permission"));
        }
    }
}

/// What the listeners, the servers and each other say that the parts alone can't.
pub(crate) fn check(
    listeners: &IndexMap<String, Listener>,
    // The listeners each server names, as written, also of a server whose settings are wrong.
    resolvers: &[String],
    web: &[String],
    device: &[String],
    certificates: &IndexMap<String, Certificate>,
    // The certificates written, also those whose settings are wrong.
    written: &[String],
    problems: &mut Vec<Problem>,
) {
    for (name, listener) in listeners {
        let of_resolver = resolvers.contains(name);
        let of_web = web.contains(name);
        let of_device = device.contains(name);
        if !of_resolver && !of_web && !of_device {
            problems.push(Problem::at(&format!("listeners.{name}"), "no server uses it: name it in a resolver's listeners, in web.listeners or in homeassistant.listeners, or leave it out"));
            continue;
        }
        if of_device
            && !listener
                .listen
                .iter()
                .any(|entry| entry.scheme == Scheme::Esphome)
            && !listener.listen.is_empty()
        {
            problems.push(Problem::at(&format!("listeners.{name}.listen"), "the device of Home Assistant uses the listener, and it has no entry of its own: write one, as - esphome://192.168.1.0/24"));
        }
        for (i, entry) in listener.listen.iter().enumerate() {
            let at = format!("listeners.{name}.listen[{i}]");
            match entry.scheme {
                Scheme::Dns | Scheme::Tls | Scheme::Quic if !of_resolver => problems.push(Problem::at(&at, format!("{} is DNS, which only a resolver serves, and none uses {name}: name it in a resolver's listeners, or leave the entry out", entry.written))),
                Scheme::Esphome if !of_device => problems.push(Problem::at(&at, format!("{} is the device of Home Assistant's, and it doesn't use {name}: name it in homeassistant.listeners, or leave the entry out", entry.written))),
                Scheme::Http if !of_web => problems.push(Problem::at(&at, format!("{} is HTTP, which only the web server serves, and it doesn't use {name}: name it in web.listeners, or leave the entry out", entry.written))),
                Scheme::Https if !of_resolver && !of_web => problems.push(Problem::at(&at, format!("{} is HTTPS, which a resolver or the web server serves, and neither uses {name}: name it in a resolver's listeners or in web.listeners, or leave the entry out", entry.written))),
                _ => {}
            }
        }
        if of_resolver
            && !listener
                .listen
                .iter()
                .any(|entry| entry.scheme.of_resolver())
            && !listener.listen.is_empty()
        {
            problems.push(Problem::at(&format!("listeners.{name}.listen"), "a resolver uses the listener, and it has no entry of DNS: write one, as - dns://192.168.1.2"));
        }
        if of_web
            && !listener.listen.iter().any(|entry| entry.scheme.of_web())
            && !listener.listen.is_empty()
        {
            problems.push(Problem::at(&format!("listeners.{name}.listen"), "the web server uses the listener, and it has no entry of HTTP: write one, as - http://8053"));
        }
        let encrypted = listener.listen.iter().any(|entry| entry.scheme.encrypted());
        match (&listener.tls, encrypted) {
            (None, true) => problems.push(Problem::at(&format!("listeners.{name}.tls"), "it is missing: an entry of listen is encrypted, tls://, quic:// or https://, and its clients must be shown a certificate: write the name of one of certificates:, as tls: home")),
            (Some(_), false) => problems.push(Problem::at(&format!("listeners.{name}.tls"), "it is of the encrypted entries of listen, and there is none: write one, as - https://192.168.1.2, or leave tls out")),
            (Some(certificate), true) if !written.contains(certificate) => {
                let which = if written.is_empty() { "there are no certificates: write one under certificates:".to_string() } else { format!("the certificates are {}", written.join(", ")) };
                problems.push(Problem::at(&format!("listeners.{name}.tls"), format!("there is no certificate {certificate}: {which}")));
            }
            _ => {}
        }
        if listener.server_name.is_some() && !encrypted {
            problems.push(Problem::at(&format!("listeners.{name}.server_name"), "it is the name the clients of the encrypted entries ask, and there is none: leave it out"));
        }
        if let Some(announce) = &listener.announce {
            let at = format!("listeners.{name}.announce");
            let encrypted: Vec<&Entry> = listener
                .listen
                .iter()
                .filter(|entry| entry.scheme.encrypted())
                .collect();
            if !of_resolver {
                problems.push(Problem::at(&at, "it tells the clients a resolver's encrypted DNS, and no resolver uses the listener: name it in a resolver's listeners, or leave announce out"));
            } else if encrypted.is_empty() {
                problems.push(Problem::at(&at, "it tells the clients the encrypted entries, and the listener has none: write one, as - tls://192.168.1.2"));
            } else if (announce.addresses.is_empty() || announce.interfaces.is_empty())
                && encrypted.iter().all(|entry| {
                    matches!(&entry.at, At::Address(IpAddr::V4(_)))
                        || matches!(&entry.at, At::Network(prefix) if prefix.address().is_ipv4())
                })
            {
                // No IPv6 address it listens on says which interfaces to tell it on.
                problems.push(Problem::at(&at, "its encrypted entries are of IPv4 alone, and router advertisements tell IPv6 addresses: write the IPv6 ones the clients use under addresses, and the interfaces to tell them on under interfaces"));
            }
            if !cfg!(any(target_os = "linux", target_vendor = "apple")) {
                problems.push(Problem::at(&at, "this system's discovery sends no router advertisements: they are sent on Linux and macOS"));
            }
        }
    }
    // A certificate no server shows is a name written wrong somewhere.
    for name in certificates.keys() {
        if !listeners
            .values()
            .any(|listener| listener.tls.as_ref() == Some(name))
        {
            problems.push(Problem::at(
                &format!("certificates.{name}"),
                "no listener shows it: name it in a listener's tls, or leave it out",
            ));
        }
    }
    // The names that tell the listeners of one address and port apart are each one's own.
    for (i, (name, listener)) in listeners.iter().enumerate() {
        let Some(server_name) = &listener.server_name else {
            continue;
        };
        if let Some((other, _)) = listeners
            .iter()
            .take(i)
            .find(|(_, other)| other.server_name.as_ref() == Some(server_name))
        {
            problems.push(Problem::at(&format!("listeners.{name}.server_name"), format!("{server_name} is the listener {other}'s already: each listener has a name of its own")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_entry_is_a_scheme_and_where_to_listen() {
        let told =
            |text: &str| entry(text).map(|e| format!("{} {:?} {}", e.scheme.name(), e.at, e.port));
        assert_eq!(
            told("dns://192.168.1.0/24").unwrap(),
            "dns Network(192.168.1.0/24) 53"
        );
        assert_eq!(
            told("dns://192.168.1.0/24:5353").unwrap(),
            "dns Network(192.168.1.0/24) 5353"
        );
        assert_eq!(
            told("dns://fd00::/64").unwrap(),
            "dns Network(fd00::/64) 53"
        );
        assert_eq!(
            told("dns://192.168.1.2").unwrap(),
            "dns Address(192.168.1.2) 53"
        );
        assert_eq!(
            told("dns://[fd00::2]:5353").unwrap(),
            "dns Address(fd00::2) 5353"
        );
        assert_eq!(told("dns://fd00::2").unwrap(), "dns Address(fd00::2) 53");
        assert_eq!(told("http://8053").unwrap(), "http Every 8053");
        assert_eq!(
            told("http://router.lan:80").unwrap(),
            "http Host(\"router.lan\") 80"
        );
        assert_eq!(
            told("http://192.168.1.2").unwrap(),
            "http Address(192.168.1.2) 8053"
        );
        assert!(
            told("192.168.1.2")
                .unwrap_err()
                .contains("has no scheme: write it as dns://, tls://, quic://, https:// or http://, as dns://192.168.1.2")
        );
        assert_eq!(
            told("tls://192.168.1.2").unwrap(),
            "tls Address(192.168.1.2) 853"
        );
        assert_eq!(
            told("quic://192.168.1.0/24").unwrap(),
            "quic Network(192.168.1.0/24) 853"
        );
        assert_eq!(told("https://8443").unwrap(), "https Every 8443");
        assert_eq!(
            told("https://192.168.1.2").unwrap(),
            "https Address(192.168.1.2) 443"
        );
        assert!(
            told("ftp://192.168.1.2")
                .unwrap_err()
                .contains("has the scheme ftp")
        );
        for wrong in [
            "dns://",
            "dns://0",
            "dns://192.168.1.2:0",
            "dns://192.168.1.0/33",
            "dns://a b",
            "dns://192.168.1.2:x",
            "dns://[2001:db8::1",
            "dns://2001:db8::1]:80",
            "dns://a:b:c",
            "dns://host:http",
            "dns://65536",
            "dns://myhost/24",
            "dns://+8053",
            "dns://-8053",
            "dns://host:+8053",
        ] {
            assert!(
                told(wrong).unwrap_err().contains("is not where to listen"),
                "{wrong}"
            );
        }
        assert!(told("http://127.0.0.1:70000").is_err());
        assert!(told("dns://[fd00::2]:65536").is_err());

        assert_eq!(told("dns://08053").unwrap(), "dns Every 8053");
    }

    #[test]
    fn a_path_of_https_other_than_dns_query_is_not_shown() {
        let servers: Vec<Upstream> = [
            "https://dns.nextdns.io/abc123",
            "https://dns.nextdns.io:443/def456",
            "https://dns.nextdns.io/ghi789",
            "https://dns.example.net/dns-query",
            "tls://1.1.1.1",
        ]
        .iter()
        .map(|text| upstream(text).unwrap())
        .collect();
        assert_eq!(
            shown(&servers),
            [
                "https://dns.nextdns.io/<hidden>",
                "https://dns.nextdns.io:443/<hidden>",
                "https://dns.nextdns.io/<hidden> (2)",
                "https://dns.example.net/dns-query",
                "tls://1.1.1.1",
            ]
        );
    }

    #[test]
    fn an_upstream_is_an_address_or_a_host_name() {
        let told = |text: &str| upstream(text).map(|u| format!("{:?} {}", u.host, u.port));
        assert_eq!(told("192.168.1.1").unwrap(), "Address(192.168.1.1) 53");
        assert_eq!(told("1.1.1.1:5353").unwrap(), "Address(1.1.1.1) 5353");
        assert_eq!(
            told("[2606:4700:4700::1111]").unwrap(),
            "Address(2606:4700:4700::1111) 53"
        );
        assert_eq!(
            told("2606:4700:4700::1111").unwrap(),
            "Address(2606:4700:4700::1111) 53"
        );
        assert_eq!(
            told("dns.example.net").unwrap(),
            "Name(\"dns.example.net\") 53"
        );
        let told = |text: &str| {
            upstream(text).map(|u| format!("{:?} {} {:?}", u.host, u.port, u.transport))
        };
        assert_eq!(told("tls://1.1.1.1").unwrap(), "Address(1.1.1.1) 853 Tls");
        assert_eq!(
            told("tls://[2606:4700:4700::1111]:8853").unwrap(),
            "Address(2606:4700:4700::1111) 8853 Tls"
        );
        assert_eq!(
            told("https://dns.example.net/dns-query").unwrap(),
            "Name(\"dns.example.net\") 443 Https(\"/dns-query\")"
        );
        assert_eq!(
            told("https://1.1.1.1:8443/q").unwrap(),
            "Address(1.1.1.1) 8443 Https(\"/q\")"
        );
        assert!(
            told("quic://dns.example.net")
                .unwrap_err()
                .contains("has the scheme quic, which is none")
        );
        assert!(
            told("https://dns.example.net")
                .unwrap_err()
                .contains("DNS over HTTPS needs a path")
        );
        assert!(
            told("https://dns.example.net/")
                .unwrap_err()
                .contains("DNS over HTTPS needs a path")
        );
        assert!(
            told("https://dns.example.net/dns-query?dns=x")
                .unwrap_err()
                .contains("no user, query or fragment")
        );
        assert!(
            told("tls://1.1.1.1/dns-query")
                .unwrap_err()
                .contains("and no path")
        );
        assert!(
            told("tls://1.1.1.1?x=1")
                .unwrap_err()
                .contains("no user, query or fragment")
        );
        assert!(
            told("tls://1.1.1.1:0")
                .unwrap_err()
                .contains("the host must be an address or a host name")
        );
        assert!(
            told("tls://:853")
                .unwrap_err()
                .contains("the host must be an address or a host name")
        );
        assert!(told("1.1.1.1:0").unwrap_err().contains("is not a server"));
        assert!(
            told("http://1.1.1.1/dns-query")
                .unwrap_err()
                .contains("has the scheme http")
        );
        for wrong in [
            "https://me:secret@dns.example.net/dns-query",
            "https://dns.example.net/dns-query#x",
        ] {
            assert!(
                told(wrong)
                    .unwrap_err()
                    .contains("no user, query or fragment"),
                "{wrong}"
            );
        }
        assert!(told("tls://1.1.1.1:65536").is_err());
        assert!(told("https://1.1.1.1:65536/dns-query").is_err());
        // In capitals and with the dot of the root, a host name is one.
        assert_eq!(
            told("DNS.Example.NET.").unwrap(),
            "Name(\"DNS.Example.NET.\") 53 Plain"
        );
        assert!(told("1.2.3").unwrap_err().contains("is not a server"));
    }
}
