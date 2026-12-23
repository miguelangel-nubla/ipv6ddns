//! Listeners, resolvers and the zones they answer: their types, and how they are loaded.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use indexmap::IndexMap;
use resolver::{Name, PrivateReverse, Record};
use serde::Deserialize;
use serde_json::{Map, Value};
use values::{Fqdn, Prefix, Span};

use crate::load::{Problem, named, no_such, typed};

/// What a listener entry serves.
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

    /// Whether clients are shown a certificate.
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

/// A listener entry, such as `dns://192.168.1.0/24`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub scheme: Scheme,
    pub at: At,
    pub port: u16,
    /// As it is written, for what is said of it.
    pub written: String,
}

/// The clients an `allow` admits: networks and addresses as written, plus whatever addresses
/// the named tasks take at the moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Clients {
    pub networks: Vec<Prefix>,
    /// The tasks whose addresses it admits, each one of `tasks`.
    pub tasks: Vec<String>,
}

/// The clients a listener's servers answer. A server with none written answers every client.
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

/// The tasks named in any listener's or resolver's `allow`, each once.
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

/// Where a listener's encrypted DNS is announced in router advertisements (DNR, RFC 9463).
/// Anything not written defaults to the listener's own values.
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
                            "description": "The interfaces to announce on, by name, each one discovery runs on. Default: each interface where the listener has an IPv6 address.",
                            "anyOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }]
                        },
                        "addresses": {
                            "description": "The IPv6 addresses to announce, where clients reach the resolver, such as an address several machines share. Default: the listener's own on each interface: its ULA, or else its global one, never a temporary or link-local one.",
                            "anyOf": [{ "type": "string" }, { "type": "array", "items": { "type": "string" } }]
                        }
                    },
                    "additionalProperties": false
                }
            ]
        })
    }
}

/// Reads `announce` as written: `true`, `false`, or where to announce.
fn announce(value: Option<Value>, path: &str, problems: &mut Vec<Problem>) -> Option<Announce> {
    let shape = "write true, or interfaces and addresses, such as interfaces: [eth0]";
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
                                    "write an interface name, such as eth0",
                                )),
                            }
                        }
                    }
                    "addresses" => {
                        for (i, text) in texts.into_iter().enumerate() {
                            let at = format!("{at}[{i}]");
                            match text.as_deref().map(str::trim).map(str::parse::<Ipv6Addr>) {
                                Some(Ok(ip)) if ip.is_unicast_link_local() || ip.is_multicast() || ip.is_loopback() || ip.is_unspecified() => {
                                    problems.push(Problem::at(&at, format!("{ip} is not an address clients can reach the resolver at from their network: write a global or ULA address, such as fd00::53")));
                                }
                                Some(Ok(ip)) => announce.addresses.push(ip),
                                _ => problems.push(Problem::at(&at, "write an IPv6 address, such as fd00::53: router advertisements carry only IPv6 addresses")),
                            }
                        }
                    }
                    other => problems.push(Problem::at(
                        &at,
                        format!("{other} is not a key of announce: {shape}"),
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

/// An `allow` written per server must list every server that uses the listener, and no other:
/// a server left out would answer everyone, which is the default with no `allow` at all, and
/// not what writing one means.
pub(crate) fn apart(
    listeners: &IndexMap<String, Listener>,
    // The listeners each server names, as written, even for a server with invalid settings.
    resolvers: &[String],
    web: &[String],
    device: &[String],
    // The listeners of resolvers that have their own allow.
    own_allow: &[String],
    problems: &mut Vec<Problem>,
) {
    for (name, listener) in listeners.iter().filter(|(_, l)| l.allow.apart) {
        let (of_resolver, of_web, of_device) = (
            resolvers.contains(name),
            web.contains(name),
            device.contains(name),
        );
        // A listener no server uses is already reported.
        if !of_resolver && !of_web && !of_device {
            continue;
        }
        let at = format!("listeners.{name}.allow");
        let allow = &listener.allow;
        match (allow.dns.is_some(), of_resolver, own_allow.contains(name)) {
            (true, false, _) => problems.push(Problem::at(&format!("{at}.dns"), "no resolver uses the listener: leave dns out")),
            (true, true, true) => problems.push(Problem::at(&format!("{at}.dns"), "the resolver has its own allow, which replaces this one for DNS: write the clients in one of them and leave the other out")),
            (false, true, false) => problems.push(Problem::at(&at, "a resolver uses the listener, but allow has no dns: write its clients, such as dns: [192.168.1.0/24], or write allow as one list for all servers")),
            _ => {}
        }
        match (allow.web.is_some(), of_web) {
            (true, false) => problems.push(Problem::at(&format!("{at}.web"), "the web server doesn't use the listener: leave web out")),
            (false, true) => problems.push(Problem::at(&at, "the web server uses the listener, but allow has no web: write its clients, such as web: [192.168.1.0/24], or write allow as one list for all servers")),
            _ => {}
        }
        match (allow.homeassistant.is_some(), of_device) {
            (true, false) => problems.push(Problem::at(&format!("{at}.homeassistant"), "Home Assistant's device doesn't use the listener: leave homeassistant out")),
            (false, true) => problems.push(Problem::at(&at, "Home Assistant's device uses the listener, but allow has no homeassistant: write its clients, such as homeassistant: [192.168.1.0/24], or write allow as one list for all servers")),
            _ => {}
        }
    }
}

/// The ACME account key's file, beside each ACME certificate.
pub const ACME_ACCOUNT_KEY: &str = "acme-account.key";

/// A certificate from files: its chain and private key, in PEM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Certificate {
    pub certificate: std::path::PathBuf,
    pub key: std::path::PathBuf,
    /// How ipv6ddns gets it by itself, and renews it: none, of files that are given.
    pub acme: Option<Acme>,
}

/// A certificate obtained over ACME from an authority such as Let's Encrypt, using the DNS
/// challenge.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// The names the certificate is for, relative to the zone. Wildcards are allowed. A name of
    /// another domain is written in full with a dot at its end, such as `dns.lan.example.com.`:
    /// it needs `alias`.
    pub names: Vec<String>,
    /// For names of another domain: the name in the zone, relative to it, where their challenges
    /// are written. At the other domain's DNS, each name's `_acme-challenge` name must be a CNAME
    /// to it, so that domain's DNS needs no key here.
    #[serde(default)]
    pub alias: Option<String>,
    /// The zone, one of `zones`, where the challenge's TXT record is written. Its provider must
    /// support TXT records.
    pub zone: String,
    /// An email address the authority may contact about the account.
    #[serde(default)]
    pub email: Option<String>,
    /// The ACME directory URL of the authority. Default: Let's Encrypt. When it changes, for
    /// example from the staging directory, the certificate is requested again at start.
    #[serde(default = "lets_encrypt")]
    pub directory: String,
    /// For a private authority: the CA certificate that signs the directory's certificate. Default:
    /// the system's trusted certificates.
    #[serde(default)]
    pub root: Option<std::path::PathBuf>,
}

fn lets_encrypt() -> String {
    "https://acme-v02.api.letsencrypt.org/directory".to_string()
}

/// How an upstream server is queried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transport {
    /// Plain DNS: UDP, and TCP for what doesn't fit.
    Plain,
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS, at that path.
    Https(String),
}

/// A server a resolver queries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Upstream {
    /// An address, or a host name that `bootstrap` looks up.
    pub host: UpstreamHost,
    pub port: u16,
    pub transport: Transport,
    pub written: String,
}

/// The servers as shown in the report, `/status.json` and `/metrics`. A DNS over HTTPS path
/// other than `/dns-query` may identify an account, as NextDNS's `https://dns.nextdns.io/<id>`
/// does, so it is hidden. Servers that then look the same are numbered from the second, so
/// each metric series stays unique.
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

/// A resolver: where it answers, whom it answers, and which servers it queries.
#[derive(Clone, Debug)]
pub struct Resolver {
    pub listeners: Vec<String>,
    /// The clients it answers, on all its listeners: without it, each listener's.
    pub allow: Option<Clients>,
    pub upstream: Vec<Upstream>,
    /// Servers used only to look up upstream servers given by host name.
    pub bootstrap: Vec<SocketAddr>,
    /// How it keeps its upstream servers' answers.
    pub cache: resolver::Policy,
    /// Records for names outside the resolver's zones, each written in full, such as
    /// `www.example.com. CNAME nas.lan.example.com.`.
    pub records: BTreeMap<Name, Vec<Record>>,
    pub private_reverse: PrivateReverse,
    /// The domains asked of servers of their own.
    pub forward: Vec<Forward>,
    pub block: Option<Block>,
    pub updates: Updates,
}

/// A domain, with every name under it, that is forwarded to its own servers.
#[derive(Clone, Debug)]
pub struct Forward {
    pub domain: Name,
    pub upstream: Vec<Upstream>,
}

/// Names the resolver answers as blocked.
#[derive(Clone, Debug)]
pub struct Block {
    /// The lists to use, each one of `blocklists`.
    pub lists: Vec<String>,
    /// Names never blocked, each with every name below it, such as `school.example.com`.
    pub allow: Vec<Name>,
    pub answer: resolver::BlockedAnswer,
    pub ttl: Duration,
}

/// A list of names maintained by others, downloaded periodically.
#[derive(Clone, Debug)]
pub struct Blocklist {
    pub url: String,
    pub every: Duration,
}

/// A zone that resolvers answer from memory.
#[derive(Clone, Debug)]
pub struct LocalZone {
    pub zone: Fqdn,
    pub ttl: Duration,
    /// The resolvers that answer it.
    pub resolvers: Vec<String>,
    pub records: BTreeMap<Name, Vec<Record>>,
    pub ptr: Ptr,
}

/// One value or a list: a key with one value needs no dash.
struct OneOrMany(Vec<Value>);

impl<'de> Deserialize<'de> for OneOrMany {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Value::deserialize(deserializer).map(Self::of)
    }
}

/// A key written with nothing after it, as when every list entry is commented out, counts as
/// given and empty, which is refused. Treating it as absent would silently widen it to the
/// default.
fn given<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<OneOrMany>, D::Error> {
    OneOrMany::deserialize(d).map(Some)
}

/// Like `given`, for a list.
fn given_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Vec<String>>, D::Error> {
    Option::<Vec<String>>::deserialize(d).map(|list| Some(list.unwrap_or_default()))
}

/// An unquoted `null` is YAML's null; here it means the answer named `null`, as the docs write it.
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

/// The schema of an `allow`: one client or a list, each a network, an address, or a task.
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
                            "description": "A task, one of `tasks`: the addresses it takes now, from its hosts and its sources. While it takes none, such as after a start until discovery finds its hosts, it admits no one."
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

/// The schema of a listener's `allow`: one list for all its servers, or one per server.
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

/// Like `given`, for any value.
fn given_value<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<Value>, D::Error> {
    Value::deserialize(d).map(Some)
}

impl OneOrMany {
    /// As read from the file.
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
    /// Where to listen, each entry a URL: `dns://`, `tls://`, `quic://` and `https://` for a
    /// resolver, `http://` and `https://` for the web server, `esphome://` for Home Assistant's
    /// device. After the scheme: an address, a network such as `dns://192.168.1.0/24` (the
    /// machine's address in it), a host name, or a port alone such as `dns://53` (every address).
    /// Default ports: 53, 853, 853, 443, 8053 and 6053.
    listen: OneOrMany,
    /// The clients the listener's servers answer: networks such as `192.168.1.0/24`, addresses, or
    /// `task:` and a task's name for that task's current addresses. Or a separate list per server,
    /// under `dns`, `web` and `homeassistant`, one for each server using the listener. A resolver's
    /// own `allow` replaces it for DNS. Default: every client that can reach `listen`.
    #[serde(default, deserialize_with = "given_value")]
    #[schemars(with = "Option<ListenerAllowSchema>")]
    allow: Option<Value>,
    /// The certificate shown on the encrypted entries, one of `certificates`.
    #[serde(default)]
    tls: Option<String>,
    /// The name clients ask for in the TLS handshake (SNI), which picks this listener among others
    /// on the same address and port.
    #[serde(default)]
    server_name: Option<Fqdn>,
    /// Announce this listener's encrypted DNS in router advertisements, by DNR (RFC 9463). `true`
    /// uses the interfaces of the listener's IPv6 addresses and its addresses there; or write
    /// `interfaces` and `addresses`. The name, protocols, ports and DNS-over-HTTPS path come from
    /// the entries and the certificate. Devices treat it like a router's announcement and check the
    /// certificate for that name. Works on Linux and macOS, with CAP_NET_RAW, as discovery does.
    #[serde(default, deserialize_with = "given_value")]
    #[schemars(with = "Option<AnnounceSchema>")]
    announce: Option<Value>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A certificate: of files, or got from Let's Encrypt by ACME and renewed.
pub(crate) struct CertificateSection {
    /// The certificate file with its chain, in PEM, such as Let's Encrypt's `fullchain.pem`,
    /// relative to the configuration's folder unless absolute. With `acme`, where the certificate
    /// is written, relative to `state_dir`. Default with `acme`: `tls/<name>/fullchain.pem`.
    #[serde(default)]
    certificate: Option<String>,
    /// The private key file, in PEM, such as Let's Encrypt's `privkey.pem`. Paths work as for
    /// `certificate`.
    #[serde(default)]
    key: Option<String>,
    /// Obtain and renew the certificate over ACME, with the DNS challenge.
    #[serde(default)]
    acme: Option<Acme>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A DNS server for the clients of the network.
pub(crate) struct ResolverSection {
    /// The listeners the resolver answers on, each one of `listeners`.
    #[serde(default)]
    listeners: Vec<String>,
    /// The DNS clients the resolver answers, on all its listeners: networks such as
    /// `192.168.1.0/24`, addresses, or `task:` and a task's name. It replaces each listener's
    /// `allow` for DNS, wider or narrower; the web server keeps the listener's. Default: each
    /// listener's `allow`.
    #[serde(default, deserialize_with = "given")]
    #[schemars(with = "Option<ClientsSchema>")]
    allow: Option<OneOrMany>,
    /// The servers asked for every name outside the resolver's zones, in order: an address such as
    /// `1.1.1.1`, or a URL such as `tls://one.one.one.one` or `https://dns.google/dns-query`.
    #[serde(default)]
    upstream: Option<OneOrMany>,
    /// Servers used only to look up upstream servers given by host name, each an address.
    #[serde(default)]
    bootstrap: Option<OneOrMany>,
    /// How upstream answers are cached.
    #[serde(default)]
    cache: Option<CacheSection>,
    /// Records for names outside the resolver's zones, each written in full, such as
    /// `www.example.com. CNAME nas.lan.example.com.`.
    #[serde(default)]
    records: Vec<String>,
    /// Reverse lookups of private addresses the resolver has no name for: `answer` with "no such
    /// name", as RFC 6303 requires, or `forward` them upstream. Default: `answer`.
    #[serde(default)]
    private_reverse: Option<PrivateReverseSetting>,
    /// Domains, with every name below them, sent to their own servers, such as a company's DNS over
    /// its VPN.
    #[serde(default)]
    forward: Vec<ForwardSection>,
    /// Block names from `blocklists`.
    #[serde(default)]
    block: Option<BlockSection>,
    /// Dynamic updates (RFC 2136) signed with TSIG keys: a DHCP server's names, a router's address,
    /// or an ACME client's challenge.
    #[serde(default)]
    updates: Option<UpdatesSection>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// The dynamic updates the resolver accepts.
pub(crate) struct UpdatesSection {
    /// Where the keys may be used from: networks, addresses, or `task:` and a task's name. A key's
    /// own `allow` replaces it. Default: the clients the resolver answers. It may be wider than
    /// those: a client outside them can use a key, but gets every other query refused.
    #[serde(default, deserialize_with = "given")]
    #[schemars(with = "Option<ClientsSchema>")]
    allow: Option<OneOrMany>,
    /// The TSIG keys, by the key name the client signs with.
    #[serde(default)]
    keys: IndexMap<String, KeySection>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// A TSIG key (HMAC-SHA256) and what it may change.
pub(crate) struct KeySection {
    /// The key in base64, as made by `tsig-keygen` or `openssl rand -base64 32`.
    secret: values::Secret,
    /// Where this key may be used from: networks, addresses, or `task:` and a task's name. Replaces
    /// `updates.allow`, wider or narrower. Default: `updates.allow`.
    #[serde(default, deserialize_with = "given")]
    #[schemars(with = "Option<ClientsSchema>")]
    allow: Option<OneOrMany>,
    /// What the key may change: each entry one of `challenges`, `addresses` or `names`.
    #[serde(default)]
    permissions: Vec<Permission>,
}

/// What a key may change: one kind each.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Permission {
    /// ACME DNS-challenge TXT records (`_acme-challenge` of each name), written at a zone's
    /// provider.
    Challenges {
        /// The zone, one of `zones`. Its provider must support TXT records.
        zone: String,
        /// The names a certificate may be requested for, relative to the zone.
        names: Vec<String>,
    },
    /// The A and AAAA records of one name, which become a push source's addresses.
    Addresses {
        /// The push source that gets the addresses, one of `sources`.
        source: String,
        /// The DNS zone the client updates, such as `example.com`.
        zone: Fqdn,
        /// The name the client updates, in that zone. Default: the source's name.
        #[serde(default)]
        name: Option<String>,
    },
    /// Host names with their addresses, as a DHCP server sends them. They are given to the hosts
    /// discovery found.
    Names {
        /// The DNS zone the server updates, such as `lan.example.com`.
        zone: Fqdn,
    },
}

/// A resolver's dynamic update keys.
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

/// Leaves out the secret, so no dump of the configuration shows it.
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
/// A domain sent to its own servers.
pub(crate) struct ForwardSection {
    /// The domain, such as `corp.example.com`, with every name below it.
    domain: String,
    /// The servers asked for it, written like the resolver's `upstream`.
    #[serde(default)]
    upstream: Option<OneOrMany>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// Names the resolver answers as blocked.
pub(crate) struct BlockSection {
    /// The lists to use, each one of `blocklists`.
    #[serde(default)]
    lists: Vec<String>,
    /// Names never blocked, each with every name below it, such as `school.example.com`.
    #[serde(default)]
    allow: Vec<String>,
    /// How a blocked name is answered: `nxdomain` (no such name), or `null` (the addresses
    /// `0.0.0.0` and `::`). Default: `nxdomain`.
    #[serde(default, deserialize_with = "null_answer")]
    answer: Option<BlockedAnswerSetting>,
    /// How long a client may cache a blocked answer, from 1s to 1d. Default: 1m.
    #[serde(default)]
    ttl: Option<Span>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// The resolver's cache of upstream answers.
pub(crate) struct CacheSection {
    /// How many answers to keep, stale ones included; 0 for none. Default: 10000.
    #[serde(default)]
    // Only a limit on how many are kept: no memory is reserved for it, however large.
    size: Option<usize>,
    /// Whether an answer asked for in the last tenth of its TTL (when the TTL is 10s or more) is
    /// refreshed in the background, so it doesn't expire while in use. Default: true.
    #[serde(default)]
    prefetch: Option<bool>,
    /// Keeping answers after their TTL ends, to use when upstream fails (RFC 8767).
    #[serde(default)]
    stale: Option<StaleSection>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
/// Stale answers: only answers with records, never "no such name" or "no data".
pub(crate) struct StaleSection {
    /// How long an answer is kept after its TTL ends, up to 7d; 0 for not at all. Default: 1d.
    #[serde(default)]
    keep: Option<Span>,
    /// The TTL a stale answer is given with, from 1s to 5m: the longest a client may use an
    /// out-of-date answer. Default: 30s, as RFC 8767 recommends.
    #[serde(default)]
    ttl: Option<Span>,
    /// When a stale answer is given: `on_failure`, when upstream fails or takes longer than 1.8
    /// seconds, or `at_once`, while upstream is asked in the background. Default: `on_failure`.
    #[serde(default)]
    answer: Option<StaleAnswerSetting>,
}

#[derive(Clone, Copy, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
enum StaleAnswerSetting {
    OnFailure,
    AtOnce,
}

/// Reads a resolver's cache settings.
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
                "a stale answer's TTL is whole seconds from 1s to 5m, such as ttl: 30s",
            ));
        }
        u32::try_from(seconds.clamp(1, 300)).unwrap_or(30)
    });
    let keep = stale.keep.map_or(default.keep, |span| span.0);
    if keep > Duration::from_secs(7 * 86400) {
        problems.push(Problem::at(
            &format!("{path}.cache.stale.keep"),
            "more than 7 days is longer than an expired answer is useful: write a day or a few, such as keep: 1d, or 0 for none",
        ));
    }
    let answer = match stale.answer {
        Some(StaleAnswerSetting::AtOnce) => resolver::StaleAnswer::AtOnce,
        _ => resolver::StaleAnswer::OnFailure,
    };
    if keep.is_zero() && answer == resolver::StaleAnswer::AtOnce {
        problems.push(Problem::at(
            &format!("{path}.cache.stale.answer"),
            "with keep: 0, no stale answers are kept to give: leave answer out, or keep them a while, such as keep: 1d",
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
    /// Where the list is downloaded from: an `http://` or `https://` URL.
    url: String,
    /// How often the list is downloaded again, at least 1h. Default: 24h.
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
    /// The reverse lookup of an address that names here have: `first`, one name, the first in
    /// the configuration's order; or `all`, every one. Default: `first`.
    #[serde(default)]
    ptr: Ptr,
}

/// Which of the names an address has answer its reverse lookup.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Ptr {
    /// One name: the first in the configuration's order.
    #[default]
    First,
    /// Every name.
    All,
}

/// A port: digits only, no sign, and not 0.
fn port_of(text: &str) -> Option<u16> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
        .filter(|port| *port != 0)
}

/// A host and port as written, with the scheme's default port if none is given: `host`,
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

/// Whether a text can be a host name.
fn is_host_name(text: &str) -> bool {
    !text.is_empty()
        && text.parse::<Fqdn>().is_ok()
        && text.chars().any(|c| c.is_ascii_alphabetic())
}

fn entry(text: &str) -> Result<Entry, String> {
    let Some((scheme, rest)) = text.split_once("://") else {
        return Err(format!(
            "{text:?} has no scheme: write dns://, tls://, quic://, https:// or http://, such as dns://{text}"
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
                "{text:?} has the scheme {other}, which is unknown: write dns://, tls://, quic://, https://, http:// or esphome://"
            ));
        }
    };
    let wrong = || {
        format!(
            "{text:?} is not a place to listen: write a network, such as {0}://192.168.1.0/24, an address, such as {0}://192.168.1.2 or {0}://[fd00::2]:5353, a host name, or a port alone, such as {0}://{1}",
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
    // A network, with or without a port after it.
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

/// The clients of an `allow`: networks, addresses, and tasks from `tasks`, as written. An empty
/// one is an error rather than the default, as with `allow: ${ALLOWED}` and an empty variable.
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
        problems.push(Problem::at(path, "it is empty: write the clients, such as - 192.168.1.0/24, or leave allow out for the default"));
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
                        // Kept even if there is no such task, as the configuration won't run:
                        // the intended task doesn't get a second problem for it.
                        clients.tasks.push(task.to_string());
                        if !tasks.iter().any(|known| known == task) {
                            problems.push(Problem::at(
                                &format!("{at}.task"),
                                no_such("tasks", "task", task, tasks),
                            ));
                        }
                    }
                    (1, _) => problems.push(Problem::at(&format!("{at}.task"), "it names a task, whose addresses are admitted: write it as task: nas")),
                    _ => problems.push(Problem::at(&at, "a task is an entry of its own: write task: and its name, such as task: nas, and each other client as a separate entry")),
                }
                continue;
            }
            other => {
                problems.push(Problem::at(&at, format!("{other} is not a client: write a network such as 192.168.1.0/24, an address such as 192.168.1.9, or task: and a task's name, such as task: nas")));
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

/// The clients of a listener's servers: one list for all of them, or one per server, as in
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
                problems.push(Problem::at(path, "it is empty: write the clients, such as - 192.168.1.0/24, or leave allow out for the default"));
            }
            for (server, value) in map {
                let at = format!("{path}.{server}");
                let of = clients(Some(OneOrMany::of(value)), &at, tasks, problems);
                match server.as_str() {
                    "dns" => allow.dns = of,
                    "web" => allow.web = of,
                    "homeassistant" => allow.homeassistant = of,
                    _ => problems.push(Problem::at(&at, "it is not a server of a listener: write dns, web or homeassistant, each with its clients, or write allow as one list for all servers, such as - 192.168.1.0/24")),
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
                "it is empty: write where to listen, such as - dns://192.168.1.0/24",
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
                    "{text:?}: DNS over TLS takes a host, with or without a port, and no path: only https:// has a path"
                ));
            }
            (Transport::Tls, rest, 853)
        }
        Some(("https", rest)) => {
            let (host, path) = match rest.split_once('/') {
                Some((host, path)) if !path.is_empty() => (host, format!("/{path}")),
                _ => {
                    return Err(format!(
                        "{text:?}: DNS over HTTPS needs a path, such as https://dns.example.net/dns-query"
                    ));
                }
            };
            (Transport::Https(path), host, 443)
        }
        Some((other, _)) => {
            return Err(format!(
                "{text:?} has the scheme {other}, which is unknown: write plain DNS, such as 1.1.1.1 or dns.example.net; tls:// for DNS over TLS, such as tls://1.1.1.1; or https:// for DNS over HTTPS, such as https://dns.example.net/dns-query"
            ));
        }
    };
    if transport != Transport::Plain && text.contains(['?', '#', '@']) {
        return Err(format!(
            "{text:?}: an encrypted server is a host, with or without a port, plus a path for https://: no user, query or fragment"
        ));
    }
    let wrong = || match transport {
        Transport::Plain => format!(
            "{text:?} is not a server: write an address or a host name, with or without a port, such as 192.168.1.1, 1.1.1.1:53 or [2606:4700:4700::1111]"
        ),
        _ => format!(
            "{text:?}: the host must be an address or a host name, optionally with a port from 1 to 65535, such as tls://1.1.1.1, tls://[2606:4700:4700::1111]:853 or tls://dns.example.net"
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

/// The certificates under `certificates:`. Relative file paths are relative to the
/// configuration's folder.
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
            // Without files given, the obtained certificate is kept in the state folder.
            (None, None, Some(acme)) => Certificate {
                certificate: state_dir.join("tls").join(&name).join("fullchain.pem"),
                key: state_dir.join("tls").join(&name).join("privkey.pem"),
                acme: Some(acme),
            },
            (None, None, None) => {
                problems.push(Problem::at(&path, "it has no files: write certificate, the certificate file with its chain, and key, its private key file, such as certificate: fullchain.pem and key: privkey.pem; or acme, for ipv6ddns to obtain one"));
                continue;
            }
            _ => {
                problems.push(Problem::at(&path, "it has only one of certificate and key: write both files, or neither with acme"));
                continue;
            }
        };
        if let Some(acme) = &new.acme {
            if acme.names.is_empty() {
                problems.push(Problem::at(&format!("{path}.acme.names"), "it is empty: write the names the certificate is for, relative to the zone, such as - dns.lan"));
            }
            if !reqwest_url(&acme.directory) || !acme.directory.starts_with("https://") {
                problems.push(Problem::at(&format!("{path}.acme.directory"), format!("{:?} is not the https:// URL of an ACME directory: write it as https://acme-staging-v02.api.letsencrypt.org/directory, or leave it out for Let's Encrypt", acme.directory)));
            }
        }
        if new.acme.is_some() {
            let account = new
                .certificate
                .parent()
                .unwrap_or(std::path::Path::new("."))
                .join(ACME_ACCOUNT_KEY);
            if new.certificate == account || new.key == account {
                problems.push(Problem::at(&path, format!("{ACME_ACCOUNT_KEY} beside the certificate is the ACME account's key file: give the certificate and its key other names")));
                continue;
            }
        }
        let files = |one: &Certificate| [one.certificate.clone(), one.key.clone()];
        if let Some((other, _)) = certificates
            .iter()
            .find(|(_, other)| files(other).iter().any(|file| files(&new).contains(file)))
        {
            problems.push(Problem::at(&path, format!("it shares a file with certificates.{other}: two certificates can't share a file, so use one certificate in both listeners")));
            continue;
        }
        if new.certificate == new.key {
            problems.push(Problem::at(
                &path,
                "its certificate and key are the same file: write two separate files",
            ));
            continue;
        }
        certificates.insert(name, new);
    }
    certificates
}

/// A bare DNS name: no scheme, port, path or wildcard.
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
        // Any name works: its copy in state_dir is named after its URL.
        let path = format!("blocklists.{name}");
        let Some(section) = typed::<BlocklistSection>(value, &path, problems) else {
            continue;
        };
        let parsed = reqwest_url(&section.url);
        if !parsed {
            problems.push(Problem::at(&format!("{path}.url"), format!("{:?} is not an http:// or https:// URL: write it as https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt", section.url)));
        }
        let every = section
            .every
            .map_or(Duration::from_secs(86400), |span| span.0);
        if every < Duration::from_secs(3600) {
            problems.push(Problem::at(&format!("{path}.every"), "less than an hour is more often than list servers allow, and lists change daily: write an hour or more, such as every: 24h"));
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

/// Whether a text is a web URL with a host.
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
            problems.push(Problem::at(&format!("{path}.listeners"), "it is missing: write the listeners where the resolver answers, each one of listeners:, with entries such as dns://192.168.1.2"));
        }
        for (i, listener) in section.listeners.iter().enumerate() {
            if !listeners.contains_key(listener) {
                let all: Vec<&String> = listeners.keys().collect();
                problems.push(Problem::at(
                    &format!("{path}.listeners[{i}]"),
                    no_such("listeners", "listener", listener, &all),
                ));
            }
        }
        let mut servers = Vec::new();
        let texts = section.upstream.map(OneOrMany::texts).unwrap_or_default();
        if texts.is_empty() {
            problems.push(Problem::at(&format!("{path}.upstream"), "it is missing: write one or more servers to ask for names that aren't the resolver's own, such as - 192.168.1.1 or - 1.1.1.1:53. Without them it answers no other name"));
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
                None => problems.push(Problem::at(&format!("{path}.bootstrap[{i}]"), format!("{text:?} is not an address, with or without a port, such as 192.168.1.1, 1.1.1.1:53 or [2001:db8::1]:53: bootstrap servers are not looked up"))),
            }
        }
        let mut forward: Vec<Forward> = Vec::new();
        for (i, section) in section.forward.into_iter().enumerate() {
            let at = format!("{path}.forward[{i}]");
            let Some(domain) = plain_name(&section.domain) else {
                problems.push(Problem::at(&format!("{at}.domain"), format!("{:?} is not a domain: write the name alone, such as lan.example.com or 3.2.10.in-addr.arpa, with no scheme, port, path or wildcard", section.domain)));
                continue;
            };
            if let Some(before) = forward.iter().position(|other| other.domain == domain) {
                problems.push(Problem::at(&format!("{at}.domain"), format!("{} is already forwarded by {path}.forward[{before}]: write each domain once, with all of its servers in its upstream", section.domain)));
                continue;
            }
            let texts = section.upstream.map(OneOrMany::texts).unwrap_or_default();
            if texts.is_empty() {
                problems.push(Problem::at(&format!("{at}.upstream"), format!("it is missing: write one or more servers to ask for the names in {}, such as - 10.2.3.204. Otherwise leave the domain out: its names then go to the resolver's upstream", section.domain)));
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
                problems.push(Problem::at(&format!("{at}.lists"), "it is missing: write the blocklists whose names the resolver blocks, each one of blocklists:"));
            }
            for (i, list) in block.lists.iter().enumerate() {
                if !blocklists.contains_key(list) {
                    let all: Vec<&String> = blocklists.keys().collect();
                    problems.push(Problem::at(&format!("{at}.lists[{i}]"), no_such("blocklists", "blocklist", list, &all)));
                }
            }
            let mut never = Vec::new();
            for (i, text) in block.allow.iter().enumerate() {
                match plain_name(text) {
                    Some(name) => never.push(name),
                    None => problems.push(Problem::at(&format!("{at}.allow[{i}]"), format!("{text:?} is not a name: write one such as school.example.com, which also covers every name below it. Write non-ASCII names in punycode, such as xn--bcher-kva.example"))),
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
                    problems.push(Problem::at(&at, "a key's name is the DNS name its client signs with: use letters, digits, hyphens and dots, such as nas"));
                    continue;
                };
                // DNS names ignore case: NAS is the key nas.
                if let Some(other) = updates
                    .keys
                    .keys()
                    .find(|other| plain_name(other).as_ref() == Some(&name))
                {
                    problems.push(Problem::at(&at, format!("it is the key {other} already, since key names ignore case: write each key once")));
                    continue;
                }
                use base64::Engine;
                let secret = match base64::engine::general_purpose::STANDARD
                    .decode(key.secret.expose().trim())
                {
                    Ok(bytes) if bytes.len() >= 16 => bytes,
                    Ok(_) => {
                        problems.push(Problem::at(&format!("{at}.secret"), "it is shorter than 16 bytes, too short for a secret: write one made by tsig-keygen -a hmac-sha256"));
                        continue;
                    }
                    Err(_) => {
                        problems.push(Problem::at(&format!("{at}.secret"), "it is not base64: write the secret as tsig-keygen -a hmac-sha256 prints it, after secret"));
                        continue;
                    }
                };
                if key.permissions.is_empty() {
                    problems.push(Problem::at(&format!("{at}.permissions"), "it is empty, so the key may change nothing: write what it may change, such as - challenges:, - addresses: or - names:"));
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
        // An empty bootstrap, as `bootstrap: []`, looks up nothing.
        let has_bootstrap = given.as_ref().is_some_and(|given| !given.is_empty());
        match (by_name.first(), has_bootstrap) {
            (Some(server), false) => problems.push(Problem::at(
                &format!("{path}.upstream"),
                format!("{:?} is a host name, and there is no bootstrap to look it up: add bootstrap, the servers used only for that, such as bootstrap: 9.9.9.9. The system's resolver isn't used, since it may be this one", server.written),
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
    // A listener has at most one resolver.
    let mut of: BTreeMap<&str, &str> = BTreeMap::new();
    for (name, resolver) in &resolvers {
        for listener in &resolver.listeners {
            if let Some(other) = of.insert(listener, name)
                && other != name
            {
                problems.push(Problem::at(&format!("resolvers.{name}.listeners"), format!("the listener {listener} is already the resolver {other}'s: a listener has one resolver, so give this one its own listener")));
            }
        }
    }
    resolvers
}

/// A zone's DNS name, as the resolver crate's name type.
pub fn name_of(zone: &Fqdn) -> Name {
    Name::from_ascii(zone.with_dot()).unwrap_or_else(|_| Name::root())
}

/// The zones with provider `resolver`: each with its remaining settings, and whether it had a
/// `debounce` or a `retry`, which mean nothing there.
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
                problems.push(Problem::at(&format!("{path}.{key}"), "a resolver zone has none: changes apply at once, and nothing can fail. Leave it out"));
            }
        }
        if settings.remove("remove_orphans").is_some() {
            problems.push(Problem::at(&format!("{path}.remove_orphans"), "a resolver zone has none: its names are in memory, and a restart leaves none behind. Leave it out"));
        }
        if resolvers.is_empty() {
            problems.push(Problem::at(&path, "the provider resolver is a zone the resolvers answer, and there are none: add one under resolvers:, with its listeners and upstream"));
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
                    problems.push(Problem::at(&format!("{path}.resolvers"), format!("it is empty: write the resolvers that answer the zone, from {}, or leave it out for all of them", all.join(", "))));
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
                problems.push(Problem::at(&path, format!("it is the zone {} of the resolver {both}, like zones.{other_name}: write each resolver zone once", section.zone)));
                twice = true;
            }
        }
        // A resolver's own records must be for names outside its zones.
        for resolver_name in answering.iter().filter(|_| !twice) {
            let own = resolvers
                .get(resolver_name)
                .into_iter()
                .flat_map(|resolver| resolver.records.keys());
            if let Some(inside) = own.into_iter().find(|record| origin.zone_of(record)) {
                problems.push(Problem::at(
                    &format!("resolvers.{resolver_name}.records"),
                    format!(
                        "{inside} is in the zone {}, zones.{name}: write it in that zone's records",
                        section.zone
                    ),
                ));
            }
        }
        zones.insert(
            name,
            LocalZone {
                zone: section.zone,
                ttl,
                resolvers: answering,
                records,
                ptr: section.ptr,
            },
        );
    }
    zones
}

/// CNAME loops among the records one resolver answers: its own and its zones'.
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
        // The CNAME a name is answered with: its own, or that of a wildcard above it when the name
        // has no records, as the resolver does.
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
                    // Reported once, at the loop's first name in sort order.
                    if path.iter().min() == Some(start) {
                        let told: Vec<String> = path.iter().map(ToString::to_string).collect();
                        problems.push(Problem::at(
                            &format!("resolvers.{name}"),
                            format!(
                                "the CNAMEs {} are a loop: a name in a loop has no answer",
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

/// Checks keys' permissions against the zones and sources. `zones` are the provider zones,
/// each with whether it writes TXT records, and `pushes` the push sources, each with whether
/// it has a password.
pub(crate) fn permissions(
    resolvers: &IndexMap<String, Resolver>,
    zones: &IndexMap<String, (Option<Fqdn>, bool)>,
    pushes: &IndexMap<String, bool>,
    certificates: &IndexMap<String, Certificate>,
    problems: &mut Vec<Problem>,
) {
    // Each name a key may change, with where it is granted: only one key may change a name.
    let mut taken: BTreeMap<String, String> = BTreeMap::new();
    let mut fed: Vec<&str> = Vec::new();
    // ipv6ddns's own certificates' challenges first: no key may change those.
    for (name, certificate) in certificates {
        let Some(acme) = &certificate.acme else {
            continue;
        };
        let at = format!("certificates.{name}.acme");
        match zones.get(&acme.zone) {
            None => {
                let all: Vec<&str> = zones.keys().map(String::as_str).collect();
                problems.push(Problem::at(&format!("{at}.zone"), format!("there is no provider zone {}: the zones are {}", acme.zone, all.join(", "))));
            }
            Some((_, false)) => problems.push(Problem::at(&format!("{at}.zone"), format!("the provider of the zone {} writes no TXT records, which a challenge needs: use a zone whose provider does", acme.zone))),
            Some((origin, true)) => {
                for (j, spelled) in acme.names.iter().enumerate() {
                    match origin.as_ref().map(|origin| crate::names::of_certificate(spelled, origin).map(|full| (full.is_within(origin), full))) {
                        Some(Err(message)) => problems.push(Problem::at(&format!("{at}.names[{j}]"), message)),
                        // A name of another domain: its challenge is written at the alias.
                        Some(Ok((false, full))) => {
                            if acme.alias.is_none() {
                                problems.push(Problem::at(&format!("{at}.names[{j}]"), format!("{full} is not in the zone {}: write alias, a name in the zone such as acme-challenge, and make _acme-challenge.{} a CNAME to it at that domain's DNS", acme.zone, full.as_str().trim_start_matches("*."))));
                            }
                        }
                        Some(Ok((true, full))) => {
                            // A wildcard's challenge is the one of the name it is under.
                            let of = full.as_str().trim_start_matches("*.").to_ascii_lowercase();
                            taken.insert(format!("_acme-challenge.{of}"), at.clone());
                        }
                        None => {}
                    }
                }
                if let Some(alias) = &acme.alias {
                    match origin.as_ref().map(|origin| crate::names::in_zone(alias, origin)) {
                        Some(Err(message)) => problems.push(Problem::at(&format!("{at}.alias"), message)),
                        Some(Ok(full)) => {
                            taken.insert(full.as_str().to_ascii_lowercase(), at.clone());
                        }
                        None => {}
                    }
                }
            }
        }
    }
    // The names a key keeps in a zone, by key name: they live in one file per key and zone,
    // which two resolvers would each overwrite with their own names.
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
                                problems.push(Problem::at(&format!("{at}.zone"), format!("there is no provider zone {zone}: the zones are {}", all.join(", "))));
                            }
                            Some((_, false)) => problems.push(Problem::at(&format!("{at}.zone"), format!("the provider of the zone {zone} writes no TXT records, which a challenge needs: use a zone whose provider does"))),
                            Some((origin, true)) => {
                                for (j, name) in of.iter().enumerate() {
                                    match origin.as_ref().map(|origin| crate::names::in_zone(name, origin)) {
                                        Some(Err(message)) => problems.push(Problem::at(&format!("{at}.names[{j}]"), message)),
                                        Some(Ok(full)) => names.push(format!("_acme-challenge.{}", full.as_str().trim_start_matches("*.").to_ascii_lowercase())),
                                        // Its domain comes from the provider: checked then.
                                        None => names.push(format!("_acme-challenge.{name} of zones.{zone}")),
                                    }
                                }
                            }
                        }
                        if of.is_empty() {
                            problems.push(Problem::at(&format!("{at}.names"), "it is empty: write the names a certificate may be requested for, relative to the zone, such as - nas.lan"));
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
                            Some(other) if other != resolver_name => problems.push(Problem::at(&format!("{at}.names.zone"), format!("the key {key_name} of the resolver {other} already keeps the names of {zone}: give this key another name"))),
                            _ => {
                                kept.insert((key_name.clone(), of), resolver_name.clone());
                            }
                        }
                    }
                }
                for name in names {
                    let lower = name.to_ascii_lowercase();
                    match taken.get(&lower) {
                        Some(other) if *other != at => problems.push(Problem::at(&at, format!("{name} is already changed by {other}: only one key may change a name"))),
                        _ => {
                            taken.insert(lower, at.clone());
                        }
                    }
                }
            }
        }
    }
    // A push source accepts updates with its password or through a key: one with neither
    // accepts none.
    for (name, has_password) in pushes {
        if !has_password && !fed.contains(&name.as_str()) {
            problems.push(Problem::at(&format!("sources.{name}.password"), "it is missing, and no key has an addresses permission for the source: write the password its router sends, or add such a permission"));
        }
    }
}

/// Cross-checks between the listeners and servers that no part can check alone.
pub(crate) fn check(
    listeners: &IndexMap<String, Listener>,
    // The listeners each server names, as written, even for a server with invalid settings.
    resolvers: &[String],
    web: &[String],
    device: &[String],
    certificates: &IndexMap<String, Certificate>,
    // The certificates written, including those with invalid settings.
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
            problems.push(Problem::at(&format!("listeners.{name}.listen"), "Home Assistant's device uses the listener, but it has no esphome:// entry: add one, such as - esphome://192.168.1.0/24"));
        }
        for (i, entry) in listener.listen.iter().enumerate() {
            let at = format!("listeners.{name}.listen[{i}]");
            match entry.scheme {
                Scheme::Dns | Scheme::Tls | Scheme::Quic if !of_resolver => problems.push(Problem::at(&at, format!("{} is DNS, which only a resolver serves, and none uses {name}: name it in a resolver's listeners, or leave the entry out", entry.written))),
                Scheme::Esphome if !of_device => problems.push(Problem::at(&at, format!("{} is for Home Assistant's device, which doesn't use {name}: name it in homeassistant.listeners, or leave the entry out", entry.written))),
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
            problems.push(Problem::at(&format!("listeners.{name}.listen"), "a resolver uses the listener, but it has no dns:// entry: add one, such as - dns://192.168.1.2"));
        }
        if of_web
            && !listener.listen.iter().any(|entry| entry.scheme.of_web())
            && !listener.listen.is_empty()
        {
            problems.push(Problem::at(&format!("listeners.{name}.listen"), "the web server uses the listener, but it has no http:// or https:// entry: add one, such as - http://8053"));
        }
        let encrypted = listener.listen.iter().any(|entry| entry.scheme.encrypted());
        match (&listener.tls, encrypted) {
            (None, true) => problems.push(Problem::at(&format!("listeners.{name}.tls"), "it is missing: an entry of listen is encrypted (tls://, quic:// or https://), and its clients must be shown a certificate: write the name of one of certificates:, such as tls: home")),
            (Some(_), false) => problems.push(Problem::at(&format!("listeners.{name}.tls"), "it is for encrypted entries of listen, and there are none: add one, such as - https://192.168.1.2, or leave tls out")),
            (Some(certificate), true) if !written.contains(certificate) => {
                problems.push(Problem::at(&format!("listeners.{name}.tls"), no_such("certificates", "certificate", certificate, written)));
            }
            _ => {}
        }
        if listener.server_name.is_some() && !encrypted {
            problems.push(Problem::at(&format!("listeners.{name}.server_name"), "it is the name clients of encrypted entries ask for, and there are none: leave it out"));
        }
        if let Some(announce) = &listener.announce {
            let at = format!("listeners.{name}.announce");
            let encrypted: Vec<&Entry> = listener
                .listen
                .iter()
                .filter(|entry| entry.scheme.encrypted())
                .collect();
            if !of_resolver {
                problems.push(Problem::at(&at, "it announces a resolver's encrypted DNS, and no resolver uses the listener: name it in a resolver's listeners, or leave announce out"));
            } else if encrypted.is_empty() {
                problems.push(Problem::at(&at, "it announces the encrypted entries, and the listener has none: add one, such as - tls://192.168.1.2"));
            } else if (announce.addresses.is_empty() || announce.interfaces.is_empty())
                && encrypted.iter().all(|entry| {
                    matches!(&entry.at, At::Address(IpAddr::V4(_)))
                        || matches!(&entry.at, At::Network(prefix) if prefix.address().is_ipv4())
                })
            {
                // Without an IPv6 address to listen on, there is no interface to announce it on.
                problems.push(Problem::at(&at, "its encrypted entries are IPv4 only, and router advertisements carry IPv6 addresses: write the IPv6 addresses clients use under addresses, and the interfaces to announce them on under interfaces"));
            }
            if !cfg!(any(target_os = "linux", target_vendor = "apple")) {
                problems.push(Problem::at(&at, "this system's discovery sends no router advertisements: they are sent on Linux and macOS"));
            }
        }
    }
    // A certificate no server shows means a name is mistyped somewhere.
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
    // The names that tell apart listeners on one address and port must each be unique.
    for (i, (name, listener)) in listeners.iter().enumerate() {
        let Some(server_name) = &listener.server_name else {
            continue;
        };
        if let Some((other, _)) = listeners
            .iter()
            .take(i)
            .find(|(_, other)| other.server_name.as_ref() == Some(server_name))
        {
            problems.push(Problem::at(&format!("listeners.{name}.server_name"), format!("{server_name} is already the listener {other}'s: each listener needs its own name")));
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
                .contains("has no scheme: write dns://, tls://, quic://, https:// or http://, such as dns://192.168.1.2")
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
                told(wrong)
                    .unwrap_err()
                    .contains("is not a place to listen"),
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
                .contains("has the scheme quic, which is unknown")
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
        // In capitals and with a trailing dot, it is still a host name.
        assert_eq!(
            told("DNS.Example.NET.").unwrap(),
            "Name(\"DNS.Example.NET.\") 53 Plain"
        );
        assert!(told("1.2.3").unwrap_err().contains("is not a server"));
    }
}
