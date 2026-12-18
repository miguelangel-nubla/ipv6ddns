//! Which hosts' addresses a task takes.
//!
//! A task has a list of filters, and takes an address that any of them matches. A filter
//! matches an address when all of its rules hold.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

use discovery::{Address, Announced, Host, Listing, Mac, NameSource, Origin, Protocol, Way};
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use values::Prefix;

/// One filter of a task.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    /// The host's MAC is one of these: a MAC, or a MAC and a mask such as
    /// `00:11:22:00:00:00/ff:ff:ff:00:00:00` for every MAC of one maker.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<MacPattern>")]
    pub mac: Vec<MacPattern>,
    /// The host's MAC is of every kind listed, and of none written with `!`.
    #[serde(default)]
    pub mac_type: Vec<MacTypeRule>,
    /// Whether the address belongs to the machine ipv6ddns runs on: `true` takes only those,
    /// `false` everything else.
    #[serde(default, rename = "self")]
    pub own: Option<bool>,
    /// One of the host's names matches this pattern, or one of these, in any case: `*` matches
    /// any characters and `?` one, such as `esp-*`. A name as DNS has it, such as `esp-1a2b3c`.
    /// Written as `pattern` with `sources`, only names from those sources count.
    #[serde(default)]
    #[schemars(schema_with = "crate::schema::hostname_filter")]
    pub hostname: HostnameFilter,
    /// Rules about the address itself.
    #[serde(default)]
    pub address: AddressFilter,
    /// The host announces a DNS-SD service of one of these types over mDNS: a type such as
    /// `_esphomelib._tcp`, a list of types, or `type` with an `instance` pattern the service's
    /// instance name must match and the `port` it must be on.
    #[serde(default)]
    pub service: Option<ServiceFilter>,
}

/// The networks a filter takes an address by: it is in every one that is written.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PrefixFilter {
    pub address: Option<Prefix>,
    pub source: Option<String>,
    pub plugin: Vec<String>,
}

/// A filter of networks written out.
#[derive(Clone, Debug, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PrefixWritten {
    /// It is in this network, as `2001:db8::/32`.
    #[serde(default)]
    pub address: Option<Prefix>,
    /// It is in the IPv6 prefix that the router of this push source sent last. No address is,
    /// until the router sends one, and no IPv4 address.
    #[serde(default)]
    pub source: Option<String>,
    /// It is in an IPv6 network that the router of one of these plugins advertises: one whose
    /// advertisement is heard from the router, or that the plugin reads of it. No IPv4 address
    /// is.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<String>")]
    pub plugin: Vec<String>,
}

impl<'de> Deserialize<'de> for PrefixFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let filter = match value {
            serde_json::Value::Object(_) => {
                let written = PrefixWritten::deserialize(value).map_err(de::Error::custom)?;
                Self {
                    address: written.address,
                    source: written.source,
                    plugin: written.plugin,
                }
            }
            one => Self {
                address: Some(Prefix::deserialize(one).map_err(de::Error::custom)?),
                ..Self::default()
            },
        };
        if filter == Self::default() {
            return Err(de::Error::custom(
                "a prefix is empty: write a network, such as 2001:db8::/32, or address, source or plugin",
            ));
        }
        Ok(filter)
    }
}

/// The services a filter selects hosts by: one of its types, and, if it has a pattern, an
/// instance name that matches it.
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceFilter {
    pub types: Vec<ServiceType>,
    pub instance: Option<Pattern>,
    /// The ports it is on, one of which the service's must be; empty for any port.
    pub ports: Vec<u16>,
    /// TXT keys, in lower case, each with a pattern its value must match.
    pub txt: BTreeMap<String, Pattern>,
}

/// A filter of services written out, with its instance.
#[derive(Clone, Debug, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceWritten {
    /// The service is of one of these types, such as `_googlecast._tcp`.
    #[serde(rename = "type", deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<ServiceType>")]
    pub types: Vec<ServiceType>,
    /// Its instance name matches this, in any case: `*` matches any characters and `?` one,
    /// such as `Living*`.
    #[serde(default)]
    pub instance: Option<Pattern>,
    /// It is on this port, or one of these, such as `4070`.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<u16>")]
    pub port: Vec<u16>,
    /// Keys of its TXT record, each with a pattern its value must match, in any case, such as
    /// `md: Google Nest*`. A key without a value has the empty value, which `*` matches.
    #[serde(default)]
    pub txt: BTreeMap<String, Pattern>,
}

impl<'de> Deserialize<'de> for ServiceFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        let filter = match value {
            serde_json::Value::Object(_) => {
                let written = ServiceWritten::deserialize(value).map_err(de::Error::custom)?;
                Self {
                    types: written.types,
                    instance: written.instance,
                    ports: written.port,
                    txt: txt_keys(written.txt).map_err(de::Error::custom)?,
                }
            }
            one => Self {
                types: one_or_many(one).map_err(de::Error::custom)?,
                instance: None,
                ports: Vec::new(),
                txt: BTreeMap::new(),
            },
        };
        if filter.types.is_empty() {
            return Err(de::Error::custom(
                "a service filter has no type: write at least one, such as _esphomelib._tcp",
            ));
        }
        Ok(filter)
    }
}

/// The TXT keys of a service filter, in lower case: an error for one that no TXT record has, or
/// that is written twice in different case, where one pattern would silently take the other's place.
fn txt_keys(written: BTreeMap<String, Pattern>) -> Result<BTreeMap<String, Pattern>, String> {
    let mut keys: BTreeMap<String, (String, Pattern)> = BTreeMap::new();
    for (key, pattern) in written {
        if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic() && b != b'=') {
            return Err(format!(
                "{key:?} is not a TXT key: write one of the service's TXT keys, such as md, without spaces or ="
            ));
        }
        let lower = key.to_ascii_lowercase();
        if let Some((other, _)) = keys.get(&lower) {
            return Err(format!(
                "the TXT key {lower} is written twice, as {other} and {key}: a key is the same in any case, so write it once"
            ));
        }
        keys.insert(lower, (key, pattern));
    }
    Ok(keys
        .into_iter()
        .map(|(key, (_, pattern))| (key, pattern))
        .collect())
}

impl ServiceFilter {
    fn matches(&self, host: &Host) -> bool {
        host.services
            .iter()
            .any(|offered| self.takes(&offered.service))
    }

    /// Whether a service is one of those it selects: of one of its types, on one of its ports,
    /// with an instance name and TXT values its patterns match.
    pub fn takes(&self, service: &Announced) -> bool {
        self.types.iter().any(|kind| kind.0 == service.kind)
            && (self.ports.is_empty() || self.ports.contains(&service.port))
            && self
                .instance
                .as_ref()
                .is_none_or(|pattern| pattern.matches(&service.instance))
            && self.txt.iter().all(|(key, pattern)| {
                service
                    .txt
                    .iter()
                    .find(|(has, _)| has == key)
                    .is_some_and(|(_, value)| pattern.matches(value.as_deref().unwrap_or_default()))
            })
    }
}

/// A DNS-SD service type, such as `_esphomelib._tcp`, in lower case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServiceType(pub String);

impl<'de> Deserialize<'de> for ServiceType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let kind = text.to_ascii_lowercase();
        let kind = kind.trim_end_matches('.').trim_end_matches(".local");
        let good = kind.split_once('.').is_some_and(|(service, protocol)| {
            let name = service.strip_prefix('_').unwrap_or_default();
            (1..=15).contains(&name.len())
                && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && matches!(protocol, "_tcp" | "_udp")
        });
        if !good {
            return Err(de::Error::custom(format!(
                "{text:?} is not a service type: write it as DNS-SD does: an underscore, a name of up to 15 letters, digits or hyphens, then ._tcp or ._udp, such as _esphomelib._tcp or _googlecast._tcp"
            )));
        }
        Ok(Self(kind.to_string()))
    }
}

/// The `hostname` rule: the patterns one of the host's names must match, and the sources that name
/// must come from, if they are limited.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct HostnameFilter {
    pub patterns: Vec<Pattern>,
    /// None for any source.
    pub sources: Option<Vec<NameSource>>,
}

impl HostnameFilter {
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    /// Whether one of the host's names, from one of the sources, matches one of the patterns.
    pub fn matches(&self, host: &Host) -> bool {
        host.names.values().any(|name| {
            self.sources.as_ref().is_none_or(|sources| {
                name.said
                    .iter()
                    .any(|said| sources.contains(&said.origin.source()))
            }) && self
                .patterns
                .iter()
                .any(|pattern| pattern.matches(name.name.as_str()))
        })
    }
}

impl<'de> Deserialize<'de> for HostnameFilter {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Written {
            #[serde(deserialize_with = "one_or_many")]
            pattern: Vec<Pattern>,
            sources: Vec<String>,
        }
        let value = serde_json::Value::deserialize(deserializer)?;
        if !value.is_object() {
            return Ok(Self {
                patterns: one_or_many(value).map_err(de::Error::custom)?,
                sources: None,
            });
        }
        let written = Written::deserialize(value).map_err(de::Error::custom)?;
        // With no pattern it would be no rule, and its sources would limit nothing.
        if written.pattern.is_empty() {
            return Err(de::Error::custom(
                "pattern is empty: write a pattern the name must match, such as esp-*, or * for any name of these sources",
            ));
        }
        Ok(Self {
            patterns: written.pattern,
            sources: Some(name_sources(&written.sources).map_err(de::Error::custom)?),
        })
    }
}

/// The sources a list names, each once: an error that says what to write otherwise.
pub fn name_sources(written: &[String]) -> Result<Vec<NameSource>, String> {
    let known = || {
        NameSource::ALL
            .iter()
            .map(|source| source.name())
            .collect::<Vec<_>>()
            .join(", ")
    };
    if written.is_empty() {
        return Err(format!(
            "sources is empty: write the sources a name may come from, such as [mdns_reverse, lease, dhcp]. They are {}",
            known()
        ));
    }
    let mut sources = Vec::new();
    for text in written {
        let Some(source) = NameSource::parse(text) else {
            return Err(format!(
                "{text:?} is not a source of names: write one of {}",
                known()
            ));
        };
        if sources.contains(&source) {
            return Err(format!(
                "{text} is in sources twice: write each source once"
            ));
        }
        sources.push(source);
    }
    Ok(sources)
}

/// A pattern for a name or a text, such as a service's instance name: `*` matches any characters
/// and `?` one, in any case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern(Vec<char>);

impl Pattern {
    pub fn matches(&self, name: &str) -> bool {
        let name: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
        // Glob matching that backtracks to the last star only. Each step advances in the name or
        // moves that star's start forward, so the cost is at most the name's length times the
        // pattern's (63 characters at most), however many stars there are.
        let pattern = &self.0;
        let (mut p, mut n) = (0, 0);
        let mut star: Option<(usize, usize)> = None;
        while n < name.len() {
            match pattern.get(p) {
                Some('*') => {
                    star = Some((p, n));
                    p += 1;
                }
                Some(&c) if c == '?' || c == name[n] => {
                    p += 1;
                    n += 1;
                }
                _ => match star {
                    Some((at, from)) => {
                        p = at + 1;
                        n = from + 1;
                        star = Some((at, from + 1));
                    }
                    None => return false,
                },
            }
        }
        pattern[p..].iter().all(|c| *c == '*')
    }
}

impl<'de> Deserialize<'de> for Pattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() || text.chars().count() > 63 {
            return Err(de::Error::custom(format!(
                "{text:?} is not a pattern: write 1 to 63 characters, with * for any characters and ? for one, such as \"Living*\""
            )));
        }
        Ok(Self(text.chars().flat_map(char::to_lowercase).collect()))
    }
}

/// Rules about the address.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddressFilter {
    /// The address family: 4, 6, or both. Default: both.
    #[serde(default)]
    pub family: Vec<Family>,
    /// The address is of every kind listed, and of none written with `!`.
    #[serde(default, rename = "type")]
    pub kinds: Vec<KindRule>,
    /// The address is in this network: written out, such as `2001:db8::/32`, or `address`, `source`
    /// and `plugin` for the network a router has now.
    #[serde(default)]
    pub prefix: Option<PrefixFilter>,
    /// The address matches every one of these where the mask has a 1 bit:
    /// `::1/::ffff:ffff:ffff:ffff` matches addresses ending in `::1` in any network. To match any
    /// of several masks, write a filter for each.
    #[serde(default)]
    pub mask: Vec<MaskedAddress>,
    /// The address was seen in every one of these ways. To match any of several, write a filter for
    /// each.
    #[serde(default)]
    pub seen: Vec<SeenBy>,
    /// The address was seen in none of these ways.
    #[serde(default)]
    pub not_seen: Vec<SeenBy>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl<'de> Deserialize<'de> for Family {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct FamilyVisitor;
        impl Visitor<'_> for FamilyVisitor {
            type Value = Family;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("4 or 6")
            }
            fn visit_u64<E: de::Error>(self, n: u64) -> Result<Family, E> {
                match n {
                    4 => Ok(Family::V4),
                    6 => Ok(Family::V6),
                    _ => Err(E::custom(format!(
                        "{n} is not an address family: write 4 or 6"
                    ))),
                }
            }
            fn visit_i64<E: de::Error>(self, n: i64) -> Result<Family, E> {
                self.visit_u64(u64::try_from(n).unwrap_or(0))
            }
            fn visit_f64<E: de::Error>(self, n: f64) -> Result<Family, E> {
                self.visit_u64(if n.fract() == 0.0 && n >= 0.0 {
                    n as u64
                } else {
                    0
                })
            }
            fn visit_str<E: de::Error>(self, text: &str) -> Result<Family, E> {
                match text.trim_start_matches("ipv").trim_start_matches("IPv") {
                    "4" => Ok(Family::V4),
                    "6" => Ok(Family::V6),
                    _ => Err(E::custom(format!(
                        "{text:?} is not an address family: write 4 or 6"
                    ))),
                }
            }
        }
        deserializer.deserialize_any(FamilyVisitor)
    }
}

/// A kind of MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MacType {
    /// Assigned by the hardware's maker.
    Global,
    /// Assigned by software, such as a random MAC or a virtual machine's.
    Local,
    /// A single interface's.
    Unicast,
    /// A group's: no host has one, but a table can list one.
    Multicast,
}

pub(crate) const MAC_TYPES: &[(&str, MacType)] = &[
    ("global", MacType::Global),
    ("local", MacType::Local),
    ("unicast", MacType::Unicast),
    ("multicast", MacType::Multicast),
];

impl MacType {
    pub fn of(self, mac: Mac) -> bool {
        match self {
            Self::Global => !mac.is_local(),
            Self::Local => mac.is_local(),
            Self::Unicast => !mac.is_multicast(),
            Self::Multicast => mac.is_multicast(),
        }
    }
}

/// A kind the MAC must be, or must not be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacTypeRule {
    pub kind: MacType,
    pub not: bool,
}

impl<'de> Deserialize<'de> for MacTypeRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let (not, name) = match text.strip_prefix('!') {
            Some(name) => (true, name),
            None => (false, text.as_str()),
        };
        match MAC_TYPES.iter().find(|(known, _)| *known == name) {
            Some((_, kind)) => Ok(Self { kind: *kind, not }),
            None => {
                let known: Vec<&str> = MAC_TYPES.iter().map(|(name, _)| *name).collect();
                Err(de::Error::custom(format!(
                    "{text:?} is not a MAC kind: write one of {}, with ! before it for every kind but that one",
                    known.join(", ")
                )))
            }
        }
    }
}

/// A kind of address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Reachable from the whole internet: neither private nor link-local.
    Global,
    /// An IPv4 address in a private network (RFC 1918): 10/8, 172.16/12 or 192.168/16. For
    /// IPv6, see `ula`.
    Private,
    /// A unique local IPv6 address: fc00::/7.
    Ula,
    /// An IPv4 address shared by a provider among its customers (CGNAT): 100.64/10.
    Cgnat,
    /// Usable only on its own link: fe80::/10, or 169.254/16.
    LinkLocal,
    /// An IPv6 address whose last half is made from the host's MAC.
    Eui64,
    /// An IPv6 address whose last half is not made from the host's MAC.
    Random,
    /// A temporary (privacy) address of the machine ipv6ddns runs on, which the system rotates.
    Temporary,
    /// An IPv6 address in a network its router advertises as no longer preferred.
    Deprecated,
}

pub(crate) const KINDS: &[(&str, Kind)] = &[
    ("global", Kind::Global),
    ("private", Kind::Private),
    ("ula", Kind::Ula),
    ("cgnat", Kind::Cgnat),
    ("link_local", Kind::LinkLocal),
    ("eui64", Kind::Eui64),
    ("random", Kind::Random),
    ("temporary", Kind::Temporary),
    ("deprecated", Kind::Deprecated),
];

/// A kind the address must be, or must not be.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KindRule {
    pub kind: Kind,
    pub not: bool,
}

impl<'de> Deserialize<'de> for KindRule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let (not, name) = match text.strip_prefix('!') {
            Some(name) => (true, name),
            None => (false, text.as_str()),
        };
        match KINDS.iter().find(|(known, _)| *known == name) {
            Some((_, kind)) => Ok(Self { kind: *kind, not }),
            None => {
                let known: Vec<&str> = KINDS.iter().map(|(name, _)| *name).collect();
                Err(de::Error::custom(format!(
                    "{text:?} is not an address kind: write one of {}, with ! before it for every kind but that one",
                    known.join(", ")
                )))
            }
        }
    }
}

/// A MAC, or with a mask, every MAC that matches it in the bits the mask sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MacPattern {
    value: [u8; 6],
    mask: [u8; 6],
}

impl MacPattern {
    pub fn matches(&self, mac: Mac) -> bool {
        mac.bytes()
            .iter()
            .zip(self.value)
            .zip(self.mask)
            .all(|((byte, value), mask)| byte & mask == value & mask)
    }

    /// The single MAC of a pattern without a mask.
    pub fn exact(&self) -> Option<Mac> {
        (self.mask == [0xff; 6]).then(|| Mac::new(self.value))
    }
}

impl<'de> Deserialize<'de> for MacPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let wrong = |what: &str| {
            de::Error::custom(format!(
                "{what:?} is not a MAC address: write six pairs of hexadecimal digits, such as 00:11:22:33:44:55, or a MAC and a mask, such as 00:11:22:00:00:00/ff:ff:ff:00:00:00"
            ))
        };
        let (value, mask) = match text.split_once('/') {
            Some((value, mask)) => (value, Some(mask)),
            None => (text.as_str(), None),
        };
        let value: Mac = value.parse().map_err(|_| wrong(value))?;
        let mask = match mask {
            Some(mask) => mask.parse::<Mac>().map_err(|_| wrong(mask))?.bytes(),
            None => [0xff; 6],
        };
        Ok(Self {
            value: value.bytes(),
            mask,
        })
    }
}

/// The addresses that match a value in the bits a mask sets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaskedAddress {
    value: IpAddr,
    mask: IpAddr,
}

impl MaskedAddress {
    // An IPv4-mapped IPv6 address never arrives here as IPv6: every reporter converts it to IPv4
    // first (`to_canonical`), so it is compared with an IPv4 mask.
    pub fn matches(&self, address: IpAddr) -> bool {
        match (address, self.value, self.mask) {
            (IpAddr::V6(a), IpAddr::V6(value), IpAddr::V6(mask)) => {
                a.to_bits() & mask.to_bits() == value.to_bits() & mask.to_bits()
            }
            (IpAddr::V4(a), IpAddr::V4(value), IpAddr::V4(mask)) => {
                a.to_bits() & mask.to_bits() == value.to_bits() & mask.to_bits()
            }
            _ => false,
        }
    }
}

impl<'de> Deserialize<'de> for MaskedAddress {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let wrong = || {
            de::Error::custom(format!(
                "{text:?} is not an address and a mask: write both, in the same family, such as ::1/::ffff:ffff:ffff:ffff"
            ))
        };
        let (value, mask) = text.split_once('/').ok_or_else(wrong)?;
        let (value, mask): (IpAddr, IpAddr) = (
            value.parse().map_err(|_| wrong())?,
            mask.parse().map_err(|_| wrong())?,
        );
        if value.is_ipv4() != mask.is_ipv4() {
            return Err(wrong());
        }
        Ok(Self { value, mask })
    }
}

/// A way the address was seen: by a discovery protocol, or reported from a table.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SeenBy {
    /// Seen by this protocol, such as `ndp`.
    #[serde(default)]
    pub protocol: Option<ProtocolName>,
    /// Seen this way: `announced`, `answered` or `heard`.
    #[serde(default)]
    pub way: Option<WayName>,
    /// Seen on one of these interfaces.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<String>")]
    pub on: Vec<String>,
    /// Reported from a table rather than seen by a protocol.
    #[serde(default)]
    pub reported: Option<Reported>,
}

/// The table the address was reported from: a plugin's router, or this machine's kernel.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Reported {
    /// Reported by one of these: a plugin's name, a plugin type such as `mikrotik` (every plugin of
    /// that type), or `kernel`.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<String>")]
    pub by: Vec<String>,
    /// From one of these tables: `neighbors`, `leases`, or `addresses` (the router's own).
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<TableName>")]
    pub from: Vec<TableName>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolName {
    Ndp,
    Ping,
    Arp,
    Mdns,
    Llmnr,
    Netbios,
    Dhcp,
    Lldp,
    Ssdp,
    Wsd,
    Dns,
}

impl ProtocolName {
    fn is(self, protocol: Protocol) -> bool {
        let own = match self {
            Self::Ndp => Protocol::Ndp,
            Self::Ping => Protocol::Ping,
            Self::Arp => Protocol::Arp,
            Self::Mdns => Protocol::Mdns,
            Self::Llmnr => Protocol::Llmnr,
            Self::Netbios => Protocol::Netbios,
            Self::Dhcp => Protocol::Dhcp,
            Self::Lldp => Protocol::Lldp,
            Self::Ssdp => Protocol::Ssdp,
            Self::Wsd => Protocol::Wsd,
            Self::Dns => Protocol::Dns,
        };
        own == protocol
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum WayName {
    Announced,
    Answered,
    Heard,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TableName {
    Neighbors,
    Leases,
    /// The router's own addresses, of a plugin with `own_addresses`.
    Addresses,
}

impl SeenBy {
    fn matches(&self, origin: &Origin) -> bool {
        let on = |on: Option<&discovery::Interface>| {
            self.on.is_empty() || on.is_some_and(|on| self.on.iter().any(|name| name == on.name()))
        };
        match origin {
            Origin::Protocol {
                protocol,
                way,
                on: interface,
            } => {
                self.reported.is_none()
                    && self.protocol.is_none_or(|p| p.is(*protocol))
                    && self.way.is_none_or(|w| {
                        matches!(
                            (w, way),
                            (WayName::Announced, Way::Announced)
                                | (WayName::Answered, Way::Answered)
                                | (WayName::Heard, Way::Heard)
                        )
                    })
                    && on(Some(interface))
            }
            Origin::Reported {
                by,
                from,
                on: interface,
            } => {
                let Some(reported) = &self.reported else {
                    return false;
                };
                self.protocol.is_none()
                    && self.way.is_none()
                    && (reported.by.is_empty()
                        || reported
                            .by
                            .iter()
                            .any(|word| **word == *by.name || **word == *by.kind))
                    && (reported.from.is_empty()
                        || reported.from.iter().any(|table| {
                            matches!(
                                (table, from),
                                (TableName::Neighbors, Listing::Neighbors)
                                    | (TableName::Leases, Listing::Leases)
                                    | (TableName::Addresses, Listing::Addresses)
                            )
                        }))
                    && on(interface.as_ref())
            }
            // Being this machine's own address is `self`, not a way of being seen.
            Origin::Own { .. } => false,
        }
    }
}

impl Filter {
    /// Whether the filter takes this host's address: when it has no reason to leave it.
    pub fn matches(&self, host: &Host, address: &Address) -> bool {
        self.refusal(host, address).is_none()
    }

    /// Why the filter leaves this host's address: the first rule that fails, in test order.
    /// `None` when it takes the address. [`Filter::matches`] uses this, so the reason given is
    /// always the one the filter acted on.
    pub fn refusal(&self, host: &Host, address: &Address) -> Option<Refusal> {
        let mac = host.mac;
        if !(self.mac.is_empty() || self.mac.iter().any(|pattern| pattern.matches(mac))) {
            return Some(Refusal::Mac);
        }
        if let Some(rule) = self
            .mac_type
            .iter()
            .find(|rule| rule.kind.of(mac) == rule.not)
        {
            return Some(Refusal::MacType(*rule));
        }
        if let Some(own) = self.own.filter(|own| *own != address.own) {
            return Some(Refusal::Own(own));
        }
        if !(self.hostname.is_empty() || self.hostname.matches(host)) {
            return Some(Refusal::Hostname);
        }
        if self
            .service
            .as_ref()
            .is_some_and(|service| !service.matches(host))
        {
            return Some(Refusal::Service);
        }
        self.address.refusal(mac, address)
    }

    /// The MACs whose stable, MAC-derived IPv6 address the filter wants: those it names
    /// individually, when it asks for the kind `eui64`. Solicitation probes for them.
    pub fn solicited(&self) -> impl Iterator<Item = Mac> {
        let eui64 = self
            .address
            .kinds
            .iter()
            .any(|rule| rule.kind == Kind::Eui64 && !rule.not);
        self.mac
            .iter()
            .filter_map(MacPattern::exact)
            .filter(move |_| eui64)
    }
}

impl AddressFilter {
    fn refusal(&self, mac: Mac, address: &Address) -> Option<Refusal> {
        let ip = address.ip;
        let family = if ip.is_ipv4() { Family::V4 } else { Family::V6 };
        let families: &[Family] = if self.family.is_empty() {
            &[Family::V4, Family::V6]
        } else {
            &self.family
        };
        if !families.contains(&family) {
            return Some(Refusal::Family(family));
        }
        // A link-local address goes in no record unless the filter asks for that kind: a name with
        // it would be useless to anyone on another link.
        let asks_link_local = self
            .kinds
            .iter()
            .any(|rule| rule.kind == Kind::LinkLocal && !rule.not);
        if !asks_link_local && is_kind(Kind::LinkLocal, mac, address) {
            return Some(Refusal::LinkLocal);
        }
        if let Some(rule) = self
            .kinds
            .iter()
            .find(|rule| is_kind(rule.kind, mac, address) == rule.not)
        {
            return Some(Refusal::Kind(*rule));
        }
        // An address in a deprecated network goes in no record unless the filter asks for that
        // kind: once the provider hands out a new prefix, nothing outside reaches it, and hosts no
        // longer use it for new connections.
        let asks_deprecated = self
            .kinds
            .iter()
            .any(|rule| rule.kind == Kind::Deprecated && !rule.not);
        if !asks_deprecated && is_kind(Kind::Deprecated, mac, address) {
            return Some(Refusal::Deprecated);
        }
        if let Some(prefix) = self
            .prefix
            .as_ref()
            .and_then(|prefix| prefix.address)
            .filter(|prefix| !prefix.contains(ip))
        {
            return Some(Refusal::Prefix(prefix));
        }
        // Every rule of a filter must hold; for "either", write a filter for each.
        if let Some(masked) = self.mask.iter().find(|masked| !masked.matches(ip)) {
            return Some(Refusal::Mask(*masked));
        }
        let seen_so = |seen: &SeenBy| {
            address
                .records
                .iter()
                .any(|record| seen.matches(&record.origin))
        };
        if let Some(seen) = self.seen.iter().find(|seen| !seen_so(seen)) {
            return Some(Refusal::NotSeen(seen.clone()));
        }
        if let Some(seen) = self.not_seen.iter().find(|seen| seen_so(seen)) {
            return Some(Refusal::Seen(seen.clone()));
        }
        None
    }
}

/// Why a filter leaves an address: the rule that fails.
#[derive(Clone, Debug, PartialEq)]
pub enum Refusal {
    /// The host's MAC isn't in `mac`.
    Mac,
    /// The host's MAC isn't of the required kind, or is of an excluded kind.
    MacType(MacTypeRule),
    /// `self` asks for only this machine's addresses (true), or all others (false).
    Own(bool),
    /// None of the host's names matches `hostname`.
    Hostname,
    /// The host offers none of the `service` services.
    Service,
    /// The address is of this family, which `family` excludes.
    Family(Family),
    /// The address is link-local, and `type` doesn't ask for `link_local`.
    LinkLocal,
    /// The address isn't of the required kind, or is of an excluded kind.
    Kind(KindRule),
    /// The address's network is deprecated, and `type` doesn't ask for `deprecated`.
    Deprecated,
    /// The address is outside `prefix`.
    Prefix(Prefix),
    /// The address doesn't match this `mask`.
    Mask(MaskedAddress),
    /// The address was never seen this way, required by `seen`.
    NotSeen(SeenBy),
    /// The address was seen this way, excluded by `not_seen`.
    Seen(SeenBy),
}

impl Refusal {
    /// How far the filter got before leaving the address: the later the rule, the closer it came
    /// to taking it.
    pub fn stage(&self) -> u8 {
        match self {
            Self::Mac => 0,
            Self::MacType(_) => 1,
            Self::Own(_) => 2,
            Self::Hostname => 3,
            Self::Service => 4,
            Self::Family(_) => 5,
            Self::LinkLocal => 6,
            Self::Kind(_) => 7,
            Self::Deprecated => 8,
            Self::Prefix(_) => 9,
            Self::Mask(_) => 10,
            Self::NotSeen(_) => 11,
            Self::Seen(_) => 12,
        }
    }
}

fn mac_type_name(kind: MacType) -> &'static str {
    MAC_TYPES
        .iter()
        .find(|(_, known)| *known == kind)
        .map_or("", |(name, _)| *name)
}

fn kind_name(kind: Kind) -> &'static str {
    KINDS
        .iter()
        .find(|(_, known)| *known == kind)
        .map_or("", |(name, _)| *name)
}

impl fmt::Display for Refusal {
    /// A short description naming the rule that left the address.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mac => f.write_str("its MAC is none of mac"),
            Self::MacType(rule) if rule.not => {
                write!(f, "its MAC is {0}: mac_type !{0}", mac_type_name(rule.kind))
            }
            Self::MacType(rule) => {
                write!(
                    f,
                    "its MAC is not {0}: mac_type {0}",
                    mac_type_name(rule.kind)
                )
            }
            Self::Own(true) => f.write_str("it is not this machine's: self true"),
            Self::Own(false) => f.write_str("it is this machine's: self false"),
            Self::Hostname => f.write_str("none of its names matches hostname"),
            Self::Service => f.write_str("it offers none of the services in service"),
            Self::Family(Family::V4) => f.write_str("it is IPv4: family leaves 4"),
            Self::Family(Family::V6) => f.write_str("it is IPv6: family leaves 6"),
            Self::LinkLocal => f.write_str("it is link_local, which type doesn't ask for"),
            Self::Kind(rule) if rule.not => write!(f, "it is {0}: type !{0}", kind_name(rule.kind)),
            Self::Kind(rule) => write!(f, "it is not {0}: type {0}", kind_name(rule.kind)),
            Self::Deprecated => f.write_str(
                "it is deprecated, its network no longer preferred, which type doesn't ask for",
            ),
            Self::Prefix(prefix) => write!(f, "it is not in prefix {prefix}"),
            Self::Mask(masked) => write!(f, "it doesn't match mask {masked}"),
            Self::NotSeen(seen) => write!(f, "it was never seen {seen}: seen"),
            Self::Seen(seen) => write!(f, "it was seen {seen}: not_seen"),
        }
    }
}

impl fmt::Display for MaskedAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.value, self.mask)
    }
}

impl fmt::Display for SeenBy {
    /// Such as `by ndp, answered, on eth0`, or `reported by mikrotik from leases`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = Vec::new();
        if let Some(reported) = &self.reported {
            let mut said = "reported".to_string();
            if !reported.by.is_empty() {
                said.push_str(&format!(" by {}", reported.by.join(" or ")));
            }
            if !reported.from.is_empty() {
                let from: Vec<&str> = reported
                    .from
                    .iter()
                    .map(|table| match table {
                        TableName::Neighbors => "neighbors",
                        TableName::Leases => "leases",
                        TableName::Addresses => "addresses",
                    })
                    .collect();
                said.push_str(&format!(" from {}", from.join(" or ")));
            }
            parts.push(said);
        }
        if let Some(protocol) = self.protocol {
            parts.push(format!("by {}", format!("{protocol:?}").to_lowercase()));
        }
        if let Some(way) = self.way {
            parts.push(format!("{way:?}").to_lowercase());
        }
        if !self.on.is_empty() {
            parts.push(format!("on {}", self.on.join(" or ")));
        }
        if parts.is_empty() {
            return f.write_str("in any way");
        }
        f.write_str(&parts.join(", "))
    }
}

/// The kinds of this address of the host with that MAC, named as in a filter's `type`, in
/// this order: `global`, `private`, `ula`, `cgnat`, `link_local`, `eui64`, `random`,
/// `temporary`, `deprecated`. It uses the same test as a filter.
pub fn kinds_of(mac: Mac, address: &Address) -> Vec<&'static str> {
    KINDS
        .iter()
        .filter(|(_, kind)| is_kind(*kind, mac, address))
        .map(|(name, _)| *name)
        .collect()
}

/// Whether this address of the host with that MAC is of the kind.
pub fn is_kind(kind: Kind, mac: Mac, address: &Address) -> bool {
    match (kind, address.ip) {
        (Kind::LinkLocal, IpAddr::V6(v6)) => v6.is_unicast_link_local(),
        (Kind::LinkLocal, IpAddr::V4(v4)) => v4.is_link_local(),
        (Kind::Ula, IpAddr::V6(v6)) => v6.is_unique_local(),
        (Kind::Private, IpAddr::V4(v4)) => v4.is_private(),
        (Kind::Cgnat, IpAddr::V4(v4)) => v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64,
        // Globally routed: 2000::/3 for IPv6, and for IPv4 anything outside the reserved ranges.
        // The benchmarking range (198.18.0.0/15), 192.0.0.0/24 and IPv6's 2001:db8::/32 count as
        // global: no real host has them, and addresses seen in them are called `global`.
        (Kind::Global, IpAddr::V6(v6)) => v6.octets()[0] & 0xe0 == 0x20,
        (Kind::Global, IpAddr::V4(v4)) => {
            let o = v4.octets();
            !(v4.is_private()
                || v4.is_link_local()
                || v4.is_loopback()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_multicast()
                || o[0] == 0
                || o[0] >= 240
                || (o[0] == 100 && o[1] & 0xc0 == 64))
        }
        (Kind::Eui64, IpAddr::V6(v6)) => v6.octets()[8..] == mac.eui64(),
        (Kind::Random, IpAddr::V6(v6)) => v6.octets()[8..] != mac.eui64(),
        (Kind::Temporary, _) => address.temporary,
        (Kind::Deprecated, _) => address.deprecated,
        _ => false,
    }
}

/// A list, or a single value as a one-item list.
fn one_or_many<'de, D: Deserializer<'de>, T: de::DeserializeOwned>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    // Dispatch on the value's shape, so an item's error is reported in the item's own terms.
    match serde_json::Value::deserialize(deserializer)? {
        serde_json::Value::Array(items) => items
            .into_iter()
            .map(|item| T::deserialize(item).map_err(de::Error::custom))
            .collect(),
        one => T::deserialize(one)
            .map(|one| vec![one])
            .map_err(de::Error::custom),
    }
}
