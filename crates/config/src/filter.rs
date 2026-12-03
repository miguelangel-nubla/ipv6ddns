//! Which addresses of which hosts a task takes.
//!
//! A task has a list of filters, and takes an address that any of them matches. A filter
//! matches an address when everything it says holds.

use std::fmt;
use std::net::IpAddr;

use discovery::{Address, Host, Listing, Mac, Origin, Protocol, Way};
use serde::Deserialize;
use serde::de::{self, Deserializer, Visitor};
use values::Prefix;

/// One filter of a task.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    /// The host's MAC is one of these: each a MAC, or a MAC and a mask, as
    /// `00:11:22:00:00:00/ff:ff:ff:00:00:00` for every MAC of a maker.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<MacPattern>")]
    pub mac: Vec<MacPattern>,
    /// The host's MAC is of every one of these kinds, and of none of those written with a `!`
    /// before.
    #[serde(default)]
    pub mac_type: Vec<MacTypeRule>,
    /// Whether the address is of the machine ipv6ddns runs on: true for those alone, false for
    /// all but those.
    #[serde(default, rename = "self")]
    pub own: Option<bool>,
    /// What the address is.
    #[serde(default)]
    pub address: AddressFilter,
    /// The host offers a DNS-SD service of one of these types, as it announces over mDNS: a
    /// type, as `_esphomelib._tcp`, a list of them, or `type` and an `instance` whose name the
    /// service's matches.
    #[serde(default)]
    pub service: Option<ServiceFilter>,
}

/// The services a filter takes a host by: of one of its types, and of an instance whose name
/// matches its pattern, if it has one.
#[derive(Clone, Debug, PartialEq)]
pub struct ServiceFilter {
    pub types: Vec<ServiceType>,
    pub instance: Option<InstancePattern>,
}

/// A filter of services written out, with its instance.
#[derive(Clone, Debug, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ServiceWritten {
    /// The service is of one of these types, as `_googlecast._tcp`.
    #[serde(rename = "type", deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<ServiceType>")]
    pub types: Vec<ServiceType>,
    /// Its instance's name matches this, whatever its case: `*` stands for any characters, and
    /// `?` for one, as `Living*`.
    #[serde(default)]
    pub instance: Option<InstancePattern>,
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
                }
            }
            one => Self {
                types: one_or_many(one).map_err(de::Error::custom)?,
                instance: None,
            },
        };
        if filter.types.is_empty() {
            return Err(de::Error::custom(
                "a service filter has no type: write one at least, as _esphomelib._tcp",
            ));
        }
        Ok(filter)
    }
}

impl ServiceFilter {
    fn matches(&self, host: &Host) -> bool {
        host.services.iter().any(|offered| {
            self.types.iter().any(|kind| kind.0 == offered.service.kind)
                && self
                    .instance
                    .as_ref()
                    .is_none_or(|pattern| pattern.matches(&offered.service.instance))
        })
    }
}

/// A type of DNS-SD service, as `_esphomelib._tcp`, in lower case.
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
                "{text:?} is not a type of service: write it as DNS-SD names it, an underscore, its name of up to 15 letters, digits or hyphens, then ._tcp or ._udp, as _esphomelib._tcp or _googlecast._tcp"
            )));
        }
        Ok(Self(kind.to_string()))
    }
}

/// A pattern of an instance's name: `*` for any characters, `?` for one, whatever the case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstancePattern(Vec<char>);

impl InstancePattern {
    pub fn matches(&self, name: &str) -> bool {
        let name: Vec<char> = name.chars().flat_map(char::to_lowercase).collect();
        // Glob matching with the last star to go back to.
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

impl<'de> Deserialize<'de> for InstancePattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() || text.chars().count() > 63 {
            return Err(de::Error::custom(format!(
                "{text:?} is no pattern of an instance's name: write one of 1 to 63 characters, with * for any characters and ? for one, as \"Living*\""
            )));
        }
        Ok(Self(text.chars().flat_map(char::to_lowercase).collect()))
    }
}

/// What a filter says of the address.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddressFilter {
    /// Its family is one of these: 4, 6, or both. Both, without it.
    #[serde(default)]
    pub family: Vec<Family>,
    /// It is of every one of these kinds, and of none of those written with a `!` before.
    #[serde(default, rename = "type")]
    pub kinds: Vec<KindRule>,
    /// It is in this network.
    #[serde(default)]
    pub prefix: Option<Prefix>,
    /// It is in the IPv6 prefix that the router of this push source sent last: an IPv4 address
    /// passes, and every address until the router sends one.
    #[serde(default)]
    pub prefix_source: Option<String>,
    /// Its bits are those of every one of these, where the mask has a one: as
    /// `::1/::ffff:ffff:ffff:ffff`, for the addresses that end in `::1` in any network. For one
    /// mask or another, write a filter for each.
    #[serde(default)]
    pub mask: Vec<MaskedAddress>,
    /// It was seen in each of these ways. For one way or another, write a filter for each.
    #[serde(default)]
    pub seen: Vec<SeenBy>,
    /// It was seen in none of these ways.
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
                        "{n} is no family of addresses: write 4 or 6"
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
                        "{text:?} is no family of addresses: write 4 or 6"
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
    /// Given by the maker of the hardware.
    Global,
    /// Given by software: a random one, or a virtual machine's.
    Local,
    /// Of one interface.
    Unicast,
    /// Of a group: a host doesn't have one, but a table can list one.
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

/// A kind a MAC must be of, or must not.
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
                    "{text:?} is no kind of MAC: write one of {}, with a ! before it for all but that kind",
                    known.join(", ")
                )))
            }
        }
    }
}

/// A kind of address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// One the whole internet reaches: not private, nor of one link.
    Global,
    /// An IPv4 address of a private network (RFC 1918): 10/8, 172.16/12 or 192.168/16. IPv6's
    /// are `ula`.
    Private,
    /// A unique local IPv6 address: fc00::/7.
    Ula,
    /// An IPv4 address a provider shares among its customers: 100.64/10.
    Cgnat,
    /// One that works on its own link alone: fe80::/10, or 169.254/16.
    LinkLocal,
    /// An IPv6 address whose last half is made from the host's MAC.
    Eui64,
    /// An IPv6 address whose last half is not made from the host's MAC.
    Random,
    /// A temporary address of the machine ipv6ddns runs on, which the system replaces.
    Temporary,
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
];

/// A kind an address must be of, or must not.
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
                    "{text:?} is no kind of address: write one of {}, with a ! before it for all but that kind",
                    known.join(", ")
                )))
            }
        }
    }
}

/// A MAC, or the MACs that have the bits of one where a mask has a one.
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

    /// The one MAC it is, of a pattern without a mask.
    pub fn exact(&self) -> Option<Mac> {
        (self.mask == [0xff; 6]).then(|| Mac::new(self.value))
    }
}

impl<'de> Deserialize<'de> for MacPattern {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        let wrong = |what: &str| {
            de::Error::custom(format!(
                "{what:?} is not a MAC address: write six pairs of hexadecimal digits, as 00:11:22:33:44:55, or a MAC and a mask, as 00:11:22:00:00:00/ff:ff:ff:00:00:00"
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

/// The addresses that have the bits of one where a mask has a one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MaskedAddress {
    value: IpAddr,
    mask: IpAddr,
}

impl MaskedAddress {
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
                "{text:?} is not an address and a mask: write both, of one family, as ::1/::ffff:ffff:ffff:ffff"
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

/// A way an address was seen: by a protocol of the discovery, or reported from a table.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct SeenBy {
    /// By this protocol, as `ndp`.
    #[serde(default)]
    pub protocol: Option<ProtocolName>,
    /// In this way: `announced`, `answered` or `heard`.
    #[serde(default)]
    pub way: Option<WayName>,
    /// On one of these interfaces.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<String>")]
    pub on: Vec<String>,
    /// Reported by something else than a protocol.
    #[serde(default)]
    pub reported: Option<Reported>,
}

/// A table an address was reported from, by a plugin's router or by this machine's kernel.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Reported {
    /// By one of these: a plugin's name, a type of plugin, as `mikrotik`, for every plugin of
    /// it, or `kernel`.
    #[serde(default, deserialize_with = "one_or_many")]
    #[schemars(schema_with = "crate::schema::one_or_many::<String>")]
    pub by: Vec<String>,
    /// From one of these tables: `neighbors` or `leases`.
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
                            )
                        }))
                    && on(interface.as_ref())
            }
            // That an address is this machine's own is `self`, not a way it was seen.
            Origin::Own { .. } => false,
        }
    }
}

impl Filter {
    /// Whether the filter takes this address of this host.
    pub fn matches(&self, host: &Host, address: &Address) -> bool {
        let mac = host.mac;
        (self.mac.is_empty() || self.mac.iter().any(|pattern| pattern.matches(mac)))
            && self
                .mac_type
                .iter()
                .all(|rule| rule.kind.of(mac) != rule.not)
            && self.own.is_none_or(|own| own == address.own)
            && self
                .service
                .as_ref()
                .is_none_or(|service| service.matches(host))
            && self.address.matches(mac, address)
    }

    /// The MACs whose stable IPv6 address, the one made of the MAC, the filter asks for: those
    /// it names one by one, when it asks for the kind `eui64`. Solicitation asks for them.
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
    fn matches(&self, mac: Mac, address: &Address) -> bool {
        let ip = address.ip;
        let family = if ip.is_ipv4() { Family::V4 } else { Family::V6 };
        let families: &[Family] = if self.family.is_empty() {
            &[Family::V4, Family::V6]
        } else {
            &self.family
        };
        // An address that works on its own link alone is in no record unless the filter asks for
        // it by its kind: a name with it would be of no use to anyone on another link.
        let asks_link_local = self
            .kinds
            .iter()
            .any(|rule| rule.kind == Kind::LinkLocal && !rule.not);
        families.contains(&family)
            && (asks_link_local || !is_kind(Kind::LinkLocal, mac, address))
            && self
                .kinds
                .iter()
                .all(|rule| is_kind(rule.kind, mac, address) != rule.not)
            && self.prefix.is_none_or(|prefix| prefix.contains(ip))
            // Every rule of a filter must hold: one or another is a filter for each.
            && self.mask.iter().all(|masked| masked.matches(ip))
            && self.seen.iter().all(|seen| {
                address
                    .records
                    .iter()
                    .any(|record| seen.matches(&record.origin))
            })
            && !address
                .records
                .iter()
                .any(|r| self.not_seen.iter().any(|seen| seen.matches(&r.origin)))
    }
}

/// The names of the kinds the address of the host of that MAC is of, as a filter's `type`
/// writes them, in the order of the list of kinds: `global`, `private`, `ula`, `cgnat`,
/// `link_local`, `eui64`, `random`, `temporary`. The same test as a filter's.
pub fn kinds_of(mac: Mac, address: &Address) -> Vec<&'static str> {
    KINDS
        .iter()
        .filter(|(_, kind)| is_kind(*kind, mac, address))
        .map(|(name, _)| *name)
        .collect()
}

/// Whether the address of the host of that MAC is of the kind.
pub fn is_kind(kind: Kind, mac: Mac, address: &Address) -> bool {
    match (kind, address.ip) {
        (Kind::LinkLocal, IpAddr::V6(v6)) => v6.is_unicast_link_local(),
        (Kind::LinkLocal, IpAddr::V4(v4)) => v4.is_link_local(),
        (Kind::Ula, IpAddr::V6(v6)) => v6.is_unique_local(),
        (Kind::Private, IpAddr::V4(v4)) => v4.is_private(),
        (Kind::Cgnat, IpAddr::V4(v4)) => v4.octets()[0] == 100 && v4.octets()[1] & 0xc0 == 64,
        // What every network routes: 2000::/3 of IPv6, and of IPv4 what is of no network set apart.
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
        _ => false,
    }
}

/// A list, or one value alone, which is the list of it.
fn one_or_many<'de, D: Deserializer<'de>, T: de::DeserializeOwned>(
    deserializer: D,
) -> Result<Vec<T>, D::Error> {
    // By the value's shape, so that what is wrong with an item is said in the item's own words.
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
