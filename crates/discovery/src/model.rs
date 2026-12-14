//! What the discovery says of the network: how an address was seen, and what the table of hosts
//! shows of it.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::{HostName, Mac};

/// A network interface of this machine, by its name, as `eth0`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Interface(Arc<str>);

impl Interface {
    pub fn new(name: &str) -> Self {
        Self(name.into())
    }

    pub fn name(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Interface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Interface {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

/// A protocol the discovery sees hosts by.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Protocol {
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
    /// Reverse DNS: a name asked of a DNS server, by the address.
    Dns,
}

impl Protocol {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Ndp => "ndp",
            Self::Ping => "ping",
            Self::Arp => "arp",
            Self::Mdns => "mdns",
            Self::Llmnr => "llmnr",
            Self::Netbios => "netbios",
            Self::Dhcp => "dhcp",
            Self::Lldp => "lldp",
            Self::Ssdp => "ssdp",
            Self::Wsd => "wsd",
            Self::Dns => "dns",
        }
    }
}

impl fmt::Display for Protocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// How a protocol saw an address: by what the host itself did.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Way {
    /// The host said the address is its own: unasked, as the advertisement of an address it
    /// takes, or about itself, as the address records of its name over mDNS.
    Announced,
    /// The host replied to a probe of the discovery's, from or for the address: a ping, a
    /// solicitation, an ARP request, a search.
    Answered,
    /// The host used the address, unprompted by the discovery: a solicitation or an ARP request
    /// it sent from it.
    Heard,
}

impl Way {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Announced => "announced",
            Self::Answered => "answered",
            Self::Heard => "heard",
        }
    }
}

impl fmt::Display for Way {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Something other than a protocol that tells of hosts: this machine's kernel, or a plugin that
/// asks a router.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Reporter {
    /// Its name: the plugin's, as the configuration names it.
    pub name: Arc<str>,
    /// Its type: `kernel`, or the plugin's, as `mikrotik`.
    pub kind: Arc<str>,
}

impl Reporter {
    /// This machine's own kernel.
    pub fn kernel() -> Self {
        Self {
            name: "kernel".into(),
            kind: "kernel".into(),
        }
    }

    pub fn plugin(name: &str, kind: &str) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
        }
    }
}

/// The table of a reporter that a report is of.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Listing {
    /// A neighbor or ARP table: the addresses in use on a link, and their MACs.
    Neighbors,
    /// DHCP leases: the addresses a server gave, and to which MACs. A lease lists an address
    /// whether its host is there or not, so it finds nobody: it says more of an address that
    /// something else found, and keeps it no longer.
    Leases,
    /// The router's own addresses, each at the MAC of its interface: it knows them for certain,
    /// so one it no longer lists goes at once ([`Event::Unlisted`]).
    Addresses,
}

impl Listing {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Neighbors => "neighbors",
            Self::Leases => "leases",
            Self::Addresses => "addresses",
        }
    }
}

/// One way an address was seen. An address has a record for each, each with its own times.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Origin {
    /// By a protocol of the discovery, on an interface.
    Protocol {
        protocol: Protocol,
        way: Way,
        on: Interface,
    },
    /// Reported from a table: on the interface the table is of, if it is of one, as the kernel's
    /// neighbors are.
    Reported {
        by: Reporter,
        from: Listing,
        on: Option<Interface>,
    },
    /// An address of this machine's own, on the interface that has it.
    Own { on: Interface },
}

impl Origin {
    /// The interface it was seen on, if on one.
    pub fn on(&self) -> Option<&Interface> {
        match self {
            Self::Protocol { on, .. } | Self::Own { on } => Some(on),
            Self::Reported { on, .. } => on.as_ref(),
        }
    }

    /// Whether a record of it keeps its address in the table: all but a lease.
    pub fn keeps(&self) -> bool {
        !matches!(
            self,
            Self::Reported {
                from: Listing::Leases,
                ..
            }
        )
    }

    /// Where it shows its address to be at one MAC alone.
    pub(crate) fn scope(&self) -> Option<Scope> {
        match self {
            Self::Own { .. }
            | Self::Reported {
                from: Listing::Leases,
                ..
            } => None,
            // A router has an address at one interface: its list, not its neighbors', which may
            // show the same address elsewhere while it moves.
            Self::Reported {
                by,
                from: Listing::Addresses,
                ..
            } => Some(Scope::Addresses(by.name.clone())),
            Self::Protocol { on, .. } | Self::Reported { on: Some(on), .. } => {
                Some(Scope::Link(on.clone()))
            }
            Self::Reported { by, on: None, .. } => Some(Scope::Neighbors(by.name.clone())),
        }
    }
}

/// As the log and the report say it: `ndp:answered on eth0`, or `reported by router from
/// neighbors`.
impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol { protocol, way, on } => write!(f, "{protocol}:{way} on {on}"),
            Self::Reported { by, from, on } => {
                write!(f, "reported by {} from {}", by.name, from.name())?;
                match on {
                    Some(on) => write!(f, " on {on}"),
                    None => Ok(()),
                }
            }
            Self::Own { on } => write!(f, "own on {on}"),
        }
    }
}

/// Where an address is at one MAC at a time: the link of a local interface, or the neighbor
/// table of one reporter, which has one MAC for each address. Elsewhere, as in DHCP leases, an
/// address can be at two MACs, and nothing moves.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum Scope {
    Link(Interface),
    Neighbors(Arc<str>),
    /// The own addresses of one reporter, a router.
    Addresses(Arc<str>),
}

impl fmt::Display for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link(on) => write!(f, "{on}"),
            Self::Neighbors(by) => write!(f, "{by} neighbors"),
            Self::Addresses(by) => write!(f, "{by} addresses"),
        }
    }
}

/// What said a host's name.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum NameOrigin {
    /// A protocol of the discovery: on an interface, or on none, as reverse DNS.
    Protocol {
        protocol: Protocol,
        on: Option<Interface>,
    },
    /// A report: from a table, as the leases of a router, or from none, as a DHCP server that
    /// tells ipv6ddns its clients' names.
    Reported { by: Reporter, from: Option<Listing> },
}

impl fmt::Display for NameOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol {
                protocol,
                on: Some(on),
            } => write!(f, "{protocol} on {on}"),
            Self::Protocol { protocol, on: None } => write!(f, "{protocol}"),
            Self::Reported {
                by,
                from: Some(from),
            } => write!(f, "reported by {} from {}", by.name, from.name()),
            Self::Reported { by, from: None } => write!(f, "reported by {}", by.name),
        }
    }
}

/// What the discovery tells the table.
#[derive(Clone, Debug)]
pub enum Event {
    /// A host has an address.
    Seen(Sighting),
    /// This machine has an address, on an interface. It stays until [`Event::OwnGone`].
    Own {
        mac: Mac,
        ip: IpAddr,
        on: Interface,
        temporary: bool,
        /// How many of its bits are its network's, as the interface has it.
        prefix_len: u8,
    },
    /// The interface no longer has the address.
    OwnGone { ip: IpAddr, on: Interface },
    /// A router no longer lists the address as its own, at that MAC: what it told of it goes
    /// at once, and the address with it unless another router lists it there still.
    Unlisted { mac: Mac, ip: IpAddr, by: Reporter },
    /// A protocol saw something of an address without telling whose it is.
    Hint(Hint),
    /// Something said a host's name.
    Name(Claim),
    /// Something no longer says a name, of any host: it goes at once, as a DHCP server's name of
    /// a lease released. What else says it keeps it.
    Unnamed { name: String, origin: NameOrigin },
    /// A host said, over mDNS, that it offers a DNS-SD service, or that it no longer does.
    Service(Offer),
    /// A router said which networks its link has.
    Advertised(Advertisement),
    /// A router lists these networks as those of its own interfaces, and no others: what it
    /// listed before and no longer does goes at once.
    Networks { by: Reporter, networks: Vec<Listed> },
    /// A DHCP server answered on a link: the guard's, which the table doesn't keep.
    DhcpServer(crate::guard::ServerHeard),
    /// Another MAC said an address of this machine's is its own, over ARP: the guard's, as the
    /// table keeps no host of this machine's addresses.
    OwnClaimed(Sighting),
    /// The MACs of every interface of this machine, whether the discovery runs on it or not, as
    /// they changed: the guard's.
    LocalMacs(std::collections::BTreeSet<Mac>),
}

/// An IPv6 network, as `2001:db8:1::/64`: the first bits of the addresses in it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Network {
    address: Ipv6Addr,
    length: u8,
}

impl Network {
    /// The network of `length` bits that `address` is in: none, with more bits than an
    /// address has.
    pub fn new(address: Ipv6Addr, length: u8) -> Option<Self> {
        let mask = u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0);
        (length <= 128).then(|| Self {
            address: Ipv6Addr::from_bits(address.to_bits() & mask),
            length,
        })
    }

    /// The network's first address.
    pub fn address(&self) -> Ipv6Addr {
        self.address
    }

    pub fn length(&self) -> u8 {
        self.length
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        Self::new(ip, self.length).is_some_and(|of| of.address == self.address)
    }

    /// The network a host's address tells of, with the length its interface gives it: none,
    /// of an IPv4 address, of one of its link alone, and of an address alone, of all its
    /// bits, as DHCPv6 gives, which tells of no network.
    pub fn of_address(ip: IpAddr, length: u8) -> Option<Self> {
        match ip.to_canonical() {
            IpAddr::V6(ip)
                if (1..128).contains(&length)
                    && !ip.is_unicast_link_local()
                    && !ip.is_loopback()
                    && !ip.is_multicast() =>
            {
                Self::new(ip, length)
            }
            _ => None,
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.length)
    }
}

impl fmt::Debug for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// What a router advertisement said, heard on `on`.
#[derive(Clone, Debug)]
pub struct Advertisement {
    pub on: Interface,
    /// The router's address of the link, which it sent it from.
    pub from: Ipv6Addr,
    /// The router's MAC, when it tells.
    pub mac: Option<Mac>,
    /// Whether it routes to anywhere, for the hosts of the link: not one that only tells the
    /// networks of the link.
    pub router: bool,
    /// The hosts get their addresses over DHCPv6.
    pub managed: bool,
    pub prefixes: Vec<Advertised>,
}

/// A network of a link, as a router advertisement says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertised {
    pub network: Network,
    /// Its addresses are all on the link.
    pub on_link: bool,
    /// A host makes its own address in it (SLAAC).
    pub autonomous: bool,
    /// How long it stays: none, of one that never ends. Zero takes it back at once.
    pub valid: Option<Duration>,
    /// How long new connections use its addresses. Zero, of a network on its way out.
    pub preferred: Option<Duration>,
}

/// A network a router has on an interface of its own, as its plugin read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub network: Network,
    /// The router's interface, by its name there.
    pub interface: Arc<str>,
    /// The MAC of that interface, which the router is a host at: none, of one without.
    pub mac: Option<Mac>,
    /// Whether the router advertises it to the link, when it tells.
    pub advertised: Option<bool>,
}

/// A network, with each that told of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub network: Network,
    /// In the order each first did.
    pub told: Vec<Told>,
}

/// One that told of a network, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub by: Teller,
    pub first_seen: Instant,
    pub last_seen: Instant,
    /// When it no longer counts unless it is told again. None, of this machine's own.
    pub expires: Option<Instant>,
}

/// How a network is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Teller {
    /// A router advertised it, on an interface of this machine.
    Advertised {
        on: Interface,
        /// The router's address of the link.
        from: Ipv6Addr,
        /// The router's MAC, when its advertisement tells.
        mac: Option<Mac>,
        on_link: bool,
        autonomous: bool,
        managed: bool,
        /// Whether it routes to anywhere, for the hosts of the link.
        router: bool,
        /// Until when new connections use its addresses: none, for ever. Past it, the network
        /// is on its way out.
        preferred: Option<Instant>,
        /// Until when the router says its addresses hold, as it said last: none, for ever; and
        /// the time it said so, of a network it takes back, which is then no longer preferred. The
        /// network is kept no longer than `ADVERTISED_MOST` after it was last heard, whatever
        /// this says.
        valid: Option<Instant>,
    },
    /// A router has it on an interface of its own, as its plugin read.
    Reported {
        by: Reporter,
        interface: Arc<str>,
        mac: Option<Mac>,
        advertised: Option<bool>,
    },
    /// This machine has an address in it, on that interface.
    Own { on: Interface },
}

impl Teller {
    /// The interface of this machine it was told on, if on one.
    pub fn on(&self) -> Option<&Interface> {
        match self {
            Self::Advertised { on, .. } | Self::Own { on } => Some(on),
            Self::Reported { .. } => None,
        }
    }
}

/// As the log says it: `advertised by fe80::1 on eth0`, `reported by router on its lan`.
impl fmt::Display for Teller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Advertised { on, from, .. } => write!(f, "advertised by {from} on {on}"),
            Self::Reported { by, interface, .. } => {
                write!(f, "reported by {} on its {interface}", by.name)
            }
            Self::Own { on } => write!(f, "own on {on}"),
        }
    }
}

/// A DNS-SD service a host said it offers, from the address `from` on `on`: the host that has
/// that address offers it.
#[derive(Clone, Debug)]
pub struct Offer {
    pub on: Interface,
    pub from: IpAddr,
    pub service: Announced,
    /// How long it stays, as its records tell: the table keeps it at least a round of the
    /// discovery's browse. None, of an answer to a question of ours, whose lifetimes are cut
    /// short: the discovery's lifetime of names. Zero says goodbye: it goes at once.
    pub lifetime: Option<Duration>,
}

/// What a host says of a service of its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announced {
    /// Its type, in lower case, without the domain: `_googlecast._tcp`.
    pub kind: String,
    /// Its instance's name, as it was said: `Living Room`.
    pub instance: String,
    pub port: u16,
    /// The name of the host that offers it, in lower case, as `7cd95c112233.local`: empty,
    /// when the message didn't say.
    pub target: String,
    /// Its text's keys and values, as many as are kept: a key alone has no value.
    pub txt: Vec<(String, Option<String>)>,
}

/// A host seen with an address.
#[derive(Clone, Debug)]
pub struct Sighting {
    pub mac: Mac,
    pub ip: IpAddr,
    pub origin: Origin,
    /// How long ago, of what a table lists with its age: zero, of what was just seen.
    pub age: Duration,
}

impl Sighting {
    /// A host seen now.
    pub fn now(mac: Mac, ip: IpAddr, origin: Origin) -> Self {
        Self {
            mac,
            ip,
            origin,
            age: Duration::ZERO,
        }
    }
}

/// What a protocol saw of an address whose MAC the message doesn't prove: the record it is once
/// the table knows the MAC, as when the solicitation it leads to is answered.
#[derive(Clone, Debug)]
pub struct Hint {
    pub on: Interface,
    pub ip: IpAddr,
    pub protocol: Protocol,
    pub way: Way,
    /// The MAC the message says the address is at, as a DHCP request's client: the hint is of
    /// that MAC alone. None, of a message that says nothing of it.
    pub mac: Option<Mac>,
}

/// A name said of a host.
#[derive(Clone, Debug)]
pub struct Claim {
    /// The name as it was said: the table cleans it.
    pub name: String,
    pub origin: NameOrigin,
    pub whose: Whose,
    /// How long the name stays after it was said, as the message tells, as the lifetime of a
    /// DNS record: the discovery's lifetime of names, without one. Zero says goodbye: the name
    /// is no longer the host's, and goes from that host alone, at once, as what that origin
    /// said of it. What else said it keeps it.
    pub lifetime: Option<Duration>,
}

/// Whose name a claim is.
#[derive(Clone, Debug)]
pub enum Whose {
    /// The host of that MAC.
    Mac(Mac),
    /// The host that sent a message from `from`, on `on`, which says the name is that of the
    /// address `about`: the sender's, when the table has both addresses at one MAC. A record a
    /// host sends of another's address, as a proxy does, names nobody.
    Sender {
        on: Interface,
        from: IpAddr,
        about: IpAddr,
        /// The MAC the message came from, when the protocol tells: another than the one that has
        /// `from` names nobody.
        via: Option<Mac>,
    },
    /// The host that has the address, when one alone does: what a DNS server says of an
    /// address, which no message of the host itself proves.
    Address(IpAddr),
}

/// Whose names the table keeps: those of a MAC, or of an address, as a DNS server tells them.
/// A name is kept by itself, for its lifetime, whether a host is there or not: a host has the
/// names of its MAC, and of each address that it alone has, whenever it comes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Holder {
    Mac(Mac),
    Address(IpAddr),
}

impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Mac(mac) => write!(f, "{mac}"),
            Self::Address(ip) => write!(f, "{ip}"),
        }
    }
}

/// The lifetimes of what the table keeps. A family, or the names, without one is left out.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// How long an IPv6 address stays after it was last seen.
    pub ipv6: Option<Duration>,
    pub ipv4: Option<Duration>,
    /// How long a name stays after it was last said.
    pub names: Option<Duration>,
}

impl Default for Config {
    /// The addresses of both families and the names for an hour.
    fn default() -> Self {
        let hour = Duration::from_secs(3600);
        Self {
            ipv6: Some(hour),
            ipv4: Some(hour),
            names: Some(hour),
        }
    }
}

/// The hosts, at one moment. It never changes: the table publishes another.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// A number that grows when a host, an address, a record or a name comes or goes. Two
    /// snapshots of one number differ only in their times.
    pub generation: u64,
    pub hosts: BTreeMap<Mac, Arc<Host>>,
    /// The IPv6 networks, with who told of each: the routers that advertise it or have it.
    pub prefixes: Arc<BTreeMap<Network, Prefix>>,
}

impl Snapshot {
    /// The network an address is in, of those known: the one of the most bits.
    pub fn prefix_of(&self, ip: IpAddr) -> Option<&Prefix> {
        let IpAddr::V6(ip) = ip.to_canonical() else {
            return None;
        };
        self.prefixes
            .values()
            .filter(|prefix| prefix.network.contains(ip))
            .max_by_key(|prefix| prefix.network.length())
    }

    /// The networks the router that a plugin reads advertises: those the plugin reads of the
    /// router's interfaces, but for one it says the router doesn't advertise, and those heard
    /// advertised from a MAC of an interface the plugin read a network of.
    pub fn networks_of(&self, plugin: &str) -> Vec<Network> {
        let reads =
            |told: &Told| matches!(&told.by, Teller::Reported { by, .. } if &*by.name == plugin);
        let macs: Vec<Mac> = self
            .prefixes
            .values()
            .flat_map(|prefix| prefix.told.iter())
            .filter(|told| reads(told))
            .filter_map(|told| self.router(told))
            .collect();
        self.prefixes
            .values()
            .filter(|prefix| {
                prefix.told.iter().any(|told| match &told.by {
                    Teller::Reported { advertised, .. } => {
                        reads(told) && *advertised != Some(false)
                    }
                    Teller::Advertised { .. } => {
                        self.router(told).is_some_and(|mac| macs.contains(&mac))
                    }
                    Teller::Own { .. } => false,
                })
            })
            .map(|prefix| prefix.network)
            .collect()
    }

    /// The MAC of the router that told of a network: the one it said, or else that of the one
    /// host that has the address it was advertised from, on that interface. None, of this
    /// machine's own, and of a router that never told its MAC.
    pub fn router(&self, told: &Told) -> Option<Mac> {
        match &told.by {
            Teller::Advertised { mac: Some(mac), .. } | Teller::Reported { mac: Some(mac), .. } => {
                Some(*mac)
            }
            Teller::Advertised { on, from, .. } => {
                let mut found = self.hosts.values().filter(|host| {
                    host.addresses
                        .get(&IpAddr::V6(*from))
                        .is_some_and(|address| address.interfaces().contains(on))
                });
                match (found.next(), found.next()) {
                    (Some(host), None) => Some(host.mac),
                    _ => None,
                }
            }
            Teller::Reported { .. } | Teller::Own { .. } => None,
        }
    }

    /// The host that has the address, if one alone does.
    pub fn host_of(&self, ip: IpAddr) -> Option<&Host> {
        let mut found = self
            .hosts
            .values()
            .filter(|h| h.addresses.contains_key(&ip));
        match (found.next(), found.next()) {
            (Some(host), None) => Some(host),
            _ => None,
        }
    }

    pub fn address_count(&self) -> usize {
        self.hosts.values().map(|h| h.addresses.len()).sum()
    }
}

/// A host: a MAC, with the addresses it was seen with, the names it was given and the services
/// it offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub mac: Mac,
    pub addresses: BTreeMap<IpAddr, Address>,
    pub names: BTreeMap<HostName, Name>,
    /// By type, then by instance.
    pub services: Vec<Service>,
}

/// A DNS-SD service a host offers, as it said over mDNS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub service: Announced,
    /// The interfaces it was heard on, each once, in order.
    pub on: Vec<Interface>,
    pub first_seen: Instant,
    pub last_seen: Instant,
    /// When it goes unless it is said again.
    pub expires: Instant,
}

/// An address of a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    /// Every way it was seen, in the order each first was.
    pub records: Vec<Record>,
    /// When it leaves the table unless it is seen again. None, of an address of this machine,
    /// which stays for as long as its interface has it.
    pub expires: Option<Instant>,
    /// Whether it is this machine's own.
    pub own: bool,
    /// Whether it is a temporary address of this machine: one of the privacy extensions, which
    /// the system replaces after a while.
    pub temporary: bool,
    /// Whether its network is on its way out: a router advertises the network as no longer
    /// preferred, and none as preferred still. New connections no longer use such an address.
    pub deprecated: bool,
    /// How many times the host was asked whether it still has the address, of the probes
    /// before it expires: none until most of its lifetime passed with nothing seen of it.
    pub probes: usize,
}

/// How many times an address is asked for before it expires.
pub const PROBES: usize = 3;

impl Address {
    /// How it was found, in a few words, each once and in the order each first was: the
    /// protocol (`ndp`, `arp`, `ping`, `mdns`...), `dhcp` of a lease, `router` of a plugin's
    /// neighbor table, `kernel` of this machine's, and `own` of this machine's own address.
    pub fn found_by(&self) -> Vec<&'static str> {
        let mut found = Vec::new();
        for record in &self.records {
            let word = match &record.origin {
                Origin::Protocol { protocol, .. } => protocol.name(),
                Origin::Reported {
                    from: Listing::Leases,
                    ..
                } => "dhcp",
                Origin::Reported { by, .. } if &*by.kind == "kernel" => "kernel",
                Origin::Reported { .. } => "router",
                Origin::Own { .. } => "own",
            };
            if !found.contains(&word) {
                found.push(word);
            }
        }
        found
    }

    pub fn first_seen(&self) -> Instant {
        self.records
            .iter()
            .map(|r| r.first_seen)
            .min()
            .unwrap_or_else(Instant::now)
    }

    /// The interfaces it was seen on, each once, in order.
    pub fn interfaces(&self) -> Vec<Interface> {
        let mut interfaces = Vec::new();
        for on in self.records.iter().filter_map(|r| r.origin.on()) {
            if !interfaces.contains(on) {
                interfaces.push(on.clone());
            }
        }
        interfaces
    }
}

/// One way an address was seen, with its times.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub origin: Origin,
    pub first_seen: Instant,
    pub last_seen: Instant,
    /// When it no longer counts. None, of this machine's own.
    pub expires: Option<Instant>,
}

/// A name of a host, with what said it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: HostName,
    /// Each that said it, in the order they first did.
    pub said: Vec<Said>,
    pub first_seen: Instant,
    /// When the last of them no longer says it.
    pub expires: Instant,
}

/// One that said a name, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    pub origin: NameOrigin,
    pub first_seen: Instant,
    pub last_seen: Instant,
    pub expires: Instant,
}

/// What the table asks of the discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Ask the host whether it still has the address: nothing has seen it for most of its
    /// lifetime, and it leaves the table unless it answers.
    Probe {
        mac: Mac,
        ip: IpAddr,
        on: Vec<Interface>,
    },
    /// Find the MAC of the address on the interface: a protocol saw something of it, which
    /// waits for the MAC.
    Resolve { ip: IpAddr, on: Interface },
}

/// What happened in the table, for the log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Notice {
    Identified {
        mac: Mac,
        ip: IpAddr,
        origin: Origin,
    },
    Expired {
        mac: Mac,
        ip: IpAddr,
    },
    /// This machine's address left its interface.
    Removed {
        mac: Mac,
        ip: IpAddr,
    },
    Moved {
        ip: IpAddr,
        from: Mac,
        to: Mac,
        scope: Scope,
        /// It went back to where it came from, soon after: two devices with one address?
        back_and_forth: bool,
    },
    Named {
        of: Holder,
        name: HostName,
        origin: NameOrigin,
    },
    NameExpired {
        of: Holder,
        name: HostName,
    },
    /// What said the name no longer does, and nothing else does.
    NameWithdrawn {
        of: Holder,
        name: HostName,
        origin: NameOrigin,
    },
    /// The table had too many names: the one said longest ago went.
    NameDropped {
        of: Holder,
        name: HostName,
    },
    /// A router told of a network for the first time, itself or by its plugin.
    Prefix {
        network: Network,
        by: Teller,
    },
    /// It no longer tells of it: its time ended, it took it back, or it lists it no more.
    PrefixGone {
        network: Network,
        by: Teller,
    },
}

/// What applying an event, or the passing of time, did.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Effects {
    /// A host, an address, a record or a name came or went.
    pub changed: bool,
    pub requests: Vec<Request>,
    pub notices: Vec<Notice>,
}

impl Effects {
    pub(crate) fn merge(&mut self, other: Effects) {
        self.changed |= other.changed;
        self.requests.extend(other.requests);
        self.notices.extend(other.notices);
    }
}
