//! The discovery's data model: how an address was seen, and what the host table shows about it.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use tokio::time::Instant;

use crate::{HostName, Mac};

/// A network interface of this machine, by name, such as `eth0`.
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

/// A protocol the discovery finds hosts with.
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
    /// Reverse DNS: the name of an address, asked of a DNS server.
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

/// How a protocol saw an address, by what the host itself did.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Way {
    /// The host claimed the address unasked: by advertising an address it takes, or in the address
    /// records of its own name over mDNS.
    Announced,
    /// The host answered one of the discovery's probes, from or for the address: a ping, a
    /// solicitation, an ARP request, a search.
    Answered,
    /// The host used the address without being asked: it sent a solicitation or an ARP request from
    /// it.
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

/// A source of hosts other than a protocol: this machine's kernel, or a plugin that reads a router.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Reporter {
    /// Its name: the plugin's name in the configuration.
    pub name: Arc<str>,
    /// Its type: `kernel`, or the plugin's type, such as `mikrotik`.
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

/// Which of a reporter's tables a report comes from.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Listing {
    /// A neighbor or ARP table: the addresses in use on a link, and their MACs.
    Neighbors,
    /// DHCP leases: the addresses a server gave out, and to which MACs. A lease lists an address
    /// whether or not its host is present, so it finds nobody: it only adds to an address something
    /// else found, and doesn't keep it any longer.
    Leases,
    /// The router's own addresses, each at its interface's MAC. The router knows these for certain,
    /// so one it stops listing goes at once ([`Event::Unlisted`]).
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

/// One way an address was seen. An address has one record per way, each with its own times.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Origin {
    /// By one of the discovery's protocols, on an interface.
    Protocol {
        protocol: Protocol,
        way: Way,
        on: Interface,
    },
    /// Reported from a table, on the table's interface if it has one, as with the kernel's
    /// neighbors.
    Reported {
        by: Reporter,
        from: Listing,
        on: Option<Interface>,
    },
    /// One of this machine's own addresses, on the interface that has it.
    Own { on: Interface },
}

impl Origin {
    /// The interface it was seen on, if any.
    pub fn on(&self) -> Option<&Interface> {
        match self {
            Self::Protocol { on, .. } | Self::Own { on } => Some(on),
            Self::Reported { on, .. } => on.as_ref(),
        }
    }

    /// Whether this record keeps its address in the table: every kind except a lease.
    pub fn keeps(&self) -> bool {
        !matches!(
            self,
            Self::Reported {
                from: Listing::Leases,
                ..
            }
        )
    }

    /// The scope within which it shows its address at a single MAC.
    pub(crate) fn scope(&self) -> Option<Scope> {
        match self {
            Self::Own { .. }
            | Self::Reported {
                from: Listing::Leases,
                ..
            } => None,
            // A router's address is at one interface: use its own list, not its neighbors', which
            // may show the same address elsewhere while it moves.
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

/// As the log and the report write it: `ndp:answered on eth0`, or `reported by router from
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

/// A scope in which an address is at one MAC at a time: the link of a local interface, or one
/// reporter's neighbor table, which has one MAC per address. Elsewhere, such as in DHCP leases, an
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

/// What reported a host's name.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum NameOrigin {
    /// One of the discovery's protocols: on an interface, or on none, such as reverse DNS.
    Protocol {
        protocol: Protocol,
        on: Option<Interface>,
        /// Whether the name answers for an address (a PTR record of a reverse name), rather than
        /// owning one (an mDNS address record). Only mDNS says names both ways; LLMNR and reverse
        /// DNS always answer for an address.
        reverse: bool,
    },
    /// A report: from a table, such as a router's leases, or from none, such as a DHCP server that
    /// sends ipv6ddns its clients' names.
    Reported { by: Reporter, from: Option<Listing> },
}

impl NameOrigin {
    /// The kind of source it is, as a task's `sources` names it.
    pub fn source(&self) -> NameSource {
        match self {
            Self::Protocol {
                protocol, reverse, ..
            } => match protocol {
                Protocol::Mdns if *reverse => NameSource::MdnsReverse,
                Protocol::Mdns => NameSource::MdnsAddress,
                Protocol::Llmnr => NameSource::LlmnrReverse,
                Protocol::Netbios => NameSource::Netbios,
                Protocol::Dhcp => NameSource::Dhcp,
                Protocol::Lldp => NameSource::Lldp,
                Protocol::Ssdp => NameSource::Ssdp,
                Protocol::Wsd => NameSource::Wsd,
                Protocol::Dns => NameSource::DnsReverse,
                // These protocols find addresses, never names.
                Protocol::Ndp | Protocol::Ping | Protocol::Arp => NameSource::DnsReverse,
            },
            Self::Reported { from: None, .. } => NameSource::Ddns,
            Self::Reported { from: Some(_), .. } => NameSource::Lease,
        }
    }
}

/// The kind of source a host's name comes from, as a task's `sources` and a `hostname` filter
/// name it: what was said, by which protocol, rather than which interface or plugin said it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum NameSource {
    /// The host's mDNS answer for its own address: a PTR record of the address's reverse name.
    MdnsReverse,
    /// The host's LLMNR answer for its own address.
    LlmnrReverse,
    /// The names the host gives over NetBIOS.
    Netbios,
    /// A router's DHCP lease for the host, read by a plugin.
    Lease,
    /// A DHCP server's dynamic update for the host's address.
    Ddns,
    /// The name the host sends in its DHCP requests.
    Dhcp,
    /// The name a device announces over LLDP.
    Lldp,
    /// The name in the description document a device gives over SSDP.
    Ssdp,
    /// The name in the description a Windows machine gives over WS-Discovery.
    Wsd,
    /// The owner of an mDNS address record that the host announces for its address. Any program on
    /// the host can announce one, so a host may have several.
    MdnsAddress,
    /// A DNS server's answer for the host's address.
    DnsReverse,
}

impl NameSource {
    /// Every source, in the order `pick: first` tries them when a name lists none: what the host
    /// says for its own address first, what any program on it announces and what a DNS server says
    /// last.
    pub const ALL: [Self; 11] = [
        Self::MdnsReverse,
        Self::LlmnrReverse,
        Self::Netbios,
        Self::Lease,
        Self::Ddns,
        Self::Dhcp,
        Self::Lldp,
        Self::Ssdp,
        Self::Wsd,
        Self::MdnsAddress,
        Self::DnsReverse,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::MdnsReverse => "mdns_reverse",
            Self::LlmnrReverse => "llmnr_reverse",
            Self::Netbios => "netbios",
            Self::Lease => "lease",
            Self::Ddns => "ddns",
            Self::Dhcp => "dhcp",
            Self::Lldp => "lldp",
            Self::Ssdp => "ssdp",
            Self::Wsd => "wsd",
            Self::MdnsAddress => "mdns_address",
            Self::DnsReverse => "dns_reverse",
        }
    }

    /// The source a name in the configuration stands for.
    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|source| source.name() == name)
    }

    /// An origin of this kind, for a name known only by its source, as `--explain` reads it from
    /// a running instance's status: no interface, and a plugin named after the source.
    pub fn origin(self) -> NameOrigin {
        let protocol = |protocol, reverse| NameOrigin::Protocol {
            protocol,
            on: None,
            reverse,
        };
        match self {
            Self::MdnsReverse => protocol(Protocol::Mdns, true),
            Self::MdnsAddress => protocol(Protocol::Mdns, false),
            Self::LlmnrReverse => protocol(Protocol::Llmnr, true),
            Self::Netbios => protocol(Protocol::Netbios, false),
            Self::Dhcp => protocol(Protocol::Dhcp, false),
            Self::Lldp => protocol(Protocol::Lldp, false),
            Self::Ssdp => protocol(Protocol::Ssdp, false),
            Self::Wsd => protocol(Protocol::Wsd, false),
            Self::DnsReverse => protocol(Protocol::Dns, true),
            Self::Lease => NameOrigin::Reported {
                by: Reporter::plugin("lease", "lease"),
                from: Some(Listing::Leases),
            },
            Self::Ddns => NameOrigin::Reported {
                by: Reporter::plugin("ddns", "ddns"),
                from: None,
            },
        }
    }

    /// Whether the source tells the name of a host's address, as a reverse lookup does: the name
    /// the host goes by, rather than one of the names something on it announces.
    pub const fn names_the_address(self) -> bool {
        !matches!(self, Self::MdnsAddress)
    }
}

impl fmt::Display for NameSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// As the log and the report write it: the kind of source, then where: `mdns_reverse on eth0`,
/// `dns_reverse`, or `reported by router from leases`.
impl fmt::Display for NameOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol { on: Some(on), .. } => write!(f, "{} on {on}", self.source()),
            Self::Protocol { on: None, .. } => write!(f, "{}", self.source()),
            Self::Reported {
                by,
                from: Some(from),
            } => write!(f, "reported by {} from {}", by.name, from.name()),
            Self::Reported { by, from: None } => write!(f, "reported by {}", by.name),
        }
    }
}

/// What the discovery sends the table.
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
        /// The prefix length the interface gives it.
        prefix_len: u8,
    },
    /// The interface no longer has the address.
    OwnGone { ip: IpAddr, on: Interface },
    /// A router no longer lists the address at that MAC as its own: what it reported about it goes
    /// at once, and so does the address, unless another router still lists it there.
    Unlisted { mac: Mac, ip: IpAddr, by: Reporter },
    /// A protocol saw something of an address without saying whose it is.
    Hint(Hint),
    /// Something reported a host's name.
    Name(Claim),
    /// Something no longer reports a name, for any host, such as a DHCP server's name for a
    /// released lease. It goes at once; other sources that report it keep it.
    Unnamed { name: String, origin: NameOrigin },
    /// A host announced over mDNS that it offers a DNS-SD service, or that it no longer does.
    Service(Offer),
    /// A router announced which networks its link has.
    Advertised(Advertisement),
    /// A router lists these networks as those of its own interfaces, and no others: any it listed
    /// before and no longer does goes at once.
    Networks { by: Reporter, networks: Vec<Listed> },
    /// A DHCP server answered on a link. For the guard only; the table doesn't keep it.
    DhcpServer(crate::guard::ServerHeard),
    /// Another MAC claimed one of this machine's addresses over ARP. For the guard only, as the
    /// table keeps no host for this machine's addresses.
    OwnClaimed(Sighting),
    /// The MACs of every interface of this machine, whether or not the discovery runs on it,
    /// whenever they change. For the guard.
    LocalMacs(std::collections::BTreeSet<Mac>),
}

/// An IPv6 network, such as `2001:db8:1::/64`: the leading bits of the addresses in it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Network {
    address: Ipv6Addr,
    length: u8,
}

impl Network {
    /// The network of `length` bits that `address` is in, or none if `length` is longer than an
    /// address.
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

    /// The network a host's address implies, with the prefix length from its interface. None for an
    /// IPv4 address, a link-local address, or a full-length address such as DHCPv6 gives, which
    /// implies no network.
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

/// A router advertisement, heard on `on`.
#[derive(Clone, Debug)]
pub struct Advertisement {
    pub on: Interface,
    /// The router's link-local address, which it sent the advertisement from.
    pub from: Ipv6Addr,
    /// The router's MAC, if the advertisement includes it.
    pub mac: Option<Mac>,
    /// Whether it is a default router for the link's hosts, rather than one that only announces the
    /// link's networks.
    pub router: bool,
    /// The hosts get their addresses over DHCPv6.
    pub managed: bool,
    pub prefixes: Vec<Advertised>,
}

/// A network of a link, as a router advertisement describes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Advertised {
    pub network: Network,
    /// All its addresses are on the link.
    pub on_link: bool,
    /// Hosts make their own addresses in it (SLAAC).
    pub autonomous: bool,
    /// How long it is valid: none if forever. Zero withdraws it at once.
    pub valid: Option<Duration>,
    /// How long new connections use its addresses. Zero for a network on its way out.
    pub preferred: Option<Duration>,
}

/// A network a router has on one of its own interfaces, as its plugin read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listed {
    pub network: Network,
    /// The router's interface, by its name on the router.
    pub interface: Arc<str>,
    /// The interface's MAC, which the router is a host at; none if it has no MAC.
    pub mac: Option<Mac>,
    /// Whether the router advertises it to the link, if known.
    pub advertised: Option<bool>,
}

/// A network, with each source that reported it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Prefix {
    pub network: Network,
    /// In the order they first reported it.
    pub told: Vec<Told>,
}

/// One source that reported a network, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Told {
    pub by: Teller,
    pub first_seen: Instant,
    pub last_seen: Instant,
    /// When it stops counting unless reported again. None for this machine's own.
    pub expires: Option<Instant>,
}

/// How a network is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Teller {
    /// A router advertised it, on one of this machine's interfaces.
    Advertised {
        on: Interface,
        /// The router's link-local address.
        from: Ipv6Addr,
        /// The router's MAC, if its advertisement includes it.
        mac: Option<Mac>,
        on_link: bool,
        autonomous: bool,
        managed: bool,
        /// Whether it is a default router for the link's hosts.
        router: bool,
        /// Until when new connections use its addresses: none if forever. After that, the network
        /// is on its way out.
        preferred: Option<Instant>,
        /// Until when its addresses are valid, as the router said last: none if forever. For a
        /// network the router withdraws, which is then no longer preferred, also the time it said
        /// so. The network is kept no longer than `ADVERTISED_MOST` after it was last heard,
        /// whatever this says.
        valid: Option<Instant>,
    },
    /// A router has it on one of its own interfaces, as its plugin read.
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
    /// The interface of this machine it was reported on, if any.
    pub fn on(&self) -> Option<&Interface> {
        match self {
            Self::Advertised { on, .. } | Self::Own { on } => Some(on),
            Self::Reported { .. } => None,
        }
    }
}

/// As the log writes it: `advertised by fe80::1 on eth0`, `reported by router on its lan`.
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

/// A DNS-SD service a host announced, from the address `from` on `on`: the host with that address
/// offers it.
#[derive(Clone, Debug)]
pub struct Offer {
    pub on: Interface,
    pub from: IpAddr,
    pub service: Announced,
    /// How long it lasts, from its records; the table keeps it at least one round of the
    /// discovery's browse. None for an answer to our own question, whose lifetimes are cut short:
    /// it gets the discovery's name lifetime. Zero is a goodbye: it goes at once.
    pub lifetime: Option<Duration>,
}

/// What a host announces about one of its services.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announced {
    /// Its type, in lower case, without the domain: `_googlecast._tcp`.
    pub kind: String,
    /// Its instance name, as announced: `Living Room`.
    pub instance: String,
    pub port: u16,
    /// The name of the host that offers it, in lower case, such as `7cd95c112233.local`. Empty if
    /// the message didn't say.
    pub target: String,
    /// Its TXT keys and values, up to the limit kept. A key alone has no value.
    pub txt: Vec<(String, Option<String>)>,
}

/// A host seen with an address.
#[derive(Clone, Debug)]
pub struct Sighting {
    pub mac: Mac,
    pub ip: IpAddr,
    pub origin: Origin,
    /// How long ago, for an entry a table lists with its age. Zero for one seen just now.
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

/// What a protocol saw of an address whose MAC the message doesn't prove: it becomes a record once
/// the table knows the MAC, for example when the solicitation it triggers is answered.
#[derive(Clone, Debug)]
pub struct Hint {
    pub on: Interface,
    pub ip: IpAddr,
    pub protocol: Protocol,
    pub way: Way,
    /// The MAC the message says the address is at, such as a DHCP request's client: the hint
    /// applies to that MAC only. None if the message says nothing about it.
    pub mac: Option<Mac>,
}

/// A name claimed for a host.
#[derive(Clone, Debug)]
pub struct Claim {
    /// The name as received; the table cleans it up.
    pub name: String,
    pub origin: NameOrigin,
    pub whose: Whose,
    /// How long the name lasts after it was said, from the message, such as a DNS record's TTL;
    /// without one, the discovery's name lifetime. Zero is a goodbye: the name is no longer the
    /// host's, and is removed at once from that host and that origin only. Other origins that said
    /// it keep it.
    pub lifetime: Option<Duration>,
}

/// Who a claimed name belongs to.
#[derive(Clone, Debug)]
pub enum Whose {
    /// The host of that MAC.
    Mac(Mac),
    /// The host that sent a message from `from` on `on`, saying the name is that of the address
    /// `about`: the sender, when the table has both addresses at one MAC. A record a host sends
    /// about another's address, as a proxy does, names nobody.
    Sender {
        on: Interface,
        from: IpAddr,
        about: IpAddr,
        /// The MAC the message came from, if the protocol tells. A MAC other than the one that has
        /// `from` names nobody.
        via: Option<Mac>,
    },
    /// The host that has the address, when exactly one does: what a DNS server says about an
    /// address, which no message from the host itself proves.
    Address(IpAddr),
}

/// Whose names the table keeps: a MAC's, or an address's, as a DNS server reports them. A name is
/// kept on its own for its lifetime, whether or not a host is present: a host has the names of its
/// MAC, and of each address that only it has, whenever it shows up.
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

/// The lifetimes of what the table keeps. A family, or the names, without a lifetime is left out.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// How long an IPv6 address stays after it was last seen.
    pub ipv6: Option<Duration>,
    pub ipv4: Option<Duration>,
    /// How long a name stays after it was last said.
    pub names: Option<Duration>,
}

impl Default for Config {
    /// Both families' addresses, and the names, for an hour.
    fn default() -> Self {
        let hour = Duration::from_secs(3600);
        Self {
            ipv6: Some(hour),
            ipv4: Some(hour),
            names: Some(hour),
        }
    }
}

/// The hosts at one moment. It never changes: the table publishes a new one.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    /// A number that grows when a host, an address, a record or a name comes or goes. Two snapshots
    /// with the same number differ only in their times.
    pub generation: u64,
    pub hosts: BTreeMap<Mac, Arc<Host>>,
    /// The IPv6 networks, with who reported each: the routers that advertise or have it.
    pub prefixes: Arc<BTreeMap<Network, Prefix>>,
}

impl Snapshot {
    /// The network an address is in, among those known: the longest match.
    pub fn prefix_of(&self, ip: IpAddr) -> Option<&Prefix> {
        let IpAddr::V6(ip) = ip.to_canonical() else {
            return None;
        };
        self.prefixes
            .values()
            .filter(|prefix| prefix.network.contains(ip))
            .max_by_key(|prefix| prefix.network.length())
    }

    /// The networks advertised by the router a plugin reads: those the plugin read from the
    /// router's interfaces, except one it says the router doesn't advertise, plus those heard
    /// advertised from the MAC of an interface the plugin read a network from.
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

    /// The MAC of the router that reported a network: the one it gave, or else that of the single
    /// host with the address it advertised from, on that interface. None for this machine's own,
    /// and for a router that never gave its MAC.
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

    /// The host that has the address, if exactly one does.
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

/// A host: a MAC, with the addresses it was seen with, the names it was given and the services it
/// offers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Host {
    pub mac: Mac,
    pub addresses: BTreeMap<IpAddr, Address>,
    pub names: BTreeMap<HostName, Name>,
    /// By type, then by instance.
    pub services: Vec<Service>,
}

/// A DNS-SD service a host offers, as announced over mDNS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Service {
    pub service: Announced,
    /// The interfaces it was heard on, each once, in order.
    pub on: Vec<Interface>,
    pub first_seen: Instant,
    pub last_seen: Instant,
    /// When it goes unless announced again.
    pub expires: Instant,
}

/// An address of a host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub ip: IpAddr,
    /// Every way it was seen, in the order each was first seen.
    pub records: Vec<Record>,
    /// When it leaves the table unless seen again. None for an address of this machine, which stays
    /// as long as its interface has it.
    pub expires: Option<Instant>,
    /// Whether it is this machine's own.
    pub own: bool,
    /// Whether it is a temporary address of this machine: a privacy extension address, which the
    /// system replaces after a while.
    pub temporary: bool,
    /// Whether its network is on its way out: a router advertises it as no longer preferred, and
    /// none still as preferred. New connections no longer use such an address.
    pub deprecated: bool,
    /// How many of the probes before it expires have asked the host whether it still has the
    /// address. None until most of its lifetime has passed without it being seen.
    pub probes: usize,
}

/// How many times an address is asked for before it expires.
pub const PROBES: usize = 3;

impl Address {
    /// How it was found, in a few words, each once, in the order each was first seen: the protocol
    /// (`ndp`, `arp`, `ping`, `mdns`...), `dhcp` for a lease, `router` for a plugin's neighbor
    /// table, `kernel` for this machine's, and `own` for this machine's own address.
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
    /// When it stops counting. None for this machine's own.
    pub expires: Option<Instant>,
}

/// A name of a host, with what said it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name {
    pub name: HostName,
    /// Each source that said it, in the order they first did.
    pub said: Vec<Said>,
    pub first_seen: Instant,
    /// When the last of them stops saying it.
    pub expires: Instant,
}

/// One source that said a name, and when.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Said {
    pub origin: NameOrigin,
    pub first_seen: Instant,
    pub last_seen: Instant,
    pub expires: Instant,
}

/// What the table asks the discovery to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// Ask the host whether it still has the address: nothing has seen it for most of its lifetime,
    /// and it leaves the table unless the host answers.
    Probe {
        mac: Mac,
        ip: IpAddr,
        on: Vec<Interface>,
    },
    /// Find the address's MAC on the interface: a protocol saw something of it, which waits for the
    /// MAC.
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
        /// It went back to where it came from soon after: two devices with one address?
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
    /// The source of the name no longer says it, and no other does.
    NameWithdrawn {
        of: Holder,
        name: HostName,
        origin: NameOrigin,
    },
    /// The table had too many names: the oldest one went.
    NameDropped {
        of: Holder,
        name: HostName,
    },
    /// A router reported a network for the first time, itself or through its plugin.
    Prefix {
        network: Network,
        by: Teller,
    },
    /// It no longer reports it: its time ran out, it withdrew it, or it no longer lists it.
    PrefixGone {
        network: Network,
        by: Teller,
    },
}

/// What applying an event, or the passing of time, changed.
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
