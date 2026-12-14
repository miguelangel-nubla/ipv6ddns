//! This machine's interfaces, with their addresses: which of them the discovery runs on, and
//! what the system's changes of them mean for the table of hosts.
//!
//! The system tells the changes, as [`Change`]s: see `sys`. Nothing here asks it.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::net::IpAddr;
use std::time::Duration;

use tokio::time::Instant;

use crate::Mac;
use crate::model::{Event, Interface, Listing, Origin, Reporter, Sighting};

/// What the system tells of its interfaces.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    /// An interface is there, or changed.
    Link {
        index: u32,
        name: String,
        mac: Option<Mac>,
        up: bool,
        loopback: bool,
    },
    LinkGone {
        index: u32,
    },
    /// An interface has an address, or the address changed.
    Address {
        index: u32,
        ip: IpAddr,
        prefix_len: u8,
        tentative: bool,
        temporary: bool,
    },
    AddressGone {
        index: u32,
        ip: IpAddr,
    },
    /// The system's neighbor table has a host at an address, as it last confirmed `age` ago.
    Neighbor {
        index: u32,
        ip: IpAddr,
        mac: Mac,
        age: Duration,
    },
    /// Everything the system had was told: what follows are changes of it.
    Whole,
}

/// Which interfaces the discovery runs on, each a name or a pattern of names, as [`of`] reads
/// it: `veth*` for every interface whose name starts with `veth`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// These alone, when there are any.
    pub only: Vec<String>,
    /// All but these.
    pub except: Vec<String>,
}

/// A part of a pattern.
#[derive(Debug, PartialEq, Eq)]
enum Part {
    /// This character.
    Is(char),
    /// `?`: any one character.
    One,
    /// `*`: any characters, or none.
    Any,
    /// `[...]`: one character of these ranges, or of none of them with `!` or `^`.
    Class {
        not: bool,
        ranges: Vec<(char, char)>,
    },
}

const ENDS_IN_ESCAPE: &str =
    "it ends in a \\, which takes the character after it as it is: write \\\\ for the \\ itself";
const UNCLOSED: &str =
    "a [ is not closed by a ]: close it, as eth[01], or write \\[ for the [ itself";
const LONE_DASH: &str =
    "a - in [ ] is not between two characters: write a range as [0-9], or \\- for the - itself";

/// The parts of a pattern, or what is wrong with it.
fn parts(text: &str) -> Result<Vec<Part>, String> {
    // A character of a class, as it is or after a `\`.
    fn one(chars: &mut std::iter::Peekable<std::str::Chars>) -> Result<char, String> {
        match chars.next() {
            None => Err(UNCLOSED.into()),
            Some('-') => Err(LONE_DASH.into()),
            Some('\\') => chars.next().ok_or_else(|| UNCLOSED.into()),
            Some(c) => Ok(c),
        }
    }
    let mut parts = Vec::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        parts.push(match c {
            '*' => Part::Any,
            '?' => Part::One,
            '\\' => Part::Is(chars.next().ok_or(ENDS_IN_ESCAPE)?),
            '[' => {
                let not = chars.next_if(|c| *c == '!' || *c == '^').is_some();
                let mut ranges = Vec::new();
                while chars.next_if_eq(&']').is_none() {
                    let low = one(&mut chars)?;
                    let high = if chars.next_if_eq(&'-').is_some() {
                        if chars.peek() == Some(&']') {
                            return Err(LONE_DASH.into());
                        }
                        one(&mut chars)?
                    } else {
                        low
                    };
                    if high < low {
                        return Err(format!(
                            "the range {low}-{high} in [ ] is backwards: write its first character first, as {high}-{low}"
                        ));
                    }
                    ranges.push((low, high));
                }
                if ranges.is_empty() {
                    return Err(
                        "a [ ] has no character in it: write the characters it takes, as [01]"
                            .into(),
                    );
                }
                Part::Class { not, ranges }
            }
            c => Part::Is(c),
        });
    }
    Ok(parts)
}

/// What is wrong with a pattern of names, for the configuration's error: nothing, of one that
/// [`of`] reads.
pub fn check(pattern: &str) -> Result<(), String> {
    parts(pattern).map(|_| ())
}

/// Whether a name is of a pattern, as a shell's: `*` is any characters, `?` any one, `[abc]`
/// one of those, `[a-z]` one of the range, `[!a-z]` or `[^a-z]` one outside it, and `\` the
/// character after it, as it is. No name is of what is no pattern.
pub fn of(pattern: &str, name: &str) -> bool {
    fn from(parts: &[Part], name: &[char]) -> bool {
        match parts.split_first() {
            None => name.is_empty(),
            Some((Part::Any, rest)) => (0..=name.len()).any(|skip| from(rest, &name[skip..])),
            Some((part, rest)) => name.split_first().is_some_and(|(c, after)| {
                let fits = match part {
                    Part::Is(is) => is == c,
                    Part::One => true,
                    Part::Class { not, ranges } => {
                        ranges.iter().any(|(low, high)| (low..=high).contains(&c)) != *not
                    }
                    Part::Any => false,
                };
                fits && from(rest, after)
            }),
        }
    }
    parts(pattern).is_ok_and(|parts| from(&parts, &name.chars().collect::<Vec<_>>()))
}

/// The interfaces that are plainly not a LAN, by their names, which the discovery leaves out
/// unless [`Selection::only`] names them: the bridges and virtual cables of containers and
/// virtual machines, where nothing answers that is worth a name. `br-` is followed by the
/// twelve hex digits of a Docker network, so that OpenWrt's `br-lan` stays in.
pub const VIRTUAL: &[&str] = &[
    "docker*",
    "br-[0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]",
    "veth*",
    "cni*",
    "podman*",
    "virbr*",
    "vnet*",
    "lxcbr*",
    "lxdbr*",
    "incusbr*",
    "hassio",
    "flannel*",
    "cali*",
    "cilium*",
    "weave*",
    "kube-*",
    "vboxnet*",
    "vmnet*",
];

/// Whether the name is of an interface that is plainly not a LAN: see [`VIRTUAL`].
pub fn is_virtual(name: &str) -> bool {
    VIRTUAL.iter().any(|pattern| of(pattern, name))
}

impl Selection {
    /// Whether the discovery runs on the interface of that name. With no `only`, the
    /// [`VIRTUAL`] ones are left out; with `only`, it alone decides, so a virtual interface
    /// it names is taken.
    fn takes(&self, name: &str) -> bool {
        let chosen = if self.only.is_empty() {
            !is_virtual(name)
        } else {
            self.only.iter().any(|n| of(n, name))
        };
        chosen && !self.except.iter().any(|n| of(n, name))
    }
}

/// An interface the discovery runs on, as the protocols need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub interface: Interface,
    pub mac: Mac,
    /// The addresses it has and can send from, each with the length of its prefix.
    pub addresses: Vec<(IpAddr, u8)>,
    /// Those of them that are temporary, of IPv6's privacy extensions (RFC 8981): they change.
    pub temporary: Vec<IpAddr>,
}

impl Link {
    /// Whether the address is of one of the networks the interface is in: a neighbor's can be.
    pub fn on_link(&self, ip: IpAddr) -> bool {
        if let IpAddr::V6(v6) = ip
            && v6.is_unicast_link_local()
        {
            return true;
        }
        self.addresses
            .iter()
            .any(|(own, prefix_len)| same_network(*own, ip, *prefix_len))
    }
}

fn same_network(a: IpAddr, b: IpAddr, prefix_len: u8) -> bool {
    match (a, b) {
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let shift = 128u32.saturating_sub(u32::from(prefix_len));
            shift >= 128 || (a.to_bits() ^ b.to_bits()) >> shift == 0
        }
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let shift = 32u32.saturating_sub(u32::from(prefix_len));
            shift >= 32 || (a.to_bits() ^ b.to_bits()) >> shift == 0
        }
        _ => false,
    }
}

/// How long after it was swept a network, an interface or an address that is gone and back is
/// not swept again: a link that blinks is not a new network.
pub const SWEPT_AGAIN: Duration = Duration::from_secs(60);

/// What was swept, asked or browsed on each interface, or each of its addresses, since it is
/// there: what comes back within [`SWEPT_AGAIN`] of its sweep is not swept again.
#[derive(Debug)]
pub struct Swept<K> {
    /// When each was swept, and whether it is there now.
    at: HashMap<K, (Instant, bool)>,
}

impl<K: Eq + Hash + Copy> Default for Swept<K> {
    fn default() -> Self {
        Self { at: HashMap::new() }
    }
}

impl<K: Eq + Hash + Copy> Swept<K> {
    /// Whether what is there is to be swept now: what was not, or what is back after it was
    /// swept long enough ago. It counts as swept, and there, after.
    pub fn first(&mut self, key: K, now: Instant) -> bool {
        match self.at.get_mut(&key) {
            Some((_, true)) => false,
            Some((at, there)) if now.saturating_duration_since(*at) < SWEPT_AGAIN => {
                *there = true;
                false
            }
            _ => {
                self.at.insert(key, (now, true));
                true
            }
        }
    }

    /// It was swept now, as all are again from time to time.
    pub fn mark(&mut self, key: K, now: Instant) {
        self.at.insert(key, (now, true));
    }

    /// What is no longer there is kept only while it would not be swept again on its return.
    pub fn keep(&mut self, there: impl Fn(&K) -> bool, now: Instant) {
        self.at.retain(|key, (at, is)| {
            *is = there(key);
            *is || now.saturating_duration_since(*at) < SWEPT_AGAIN
        });
    }
}

#[derive(Debug)]
struct LinkState {
    name: String,
    mac: Option<Mac>,
    up: bool,
    loopback: bool,
    addresses: BTreeMap<IpAddr, AddressState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddressState {
    prefix_len: u8,
    tentative: bool,
    temporary: bool,
}

/// The interfaces, as the system told them.
#[derive(Debug, Default)]
pub struct Links {
    selection: Selection,
    links: BTreeMap<u32, LinkState>,
}

impl Links {
    pub fn new(selection: Selection) -> Self {
        Self {
            selection,
            links: BTreeMap::new(),
        }
    }

    /// Takes in a change, and returns what it means for the table of hosts.
    pub fn apply(&mut self, change: Change) -> Vec<Event> {
        match change {
            Change::Link {
                index,
                name,
                mac,
                up,
                loopback,
            } => {
                let before = self.owned(index);
                let macs = self.macs();
                let addresses = self
                    .links
                    .remove(&index)
                    .map(|l| l.addresses)
                    .unwrap_or_default();
                self.links.insert(
                    index,
                    LinkState {
                        name,
                        mac,
                        up,
                        loopback,
                        addresses,
                    },
                );
                let mut events = difference(before, self.owned(index));
                events.extend(self.macs_changed(&macs));
                events
            }
            Change::LinkGone { index } => {
                let before = self.owned(index);
                let macs = self.macs();
                self.links.remove(&index);
                let mut events = difference(before, Vec::new());
                events.extend(self.macs_changed(&macs));
                events
            }
            Change::Address {
                index,
                ip,
                prefix_len,
                tentative,
                temporary,
            } => {
                let before = self.owned(index);
                if let Some(link) = self.links.get_mut(&index) {
                    link.addresses.insert(
                        ip.to_canonical(),
                        AddressState {
                            prefix_len,
                            tentative,
                            temporary,
                        },
                    );
                }
                difference(before, self.owned(index))
            }
            Change::AddressGone { index, ip } => {
                let before = self.owned(index);
                if let Some(link) = self.links.get_mut(&index) {
                    link.addresses.remove(&ip.to_canonical());
                }
                difference(before, self.owned(index))
            }
            // Not filtered here: the table refuses a zero or group MAC and an address that is no
            // host's, whatever told it.
            Change::Neighbor {
                index,
                ip,
                mac,
                age,
            } => {
                let Some((interface, _)) = self.usable(index) else {
                    return Vec::new();
                };
                let origin = Origin::Reported {
                    by: Reporter::kernel(),
                    from: Listing::Neighbors,
                    on: Some(interface),
                };
                vec![Event::Seen(Sighting {
                    mac,
                    ip,
                    origin,
                    age,
                })]
            }
            Change::Whole => Vec::new(),
        }
    }

    /// Takes the interfaces as `now` has them, told again from nothing, and returns what that
    /// means for the table of hosts: only what differs from what it had.
    pub fn replace(&mut self, now: Links) -> Vec<Event> {
        let mut events = Vec::new();
        let indices: Vec<u32> = self.links.keys().copied().collect();
        for index in indices {
            let Some(after) = now.links.get(&index) else {
                events.extend(self.apply(Change::LinkGone { index }));
                continue;
            };
            let gone: Vec<IpAddr> = self.links[&index]
                .addresses
                .keys()
                .filter(|ip| !after.addresses.contains_key(ip))
                .copied()
                .collect();
            for ip in gone {
                events.extend(self.apply(Change::AddressGone { index, ip }));
            }
        }
        for (index, link) in now.links {
            events.extend(self.apply(Change::Link {
                index,
                name: link.name,
                mac: link.mac,
                up: link.up,
                loopback: link.loopback,
            }));
            for (ip, address) in link.addresses {
                events.extend(self.apply(Change::Address {
                    index,
                    ip,
                    prefix_len: address.prefix_len,
                    tentative: address.tentative,
                    temporary: address.temporary,
                }));
            }
        }
        events
    }

    /// The MACs of every interface, whether the discovery runs on it or not.
    fn macs(&self) -> std::collections::BTreeSet<Mac> {
        self.links
            .values()
            .filter(|link| !link.loopback)
            .filter_map(|link| link.mac)
            .filter(|mac| !mac.is_zero())
            .collect()
    }

    /// The MACs of every interface, told when they differ from `before`.
    fn macs_changed(&self, before: &std::collections::BTreeSet<Mac>) -> Option<Event> {
        let now = self.macs();
        (now != *before).then_some(Event::LocalMacs(now))
    }

    /// A new, empty set of interfaces, of the same selection.
    pub fn empty(&self) -> Links {
        Links::new(self.selection.clone())
    }

    /// The interfaces the discovery runs on, now.
    pub fn usable_links(&self) -> Vec<Link> {
        self.links
            .iter()
            .filter_map(|(index, state)| {
                let (interface, mac) = self.usable(*index)?;
                let addresses = state
                    .addresses
                    .iter()
                    .filter(|(_, a)| !a.tentative)
                    .map(|(ip, a)| (*ip, a.prefix_len))
                    .collect();
                let temporary = state
                    .addresses
                    .iter()
                    .filter(|(_, a)| !a.tentative && a.temporary)
                    .map(|(ip, _)| *ip)
                    .collect();
                Some(Link {
                    index: *index,
                    temporary,
                    interface,
                    mac,
                    addresses,
                })
            })
            .collect()
    }

    /// The interface of that index and its MAC, if the discovery runs on it: it is up, it is
    /// not the loopback, it has a MAC, and the configuration takes it.
    fn usable(&self, index: u32) -> Option<(Interface, Mac)> {
        let link = self.links.get(&index)?;
        let mac = link.mac.filter(|mac| !mac.is_zero())?;
        (link.up && !link.loopback && self.selection.takes(&link.name))
            .then(|| (Interface::new(&link.name), mac))
    }

    /// The addresses of the interface that are this machine's own for the table: those it can
    /// use. A tentative one is not its own yet: another host may have it.
    fn owned(&self, index: u32) -> Vec<Owned> {
        let Some((interface, mac)) = self.usable(index) else {
            return Vec::new();
        };
        let Some(link) = self.links.get(&index) else {
            return Vec::new();
        };
        link.addresses
            .iter()
            .filter(|(_, a)| !a.tentative)
            .map(|(ip, a)| Owned {
                mac,
                ip: *ip,
                on: interface.clone(),
                temporary: a.temporary,
                prefix_len: a.prefix_len,
            })
            .collect()
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Owned {
    mac: Mac,
    ip: IpAddr,
    on: Interface,
    temporary: bool,
    prefix_len: u8,
}

/// What the table is told when the own addresses of an interface went from `before` to `after`.
fn difference(before: Vec<Owned>, after: Vec<Owned>) -> Vec<Event> {
    let mut events = Vec::new();
    for gone in &before {
        // With another MAC or another name it is another record: the old one goes.
        if !after
            .iter()
            .any(|a| a.ip == gone.ip && a.mac == gone.mac && a.on == gone.on)
        {
            events.push(Event::OwnGone {
                ip: gone.ip,
                on: gone.on.clone(),
            });
        }
    }
    for own in after {
        if !before.contains(&own) {
            events.push(Event::Own {
                mac: own.mac,
                ip: own.ip,
                on: own.on,
                temporary: own.temporary,
                prefix_len: own.prefix_len,
            });
        }
    }
    events
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_interface_is_taken_by_its_name_or_the_start_of_it() {
        let selection = Selection {
            only: vec![],
            except: vec!["hassio".into(), "veth*".into()],
        };
        assert!(selection.takes("eth0") && !selection.takes("vethernet0x"));
        assert!(
            !selection.takes("veth3a1b2c")
                && !selection.takes("hassio")
                && selection.takes("hassio2")
        );
        let only = Selection {
            only: vec!["en*".into()],
            except: vec![],
        };
        assert!(only.takes("en0") && only.takes("enp0s1") && !only.takes("eth0"));
    }

    #[test]
    fn container_and_vm_links_are_left_out_unless_named() {
        let default = Selection::default();
        for name in [
            "docker0",
            "br-3f2a1b4c5d6e",
            "veth3a1b2c",
            "cni0",
            "podman0",
            "virbr0",
            "vnet3",
            "lxcbr0",
            "lxdbr0",
            "incusbr0",
            "hassio",
            "flannel.1",
            "cali1234",
            "cilium_host",
            "weave",
            "kube-ipvs0",
            "vboxnet0",
            "vmnet8",
        ] {
            assert!(!default.takes(name), "{name} is taken by default");
        }
        for name in [
            "eth0", "enp3s0", "wlan0", "en0", "br-lan", "br0", "bridge0", "lan",
        ] {
            assert!(default.takes(name), "{name} is left out by default");
        }
        let named = Selection {
            only: vec!["docker0".into(), "br-*".into()],
            except: vec![],
        };
        assert!(named.takes("docker0") && named.takes("br-3f2a1b4c5d6e"));
        assert!(!named.takes("veth1") && !named.takes("eth0"));
        let all = Selection {
            only: vec!["*".into()],
            except: vec!["veth*".into()],
        };
        assert!(all.takes("docker0") && all.takes("eth0") && !all.takes("veth1"));
    }

    #[test]
    fn a_pattern_is_a_shells() {
        for (pattern, name, takes) in [
            ("eth0", "eth0", true),
            ("eth0", "eth01", false),
            ("*", "", true),
            ("*0", "eth0", true),
            ("*0", "eth1", false),
            ("e*h*0", "eth0", true),
            ("e*h*0", "enp0", false),
            ("br-*-lan", "br-a1-lan", true),
            ("br-*-lan", "br-a1-wan", false),
            ("eth?", "eth1", true),
            ("eth?", "eth", false),
            ("eth?", "eth12", false),
            ("eth[01]", "eth1", true),
            ("eth[01]", "eth2", false),
            ("wlan[0-9]", "wlan7", true),
            ("wlan[0-9]", "wlanx", false),
            ("wlan[!0-9]", "wlanx", true),
            ("wlan[^0-9]", "wlan7", false),
            ("[a-cx]*", "xen0", true),
            ("[a-cx]*", "eth0", false),
            ("[\\]]", "]", true),
            ("[\\-]", "-", true),
            ("[a\\-z]", "b", false),
            ("eth\\*", "eth*", true),
            ("eth\\*", "eth0", false),
            ("eth\\?", "eth?", true),
            ("ve\\th", "veth", true),
            ("ethé", "ethé", true),
            ("eth[", "eth[", false),
        ] {
            assert_eq!(of(pattern, name), takes, "{pattern} of {name}");
        }
    }

    #[test]
    fn what_is_no_pattern_says_what_to_write() {
        assert!(check("eth[0-9]").is_ok() && check("*").is_ok() && check("").is_ok());
        for (pattern, said) in [
            ("eth[", "a [ is not closed by a ]"),
            ("eth[01", "a [ is not closed by a ]"),
            ("eth[0\\", "a [ is not closed by a ]"),
            ("eth\\", "it ends in a \\"),
            ("eth[]", "a [ ] has no character in it"),
            ("eth[!]", "a [ ] has no character in it"),
            ("eth[-0]", "a - in [ ] is not between two characters"),
            ("eth[0-]", "a - in [ ] is not between two characters"),
            ("eth[9-0]", "the range 9-0 in [ ] is backwards"),
        ] {
            let error = check(pattern).unwrap_err();
            assert!(error.starts_with(said), "{pattern}: {error}");
        }
    }

    use super::*;

    fn mac(last: u8) -> Mac {
        Mac::new([0x02, 0, 0, 0, 0, last])
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn link(index: u32, name: &str, up: bool) -> Change {
        Change::Link {
            index,
            name: name.into(),
            mac: Some(mac(1)),
            up,
            loopback: false,
        }
    }

    fn address(index: u32, text: &str, tentative: bool) -> Change {
        Change::Address {
            index,
            ip: ip(text),
            prefix_len: 64,
            tentative,
            temporary: false,
        }
    }

    /// The events, without the MACs of the interfaces, which a test of its own looks at.
    fn without_macs(events: Vec<Event>) -> Vec<Event> {
        events
            .into_iter()
            .filter(|event| !matches!(event, Event::LocalMacs(_)))
            .collect()
    }

    #[test]
    fn the_macs_of_every_interface_are_told_as_they_change_whether_it_runs_there_or_not() {
        let mut links = Links::new(Selection {
            only: vec!["eth0".into()],
            except: vec![],
        });
        let macs = |events: Vec<Event>| -> Vec<Vec<Mac>> {
            events
                .into_iter()
                .filter_map(|event| match event {
                    Event::LocalMacs(macs) => Some(macs.into_iter().collect()),
                    _ => None,
                })
                .collect()
        };
        let of = |index: u32, name: &str, up: bool| Change::Link {
            index,
            name: name.into(),
            mac: Some(mac(index as u8)),
            up,
            loopback: false,
        };
        assert_eq!(macs(links.apply(of(2, "eth0", true))), [vec![mac(2)]]);
        // Of an interface the discovery doesn't run on too.
        assert_eq!(
            macs(links.apply(of(3, "kvip", true))),
            [vec![mac(2), mac(3)]]
        );
        assert!(macs(links.apply(of(3, "kvip", false))).is_empty());
        assert_eq!(
            macs(links.apply(Change::LinkGone { index: 3 })),
            [vec![mac(2)]]
        );
    }

    fn told(events: &[Event]) -> Vec<String> {
        events
            .iter()
            .filter(|event| !matches!(event, Event::LocalMacs(_)))
            .map(|e| match e {
                Event::Own {
                    ip, on, temporary, ..
                } => format!(
                    "own {ip} on {on}{}",
                    if *temporary { " temporary" } else { "" }
                ),
                Event::OwnGone { ip, on } => format!("gone {ip} on {on}"),
                Event::Seen(s) => format!("seen {} at {} {}", s.ip, s.mac, s.origin),
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn an_address_is_own_once_its_interface_is_up_and_it_is_no_longer_tentative() {
        let mut links = Links::default();
        assert!(without_macs(links.apply(link(2, "eth0", false))).is_empty());
        assert!(without_macs(links.apply(address(2, "2001:db8::1", true))).is_empty());
        assert!(
            links.apply(link(2, "eth0", true)).is_empty(),
            "tentative still: another host may have it"
        );
        assert_eq!(
            told(&links.apply(address(2, "2001:db8::1", false))),
            ["own 2001:db8::1 on eth0"]
        );
        assert!(
            links.apply(address(2, "2001:db8::1", false)).is_empty(),
            "told again, nothing changed"
        );
        assert_eq!(links.usable_links()[0].addresses, [(ip("2001:db8::1"), 64)]);

        assert_eq!(
            told(&links.apply(link(2, "eth0", false))),
            ["gone 2001:db8::1 on eth0"]
        );
        assert!(links.usable_links().is_empty());
        assert_eq!(
            told(&links.apply(link(2, "eth0", true))),
            ["own 2001:db8::1 on eth0"]
        );
        assert_eq!(
            told(&links.apply(Change::AddressGone {
                index: 2,
                ip: ip("2001:db8::1")
            })),
            ["gone 2001:db8::1 on eth0"]
        );
        assert!(without_macs(links.apply(Change::LinkGone { index: 2 })).is_empty());
    }

    #[test]
    fn an_interface_that_goes_takes_its_addresses() {
        let mut links = Links::default();
        links.apply(link(2, "eth0", true));
        links.apply(address(2, "2001:db8::1", false));
        links.apply(address(2, "192.168.1.5", false));
        assert_eq!(
            told(&links.apply(Change::LinkGone { index: 2 })),
            ["gone 192.168.1.5 on eth0", "gone 2001:db8::1 on eth0"]
        );
    }

    #[test]
    fn a_temporary_address_is_told_as_one() {
        let mut links = Links::default();
        links.apply(link(2, "eth0", true));
        let change = Change::Address {
            index: 2,
            ip: ip("2001:db8::1"),
            prefix_len: 64,
            tentative: false,
            temporary: true,
        };
        assert_eq!(
            told(&links.apply(change)),
            ["own 2001:db8::1 on eth0 temporary"]
        );
    }

    #[test]
    fn an_interface_renamed_or_given_another_mac_has_its_addresses_again() {
        let mut links = Links::default();
        links.apply(link(2, "eth0", true));
        links.apply(address(2, "2001:db8::1", false));
        assert_eq!(
            told(&links.apply(link(2, "lan0", true))),
            ["gone 2001:db8::1 on eth0", "own 2001:db8::1 on lan0"]
        );
        let other = Change::Link {
            index: 2,
            name: "lan0".into(),
            mac: Some(mac(7)),
            up: true,
            loopback: false,
        };
        assert_eq!(
            told(&links.apply(other)),
            ["gone 2001:db8::1 on lan0", "own 2001:db8::1 on lan0"]
        );
    }

    #[test]
    fn the_discovery_runs_only_where_it_can_and_is_told_to() {
        let mut links = Links::new(Selection {
            only: vec![],
            except: vec!["docker0".into()],
        });
        links.apply(Change::Link {
            index: 1,
            name: "lo".into(),
            mac: Some(Mac::new([0; 6])),
            up: true,
            loopback: true,
        });
        links.apply(Change::Link {
            index: 3,
            name: "wg0".into(),
            mac: None,
            up: true,
            loopback: false,
        });
        links.apply(link(4, "docker0", true));
        links.apply(link(5, "eth0", true));
        for index in [1, 3, 4, 5] {
            links.apply(address(index, &format!("2001:db8:{index}::1"), false));
        }
        let usable: Vec<String> = links
            .usable_links()
            .iter()
            .map(|l| l.interface.to_string())
            .collect();
        assert_eq!(usable, ["eth0"]);

        let mut only = Links::new(Selection {
            only: vec!["eth1".into()],
            except: vec![],
        });
        only.apply(link(5, "eth0", true));
        only.apply(link(6, "eth1", true));
        assert_eq!(only.usable_links().len(), 1);

        let mut plain = Links::default();
        plain.apply(link(4, "docker0", true));
        plain.apply(link(5, "eth0", true));
        assert!(
            plain.apply(address(4, "172.17.0.1", false)).is_empty(),
            "a bridge of containers is not a LAN"
        );
        let usable: Vec<String> = plain
            .usable_links()
            .iter()
            .map(|l| l.interface.to_string())
            .collect();
        assert_eq!(usable, ["eth0"]);
        let mut named = Links::new(Selection {
            only: vec!["docker0".into()],
            except: vec![],
        });
        named.apply(link(4, "docker0", true));
        assert_eq!(
            told(&named.apply(address(4, "172.17.0.1", false))),
            ["own 172.17.0.1 on docker0"]
        );
    }

    #[test]
    fn the_systems_neighbors_are_reported_on_their_interface() {
        let mut links = Links::default();
        let neighbor = |index| Change::Neighbor {
            index,
            ip: ip("2001:db8::9"),
            mac: mac(9),
            age: Duration::from_secs(3),
        };
        assert!(
            links.apply(neighbor(2)).is_empty(),
            "of an interface the discovery doesn't run on"
        );
        links.apply(link(2, "eth0", true));
        assert_eq!(
            told(&links.apply(neighbor(2))),
            ["seen 2001:db8::9 at 02:00:00:00:00:09 reported by kernel from neighbors on eth0"]
        );
    }

    #[test]
    fn a_neighbor_is_of_the_networks_of_the_interface() {
        let link = Link {
            index: 2,
            temporary: Vec::new(),
            interface: Interface::new("eth0"),
            mac: mac(1),
            addresses: vec![(ip("2001:db8:1::1"), 64), (ip("192.168.1.5"), 24)],
        };
        assert!(link.on_link(ip("2001:db8:1::ffff")));
        assert!(link.on_link(ip("fe80::1234")));
        assert!(link.on_link(ip("192.168.1.200")));
        assert!(!link.on_link(ip("2001:db8:2::1")));
        assert!(!link.on_link(ip("192.168.2.1")));
        assert!(!link.on_link(ip("2606:4700::1111")));
    }

    #[test]
    fn links_told_again_from_nothing_change_only_what_differs() {
        let mut links = Links::default();
        links.apply(link(2, "eth0", true));
        links.apply(address(2, "2001:db8::1", false));
        links.apply(address(2, "2001:db8::2", false));
        links.apply(link(3, "eth1", true));
        links.apply(address(3, "2001:db8:3::1", false));
        let before = links.usable_links();

        let mut same = links.empty();
        same.apply(link(3, "eth1", true));
        same.apply(address(3, "2001:db8:3::1", false));
        same.apply(link(2, "eth0", true));
        same.apply(address(2, "2001:db8::2", false));
        same.apply(address(2, "2001:db8::1", false));
        assert!(without_macs(links.replace(same)).is_empty());
        assert_eq!(links.usable_links(), before);

        let mut now = links.empty();
        now.apply(link(2, "eth0", true));
        now.apply(address(2, "2001:db8::1", false));
        now.apply(address(2, "2001:db8::9", false));
        now.apply(link(4, "eth2", true));
        assert_eq!(
            told(&links.replace(now)),
            [
                "gone 2001:db8::2 on eth0",
                "gone 2001:db8:3::1 on eth1",
                "own 2001:db8::9 on eth0",
            ]
        );
        let names: Vec<String> = links
            .usable_links()
            .iter()
            .map(|l| l.interface.to_string())
            .collect();
        assert_eq!(names, ["eth0", "eth2"]);
    }

    #[test]
    fn what_comes_back_soon_after_its_sweep_is_not_swept_again() {
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let mut swept = Swept::default();
        assert!(swept.first(1, at(0)), "new");
        assert!(!swept.first(1, at(0)), "still there");
        assert!(!swept.first(1, at(600)), "there all along, however long");

        swept.mark(1, at(600));
        swept.keep(|_| false, at(610));
        assert!(!swept.first(1, at(620)), "back 20 s after its sweep");
        swept.keep(|_| false, at(630));
        assert!(swept.first(1, at(600) + SWEPT_AGAIN), "back a minute after");

        swept.keep(|_| false, at(800));
        assert!(
            swept.at.is_empty(),
            "forgotten once it would be swept again"
        );
        assert!(swept.first(1, at(800)));
    }
}
