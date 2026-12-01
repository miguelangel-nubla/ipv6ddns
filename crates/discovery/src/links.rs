//! This machine's interfaces, with their addresses: which of them the discovery runs on, and
//! what the system's changes of them mean for the table of hosts.
//!
//! The system tells the changes, as [`Change`]s: see `sys`. Nothing here asks it.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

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
}

/// Which interfaces the discovery runs on, each a name, or the start of names with a `*`
/// after it, as `veth*` for every interface whose name starts with `veth`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Selection {
    /// These alone, when there are any.
    pub only: Vec<String>,
    /// All but these.
    pub except: Vec<String>,
}

/// Whether a name is that of a pattern.
fn of(pattern: &str, name: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(start) => name.starts_with(start),
        None => pattern == name,
    }
}

impl Selection {
    fn takes(&self, name: &str) -> bool {
        (self.only.is_empty() || self.only.iter().any(|n| of(n, name)))
            && !self.except.iter().any(|n| of(n, name))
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
                difference(before, self.owned(index))
            }
            Change::LinkGone { index } => {
                let before = self.owned(index);
                self.links.remove(&index);
                difference(before, Vec::new())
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
        }
    }

    /// Forgets every interface, and returns what that means for the table of hosts.
    pub fn clear(&mut self) -> Vec<Event> {
        let indices: Vec<u32> = self.links.keys().copied().collect();
        indices
            .into_iter()
            .flat_map(|index| self.apply(Change::LinkGone { index }))
            .collect()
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
                Some(Link {
                    index: *index,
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

    fn told(events: &[Event]) -> Vec<String> {
        events
            .iter()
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
        assert!(links.apply(link(2, "eth0", false)).is_empty());
        assert!(links.apply(address(2, "2001:db8::1", true)).is_empty());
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
        assert!(links.apply(Change::LinkGone { index: 2 }).is_empty());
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
}
