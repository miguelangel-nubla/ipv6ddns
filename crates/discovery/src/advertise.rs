//! Router advertisements of this machine's encrypted DNS resolvers, by Discovery of
//! Network-designated Resolvers (DNR, RFC 9463, section 6): a host of the link takes the
//! resolvers of every router that advertises them, so a machine that is no router can tell its
//! own beside the link's routers, which say nothing of them.
//!
//! What it sends is a router advertisement of the DNR options alone: with a router lifetime
//! of zero, it is no default router, and with no network and no hop limit, it changes nothing
//! else of what the hosts have of the link's routers. Its flags of DHCPv6 are the link's
//! routers' own, which a host takes of the last advertisement it heard.
//!
//! It is sent as RFC 4861 has a router send them: three at first, 16 seconds apart, then once
//! every one to three minutes, and to a host that asks for the routers' advertisements, as one
//! does when it comes to the link, at once, though no more often than every three seconds.
//! A resolver told is used for ten minutes after the last advertisement, and one no longer
//! told, as when ipv6ddns stops, is sent once more with a lifetime of zero, so the hosts drop
//! it at once.

// Sent by the NDP worker of Linux and macOS alone: elsewhere, its types are the report's.
#![cfg_attr(
    not(any(target_os = "linux", target_vendor = "apple")),
    allow(dead_code)
)]

use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime};

use crate::Mac;
use crate::links::Link;
use crate::wire::icmp6::{Dnr, Flags, dnr_option, router_advertisement};

/// How long a host uses a resolver after the last advertisement of it.
pub const LIFETIME: Duration = Duration::from_secs(600);
/// The first advertisements, and how far apart.
const INITIAL: u8 = 3;
const INITIAL_INTERVAL: Duration = Duration::from_secs(16);
/// How far apart the others are, at random between the two.
const LEAST_INTERVAL: Duration = Duration::from_secs(60);
const MOST_INTERVAL: Duration = Duration::from_secs(180);
/// No two advertisements of one interface are nearer.
const LEAST_APART: Duration = Duration::from_secs(3);
/// How long the first advertisement of an interface waits for its routers' flags of DHCPv6,
/// which the discovery asks them for as it starts: sent without them, it would turn off the
/// DHCPv6 of the clients of a network that uses it, as they take the flags of the last.
const ROUTERS_WAIT: Duration = Duration::from_secs(4);

/// What a listener tells, as ipv6ddns has it of its encrypted entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub listener: String,
    /// The interfaces it is told on, by name: none written, those of the listener's addresses.
    pub interfaces: Vec<String>,
    /// The addresses told: none written, the listener's own on each interface.
    pub addresses: Vec<Ipv6Addr>,
    /// Where the listener's encrypted entries listen.
    pub at: Vec<Place>,
    /// Its resolvers, told with the addresses of each interface: none, of one that serves
    /// nothing encrypted yet, as before its certificate is got.
    pub instances: Vec<Instance>,
}

/// Where an encrypted entry listens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// Every address of the machine.
    Every,
    Address(Ipv6Addr),
}

/// A resolver of a listener, without its addresses.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub priority: u16,
    pub name: String,
    pub alpn: Vec<String>,
    pub port: Option<u16>,
    pub dohpath: Option<String>,
}

/// How a listener is told on an interface, for the report: or why it isn't.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advertising {
    pub listener: String,
    /// None, of a listener that is told on no interface.
    pub interface: Option<String>,
    pub told: Vec<Dnr>,
    /// How many advertisements were sent on the interface, and when the last one was.
    pub sent: u64,
    pub last: Option<SystemTime>,
    /// How many hosts asked for the advertisements.
    pub solicited: u64,
    pub problem: Option<String>,
}

/// What one interface is told, and of which listener each resolver is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Planned {
    pub listener: String,
    pub link: Option<(u32, String)>,
    pub told: Vec<Dnr>,
    pub problem: Option<String>,
}

fn told_address(ip: &Ipv6Addr) -> bool {
    !ip.is_unicast_link_local() && !ip.is_multicast() && !ip.is_loopback() && !ip.is_unspecified()
}

/// The listener's own addresses on the link that are told: its addresses there that don't
/// change, those of a ULA if it has any, as a provider's prefix can change and a ULA can't.
fn own(link: &Link, at: &[Place]) -> Vec<Ipv6Addr> {
    let listened: Vec<Ipv6Addr> = link
        .addresses
        .iter()
        .filter_map(|(ip, _)| match ip {
            IpAddr::V6(v6) => Some(*v6),
            IpAddr::V4(_) => None,
        })
        .filter(|v6| told_address(v6) && !link.temporary.contains(&IpAddr::V6(*v6)))
        .filter(|v6| {
            at.iter().any(|place| match place {
                Place::Every => true,
                Place::Address(address) => address == v6,
            })
        })
        .collect();
    let ula: Vec<Ipv6Addr> = listened
        .iter()
        .copied()
        .filter(Ipv6Addr::is_unique_local)
        .collect();
    if ula.is_empty() { listened } else { ula }
}

/// What each interface is told of each listener, and what can't be told.
pub(crate) fn plan(announcements: &[Announcement], links: &[Link]) -> Vec<Planned> {
    let mut planned = Vec::new();
    for announcement in announcements {
        let none = |problem: String| Planned {
            listener: announcement.listener.clone(),
            link: None,
            told: Vec::new(),
            problem: Some(problem),
        };
        if announcement.instances.is_empty() {
            planned.push(none(
                "it serves nothing encrypted yet, as before its certificate is got".to_string(),
            ));
            continue;
        }
        let chosen: Vec<&Link> = if announcement.interfaces.is_empty() {
            links
                .iter()
                .filter(|link| {
                    !own(link, &announcement.at).is_empty()
                        || (!announcement.addresses.is_empty()
                            && announcement.at.contains(&Place::Every))
                })
                .collect()
        } else {
            for name in &announcement.interfaces {
                if !links.iter().any(|link| link.interface.name() == name) {
                    planned.push(none(format!(
                        "{name} is no interface the discovery runs on now: one that is down, has no MAC, or isn't of discovery.interfaces"
                    )));
                }
            }
            links
                .iter()
                .filter(|link| {
                    announcement
                        .interfaces
                        .iter()
                        .any(|name| link.interface.name() == name)
                })
                .collect()
        };
        if chosen.is_empty() && announcement.interfaces.is_empty() {
            planned.push(none(
                "no interface has an IPv6 address it listens on: write its interfaces and addresses".to_string(),
            ));
        }
        for link in chosen {
            let addresses = if announcement.addresses.is_empty() {
                own(link, &announcement.at)
            } else {
                announcement.addresses.clone()
            };
            let interface = link.interface.name().to_string();
            if addresses.is_empty() {
                planned.push(Planned {
                    listener: announcement.listener.clone(),
                    link: Some((link.index, interface.clone())),
                    told: Vec::new(),
                    problem: Some(format!(
                        "{interface} has no IPv6 address it listens on that is told: one of a network, not temporary; write its addresses"
                    )),
                });
                continue;
            }
            let told = announcement
                .instances
                .iter()
                .map(|instance| Dnr {
                    priority: instance.priority,
                    name: instance.name.clone(),
                    addresses: addresses.clone(),
                    alpn: instance.alpn.clone(),
                    port: instance.port,
                    dohpath: instance.dohpath.clone(),
                })
                .collect();
            planned.push(Planned {
                listener: announcement.listener.clone(),
                link: Some((link.index, interface)),
                told,
                problem: None,
            });
        }
    }
    planned
}

/// An advertisement to send.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Send {
    pub index: u32,
    /// The link-local address it goes from, as every router advertisement does.
    pub from: Ipv6Addr,
    pub packet: Vec<u8>,
}

struct LinkState {
    interface: String,
    mac: Mac,
    from: Option<Ipv6Addr>,
    /// Each resolver told, with its listener.
    told: Vec<(String, Dnr)>,
    /// Those told no longer, sent once with a lifetime of zero.
    withdrawn: Vec<Dnr>,
    next: Instant,
    /// Until when nothing is sent, as its routers' flags are not heard yet.
    hold: Option<Instant>,
    initial: u8,
    last: Option<(Instant, SystemTime)>,
    sent: u64,
    solicited: u64,
}

/// The advertisements of every interface: when each is due, and what it has.
#[derive(Default)]
pub(crate) struct Advertiser {
    links: BTreeMap<u32, LinkState>,
    /// What can't be told, of the last plan.
    problems: Vec<Planned>,
    /// Whether it can send at all: not without a raw socket.
    unable: Option<String>,
    /// The flags of DHCPv6 the routers of each interface said last, by its index.
    flags: BTreeMap<u32, Flags>,
}

/// A time between the two, at random.
fn between(least: Duration, most: Duration) -> Duration {
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u8(0);
    let spread = most.saturating_sub(least).as_millis().max(1);
    least + Duration::from_millis((u128::from(hasher.finish()) % spread) as u64)
}

impl Advertiser {
    /// One that can't send, and says why in its status.
    pub fn unable(why: String) -> Self {
        Self {
            unable: Some(why),
            ..Self::default()
        }
    }

    /// Takes in a router's advertisement heard on the interface: what is sent there says its
    /// flags of DHCPv6. Only a router's that is one, a default router or one that tells a
    /// network: another of ipv6ddns's, or this one's, says neither.
    pub fn heard(&mut self, index: u32, flags: Flags, now: Instant) {
        self.flags.insert(index, flags);
        // What waited for them goes now.
        if let Some(state) = self.links.get_mut(&index)
            && state.hold.take().is_some()
        {
            state.next = state.next.min(now);
        }
    }

    /// Whether any interface is told something, or was and isn't withdrawn yet.
    #[cfg(test)]
    pub fn advertises(&self) -> bool {
        !self.links.is_empty()
    }

    /// The interfaces it advertises on: those whose hosts' solicitations it hears.
    pub fn indexes(&self) -> impl Iterator<Item = u32> + '_ {
        self.links.keys().copied()
    }

    /// Takes the plan as the announcements and the links are now.
    pub fn update(&mut self, announcements: &[Announcement], links: &[Link], now: Instant) {
        let planned = plan(announcements, links);
        let mut by_link: BTreeMap<u32, Vec<(String, Dnr)>> = BTreeMap::new();
        self.problems.clear();
        for planned in planned {
            match (&planned.link, planned.problem.is_some()) {
                (Some((index, _)), false) => by_link.entry(*index).or_default().extend(
                    planned
                        .told
                        .into_iter()
                        .map(|dnr| (planned.listener.clone(), dnr)),
                ),
                _ => self.problems.push(planned),
            }
        }
        // An interface that went can't be told anything any more.
        self.links
            .retain(|index, _| links.iter().any(|link| link.index == *index));
        for link in links {
            let told = by_link.remove(&link.index).unwrap_or_default();
            let from = link.addresses.iter().find_map(|(ip, _)| match ip {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(*v6),
                _ => None,
            });
            match self.links.get_mut(&link.index) {
                None if told.is_empty() => {}
                None => {
                    let hold = (!self.flags.contains_key(&link.index)).then(|| now + ROUTERS_WAIT);
                    self.links.insert(
                        link.index,
                        LinkState {
                            interface: link.interface.name().to_string(),
                            mac: link.mac,
                            from,
                            told,
                            withdrawn: Vec::new(),
                            next: hold.unwrap_or(now),
                            hold,
                            initial: INITIAL,
                            last: None,
                            sent: 0,
                            solicited: 0,
                        },
                    );
                }
                Some(state) => {
                    // Its address of the link can be sent from now: what waited for it goes.
                    if state.from.is_none() && from.is_some() {
                        state.next = soon(state, now);
                    }
                    state.from = from;
                    state.mac = link.mac;
                    if state.told != told {
                        let gone = state
                            .told
                            .iter()
                            .map(|(_, dnr)| dnr)
                            .filter(|dnr| !told.iter().any(|(_, now)| now == *dnr))
                            .cloned();
                        state.withdrawn.extend(gone);
                        state.told = told;
                        state.next = soon(state, now);
                    }
                }
            }
        }
    }

    /// A host on the interface of that index asked for the advertisements.
    pub fn solicited(&mut self, index: u32, now: Instant) {
        if let Some(state) = self.links.get_mut(&index)
            && !state.told.is_empty()
        {
            state.solicited += 1;
            state.next = state
                .next
                .min(soon(state, now))
                .max(state.hold.unwrap_or(now));
        }
    }

    /// When the next advertisement is due: none, of none to send.
    pub fn due(&self) -> Option<Instant> {
        if self.unable.is_some() {
            return None;
        }
        self.links.values().map(|state| state.next).min()
    }

    /// The advertisements due at `now`.
    pub fn take(&mut self, now: Instant) -> Vec<Send> {
        let mut sends = Vec::new();
        if self.unable.is_some() {
            return sends;
        }
        for (index, state) in &mut self.links {
            if state.next > now {
                continue;
            }
            match state.hold {
                Some(hold) if hold > now => {
                    state.next = hold;
                    continue;
                }
                Some(_) => state.hold = None,
                None => {}
            }
            let Some(from) = state.from else {
                // Every interface of IPv6 has one, which it may still be checking: it is sent
                // as the interface has it, and tried again in a while if nothing says so.
                state.next = now + LEAST_INTERVAL;
                continue;
            };
            // What is withdrawn first: a client that keys a resolver by less than the whole
            // option takes the one told again after it, and keeps it.
            let options: Vec<Vec<u8>> = state
                .withdrawn
                .drain(..)
                .filter_map(|dnr| dnr_option(&dnr, Duration::ZERO))
                .chain(
                    state
                        .told
                        .iter()
                        .filter_map(|(_, dnr)| dnr_option(dnr, LIFETIME)),
                )
                .collect();
            if !options.is_empty() {
                sends.push(Send {
                    index: *index,
                    from,
                    packet: router_advertisement(
                        &options,
                        state.mac,
                        self.flags.get(index).copied().unwrap_or_default(),
                    ),
                });
                state.sent += 1;
                state.last = Some((now, SystemTime::now()));
            }
            state.next = if state.initial > 1 {
                state.initial -= 1;
                now + INITIAL_INTERVAL
            } else {
                state.initial = 0;
                now + between(LEAST_INTERVAL, MOST_INTERVAL)
            };
        }
        // An interface told nothing any more, once it is told so, is done with.
        self.links
            .retain(|_, state| !state.told.is_empty() || !state.withdrawn.is_empty());
        sends
    }

    /// The advertisements that withdraw everything told, as ipv6ddns stops.
    pub fn stop(&mut self) -> Vec<Send> {
        if self.unable.is_some() {
            return Vec::new();
        }
        let mut sends = Vec::new();
        for (index, state) in std::mem::take(&mut self.links) {
            let Some(from) = state.from else { continue };
            let options: Vec<Vec<u8>> = state
                .told
                .iter()
                .map(|(_, dnr)| dnr)
                .chain(state.withdrawn.iter())
                .filter_map(|dnr| dnr_option(dnr, Duration::ZERO))
                .collect();
            if !options.is_empty() {
                sends.push(Send {
                    index,
                    from,
                    packet: router_advertisement(
                        &options,
                        state.mac,
                        self.flags.get(&index).copied().unwrap_or_default(),
                    ),
                });
            }
        }
        sends
    }

    /// What is told on each interface, and what can't be, for the report.
    pub fn status(&self) -> Vec<Advertising> {
        let mut status: Vec<Advertising> = Vec::new();
        for state in self.links.values() {
            let mut listeners: Vec<&String> =
                state.told.iter().map(|(listener, _)| listener).collect();
            listeners.dedup();
            for listener in listeners {
                status.push(Advertising {
                    listener: listener.clone(),
                    interface: Some(state.interface.clone()),
                    told: state
                        .told
                        .iter()
                        .filter(|(of, _)| of == listener)
                        .map(|(_, dnr)| dnr.clone())
                        .collect(),
                    sent: state.sent,
                    last: state.last.map(|(_, at)| at),
                    solicited: state.solicited,
                    problem: self.unable.clone().or_else(|| {
                        state.from.is_none().then(|| {
                            format!(
                                "{} has no link-local address yet to send from",
                                state.interface
                            )
                        })
                    }),
                });
            }
        }
        status.extend(self.problems.iter().map(|planned| Advertising {
            listener: planned.listener.clone(),
            interface: planned.link.as_ref().map(|(_, name)| name.clone()),
            told: Vec::new(),
            sent: 0,
            last: None,
            solicited: 0,
            problem: planned.problem.clone(),
        }));
        status.sort_by(|a, b| (&a.listener, &a.interface).cmp(&(&b.listener, &b.interface)));
        status
    }
}

/// As soon as the interface may have another advertisement.
fn soon(state: &LinkState, now: Instant) -> Instant {
    match state.last {
        Some((last, _)) => now.max(last + LEAST_APART),
        None => now,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Interface;

    fn link(index: u32, name: &str, addresses: &[&str]) -> Link {
        Link {
            index,
            temporary: Vec::new(),
            interface: Interface::new(name),
            mac: Mac::new([2, 0, 0, 0, 0, index as u8]),
            addresses: addresses.iter().map(|a| (a.parse().unwrap(), 64)).collect(),
        }
    }

    fn instance() -> Instance {
        Instance {
            priority: 1,
            name: "dns.lan.example.com".to_string(),
            alpn: vec!["h2".to_string(), "dot".to_string()],
            port: None,
            dohpath: Some("/dns-query{?dns}".to_string()),
        }
    }

    fn announcement(at: Vec<Place>) -> Announcement {
        Announcement {
            listener: "lan".to_string(),
            interfaces: Vec::new(),
            addresses: Vec::new(),
            at,
            instances: vec![instance()],
        }
    }

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    #[test]
    fn of_every_address_it_tells_each_interfaces_ula_and_not_its_global_temporary_or_link_local_one()
     {
        let mut eth0 = link(
            2,
            "eth0",
            &["fe80::1", "2001:db8::1", "fd00::53", "192.168.1.2"],
        );
        eth0.temporary.push("fd00::9999".parse().unwrap());
        eth0.addresses.push(("fd00::9999".parse().unwrap(), 64));
        let eth1 = link(3, "eth1", &["fe80::2", "2001:db8:1::1"]);
        let v4 = link(4, "eth2", &["192.168.2.2"]);
        let planned = plan(&[announcement(vec![Place::Every])], &[eth0, eth1, v4]);
        assert_eq!(planned.len(), 2, "{planned:?}");
        assert_eq!(planned[0].link, Some((2, "eth0".to_string())));
        assert_eq!(planned[0].told[0].addresses, vec![v6("fd00::53")]);
        // Without a ULA, the global one.
        assert_eq!(planned[1].told[0].addresses, vec![v6("2001:db8:1::1")]);
    }

    #[test]
    fn of_one_address_it_tells_that_one_on_its_interface_alone() {
        let links = [
            link(2, "eth0", &["fe80::1", "2001:db8::53", "fd00::1"]),
            link(3, "eth1", &["fe80::2", "fd01::1"]),
        ];
        let planned = plan(
            &[announcement(vec![Place::Address(v6("2001:db8::53"))])],
            &links,
        );
        assert_eq!(planned.len(), 1);
        assert_eq!(planned[0].link, Some((2, "eth0".to_string())));
        assert_eq!(planned[0].told[0].addresses, vec![v6("2001:db8::53")]);
    }

    #[test]
    fn interfaces_and_addresses_written_are_told_as_written_and_a_missing_one_says_so() {
        let mut written = announcement(vec![Place::Address(v6("fd00::75"))]);
        written.interfaces = vec!["eth1".to_string(), "wlan0".to_string()];
        written.addresses = vec![v6("fd00::53")];
        let links = [
            link(2, "eth0", &["fe80::1", "fd00::75"]),
            link(3, "eth1", &["fe80::2"]),
        ];
        let planned = plan(&[written], &links);
        assert_eq!(planned.len(), 2, "{planned:?}");
        assert!(
            planned[0]
                .problem
                .as_deref()
                .unwrap()
                .starts_with("wlan0 is no interface")
        );
        assert_eq!(planned[1].link, Some((3, "eth1".to_string())));
        assert_eq!(planned[1].told[0].addresses, vec![v6("fd00::53")]);
    }

    #[test]
    fn nothing_is_planned_without_an_address_or_before_the_certificate() {
        let links = [link(2, "eth0", &["fe80::1", "192.168.1.2"])];
        let planned = plan(&[announcement(vec![Place::Every])], &links);
        assert!(
            planned[0]
                .problem
                .as_deref()
                .unwrap()
                .starts_with("no interface has an IPv6 address")
        );
        let mut waiting = announcement(vec![Place::Every]);
        waiting.instances.clear();
        let planned = plan(&[waiting], &links);
        assert!(
            planned[0]
                .problem
                .as_deref()
                .unwrap()
                .contains("certificate")
        );
    }

    fn told_lifetimes(packet: &[u8]) -> Vec<u32> {
        let mut lifetimes = Vec::new();
        let mut at = 16;
        while at + 8 <= packet.len() {
            let length = usize::from(packet[at + 1]) * 8;
            if packet[at] == 144 {
                lifetimes.push(u32::from_be_bytes(
                    packet[at + 4..at + 8].try_into().unwrap(),
                ));
            }
            at += length.max(8);
        }
        lifetimes
    }

    #[test]
    fn it_sends_three_at_first_then_every_minute_or_three_answers_a_host_and_withdraws_at_the_end()
    {
        let start = Instant::now();
        let links = [link(2, "eth0", &["fe80::1", "fd00::53"])];
        let announcements = [announcement(vec![Place::Every])];
        let mut advertiser = Advertiser::default();
        // Its routers were heard: nothing waits for them.
        advertiser.heard(2, Flags::default(), start);
        advertiser.update(&announcements, &links, start);
        assert_eq!(advertiser.due(), Some(start));
        let sent = advertiser.take(start);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].from, v6("fe80::1"));
        assert_eq!(told_lifetimes(&sent[0].packet), vec![600]);
        assert_eq!(advertiser.due(), Some(start + INITIAL_INTERVAL));
        let second = start + INITIAL_INTERVAL;
        assert_eq!(advertiser.take(second).len(), 1);
        let third = second + INITIAL_INTERVAL;
        assert_eq!(advertiser.take(third).len(), 1);
        let next = advertiser.due().unwrap();
        assert!(next >= third + LEAST_INTERVAL && next <= third + MOST_INTERVAL);
        // Nothing before it is due.
        assert!(advertiser.take(third + Duration::from_secs(1)).is_empty());

        // A host that asks is answered at once, but not nearer than three seconds to the last.
        advertiser.solicited(2, third + Duration::from_secs(1));
        assert_eq!(advertiser.due(), Some(third + LEAST_APART));
        assert_eq!(advertiser.take(third + LEAST_APART).len(), 1);
        let status = advertiser.status();
        assert_eq!((status[0].sent, status[0].solicited), (4, 1));

        // At the end, everything with a lifetime of zero.
        let last = advertiser.stop();
        assert_eq!(told_lifetimes(&last[0].packet), vec![0]);
        assert!(!advertiser.advertises());
    }

    #[test]
    fn what_is_sent_has_the_flags_of_dhcpv6_of_the_links_routers() {
        let start = Instant::now();
        let links = [link(2, "eth0", &["fe80::1", "fd00::53"])];
        let announcements = vec![announcement(vec![Place::Every])];
        let managed = Flags {
            managed: true,
            other: true,
        };
        // The first waits for the routers' flags, and goes once they are heard.
        let mut advertiser = Advertiser::default();
        advertiser.update(&announcements, &links, start);
        assert!(advertiser.take(start).is_empty());
        assert_eq!(advertiser.due(), Some(start + ROUTERS_WAIT));
        let heard = start + Duration::from_secs(1);
        advertiser.heard(2, managed, heard);
        assert_eq!(advertiser.due(), Some(heard));
        assert_eq!(advertiser.take(heard)[0].packet[5], 0xc0);
        // The withdrawal at the stop has them too.
        assert_eq!(advertiser.stop()[0].packet[5], 0xc0);

        // Of a link whose routers say nothing, after the wait: none said.
        let mut advertiser = Advertiser::default();
        advertiser.update(&announcements, &links, start);
        assert_eq!(advertiser.take(start + ROUTERS_WAIT)[0].packet[5], 0);
        // A link heard before has them at once.
        let mut advertiser = Advertiser::default();
        advertiser.heard(2, managed, start);
        advertiser.update(&announcements, &links, start);
        assert_eq!(advertiser.take(start)[0].packet[5], 0xc0);
    }

    #[test]
    fn a_resolver_no_longer_told_is_withdrawn_once_and_an_interface_told_nothing_is_let_go() {
        let start = Instant::now();
        let links = [link(2, "eth0", &["fe80::1", "fd00::53"])];
        let mut announcements = vec![announcement(vec![Place::Every])];
        let mut advertiser = Advertiser::default();
        // Its routers were heard: nothing waits for them.
        advertiser.heard(2, Flags::default(), start);
        advertiser.update(&announcements, &links, start);
        advertiser.take(start);
        // Its certificate is for another name now.
        announcements[0].instances[0].name = "dns2.lan.example.com".to_string();
        let later = start + Duration::from_secs(1);
        advertiser.update(&announcements, &links, later);
        assert_eq!(advertiser.due(), Some(start + LEAST_APART));
        let sent = advertiser.take(start + LEAST_APART);
        assert_eq!(
            told_lifetimes(&sent[0].packet),
            vec![0, 600],
            "the old one withdrawn before the new one is told"
        );
        let next = advertiser.due().unwrap();
        assert_eq!(told_lifetimes(&advertiser.take(next)[0].packet), vec![600]);

        // The listener no longer announces: one last advertisement, and then none.
        announcements.clear();
        let much_later = next + Duration::from_secs(1);
        advertiser.update(&announcements, &links, much_later);
        let due = advertiser.due().unwrap();
        assert_eq!(told_lifetimes(&advertiser.take(due)[0].packet), vec![0]);
        assert!(!advertiser.advertises());
        assert_eq!(advertiser.due(), None);
    }

    #[test]
    fn it_sends_as_soon_as_the_interface_has_its_address_of_the_link() {
        let start = Instant::now();
        let announcements = [announcement(vec![Place::Every])];
        let mut advertiser = Advertiser::default();
        // Its routers were heard: nothing waits for them.
        advertiser.heard(2, Flags::default(), start);
        advertiser.update(&announcements, &[link(2, "eth0", &["fd00::53"])], start);
        assert!(advertiser.take(start).is_empty());
        assert_eq!(
            advertiser.status()[0].problem.as_deref(),
            Some("eth0 has no link-local address yet to send from")
        );
        let later = start + Duration::from_secs(1);
        advertiser.update(
            &announcements,
            &[link(2, "eth0", &["fe80::1", "fd00::53"])],
            later,
        );
        assert_eq!(advertiser.due(), Some(later));
        assert_eq!(advertiser.take(later).len(), 1);
    }

    #[test]
    fn one_that_cant_send_says_why_and_sends_nothing() {
        let links = [link(2, "eth0", &["fe80::1", "fd00::53"])];
        let mut advertiser = Advertiser::unable("it needs a raw socket".to_string());
        advertiser.update(&[announcement(vec![Place::Every])], &links, Instant::now());
        assert_eq!(advertiser.due(), None);
        assert!(advertiser.stop().is_empty());
        assert_eq!(
            advertiser.status()[0].problem.as_deref(),
            Some("it needs a raw socket")
        );
    }
}
