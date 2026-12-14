//! Router advertisements announcing this machine's encrypted DNS resolvers, using Discovery of
//! Network-designated Resolvers (DNR, RFC 9463, section 6). A host on the link takes the resolvers
//! of every router that advertises them, so a machine that isn't a router can announce its own
//! alongside the link's routers, which announce none.
//!
//! It sends a router advertisement containing only the DNR options: with a router lifetime of zero
//! it is not a default router, and with no prefix and no hop limit it changes nothing else hosts
//! know about the link's routers. Its DHCPv6 flags copy the link's routers' flags, since a host
//! takes them from the last advertisement it heard.
//!
//! It is sent on the schedule RFC 4861 gives routers: three at first, 16 seconds apart, then once
//! every one to three minutes, and at once to a host that solicits routers, as a host does when it
//! joins the link, though no more often than every three seconds. A resolver is used for ten
//! minutes after the last advertisement. One no longer announced, for example when ipv6ddns stops,
//! is sent once more with a lifetime of zero, so hosts drop it at once.

// Sent only by the NDP worker on Linux and macOS: elsewhere, only its types are used, for the
// report.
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

/// How long a host uses a resolver after its last advertisement.
pub const LIFETIME: Duration = Duration::from_secs(600);
/// The initial advertisements, and their spacing.
const INITIAL: u8 = 3;
const INITIAL_INTERVAL: Duration = Duration::from_secs(16);
/// The spacing of the rest, random between the two.
const LEAST_INTERVAL: Duration = Duration::from_secs(60);
const MOST_INTERVAL: Duration = Duration::from_secs(180);
/// The minimum time between two advertisements on one interface.
const LEAST_APART: Duration = Duration::from_secs(3);
/// How long an interface's first advertisement waits for its routers' DHCPv6 flags, which the
/// discovery solicits at start. Sent without them, it would turn off DHCPv6 for clients of a
/// network that uses it, since they take the flags of the last advertisement.
const ROUTERS_WAIT: Duration = Duration::from_secs(4);

/// What a listener announces, built from its encrypted entries.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Announcement {
    pub listener: String,
    /// The interfaces it is announced on, by name. None configured: those of the listener's
    /// addresses.
    pub interfaces: Vec<String>,
    /// The addresses announced. None configured: the listener's own on each interface.
    pub addresses: Vec<Ipv6Addr>,
    /// Where the listener's encrypted entries listen.
    pub at: Vec<Place>,
    /// Its resolvers, announced with each interface's addresses. None for a listener that serves
    /// nothing encrypted yet, such as before its certificate is obtained.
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

/// How a listener is announced on an interface, for the report, or why it isn't.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Advertising {
    pub listener: String,
    /// None for a listener announced on no interface.
    pub interface: Option<String>,
    pub told: Vec<Dnr>,
    /// How many advertisements were sent on the interface, and when the last one was.
    pub sent: u64,
    pub last: Option<SystemTime>,
    /// How many hosts solicited the advertisements.
    pub solicited: u64,
    pub problem: Option<String>,
}

/// What one interface announces, and which listener each resolver belongs to.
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

/// The listener's own addresses on the link that are announced: those that don't change, so its
/// ULAs if it has any, since a provider's prefix can change and a ULA can't.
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

/// What each interface announces for each listener, and what can't be announced.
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
                "it serves no encrypted DNS yet: its certificate hasn't been obtained".to_string(),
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
    /// The link-local address it is sent from, like every router advertisement.
    pub from: Ipv6Addr,
    pub packet: Vec<u8>,
}

struct LinkState {
    interface: String,
    mac: Mac,
    from: Option<Ipv6Addr>,
    /// Each resolver announced, with its listener.
    told: Vec<(String, Dnr)>,
    /// Those no longer announced, sent once with a lifetime of zero.
    withdrawn: Vec<Dnr>,
    next: Instant,
    /// Until when nothing is sent, while the routers' flags haven't been heard yet.
    hold: Option<Instant>,
    initial: u8,
    last: Option<(Instant, SystemTime)>,
    sent: u64,
    solicited: u64,
}

/// The advertisements of every interface: when each is due, and what it contains.
#[derive(Default)]
pub(crate) struct Advertiser {
    links: BTreeMap<u32, LinkState>,
    /// What can't be announced, as of the last plan.
    problems: Vec<Planned>,
    /// Whether it can send at all: not without a raw socket.
    unable: Option<String>,
    /// The DHCPv6 flags each interface's routers last sent, by interface index.
    flags: BTreeMap<u32, Flags>,
}

/// A random time between the two.
fn between(least: Duration, most: Duration) -> Duration {
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u8(0);
    let spread = most.saturating_sub(least).as_millis().max(1);
    least + Duration::from_millis((u128::from(hasher.finish()) % spread) as u64)
}

impl Advertiser {
    /// One that can't send, and gives the reason in its status.
    pub fn unable(why: String) -> Self {
        Self {
            unable: Some(why),
            ..Self::default()
        }
    }

    /// Takes in a router advertisement heard on the interface: advertisements sent there copy its
    /// DHCPv6 flags. Only from a real router, one that is a default router or announces a prefix:
    /// another ipv6ddns's, or this one's, is neither.
    pub fn heard(&mut self, index: u32, flags: Flags, now: Instant) {
        self.flags.insert(index, flags);
        // What was waiting for them is sent now.
        if let Some(state) = self.links.get_mut(&index)
            && state.hold.take().is_some()
        {
            state.next = state.next.min(now);
        }
    }

    /// Whether any interface announces something, or did and hasn't withdrawn it yet.
    #[cfg(test)]
    pub fn advertises(&self) -> bool {
        !self.links.is_empty()
    }

    /// The interfaces it advertises on: those where it listens for hosts' solicitations.
    pub fn indexes(&self) -> impl Iterator<Item = u32> + '_ {
        self.links.keys().copied()
    }

    /// Updates the plan to the current announcements and links.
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
        // An interface that is gone can't be sent anything.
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
                    // Its link-local address can be sent from now: what was waiting for it is sent.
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

    /// A host on the interface with that index solicited the advertisements.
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

    /// When the next advertisement is due: none if there is nothing to send.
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
                // Every IPv6 interface has one, which may still be in duplicate address detection:
                // it is sent anyway, and retried later if nothing confirms it.
                state.next = now + LEAST_INTERVAL;
                continue;
            };
            // Withdrawals go first: a client that identifies a resolver by less than the whole
            // option takes the one announced again after it, and keeps it.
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
        // An interface with nothing left to announce is done once it has been told so.
        self.links
            .retain(|_, state| !state.told.is_empty() || !state.withdrawn.is_empty());
        sends
    }

    /// The advertisements that withdraw everything announced, as ipv6ddns stops.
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

    /// What each interface announces, and what it can't, for the report.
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

/// As soon as the interface may send another advertisement.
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

        // A soliciting host is answered at once, but no sooner than three seconds after the last.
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
        // The first waits for the routers' flags, and is sent once they are heard.
        let mut advertiser = Advertiser::default();
        advertiser.update(&announcements, &links, start);
        assert!(advertiser.take(start).is_empty());
        assert_eq!(advertiser.due(), Some(start + ROUTERS_WAIT));
        let heard = start + Duration::from_secs(1);
        advertiser.heard(2, managed, heard);
        assert_eq!(advertiser.due(), Some(heard));
        assert_eq!(advertiser.take(heard)[0].packet[5], 0xc0);
        // The withdrawal at stop carries them too.
        assert_eq!(advertiser.stop()[0].packet[5], 0xc0);

        // On a link whose routers say nothing, after the wait: no flags.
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
        // Its certificate is now for another name.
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

        // The listener stops announcing: one last advertisement, then none.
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
