//! mDNS, of RFC 6762: the hosts that say their names and addresses to the link, and those that
//! answer a question for the name of their address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::links::Link;
use crate::model::{Claim, Event, Hint, NameOrigin, Protocol, Way, Whose};
use crate::wire::dns::{self, CLASS_IN, Data, Message, TYPE_PTR};

pub const PORT: u16 = 5353;
pub const GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);

/// The name whose pointers are the kinds of services of the link: every host that offers one
/// answers a question for it, which shows it.
pub const SERVICES: &str = "_services._dns-sd._udp.local";

/// How many records of a message are read.
pub const MOST_RECORDS: usize = 32;

/// Where the group of a family is asked.
pub fn group(v6: bool) -> SocketAddr {
    if v6 {
        SocketAddr::new(IpAddr::V6(GROUP_V6), PORT)
    } else {
        SocketAddr::new(IpAddr::V4(GROUP_V4), PORT)
    }
}

/// The question for the name of the host that has `ip`: asked of the host alone, from a port
/// that is not mDNS's, so that the answer comes back to it alone.
pub fn question(id: u16, ip: IpAddr) -> Option<Vec<u8>> {
    dns::query(id, &dns::reverse_name(ip), TYPE_PTR, 0)
}

/// The question every host with a service answers.
pub fn browse(id: u16) -> Option<Vec<u8>> {
    dns::query(id, SERVICES, TYPE_PTR, 0)
}

/// What an mDNS message that came by `link` from `from` tells the table of hosts. `answers` is
/// whether it answers a question of this discovery's.
///
/// - **Its sender uses the address it came from.** The MAC is the table's to find.
/// - **An address record** says a name is that of an address, and that the address is in use.
///   The table gives the name only when the sender has that address too: a record of another
///   host's, as a sleep proxy sends, names nobody.
/// - **A pointer record of a reverse name** says the same the other way round.
/// - **A name is kept for the discovery's lifetime**, not its record's: a host's name record
///   lives two minutes, and keeping to it would ask every host again each minute.
/// - **A record that says goodbye**, with a lifetime of zero, takes the name back from its
///   sender, when it is of the address it came from: a host that leaves says goodbye from its
///   own address. One of another address says that address left, and the sender keeps its
///   name, as it does when the message says the name again.
///
/// - **A service's host name, made of its instance's**, names nobody: a service says the name
///   of its host in its SRV record, and the address records of that name come with it. Most
///   hosts give their own name there; but a program that offers a service for itself, as Home
///   Assistant, ESPHome's builder or one in a container does, makes up a name of its instance's,
///   such as `esphome-builder-1a2b` or a container's identifier, that it says only beside its
///   service and never answers for: taken, it would come and expire with each announcement.
///
/// A question's records are what its sender knows of others, and are not read.
pub fn read(packet: &[u8], from: IpAddr, link: &Link, answers: bool) -> Vec<Event> {
    let Some(message) = Message::parse(packet, MOST_RECORDS) else {
        return Vec::new();
    };
    let on = link.interface.clone();
    let hint = |ip, way| {
        Event::Hint(Hint {
            on: on.clone(),
            ip,
            protocol: Protocol::Mdns,
            way,
            mac: None,
        })
    };
    let way = if answers { Way::Answered } else { Way::Heard };
    let mut events = vec![hint(from, way)];
    if !message.response {
        return events;
    }
    let made_up = made_up(&message.records);
    // The name each record says, of which address, and for how long.
    let said: Vec<(&String, IpAddr, u32, bool)> = message
        .records
        .iter()
        .filter(|record| record.class == CLASS_IN)
        .filter_map(|record| match &record.data {
            _ if made_up.contains(&record.name.as_str()) => None,
            Data::A(ip) => Some((&record.name, IpAddr::V4(*ip), record.ttl, false)),
            Data::Aaaa(ip) => Some((&record.name, IpAddr::V6(*ip), record.ttl, false)),
            Data::Ptr(target) => {
                dns::reverse_address(&record.name).map(|ip| (target, ip, record.ttl, true))
            }
            Data::Srv(_) | Data::Other => None,
        })
        .collect();
    for &(name, about, ttl, pointer) in &said {
        let lifetime = if ttl == 0 {
            let kept = said
                .iter()
                .any(|(other, _, ttl, _)| *other == name && *ttl > 0);
            if about != from || kept {
                continue;
            }
            Some(Duration::ZERO)
        } else {
            if about != from && link.on_link(about) && !pointer {
                events.push(hint(about, Way::Announced));
            }
            None
        };
        events.push(Event::Name(Claim {
            name: name.clone(),
            origin: NameOrigin::Protocol {
                protocol: Protocol::Mdns,
                on: Some(on.clone()),
            },
            whose: Whose::Sender {
                on: on.clone(),
                from,
                about,
                via: None,
            },
            lifetime,
        }));
    }
    events
}

/// The host names of a message's services that are made of their instances' names: the target
/// of an SRV record whose first label is the instance's, as a host name's characters allow.
fn made_up(records: &[dns::Record]) -> Vec<&str> {
    // A label as a host name has it: letters and digits, and a hyphen for anything else.
    fn host_label(label: &str) -> String {
        label
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
            .collect::<String>()
            .trim_matches('-')
            .to_string()
    }
    records
        .iter()
        .filter_map(|record| match &record.data {
            Data::Srv(target) => {
                let instance = record.name.split('.').next()?;
                let host = target.split('.').next()?;
                (!host.is_empty() && host_label(instance) == host_label(host))
                    .then_some(target.as_str())
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mac;
    use crate::model::Interface;
    use crate::wire::dns::testing::response;

    fn link() -> Link {
        Link {
            index: 2,
            interface: Interface::new("eth0"),
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            addresses: vec![("2001:db8:1::1".parse().unwrap(), 64)],
        }
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn told(packet: &[u8], from: &str, answers: bool) -> Vec<String> {
        read(packet, ip(from), &link(), answers)
            .into_iter()
            .map(|event| match event {
                Event::Hint(h) => format!("hint {} {}:{}", h.ip, h.protocol, h.way),
                Event::Name(Claim {
                    name,
                    whose: Whose::Sender { from, about, .. },
                    lifetime,
                    ..
                }) => match lifetime {
                    Some(Duration::ZERO) => format!("{name} is not {about}, says {from}"),
                    Some(lifetime) => {
                        format!(
                            "{name} is {about}, says {from}, for {}s",
                            lifetime.as_secs()
                        )
                    }
                    None => format!("{name} is {about}, says {from}"),
                },
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_host_says_its_name_and_its_addresses() {
        let packet = response(
            0,
            &[
                (
                    "nas.local",
                    0x8001,
                    120,
                    Data::Aaaa("2001:db8:1::9".parse().unwrap()),
                ),
                (
                    "nas.local",
                    0x8001,
                    120,
                    Data::Aaaa("fe80::9".parse().unwrap()),
                ),
                (
                    "_http._tcp.local",
                    1,
                    120,
                    Data::Ptr("nas._http._tcp.local".into()),
                ),
            ],
        );
        assert_eq!(
            told(&packet, "fe80::9", false),
            [
                "hint fe80::9 mdns:heard",
                "hint 2001:db8:1::9 mdns:announced",
                "nas.local is 2001:db8:1::9, says fe80::9",
                "nas.local is fe80::9, says fe80::9",
            ]
        );
    }

    #[test]
    fn an_answer_tells_the_name_of_the_address_asked_about() {
        let asked = question(7, ip("2001:db8:1::9")).unwrap();
        let name = dns::reverse_name(ip("2001:db8:1::9"));
        let packet =
            dns::testing::answer(&asked, &[(&name, 1, 120, Data::Ptr("nas.local".into()))]);
        assert_eq!(
            told(&packet, "2001:db8:1::9", true),
            [
                "hint 2001:db8:1::9 mdns:answered",
                "nas.local is 2001:db8:1::9, says 2001:db8:1::9"
            ]
        );
    }

    #[test]
    fn a_question_tells_only_its_sender() {
        let mut asked = browse(0).unwrap();
        assert_eq!(told(&asked, "fe80::9", false), ["hint fe80::9 mdns:heard"]);
        asked.truncate(5);
        assert!(told(&asked, "fe80::9", false).is_empty(), "not a message");
    }

    #[test]
    fn a_goodbye_from_the_address_takes_the_name_back() {
        let goodbye = response(
            0,
            &[
                ("nas.local", 1, 0, Data::Aaaa("fe80::9".parse().unwrap())),
                (
                    "nas.local",
                    1,
                    0,
                    Data::Aaaa("2001:db8:1::9".parse().unwrap()),
                ),
            ],
        );
        assert_eq!(
            told(&goodbye, "fe80::9", false),
            [
                "hint fe80::9 mdns:heard",
                "nas.local is not fe80::9, says fe80::9"
            ],
            "the record of another address is no announcement of it"
        );
        let name = dns::reverse_name(ip("fe80::9"));
        let pointer = response(0, &[(&name, 1, 0, Data::Ptr("nas.local".into()))]);
        assert_eq!(
            told(&pointer, "fe80::9", false),
            [
                "hint fe80::9 mdns:heard",
                "nas.local is not fe80::9, says fe80::9"
            ]
        );
    }

    #[test]
    fn a_goodbye_of_another_address_keeps_the_name() {
        // A host whose address left says goodbye to it from another it keeps.
        let left = response(
            0,
            &[(
                "nas.local",
                1,
                0,
                Data::Aaaa("2001:db8:1::9".parse().unwrap()),
            )],
        );
        assert_eq!(told(&left, "fe80::9", false), ["hint fe80::9 mdns:heard"]);
        // A message that says the name again, at the new address.
        let moved = response(
            0,
            &[
                ("nas.local", 1, 0, Data::Aaaa("fe80::9".parse().unwrap())),
                (
                    "nas.local",
                    1,
                    120,
                    Data::Aaaa("2001:db8:1::a".parse().unwrap()),
                ),
            ],
        );
        assert_eq!(
            told(&moved, "fe80::9", false),
            [
                "hint fe80::9 mdns:heard",
                "hint 2001:db8:1::a mdns:announced",
                "nas.local is 2001:db8:1::a, says fe80::9"
            ]
        );
    }

    #[test]
    fn an_answer_to_a_question_of_ours_has_no_lifetime_of_its_own() {
        // It comes to a port that is not mDNS's, where its lifetime is cut to ten seconds.
        let packet = response(
            0,
            &[("nas.local", 1, 10, Data::Aaaa("fe80::9".parse().unwrap()))],
        );
        assert_eq!(
            told(&packet, "fe80::9", true),
            [
                "hint fe80::9 mdns:answered",
                "nas.local is fe80::9, says fe80::9"
            ]
        );
    }

    #[test]
    fn an_address_outside_the_link_is_no_host_to_look_for() {
        let packet = response(
            0,
            &[(
                "nas.local",
                1,
                120,
                Data::Aaaa("2606:4700::1111".parse().unwrap()),
            )],
        );
        assert_eq!(
            told(&packet, "fe80::9", false),
            [
                "hint fe80::9 mdns:heard",
                "nas.local is 2606:4700::1111, says fe80::9"
            ],
            "the name waits for a host with both addresses, which never comes"
        );
    }

    /// A service's announcement: its pointer, its SRV record and its host's address.
    fn service(instance: &str, kind: &str, host: &str, ip: &str) -> Vec<u8> {
        let instance = format!("{instance}.{kind}");
        response(
            0,
            &[
                (kind, 1, 4500, Data::Ptr(instance.clone())),
                (&instance, 0x8001, 120, Data::Srv(host.into())),
                (host, 0x8001, 120, Data::A(ip.parse().unwrap())),
            ],
        )
    }

    #[test]
    fn a_host_name_made_of_a_service_instance_names_nobody() {
        for (instance, host) in [
            ("esphome-builder-1a2b", "esphome-builder-1a2b.local"),
            ("7cd95c57e190", "7cd95c57e190.local"),
            ("Home Assistant", "home-assistant.local"),
        ] {
            let packet = service(instance, "_http._tcp.local", host, "192.168.1.9");
            assert_eq!(
                told(&packet, "192.168.1.9", false),
                ["hint 192.168.1.9 mdns:heard"],
                "{instance}"
            );
        }
    }

    #[test]
    fn a_service_named_apart_from_its_host_names_the_host() {
        let packet = service(
            "Living Room",
            "_airplay._tcp.local",
            "tv.local",
            "192.168.1.9",
        );
        assert_eq!(
            told(&packet, "192.168.1.9", false),
            [
                "hint 192.168.1.9 mdns:heard",
                "tv.local is 192.168.1.9, says 192.168.1.9"
            ]
        );
    }
}
