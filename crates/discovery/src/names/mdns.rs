//! mDNS, of RFC 6762: the hosts that say their names and addresses to the link, and those that
//! answer a question for the name of their address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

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
///
/// A question's records are what its sender knows of others, and are not read. Neither is a
/// record that says goodbye, with a lifetime of zero.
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
    for record in &message.records {
        if record.class != CLASS_IN || record.ttl == 0 {
            continue;
        }
        let (name, about) = match &record.data {
            Data::A(ip) => (&record.name, IpAddr::V4(*ip)),
            Data::Aaaa(ip) => (&record.name, IpAddr::V6(*ip)),
            Data::Ptr(target) => match dns::reverse_address(&record.name) {
                Some(ip) => (target, ip),
                None => continue,
            },
            Data::Other(_) => continue,
        };
        if about != from && link.on_link(about) && !matches!(record.data, Data::Ptr(_)) {
            events.push(hint(about, Way::Announced));
        }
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
        }));
    }
    events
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
                    ..
                }) => format!("{name} is {about}, says {from}"),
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
    fn a_question_and_a_goodbye_tell_only_their_sender() {
        let mut asked = browse(0).unwrap();
        assert_eq!(told(&asked, "fe80::9", false), ["hint fe80::9 mdns:heard"]);
        asked.truncate(5);
        assert!(told(&asked, "fe80::9", false).is_empty(), "not a message");

        let goodbye = response(
            0,
            &[("nas.local", 1, 0, Data::Aaaa("fe80::9".parse().unwrap()))],
        );
        assert_eq!(
            told(&goodbye, "fe80::9", false),
            ["hint fe80::9 mdns:heard"]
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
}
