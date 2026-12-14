//! mDNS, of RFC 6762: the hosts that say their names and addresses to the link, and those that
//! answer a question for the name of their address.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use crate::links::Link;
use crate::model::{Announced, Claim, Event, Hint, NameOrigin, Offer, Protocol, Way, Whose};
use crate::wire::dns::{self, CLASS_IN, Data, Message, Record, TYPE_PTR};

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

/// How many of a service's text's keys are kept, and how long a key and a value are at most:
/// the rest is left out, or cut.
pub const TXT_KEYS: usize = 16;
pub const TXT_KEY_BYTES: usize = 32;
pub const TXT_VALUE_CHARS: usize = 96;

/// The question every host with a service answers.
pub fn browse(id: u16) -> Option<Vec<u8>> {
    dns::query(id, SERVICES, TYPE_PTR, 0)
}

/// The question every host with a service of that type answers, as `_googlecast._tcp`: with
/// its instances, and their SRV, TXT and address records.
pub fn browse_type(id: u16, kind: &str) -> Option<Vec<u8>> {
    dns::query(id, &format!("{kind}.local"), TYPE_PTR, 0)
}

/// The types of services an answer to [`browse`] tells, as `_googlecast._tcp`.
pub fn types(packet: &[u8]) -> Vec<String> {
    let Some(message) = Message::parse(packet, MOST_RECORDS) else {
        return Vec::new();
    };
    let mut types: Vec<String> = message
        .records
        .iter()
        .filter(|record| record.name == SERVICES && record.ttl > 0)
        .filter_map(|record| match &record.data {
            Data::Ptr(target) => service_type(target),
            _ => None,
        })
        .collect();
    types.sort();
    types.dedup();
    types
}

/// The type of a service's name, as `_googlecast._tcp` of `_googlecast._tcp.local`: none of
/// another name.
fn service_type(name: &str) -> Option<String> {
    let kind = name.strip_suffix(".local")?;
    let (service, protocol) = kind.split_once('.')?;
    (service.len() > 1
        && service.starts_with('_')
        && !service[1..].contains(['_', '.'])
        && matches!(protocol, "_tcp" | "_udp"))
    .then(|| kind.to_string())
}

/// The instance and the type of an instance's name, as `living room` and `_airplay._tcp` of
/// `living room._airplay._tcp.local`.
fn instance(name: &str) -> Option<(&str, String)> {
    let (instance, kind) = name.split_once('.')?;
    Some((instance, service_type(kind)?))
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
/// - **A record that says goodbye**, with a lifetime of zero, takes the name back from the
///   address it is of, unless the message says the name again. The table keeps the name of the
///   sender while it still has another address the name was said of: a host that drops one
///   address says goodbye to it alone, and one that leaves says goodbye to all of them.
///
/// - **A host's name is its own host name**: the owner of an address record of the address it
///   came from, whatever its services are called. A service's instance's name is service data,
///   not a name, even when the host's name is made of it, as avahi's `raspberrypi` offers
///   `raspberrypi`'s services, an Apple TV `Living Room` is `Living-Room.local`, and a
///   Chromecast's or a container's name is a string of hex digits: each answers for that name.
/// - **A service**, of DNS-SD (RFC 6763), is told by its SRV record: its type, its instance, its
///   port and its host, with its TXT record's keys and values when the message has it. Its
///   lifetime is its records' longest; one that says goodbye, with a pointer or an SRV record
///   whose lifetime is zero and nothing of the instance that lives, takes it back.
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
    // The name each record says, of which address, and for how long.
    let said: Vec<(&String, IpAddr, u32, bool)> = message
        .records
        .iter()
        .filter(|record| record.class == CLASS_IN)
        .filter_map(|record| match &record.data {
            Data::A(ip) => Some((&record.name, IpAddr::V4(*ip), record.ttl, false)),
            Data::Aaaa(ip) => Some((&record.name, IpAddr::V6(*ip), record.ttl, false)),
            Data::Ptr(target) => {
                dns::reverse_address(&record.name).map(|ip| (target, ip, record.ttl, true))
            }
            Data::Cname(_) | Data::Srv { .. } | Data::Txt(_) | Data::Other => None,
        })
        .collect();
    for &(name, about, ttl, pointer) in &said {
        let lifetime = if ttl == 0 {
            let kept = said
                .iter()
                .any(|(other, _, ttl, _)| *other == name && *ttl > 0);
            if kept {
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
    for (service, lifetime) in services(&message.records, answers) {
        events.push(Event::Service(Offer {
            on: on.clone(),
            from,
            service,
            lifetime,
        }));
    }
    events
}

/// The services a message's records tell, of its sender: said, or taken back.
fn services(records: &[Record], answers: bool) -> Vec<(Announced, Option<Duration>)> {
    let records: Vec<&Record> = records.iter().filter(|r| r.class == CLASS_IN).collect();
    // Each instance a record is of, once, in the order said.
    let mut instances: Vec<&str> = Vec::new();
    for record in &records {
        let name = match &record.data {
            Data::Srv { .. } => record.name.as_str(),
            Data::Ptr(target) if service_type(&record.name).is_some() => target.as_str(),
            _ => continue,
        };
        if !instances.contains(&name) {
            instances.push(name);
        }
    }
    let mut services = Vec::new();
    for name in instances {
        let Some((lower, kind)) = instance(name) else {
            continue;
        };
        let of = |record: &&&Record| record.name == name;
        let pointed = |record: &&&Record| {
            record.name == format!("{kind}.local")
                && matches!(&record.data, Data::Ptr(target) if target == name)
        };
        let srv = records.iter().filter(of).find_map(|r| match &r.data {
            Data::Srv { target, port } => Some((*r, target, *port)),
            _ => None,
        });
        let txt = records.iter().filter(of).find_map(|r| match &r.data {
            Data::Txt(strings) => Some((*r, strings)),
            _ => None,
        });
        let ttls: Vec<u32> = records
            .iter()
            .filter(|r| of(r) || pointed(r))
            .filter(|r| matches!(r.data, Data::Srv { .. } | Data::Txt(_) | Data::Ptr(_)))
            .map(|r| r.ttl)
            .collect();
        let longest = ttls.iter().copied().max().unwrap_or(0);
        if longest == 0 {
            // Goodbye: of the type and the instance alone, as a pointer says it in lower case.
            services.push((
                Announced {
                    kind,
                    instance: srv.map_or_else(|| lower.to_string(), |(r, ..)| r.label.clone()),
                    port: 0,
                    target: String::new(),
                    txt: Vec::new(),
                },
                Some(Duration::ZERO),
            ));
            continue;
        }
        // A service is known by its SRV record: without one, its port and its host are not.
        let Some((record, target, port)) = srv.filter(|(r, ..)| r.ttl > 0) else {
            continue;
        };
        let txt = txt
            .filter(|(r, _)| r.ttl > 0)
            .map(|(_, strings)| text(strings))
            .unwrap_or_default();
        let lifetime = (!answers).then(|| Duration::from_secs(u64::from(longest)));
        services.push((
            Announced {
                kind,
                instance: record.label.clone(),
                port,
                target: target.clone(),
                txt,
            },
            lifetime,
        ));
    }
    services
}

/// A TXT record's keys and values (RFC 6763, 6.3): at most [`TXT_KEYS`] of them, each cut to
/// its length at most. A string with no key, or a key said again, is left out; a lone empty
/// string is no text at all.
fn text(strings: &[Vec<u8>]) -> Vec<(String, Option<String>)> {
    let mut pairs: Vec<(String, Option<String>)> = Vec::new();
    for string in strings {
        if pairs.len() >= TXT_KEYS {
            break;
        }
        let (key, value) = match string.iter().position(|&b| b == b'=') {
            Some(at) => (&string[..at], Some(&string[at + 1..])),
            None => (&string[..], None),
        };
        if key.is_empty() || key.len() > TXT_KEY_BYTES || !key.iter().all(u8::is_ascii_graphic) {
            continue;
        }
        let key = String::from_utf8_lossy(key).to_ascii_lowercase();
        if pairs.iter().any(|(other, _)| *other == key) {
            continue;
        }
        let value = value.map(|value| {
            String::from_utf8_lossy(value)
                .chars()
                .map(|c| if c.is_control() { '?' } else { c })
                .take(TXT_VALUE_CHARS)
                .collect()
        });
        pairs.push((key, value));
    }
    pairs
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
            temporary: Vec::new(),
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
                Event::Service(Offer {
                    service, lifetime, ..
                }) => {
                    let txt: Vec<String> = service
                        .txt
                        .iter()
                        .map(|(k, v)| match v {
                            Some(v) => format!("{k}={v}"),
                            None => k.clone(),
                        })
                        .collect();
                    match lifetime {
                        Some(Duration::ZERO) => {
                            format!("no {} {:?}", service.kind, service.instance)
                        }
                        lifetime => format!(
                            "{} {:?} at {}:{} [{}] for {}",
                            service.kind,
                            service.instance,
                            service.target,
                            service.port,
                            txt.join(" "),
                            lifetime
                                .map_or("names' lifetime".into(), |l| format!("{}s", l.as_secs()))
                        ),
                    }
                }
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
                "nas.local is not fe80::9, says fe80::9",
                "nas.local is not 2001:db8:1::9, says fe80::9"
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
    fn a_goodbye_of_another_address_is_of_that_address() {
        // A host whose address left says goodbye to it from another it keeps: the table keeps
        // the name of the one it keeps.
        let left = response(
            0,
            &[(
                "nas.local",
                1,
                0,
                Data::Aaaa("2001:db8:1::9".parse().unwrap()),
            )],
        );
        assert_eq!(
            told(&left, "fe80::9", false),
            [
                "hint fe80::9 mdns:heard",
                "nas.local is not 2001:db8:1::9, says fe80::9"
            ]
        );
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

    /// A service's announcement: its pointer, its SRV record, its text and its host's address.
    fn service(instance: &str, kind: &str, host: &str, ip: &str) -> Vec<u8> {
        let instance = format!("{instance}.{kind}");
        response(
            0,
            &[
                (kind, 1, 4500, Data::Ptr(instance.clone())),
                (
                    &instance,
                    0x8001,
                    120,
                    Data::Srv {
                        target: host.into(),
                        port: 8009,
                    },
                ),
                (
                    &instance,
                    0x8001,
                    4500,
                    Data::Txt(vec![b"id=7cd9".to_vec(), b"fn=Den TV".to_vec()]),
                ),
                (host, 0x8001, 120, Data::A(ip.parse().unwrap())),
            ],
        )
    }

    #[test]
    fn a_service_is_told_with_its_type_instance_port_host_and_text() {
        let packet = service(
            "Living Room",
            "_googlecast._tcp.local",
            "7cd95c57e190.local",
            "192.168.1.9",
        );
        assert_eq!(
            told(&packet, "192.168.1.9", false),
            [
                "hint 192.168.1.9 mdns:heard",
                "7cd95c57e190.local is 192.168.1.9, says 192.168.1.9",
                "_googlecast._tcp \"Living Room\" at 7cd95c57e190.local:8009 [id=7cd9 fn=Den TV] for 4500s",
            ]
        );
        assert_eq!(
            told(&packet, "192.168.1.9", true).last().unwrap(),
            "_googlecast._tcp \"Living Room\" at 7cd95c57e190.local:8009 [id=7cd9 fn=Den TV] for names' lifetime",
            "an answer to a question of ours has its lifetimes cut short"
        );
    }

    #[test]
    fn a_service_without_its_srv_record_is_not_told() {
        let packet = response(
            0,
            &[(
                "_http._tcp.local",
                1,
                4500,
                Data::Ptr("nas._http._tcp.local".into()),
            )],
        );
        assert_eq!(
            told(&packet, "192.168.1.9", false),
            ["hint 192.168.1.9 mdns:heard"]
        );
    }

    #[test]
    fn a_service_that_says_goodbye_is_taken_back() {
        let packet = response(
            0,
            &[
                (
                    "_esphomelib._tcp.local",
                    1,
                    0,
                    Data::Ptr("Kitchen._esphomelib._tcp.local".into()),
                ),
                (
                    "Kitchen._esphomelib._tcp.local",
                    0x8001,
                    0,
                    Data::Srv {
                        target: "kitchen.local".into(),
                        port: 6053,
                    },
                ),
            ],
        );
        assert_eq!(
            told(&packet, "192.168.1.9", false),
            [
                "hint 192.168.1.9 mdns:heard",
                "no _esphomelib._tcp \"Kitchen\""
            ]
        );
        // A pointer alone says goodbye too, in lower case.
        let packet = response(
            0,
            &[(
                "_esphomelib._tcp.local",
                1,
                0,
                Data::Ptr("Kitchen._esphomelib._tcp.local".into()),
            )],
        );
        assert_eq!(
            told(&packet, "192.168.1.9", false),
            [
                "hint 192.168.1.9 mdns:heard",
                "no _esphomelib._tcp \"kitchen\""
            ]
        );
    }

    #[test]
    fn a_text_is_kept_bounded() {
        let mut strings: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"=novalue".to_vec(),
            b"k=1".to_vec(),
            b"K=2".to_vec(),
            format!("long={}", "x".repeat(500)).into_bytes(),
            format!("{}=1", "k".repeat(TXT_KEY_BYTES + 1)).into_bytes(),
        ];
        strings.extend((0..40).map(|n| format!("n{n}").into_bytes()));
        let pairs = text(&strings);
        assert_eq!(pairs.len(), TXT_KEYS);
        assert_eq!(
            pairs[0],
            ("k".into(), Some("1".into())),
            "a key said again is left out"
        );
        assert_eq!(
            pairs[1].1.as_ref().unwrap().chars().count(),
            TXT_VALUE_CHARS
        );
        assert_eq!(pairs[2], ("n0".into(), None));
    }

    #[test]
    fn the_types_of_services_are_read_of_an_answer_to_the_browse() {
        let packet = response(
            0,
            &[
                (
                    SERVICES,
                    1,
                    4500,
                    Data::Ptr("_googlecast._tcp.local".into()),
                ),
                (
                    SERVICES,
                    1,
                    4500,
                    Data::Ptr("_esphomelib._tcp.local".into()),
                ),
                (
                    SERVICES,
                    1,
                    4500,
                    Data::Ptr("_googlecast._tcp.local".into()),
                ),
                (SERVICES, 1, 4500, Data::Ptr("not a type.local".into())),
                (SERVICES, 1, 0, Data::Ptr("_gone._tcp.local".into())),
            ],
        );
        assert_eq!(types(&packet), ["_esphomelib._tcp", "_googlecast._tcp"]);
        let asked = browse_type(1, "_googlecast._tcp").unwrap();
        let message = Message::parse(&asked, 1).unwrap();
        assert_eq!(message.questions[0].name, "_googlecast._tcp.local");
    }

    /// A host's name is the owner of its address record, whatever its service's instance is
    /// called: equal to the instance's, or not.
    #[test]
    fn a_host_name_is_the_owner_of_its_address_record() {
        for (instance, kind, host) in [
            // A Chromecast: its host is named with hex digits.
            (
                "7cd95c57e190",
                "_googlecast._tcp.local",
                "7cd95c57e190.local",
            ),
            // avahi's services, of %h: the host's own name.
            ("raspberrypi", "_ssh._tcp.local", "raspberrypi.local"),
            // An Apple TV, whose host is named as its instance, with hyphens.
            ("Living Room", "_airplay._tcp.local", "living-room.local"),
            // ESPHome: its node's name, for both.
            ("kitchen", "_esphomelib._tcp.local", "kitchen.local"),
            // A service named apart from its host.
            ("Living Room", "_airplay._tcp.local", "tv.local"),
        ] {
            let packet = service(instance, kind, host, "192.168.1.9");
            assert_eq!(
                told(&packet, "192.168.1.9", false)[1],
                format!("{host} is 192.168.1.9, says 192.168.1.9"),
                "{instance} at {host}"
            );
        }
    }
}
