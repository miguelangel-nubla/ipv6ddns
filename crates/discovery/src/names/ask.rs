//! The questions awaiting answers, and what each datagram of a name protocol tells, without the
//! socket, which the worker owns.

use std::collections::HashMap;
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use tokio::time::Instant;

use super::{Question, mdns, netbios, pointer};
use crate::links::Link;
use crate::model::{Claim, Event, Hint, Interface, NameOrigin, Protocol, Way, Whose};

/// How long a question waits for its answer.
const WAIT: Duration = Duration::from_secs(5);
/// The most questions waiting: past that, no more are asked until some are answered or time out.
/// Timed-out ones go before any is given up.
const MOST: usize = 1024;

/// The socket a datagram arrived on, or leaves by.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Socket {
    /// mDNS's port, where messages to the group are heard.
    MdnsGroup,
    /// Where mDNS questions are asked from, and their answers arrive.
    Mdns,
    Llmnr,
    Netbios,
    /// Where DNS servers are queried from.
    Dns,
    /// Where UPnP devices are searched from, and answer.
    Ssdp,
    /// The same, for WS-Discovery.
    Wsd,
}

/// A datagram to send.
#[derive(Debug, PartialEq, Eq)]
pub struct Send {
    pub socket: Socket,
    pub data: Vec<u8>,
    pub to: SocketAddr,
    /// The index of the interface it leaves by: none when routed to a server.
    pub index: Option<u32>,
}

#[derive(Debug)]
struct Waiting {
    /// The address asked about: none for the query every host with a service answers.
    ip: Option<IpAddr>,
    on: Option<Interface>,
    /// The server queried, for a question to one.
    server: Option<SocketAddr>,
    at: Instant,
}

/// The questions asked, until each is answered.
#[derive(Debug, Default)]
pub struct Asked {
    servers: Vec<SocketAddr>,
    waiting: HashMap<(Socket, u16), Waiting>,
    /// The service types the browse answers reported, per interface index and family, until the
    /// worker takes them.
    types: Vec<(u32, bool, String)>,
}

/// The most service types waiting for the worker: an answer listing more adds no more.
const TYPES_MOST: usize = 64;

/// An unpredictable number, from the system's randomness.
fn random() -> u64 {
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

impl Asked {
    pub fn new(servers: Vec<SocketAddr>) -> Self {
        Self {
            servers,
            waiting: HashMap::new(),
            types: Vec::new(),
        }
    }

    /// An identifier for a question on that socket that no waiting question uses.
    fn wait(&mut self, socket: Socket, waiting: Waiting) -> Option<u16> {
        let now = waiting.at;
        if self.waiting.len() >= MOST {
            self.waiting
                .retain(|_, w| now.saturating_duration_since(w.at) <= WAIT);
            if self.waiting.len() >= MOST {
                return None;
            }
        }
        let id = (0..8)
            .map(|_| (random() >> 16) as u16)
            .find(|id| *id != 0 && !self.waiting.contains_key(&(socket, *id)))?;
        self.waiting.insert((socket, id), waiting);
        Some(id)
    }

    /// The waiting question with that identifier, if it hasn't timed out.
    fn waited(&self, socket: Socket, id: u16, now: Instant) -> Option<&Waiting> {
        self.waiting
            .get(&(socket, id))
            .filter(|w| now.saturating_duration_since(w.at) <= WAIT)
    }

    /// What to send to ask a question.
    pub fn ask(&mut self, question: &Question, links: &[Link], now: Instant) -> Vec<Send> {
        let ip = question.ip;
        let link = question
            .on
            .as_ref()
            .and_then(|on| links.iter().find(|link| link.interface == *on));
        let waiting = |asked: &mut Self, socket, server| {
            asked.wait(
                socket,
                Waiting {
                    ip: Some(ip),
                    on: question.on.clone(),
                    server,
                    at: now,
                },
            )
        };
        let mut sends = Vec::new();
        match (question.protocol, link) {
            (Protocol::Dns, _) => {
                for server in self.servers.clone() {
                    let data = waiting(self, Socket::Dns, Some(server))
                        .and_then(|id| pointer::question(id, ip, true));
                    sends.extend(data.map(|data| Send {
                        socket: Socket::Dns,
                        data,
                        to: server,
                        index: None,
                    }));
                }
            }
            (protocol, Some(link)) => {
                let (socket, to) = match protocol {
                    Protocol::Mdns => (Socket::Mdns, SocketAddr::new(ip, mdns::PORT)),
                    Protocol::Llmnr => (Socket::Llmnr, pointer::llmnr_group(ip.is_ipv6())),
                    Protocol::Netbios if ip.is_ipv4() => {
                        (Socket::Netbios, SocketAddr::new(ip, netbios::PORT))
                    }
                    _ => return sends,
                };
                let data = waiting(self, socket, None).and_then(|id| match protocol {
                    Protocol::Mdns => mdns::question(id, ip),
                    Protocol::Llmnr => pointer::question(id, ip, false),
                    _ => netbios::question(id),
                });
                sends.extend(data.map(|data| Send {
                    socket,
                    data,
                    to,
                    index: Some(link.index),
                }));
            }
            (_, None) => {}
        }
        sends
    }

    /// The query every host on the link with a service answers, over one family.
    pub fn browse(&mut self, link: &Link, v6: bool, now: Instant) -> Option<Send> {
        let id = self.wait(
            Socket::Mdns,
            Waiting {
                ip: None,
                on: Some(link.interface.clone()),
                server: None,
                at: now,
            },
        )?;
        Some(Send {
            socket: Socket::Mdns,
            data: mdns::browse(id)?,
            to: mdns::group(v6),
            index: Some(link.index),
        })
    }

    /// The query every host on the link with a service of that type answers, over one family, for
    /// the types the answers to [`Asked::browse`] reported.
    pub fn browse_type(&mut self, link: &Link, v6: bool, kind: &str, now: Instant) -> Option<Send> {
        let id = self.wait(
            Socket::Mdns,
            Waiting {
                ip: None,
                on: Some(link.interface.clone()),
                server: None,
                at: now,
            },
        )?;
        Some(Send {
            socket: Socket::Mdns,
            data: mdns::browse_type(id, kind)?,
            to: mdns::group(v6),
            index: Some(link.index),
        })
    }

    /// The service types reported since last taken, each with its interface index and family.
    pub fn take_types(&mut self) -> Vec<(u32, bool, String)> {
        std::mem::take(&mut self.types)
    }

    /// What a datagram tells the host table. `index` is the interface it arrived on: none for a
    /// server's.
    pub fn heard(
        &mut self,
        socket: Socket,
        data: &[u8],
        from: SocketAddr,
        index: Option<u32>,
        links: &[Link],
        now: Instant,
    ) -> Vec<Event> {
        let Some(&[high, low]) = data.first_chunk::<2>() else {
            return Vec::new();
        };
        let id = u16::from_be_bytes([high, low]);
        if socket == Socket::Dns {
            return self.server_said(data, id, from, now);
        }
        let Some(link) = links.iter().find(|link| Some(link.index) == index) else {
            return Vec::new();
        };
        let ip = from.ip();
        // Not what another program on this machine says, and nothing from beyond a router.
        if !link.on_link(ip) || link.addresses.iter().any(|(own, _)| *own == ip) {
            return Vec::new();
        }
        let on = link.interface.clone();
        // Kept for the discovery's name lifetime.
        let answered = |protocol, name: String, about| {
            vec![
                Event::Hint(Hint {
                    on: on.clone(),
                    ip,
                    protocol,
                    way: Way::Answered,
                    mac: None,
                }),
                Event::Name(Claim {
                    name,
                    origin: NameOrigin::Protocol {
                        protocol,
                        on: Some(on.clone()),
                        // LLMNR answers for the address; NetBIOS gives the host's names.
                        reverse: protocol == Protocol::Llmnr,
                    },
                    whose: Whose::Sender {
                        on: on.clone(),
                        from: ip,
                        about,
                        via: None,
                    },
                    lifetime: None,
                }),
            ]
        };
        match socket {
            Socket::MdnsGroup => mdns::read(data, ip, link, false),
            Socket::Mdns => {
                let Some(waiting) = self.waited(socket, id, now) else {
                    return Vec::new();
                };
                if waiting.on.as_ref() != Some(&on) {
                    return Vec::new();
                }
                // A host asked directly answers once: every host answers the other query.
                if waiting.ip.is_some() {
                    self.waiting.remove(&(socket, id));
                } else {
                    for kind in mdns::types(data) {
                        let key = (link.index, ip.is_ipv6(), kind);
                        if self.types.len() < TYPES_MOST && !self.types.contains(&key) {
                            self.types.push(key);
                        }
                    }
                }
                mdns::read(data, ip, link, true)
            }
            Socket::Llmnr => {
                let Some(asked) = self
                    .waited(socket, id, now)
                    .filter(|w| w.on.as_ref() == Some(&on))
                    .and_then(|w| w.ip)
                else {
                    return Vec::new();
                };
                if from.port() != pointer::LLMNR_PORT || asked.is_ipv6() != ip.is_ipv6() {
                    return Vec::new();
                }
                match pointer::read(data, asked) {
                    pointer::Answer::Other => Vec::new(),
                    pointer::Answer::Nothing => {
                        self.waiting.remove(&(socket, id));
                        Vec::new()
                    }
                    // A host answers from an address of its choosing: the table gives the name only
                    // when the host also has the address asked about.
                    pointer::Answer::Name(name, _) => {
                        self.waiting.remove(&(socket, id));
                        answered(Protocol::Llmnr, name, asked)
                    }
                }
            }
            Socket::Netbios => {
                let asked = self.waited(socket, id, now).and_then(|w| w.ip);
                if asked != Some(ip) || from.port() != netbios::PORT {
                    return Vec::new();
                }
                match netbios::read(data, id) {
                    netbios::Answer::Other => Vec::new(),
                    netbios::Answer::Nothing => {
                        self.waiting.remove(&(socket, id));
                        Vec::new()
                    }
                    netbios::Answer::Name(name) => {
                        self.waiting.remove(&(socket, id));
                        answered(Protocol::Netbios, name, ip)
                    }
                }
            }
            // Answers to these are read with the searches, elsewhere.
            Socket::Dns | Socket::Ssdp | Socket::Wsd => Vec::new(),
        }
    }

    fn server_said(&mut self, data: &[u8], id: u16, from: SocketAddr, now: Instant) -> Vec<Event> {
        let Some(waiting) = self.waited(Socket::Dns, id, now) else {
            return Vec::new();
        };
        let (Some(asked), true) = (
            waiting.ip,
            waiting
                .server
                .is_some_and(|server| same_server(server, from)),
        ) else {
            return Vec::new();
        };
        match pointer::read(data, asked) {
            pointer::Answer::Other => Vec::new(),
            pointer::Answer::Nothing => {
                self.waiting.remove(&(Socket::Dns, id));
                Vec::new()
            }
            pointer::Answer::Name(name, _) => {
                self.waiting.remove(&(Socket::Dns, id));
                vec![Event::Name(Claim {
                    name,
                    origin: NameOrigin::Protocol {
                        protocol: Protocol::Dns,
                        on: None,
                        reverse: true,
                    },
                    whose: Whose::Address(asked),
                    // Kept for the discovery's lifetime: a server's TTL, such as dnsmasq's zero,
                    // would have it asked again and again.
                    lifetime: None,
                })]
            }
        }
    }
}

/// Whether an answer from `from` comes from the server configured as `server`: its address and
/// port, IPv4-mapped or not, and the scope of a server configured with one. A socket adds a scope
/// the configuration may leave out.
fn same_server(server: SocketAddr, from: SocketAddr) -> bool {
    let scoped = |address: SocketAddr| match address {
        SocketAddr::V6(v6) => v6.scope_id(),
        SocketAddr::V4(_) => 0,
    };
    server.ip().to_canonical() == from.ip().to_canonical()
        && server.port() == from.port()
        && (scoped(server) == 0 || scoped(server) == scoped(from))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mac;
    use crate::wire::dns::testing::answer;
    use crate::wire::dns::{self, Data};

    fn links() -> Vec<Link> {
        vec![Link {
            index: 2,
            temporary: Vec::new(),
            interface: Interface::new("eth0"),
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            addresses: vec![
                ("2001:db8:1::1".parse().unwrap(), 64),
                ("192.168.1.5".parse().unwrap(), 24),
            ],
        }]
    }

    fn question(protocol: Protocol, ip: &str) -> Question {
        Question {
            protocol,
            ip: ip.parse().unwrap(),
            on: (protocol != Protocol::Dns).then(|| Interface::new("eth0")),
        }
    }

    fn told(events: Vec<Event>) -> Vec<String> {
        let lasting = |lifetime: Option<Duration>| {
            lifetime.map_or(String::new(), |l| format!(", for {}s", l.as_secs()))
        };
        events
            .into_iter()
            .map(|event| match event {
                Event::Hint(h) => format!("hint {} {}:{}", h.ip, h.protocol, h.way),
                Event::Name(Claim {
                    name,
                    origin,
                    whose: Whose::Sender { from, about, .. },
                    lifetime,
                }) => format!(
                    "{name} is {about}, says {from} by {origin}{}",
                    lasting(lifetime)
                ),
                Event::Name(Claim {
                    name,
                    origin,
                    whose: Whose::Address(about),
                    lifetime,
                }) => format!("{name} is {about} by {origin}{}", lasting(lifetime)),
                other => format!("{other:?}"),
            })
            .collect()
    }

    fn pointer_answer(send: &Send, about: &str, name: &str) -> Vec<u8> {
        let reverse = dns::reverse_name(about.parse().unwrap());
        answer(&send.data, &[(&reverse, 1, 30, Data::Ptr(name.into()))])
    }

    #[tokio::test(start_paused = true)]
    async fn mdns_asks_the_host_alone_and_takes_its_answer_once() {
        let mut asked = Asked::default();
        let now = Instant::now();
        let sends = asked.ask(&question(Protocol::Mdns, "2001:db8:1::9"), &links(), now);
        let [send] = sends.as_slice() else {
            panic!("{sends:?}")
        };
        assert_eq!(send.to, "[2001:db8:1::9]:5353".parse().unwrap());
        assert_eq!((send.socket, send.index), (Socket::Mdns, Some(2)));
        let packet = pointer_answer(send, "2001:db8:1::9", "nas.local");
        let from = "[2001:db8:1::9]:5353".parse().unwrap();
        let hear = |asked: &mut Asked, from, index| {
            told(asked.heard(Socket::Mdns, &packet, from, Some(index), &links(), now))
        };
        assert!(hear(&mut asked, from, 3).is_empty(), "by another interface");
        assert!(
            hear(&mut asked, "[2606:4700::1]:5353".parse().unwrap(), 2).is_empty(),
            "from past a router"
        );
        assert_eq!(
            hear(&mut asked, from, 2),
            [
                "hint 2001:db8:1::9 mdns:answered",
                "nas.local is 2001:db8:1::9, says 2001:db8:1::9 by mdns_reverse on eth0"
            ]
        );
        assert!(hear(&mut asked, from, 2).is_empty(), "answered already");
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_that_comes_too_late_is_nobodys() {
        let mut asked = Asked::default();
        let sends = asked.ask(
            &question(Protocol::Mdns, "2001:db8:1::9"),
            &links(),
            Instant::now(),
        );
        let packet = pointer_answer(&sends[0], "2001:db8:1::9", "nas.local");
        tokio::time::advance(WAIT + Duration::from_secs(1)).await;
        let from = "[2001:db8:1::9]:5353".parse().unwrap();
        assert!(
            asked
                .heard(
                    Socket::Mdns,
                    &packet,
                    from,
                    Some(2),
                    &links(),
                    Instant::now()
                )
                .is_empty()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn every_host_answers_the_question_for_the_services() {
        let mut asked = Asked::default();
        let now = Instant::now();
        let send = asked.browse(&links()[0], true, now).unwrap();
        assert_eq!(send.to, "[ff02::fb]:5353".parse().unwrap());
        let packet = answer(
            &send.data,
            &[(mdns::SERVICES, 1, 120, Data::Ptr("_http._tcp.local".into()))],
        );
        for host in ["[fe80::8]:5353", "[fe80::9]:5353"] {
            let events = asked.heard(
                Socket::Mdns,
                &packet,
                host.parse().unwrap(),
                Some(2),
                &links(),
                now,
            );
            assert_eq!(told(events).len(), 1, "{host} is heard");
        }
        // The worker browses each reported type once, per link and family.
        assert_eq!(asked.take_types(), [(2, true, "_http._tcp".to_string())]);
        assert!(asked.take_types().is_empty());
        let browse = asked
            .browse_type(&links()[0], true, "_http._tcp", now)
            .unwrap();
        assert_eq!(browse.to, "[ff02::fb]:5353".parse().unwrap());
        assert_eq!(browse.index, Some(2));
    }

    #[tokio::test(start_paused = true)]
    async fn llmnr_asks_the_group_and_the_host_answers_from_an_address_of_its_choice() {
        let mut asked = Asked::default();
        let now = Instant::now();
        let sends = asked.ask(&question(Protocol::Llmnr, "2001:db8:1::9"), &links(), now);
        assert_eq!(sends[0].to, "[ff02::1:3]:5355".parse().unwrap());
        let packet = pointer_answer(&sends[0], "2001:db8:1::9", "NAS");
        let hear = |asked: &mut Asked, from: &str| {
            told(asked.heard(
                Socket::Llmnr,
                &packet,
                from.parse().unwrap(),
                Some(2),
                &links(),
                now,
            ))
        };
        assert!(
            hear(&mut asked, "[fe80::9]:5354").is_empty(),
            "not from LLMNR's port"
        );
        assert!(
            hear(&mut asked, "192.168.1.9:5355").is_empty(),
            "over the other family"
        );
        assert_eq!(
            hear(&mut asked, "[fe80::9]:5355"),
            [
                "hint fe80::9 llmnr:answered",
                "nas is 2001:db8:1::9, says fe80::9 by llmnr_reverse on eth0"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn netbios_takes_the_answer_of_the_host_it_asked() {
        let mut asked = Asked::default();
        let now = Instant::now();
        assert!(
            asked
                .ask(&question(Protocol::Netbios, "2001:db8:1::9"), &links(), now)
                .is_empty(),
            "of IPv4 alone"
        );
        let sends = asked.ask(&question(Protocol::Netbios, "192.168.1.9"), &links(), now);
        assert_eq!(sends[0].to, "192.168.1.9:137".parse().unwrap());
        let id = u16::from_be_bytes([sends[0].data[0], sends[0].data[1]]);
        let mut status = vec![1];
        status.extend_from_slice(b"NAS            \x00\x04\x00");
        let packet = netbios::testing::status(id, &status);
        let hear = |asked: &mut Asked, from: &str| {
            told(asked.heard(
                Socket::Netbios,
                &packet,
                from.parse().unwrap(),
                Some(2),
                &links(),
                now,
            ))
        };
        assert!(
            hear(&mut asked, "192.168.1.8:137").is_empty(),
            "another host"
        );
        assert_eq!(
            hear(&mut asked, "192.168.1.9:137"),
            [
                "hint 192.168.1.9 netbios:answered",
                "NAS is 192.168.1.9, says 192.168.1.9 by netbios on eth0"
            ]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn every_server_is_asked_and_only_a_server_is_believed() {
        let servers: Vec<SocketAddr> = vec![
            "192.168.1.1:53".parse().unwrap(),
            "[2001:db8:1::53]:53".parse().unwrap(),
        ];
        let mut asked = Asked::new(servers.clone());
        let now = Instant::now();
        let sends = asked.ask(&question(Protocol::Dns, "2001:db8:1::9"), &links(), now);
        assert_eq!(sends.iter().map(|s| s.to).collect::<Vec<_>>(), servers);
        assert!(
            sends
                .iter()
                .all(|s| s.index.is_none() && s.data[2] & 1 == 1)
        );
        let packet = pointer_answer(&sends[0], "2001:db8:1::9", "nas.lan");
        assert!(
            asked
                .heard(Socket::Dns, &packet, servers[1], None, &links(), now)
                .is_empty(),
            "the other server, of a question it was not asked"
        );
        assert_eq!(
            told(asked.heard(Socket::Dns, &packet, servers[0], None, &links(), now)),
            ["nas.lan is 2001:db8:1::9 by dns_reverse"],
            "for the discovery's lifetime, whatever the server's answer says"
        );

        // A server saying its answer shouldn't be cached doesn't withdraw the name.
        let sends = asked.ask(&question(Protocol::Dns, "2001:db8:1::9"), &links(), now);
        let reverse = dns::reverse_name("2001:db8:1::9".parse().unwrap());
        let packet = answer(
            &sends[0].data,
            &[(&reverse, 1, 0, Data::Ptr("nas.lan".into()))],
        );
        assert_eq!(
            told(asked.heard(Socket::Dns, &packet, servers[0], None, &links(), now)),
            ["nas.lan is 2001:db8:1::9 by dns_reverse"],
            "no goodbye: the name is kept as any other"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_server_at_a_link_local_address_is_believed_on_its_interface() {
        let server: SocketAddr = "[fe80::1%2]:53".parse().unwrap();
        let mut asked = Asked::new(vec![server]);
        let now = Instant::now();
        let sends = asked.ask(&question(Protocol::Dns, "2001:db8:1::9"), &links(), now);
        let packet = pointer_answer(&sends[0], "2001:db8:1::9", "nas.lan");
        let elsewhere: SocketAddr = "[fe80::1%3]:53".parse().unwrap();
        assert!(
            asked
                .heard(Socket::Dns, &packet, elsewhere, None, &links(), now)
                .is_empty()
        );
        assert_eq!(
            told(asked.heard(Socket::Dns, &packet, server, None, &links(), now)),
            ["nas.lan is 2001:db8:1::9 by dns_reverse"]
        );
    }

    #[tokio::test(start_paused = true)]
    async fn what_is_said_to_the_group_is_read_whoever_asked() {
        let mut asked = Asked::default();
        let packet = dns::testing::response(
            0,
            &[("tv.local", 1, 120, Data::A("192.168.1.7".parse().unwrap()))],
        );
        let hear = |asked: &mut Asked, from: &str| {
            told(asked.heard(
                Socket::MdnsGroup,
                &packet,
                from.parse().unwrap(),
                Some(2),
                &links(),
                Instant::now(),
            ))
        };
        assert_eq!(
            hear(&mut asked, "192.168.1.7:5353"),
            [
                "hint 192.168.1.7 mdns:heard",
                "tv.local is 192.168.1.7, says 192.168.1.7 by mdns_address on eth0"
            ]
        );
        assert!(
            hear(&mut asked, "192.168.1.5:5353").is_empty(),
            "this machine's own responder"
        );
    }
}
