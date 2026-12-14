//! SSDP, of UPnP, and WS-Discovery: devices that answer a search on the link, and tell their
//! name in a document they are then asked for over HTTP. A television, a printer and a
//! router answer the first, and a Windows machine the second. Both over IPv6.
//!
//! Nothing ties an answer to the host it names but the address it came from, so a document
//! is only ever asked of that address: a URL that names another host is not followed.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use quick_xml::Reader;
use quick_xml::events::Event as Xml;
use tokio::time::Instant;
use url::{Host, Url};

use super::ask::{Send, Socket};
use crate::links::Link;
use crate::model::{Event, Hint, Interface, Protocol, Way};

/// The group of both protocols on a link.
pub const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xc);
pub const SSDP_PORT: u16 = 1900;
pub const WSD_PORT: u16 = 3702;

/// How long after a search its answers are taken: a device answers within a few seconds.
const ANSWERS: Duration = Duration::from_secs(10);
/// How many searches wait for their answers at most.
const MOST_SEARCHES: usize = 256;
/// The deepest an element of a document is read at.
const DEEPEST: usize = 32;

const SEARCH: &str = "M-SEARCH * HTTP/1.1\r\nHOST: [ff02::c]:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 3\r\nST: ssdp:all\r\n\r\n";

const ENVELOPE: &str = r#"<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:wsa="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:wsd="http://schemas.xmlsoap.org/ws/2005/04/discovery">"#;

/// An identifier nobody can tell before it is used, as a UUID is written.
fn uuid() -> String {
    let random = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    let (a, b) = (random(), random());
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        a >> 32,
        (a >> 16) & 0xffff,
        a & 0xfff,
        0x8000 | (b >> 48) & 0x3fff,
        b & 0xffff_ffff_ffff
    )
}

/// What is escaped of a text inside an XML element.
fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The elements whose text is read: what names a device, or ties an answer to its search.
const WANTED: [&str; 5] = ["friendlyName", "Computer", "RelatesTo", "Address", "XAddrs"];

/// The longest name of an element, the longest text and the most texts kept of a document:
/// a document can be made up to fill the memory with copies of what nobody reads.
const LONGEST_NAME: usize = 128;
const LONGEST_TEXT: usize = 1024;
const TEXTS_MOST: usize = 64;

/// The text of each wanted element of a document, with the names of the elements it is in,
/// each without its prefix: none of a document that is not XML. The text of an element is
/// gathered across its pieces, with its entities and character references read and its
/// CDATA as it is.
fn texts(document: &str) -> Option<Vec<(Vec<String>, String)>> {
    let mut reader = Reader::from_str(document);
    let mut path: Vec<String> = Vec::new();
    let mut found = Vec::new();
    let mut text = String::new();
    let add = |text: &mut String, piece: &str| {
        if text.len() + piece.len() <= LONGEST_TEXT {
            text.push_str(piece);
        }
    };
    loop {
        match reader.read_event().ok()? {
            Xml::Start(element) => {
                let local = element.local_name();
                let name: &str = local.as_ref();
                if path.len() >= DEEPEST || name.len() > LONGEST_NAME {
                    return None;
                }
                path.push(name.to_string());
                text.clear();
            }
            Xml::End(_) => {
                let wanted = path
                    .last()
                    .is_some_and(|name| WANTED.contains(&name.as_str()));
                let trimmed = text.trim();
                if wanted && !trimmed.is_empty() && found.len() < TEXTS_MOST {
                    found.push((path.clone(), trimmed.to_string()));
                }
                text.clear();
                path.pop()?;
            }
            Xml::Text(piece) => add(&mut text, &piece),
            Xml::CData(piece) => add(&mut text, &piece),
            Xml::GeneralRef(reference) => {
                if let Some(c) = reference.resolve_char_ref().ok()? {
                    add(&mut text, c.encode_utf8(&mut [0; 4]));
                } else {
                    let name: &str = &reference;
                    let resolved = quick_xml::escape::resolve_predefined_entity(name);
                    add(&mut text, resolved.unwrap_or("?"));
                }
            }
            Xml::Eof => return Some(found),
            _ => {}
        }
    }
}

/// The first text of an element whose place ends with these names.
fn text_at<'a>(texts: &'a [(Vec<String>, String)], place: &[&str]) -> Option<&'a str> {
    texts
        .iter()
        .find(|(path, _)| path.len() >= place.len() && path[path.len() - place.len()..] == *place)
        .map(|(_, text)| text.as_str())
}

/// Where a document is asked for: at the address its URL was sent from, at this port and
/// this path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub port: u16,
    /// The path, with its query.
    pub path: String,
}

/// Where the document of a URL is asked for, when `from` sent the URL: none unless it is
/// plain HTTP at `from` itself. A URL with a name in place of an address is taken only when
/// `named`, of a protocol whose devices write their own name there: the name is never looked
/// up, and the document is asked of `from` all the same.
pub fn target(url: &str, from: Ipv6Addr, named: bool) -> Option<Target> {
    let url = Url::parse(url.trim()).ok()?;
    if url.scheme() != "http" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    match url.host()? {
        Host::Ipv6(ip) if ip == from => {}
        Host::Domain(_) if named => {}
        _ => return None,
    }
    let path = match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_string(),
    };
    Some(Target {
        port: url.port_or_known_default()?,
        path,
    })
}

/// A document to ask a device for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fetch {
    pub protocol: Protocol,
    pub on: Interface,
    pub index: u32,
    pub from: Ipv6Addr,
    pub target: Target,
    /// What is sent to get it, of a document that is asked for with a message.
    pub post: Option<String>,
}

/// The name a document tells, of the protocol it was asked by.
///
/// - **SSDP:** the friendly name of the device itself, not of one inside it.
/// - **WS-Discovery:** the computer's name, before its workgroup or its domain. A printer
///   has none there: what it calls itself is its model.
pub fn name(protocol: Protocol, document: &str) -> Option<String> {
    let texts = texts(document)?;
    match protocol {
        Protocol::Ssdp => texts
            .iter()
            .find(|(path, _)| path.as_slice() == ["root", "device", "friendlyName"])
            .map(|(_, text)| text.clone()),
        Protocol::Wsd => {
            let computer = text_at(&texts, &["Computer"])?;
            let name = computer.split(['/', '\\']).next()?.trim();
            (!name.is_empty()).then(|| name.to_string())
        }
        _ => None,
    }
}

/// The searches sent, and what their answers lead to.
#[derive(Debug)]
pub struct Upnp {
    /// When each interface was last searched over SSDP, whose answers name no search.
    searched: HashMap<u32, Instant>,
    /// The identifiers of the WS-Discovery searches that wait for answers.
    probes: VecDeque<(String, u32, Instant)>,
    /// What this program calls itself in the messages that ask for a document.
    own: String,
}

impl Default for Upnp {
    fn default() -> Self {
        Self {
            searched: HashMap::new(),
            probes: VecDeque::new(),
            own: uuid(),
        }
    }
}

impl Upnp {
    /// What is sent to search an interface, by both protocols.
    pub fn search(&mut self, link: &Link, now: Instant) -> [Send; 2] {
        self.searched.insert(link.index, now);
        let id = format!("urn:uuid:{}", uuid());
        let probe = format!(
            "{ENVELOPE}<soap:Header><wsa:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</wsa:Action><wsa:MessageID>{id}</wsa:MessageID></soap:Header><soap:Body><wsd:Probe/></soap:Body></soap:Envelope>"
        );
        self.probes
            .retain(|(_, _, at)| now.saturating_duration_since(*at) <= ANSWERS);
        if self.probes.len() >= MOST_SEARCHES {
            self.probes.pop_front();
        }
        self.probes.push_back((id, link.index, now));
        let to = |port| SocketAddr::new(IpAddr::V6(GROUP), port);
        [
            Send {
                socket: Socket::Ssdp,
                data: SEARCH.as_bytes().to_vec(),
                to: to(SSDP_PORT),
                index: Some(link.index),
            },
            Send {
                socket: Socket::Wsd,
                data: probe.into_bytes(),
                to: to(WSD_PORT),
                index: Some(link.index),
            },
        ]
    }

    /// What an answer tells the table of hosts, and the document it says to ask for.
    pub fn heard(
        &mut self,
        socket: Socket,
        data: &[u8],
        from: SocketAddr,
        index: Option<u32>,
        links: &[Link],
        now: Instant,
    ) -> (Vec<Event>, Option<Fetch>) {
        let nothing = (Vec::new(), None);
        let (Some(link), IpAddr::V6(ip)) = (
            links.iter().find(|link| Some(link.index) == index),
            from.ip(),
        ) else {
            return nothing;
        };
        if !link.on_link(from.ip()) || link.addresses.iter().any(|(own, _)| *own == from.ip()) {
            return nothing;
        }
        let Ok(text) = std::str::from_utf8(data) else {
            return nothing;
        };
        let protocol = match socket {
            Socket::Ssdp => Protocol::Ssdp,
            Socket::Wsd => Protocol::Wsd,
            _ => return nothing,
        };
        let (target, post) = match protocol {
            Protocol::Ssdp => {
                let asked = self.searched.get(&link.index);
                if !asked.is_some_and(|at| now.saturating_duration_since(*at) <= ANSWERS) {
                    return nothing;
                }
                let Some(location) = location(text) else {
                    return nothing;
                };
                (target(location, ip, false), None)
            }
            _ => {
                let Some(texts) = texts(text) else {
                    return nothing;
                };
                let relates = text_at(&texts, &["RelatesTo"]);
                let asked = self.probes.iter().any(|(id, on, at)| {
                    Some(id.as_str()) == relates
                        && *on == link.index
                        && now.saturating_duration_since(*at) <= ANSWERS
                });
                if !asked {
                    return nothing;
                }
                let endpoint =
                    text_at(&texts, &["EndpointReference", "Address"]).unwrap_or_default();
                let target = text_at(&texts, &["XAddrs"])
                    .into_iter()
                    .flat_map(str::split_whitespace)
                    .find_map(|address| target(address, ip, true));
                let get = (!endpoint.is_empty() && endpoint.len() <= 256).then(|| {
                    format!(
                        "{ENVELOPE}<soap:Header><wsa:To>{}</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/Get</wsa:Action><wsa:MessageID>urn:uuid:{}</wsa:MessageID><wsa:ReplyTo><wsa:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</wsa:Address></wsa:ReplyTo><wsa:From><wsa:Address>urn:uuid:{}</wsa:Address></wsa:From></soap:Header><soap:Body/></soap:Envelope>",
                        escaped(endpoint),
                        uuid(),
                        self.own
                    )
                });
                // Without where it is, or without what to ask it by, there is no document.
                (target.filter(|_| get.is_some()), get)
            }
        };
        let seen = Event::Hint(Hint {
            on: link.interface.clone(),
            ip: from.ip(),
            protocol,
            way: Way::Answered,
            mac: None,
        });
        let fetch = target.map(|target| Fetch {
            protocol,
            on: link.interface.clone(),
            index: link.index,
            from: ip,
            target,
            post,
        });
        (vec![seen], fetch)
    }
}

/// The URL of a device's description, of an SSDP answer: none of what is no answer, as the
/// search of another program.
fn location(answer: &str) -> Option<&str> {
    let mut lines = answer.lines();
    let mut status = lines.next()?.split_whitespace();
    if !status.next()?.starts_with("HTTP/") || status.next()? != "200" {
        return None;
    }
    lines
        .map_while(|line| (!line.is_empty()).then_some(line))
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.trim()
                .eq_ignore_ascii_case("location")
                .then(|| value.trim())
        })
        .filter(|location| !location.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mac;

    fn link() -> Link {
        Link {
            index: 2,
            temporary: Vec::new(),
            interface: Interface::new("eth0"),
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            addresses: vec![("2001:db8:1::1".parse().unwrap(), 64)],
        }
    }

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    #[test]
    fn a_document_is_only_asked_of_who_sent_its_url() {
        let from = v6("2001:db8:1::9");
        assert_eq!(
            target("http://[2001:db8:1::9]:8080/desc.xml?a=1", from, false),
            Some(Target {
                port: 8080,
                path: "/desc.xml?a=1".into()
            })
        );
        assert_eq!(
            target("http://[2001:db8:1::9]/", from, false).unwrap().port,
            80
        );
        for url in [
            "http://[2001:db8:1::8]/desc.xml",
            "https://[2001:db8:1::9]/desc.xml",
            "http://user:pass@[2001:db8:1::9]/desc.xml",
            "http://tv.lan/desc.xml",
            "http://192.168.1.9/desc.xml",
            "file:///etc/passwd",
            "not a url",
        ] {
            assert_eq!(target(url, from, false), None, "{url}");
        }
        // A name is taken of a protocol whose devices write their own there: its port and
        // its path alone are used.
        assert_eq!(
            target("http://nas:5357/abc", from, true),
            Some(Target {
                port: 5357,
                path: "/abc".into()
            })
        );
        assert_eq!(target("http://[2001:db8:1::8]:5357/abc", from, true), None);
    }

    #[test]
    fn a_name_is_read_whole_with_its_entities_and_cdata() {
        let named = |inner: &str| {
            let document =
                format!("<root><device><friendlyName>{inner}</friendlyName></device></root>");
            name(Protocol::Ssdp, &document)
        };
        assert_eq!(
            named("Bob&apos;s &amp; Ann&#39;s TV").as_deref(),
            Some("Bob's & Ann's TV")
        );
        assert_eq!(named("<![CDATA[Den TV]]>").as_deref(), Some("Den TV"));
        assert_eq!(named("&quot;Den&quot; TV").as_deref(), Some("\"Den\" TV"));
    }

    #[test]
    fn a_document_made_up_to_fill_the_memory_keeps_little() {
        let open: String = (0..32)
            .map(|i| format!("<{}{i}>", "e".repeat(4000)))
            .collect();
        let document = format!("{open}{}", "x<b/>".repeat(20_000));
        assert_eq!(texts(&document), None);
        let open: String = (0..31).map(|i| format!("<e{i}>")).collect();
        let document = format!("{open}{}", "<Address>x</Address>".repeat(20_000));
        assert_eq!(texts(&document).unwrap().len(), TEXTS_MOST);
    }

    #[test]
    fn the_name_is_the_devices_own() {
        let description = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><specVersion><major>1</major></specVersion>
<device><deviceType>urn:x</deviceType><friendlyName> Living Room TV </friendlyName>
<deviceList><device><friendlyName>Inner</friendlyName></device></deviceList></device></root>"#;
        assert_eq!(
            name(Protocol::Ssdp, description).as_deref(),
            Some("Living Room TV")
        );
        let inner_only = "<root><deviceList><device><friendlyName>Inner</friendlyName></device></deviceList></root>";
        assert_eq!(name(Protocol::Ssdp, inner_only), None);

        let metadata = r#"<s:Envelope xmlns:s="x" xmlns:pub="y"><s:Body><pub:Computer>NAS/Workgroup:HOME</pub:Computer></s:Body></s:Envelope>"#;
        assert_eq!(name(Protocol::Wsd, metadata).as_deref(), Some("NAS"));
        let in_a_domain = "<a><Computer>PC7\\Domain:CORP</Computer></a>";
        assert_eq!(name(Protocol::Wsd, in_a_domain).as_deref(), Some("PC7"));
        assert_eq!(
            name(Protocol::Wsd, "<a><b>printer</b></a>"),
            None,
            "a printer"
        );
        assert_eq!(name(Protocol::Ssdp, "<root><device>"), None, "cut short");
        assert_eq!(name(Protocol::Ssdp, "not xml <"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn an_ssdp_answer_is_taken_after_a_search_and_for_a_while() {
        let mut upnp = Upnp::default();
        let answer = b"HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLocation: http://[2001:db8:1::9]:49152/desc.xml\r\nST: upnp:rootdevice\r\n\r\n";
        let from: SocketAddr = "[2001:db8:1::9]:1900".parse().unwrap();
        let hear = |upnp: &mut Upnp, data: &[u8], from, index| {
            let (events, fetch) = upnp.heard(
                Socket::Ssdp,
                data,
                from,
                Some(index),
                &[link()],
                Instant::now(),
            );
            (events.len(), fetch)
        };
        assert_eq!(
            hear(&mut upnp, answer, from, 2),
            (0, None),
            "nothing was searched"
        );

        let [search, _] = upnp.search(&link(), Instant::now());
        assert_eq!(search.to, "[ff02::c]:1900".parse().unwrap());
        assert!(search.data.starts_with(b"M-SEARCH * HTTP/1.1\r\n"));
        let (events, fetch) = hear(&mut upnp, answer, from, 2);
        assert_eq!(events, 1);
        let fetch = fetch.unwrap();
        assert_eq!(
            (fetch.protocol, fetch.from, fetch.target.port),
            (Protocol::Ssdp, v6("2001:db8:1::9"), 49152)
        );
        assert_eq!(fetch.target.path, "/desc.xml");
        assert_eq!(fetch.post, None);

        // The search of another program, an answer from past a router, and another's URL.
        assert_eq!(hear(&mut upnp, SEARCH.as_bytes(), from, 2), (0, None));
        let far: SocketAddr = "[2606:4700::1]:1900".parse().unwrap();
        assert_eq!(hear(&mut upnp, answer, far, 2), (0, None));
        let other = b"HTTP/1.1 200 OK\r\nLOCATION: http://[2001:db8:1::8]/desc.xml\r\n\r\n";
        let (events, fetch) = hear(&mut upnp, other, from, 2);
        assert_eq!(
            (events, fetch),
            (1, None),
            "its sender is seen, and nothing is asked"
        );

        tokio::time::advance(ANSWERS + Duration::from_secs(1)).await;
        assert_eq!(hear(&mut upnp, answer, from, 2), (0, None), "too late");
    }

    #[tokio::test(start_paused = true)]
    async fn a_ws_discovery_answer_is_taken_of_the_search_it_names() {
        let mut upnp = Upnp::default();
        let [_, probe] = upnp.search(&link(), Instant::now());
        assert_eq!(probe.to, "[ff02::c]:3702".parse().unwrap());
        let sent = String::from_utf8(probe.data).unwrap();
        let id = sent
            .split("<wsa:MessageID>")
            .nth(1)
            .unwrap()
            .split('<')
            .next()
            .unwrap();
        assert!(id.starts_with("urn:uuid:") && id.len() == 45, "{id}");
        let answer = |relates: &str| {
            format!(
                r#"<soap:Envelope xmlns:soap="s" xmlns:wsa="a" xmlns:wsd="d"><soap:Header><wsa:RelatesTo>{relates}</wsa:RelatesTo></soap:Header><soap:Body><wsd:ProbeMatches><wsd:ProbeMatch><wsa:EndpointReference><wsa:Address>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:Address></wsa:EndpointReference><wsd:XAddrs>http://192.168.1.9:5357/x http://nas:5357/abc</wsd:XAddrs></wsd:ProbeMatch></wsd:ProbeMatches></soap:Body></soap:Envelope>"#
            )
        };
        let from: SocketAddr = "[fe80::9]:3702".parse().unwrap();
        let hear = |upnp: &mut Upnp, text: String| {
            let (events, fetch) = upnp.heard(
                Socket::Wsd,
                text.as_bytes(),
                from,
                Some(2),
                &[link()],
                Instant::now(),
            );
            (events.len(), fetch)
        };
        assert_eq!(hear(&mut upnp, answer("urn:uuid:another")), (0, None));
        let (events, fetch) = hear(&mut upnp, answer(id));
        assert_eq!(events, 1);
        let fetch = fetch.unwrap();
        assert_eq!(
            (
                fetch.protocol,
                fetch.target.port,
                fetch.target.path.as_str()
            ),
            (Protocol::Wsd, 5357, "/abc")
        );
        let post = fetch.post.unwrap();
        assert!(
            post.contains("<wsa:To>urn:uuid:11111111-2222-3333-4444-555555555555</wsa:To>"),
            "{post}"
        );
        assert!(post.contains("/transfer/Get</wsa:Action>"), "{post}");
    }
}
