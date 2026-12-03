//! DNS messages, of RFC 1035, as far as the discovery reads and writes them: a question for
//! one name, and the address and pointer records of an answer. mDNS, LLMNR and reverse DNS
//! speak in this shape. hickory-proto reads and writes them: what is here says what the
//! discovery takes of a message, and how many of its records at most.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use hickory_proto::op::{Header, Message as Wire, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, Record as WireRecord, RecordType};
use hickory_proto::serialize::binary::{BinDecodable, BinDecoder};

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_AAAA: u16 = 28;
pub const CLASS_IN: u16 = 1;

/// The flag that asks a server to find the answer elsewhere when it doesn't have it.
pub const RECURSION_DESIRED: u16 = 0x0100;

/// A message, read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub id: u16,
    pub response: bool,
    pub opcode: u8,
    pub rcode: u8,
    pub questions: Vec<Question>,
    /// The records of the answer, and those added to it: not those of the authority.
    pub records: Vec<Record>,
    /// How many records the answer section says it has.
    pub answers: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    pub name: String,
    pub kind: u16,
    pub class: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// In lower case, without the dot at its end.
    pub name: String,
    /// Its first label as it was said: in its own case, of UTF-8, as a service's instance is
    /// named, as `Living Room`. A character that is a dot or a control is read as `?`.
    pub label: String,
    pub kind: u16,
    /// Without the bit mDNS sets in it, which says the record replaces what was cached.
    pub class: u16,
    pub ttl: u32,
    pub data: Data,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    A(Ipv4Addr),
    Aaaa(Ipv6Addr),
    Ptr(String),
    /// Of a name that is another's alias: that other name.
    Cname(String),
    /// A service's: the name of the host that offers it, in lower case, without the dot at its
    /// end, and its port.
    Srv {
        target: String,
        port: u16,
    },
    /// A service's text: its strings, each as it was said, as `key=value`.
    Txt(Vec<Vec<u8>>),
    /// Of any other type.
    Other,
}

impl Message {
    /// Reads a message, and at most `most` of its records. Nothing is taken from one that is
    /// wrong anywhere: a message cut short, a name that loops.
    ///
    /// It is read record by record, and not as hickory reads a message: that refuses the whole
    /// of one with a record of no data, which responders send as a service's text of no string
    /// (RFC 6763 6.1), and which is read here as that.
    pub fn parse(packet: &[u8], most: usize) -> Option<Self> {
        let mut decoder = BinDecoder::new(packet);
        let Header { metadata, counts } = Header::read(&mut decoder).ok()?;
        let queries = (0..counts.queries)
            .map(|_| Query::read(&mut decoder).ok())
            .collect::<Option<Vec<_>>>()?;
        let mut section = |count: u16| {
            (0..count)
                .map(|_| WireRecord::read(&mut decoder).ok())
                .collect::<Option<Vec<_>>>()
        };
        let answers = section(counts.answers)?;
        section(counts.authorities)?;
        let additionals = section(counts.additionals)?;
        let questions = queries
            .iter()
            .map(|query| Question {
                name: text(&query.name),
                kind: u16::from(query.query_type),
                class: u16::from(query.query_class),
            })
            .collect();
        let records = answers
            .iter()
            .chain(&additionals)
            .filter(|record| record.record_type() != RecordType::OPT)
            .take(most)
            .map(|record| Record {
                name: text(&record.name),
                label: label(&record.name),
                kind: u16::from(record.record_type()),
                class: u16::from(record.dns_class),
                ttl: record.ttl,
                data: match &record.data {
                    RData::A(a) => Data::A(a.0),
                    RData::AAAA(aaaa) => Data::Aaaa(aaaa.0),
                    RData::PTR(ptr) => Data::Ptr(text(&ptr.0)),
                    RData::CNAME(cname) => Data::Cname(text(&cname.0)),
                    RData::SRV(srv) => Data::Srv {
                        target: text(&srv.target),
                        port: srv.port,
                    },
                    RData::TXT(txt) => Data::Txt(txt.txt_data.iter().map(|s| s.to_vec()).collect()),
                    RData::Update0(RecordType::TXT) => Data::Txt(Vec::new()),
                    _ => Data::Other,
                },
            })
            .collect();
        Some(Self {
            id: metadata.id,
            response: metadata.message_type == MessageType::Response,
            opcode: u8::from(metadata.op_code),
            rcode: metadata.response_code.low(),
            questions,
            records,
            answers: counts.answers,
        })
    }
}

/// A name as text: its labels joined by dots, in lower case. A byte of a label that is a dot,
/// or neither printable ASCII nor a space, is read as `?`, so that a label is never taken for
/// two.
fn text(name: &Name) -> String {
    let mut text = String::new();
    for label in name.iter() {
        if !text.is_empty() {
            text.push('.');
        }
        text.extend(label.iter().map(|&byte| {
            if (byte.is_ascii_graphic() || byte == b' ') && byte != b'.' {
                char::from(byte.to_ascii_lowercase())
            } else {
                '?'
            }
        }));
    }
    text
}

/// The first label of a name as it was said: of UTF-8, in its own case.
fn label(name: &Name) -> String {
    name.iter()
        .next()
        .map(|label| {
            String::from_utf8_lossy(label)
                .chars()
                .map(|c| if c == '.' || c.is_control() { '?' } else { c })
                .collect()
        })
        .unwrap_or_default()
}

/// A question for one name, as a message: none for a name that can't be written, as one with
/// a label of more than 63 bytes.
pub fn query(id: u16, name: &str, kind: u16, flags: u16) -> Option<Vec<u8>> {
    let mut name = Name::from_ascii(name).ok()?;
    name.set_fqdn(true);
    let mut message = Wire::new(id, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = flags & RECURSION_DESIRED != 0;
    message.add_query(Query::query(name, RecordType::from(kind)));
    message.to_vec().ok()
}

/// The name whose pointer record tells the name of an address: `5.1.168.192.in-addr.arpa`.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa")
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(72);
            for byte in v6.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0xf, byte >> 4));
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

/// The address a reverse name is of: none for any other name, a service's among them.
pub fn reverse_address(name: &str) -> Option<IpAddr> {
    if let Some(rest) = name.strip_suffix(".in-addr.arpa") {
        let parts: Vec<u8> = rest
            .split('.')
            .map(|part| {
                // As a number is written: `01` is no part of an address.
                (part.len() <= 3 && (part == "0" || !part.starts_with('0')))
                    .then(|| part.parse().ok())
                    .flatten()
            })
            .collect::<Option<_>>()?;
        let [d, c, b, a] = <[u8; 4]>::try_from(parts).ok()?;
        return Some(IpAddr::V4(Ipv4Addr::new(a, b, c, d)));
    }
    let rest = name.strip_suffix(".ip6.arpa")?;
    let mut bits = 0u128;
    let mut count = 0;
    for part in rest.split('.') {
        let &[digit] = part.as_bytes() else {
            return None;
        };
        let nibble = char::from(digit).to_digit(16)?;
        if count >= 32 {
            return None;
        }
        bits |= u128::from(nibble) << (4 * count);
        count += 1;
    }
    (count == 32).then(|| IpAddr::V6(Ipv6Addr::from_bits(bits)))
}

#[cfg(test)]
pub(crate) mod testing {
    //! Messages for the tests, written as a server would.

    use super::*;

    pub fn encode_name(packet: &mut Vec<u8>, name: &str) {
        for label in name.split('.').filter(|label| !label.is_empty()) {
            packet.push(label.len() as u8);
            packet.extend_from_slice(label.as_bytes());
        }
        packet.push(0);
    }

    /// An answer with these records in its answer section, and no question.
    pub fn response(id: u16, records: &[(&str, u16, u32, Data)]) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend_from_slice(&id.to_be_bytes());
        packet.extend_from_slice(&0x8400u16.to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&(records.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        for (name, class, ttl, data) in records {
            encode_name(&mut packet, name);
            let (kind, raw) = match data {
                Data::A(ip) => (TYPE_A, ip.octets().to_vec()),
                Data::Aaaa(ip) => (TYPE_AAAA, ip.octets().to_vec()),
                Data::Ptr(target) => {
                    let mut raw = Vec::new();
                    encode_name(&mut raw, target);
                    (TYPE_PTR, raw)
                }
                Data::Cname(target) => {
                    let mut raw = Vec::new();
                    encode_name(&mut raw, target);
                    (5, raw)
                }
                Data::Srv { target, port } => {
                    // Its priority, weight and port, then its target.
                    let mut raw = vec![0, 0, 0, 0];
                    raw.extend_from_slice(&port.to_be_bytes());
                    encode_name(&mut raw, target);
                    (33, raw)
                }
                Data::Txt(strings) => {
                    let mut raw = Vec::new();
                    for string in strings {
                        raw.push(string.len() as u8);
                        raw.extend_from_slice(string);
                    }
                    (16, raw)
                }
                Data::Other => (13, vec![1, b'a', 1, b'b']),
            };
            packet.extend_from_slice(&kind.to_be_bytes());
            packet.extend_from_slice(&class.to_be_bytes());
            packet.extend_from_slice(&ttl.to_be_bytes());
            packet.extend_from_slice(&(raw.len() as u16).to_be_bytes());
            packet.extend_from_slice(&raw);
        }
        packet
    }

    /// The answer to a question: the question again, and these records.
    pub fn answer(question: &[u8], records: &[(&str, u16, u32, Data)]) -> Vec<u8> {
        let id = u16::from_be_bytes([question[0], question[1]]);
        let mut packet = response(id, records);
        packet[5] = 1;
        let tail = packet.split_off(12);
        packet.extend_from_slice(&question[12..]);
        packet.extend_from_slice(&tail);
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_reverse_name_is_of_its_address_and_back() {
        for (address, name) in [
            ("192.168.1.5", "5.1.168.192.in-addr.arpa"),
            (
                "2001:db8::567:89ab",
                "b.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            ),
        ] {
            assert_eq!(reverse_name(ip(address)), name);
            assert_eq!(reverse_address(name), Some(ip(address)));
        }
        for name in [
            "_services._dns-sd._udp.local",
            "1.168.192.in-addr.arpa",
            "5.1.168.192.1.in-addr.arpa",
            "05.1.168.192.in-addr.arpa",
            "256.1.168.192.in-addr.arpa",
            "b.a.9.8.ip6.arpa",
            "bb.a.9.8.7.6.5.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa",
            "in-addr.arpa",
        ] {
            assert_eq!(reverse_address(name), None, "{name}");
        }
    }

    #[test]
    fn a_question_reads_as_it_was_written() {
        let packet = query(7, "5.1.168.192.in-addr.arpa", TYPE_PTR, RECURSION_DESIRED).unwrap();
        let message = Message::parse(&packet, 8).unwrap();
        assert!(!message.response);
        assert_eq!(message.id, 7);
        assert_eq!(
            message.questions,
            [Question {
                name: "5.1.168.192.in-addr.arpa".into(),
                kind: TYPE_PTR,
                class: CLASS_IN
            }]
        );
        assert_eq!(query(1, &"a".repeat(64), TYPE_A, 0), None);
    }

    #[test]
    fn an_answer_gives_its_addresses_and_pointers() {
        let packet = response(
            0,
            &[
                (
                    "NAS.local",
                    0x8001,
                    120,
                    Data::A("192.168.1.9".parse().unwrap()),
                ),
                (
                    "nas.local",
                    1,
                    120,
                    Data::Aaaa("2001:db8::9".parse().unwrap()),
                ),
                (
                    "9.1.168.192.in-addr.arpa",
                    1,
                    120,
                    Data::Ptr("nas.local".into()),
                ),
            ],
        );
        let message = Message::parse(&packet, 8).unwrap();
        assert!(message.response);
        assert_eq!(message.records.len(), 3);
        assert_eq!(message.records[0].name, "nas.local", "in lower case");
        assert_eq!(message.records[0].class, 1, "without mDNS's bit");
        assert_eq!(message.records[2].data, Data::Ptr("nas.local".into()));
        assert_eq!(Message::parse(&packet, 2).unwrap().records.len(), 2);
    }

    #[test]
    fn a_service_gives_its_host_its_port_and_its_text() {
        let packet = response(
            0,
            &[
                (
                    "Living Room._airplay._tcp.local",
                    0x8001,
                    120,
                    Data::Srv {
                        target: "Living-Room.local".into(),
                        port: 7000,
                    },
                ),
                (
                    "Living Room._airplay._tcp.local",
                    0x8001,
                    4500,
                    Data::Txt(vec![b"model=AppleTV6,2".to_vec(), b"flag".to_vec()]),
                ),
            ],
        );
        let message = Message::parse(&packet, 8).unwrap();
        assert_eq!(message.records[0].name, "living room._airplay._tcp.local");
        assert_eq!(message.records[0].label, "Living Room", "in its own case");
        assert_eq!(
            message.records[0].data,
            Data::Srv {
                target: "living-room.local".into(),
                port: 7000
            }
        );
        assert_eq!(
            message.records[1].data,
            Data::Txt(vec![b"model=AppleTV6,2".to_vec(), b"flag".to_vec()])
        );
    }

    #[test]
    fn a_name_that_points_back_is_followed() {
        // The second record's name points at the first's.
        let mut packet = response(0, &[("nas.local", 1, 120, Data::A([10, 0, 0, 1].into()))]);
        packet[7] = 2;
        packet.extend_from_slice(&[0xc0, 12]);
        packet.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 10, 0, 0, 2]);
        let message = Message::parse(&packet, 8).unwrap();
        assert_eq!(message.records[1].name, "nas.local");
        assert_eq!(message.records[1].data, Data::A([10, 0, 0, 2].into()));
    }

    #[test]
    fn nothing_is_taken_from_a_message_that_is_wrong() {
        let good = response(0, &[("nas.local", 1, 120, Data::A([10, 0, 0, 1].into()))]);
        assert_eq!(
            Message::parse(&good[..good.len() - 1], 8),
            None,
            "cut short"
        );
        assert_eq!(Message::parse(&good[..11], 8), None);

        // A name that points at itself.
        let mut looping = good[..12].to_vec();
        looping.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]);
        assert_eq!(Message::parse(&looping, 8), None);

        // An address of three bytes.
        let mut short = good.clone();
        let at = short.len() - 5;
        short[at] = 3;
        short.pop();
        assert_eq!(Message::parse(&short, 8), None);
    }

    #[test]
    fn a_record_of_no_data_is_read_with_the_others() {
        // A service's text of no string, which responders send (RFC 6763 6.1), and an address.
        let packet = response(
            0,
            &[
                ("tv._airplay._tcp.local", 1, 4500, Data::Txt(vec![])),
                ("tv.local", 1, 120, Data::A([10, 0, 0, 1].into())),
            ],
        );
        let message = Message::parse(&packet, 8).unwrap();
        assert_eq!(message.records[0].data, Data::Txt(vec![]));
        assert_eq!(message.records[1].data, Data::A([10, 0, 0, 1].into()));
    }

    #[test]
    fn a_dot_inside_a_label_is_not_read_as_two_labels() {
        let mut packet = response(0, &[]);
        packet[7] = 1;
        packet.extend_from_slice(&[7]);
        packet.extend_from_slice(b"a.b c\x00d");
        packet.extend_from_slice(&[0, 0, 1, 0, 1, 0, 0, 0, 1, 0, 4, 1, 2, 3, 4]);
        assert_eq!(
            Message::parse(&packet, 8).unwrap().records[0].name,
            "a?b c?d"
        );
    }
}
