//! DNS messages, of RFC 1035, as far as the discovery reads and writes them: a question for
//! one name, and the address and pointer records of an answer. mDNS, LLMNR, NetBIOS and
//! reverse DNS all speak in this shape.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_AAAA: u16 = 28;
/// NetBIOS's node status.
pub const TYPE_NBSTAT: u16 = 33;
pub const CLASS_IN: u16 = 1;

/// The flag of a message that is an answer.
const RESPONSE: u16 = 0x8000;
/// The flag that asks a server to find the answer elsewhere when it doesn't have it.
pub const RECURSION_DESIRED: u16 = 0x0100;

/// The longest name, in its bytes on the wire.
const LONGEST_NAME: usize = 255;
/// How many times a name may point elsewhere in its message: one that points more loops.
const MOST_POINTERS: usize = 16;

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
    /// Of any other type, as it is on the wire.
    Other(Vec<u8>),
}

impl Message {
    /// Reads a message, and at most `most` of its records. Nothing is taken from one that is
    /// wrong anywhere before that: a message cut short, a name that loops.
    pub fn parse(packet: &[u8], most: usize) -> Option<Self> {
        let (head, _) = packet.split_first_chunk::<12>()?;
        let word = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
        let flags = word(2);
        let (questions, answers, authorities, additionals) = (word(4), word(6), word(8), word(10));
        let mut at = 12;
        let mut message = Self {
            id: word(0),
            response: flags & RESPONSE != 0,
            opcode: ((flags >> 11) & 0xf) as u8,
            rcode: (flags & 0xf) as u8,
            questions: Vec::new(),
            records: Vec::new(),
            answers,
        };
        for _ in 0..questions {
            let name = name(packet, &mut at)?;
            let rest = packet.get(at..at + 4)?;
            message.questions.push(Question {
                name,
                kind: u16::from_be_bytes([rest[0], rest[1]]),
                class: u16::from_be_bytes([rest[2], rest[3]]) & 0x7fff,
            });
            at += 4;
        }
        let sections = [(answers, true), (authorities, false), (additionals, true)];
        for (count, taken) in sections {
            for _ in 0..count {
                if message.records.len() >= most {
                    return Some(message);
                }
                let record = record(packet, &mut at)?;
                if taken {
                    message.records.push(record);
                }
            }
        }
        Some(message)
    }
}

fn record(packet: &[u8], at: &mut usize) -> Option<Record> {
    let name = name(packet, at)?;
    let head = packet.get(*at..*at + 10)?;
    let kind = u16::from_be_bytes([head[0], head[1]]);
    let class = u16::from_be_bytes([head[2], head[3]]) & 0x7fff;
    let ttl = u32::from_be_bytes([head[4], head[5], head[6], head[7]]);
    let length = usize::from(u16::from_be_bytes([head[8], head[9]]));
    let start = *at + 10;
    let raw = packet.get(start..start + length)?;
    *at = start + length;
    let data = match kind {
        TYPE_A => Data::A(Ipv4Addr::from(<[u8; 4]>::try_from(raw).ok()?)),
        TYPE_AAAA => Data::Aaaa(Ipv6Addr::from(<[u8; 16]>::try_from(raw).ok()?)),
        TYPE_PTR => {
            let mut inside = start;
            let target = self::name(packet, &mut inside)?;
            if inside != start + length {
                return None;
            }
            Data::Ptr(target)
        }
        _ => Data::Other(raw.to_vec()),
    };
    Some(Record {
        name,
        kind,
        class,
        ttl,
        data,
    })
}

/// Reads the name at `at`, and moves `at` past it. Its labels are joined by dots, in lower
/// case: a byte of a label that is a dot, or neither printable ASCII nor a space, is read as `?`, so that a
/// label is never taken for two.
fn name(packet: &[u8], at: &mut usize) -> Option<String> {
    let mut text = String::new();
    let mut here = *at;
    let mut pointers = 0;
    let mut length = 0;
    // Where the name ends in the message: after its first pointer, if it has one.
    let mut end = None;
    loop {
        let size = usize::from(*packet.get(here)?);
        match size & 0xc0 {
            0xc0 => {
                let low = usize::from(*packet.get(here + 1)?);
                end.get_or_insert(here + 2);
                pointers += 1;
                if pointers > MOST_POINTERS {
                    return None;
                }
                here = (size & 0x3f) << 8 | low;
            }
            0 if size == 0 => {
                *at = end.unwrap_or(here + 1);
                return Some(text);
            }
            0 => {
                let label = packet.get(here + 1..here + 1 + size)?;
                length += size + 1;
                if length > LONGEST_NAME {
                    return None;
                }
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
                here += 1 + size;
            }
            _ => return None,
        }
    }
}

/// A question for one name, as a message: none for a name that can't be written, as one with
/// a label of more than 63 bytes.
pub fn query(id: u16, name: &str, kind: u16, flags: u16) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(18 + name.len());
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&flags.to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.').filter(|label| !label.is_empty()) {
        packet.push(u8::try_from(label.len()).ok().filter(|l| *l <= 63)?);
        packet.extend_from_slice(label.as_bytes());
    }
    if packet.len() - 12 >= LONGEST_NAME {
        return None;
    }
    packet.push(0);
    packet.extend_from_slice(&kind.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(packet)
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
                Data::Other(raw) => (TYPE_NBSTAT, raw.clone()),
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
