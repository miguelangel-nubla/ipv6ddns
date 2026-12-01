//! ICMPv6: echo, and the neighbor discovery of RFC 4861. The messages as a raw ICMPv6 socket
//! gives and takes them: from the type on, with the checksum left to the kernel.

use std::net::Ipv6Addr;

use crate::Mac;

const ECHO_REQUEST: u8 = 128;
const ECHO_REPLY: u8 = 129;
const NEIGHBOR_SOLICITATION: u8 = 135;
const NEIGHBOR_ADVERTISEMENT: u8 = 136;

const OPTION_SOURCE_LINK_LAYER: u8 = 1;
const OPTION_TARGET_LINK_LAYER: u8 = 2;

/// The hop limit of every neighbor discovery message: one that passed a router has less, and
/// is no neighbor's.
pub const NEIGHBOR_HOP_LIMIT: u8 = 255;

/// What the discovery reads of ICMPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    EchoReply {
        id: u16,
        sequence: u16,
    },
    /// A host asks who has `target`. `source_mac` is its own MAC, when it tells.
    Solicitation {
        target: Ipv6Addr,
        source_mac: Option<Mac>,
    },
    /// A host says it has `target`. `target_mac` is its MAC, when it tells: an answer to a
    /// question sent to it alone may leave it out.
    Advertisement {
        target: Ipv6Addr,
        target_mac: Option<Mac>,
        /// It answers a solicitation: not said unasked.
        solicited: bool,
    },
}

impl Message {
    /// Reads a message, if it is one of those and well formed. Anything else is none: other
    /// types, a message cut short, an option of length zero, a code that isn't zero.
    pub fn parse(packet: &[u8]) -> Option<Self> {
        let (&[kind, code, _, _], rest) = packet.split_first_chunk()?;
        if code != 0 {
            return None;
        }
        match kind {
            ECHO_REPLY => {
                let (head, _) = rest.split_first_chunk::<4>()?;
                Some(Self::EchoReply {
                    id: u16::from_be_bytes([head[0], head[1]]),
                    sequence: u16::from_be_bytes([head[2], head[3]]),
                })
            }
            NEIGHBOR_SOLICITATION => {
                let (_reserved, rest) = rest.split_first_chunk::<4>()?;
                let (target, options) = rest.split_first_chunk::<16>()?;
                let target = Ipv6Addr::from(*target);
                if target.is_multicast() {
                    return None;
                }
                Some(Self::Solicitation {
                    target,
                    source_mac: link_layer_option(options, OPTION_SOURCE_LINK_LAYER)?,
                })
            }
            NEIGHBOR_ADVERTISEMENT => {
                let (flags, rest) = rest.split_first_chunk::<4>()?;
                let (target, options) = rest.split_first_chunk::<16>()?;
                let target = Ipv6Addr::from(*target);
                if target.is_multicast() {
                    return None;
                }
                Some(Self::Advertisement {
                    target,
                    target_mac: link_layer_option(options, OPTION_TARGET_LINK_LAYER)?,
                    solicited: flags[0] & 0x40 != 0,
                })
            }
            _ => None,
        }
    }
}

/// The MAC of the link-layer option of that type, among the options: `Some(None)` without it,
/// and `None` when the options are not well formed, which makes the whole message none
/// (RFC 4861, 6.1). An option of that type that is no Ethernet address, or a group's, is as none.
fn link_layer_option(mut options: &[u8], wanted: u8) -> Option<Option<Mac>> {
    let mut found = None;
    while !options.is_empty() {
        let (&[kind, units], _) = options.split_first_chunk()?;
        let length = usize::from(units) * 8;
        if length == 0 || length > options.len() {
            return None;
        }
        let (option, rest) = options.split_at(length);
        if kind == wanted
            && found.is_none()
            && let Ok(bytes) = <[u8; 6]>::try_from(&option[2..])
        {
            let mac = Mac::new(bytes);
            if !mac.is_multicast() && !mac.is_zero() {
                found = Some(mac);
            }
        }
        options = rest;
    }
    Some(found)
}

/// An echo request, which every host answers: sent to all of a link at once, it finds them.
pub fn echo_request(id: u16, sequence: u16) -> Vec<u8> {
    let mut packet = vec![ECHO_REQUEST, 0, 0, 0];
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet
}

/// A solicitation for `target`, from the host of `source_mac`: the answer tells the target's MAC.
pub fn solicitation(target: Ipv6Addr, source_mac: Mac) -> Vec<u8> {
    let mut packet = vec![NEIGHBOR_SOLICITATION, 0, 0, 0, 0, 0, 0, 0];
    packet.extend_from_slice(&target.octets());
    packet.extend_from_slice(&[OPTION_SOURCE_LINK_LAYER, 1]);
    packet.extend_from_slice(&source_mac.bytes());
    packet
}

/// The group that the host of an address listens to for the solicitations of that address:
/// `ff02::1:ffXX:XXXX`, with the address's last three bytes.
pub fn solicited_node(target: Ipv6Addr) -> Ipv6Addr {
    let o = target.octets();
    Ipv6Addr::from([
        0xff, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0xff, o[13], o[14], o[15],
    ])
}

/// Every host of a link.
pub const ALL_NODES: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);

#[cfg(test)]
mod tests {
    use super::*;

    fn mac() -> Mac {
        Mac::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55])
    }

    fn target() -> Ipv6Addr {
        "2001:db8::abcd:1234".parse().unwrap()
    }

    fn advertisement(flags: u8, options: &[u8]) -> Vec<u8> {
        let mut packet = vec![NEIGHBOR_ADVERTISEMENT, 0, 0, 0, flags, 0, 0, 0];
        packet.extend_from_slice(&target().octets());
        packet.extend_from_slice(options);
        packet
    }

    #[test]
    fn a_solicitation_written_reads_back() {
        let packet = solicitation(target(), mac());
        assert_eq!(packet.len(), 32);
        assert_eq!(
            Message::parse(&packet),
            Some(Message::Solicitation {
                target: target(),
                source_mac: Some(mac())
            })
        );
    }

    #[test]
    fn an_advertisement_tells_its_target_its_mac_and_whether_it_was_asked() {
        let option = [
            OPTION_TARGET_LINK_LAYER,
            1,
            0x00,
            0x11,
            0x22,
            0x33,
            0x44,
            0x55,
        ];
        assert_eq!(
            Message::parse(&advertisement(0x60, &option)),
            Some(Message::Advertisement {
                target: target(),
                target_mac: Some(mac()),
                solicited: true
            })
        );
        assert_eq!(
            Message::parse(&advertisement(0x20, &[])),
            Some(Message::Advertisement {
                target: target(),
                target_mac: None,
                solicited: false
            })
        );
        // The option of the other type is not its MAC, and an option unknown is passed over.
        let other = [
            OPTION_SOURCE_LINK_LAYER,
            1,
            1,
            2,
            3,
            4,
            5,
            6,
            14,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        assert_eq!(
            Message::parse(&advertisement(0, &other)),
            Some(Message::Advertisement {
                target: target(),
                target_mac: None,
                solicited: false
            })
        );
    }

    #[test]
    fn a_mac_that_no_host_has_is_as_none() {
        for bytes in [[0x33, 0x33, 0, 0, 0, 1], [0; 6]] {
            let mut option = vec![OPTION_TARGET_LINK_LAYER, 1];
            option.extend_from_slice(&bytes);
            assert_eq!(
                Message::parse(&advertisement(0, &option)),
                Some(Message::Advertisement {
                    target: target(),
                    target_mac: None,
                    solicited: false
                })
            );
        }
        // A link-layer address longer than Ethernet's.
        let long = [
            OPTION_TARGET_LINK_LAYER,
            2,
            1,
            2,
            3,
            4,
            5,
            6,
            7,
            8,
            9,
            10,
            11,
            12,
            13,
            14,
        ];
        assert_eq!(
            Message::parse(&advertisement(0, &long)),
            Some(Message::Advertisement {
                target: target(),
                target_mac: None,
                solicited: false
            })
        );
    }

    #[test]
    fn what_is_not_well_formed_is_no_message() {
        let good = advertisement(
            0,
            &[
                OPTION_TARGET_LINK_LAYER,
                1,
                0x00,
                0x11,
                0x22,
                0x33,
                0x44,
                0x55,
            ],
        );
        for length in 0..good.len() {
            if length == 24 {
                // Whole, without its option.
                continue;
            }
            assert_eq!(Message::parse(&good[..length]), None, "cut at {length}");
        }
        assert_eq!(
            Message::parse(&advertisement(
                0,
                &[OPTION_TARGET_LINK_LAYER, 0, 0, 0, 0, 0, 0, 0]
            )),
            None,
            "an option of length zero"
        );
        assert_eq!(
            Message::parse(&advertisement(
                0,
                &[OPTION_TARGET_LINK_LAYER, 2, 0, 0, 0, 0, 0, 0]
            )),
            None,
            "an option longer than the message"
        );
        let mut coded = good.clone();
        coded[1] = 1;
        assert_eq!(Message::parse(&coded), None, "a code that isn't zero");
        let mut group = good;
        group[8] = 0xff;
        assert_eq!(Message::parse(&group), None, "a group as the target");
        assert_eq!(
            Message::parse(&[134, 0, 0, 0, 0, 0, 0, 0]),
            None,
            "another type"
        );
    }

    #[test]
    fn an_echo_reply_tells_whose_request_it_answers() {
        let mut reply = echo_request(0xbeef, 7);
        assert_eq!(Message::parse(&reply), None, "a request is not read");
        reply[0] = ECHO_REPLY;
        reply.extend_from_slice(b"payload");
        assert_eq!(
            Message::parse(&reply),
            Some(Message::EchoReply {
                id: 0xbeef,
                sequence: 7
            })
        );
    }

    #[test]
    fn the_group_of_an_address_has_its_last_three_bytes() {
        assert_eq!(
            solicited_node(target()),
            "ff02::1:ffcd:1234".parse::<Ipv6Addr>().unwrap()
        );
    }
}
