//! ARP, of RFC 826, for IPv4 over Ethernet: the message as a packet socket gives and takes it,
//! from the hardware type on, without the Ethernet header.

use std::net::Ipv4Addr;

use crate::Mac;

const HARDWARE_ETHERNET: u16 = 1;
const PROTOCOL_IPV4: u16 = 0x0800;
const REQUEST: u16 = 1;
const REPLY: u16 = 2;

/// The length of a message for IPv4 over Ethernet.
pub const LENGTH: usize = 28;

/// The MAC every host of a link takes frames for.
pub const BROADCAST: Mac = Mac::new([0xff; 6]);

/// An ARP message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Message {
    /// A question, and not an answer.
    pub request: bool,
    pub sender_mac: Mac,
    pub sender_ip: Ipv4Addr,
    pub target_mac: Mac,
    pub target_ip: Ipv4Addr,
}

impl Message {
    /// Reads a message, if it is one for IPv4 over Ethernet and well formed. A frame is padded
    /// to Ethernet's shortest, so what follows the message is passed over.
    pub fn parse(packet: &[u8]) -> Option<Self> {
        let (head, rest) = packet.split_first_chunk::<8>()?;
        if u16::from_be_bytes([head[0], head[1]]) != HARDWARE_ETHERNET
            || u16::from_be_bytes([head[2], head[3]]) != PROTOCOL_IPV4
            || head[4] != 6
            || head[5] != 4
        {
            return None;
        }
        let request = match u16::from_be_bytes([head[6], head[7]]) {
            REQUEST => true,
            REPLY => false,
            _ => return None,
        };
        let (sender_mac, rest) = rest.split_first_chunk::<6>()?;
        let (sender_ip, rest) = rest.split_first_chunk::<4>()?;
        let (target_mac, rest) = rest.split_first_chunk::<6>()?;
        let (target_ip, _) = rest.split_first_chunk::<4>()?;
        Some(Self {
            request,
            sender_mac: Mac::new(*sender_mac),
            sender_ip: Ipv4Addr::from(*sender_ip),
            target_mac: Mac::new(*target_mac),
            target_ip: Ipv4Addr::from(*target_ip),
        })
    }

    /// The message, as it is sent.
    pub fn bytes(&self) -> [u8; LENGTH] {
        let mut packet = [0u8; LENGTH];
        packet[0..2].copy_from_slice(&HARDWARE_ETHERNET.to_be_bytes());
        packet[2..4].copy_from_slice(&PROTOCOL_IPV4.to_be_bytes());
        packet[4] = 6;
        packet[5] = 4;
        let operation = if self.request { REQUEST } else { REPLY };
        packet[6..8].copy_from_slice(&operation.to_be_bytes());
        packet[8..14].copy_from_slice(&self.sender_mac.bytes());
        packet[14..18].copy_from_slice(&self.sender_ip.octets());
        packet[18..24].copy_from_slice(&self.target_mac.bytes());
        packet[24..28].copy_from_slice(&self.target_ip.octets());
        packet
    }
}

/// The question of who has `target`, asked by the host of `sender_mac` and `sender_ip`.
pub fn request(sender_mac: Mac, sender_ip: Ipv4Addr, target: Ipv4Addr) -> [u8; LENGTH] {
    Message {
        request: true,
        sender_mac,
        sender_ip,
        target_mac: Mac::new([0; 6]),
        target_ip: target,
    }
    .bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(last: u8) -> Mac {
        Mac::new([2, 0, 0, 0, 0, last])
    }

    #[test]
    fn a_request_reads_as_it_was_written() {
        let packet = request(
            mac(1),
            Ipv4Addr::new(192, 168, 1, 5),
            Ipv4Addr::new(192, 168, 1, 9),
        );
        assert_eq!(
            Message::parse(&packet),
            Some(Message {
                request: true,
                sender_mac: mac(1),
                sender_ip: Ipv4Addr::new(192, 168, 1, 5),
                target_mac: Mac::new([0; 6]),
                target_ip: Ipv4Addr::new(192, 168, 1, 9),
            })
        );
    }

    #[test]
    fn the_padding_of_a_frame_is_passed_over() {
        let mut packet = request(
            mac(1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        )
        .to_vec();
        packet.extend_from_slice(&[0; 18]);
        assert!(Message::parse(&packet).is_some());
    }

    #[test]
    fn what_is_not_ipv4_over_ethernet_is_nothing() {
        let good = request(
            mac(1),
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        assert_eq!(Message::parse(&good[..27]), None, "cut short");
        for (at, value) in [(1, 6), (3, 0xdd), (4, 8), (5, 16), (7, 3), (7, 0)] {
            let mut packet = good;
            packet[at] = value;
            assert_eq!(Message::parse(&packet), None, "byte {at} as {value}");
        }
    }
}
