//! ARP, of RFC 826, for IPv4 over Ethernet: the message as a packet socket gives and takes it,
//! from the hardware type on, without the Ethernet header, read and written by etherparse.

use std::net::Ipv4Addr;

use etherparse::{ArpEthIpv4Packet, ArpOperation, ArpPacket};

use crate::Mac;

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
        let message = ArpPacket::from_slice(packet).ok()?.try_eth_ipv4().ok()?;
        let request = match message.operation {
            ArpOperation::REQUEST => true,
            ArpOperation::REPLY => false,
            _ => return None,
        };
        Some(Self {
            request,
            sender_mac: Mac::new(message.sender_mac),
            sender_ip: Ipv4Addr::from(message.sender_ipv4),
            target_mac: Mac::new(message.target_mac),
            target_ip: Ipv4Addr::from(message.target_ipv4),
        })
    }

    /// The message, as it is sent.
    pub fn bytes(&self) -> [u8; LENGTH] {
        let message = ArpEthIpv4Packet {
            operation: if self.request {
                ArpOperation::REQUEST
            } else {
                ArpOperation::REPLY
            },
            sender_mac: self.sender_mac.bytes(),
            sender_ipv4: self.sender_ip.octets(),
            target_mac: self.target_mac.bytes(),
            target_ipv4: self.target_ip.octets(),
        };
        let mut packet = [0u8; LENGTH];
        packet.copy_from_slice(&ArpPacket::from(message).to_bytes());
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
