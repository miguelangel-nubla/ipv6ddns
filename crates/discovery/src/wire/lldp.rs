//! LLDP, of IEEE 802.1AB: what a switch, an access point or a phone says of itself to the
//! link, read from what follows the Ethernet header.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::Mac;

pub const ETHERTYPE: u16 = 0x88cc;

/// The groups LLDP is sent to: the first is never passed on by a bridge, the other two reach
/// a little further.
pub const GROUPS: [Mac; 3] = [
    Mac::new([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]),
    Mac::new([0x01, 0x80, 0xc2, 0x00, 0x00, 0x03]),
    Mac::new([0x01, 0x80, 0xc2, 0x00, 0x00, 0x00]),
];

const END: u8 = 0;
const CHASSIS_ID: u8 = 1;
const TIME_TO_LIVE: u8 = 3;
const SYSTEM_NAME: u8 = 5;
const MANAGEMENT_ADDRESS: u8 = 8;

/// How many addresses of a frame are read.
const MOST_ADDRESSES: usize = 8;

/// What a device said of itself.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Neighbor {
    pub name: Option<String>,
    /// The chassis's MAC, when its ID is one, of a host: a switch whose ports each have their
    /// own sends from a port's.
    pub chassis: Option<Mac>,
    /// The addresses it says it is managed at: its word, which nothing proves.
    pub addresses: Vec<IpAddr>,
}

/// Reads a frame, if it is well formed and its device stays: one with a lifetime of zero says
/// it leaves.
pub fn parse(frame: &[u8]) -> Option<Neighbor> {
    let mut neighbor = Neighbor::default();
    let (mut chassis, mut stays) = (false, false);
    let mut rest = frame;
    // A frame may be padded after its end, or have no end.
    while let Some((head, after)) = rest.split_first_chunk::<2>() {
        let kind = head[0] >> 1;
        let length = usize::from(u16::from_be_bytes(*head) & 0x1ff);
        if kind == END {
            break;
        }
        let value = after.get(..length)?;
        rest = &after[length..];
        match kind {
            CHASSIS_ID => {
                chassis = true;
                neighbor.chassis = chassis_mac(value);
            }
            TIME_TO_LIVE => {
                let seconds = u16::from_be_bytes(<[u8; 2]>::try_from(value).ok()?);
                if seconds == 0 {
                    return None;
                }
                stays = true;
            }
            SYSTEM_NAME if neighbor.name.is_none() => {
                let name = String::from_utf8_lossy(value);
                let name = name.trim_end_matches('\0');
                if !name.is_empty() {
                    neighbor.name = Some(name.to_string());
                }
            }
            MANAGEMENT_ADDRESS if neighbor.addresses.len() < MOST_ADDRESSES => {
                neighbor.addresses.extend(address(value));
            }
            _ => {}
        }
    }
    (chassis && stays).then_some(neighbor)
}

/// The chassis ID's subtype that says it is a MAC.
const CHASSIS_MAC: u8 = 4;

/// The MAC of a chassis ID, when it is one of a host: not of a group, nor all zeros.
fn chassis_mac(value: &[u8]) -> Option<Mac> {
    let (&subtype, bytes) = value.split_first()?;
    let bytes = <[u8; 6]>::try_from(bytes).ok()?;
    let mac = Mac::new(bytes);
    (subtype == CHASSIS_MAC && !mac.is_multicast() && bytes != [0; 6]).then_some(mac)
}

/// The address of a management address: its length, its family as IANA numbers it, and it.
fn address(value: &[u8]) -> Option<IpAddr> {
    let (&length, rest) = value.split_first()?;
    let (&family, address) = rest.get(..usize::from(length))?.split_first()?;
    let ip = match family {
        1 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(address).ok()?)),
        2 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(address).ok()?)),
        _ => return None,
    };
    (!ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()).then_some(ip)
}

#[cfg(test)]
pub(crate) mod testing {
    pub fn tlv(kind: u8, value: &[u8]) -> Vec<u8> {
        let head = u16::from(kind) << 9 | value.len() as u16;
        let mut bytes = head.to_be_bytes().to_vec();
        bytes.extend_from_slice(value);
        bytes
    }

    /// A frame of a device with that name and those addresses, each a family and its bytes.
    pub fn frame(name: &str, lifetime: u16, addresses: &[(u8, &[u8])]) -> Vec<u8> {
        let mut frame = tlv(1, &[4, 2, 0, 0, 0, 0, 7]);
        frame.extend(tlv(2, &[5, b'p', b'1']));
        frame.extend(tlv(3, &lifetime.to_be_bytes()));
        frame.extend(tlv(5, name.as_bytes()));
        for (family, address) in addresses {
            let mut value = vec![address.len() as u8 + 1, *family];
            value.extend_from_slice(address);
            value.extend_from_slice(&[2, 0, 0, 0, 1, 0]);
            frame.extend(tlv(8, &value));
        }
        frame.extend(tlv(0, &[]));
        frame
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    #[test]
    fn a_device_says_its_name_and_where_it_is_managed() {
        let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let mut bytes = frame(
            "switch-1",
            120,
            &[(1, &[192, 168, 1, 7]), (2, &v6.octets())],
        );
        bytes.extend_from_slice(&[0; 20]);
        assert_eq!(
            parse(&bytes),
            Some(Neighbor {
                name: Some("switch-1".into()),
                chassis: Some(Mac::new([2, 0, 0, 0, 0, 7])),
                addresses: vec!["192.168.1.7".parse().unwrap(), IpAddr::V6(v6)],
            })
        );
    }

    #[test]
    fn a_device_that_leaves_and_a_frame_cut_short_say_nothing() {
        assert_eq!(parse(&frame("switch-1", 0, &[])), None, "it leaves");
        let good = frame("switch-1", 120, &[]);
        assert_eq!(parse(&good[..good.len() - 6]), None, "cut short");
        assert_eq!(parse(&tlv(5, b"switch-1")), None, "no chassis");
    }

    #[test]
    fn an_address_that_is_no_hosts_is_left_out() {
        let neighbor = parse(&frame(
            "ap",
            120,
            &[
                (1, &[0, 0, 0, 0]),
                (1, &[224, 0, 0, 1]),
                (6, &[2, 0, 0, 0, 0, 7]),
                (1, &[10, 0, 0]),
            ],
        ))
        .unwrap();
        assert!(neighbor.addresses.is_empty(), "{neighbor:?}");
    }
}
