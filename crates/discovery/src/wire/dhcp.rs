//! What a host tells its DHCP server of itself: its name, and over IPv4 the address it asks
//! for. Read from the IP header on, as a packet socket gives a frame: no port is opened, so a
//! DHCP server or client of this machine is left alone. The IP and UDP headers are read by
//! etherparse, and the messages here: the library of DHCP that was tried loses the name a
//! host sends as text in its option for the name in full, as Windows does.

use std::net::{Ipv4Addr, Ipv6Addr};

use etherparse::{IpNumber, Ipv4Slice, Ipv6Slice, UdpSlice};

use crate::Mac;

const UDP: u8 = 17;
const SERVER_PORT_V4: u16 = 67;
const SERVER_PORT_V6: u16 = 547;
/// The group of every DHCP server and relay of a link.
const SERVERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const OPTION_HOST_NAME: u8 = 12;
const OPTION_REQUESTED_ADDRESS: u8 = 50;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_FQDN: u8 = 81;
const DISCOVER: u8 = 1;
const REQUEST: u8 = 3;
const INFORM: u8 = 8;

const OPTION6_FQDN: u16 = 39;

/// What a kernel filter lets by of IPv4: UDP, whole, to the port of a DHCP server.
pub const FILTER_V4: [(u16, u8, u8, u32); 9] = [
    (0x30, 0, 0, 9),
    (0x15, 0, 6, UDP as u32),
    (0x28, 0, 0, 6),
    (0x45, 4, 0, 0x1fff),
    (0xb1, 0, 0, 0),
    (0x48, 0, 0, 2),
    (0x15, 0, 1, SERVER_PORT_V4 as u32),
    (0x06, 0, 0, 0xffff),
    (0x06, 0, 0, 0),
];

/// The same of IPv6: UDP right after the header, to the port of a DHCP server.
pub const FILTER_V6: [(u16, u8, u8, u32); 6] = [
    (0x30, 0, 0, 6),
    (0x15, 0, 3, UDP as u32),
    (0x28, 0, 0, 42),
    (0x15, 0, 1, SERVER_PORT_V6 as u32),
    (0x06, 0, 0, 0xffff),
    (0x06, 0, 0, 0),
];

/// What a host said of itself to a DHCP server over IPv4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client4 {
    /// The MAC it says is its own.
    pub mac: Mac,
    pub name: Option<String>,
    /// The address it asks to have, or renews: its word, which nothing proves.
    pub address: Option<Ipv4Addr>,
}

/// Reads an IPv4 packet, if it is a host's message to a DHCP server of its own link. One a
/// relay passed on is a relay's word of a host of another link, and is not read.
pub fn client4(packet: &[u8]) -> Option<Client4> {
    let ip = Ipv4Slice::from_slice(packet).ok()?;
    // A fragment is no whole message.
    if ip.payload_ip_number() != IpNumber::UDP || ip.is_payload_fragmented() {
        return None;
    }
    let udp = UdpSlice::from_slice(ip.payload().payload).ok()?;
    if udp.destination_port() != SERVER_PORT_V4 {
        return None;
    }
    let message = udp.payload();
    let (fixed, options) = message.split_first_chunk::<236>()?;
    let options = options.strip_prefix(&COOKIE)?;
    // A request, of Ethernet, that no relay passed on.
    if fixed[0] != 1 || fixed[1] != 1 || fixed[2] != 6 || fixed[24..28] != [0; 4] {
        return None;
    }
    let mac = Mac::new(<[u8; 6]>::try_from(&fixed[28..34]).ok()?);
    if mac.is_multicast() || mac.is_zero() {
        return None;
    }
    let (mut kind, mut host_name, mut fqdn, mut requested) = (None, None, None, None);
    let mut rest = options;
    loop {
        let (&code, after) = rest.split_first()?;
        match code {
            0 => {
                rest = after;
                continue;
            }
            255 => break,
            _ => {}
        }
        let (&length, after) = after.split_first()?;
        let value = after.get(..usize::from(length))?;
        rest = &after[usize::from(length)..];
        match code {
            OPTION_MESSAGE_TYPE => kind = value.first().copied(),
            OPTION_HOST_NAME if host_name.is_none() => host_name = text(value),
            OPTION_FQDN if fqdn.is_none() => fqdn = fqdn4(value),
            OPTION_REQUESTED_ADDRESS => {
                requested = <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from);
            }
            _ => {}
        }
        if rest.is_empty() {
            break;
        }
    }
    let kind = kind.filter(|kind| [DISCOVER, REQUEST, INFORM].contains(kind))?;
    let renewed = Ipv4Addr::new(fixed[12], fixed[13], fixed[14], fixed[15]);
    let address = requested
        .or(Some(renewed))
        // A host that looks for a server only says the address it would like.
        .filter(|_| kind != DISCOVER)
        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast());
    Some(Client4 {
        mac,
        name: host_name.or(fqdn),
        address,
    })
}

/// The text of an option, without the zeros some hosts end it with: none when it is empty, or
/// not ASCII.
fn text(value: &[u8]) -> Option<String> {
    let end = value.iter().rposition(|byte| *byte != 0)? + 1;
    let text = std::str::from_utf8(&value[..end]).ok()?;
    text.is_ascii().then(|| text.to_string())
}

/// The first label of the name in the option of RFC 4702: after its flags and two bytes no
/// longer used, as DNS writes a name when the flags say so, and as text otherwise.
fn fqdn4(value: &[u8]) -> Option<String> {
    let (&flags, rest) = value.split_first()?;
    let name = rest.get(2..)?;
    if flags & 0x04 != 0 {
        label(name)
    } else {
        text(name).and_then(|name| name.split('.').next().map(str::to_string))
    }
    .filter(|label| !label.is_empty())
}

/// The first label of a name as DNS writes it.
fn label(name: &[u8]) -> Option<String> {
    let (&length, rest) = name.split_first()?;
    if length == 0 || length > 63 {
        return None;
    }
    text(rest.get(..usize::from(length))?)
}

/// What a host said of itself to the DHCP servers of its link over IPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client6 {
    /// The link-local address it sent from.
    pub from: Ipv6Addr,
    pub name: String,
}

/// Reads an IPv6 packet, if it is a host's message to the DHCP servers of its link that says
/// its name, in the option of RFC 4704.
pub fn client6(packet: &[u8]) -> Option<Client6> {
    let ip = Ipv6Slice::from_slice(packet).ok()?;
    if ip.payload().ip_number != IpNumber::UDP || ip.is_payload_fragmented() {
        return None;
    }
    let (from, to) = (ip.header().source_addr(), ip.header().destination_addr());
    if !from.is_unicast_link_local() || to != SERVERS_V6 {
        return None;
    }
    let udp = UdpSlice::from_slice(ip.payload().payload).ok()?;
    if udp.destination_port() != SERVER_PORT_V6 {
        return None;
    }
    let message = udp.payload();
    let (head, mut rest) = message.split_first_chunk::<4>()?;
    // What a host sends: not a server's answer, nor a relay's.
    if ![1, 3, 4, 5, 6, 11].contains(&head[0]) {
        return None;
    }
    while !rest.is_empty() {
        let (option, after) = rest.split_first_chunk::<4>()?;
        let code = u16::from_be_bytes([option[0], option[1]]);
        let length = usize::from(u16::from_be_bytes([option[2], option[3]]));
        let value = after.get(..length)?;
        // In bounds: `get` above refused a length past the end.
        rest = &after[length..];
        if code == OPTION6_FQDN {
            let name = label(value.get(1..)?)?;
            return Some(Client6 { from, name });
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;

    /// A host's DHCP message over IPv4, as a frame has it after the Ethernet header.
    pub fn message4(kind: u8, mac: Mac, renewed: [u8; 4], options: &[(u8, &[u8])]) -> Vec<u8> {
        let mut dhcp = vec![0u8; 236];
        dhcp[0] = 1;
        dhcp[1] = 1;
        dhcp[2] = 6;
        dhcp[12..16].copy_from_slice(&renewed);
        dhcp[28..34].copy_from_slice(&mac.bytes());
        dhcp.extend_from_slice(&COOKIE);
        dhcp.extend_from_slice(&[OPTION_MESSAGE_TYPE, 1, kind]);
        for (code, value) in options {
            dhcp.push(*code);
            dhcp.push(value.len() as u8);
            dhcp.extend_from_slice(value);
        }
        dhcp.push(255);
        let mut packet = vec![0x45, 0, 0, 0, 0, 0, 0, 0, 64, UDP, 0, 0];
        packet.extend_from_slice(&[0, 0, 0, 0, 255, 255, 255, 255]);
        packet.extend_from_slice(&68u16.to_be_bytes());
        packet.extend_from_slice(&SERVER_PORT_V4.to_be_bytes());
        packet.extend_from_slice(&((dhcp.len() + 8) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&dhcp);
        let total = (packet.len() as u16).to_be_bytes();
        packet[2..4].copy_from_slice(&total);
        packet
    }

    /// A host's DHCP message over IPv6, with its name.
    pub fn message6(kind: u8, from: Ipv6Addr, name: &str) -> Vec<u8> {
        let mut dhcp = vec![kind, 1, 2, 3];
        dhcp.extend_from_slice(&OPTION6_FQDN.to_be_bytes());
        dhcp.extend_from_slice(&((name.len() + 2) as u16).to_be_bytes());
        dhcp.push(0);
        dhcp.push(name.len() as u8);
        dhcp.extend_from_slice(name.as_bytes());
        let mut packet = vec![0x60, 0, 0, 0, 0, 0, UDP, 1];
        packet[4..6].copy_from_slice(&((dhcp.len() + 8) as u16).to_be_bytes());
        packet.extend_from_slice(&from.octets());
        packet.extend_from_slice(&SERVERS_V6.octets());
        packet.extend_from_slice(&546u16.to_be_bytes());
        packet.extend_from_slice(&SERVER_PORT_V6.to_be_bytes());
        packet.extend_from_slice(&((dhcp.len() + 8) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 0]);
        packet.extend_from_slice(&dhcp);
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::testing::*;
    use super::*;

    fn mac() -> Mac {
        Mac::new([2, 0, 0, 0, 0, 9])
    }

    #[test]
    fn a_request_tells_the_name_and_the_address_asked_for() {
        let packet = message4(
            REQUEST,
            mac(),
            [0; 4],
            &[
                (OPTION_HOST_NAME, b"laptop\0"),
                (OPTION_REQUESTED_ADDRESS, &[192, 168, 1, 9]),
            ],
        );
        assert_eq!(
            client4(&packet),
            Some(Client4 {
                mac: mac(),
                name: Some("laptop".into()),
                address: Some(Ipv4Addr::new(192, 168, 1, 9)),
            })
        );
        // A renewal says its address where a request has none.
        let renewal = message4(REQUEST, mac(), [192, 168, 1, 9], &[]);
        assert_eq!(
            client4(&renewal).unwrap().address,
            Some(Ipv4Addr::new(192, 168, 1, 9))
        );
        assert_eq!(client4(&renewal).unwrap().name, None);
    }

    #[test]
    fn a_host_that_looks_for_a_server_has_no_address_yet() {
        let packet = message4(
            DISCOVER,
            mac(),
            [0; 4],
            &[
                (OPTION_REQUESTED_ADDRESS, &[192, 168, 1, 9]),
                (OPTION_HOST_NAME, b"laptop"),
            ],
        );
        let client = client4(&packet).unwrap();
        assert_eq!(
            (client.address, client.name.as_deref()),
            (None, Some("laptop"))
        );
    }

    #[test]
    fn the_name_in_full_gives_its_first_label() {
        let as_text = message4(
            REQUEST,
            mac(),
            [0; 4],
            &[(OPTION_FQDN, b"\x00\x00\x00laptop.lan")],
        );
        assert_eq!(client4(&as_text).unwrap().name.as_deref(), Some("laptop"));
        let as_dns = message4(
            REQUEST,
            mac(),
            [0; 4],
            &[(OPTION_FQDN, b"\x04\x00\x00\x06laptop\x03lan\x00")],
        );
        assert_eq!(client4(&as_dns).unwrap().name.as_deref(), Some("laptop"));
    }

    #[test]
    fn what_is_not_a_hosts_own_message_is_not_read() {
        let good = message4(REQUEST, mac(), [0; 4], &[(OPTION_HOST_NAME, b"laptop")]);
        assert!(client4(&good).is_some());
        for (at, value, why) in [
            (28, 2, "an answer of a server"),
            (28 + 24, 10, "passed on by a relay"),
            (28 + 28, 1, "a group's MAC"),
            (9, 6, "not UDP"),
            (6, 0x20, "a fragment"),
            (23, 68, "to another port"),
            (28 + 236, 0, "no DHCP"),
            (28 + 242, 5, "an answer's type"),
        ] {
            let mut packet = good.clone();
            packet[at] = value;
            assert_eq!(client4(&packet), None, "{why}");
        }
        assert_eq!(client4(&good[..good.len() - 4]), None, "cut short");
    }

    #[test]
    fn a_host_tells_its_name_over_ipv6() {
        let from: Ipv6Addr = "fe80::9".parse().unwrap();
        let packet = message6(1, from, "laptop");
        assert_eq!(
            client6(&packet),
            Some(Client6 {
                from,
                name: "laptop".into()
            })
        );
        assert_eq!(
            client6(&message6(7, from, "laptop")),
            None,
            "a server's answer"
        );
        assert_eq!(
            client6(&message6(1, "2001:db8::9".parse().unwrap(), "laptop")),
            None,
            "not from a link-local address"
        );
        let mut elsewhere = packet.clone();
        elsewhere[39] = 3;
        assert_eq!(client6(&elsewhere), None, "not to the servers' group");
        assert_eq!(client6(&packet[..packet.len() - 2]), None, "cut short");
    }
}
