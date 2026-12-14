//! What a host tells its DHCP server about itself: its name, and over IPv4 the address it requests.
//! Read from the IP header on, as a packet socket delivers a frame: no port is opened, so a DHCP
//! server or client on this machine is unaffected. etherparse reads the IP and UDP headers, and
//! this module the messages: the DHCP library tried before lost the name a host sends as text in
//! the FQDN option, as Windows does.

use std::net::{Ipv4Addr, Ipv6Addr};

use etherparse::{IpNumber, Ipv4Slice, Ipv6Slice, UdpSlice};

use crate::Mac;

const UDP: u8 = 17;
const SERVER_PORT_V4: u16 = 67;
const CLIENT_PORT_V4: u16 = 68;
const SERVER_PORT_V6: u16 = 547;
const CLIENT_PORT_V6: u16 = 546;
/// The all-DHCP-servers-and-relays group of a link.
const SERVERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

const COOKIE: [u8; 4] = [0x63, 0x82, 0x53, 0x63];
const OPTION_HOST_NAME: u8 = 12;
const OPTION_REQUESTED_ADDRESS: u8 = 50;
const OPTION_MESSAGE_TYPE: u8 = 53;
const OPTION_FQDN: u8 = 81;
const OPTION_SERVER_ID: u8 = 54;
const OFFER: u8 = 2;
const ACK: u8 = 5;
const NAK: u8 = 6;
const ADVERTISE6: u8 = 2;
const REPLY6: u8 = 7;
const DISCOVER: u8 = 1;
const REQUEST: u8 = 3;
const INFORM: u8 = 8;

const OPTION6_FQDN: u16 = 39;

/// What a kernel filter passes for IPv4: complete UDP packets to the DHCP server port.
pub const FILTER_V4: [(u16, u8, u8, u32); 10] = [
    (0x30, 0, 0, 9),
    (0x15, 0, 7, UDP as u32),
    (0x28, 0, 0, 6),
    (0x45, 5, 0, 0x1fff),
    (0xb1, 0, 0, 0),
    (0x48, 0, 0, 2),
    (0x15, 1, 0, SERVER_PORT_V4 as u32),
    (0x15, 0, 1, CLIENT_PORT_V4 as u32),
    (0x06, 0, 0, 0xffff),
    (0x06, 0, 0, 0),
];

/// The same for IPv6: UDP directly after the header, to the DHCP server port.
pub const FILTER_V6: [(u16, u8, u8, u32); 7] = [
    (0x30, 0, 0, 6),
    (0x15, 0, 4, UDP as u32),
    (0x28, 0, 0, 42),
    (0x15, 1, 0, SERVER_PORT_V6 as u32),
    (0x15, 0, 1, CLIENT_PORT_V6 as u32),
    (0x06, 0, 0, 0xffff),
    (0x06, 0, 0, 0),
];

/// What a host said about itself to a DHCP server over IPv4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client4 {
    /// The MAC it claims as its own.
    pub mac: Mac,
    pub name: Option<String>,
    /// The address it requests or renews: its claim, which nothing proves.
    pub address: Option<Ipv4Addr>,
}

/// Parses an IPv4 packet, if it is a host's message to a DHCP server on its own link. One forwarded
/// by a relay is the relay speaking for a host on another link, and is ignored.
pub fn client4(packet: &[u8]) -> Option<Client4> {
    let ip = Ipv4Slice::from_slice(packet).ok()?;
    // A fragment is not a whole message.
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
    // An Ethernet request that no relay forwarded.
    if fixed[0] != 1 || fixed[1] != 1 || fixed[2] != 6 || fixed[24..28] != [0; 4] {
        return None;
    }
    let mac = Mac::new(<[u8; 6]>::try_from(&fixed[28..34]).ok()?);
    if mac.is_multicast() || mac.is_zero() {
        return None;
    }
    let (mut kind, mut host_name, mut fqdn, mut requested) = (None, None, None, None);
    for (code, value) in options4(options)? {
        match code {
            OPTION_MESSAGE_TYPE => kind = value.first().copied(),
            OPTION_HOST_NAME if host_name.is_none() => host_name = text(value),
            OPTION_FQDN if fqdn.is_none() => fqdn = fqdn4(value),
            OPTION_REQUESTED_ADDRESS => {
                requested = <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from);
            }
            _ => {}
        }
    }
    let kind = kind.filter(|kind| [DISCOVER, REQUEST, INFORM].contains(kind))?;
    let renewed = Ipv4Addr::new(fixed[12], fixed[13], fixed[14], fixed[15]);
    let address = requested
        .or(Some(renewed))
        // A host looking for a server only gives the address it would like.
        .filter(|_| kind != DISCOVER)
        .filter(|ip| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast());
    Some(Client4 {
        mac,
        name: host_name.or(fqdn),
        address,
    })
}

/// The options of an IPv4 message, after its cookie: each its code and value, up to the end option
/// or the end of the message, without the padding. None when one runs past the end.
fn options4(mut rest: &[u8]) -> Option<Vec<(u8, &[u8])>> {
    let mut options = Vec::new();
    while let Some((&code, after)) = rest.split_first() {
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
        options.push((code, value));
    }
    Some(options)
}

/// A DHCP server's answer to a host, as seen on the link: what the guard checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Server {
    /// The server, as it identifies itself: over IPv4 its server identifier, or else its source
    /// address; over IPv6 its source address.
    pub from: std::net::IpAddr,
    /// What it said, such as `offered 192.168.1.50`.
    pub said: String,
}

/// Parses an IPv4 packet, if it is a DHCP server's offer or answer to a host: from the server port
/// to the client port.
pub fn server4(packet: &[u8]) -> Option<Server> {
    let ip = Ipv4Slice::from_slice(packet).ok()?;
    if ip.payload_ip_number() != IpNumber::UDP || ip.is_payload_fragmented() {
        return None;
    }
    let udp = UdpSlice::from_slice(ip.payload().payload).ok()?;
    if udp.source_port() != SERVER_PORT_V4 || udp.destination_port() != CLIENT_PORT_V4 {
        return None;
    }
    let (fixed, options) = udp.payload().split_first_chunk::<236>()?;
    let options = options.strip_prefix(&COOKIE)?;
    // A reply.
    if fixed[0] != 2 {
        return None;
    }
    let (mut kind, mut id) = (None, None);
    for (code, value) in options4(options)? {
        match code {
            OPTION_MESSAGE_TYPE => kind = value.first().copied(),
            OPTION_SERVER_ID => id = <[u8; 4]>::try_from(value).ok().map(Ipv4Addr::from),
            _ => {}
        }
    }
    let given = Ipv4Addr::new(fixed[16], fixed[17], fixed[18], fixed[19]);
    let said = match kind? {
        OFFER => format!("offered {given}"),
        ACK if given.is_unspecified() => "answered a host".to_string(),
        ACK => format!("gave {given}"),
        NAK => "refused a host its address".to_string(),
        _ => return None,
    };
    let from = id
        .filter(|id| !id.is_unspecified())
        .unwrap_or(ip.header().source_addr());
    Some(Server {
        from: from.into(),
        said,
    })
}

/// Parses an IPv6 packet, if it is a DHCP server's advertisement or answer to a host: from the
/// server port to the client port.
pub fn server6(packet: &[u8]) -> Option<Server> {
    let ip = Ipv6Slice::from_slice(packet).ok()?;
    if ip.payload().ip_number != IpNumber::UDP || ip.is_payload_fragmented() {
        return None;
    }
    let udp = UdpSlice::from_slice(ip.payload().payload).ok()?;
    if udp.source_port() != SERVER_PORT_V6 || udp.destination_port() != CLIENT_PORT_V6 {
        return None;
    }
    let said = match *udp.payload().first()? {
        ADVERTISE6 => "advertised itself as a DHCPv6 server",
        REPLY6 => "answered a host over DHCPv6",
        _ => return None,
    };
    Some(Server {
        from: ip.header().source_addr().into(),
        said: said.to_string(),
    })
}

/// An IPv4 DISCOVER from `mac` asking every DHCP server on the link to broadcast its offer, so the
/// guard hears each one, although a server normally answers a host at its MAC only. It comes from
/// no address, to all, like a host without one: a server's offer reserves the offered address
/// briefly, and nothing takes it.
pub fn discover4(mac: Mac, xid: u32) -> Vec<u8> {
    let mut dhcp = vec![0u8; 236];
    dhcp[0] = 1;
    dhcp[1] = 1;
    dhcp[2] = 6;
    dhcp[4..8].copy_from_slice(&xid.to_be_bytes());
    // Broadcast the answer.
    dhcp[10] = 0x80;
    dhcp[28..34].copy_from_slice(&mac.bytes());
    dhcp.extend_from_slice(&COOKIE);
    dhcp.extend_from_slice(&[OPTION_MESSAGE_TYPE, 1, DISCOVER]);
    // The mask, the router and the DNS servers: what a host asks for.
    dhcp.extend_from_slice(&[55, 3, 1, 3, 6]);
    dhcp.push(255);
    let mut packet = Vec::with_capacity(dhcp.len() + 28);
    // Fixed sizes and fields that are always valid.
    let _ = etherparse::PacketBuilder::ipv4([0; 4], [255; 4], 64)
        .udp(CLIENT_PORT_V4, SERVER_PORT_V4)
        .write(&mut packet, &dhcp);
    packet
}

/// The link's DHCP server group, as a frame is addressed to it.
pub const SERVERS_V6_MAC: Mac = Mac::new([0x33, 0x33, 0, 1, 0, 2]);

/// An IPv6 INFORMATION-REQUEST from the link-local address `from` to every DHCP server on the link:
/// each answers to `from`. It asks for nothing that is kept, such as an address.
pub fn information_request6(from: Ipv6Addr, mac: Mac, xid: [u8; 3]) -> Vec<u8> {
    let mut dhcp = vec![11, xid[0], xid[1], xid[2]];
    // Its client ID: a DUID from its MAC (DUID-LL, Ethernet).
    dhcp.extend_from_slice(&[0, 1, 0, 10, 0, 3, 0, 1]);
    dhcp.extend_from_slice(&mac.bytes());
    // Elapsed time: zero.
    dhcp.extend_from_slice(&[0, 8, 0, 2, 0, 0]);
    // What it requests: the DNS servers.
    dhcp.extend_from_slice(&[0, 6, 0, 2, 0, 23]);
    let mut packet = Vec::with_capacity(dhcp.len() + 48);
    let _ = etherparse::PacketBuilder::ipv6(from.octets(), SERVERS_V6.octets(), 1)
        .udp(CLIENT_PORT_V6, SERVER_PORT_V6)
        .write(&mut packet, &dhcp);
    packet
}

/// An option's text, without the trailing zeros some hosts add: none if empty or not ASCII.
fn text(value: &[u8]) -> Option<String> {
    let end = value.iter().rposition(|byte| *byte != 0)? + 1;
    let text = std::str::from_utf8(&value[..end]).ok()?;
    text.is_ascii().then(|| text.to_string())
}

/// The first label of the name in the RFC 4702 option: after its flags and two obsolete bytes, in
/// DNS wire format when the flags say so, and as text otherwise.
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

/// The first label of a name in DNS wire format.
fn label(name: &[u8]) -> Option<String> {
    let (&length, rest) = name.split_first()?;
    if length == 0 || length > 63 {
        return None;
    }
    text(rest.get(..usize::from(length))?)
}

/// What a host said about itself to its link's DHCP servers over IPv6.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Client6 {
    /// The link-local address it sent from.
    pub from: Ipv6Addr,
    pub name: String,
}

/// Parses an IPv6 packet, if it is a host's message to its link's DHCP servers giving its name in
/// the RFC 4704 option.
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
    // Sent by a host: not a server's answer, nor a relay's.
    if ![1, 3, 4, 5, 6, 11].contains(&head[0]) {
        return None;
    }
    while !rest.is_empty() {
        let (option, after) = rest.split_first_chunk::<4>()?;
        let code = u16::from_be_bytes([option[0], option[1]]);
        let length = usize::from(u16::from_be_bytes([option[2], option[3]]));
        let value = after.get(..length)?;
        // In bounds: `get` above rejected a length past the end.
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

    /// A host's DHCP message over IPv4, as a frame carries it after the Ethernet header.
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

    /// Runs a classic BPF program, with the instructions the filters use, as the kernel would, on a
    /// packet from its IP header on: whether it passes.
    fn passes(program: &[(u16, u8, u8, u32)], packet: &[u8]) -> bool {
        let (mut a, mut x, mut pc) = (0u32, 0u32, 0usize);
        let byte = |at: usize| u32::from(*packet.get(at).unwrap_or(&0));
        loop {
            let (code, jt, jf, k) = program[pc];
            pc += 1;
            match code {
                0x30 => a = byte(k as usize),
                0x28 => a = (byte(k as usize) << 8) | byte(k as usize + 1),
                0x48 => a = (byte((x + k) as usize) << 8) | byte((x + k) as usize + 1),
                0xb1 => x = (byte(k as usize) & 0xf) * 4,
                0x15 => pc += usize::from(if a == k { jt } else { jf }),
                0x45 => pc += usize::from(if a & k != 0 { jt } else { jf }),
                0x06 => return k != 0,
                other => panic!("an instruction the test doesn't run: {other:#x}"),
            }
        }
    }

    /// A server's reply over IPv4, from the server port to the client port.
    fn reply4(kind: u8, given: [u8; 4], id: Option<[u8; 4]>) -> Vec<u8> {
        let mut packet = message4(kind, mac(), [0; 4], &[]);
        // The IP header is 20 bytes, UDP 8: the message follows.
        packet[28] = 2;
        packet[28 + 16..28 + 20].copy_from_slice(&given);
        packet[20..22].copy_from_slice(&SERVER_PORT_V4.to_be_bytes());
        packet[22..24].copy_from_slice(&CLIENT_PORT_V4.to_be_bytes());
        packet[12..16].copy_from_slice(&[192, 168, 1, 1]);
        if let Some(id) = id {
            // Before the end option.
            let end = packet.len() - 1;
            packet.splice(end..end, [OPTION_SERVER_ID, 4, id[0], id[1], id[2], id[3]]);
            let total = (packet.len() as u16).to_be_bytes();
            packet[2..4].copy_from_slice(&total);
            let udp = ((packet.len() - 20) as u16).to_be_bytes();
            packet[24..26].copy_from_slice(&udp);
        }
        packet
    }

    #[test]
    fn a_servers_offer_names_the_server_by_its_identifier_and_says_what_it_offered() {
        let offer = reply4(OFFER, [192, 168, 1, 50], Some([192, 168, 1, 254]));
        assert_eq!(
            server4(&offer),
            Some(Server {
                from: "192.168.1.254".parse().unwrap(),
                said: "offered 192.168.1.50".to_string(),
            })
        );
        // Without an identifier, by its source address.
        let ack = reply4(ACK, [192, 168, 1, 50], None);
        assert_eq!(
            server4(&ack).unwrap().from,
            "192.168.1.1".parse::<std::net::IpAddr>().unwrap()
        );
        // A host's message is not a server's.
        assert_eq!(server4(&message4(DISCOVER, mac(), [0; 4], &[])), None);
        assert_eq!(client4(&offer), None);
    }

    #[test]
    fn a_servers_advertisement_over_ipv6_names_the_address_it_came_from() {
        let from: Ipv6Addr = "fe80::1".parse().unwrap();
        let mut advertise = message6(ADVERTISE6, from, "x");
        advertise[40..42].copy_from_slice(&SERVER_PORT_V6.to_be_bytes());
        advertise[42..44].copy_from_slice(&CLIENT_PORT_V6.to_be_bytes());
        assert_eq!(
            server6(&advertise).unwrap().from,
            std::net::IpAddr::V6(from)
        );
        assert_eq!(server6(&message6(1, from, "x")), None);
    }

    #[test]
    fn the_questions_to_the_servers_are_a_hosts_that_names_nothing_and_the_filters_let_them_by() {
        let discover = discover4(mac(), 0x1234_5678);
        assert!(passes(&FILTER_V4, &discover));
        let ip = Ipv4Slice::from_slice(&discover).unwrap();
        assert_eq!(ip.header().destination(), [255; 4]);
        let udp = UdpSlice::from_slice(ip.payload().payload).unwrap();
        assert_eq!((udp.source_port(), udp.destination_port()), (68, 67));
        // A host's DISCOVER, with no name and no address: it says nothing about this machine.
        assert_eq!(
            client4(&discover),
            Some(Client4 {
                mac: mac(),
                name: None,
                address: None
            })
        );
        assert_eq!(udp.payload()[10], 0x80);
        let from: Ipv6Addr = "fe80::1".parse().unwrap();
        let request = information_request6(from, mac(), [1, 2, 3]);
        assert!(passes(&FILTER_V6, &request));
        let ip = Ipv6Slice::from_slice(&request).unwrap();
        assert_eq!(ip.header().destination_addr(), SERVERS_V6);
        assert_eq!(ip.payload().payload[8], 11);
        assert_eq!(client6(&request), None);
    }

    #[test]
    fn the_filters_let_by_what_goes_to_a_server_and_to_a_host_and_nothing_else() {
        let request = message4(REQUEST, mac(), [0; 4], &[]);
        let offer = reply4(OFFER, [192, 168, 1, 50], None);
        assert!(passes(&FILTER_V4, &request));
        assert!(passes(&FILTER_V4, &offer));
        let mut other = request.clone();
        other[22..24].copy_from_slice(&53u16.to_be_bytes());
        assert!(!passes(&FILTER_V4, &other));
        let mut fragment = request.clone();
        fragment[6..8].copy_from_slice(&[0x20, 0x01]);
        assert!(!passes(&FILTER_V4, &fragment));
        let mut tcp = request;
        tcp[9] = 6;
        assert!(!passes(&FILTER_V4, &tcp));

        let from: Ipv6Addr = "fe80::1".parse().unwrap();
        let solicit = message6(1, from, "x");
        let mut advertise = solicit.clone();
        advertise[40..42].copy_from_slice(&SERVER_PORT_V6.to_be_bytes());
        advertise[42..44].copy_from_slice(&CLIENT_PORT_V6.to_be_bytes());
        assert!(passes(&FILTER_V6, &solicit));
        assert!(passes(&FILTER_V6, &advertise));
        let mut other = solicit;
        other[42..44].copy_from_slice(&53u16.to_be_bytes());
        assert!(!passes(&FILTER_V6, &other));
    }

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
        // A renewal gives its address where a request has none.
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
    fn options_padded_to_the_end_without_an_end_option_are_read_as_without_padding() {
        let mut padded = message4(REQUEST, mac(), [0; 4], &[(OPTION_HOST_NAME, b"laptop")]);
        // The end option, as padding instead.
        *padded.last_mut().unwrap() = 0;
        assert_eq!(
            client4(&padded).unwrap().name.as_deref(),
            Some("laptop"),
            "a host's"
        );
        let mut offer = reply4(OFFER, [192, 168, 1, 50], None);
        *offer.last_mut().unwrap() = 0;
        assert_eq!(
            server4(&offer).unwrap().said,
            "offered 192.168.1.50",
            "a server's"
        );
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
