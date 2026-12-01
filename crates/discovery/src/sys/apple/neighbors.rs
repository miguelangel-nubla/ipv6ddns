//! The kernel's neighbor table, as its routing table lists it: the MAC of each address the
//! machine spoke with on a link.
// The kernel is asked by a call that only takes raw pointers.
#![allow(unsafe_code)]

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::links::unscoped;
use crate::Mac;

/// An entry of the table: an address on the interface of that index, and its MAC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Neighbor {
    pub index: u32,
    pub ip: IpAddr,
    pub mac: Mac,
}

/// The neighbors of one family that the kernel has now. It tells nothing of when each was
/// last confirmed: an entry is the MAC of an address, and no proof that its host is there.
pub fn neighbors(v6: bool) -> io::Result<Vec<Neighbor>> {
    let family = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let mut name = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        libc::NET_RT_FLAGS,
        libc::RTF_LLINFO,
    ];
    // The table may grow between the call that tells its size and the one that reads it.
    for _ in 0..4 {
        let mut size: libc::size_t = 0;
        // SAFETY: `name` is six integers, as its length says, and with no buffer the call
        // only writes the size, into `size`.
        let asked = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                name.len() as libc::c_uint,
                std::ptr::null_mut(),
                &raw mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if asked != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = vec![0u8; size + size / 4 + 512];
        let mut length: libc::size_t = buffer.len();
        // SAFETY: the buffer is `length` bytes long, and the call writes no more than that,
        // and the length it wrote into `length`.
        let read = unsafe {
            libc::sysctl(
                name.as_mut_ptr(),
                name.len() as libc::c_uint,
                buffer.as_mut_ptr().cast(),
                &raw mut length,
                std::ptr::null_mut(),
                0,
            )
        };
        if read == 0 {
            buffer.truncate(length.min(buffer.len()));
            return Ok(parse(&buffer, size_of::<libc::rt_msghdr>()));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::ENOMEM) {
            return Err(error);
        }
    }
    Ok(Vec::new())
}

const AF_INET: u8 = libc::AF_INET as u8;
const AF_INET6: u8 = libc::AF_INET6 as u8;
const AF_LINK: u8 = libc::AF_LINK as u8;

/// Reads the table: a message for each entry, each its length, a header of `header` bytes,
/// the address, and the link's address with the MAC. An entry it can't read is passed over.
fn parse(mut table: &[u8], header: usize) -> Vec<Neighbor> {
    let mut neighbors = Vec::new();
    while let Some(&[low, high]) = table.first_chunk::<2>() {
        let length = usize::from(u16::from_ne_bytes([low, high]));
        if length < header || length > table.len() {
            break;
        }
        let (message, rest) = table.split_at(length);
        table = rest;
        neighbors.extend(entry(&message[header..]));
    }
    neighbors
}

/// An address of a message, and what follows it: each takes its length, rounded up to four
/// bytes.
fn address(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let length = usize::from(*bytes.first()?);
    let padded = if length == 0 {
        4
    } else {
        length.div_ceil(4) * 4
    };
    let address = bytes.get(..length)?;
    Some((address, bytes.get(padded..).unwrap_or_default()))
}

fn entry(addresses: &[u8]) -> Option<Neighbor> {
    let (destination, rest) = address(addresses)?;
    let (link, _) = address(rest)?;
    let ip = match *destination.get(1)? {
        AF_INET => IpAddr::V4(Ipv4Addr::from(
            <[u8; 4]>::try_from(destination.get(4..8)?).ok()?,
        )),
        AF_INET6 => {
            let bytes = <[u8; 16]>::try_from(destination.get(8..24)?).ok()?;
            IpAddr::V6(unscoped(Ipv6Addr::from(bytes)))
        }
        _ => return None,
    };
    if *link.get(1)? != AF_LINK {
        return None;
    }
    let index = u32::from(u16::from_ne_bytes([*link.get(2)?, *link.get(3)?]));
    let (name_length, mac_length) = (usize::from(*link.get(5)?), usize::from(*link.get(6)?));
    if mac_length != 6 {
        return None;
    }
    let mac = Mac::new(<[u8; 6]>::try_from(link.get(8 + name_length..8 + name_length + 6)?).ok()?);
    let host = !ip.is_multicast() && !ip.is_unspecified() && !mac.is_multicast() && !mac.is_zero();
    host.then_some(Neighbor { index, ip, mac })
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEADER: usize = 92;

    fn message(destination: &[u8], link: &[u8]) -> Vec<u8> {
        let mut message = vec![0u8; HEADER];
        message.extend_from_slice(destination);
        message.extend_from_slice(link);
        let length = (message.len() as u16).to_ne_bytes();
        message[..2].copy_from_slice(&length);
        message
    }

    fn v6(ip: &str) -> Vec<u8> {
        let mut address = vec![28, AF_INET6, 0, 0, 0, 0, 0, 0];
        address.extend_from_slice(&ip.parse::<Ipv6Addr>().unwrap().octets());
        address.extend_from_slice(&[0; 4]);
        address
    }

    fn link(index: u16, mac: &[u8]) -> Vec<u8> {
        let mut address = vec![20, AF_LINK];
        address.extend_from_slice(&index.to_ne_bytes());
        address.extend_from_slice(&[6, 0, mac.len() as u8, 0]);
        address.extend_from_slice(mac);
        address.resize(20, 0);
        address
    }

    #[test]
    fn each_entry_is_an_address_and_its_mac() {
        let mut table = message(&v6("2001:db8::9"), &link(4, &[2, 0, 0, 0, 0, 9]));
        // A link-local address has the interface's index inside it, which is taken out.
        table.extend(message(&v6("fe80:4::9"), &link(4, &[2, 0, 0, 0, 0, 9])));
        // One the kernel still asks for has no MAC, and a group is no host.
        table.extend(message(&v6("2001:db8::a"), &link(4, &[])));
        table.extend(message(&v6("ff02::1"), &link(4, &[0x33, 0x33, 0, 0, 0, 1])));
        let mut v4 = vec![16, AF_INET, 0, 0, 192, 168, 1, 9];
        v4.extend_from_slice(&[0; 8]);
        table.extend(message(&v4, &link(5, &[2, 0, 0, 0, 0, 7])));
        let told: Vec<String> = parse(&table, HEADER)
            .into_iter()
            .map(|n| format!("{} {} {}", n.index, n.ip, n.mac))
            .collect();
        assert_eq!(
            told,
            [
                "4 2001:db8::9 02:00:00:00:00:09",
                "4 fe80::9 02:00:00:00:00:09",
                "5 192.168.1.9 02:00:00:00:00:07"
            ]
        );
        assert_eq!(
            parse(&table[..table.len() - 3], HEADER).len(),
            2,
            "cut short"
        );
    }

    #[test]
    fn the_kernel_answers() {
        // Whatever it has: the call works, and what it gives reads.
        for family in [true, false] {
            let table = neighbors(family).unwrap();
            assert!(
                table
                    .iter()
                    .all(|n| n.index != 0 && n.ip.is_ipv6() == family),
                "{table:?}"
            );
        }
    }
}
