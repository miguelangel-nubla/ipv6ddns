//! The interfaces and their addresses, asked of the system every few seconds, and told as
//! the changes between one answer and the next.
// The MACs are read from the system's own list, which is a chain of raw pointers.
#![allow(unsafe_code)]

use std::collections::BTreeMap;
use std::io;
use std::net::IpAddr;
use std::time::Duration;

use nix::ifaddrs::getifaddrs;
use nix::net::if_::{InterfaceFlags, if_nametoindex};
use tokio::sync::mpsc;
use tokio::time::sleep;

use crate::Mac;
use crate::links::Change;

/// How often the system is asked.
const EVERY: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq)]
struct Link {
    name: String,
    mac: Option<Mac>,
    up: bool,
    loopback: bool,
}

/// What the system says of an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Address {
    prefix_len: u8,
    /// It is not usable yet: the system still checks that no other host has it, or found
    /// that one does.
    tentative: bool,
    /// One of the privacy extensions, which the system replaces after a while.
    temporary: bool,
}

/// The request for the flags of an IPv6 address, and those of them read here, as
/// <netinet6/in6_var.h> numbers them.
const SIOCGIFAFLAG_IN6: libc::c_ulong = 0xc120_6949;
const IN6_IFF_TENTATIVE: u32 = 0x0002;
const IN6_IFF_DUPLICATED: u32 = 0x0004;
const IN6_IFF_TEMPORARY: u32 = 0x0080;

/// The flags of an IPv6 address of an interface.
fn flags(
    socket: &socket2::Socket,
    name: &str,
    ip: std::net::Ipv6Addr,
    index: u32,
) -> io::Result<u32> {
    use std::os::fd::AsRawFd;
    // The request, as the system takes it: the interface's name, then the address, where it
    // writes the flags back.
    let mut request = [0u8; 288];
    let bytes = name.as_bytes();
    if bytes.len() >= 16 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "no such interface",
        ));
    }
    request[..bytes.len()].copy_from_slice(bytes);
    request[16] = 28;
    request[17] = libc::AF_INET6 as u8;
    request[24..40].copy_from_slice(&ip.octets());
    if ip.is_unicast_link_local() {
        request[40..44].copy_from_slice(&index.to_ne_bytes());
    }
    // SAFETY: the request is as long as the system reads and writes for it, and lives past
    // the call.
    let result = unsafe { libc::ioctl(socket.as_raw_fd(), SIOCGIFAFLAG_IN6, request.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(u32::from_ne_bytes([
        request[16],
        request[17],
        request[18],
        request[19],
    ]))
}

/// The interfaces and the addresses, as the system has them now.
#[derive(Default, PartialEq, Eq)]
struct State {
    links: BTreeMap<u32, Link>,
    addresses: BTreeMap<(u32, IpAddr), Address>,
}

/// The MAC in the address of a link, as the system writes one: after the interface's name,
/// each with its length. The library reads it only when the name is of five letters or less,
/// as `en0`: one of a longer name, as `bridge0`, is past what it looks at.
fn mac_of(address: &[u8]) -> Option<Mac> {
    let (name, length) = (usize::from(*address.get(5)?), *address.get(6)?);
    let mac = <[u8; 6]>::try_from(address.get(8 + name..8 + name + 6)?).ok()?;
    (length == 6).then(|| Mac::new(mac))
}

/// The MAC of each interface that has one, by its name.
fn macs() -> io::Result<BTreeMap<String, Mac>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: the call writes the start of a list into `list`, which is freed below.
    if unsafe { libc::getifaddrs(&raw mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut found = BTreeMap::new();
    let mut next = list;
    // SAFETY: each entry is valid until the list is freed, and its address, when it has one,
    // is as many bytes long as its first byte says.
    unsafe {
        while let Some(entry) = next.as_ref() {
            next = entry.ifa_next;
            let Some(address) = entry.ifa_addr.as_ref() else {
                continue;
            };
            if i32::from(address.sa_family) != libc::AF_LINK {
                continue;
            }
            let bytes = std::slice::from_raw_parts(
                entry.ifa_addr.cast::<u8>(),
                usize::from(address.sa_len),
            );
            if let (Some(mac), Ok(name)) = (
                mac_of(bytes),
                std::ffi::CStr::from_ptr(entry.ifa_name).to_str(),
            ) {
                found.insert(name.to_string(), mac);
            }
        }
        libc::freeifaddrs(list);
    }
    Ok(found)
}

fn read() -> io::Result<State> {
    let mut state = State::default();
    let macs = macs()?;
    // Any socket of IPv6 takes the question for an address's flags.
    let asker = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).ok();
    for entry in getifaddrs()? {
        let Ok(index) = if_nametoindex(entry.interface_name.as_str()) else {
            continue;
        };
        let link = state.links.entry(index).or_insert_with(|| Link {
            name: entry.interface_name.clone(),
            mac: None,
            up: entry
                .flags
                .contains(InterfaceFlags::IFF_UP | InterfaceFlags::IFF_RUNNING),
            loopback: entry.flags.contains(InterfaceFlags::IFF_LOOPBACK),
        });
        let Some(address) = entry.address else {
            continue;
        };
        if address.as_link_addr().is_some() {
            link.mac = macs.get(&entry.interface_name).copied();
            continue;
        }
        let ones = |mask: IpAddr| match mask {
            IpAddr::V4(v4) => v4.to_bits().count_ones() as u8,
            IpAddr::V6(v6) => v6.to_bits().count_ones() as u8,
        };
        let netmask = entry.netmask.as_ref();
        let (ip, mask) = if let Some(v4) = address.as_sockaddr_in() {
            let mask = netmask
                .and_then(|m| m.as_sockaddr_in())
                .map(|m| IpAddr::V4(m.ip()));
            (IpAddr::V4(v4.ip()), mask)
        } else if let Some(v6) = address.as_sockaddr_in6() {
            let mask = netmask
                .and_then(|m| m.as_sockaddr_in6())
                .map(|m| IpAddr::V6(m.ip()));
            (IpAddr::V6(unscoped(v6.ip())), mask)
        } else {
            continue;
        };
        let full = if ip.is_ipv4() { 32 } else { 128 };
        // An address whose flags the system doesn't tell is taken as usable.
        let flags = match (ip, &asker) {
            (IpAddr::V6(v6), Some(asker)) => {
                flags(asker, &entry.interface_name, v6, index).unwrap_or(0)
            }
            _ => 0,
        };
        state.addresses.insert(
            (index, ip),
            Address {
                prefix_len: mask.map_or(full, ones),
                tentative: flags & (IN6_IFF_TENTATIVE | IN6_IFF_DUPLICATED) != 0,
                temporary: flags & IN6_IFF_TEMPORARY != 0,
            },
        );
    }
    Ok(state)
}

/// A link-local address without the interface's index, which this system keeps inside it.
fn unscoped(ip: std::net::Ipv6Addr) -> std::net::Ipv6Addr {
    if !ip.is_unicast_link_local() {
        return ip;
    }
    let mut bytes = ip.octets();
    bytes[2] = 0;
    bytes[3] = 0;
    bytes.into()
}

/// What changed from one state to the next.
fn changes(before: &State, now: &State) -> Vec<Change> {
    let mut changes = Vec::new();
    for (index, link) in &now.links {
        if before.links.get(index) != Some(link) {
            changes.push(Change::Link {
                index: *index,
                name: link.name.clone(),
                mac: link.mac,
                up: link.up,
                loopback: link.loopback,
            });
        }
    }
    for ((index, ip), address) in &now.addresses {
        if before.addresses.get(&(*index, *ip)) != Some(address) {
            changes.push(Change::Address {
                index: *index,
                ip: *ip,
                prefix_len: address.prefix_len,
                tentative: address.tentative,
                temporary: address.temporary,
            });
        }
    }
    for (index, ip) in before.addresses.keys() {
        if !now.addresses.contains_key(&(*index, *ip)) {
            changes.push(Change::AddressGone {
                index: *index,
                ip: *ip,
            });
        }
    }
    for index in before.links.keys() {
        if !now.links.contains_key(index) {
            changes.push(Change::LinkGone { index: *index });
        }
    }
    changes
}

/// Tells every link and address the system has, [`Change::Whole`] once it told them all, and
/// then each change it is seen to have made, until the receiver is dropped. It returns with an
/// error when the system can't be asked.
pub async fn watch_links(tell: mpsc::Sender<Change>) -> io::Result<()> {
    let mut before = State::default();
    let mut whole = false;
    loop {
        let now = read()?;
        let told = changes(&before, &now)
            .into_iter()
            .chain((!whole).then_some(Change::Whole));
        for change in told {
            if tell.send(change).await.is_err() {
                return Ok(());
            }
        }
        whole = true;
        // An address the system still checks is usable within a second or two: it is
        // asked again soon, to ask the hosts from it as soon as it can be.
        let checking = now.addresses.values().any(|address| address.tentative);
        before = now;
        let wait = if checking {
            Duration::from_secs(1)
        } else {
            EVERY
        };
        tokio::select! {
            () = tell.closed() => return Ok(()),
            () = sleep(wait) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(links: &[(u32, &str, bool)], addresses: &[(u32, &str, u8, bool)]) -> State {
        State {
            links: links
                .iter()
                .map(|(index, name, up)| {
                    let link = Link {
                        name: name.to_string(),
                        mac: Some(Mac::new([2, 0, 0, 0, 0, *index as u8])),
                        up: *up,
                        loopback: false,
                    };
                    (*index, link)
                })
                .collect(),
            addresses: addresses
                .iter()
                .map(|(index, ip, len, tentative)| {
                    let address = Address {
                        prefix_len: *len,
                        tentative: *tentative,
                        temporary: false,
                    };
                    ((*index, ip.parse().unwrap()), address)
                })
                .collect(),
        }
    }

    #[test]
    fn the_changes_are_what_differs_between_two_answers() {
        let before = state(
            &[(4, "en0", true), (5, "en1", true)],
            &[(4, "2001:db8::1", 64, true), (4, "192.168.1.5", 24, false)],
        );
        let now = state(
            &[(4, "en0", false)],
            &[(4, "2001:db8::1", 64, false), (4, "2001:db8::2", 64, false)],
        );
        let told: Vec<String> = changes(&before, &now)
            .into_iter()
            .map(|change| match change {
                Change::Link { name, up, .. } => format!("link {name} up={up}"),
                Change::Address { ip, tentative, .. } => {
                    format!("address {ip} tentative={tentative}")
                }
                Change::AddressGone { ip, .. } => format!("gone {ip}"),
                Change::LinkGone { index } => format!("link {index} gone"),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(
            told,
            [
                "link en0 up=false",
                "address 2001:db8::1 tentative=false",
                "address 2001:db8::2 tentative=false",
                "gone 192.168.1.5",
                "link 5 gone"
            ],
            "an address the system no longer checks is told again"
        );
        assert!(changes(&now, &now).is_empty());
    }

    #[test]
    fn a_mac_is_read_after_a_name_of_any_length() {
        let address = |name: &str| {
            let mut bytes = vec![0, 18, 7, 0, 6, name.len() as u8, 6, 0];
            bytes.extend_from_slice(name.as_bytes());
            bytes.extend_from_slice(&[2, 0, 0, 0, 0, 9]);
            bytes[0] = bytes.len() as u8;
            bytes
        };
        for name in ["en0", "bridge100", "feth4171"] {
            assert_eq!(
                mac_of(&address(name)),
                Some(Mac::new([2, 0, 0, 0, 0, 9])),
                "{name}"
            );
        }
        assert_eq!(
            mac_of(&address("lo0")[..10]),
            None,
            "an interface without one"
        );
        // This machine's: each interface the library gives a MAC of has the same here.
        let ours = macs().unwrap();
        for entry in getifaddrs().unwrap() {
            let by_library = entry
                .address
                .and_then(|a| a.as_link_addr().and_then(|l| l.addr()));
            if let Some(mac) = by_library.map(Mac::new).filter(|mac| !mac.is_zero()) {
                assert_eq!(
                    ours.get(&entry.interface_name),
                    Some(&mac),
                    "{}",
                    entry.interface_name
                );
            }
        }
    }

    #[test]
    fn the_system_tells_the_flags_of_this_machines_addresses() {
        let asker =
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None).unwrap();
        let mut asked = 0;
        for entry in getifaddrs().unwrap() {
            let Some(v6) = entry
                .address
                .and_then(|a| a.as_sockaddr_in6().map(|a| a.ip()))
            else {
                continue;
            };
            let index = if_nametoindex(entry.interface_name.as_str()).unwrap();
            let told = flags(&asker, &entry.interface_name, unscoped(v6), index);
            assert!(
                told.is_ok(),
                "{} of {}: {told:?}",
                unscoped(v6),
                entry.interface_name
            );
            asked += 1;
        }
        assert!(asked > 0, "the loopback has an IPv6 address at the least");
        assert!(
            flags(&asker, "lo0", "2001:db8::1".parse().unwrap(), 1).is_err(),
            "not its address"
        );
    }

    #[test]
    fn this_machine_has_its_loopback() {
        let state = read().unwrap();
        assert!(state.links.values().any(|link| link.loopback));
        assert!(state.addresses.keys().any(|(_, ip)| ip.is_loopback()));
        assert_eq!(
            unscoped("fe80:4::1".parse().unwrap()),
            "fe80::1".parse::<std::net::Ipv6Addr>().unwrap()
        );
    }
}
