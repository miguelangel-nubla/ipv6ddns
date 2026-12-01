//! The interfaces and their addresses, asked of the system every few seconds, and told as
//! the changes between one answer and the next.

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

/// The interfaces and the addresses, as the system has them now.
#[derive(Default, PartialEq, Eq)]
struct State {
    links: BTreeMap<u32, Link>,
    addresses: BTreeMap<(u32, IpAddr), u8>,
}

fn read() -> io::Result<State> {
    let mut state = State::default();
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
        if let Some(hardware) = address.as_link_addr() {
            link.mac = hardware.addr().map(Mac::new);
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
        state.addresses.insert((index, ip), mask.map_or(full, ones));
    }
    Ok(state)
}

/// A link-local address without the interface's index, which this system keeps inside it.
pub(super) fn unscoped(ip: std::net::Ipv6Addr) -> std::net::Ipv6Addr {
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
    for ((index, ip), prefix_len) in &now.addresses {
        if before.addresses.get(&(*index, *ip)) != Some(prefix_len) {
            changes.push(Change::Address {
                index: *index,
                ip: *ip,
                prefix_len: *prefix_len,
                tentative: false,
                temporary: false,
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

/// Tells every link and address the system has, and then each change it is seen to have made,
/// until the receiver is dropped. It returns with an error when the system can't be asked.
pub async fn watch_links(tell: mpsc::Sender<Change>) -> io::Result<()> {
    let mut before = State::default();
    loop {
        let now = read()?;
        for change in changes(&before, &now) {
            if tell.send(change).await.is_err() {
                return Ok(());
            }
        }
        before = now;
        tokio::select! {
            () = tell.closed() => return Ok(()),
            () = sleep(EVERY) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(links: &[(u32, &str, bool)], addresses: &[(u32, &str, u8)]) -> State {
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
                .map(|(index, ip, len)| ((*index, ip.parse().unwrap()), *len))
                .collect(),
        }
    }

    #[test]
    fn the_changes_are_what_differs_between_two_answers() {
        let before = state(
            &[(4, "en0", true), (5, "en1", true)],
            &[(4, "2001:db8::1", 64), (4, "192.168.1.5", 24)],
        );
        let now = state(
            &[(4, "en0", false)],
            &[(4, "2001:db8::1", 64), (4, "2001:db8::2", 64)],
        );
        let told: Vec<String> = changes(&before, &now)
            .into_iter()
            .map(|change| match change {
                Change::Link { name, up, .. } => format!("link {name} up={up}"),
                Change::Address { ip, .. } => format!("address {ip}"),
                Change::AddressGone { ip, .. } => format!("gone {ip}"),
                Change::LinkGone { index } => format!("link {index} gone"),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(
            told,
            [
                "link en0 up=false",
                "address 2001:db8::2",
                "gone 192.168.1.5",
                "link 5 gone"
            ]
        );
        assert!(changes(&now, &now).is_empty());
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
