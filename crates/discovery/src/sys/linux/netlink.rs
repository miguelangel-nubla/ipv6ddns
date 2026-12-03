//! The kernel's links, addresses and neighbors, as it tells them: once whole, and then every
//! change, over one netlink subscription.

use std::io;
use std::net::IpAddr;
use std::time::Duration;

use futures::{StreamExt, TryStreamExt};
use netlink_packet_core::NetlinkPayload;
use netlink_packet_route::address::{AddressAttribute, AddressFlags, AddressMessage};
use netlink_packet_route::link::{LinkAttribute, LinkFlags, LinkLayerType, LinkMessage};
use netlink_packet_route::neighbour::{
    NeighbourAddress, NeighbourAttribute, NeighbourMessage, NeighbourState,
};
use netlink_packet_route::{AddressFamily, RouteNetlinkMessage};
use rtnetlink::{MulticastGroup, new_multicast_connection};
use tokio::sync::mpsc;

use crate::Mac;
use crate::links::Change;

/// The kernel counts a neighbor's times in these parts of a second.
const TICKS: u32 = 100;

/// Tells every link, address and neighbor the kernel has, [`Change::Whole`] once it told them
/// all, and then each change, until the
/// receiver is dropped. It returns with an error when the kernel can't be asked, or stops
/// telling.
pub async fn watch_links(changes: mpsc::Sender<Change>) -> io::Result<()> {
    // Subscribed before it asks, so that nothing changes unseen between the two. What both tell
    // is told twice, which changes nothing.
    let groups = [
        MulticastGroup::Link,
        MulticastGroup::Ipv4Ifaddr,
        MulticastGroup::Ipv6Ifaddr,
        MulticastGroup::Neigh,
    ];
    let (connection, handle, mut messages) = new_multicast_connection(&groups)?;
    let connection = tokio::spawn(connection);
    let _stop = AbortOnDrop(connection);

    let tell = async |change: Option<Change>| match change {
        Some(change) => changes.send(change).await.is_ok(),
        None => true,
    };
    let mut links = handle.link().get().execute();
    while let Some(link) = links.try_next().await.map_err(io::Error::other)? {
        if !tell(Some(link_change(&link))).await {
            return Ok(());
        }
    }
    let mut addresses = handle.address().get().execute();
    while let Some(address) = addresses.try_next().await.map_err(io::Error::other)? {
        if !tell(address_change(&address)).await {
            return Ok(());
        }
    }
    let mut neighbors = handle.neighbours().get().execute();
    while let Some(neighbor) = neighbors.try_next().await.map_err(io::Error::other)? {
        if !tell(neighbor_change(&neighbor)).await {
            return Ok(());
        }
    }
    if !tell(Some(Change::Whole)).await {
        return Ok(());
    }

    while let Some((message, _)) = messages.next().await {
        if !tell(told(message.payload)?).await {
            return Ok(());
        }
    }
    Err(io::Error::other(
        "the kernel stopped telling its links, addresses and neighbors",
    ))
}

/// The change a message of the subscription tells. An error when the kernel dropped some for
/// want of room, so that everything is read again from nothing: what was dropped is not told
/// again.
fn told(payload: NetlinkPayload<RouteNetlinkMessage>) -> io::Result<Option<Change>> {
    let message = match payload {
        NetlinkPayload::InnerMessage(message) => message,
        NetlinkPayload::Overrun(_) => {
            return Err(io::Error::other(
                "the kernel dropped changes of its links: they are read again",
            ));
        }
        _ => return Ok(None),
    };
    Ok(match message {
        // A bridge tells its ports' coming and going in its own family: the device stays.
        RouteNetlinkMessage::NewLink(link) | RouteNetlinkMessage::DelLink(link)
            if link.header.interface_family != AddressFamily::Unspec =>
        {
            None
        }
        RouteNetlinkMessage::NewLink(link) => Some(link_change(&link)),
        RouteNetlinkMessage::DelLink(link) => Some(Change::LinkGone {
            index: link.header.index,
        }),
        RouteNetlinkMessage::NewAddress(address) => address_change(&address),
        RouteNetlinkMessage::DelAddress(address) => {
            address_ip(&address).map(|ip| Change::AddressGone {
                index: address.header.index,
                ip,
            })
        }
        RouteNetlinkMessage::NewNeighbour(neighbor) => neighbor_change(&neighbor),
        _ => None,
    })
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn link_change(link: &LinkMessage) -> Change {
    let mut name = String::new();
    let mut mac = None;
    for attribute in &link.attributes {
        match attribute {
            LinkAttribute::IfName(n) => name.clone_from(n),
            LinkAttribute::Address(bytes)
                if link.header.link_layer_type == LinkLayerType::Ether =>
            {
                mac = <[u8; 6]>::try_from(bytes.as_slice()).ok().map(Mac::new);
            }
            _ => {}
        }
    }
    let flags = link.header.flags;
    Change::Link {
        index: link.header.index,
        name,
        mac,
        // Up, and with a carrier: an interface with nothing plugged in has no neighbors.
        up: flags.contains(LinkFlags::Up) && flags.contains(LinkFlags::Running),
        loopback: flags.contains(LinkFlags::Loopback),
    }
}

/// The address the interface has: of a link between two points, its own end.
fn address_ip(address: &AddressMessage) -> Option<IpAddr> {
    let mut local = None;
    let mut other = None;
    for attribute in &address.attributes {
        match attribute {
            AddressAttribute::Local(ip) => local = Some(*ip),
            AddressAttribute::Address(ip) => other = Some(*ip),
            _ => {}
        }
    }
    local.or(other)
}

fn address_change(address: &AddressMessage) -> Option<Change> {
    let ip = address_ip(address)?;
    // The flags that don't fit the header's byte come as an attribute, with those that do.
    let flags = address
        .attributes
        .iter()
        .find_map(|a| match a {
            AddressAttribute::Flags(flags) => Some(*flags),
            _ => None,
        })
        .unwrap_or_else(|| AddressFlags::from_bits_retain(u32::from(address.header.flags.bits())));
    Some(Change::Address {
        index: address.header.index,
        ip,
        prefix_len: address.header.prefix_len,
        // One whose check for a duplicate failed is never the interface's to use.
        tentative: flags.intersects(AddressFlags::Tentative | AddressFlags::Dadfailed),
        // Of an IPv6 address, the bit that says secondary of an IPv4 one says temporary.
        temporary: ip.is_ipv6() && flags.contains(AddressFlags::Secondary),
    })
}

fn neighbor_change(neighbor: &NeighbourMessage) -> Option<Change> {
    // Those the kernel reached: not one it is still asking for, nor one that failed, nor a
    // group's, which has no host.
    let current = matches!(
        neighbor.header.state,
        NeighbourState::Reachable
            | NeighbourState::Stale
            | NeighbourState::Delay
            | NeighbourState::Probe
    );
    let fixed = neighbor.header.state == NeighbourState::Permanent;
    if !current && !fixed {
        return None;
    }
    let mut ip = None;
    let mut mac = None;
    let mut confirmed = None;
    for attribute in &neighbor.attributes {
        match attribute {
            NeighbourAttribute::Destination(NeighbourAddress::Inet(v4)) => {
                ip = Some(IpAddr::V4(*v4))
            }
            NeighbourAttribute::Destination(NeighbourAddress::Inet6(v6)) => {
                ip = Some(IpAddr::V6(*v6))
            }
            NeighbourAttribute::LinkLayerAddress(bytes) => {
                mac = <[u8; 6]>::try_from(bytes.as_slice()).ok().map(Mac::new)
            }
            NeighbourAttribute::CacheInfo(info) => confirmed = Some(info.confirmed),
            _ => {}
        }
    }
    // When the kernel last had word of the host: a table lists an entry long after.
    let age = match (fixed, confirmed) {
        (true, _) | (false, None) => Duration::ZERO,
        (false, Some(ticks)) => Duration::from_millis(u64::from(ticks) * 1000 / u64::from(TICKS)),
    };
    Some(Change::Neighbor {
        index: neighbor.header.ifindex,
        ip: ip?,
        mac: mac?,
        age,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(family: AddressFamily) -> LinkMessage {
        let mut link = LinkMessage::default();
        link.header.interface_family = family;
        link.header.index = 3;
        link
    }

    #[test]
    fn changes_the_kernel_dropped_make_everything_read_again() {
        assert!(told(NetlinkPayload::Overrun(Vec::new())).is_err());
        assert!(matches!(told(NetlinkPayload::Noop), Ok(None)));
        assert!(matches!(
            told(NetlinkPayload::Done(Default::default())),
            Ok(None)
        ));
    }

    #[test]
    fn a_port_that_leaves_a_bridge_is_no_interface_gone() {
        let gone = |family| {
            told(NetlinkPayload::InnerMessage(RouteNetlinkMessage::DelLink(
                link(family),
            )))
        };
        assert!(matches!(gone(AddressFamily::Bridge), Ok(None)));
        assert!(matches!(
            gone(AddressFamily::Unspec),
            Ok(Some(Change::LinkGone { index: 3 }))
        ));
        let back = told(NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewLink(
            link(AddressFamily::Bridge),
        )));
        assert!(matches!(back, Ok(None)));
    }
}
