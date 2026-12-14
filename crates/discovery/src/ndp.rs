//! IPv6 hosts on each link: found by pinging all of them at once, told apart by neighbor discovery,
//! and asked for again before they expire.

use std::net::{IpAddr, Ipv6Addr};

use crate::links::Link;
use crate::model::{Advertisement, Event, Hint, Origin, Protocol, Sighting, Way};
use crate::wire::icmp6::{Message, NEIGHBOR_HOP_LIMIT};

/// The DHCPv6 flags of a router advertisement, for ipv6ddns's own advertisements to copy: only from
/// a real router, one that is a default router or announces a prefix. Another ipv6ddns's is
/// neither, and only repeats what it heard.
#[cfg_attr(
    not(any(target_os = "linux", target_vendor = "apple")),
    allow(dead_code)
)]
fn router_flags(data: &[u8], from: Ipv6Addr, hop_limit: u8) -> Option<crate::wire::icmp6::Flags> {
    if hop_limit != NEIGHBOR_HOP_LIMIT || !from.is_unicast_link_local() {
        return None;
    }
    match Message::parse(data)? {
        Message::RouterAdvertisement {
            router,
            managed,
            other,
            prefixes,
            ..
        } if !router.is_zero() || !prefixes.is_empty() => {
            Some(crate::wire::icmp6::Flags { managed, other })
        }
        _ => None,
    }
}

/// What an ICMPv6 message received on `link` from `from` tells the host table.
///
/// - **An advertisement** says its sender has the target, and at which MAC. Without the MAC, which
///   a unicast answer may omit, it is a hint for the table to match.
/// - **A solicitation** shows its sender using the address it asks from. One from the unspecified
///   address is a host checking whether an address is free, so it isn't its own yet.
/// - **A router advertisement** gives the link's prefixes, and shows its sender, a router, using
///   the address it sends from, which is always link-local.
/// - **A reply to the discovery's ping** is a hint: a raw socket doesn't give the source MAC, so
///   the table asks for it. One from outside the link's networks isn't a neighbor's, and anyone can
///   send one: it is ignored, so it can't trigger any sending.
///
/// A neighbor discovery message whose hop limit isn't 255 has passed a router, and belongs to
/// nobody. One with 255 is from the link, and its addresses aren't checked against the link's
/// prefixes: a host on the link can claim any address, as over ARP, which only gives that address
/// to its own MAC; and a link of /128 addresses only (DHCPv6) has no prefix to check against.
pub fn interpret(
    data: &[u8],
    from: Ipv6Addr,
    hop_limit: u8,
    link: &Link,
    echo_id: u16,
) -> Option<Event> {
    let on = link.interface.clone();
    match Message::parse(data)? {
        Message::Advertisement {
            target,
            target_mac,
            solicited,
        } => {
            // An IPv4-mapped address would be kept as IPv4, bypassing ARP's checks.
            if hop_limit != NEIGHBOR_HOP_LIMIT
                || target.is_unspecified()
                || target.is_loopback()
                || target.to_ipv4_mapped().is_some()
            {
                return None;
            }
            let way = if solicited {
                Way::Answered
            } else {
                Way::Announced
            };
            Some(match target_mac {
                Some(mac) => Event::Seen(Sighting::now(
                    mac,
                    IpAddr::V6(target),
                    Origin::Protocol {
                        protocol: Protocol::Ndp,
                        way,
                        on,
                    },
                )),
                None => Event::Hint(Hint {
                    on,
                    ip: IpAddr::V6(target),
                    protocol: Protocol::Ndp,
                    way,
                    mac: None,
                }),
            })
        }
        Message::Solicitation { source_mac, .. } => {
            if hop_limit != NEIGHBOR_HOP_LIMIT
                || from.is_unspecified()
                || from.is_multicast()
                || from.is_loopback()
                || from.to_ipv4_mapped().is_some()
            {
                return None;
            }
            Some(match source_mac {
                Some(mac) => Event::Seen(Sighting::now(
                    mac,
                    IpAddr::V6(from),
                    Origin::Protocol {
                        protocol: Protocol::Ndp,
                        way: Way::Heard,
                        on,
                    },
                )),
                None => Event::Hint(Hint {
                    on,
                    ip: IpAddr::V6(from),
                    protocol: Protocol::Ndp,
                    way: Way::Heard,
                    mac: None,
                }),
            })
        }
        Message::RouterAdvertisement {
            source_mac,
            router,
            managed,
            prefixes,
            ..
        } => {
            // A router sends them only from its link-local address (RFC 4861, 6.1.2).
            if hop_limit != NEIGHBOR_HOP_LIMIT || !from.is_unicast_link_local() {
                return None;
            }
            Some(Event::Advertised(Advertisement {
                on,
                from,
                mac: source_mac,
                router: !router.is_zero(),
                managed,
                prefixes,
            }))
        }
        Message::EchoReply { id, .. } => {
            if id != echo_id || from.is_multicast() || !link.on_link(IpAddr::V6(from)) {
                return None;
            }
            Some(Event::Hint(Hint {
                on,
                ip: IpAddr::V6(from),
                protocol: Protocol::Ping,
                way: Way::Answered,
                mac: None,
            }))
        }
    }
}

/// The address a link's all-hosts ping is sent from, one per round. Hosts answer from their address
/// that best matches it, and the published addresses are mostly global ones: so a global address on
/// the link, or else a unique local one, or else its link-local one; the lowest of that kind, so a
/// privacy address coming or going doesn't change it.
pub fn ping_source(link: &Link) -> Option<Ipv6Addr> {
    link.addresses
        .iter()
        .filter_map(|(ip, _)| match ip {
            IpAddr::V6(v6) if !v6.is_multicast() && !v6.is_loopback() && !v6.is_unspecified() => {
                Some(*v6)
            }
            _ => None,
        })
        .min_by_key(|ip| {
            let kind = if ip.is_unicast_link_local() {
                2
            } else if ip.is_unique_local() {
                1
            } else {
                0
            };
            (kind, *ip)
        })
}

/// The address on the link to ask about `target` from: one in the same network, so the answer comes
/// back to it, or else the link's own link-local address, which every neighbor can reach.
pub fn source_for(link: &Link, target: Ipv6Addr) -> Option<Ipv6Addr> {
    let own = || {
        link.addresses
            .iter()
            .filter_map(|(ip, prefix_len)| match ip {
                IpAddr::V6(v6) => Some((*v6, *prefix_len)),
                IpAddr::V4(_) => None,
            })
    };
    let alone = |ip: Ipv6Addr, prefix_len| Link {
        addresses: vec![(IpAddr::V6(ip), prefix_len)],
        ..link.clone()
    };
    if !target.is_unicast_link_local()
        && let Some((ip, _)) = own().find(|(ip, prefix_len)| {
            !ip.is_unicast_link_local() && alone(*ip, *prefix_len).on_link(IpAddr::V6(target))
        })
    {
        return Some(ip);
    }
    own()
        .map(|(ip, _)| ip)
        .find(Ipv6Addr::is_unicast_link_local)
        .or_else(|| own().map(|(ip, _)| ip).next())
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) use worker::run;

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod worker {
    use std::collections::{HashMap, HashSet};
    use std::net::{IpAddr, Ipv6Addr};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::{mpsc, watch};
    use tokio::time::{Instant, MissedTickBehavior, interval, sleep};
    use tokio_util::sync::CancellationToken;
    use tracing::{debug, warn};

    use super::{interpret, router_flags, source_for};
    use crate::advertise::{Advertiser, Advertising, Announcement};
    use crate::links::{Link, Swept};
    use crate::model::Protocol;
    use crate::model::Request;
    use crate::pace::Budget;
    use crate::run::Reports;
    use crate::sys::Icmp6Socket;
    use crate::traffic::Traffic;
    use crate::wire::icmp6::{
        ALL_NODES, ALL_ROUTERS, NEIGHBOR_HOP_LIMIT, echo_request, is_router_solicitation,
        router_solicitation, solicitation, solicited_node,
    };

    /// What the encrypted-DNS router advertisements should announce, and where to report what they
    /// announce.
    pub(crate) type Advertise = (
        watch::Receiver<Arc<Vec<Announcement>>>,
        watch::Sender<Arc<Vec<Advertising>>>,
    );

    /// Runs neighbor discovery and the pings on the interfaces in `links`, until `stop`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run(
        socket: Icmp6Socket,
        mut links: watch::Receiver<Arc<Vec<Link>>>,
        reports: Reports,
        (traffic, budget): (Traffic, Budget),
        mut requests: mpsc::Receiver<Request>,
        rediscover: Duration,
        (mut announcements, advertising): Advertise,
        stop: CancellationToken,
    ) {
        let mut advertiser = if socket.can_solicit() {
            Advertiser::default()
        } else {
            Advertiser::unable(
                "router advertisements need a raw socket: run ipv6ddns as root".to_string(),
            )
        };
        // The interfaces where hosts' router solicitations are heard.
        let mut joined: HashSet<u32> = HashSet::new();
        // The source of the announcements may be gone; then they stay as they are.
        let mut told = true;
        replan(
            &mut advertiser,
            &announcements.borrow_and_update(),
            &links.borrow(),
            &socket,
            &mut joined,
            &advertising,
        );
        // Told apart from other pings on this machine by their identifier.
        let echo_id = (std::process::id() as u16) ^ 0x6dd6;
        let mut sequence = 0u16;
        // Addresses a ping was sent from since the interface got them, or shortly before.
        let mut swept: Swept<(u32, Ipv6Addr)> = Swept::default();
        // Interfaces whose routers were solicited since they appeared, likewise.
        let mut asked: Swept<u32> = Swept::default();
        let mut again = interval(rediscover);
        again.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Addresses whose MAC to ask the kernel for, once it has had time to find it.
        let mut wanted: Vec<(Ipv6Addr, crate::model::Interface)> = Vec::new();
        let mut look = interval(Duration::from_secs(1));
        look.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // Addresses whose ping the system refused, and how often: an address still in duplicate
        // address detection can't be sent from yet, and where the system doesn't say so, only
        // retrying shows when it can.
        let mut unsent: HashMap<(u32, Ipv6Addr), u32> = HashMap::new();
        let mut retry = interval(Duration::from_secs(1));
        retry.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            let current = Arc::clone(&links.borrow());
            let due = advertiser.due();
            tokio::select! {
                () = stop.cancelled() => break,
                () = tokio::time::sleep_until(due.map_or_else(Instant::now, Instant::from_std)), if due.is_some() => {
                    for send in advertiser.take(std::time::Instant::now()) {
                        let on = current.iter().find(|link| link.index == send.index).map(|link| link.interface.clone());
                        traffic.sent(on.as_ref(), Protocol::Ndp);
                        if let Err(error) = socket.send(&send.packet, ALL_NODES, send.index, send.from).await {
                            warn!(%error, on = ?on, "discovery: a router advertisement for the encrypted DNS couldn't be sent");
                        }
                    }
                    advertising.send_replace(Arc::new(advertiser.status()));
                }
                changed = announcements.changed(), if told => {
                    if changed.is_err() {
                        told = false;
                        continue;
                    }
                    let wanted = Arc::clone(&announcements.borrow_and_update());
                    replan(&mut advertiser, &wanted, &current, &socket, &mut joined, &advertising);
                }
                _ = look.tick(), if !wanted.is_empty() => {
                    for event in from_the_kernel(&current, std::mem::take(&mut wanted)).await {
                        reports.tell(event).await;
                    }
                }
                packet = socket.receive() => match packet {
                    Ok(packet) => {
                        let Some(link) = current.iter().find(|l| l.index == packet.index) else { continue };
                        traffic.received(Some(&link.interface), of(&packet.data));
                        if packet.hop_limit == NEIGHBOR_HOP_LIMIT && is_router_solicitation(&packet.data) {
                            advertiser.solicited(packet.index, std::time::Instant::now());
                        }
                        if let Some(flags) = router_flags(&packet.data, packet.from, packet.hop_limit) {
                            advertiser.heard(packet.index, flags, std::time::Instant::now());
                        }
                        if let Some(event) = interpret(&packet.data, packet.from, packet.hop_limit, link, echo_id) {
                            reports.tell(event).await;
                        }
                    }
                    Err(error) => {
                        warn!(%error, "discovery: reading ICMPv6 failed: retrying in a second");
                        sleep(Duration::from_secs(1)).await;
                    }
                },
                request = requests.recv() => {
                // The links as they are now: a request can arrive along with a change to them, such
                // as an interface's first address, before this loop has seen it.
                let current = Arc::clone(&links.borrow());
                match request {
                    Some(request) if socket.can_solicit() => ask(&socket, &current, &traffic, &budget, request).await,
                    // Without permission to solicit, the host is pinged, which makes the kernel
                    // find its MAC; the kernel is asked for it afterwards.
                    Some(request) => {
                        let (target, on, resolve) = match request {
                            Request::Probe { ip: IpAddr::V6(ip), on, .. } => (ip, on, false),
                            Request::Resolve { ip: IpAddr::V6(ip), on } => (ip, vec![on], true),
                            Request::Probe { .. } | Request::Resolve { .. } => continue,
                        };
                        for link in current.iter().filter(|l| on.contains(&l.interface)) {
                            let Some(from) = source_for(link, target) else { continue };
                            sequence = sequence.wrapping_add(1);
                            budget.take(link.index).await;
                            traffic.sent(Some(&link.interface), Protocol::Ping);
                            if let Err(error) = socket.send(&echo_request(echo_id, sequence), target, link.index, from).await {
                                debug!(%error, on = %link.interface, %target, "discovery: the ping couldn't be sent");
                            }
                            if resolve && wanted.len() < 1024 {
                                // A second after the first waiting one: a tick missed while nothing
                                // waited would otherwise fire at once.
                                if wanted.is_empty() {
                                    look.reset();
                                }
                                wanted.push((target, link.interface.clone()));
                            }
                        }
                    }
                    // The discovery is stopping: the table ends with it.
                    None => break,
                }},
                changed = links.changed() => {
                    if changed.is_err() {
                        break;
                    }
                    let current = Arc::clone(&links.borrow_and_update());
                    replan(&mut advertiser, &announcements.borrow(), &current, &socket, &mut joined, &advertising);
                    let now: HashSet<(u32, Ipv6Addr)> = sources(&current).map(|(link, from)| (link.index, from)).collect();
                    swept.keep(|pair| now.contains(pair), Instant::now());
                    unsent.retain(|pair, _| now.contains(pair));
                    asked.keep(|index| routers(&current).any(|(link, _)| link.index == *index), Instant::now());
                    for (link, from) in routers(&current) {
                        if asked.first(link.index, Instant::now()) {
                            solicit_routers(&socket, &traffic, &budget, link, from).await;
                        }
                    }
                    for (link, from) in sources(&current) {
                        if swept.first((link.index, from), Instant::now()) {
                            sequence = sequence.wrapping_add(1);
                            if !ping(&socket, &traffic, &budget, link, from, echo_id, sequence).await {
                                unsent.insert((link.index, from), 0);
                            }
                        }
                    }
                }
                _ = again.tick() => {
                    for (link, from) in routers(&current) {
                        asked.mark(link.index, Instant::now());
                        solicit_routers(&socket, &traffic, &budget, link, from).await;
                    }
                    for (link, from) in sources(&current) {
                        swept.mark((link.index, from), Instant::now());
                        sequence = sequence.wrapping_add(1);
                        if !ping(&socket, &traffic, &budget, link, from, echo_id, sequence).await {
                            unsent.insert((link.index, from), 0);
                        }
                    }
                }
                _ = retry.tick(), if !unsent.is_empty() => {
                    for (link, from) in sources(&current) {
                        let Some(tries) = unsent.get_mut(&(link.index, from)) else { continue };
                        *tries += 1;
                        sequence = sequence.wrapping_add(1);
                        if ping(&socket, &traffic, &budget, link, from, echo_id, sequence).await || *tries >= UNSENT_TRIES {
                            unsent.remove(&(link.index, from));
                        }
                    }
                }
            }
        }
        // Hosts drop what is no longer announced at once, however the discovery stops: its links
        // and its table end with it, and either may be seen gone before `stop` is.
        for send in advertiser.stop() {
            if let Err(error) = socket
                .send(&send.packet, ALL_NODES, send.index, send.from)
                .await
            {
                debug!(%error, "discovery: the last router advertisement couldn't be sent");
            }
        }
    }

    /// Updates the announcements to the current state, joins the all-routers group where something
    /// is announced, and reports what is announced.
    fn replan(
        advertiser: &mut Advertiser,
        announcements: &[Announcement],
        links: &[Link],
        socket: &Icmp6Socket,
        joined: &mut HashSet<u32>,
        advertising: &watch::Sender<Arc<Vec<Advertising>>>,
    ) {
        advertiser.update(announcements, links, std::time::Instant::now());
        let wanted: HashSet<u32> = advertiser.indexes().collect();
        for index in joined.difference(&wanted).copied().collect::<Vec<_>>() {
            // An interface that is gone has nothing to leave.
            let _ = socket.leave(ALL_ROUTERS, index);
            joined.remove(&index);
        }
        for index in wanted.difference(&joined.clone()) {
            match socket.join(ALL_ROUTERS, *index) {
                Ok(()) => {
                    joined.insert(*index);
                }
                Err(error) => {
                    debug!(%error, index, "discovery: can't join the all-routers group: new hosts wait for the next periodic advertisement")
                }
            }
        }
        advertising.send_replace(Arc::new(advertiser.status()));
    }

    /// What the system's neighbor table says about the addresses whose MAC is wanted. Each was just
    /// seen, so even an entry the system only keeps around gives its MAC.
    #[cfg(target_vendor = "apple")]
    async fn from_the_kernel(
        links: &[Link],
        wanted: Vec<(Ipv6Addr, crate::model::Interface)>,
    ) -> Vec<crate::model::Event> {
        use crate::model::{Event, Listing, Origin, Reporter, Sighting};
        let Ok(table) = crate::sys::neighbors(true).await else {
            return Vec::new();
        };
        wanted
            .into_iter()
            .filter_map(|(ip, on)| {
                let link = links.iter().find(|link| link.interface == on)?;
                let entry = table.iter().find(|entry| {
                    entry.on == on.name() && entry.ip == IpAddr::V6(ip) && entry.mac != link.mac
                })?;
                let origin = Origin::Reported {
                    by: Reporter::kernel(),
                    from: Listing::Neighbors,
                    on: Some(on),
                };
                Some(Event::Seen(Sighting::now(entry.mac, entry.ip, origin)))
            })
            .collect()
    }

    /// A system whose socket always solicits never asks its kernel.
    #[cfg(not(target_vendor = "apple"))]
    async fn from_the_kernel(
        _: &[Link],
        _: Vec<(Ipv6Addr, crate::model::Interface)>,
    ) -> Vec<crate::model::Event> {
        Vec::new()
    }

    /// The protocol of an ICMPv6 message: a ping reply, or neighbor discovery.
    fn of(data: &[u8]) -> Protocol {
        match data.first() {
            Some(128 | 129) => Protocol::Ping,
            _ => Protocol::Ndp,
        }
    }

    /// Each link with the address its ping is sent from: one ping per link, however many addresses
    /// it has, since every host answers each.
    fn sources(links: &[Link]) -> impl Iterator<Item = (&Link, Ipv6Addr)> {
        links
            .iter()
            .filter_map(|link| Some((link, super::ping_source(link)?)))
    }

    /// Each link with its own link-local address, which its routers are solicited from. None
    /// without one, such as while the system is still checking it; it is solicited once the address
    /// is ready.
    fn routers(links: &[Link]) -> impl Iterator<Item = (&Link, Ipv6Addr)> {
        links.iter().filter_map(|link| {
            let from = link.addresses.iter().find_map(|(ip, _)| match ip {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(*v6),
                _ => None,
            })?;
            Some((link, from))
        })
    }

    /// Solicits a link's routers for their advertisements, which give the link's prefixes: routers
    /// send them every few minutes, and at once when solicited. Without a raw socket nothing is
    /// solicited, and they are heard when they come.
    async fn solicit_routers(
        socket: &Icmp6Socket,
        traffic: &Traffic,
        budget: &Budget,
        link: &Link,
        from: Ipv6Addr,
    ) {
        if !socket.can_solicit() {
            return;
        }
        budget.take(link.index).await;
        traffic.sent(Some(&link.interface), Protocol::Ndp);
        if let Err(error) = socket
            .send(
                &router_solicitation(link.mac),
                ALL_ROUTERS,
                link.index,
                from,
            )
            .await
        {
            debug!(%error, on = %link.interface, "discovery: the router solicitation couldn't be sent");
        }
    }

    /// How many times a ping the system refused is retried, a second apart: past the time a system
    /// takes to check an address, it is refused for some other reason.
    const UNSENT_TRIES: u32 = 10;

    /// Sends a ping to all hosts, and returns whether the system accepted it.
    async fn ping(
        socket: &Icmp6Socket,
        traffic: &Traffic,
        budget: &Budget,
        link: &Link,
        from: Ipv6Addr,
        id: u16,
        sequence: u16,
    ) -> bool {
        budget.take(link.index).await;
        traffic.sent(Some(&link.interface), Protocol::Ping);
        match socket
            .send(&echo_request(id, sequence), ALL_NODES, link.index, from)
            .await
        {
            Ok(()) => true,
            Err(error) => {
                debug!(%error, on = %link.interface, %from, "discovery: the ping to all hosts couldn't be sent");
                false
            }
        }
    }

    /// Asks what the table wants to know: whether a host still has an address (asking that host),
    /// or which MAC has an address (asking the address's solicited-node group).
    async fn ask(
        socket: &Icmp6Socket,
        links: &[Link],
        traffic: &Traffic,
        budget: &Budget,
        request: Request,
    ) {
        let (target, to_group, on) = match request {
            Request::Probe {
                ip: IpAddr::V6(ip),
                on,
                ..
            } => (ip, false, on),
            Request::Resolve {
                ip: IpAddr::V6(ip),
                on,
            } => (ip, true, vec![on]),
            Request::Probe { .. } | Request::Resolve { .. } => return,
        };
        for link in links.iter().filter(|l| on.contains(&l.interface)) {
            let Some(from) = source_for(link, target) else {
                continue;
            };
            let to = if to_group {
                solicited_node(target)
            } else {
                target
            };
            budget.take(link.index).await;
            traffic.sent(Some(&link.interface), Protocol::Ndp);
            if let Err(error) = socket
                .send(&solicitation(target, link.mac), to, link.index, from)
                .await
            {
                debug!(%error, on = %link.interface, %target, "discovery: the solicitation couldn't be sent");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Mac;
    use crate::model::Interface;
    use crate::wire::icmp6::{echo_request, solicitation};

    const ID: u16 = 0x1234;

    fn link() -> Link {
        Link {
            index: 2,
            temporary: Vec::new(),
            interface: Interface::new("eth0"),
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            addresses: vec![
                ("fe80::1".parse().unwrap(), 64),
                ("2001:db8:1::1".parse().unwrap(), 64),
                ("192.168.1.5".parse().unwrap(), 24),
            ],
        }
    }

    fn v6(text: &str) -> Ipv6Addr {
        text.parse().unwrap()
    }

    fn peer() -> Mac {
        Mac::new([2, 0, 0, 0, 0, 9])
    }

    fn told(data: &[u8], from: &str, hop_limit: u8) -> Option<String> {
        interpret(data, v6(from), hop_limit, &link(), ID).map(|event| match event {
            Event::Seen(s) => format!("seen {} at {} {}", s.ip, s.mac, s.origin),
            Event::Hint(h) => format!("hint {} {}:{} on {}", h.ip, h.protocol, h.way, h.on),
            other => format!("{other:?}"),
        })
    }

    fn advertisement(target: &str, flags: u8, mac: Option<Mac>) -> Vec<u8> {
        let mut packet = vec![136, 0, 0, 0, flags, 0, 0, 0];
        packet.extend_from_slice(&v6(target).octets());
        if let Some(mac) = mac {
            packet.extend_from_slice(&[2, 1]);
            packet.extend_from_slice(&mac.bytes());
        }
        packet
    }

    fn reply(id: u16) -> Vec<u8> {
        let mut packet = echo_request(id, 1);
        packet[0] = 129;
        packet
    }

    #[test]
    fn an_advertisement_is_a_host_at_its_mac() {
        assert_eq!(
            told(
                &advertisement("2001:db8:1::9", 0x40, Some(peer())),
                "2001:db8:1::9",
                255
            )
            .as_deref(),
            Some("seen 2001:db8:1::9 at 02:00:00:00:00:09 ndp:answered on eth0")
        );
        assert_eq!(
            told(
                &advertisement("2001:db8:1::9", 0x20, Some(peer())),
                "fe80::9",
                255
            )
            .as_deref(),
            Some("seen 2001:db8:1::9 at 02:00:00:00:00:09 ndp:announced on eth0")
        );
        assert_eq!(
            told(
                &advertisement("2001:db8:1::9", 0x40, None),
                "2001:db8:1::9",
                255
            )
            .as_deref(),
            Some("hint 2001:db8:1::9 ndp:answered on eth0")
        );
    }

    #[test]
    fn the_flags_of_dhcpv6_are_taken_of_a_router_that_is_one() {
        use crate::wire::icmp6::Flags;
        use crate::wire::icmp6::tests::{prefix_option, router_advertisement};
        let network = prefix_option("2001:db8:1::", 64, 0xc0, 86400, 14400);
        let flags =
            |packet: &[u8], from: &str, hop_limit| router_flags(packet, v6(from), hop_limit);
        // A DHCPv6 default router, and one that only announces a prefix.
        assert_eq!(
            flags(&router_advertisement(0xc0, 1800, &[]), "fe80::1", 255),
            Some(Flags {
                managed: true,
                other: true
            })
        );
        assert_eq!(
            flags(&router_advertisement(0x40, 0, &network), "fe80::1", 255),
            Some(Flags {
                managed: false,
                other: true
            })
        );
        // Another ipv6ddns's, which is neither; one that passed a router; one not from the link.
        assert_eq!(
            flags(&router_advertisement(0, 0, &[]), "fe80::1", 255),
            None
        );
        assert_eq!(
            flags(&router_advertisement(0xc0, 1800, &[]), "fe80::1", 64),
            None
        );
        assert_eq!(
            flags(&router_advertisement(0xc0, 1800, &[]), "2001:db8::1", 255),
            None
        );
    }

    #[test]
    fn a_router_advertisement_tells_the_networks_of_the_link_from_the_link_alone() {
        use crate::wire::icmp6::tests::{prefix_option, router_advertisement};
        let mut options = vec![1, 1];
        options.extend_from_slice(&peer().bytes());
        options.extend(prefix_option("2001:db8:1::", 64, 0xc0, 86400, 14400));
        let packet = router_advertisement(0, 1800, &options);
        let Some(Event::Advertised(said)) = interpret(&packet, v6("fe80::9"), 255, &link(), ID)
        else {
            panic!("not taken");
        };
        assert_eq!(said.on, Interface::new("eth0"));
        assert_eq!(said.from, v6("fe80::9"));
        assert_eq!(said.mac, Some(peer()));
        assert!(said.router && !said.managed);
        assert_eq!(said.prefixes.len(), 1);
        assert_eq!(said.prefixes[0].network.to_string(), "2001:db8:1::/64");
        // One that passed a router, or from an address that isn't link-local.
        assert!(interpret(&packet, v6("fe80::9"), 64, &link(), ID).is_none());
        assert!(interpret(&packet, v6("2001:db8:1::9"), 255, &link(), ID).is_none());
    }

    #[test]
    fn an_ipv4_address_written_as_ipv6_is_nobodys() {
        for mac in [Some(peer()), None] {
            let packet = advertisement("::ffff:192.168.1.50", 0x20, mac);
            assert_eq!(told(&packet, "fe80::9", 255), None);
        }
        let packet = solicitation(v6("2001:db8:1::1"), peer());
        assert_eq!(told(&packet, "::ffff:192.168.1.50", 255), None);
    }

    #[test]
    fn a_solicitation_shows_its_sender() {
        let packet = solicitation(v6("2001:db8:1::1"), peer());
        assert_eq!(
            told(&packet, "fe80::9", 255).as_deref(),
            Some("seen fe80::9 at 02:00:00:00:00:09 ndp:heard on eth0")
        );
        assert_eq!(
            told(&packet, "::", 255),
            None,
            "a host that checks whether the address is free doesn't have it yet"
        );
        assert_eq!(
            told(&packet[..24], "fe80::9", 255).as_deref(),
            Some("hint fe80::9 ndp:heard on eth0")
        );
    }

    #[test]
    fn what_passed_a_router_is_nobodys() {
        assert_eq!(
            told(
                &advertisement("2001:db8:1::9", 0x40, Some(peer())),
                "2001:db8:1::9",
                254
            ),
            None
        );
        assert_eq!(
            told(&solicitation(v6("2001:db8:1::1"), peer()), "fe80::9", 64),
            None
        );
    }

    #[test]
    fn a_reply_to_the_ping_is_a_hint_of_a_neighbor() {
        assert_eq!(
            told(&reply(ID), "2001:db8:1::9", 64).as_deref(),
            Some("hint 2001:db8:1::9 ping:answered on eth0")
        );
        assert_eq!(
            told(&reply(ID), "fe80::9", 64).as_deref(),
            Some("hint fe80::9 ping:answered on eth0")
        );
        assert_eq!(
            told(&reply(ID + 1), "2001:db8:1::9", 64),
            None,
            "to another program's ping"
        );
        assert_eq!(
            told(&reply(ID), "2606:4700::1111", 64),
            None,
            "from outside the link's networks"
        );
    }

    #[test]
    fn a_link_is_pinged_once_whatever_its_addresses() {
        let mut many = link();
        for extra in ["2001:db8:1::abcd", "2001:db8:1::1234", "fd00::1"] {
            many.addresses.push((extra.parse().unwrap(), 64));
        }
        assert_eq!(ping_source(&many), Some(v6("2001:db8:1::1")));
        // A unique local address listed first, and a privacy address lower than the global one: the
        // global, lowest, is still the source.
        let ula_first = Link {
            addresses: vec![
                ("fe80::1".parse().unwrap(), 64),
                ("fd00::1".parse().unwrap(), 64),
                ("2001:db8:1::9".parse().unwrap(), 64),
            ],
            ..link()
        };
        assert_eq!(ping_source(&ula_first), Some(v6("2001:db8:1::9")));
        let only_ula = Link {
            addresses: vec![
                ("fe80::1".parse().unwrap(), 64),
                ("fd00::1".parse().unwrap(), 64),
            ],
            ..link()
        };
        assert_eq!(ping_source(&only_ula), Some(v6("fd00::1")));
        let alone = Link {
            addresses: vec![
                ("192.168.1.5".parse().unwrap(), 24),
                ("fe80::1".parse().unwrap(), 64),
            ],
            ..link()
        };
        assert_eq!(ping_source(&alone), Some(v6("fe80::1")));
        let none = Link {
            addresses: vec![("192.168.1.5".parse().unwrap(), 24)],
            ..link()
        };
        assert_eq!(ping_source(&none), None);
    }

    #[test]
    fn a_question_is_asked_from_the_network_of_its_target() {
        assert_eq!(
            source_for(&link(), v6("2001:db8:1::9")),
            Some(v6("2001:db8:1::1"))
        );
        assert_eq!(source_for(&link(), v6("fe80::9")), Some(v6("fe80::1")));
        assert_eq!(
            source_for(&link(), v6("2001:db8:2::9")),
            Some(v6("fe80::1")),
            "of no network of the link: from the link-local"
        );
        let only_v4 = Link {
            addresses: vec![("192.168.1.5".parse().unwrap(), 24)],
            ..link()
        };
        assert_eq!(source_for(&only_v4, v6("fe80::9")), None);
    }
}
