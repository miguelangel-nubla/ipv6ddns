//! What hosts say about themselves to others, which the discovery only overhears: their names and
//! addresses to a DHCP server, and what a device announces over LLDP.

use std::net::IpAddr;

use crate::Mac;
use crate::links::Link;
use crate::model::{Claim, Event, Hint, NameOrigin, Protocol, Way, Whose};
use crate::wire::{dhcp, lldp};

fn valid(mac: Mac, link: &Link) -> bool {
    !mac.is_multicast() && !mac.is_zero() && mac != link.mac
}

/// A DHCP server answer heard, for the guard: from the frame's MAC, which for a relayed answer is
/// the relay's.
fn server_heard(server: dhcp::Server, frame_from: Mac, link: &Link) -> Vec<Event> {
    if !valid(frame_from, link) {
        return Vec::new();
    }
    vec![Event::DhcpServer(crate::guard::ServerHeard {
        on: link.interface.clone(),
        mac: frame_from,
        from: server.from,
        said: server.said,
    })]
}

/// What a host's IPv4 message to a DHCP server tells, from a frame sent by `frame_from`.
///
/// Any host can write another's MAC in the message, but only its own in the frame: a message naming
/// a MAC other than the frame's is a lie, or was forwarded by a bridge that rewrote it, and is
/// ignored. The address is the host's claim: the table takes it as a hint, which counts once that
/// MAC is seen with it.
pub fn dhcp4(packet: &[u8], frame_from: Mac, link: &Link) -> Vec<Event> {
    if let Some(server) = dhcp::server4(packet) {
        return server_heard(server, frame_from, link);
    }
    let Some(client) = dhcp::client4(packet) else {
        return Vec::new();
    };
    if client.mac != frame_from || !valid(client.mac, link) {
        return Vec::new();
    }
    let on = link.interface.clone();
    let mut events = Vec::new();
    if let Some(ip) = client
        .address
        .map(IpAddr::V4)
        .filter(|ip| link.on_link(*ip))
    {
        events.push(Event::Hint(Hint {
            on: on.clone(),
            ip,
            protocol: Protocol::Dhcp,
            way: Way::Announced,
            mac: Some(client.mac),
        }));
    }
    if let Some(name) = client.name {
        events.push(Event::Name(Claim {
            name,
            origin: NameOrigin::Protocol {
                protocol: Protocol::Dhcp,
                on: Some(on),
                reverse: false,
            },
            whose: Whose::Mac(client.mac),
            lifetime: None,
        }));
    }
    events
}

/// What a host's IPv6 message to the DHCP servers tells: its name, which belongs to the address it
/// sent from when the frame's MAC has that address.
pub fn dhcp6(packet: &[u8], frame_from: Mac, link: &Link) -> Vec<Event> {
    if let Some(server) = dhcp::server6(packet) {
        return server_heard(server, frame_from, link);
    }
    let Some(client) = dhcp::client6(packet) else {
        return Vec::new();
    };
    if !valid(frame_from, link) {
        return Vec::new();
    }
    let on = link.interface.clone();
    let from = IpAddr::V6(client.from);
    vec![
        Event::Hint(Hint {
            on: on.clone(),
            ip: from,
            protocol: Protocol::Dhcp,
            way: Way::Heard,
            mac: Some(frame_from),
        }),
        Event::Name(Claim {
            name: client.name,
            origin: NameOrigin::Protocol {
                protocol: Protocol::Dhcp,
                on: Some(on.clone()),
                reverse: false,
            },
            whose: Whose::Sender {
                on,
                from,
                about: from,
                via: Some(frame_from),
            },
            lifetime: None,
        }),
    ]
}

/// What an LLDP frame tells: the name of the device at the frame's MAC, and the management
/// addresses it gives, each a hint for that MAC.
///
/// The name also goes to the chassis MAC, when the frame gives one, since a switch whose ports each
/// have their own MAC sends from a port's. That MAC is only the frame's claim, so it is named only
/// when it has the same maker as the frame's MAC, as a chassis's ports do: a host can't name any
/// other host on the link by writing its MAC there.
pub fn lldp(frame: &[u8], frame_from: Mac, link: &Link) -> Vec<Event> {
    let Some(neighbor) = lldp::parse(frame) else {
        return Vec::new();
    };
    if !valid(frame_from, link) {
        return Vec::new();
    }
    let on = link.interface.clone();
    let mut events: Vec<Event> = neighbor
        .addresses
        .into_iter()
        .filter(|ip| link.on_link(*ip))
        .map(|ip| {
            Event::Hint(Hint {
                on: on.clone(),
                ip,
                protocol: Protocol::Lldp,
                way: Way::Announced,
                mac: Some(frame_from),
            })
        })
        .collect();
    if let Some(name) = neighbor.name {
        let chassis = neighbor.chassis.filter(|chassis| {
            *chassis != frame_from
                && valid(*chassis, link)
                && chassis.bytes()[..3] == frame_from.bytes()[..3]
        });
        for mac in std::iter::once(frame_from).chain(chassis) {
            events.push(Event::Name(Claim {
                name: name.clone(),
                origin: NameOrigin::Protocol {
                    protocol: Protocol::Lldp,
                    on: Some(on.clone()),
                    reverse: false,
                },
                whose: Whose::Mac(mac),
                lifetime: None,
            }));
        }
    }
    events
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) use worker::{Ask, Sockets, run};

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod worker {
    use std::collections::HashSet;
    use std::io;
    use std::net::{IpAddr, Ipv6Addr, SocketAddr};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::watch;
    use tokio::time::sleep;
    use tokio_util::sync::CancellationToken;
    use tracing::{debug, warn};

    use crate::links::Link;
    use crate::model::Protocol;
    use crate::run::Reports;
    use crate::sys::{Frame, LinkUdp, PacketSocket};
    use crate::wire::{dhcp, lldp};

    const ETHERTYPE_IPV4: u16 = 0x0800;
    const ETHERTYPE_IPV6: u16 = 0x86dd;
    /// The all-DHCP-servers-and-relays group of a link.
    const DHCP_SERVERS: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

    /// What reads one protocol's frames.
    type Reader = fn(&[u8], crate::Mac, &Link) -> Vec<crate::Event>;

    /// When the DHCP servers are queried after the start, or after a new interface appears: three
    /// times within the guard's learning period, since a question or its answer can be lost, or the
    /// interface may have no address yet.
    const ASK_SOON: [Duration; 3] = [
        Duration::from_secs(5),
        Duration::from_secs(2 * 60),
        Duration::from_secs(8 * 60),
    ];
    /// How often the DHCP servers are queried afterwards: a server that appeared since answers.
    const ASK_EVERY: Duration = Duration::from_secs(60 * 60);

    /// Which DHCP servers are asked to answer, so the guard hears each of them.
    #[derive(Clone, Copy, Debug, Default)]
    pub(crate) struct Ask {
        pub(crate) v4: bool,
        pub(crate) v6: bool,
    }

    /// The sockets the discovery only listens on.
    pub(crate) struct Sockets {
        dhcp4: PacketSocket,
        dhcp6: PacketSocket,
        lldp: PacketSocket,
        /// Joined to the DHCP server group on each interface, and never read: an interface accepts
        /// a group's frames only while something on the machine is in it.
        servers: Option<LinkUdp>,
    }

    impl Sockets {
        pub(crate) fn open() -> io::Result<Self> {
            let any = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);
            Ok(Self {
                dhcp4: PacketSocket::open_filtered(ETHERTYPE_IPV4, &dhcp::FILTER_V4)?,
                dhcp6: PacketSocket::open_filtered(ETHERTYPE_IPV6, &dhcp::FILTER_V6)?,
                lldp: PacketSocket::open(lldp::ETHERTYPE)?,
                servers: LinkUdp::open(any, false).ok(),
            })
        }

        /// Listens on the interfaces in `links`, and joins the groups on those not yet joined.
        fn follow(&self, links: &[Link], joined: &mut HashSet<u32>) {
            for socket in [&self.dhcp4, &self.dhcp6, &self.lldp] {
                for (on, error) in socket.follow(links) {
                    debug!(%error, %on, "discovery: can't listen to DHCP and LLDP on {on}");
                }
            }
            joined.retain(|index| links.iter().any(|link| link.index == *index));
            for link in links {
                if joined.contains(&link.index) {
                    continue;
                }
                let mut all = lldp::GROUPS
                    .iter()
                    .try_for_each(|group| self.lldp.join(*group, link.index));
                if let Some(servers) = &self.servers {
                    all = all.and(servers.join(IpAddr::V6(DHCP_SERVERS), link.index));
                }
                match all {
                    Ok(()) => {
                        joined.insert(link.index);
                    }
                    Err(error) => {
                        debug!(%error, on = %link.interface, "discovery: can't join the LLDP and DHCP groups");
                    }
                }
            }
        }
    }

    /// Asks each link's DHCP servers to answer, as `ask` says.
    async fn ask_servers(
        sockets: &Sockets,
        links: &[Link],
        ask: Ask,
        traffic: &crate::traffic::Traffic,
    ) {
        // A new transaction ID each time, like a host.
        let xid = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.subsec_nanos());
        for link in links {
            let has = |v4: bool| link.addresses.iter().any(|(ip, _)| ip.is_ipv4() == v4);
            if ask.v4 && has(true) {
                let discover = dhcp::discover4(link.mac, xid);
                match sockets
                    .dhcp4
                    .send(&discover, link.index, crate::Mac::new([0xff; 6]))
                    .await
                {
                    Ok(()) => traffic.sent(Some(&link.interface), Protocol::Dhcp),
                    Err(error) => {
                        debug!(%error, on = %link.interface, "discovery: can't query the DHCP servers")
                    }
                }
            }
            let link_local = link.addresses.iter().find_map(|(ip, _)| match ip {
                IpAddr::V6(v6) if v6.is_unicast_link_local() => Some(*v6),
                _ => None,
            });
            if ask.v6
                && let Some(from) = link_local
            {
                let [_, a, b, c] = xid.to_be_bytes();
                let request = dhcp::information_request6(from, link.mac, [a, b, c]);
                match sockets
                    .dhcp6
                    .send(&request, link.index, dhcp::SERVERS_V6_MAC)
                    .await
                {
                    Ok(()) => traffic.sent(Some(&link.interface), Protocol::Dhcp),
                    Err(error) => {
                        debug!(%error, on = %link.interface, "discovery: can't query the DHCPv6 servers")
                    }
                }
            }
        }
    }

    /// Listens for DHCP and LLDP on the interfaces in `links`, and queries the DHCP servers as
    /// `ask` says, until `stop`.
    pub(crate) async fn run(
        sockets: Sockets,
        mut links: watch::Receiver<Arc<Vec<Link>>>,
        reports: Reports,
        traffic: crate::traffic::Traffic,
        ask: Ask,
        stop: CancellationToken,
    ) {
        // The interfaces being listened on.
        let mut joined: HashSet<u32> = HashSet::new();
        sockets.follow(&links.borrow(), &mut joined);
        let asking = ask.v4 || ask.v6;
        // When to query, from the start and from each interface that appeared since.
        let start = tokio::time::Instant::now();
        let mut asks: Vec<tokio::time::Instant> =
            ASK_SOON.iter().map(|after| start + *after).collect();
        let mut next_ask = asks.remove(0);
        let mut known: HashSet<u32> = links.borrow().iter().map(|link| link.index).collect();
        loop {
            let current = Arc::clone(&links.borrow());
            let heard: io::Result<(Frame, Reader, Protocol)> = tokio::select! {
                () = stop.cancelled() => return,
                () = tokio::time::sleep_until(next_ask), if asking => {
                    ask_servers(&sockets, &current, ask, &traffic).await;
                    asks.sort();
                    next_ask = if asks.is_empty() { next_ask + ASK_EVERY } else { asks.remove(0) };
                    continue;
                }
                frame = sockets.dhcp4.receive() => frame.map(|f| (f, super::dhcp4 as _, Protocol::Dhcp)),
                frame = sockets.dhcp6.receive() => frame.map(|f| (f, super::dhcp6 as _, Protocol::Dhcp)),
                frame = sockets.lldp.receive() => frame.map(|f| (f, super::lldp as _, Protocol::Lldp)),
                changed = links.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    let current = Arc::clone(&links.borrow_and_update());
                    sockets.follow(&current, &mut joined);
                    // A new interface is queried soon, as at the start: its servers are learned.
                    if current.iter().any(|link| known.insert(link.index)) {
                        let now = tokio::time::Instant::now();
                        asks.push(next_ask);
                        asks.extend(ASK_SOON.iter().map(|after| now + *after));
                        asks.sort();
                        asks.dedup();
                        next_ask = asks.remove(0);
                    }
                    continue;
                }
            };
            match heard {
                Ok((frame, read, protocol)) => {
                    let Some(link) = current.iter().find(|l| l.index == frame.index) else {
                        continue;
                    };
                    traffic.received(Some(&link.interface), protocol);
                    for event in read(&frame.data, frame.from, link) {
                        reports.tell(event).await;
                    }
                }
                Err(error) => {
                    warn!(%error, "discovery: reading DHCP or LLDP failed: retrying in a second");
                    sleep(Duration::from_secs(1)).await;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Interface;
    use crate::wire::dhcp::testing::{message4, message6};
    use crate::wire::lldp::testing::frame;

    fn mac(last: u8) -> Mac {
        Mac::new([2, 0, 0, 0, 0, last])
    }

    fn link() -> Link {
        Link {
            index: 2,
            temporary: Vec::new(),
            interface: Interface::new("eth0"),
            mac: mac(1),
            addresses: vec![("192.168.1.5".parse().unwrap(), 24)],
        }
    }

    fn told(events: Vec<Event>) -> Vec<String> {
        events
            .into_iter()
            .map(|event| match event {
                Event::Hint(h) => format!("hint {} {}:{} at {:?}", h.ip, h.protocol, h.way, h.mac),
                Event::Name(Claim { name, whose, .. }) => match whose {
                    Whose::Mac(mac) => format!("{name} is {mac}"),
                    Whose::Sender { from, via, .. } => format!("{name} is {from} via {via:?}"),
                    Whose::Address(ip) => format!("{name} is {ip}"),
                },
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[test]
    fn a_dhcp_request_names_its_mac_and_hints_its_address() {
        let packet = message4(
            3,
            mac(9),
            [0; 4],
            &[(12, b"laptop"), (50, &[192, 168, 1, 9])],
        );
        assert_eq!(
            told(dhcp4(&packet, mac(9), &link())),
            [
                "hint 192.168.1.9 dhcp:announced at Some(02:00:00:00:00:09)",
                "laptop is 02:00:00:00:00:09"
            ]
        );
        assert!(
            dhcp4(&packet, mac(8), &link()).is_empty(),
            "sent by another than it says"
        );
        let elsewhere = message4(3, mac(9), [0; 4], &[(12, b"laptop"), (50, &[10, 0, 0, 9])]);
        assert_eq!(
            told(dhcp4(&elsewhere, mac(9), &link())),
            ["laptop is 02:00:00:00:00:09"],
            "an address of no network of the link is no hint"
        );
    }

    #[test]
    fn a_dhcpv6_message_names_the_address_it_came_from() {
        let packet = message6(1, "fe80::9".parse().unwrap(), "laptop");
        assert_eq!(
            told(dhcp6(&packet, mac(9), &link())),
            [
                "hint fe80::9 dhcp:heard at Some(02:00:00:00:00:09)",
                "laptop is fe80::9 via Some(02:00:00:00:00:09)"
            ]
        );
    }

    #[test]
    fn an_lldp_frame_names_the_device_that_sent_it() {
        let bytes = frame(
            "switch-1",
            120,
            &[(1, &[192, 168, 1, 7]), (1, &[10, 0, 0, 7])],
        );
        assert_eq!(
            told(lldp(&bytes, mac(7), &link())),
            [
                "hint 192.168.1.7 lldp:announced at Some(02:00:00:00:00:07)",
                "switch-1 is 02:00:00:00:00:07"
            ]
        );
        assert!(
            lldp(&bytes, mac(1), &link()).is_empty(),
            "this machine's own"
        );
    }

    #[test]
    fn an_lldp_frame_from_a_port_names_its_chassis_too_of_the_same_maker() {
        // The frame's chassis is 02:00:00:00:00:07; one of its ports sends from another MAC.
        let bytes = frame("switch-1", 120, &[]);
        assert_eq!(
            told(lldp(&bytes, mac(20), &link())),
            [
                "switch-1 is 02:00:00:00:00:14",
                "switch-1 is 02:00:00:00:00:07"
            ]
        );
        let other_maker = Mac::new([4, 0, 0, 0, 0, 20]);
        assert_eq!(
            told(lldp(&bytes, other_maker, &link())),
            ["switch-1 is 04:00:00:00:00:14"],
            "a MAC of another maker is the frame's word alone"
        );
        let mut this_machine = bytes.clone();
        this_machine[8] = 1;
        assert_eq!(
            told(lldp(&this_machine, mac(20), &link())),
            ["switch-1 is 02:00:00:00:00:14"],
            "this machine's own MAC is never named"
        );
    }
}
