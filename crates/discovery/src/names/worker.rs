//! The name protocols' sockets, and the task that asks and listens on them.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::{Semaphore, mpsc, watch};
use tokio::task::{AbortHandle, JoinSet};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use super::ask::{Asked, Send, Socket};
use super::upnp::{self, Upnp};
use super::{Plan, fetch, mdns};
use crate::links::{Link, Swept};
use crate::model::{Claim, Event, NameOrigin, Protocol, Whose};
use crate::run::{Hosts, Reports};
use crate::sys::LinkUdp;
use crate::traffic::Traffic;

/// The name protocols' settings.
#[derive(Clone, Debug)]
pub(crate) struct Settings {
    pub rediscover: Duration,
    /// How long a name stays after it was last said.
    pub lifetime: Duration,
    /// Whether IPv4 addresses are asked about, and asked over.
    pub ipv4: bool,
    /// The DNS servers asked for an address's name.
    pub servers: Vec<SocketAddr>,
}

/// How many devices are remembered as having had their document fetched.
const FETCHED_MOST: usize = 1024;
/// The most browsed service types remembered at once, across all interfaces: past that, no more are
/// browsed until a round ends.
const TYPES_BROWSED_MOST: usize = 256;

/// How often the hosts are checked for one to ask, when nothing is due sooner.
const LOOK: Duration = Duration::from_secs(1);

/// A datagram received on a socket.
struct Heard {
    socket: Socket,
    data: Vec<u8>,
    from: SocketAddr,
    index: Option<u32>,
}

/// The sockets questions are asked from, one per family: none for a family the system lacks or that
/// is excluded.
struct Sockets {
    mdns: [Option<Arc<LinkUdp>>; 2],
    llmnr: [Option<Arc<LinkUdp>>; 2],
    netbios: Option<Arc<LinkUdp>>,
    dns: [Option<Arc<UdpSocket>>; 2],
    /// Where messages to the mDNS group over IPv4 are heard, on every interface.
    group_v4: Option<Arc<LinkUdp>>,
    /// Where UPnP and WS-Discovery devices are searched from, over IPv6.
    ssdp: Option<Arc<LinkUdp>>,
    wsd: Option<Arc<LinkUdp>>,
}

fn any(v6: bool) -> SocketAddr {
    if v6 {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    }
}

/// Opens a socket to ask from, kept on the link by its hop limit.
fn asker(v6: bool, hops: u32, what: &str) -> Option<Arc<LinkUdp>> {
    let open = || {
        let socket = LinkUdp::open(any(v6), false)?;
        socket.hops(hops)?;
        Ok::<_, io::Error>(socket)
    };
    match open() {
        Ok(socket) => Some(Arc::new(socket)),
        Err(error) => {
            debug!(%error, "discovery: no socket for {what}: names won't be queried over it");
            None
        }
    }
}

/// Reads a socket for as long as the worker lives.
async fn pump(socket: Arc<LinkUdp>, kind: Socket, heard: mpsc::Sender<Heard>) {
    let mut wait = Duration::from_millis(5);
    loop {
        match socket.receive().await {
            Ok(datagram) => {
                wait = Duration::from_millis(5);
                let heard = heard.send(Heard {
                    socket: kind,
                    data: datagram.data,
                    from: datagram.from,
                    index: Some(datagram.index),
                });
                if heard.await.is_err() {
                    return;
                }
            }
            Err(error) => {
                debug!(%error, ?kind, "discovery: reading a name-query socket failed");
                sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(1));
            }
        }
    }
}

async fn pump_dns(socket: Arc<UdpSocket>, heard: mpsc::Sender<Heard>) {
    let mut buffer = vec![0u8; 4096];
    loop {
        match socket.recv_from(&mut buffer).await {
            Ok((length, from)) => {
                let heard = heard.send(Heard {
                    socket: Socket::Dns,
                    data: buffer[..length].to_vec(),
                    from,
                    index: None,
                });
                if heard.await.is_err() {
                    return;
                }
            }
            // Like a missing server, which the system reports at the next read.
            Err(_) => sleep(Duration::from_millis(100)).await,
        }
    }
}

/// Asks the hosts for their names and listens to those they announce, until `stop`.
pub(crate) async fn run(
    settings: Settings,
    mut links: watch::Receiver<Arc<Vec<Link>>>,
    hosts: Hosts,
    reports: Reports,
    traffic: Traffic,
    stop: CancellationToken,
) {
    let (heard_tx, mut heard) = mpsc::channel::<Heard>(256);
    let mut readers = JoinSet::new();
    let families: &[bool] = if settings.ipv4 {
        &[false, true]
    } else {
        &[true]
    };
    let mut sockets = Sockets {
        mdns: [None, None],
        llmnr: [None, None],
        netbios: None,
        dns: [None, None],
        group_v4: None,
        ssdp: asker(true, 1, "SSDP"),
        wsd: asker(true, 1, "WS-Discovery"),
    };
    for &v6 in families {
        let at = usize::from(v6);
        // 255 shows that the question passed no router: mDNS answers nothing else.
        sockets.mdns[at] = asker(v6, 255, "mDNS");
        sockets.llmnr[at] = asker(v6, 1, "LLMNR");
    }
    // A server is queried over its own address's family, whatever the discovery finds.
    for v6 in [false, true] {
        if settings.servers.iter().any(|server| server.is_ipv6() == v6) {
            sockets.dns[usize::from(v6)] = UdpSocket::bind(any(v6)).await.ok().map(Arc::new);
        }
    }
    if settings.ipv4 {
        sockets.netbios = asker(false, 64, "NetBIOS");
        let group = SocketAddr::new(IpAddr::V4(mdns::GROUP_V4), mdns::PORT);
        match LinkUdp::open(group, true) {
            Ok(socket) => sockets.group_v4 = Some(Arc::new(socket)),
            Err(error) => {
                warn!(%error, "discovery: can't open the mDNS port over IPv4: names announced there won't be heard");
            }
        }
    }
    for (kind, list) in [
        (Socket::Mdns, &sockets.mdns),
        (Socket::Llmnr, &sockets.llmnr),
    ] {
        for socket in list.iter().flatten() {
            readers.spawn(pump(Arc::clone(socket), kind, heard_tx.clone()));
        }
    }
    for (kind, socket) in [
        (Socket::Netbios, &sockets.netbios),
        (Socket::MdnsGroup, &sockets.group_v4),
        (Socket::Ssdp, &sockets.ssdp),
        (Socket::Wsd, &sockets.wsd),
    ] {
        if let Some(socket) = socket {
            readers.spawn(pump(Arc::clone(socket), kind, heard_tx.clone()));
        }
    }
    for socket in sockets.dns.iter().flatten() {
        readers.spawn(pump_dns(Arc::clone(socket), heard_tx.clone()));
    }

    let mut asked = Asked::new(settings.servers.clone());
    let mut upnp = Upnp::default();
    let fetching = Arc::new(Semaphore::new(fetch::AT_ONCE));
    // When each device's document was last fetched.
    let mut fetched: HashMap<(Protocol, u32, Ipv6Addr), Instant> = HashMap::new();
    // The documents that gave a name, to fetch again.
    let (told_tx, mut told) = mpsc::channel::<upnp::Fetch>(64);
    let mut plan = Plan::new(
        settings.rediscover,
        settings.lifetime,
        !settings.servers.is_empty(),
        settings.ipv4,
        Instant::now(),
    );
    // Where the mDNS group is heard over IPv6: one socket per interface, since the group address is
    // link-scoped.
    let mut groups_v6: HashMap<u32, AbortHandle> = HashMap::new();
    let mut joined_v4: HashSet<u32> = HashSet::new();
    // The interfaces whose service hosts were queried, per family, since they came up, or shortly
    // before.
    let mut browsed: Swept<(u32, bool)> = Swept::default();
    // The service types browsed on each interface, per family, and when: each once a round, however
    // many hosts report it.
    let mut types_browsed: HashMap<(u32, bool, String), Instant> = HashMap::new();
    let mut again = interval(settings.rediscover);
    again.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut look = Instant::now();
    loop {
        let current = Arc::clone(&links.borrow());
        tokio::select! {
            () = stop.cancelled() => return,
            Some(datagram) = heard.recv() => {
                let now = Instant::now();
                let on = datagram.index.and_then(|index| current.iter().find(|link| link.index == index)).map(|link| &link.interface);
                traffic.received(on, protocol(datagram.socket));
                if !matches!(datagram.socket, Socket::Ssdp | Socket::Wsd) {
                    let events = asked.heard(datagram.socket, &datagram.data, datagram.from, datagram.index, &current, now);
                    for event in events {
                        reports.tell(event).await;
                    }
                    for (index, v6, kind) in asked.take_types() {
                        let Some(link) = current.iter().find(|link| link.index == index) else { continue };
                        let key = (index, v6, kind);
                        if types_browsed.get(&key).is_some_and(|at| now.saturating_duration_since(*at) < settings.rediscover * 9 / 10) {
                            continue;
                        }
                        if types_browsed.len() >= TYPES_BROWSED_MOST {
                            types_browsed.retain(|_, at| now.saturating_duration_since(*at) < settings.rediscover);
                            if types_browsed.len() >= TYPES_BROWSED_MOST {
                                continue;
                            }
                        }
                        // Each type is browsed once a round per link, up to TYPES_BROWSED_MOST, and
                        // only of the form _x._tcp or _x._udp: made-up answers can't cause more
                        // sending.
                        let browse = asked.browse_type(link, v6, &key.2, now);
                        types_browsed.insert(key, now);
                        send(&sockets, &traffic, &current, browse).await;
                    }
                    continue;
                }
                let (events, document) = upnp.heard(datagram.socket, &datagram.data, datagram.from, datagram.index, &current, now);
                for event in events {
                    reports.tell(event).await;
                }
                let Some(document) = document else { continue };
                // A host with a name isn't asked for another, and no device is asked twice in a
                // round.
                let from = IpAddr::V6(document.from);
                let named = hosts.now().host_of(from).is_some_and(|host| !host.names.is_empty());
                let key = (document.protocol, document.index, document.from);
                let lately = fetched.get(&key).is_some_and(|at| now.saturating_duration_since(*at) < settings.rediscover * 9 / 10);
                if named || lately {
                    continue;
                }
                if fetched.len() >= FETCHED_MOST {
                    fetched.retain(|_, at| now.saturating_duration_since(*at) < settings.rediscover);
                    if fetched.len() >= FETCHED_MOST {
                        continue;
                    }
                }
                // With as many as can be asked at once, this one isn't asked at all.
                let Ok(permit) = Arc::clone(&fetching).try_acquire_owned() else { continue };
                fetched.insert(key, now);
                ask_document(document, permit, &reports, &traffic, &told_tx);
            }
            Some(document) = told.recv() => plan.told(document, Instant::now()),
            changed = links.changed() => {
                if changed.is_err() {
                    return;
                }
                let current = Arc::clone(&links.borrow_and_update());
                // A reader stopped at an earlier change has ended by now: the set only releases it
                // when it is removed.
                while readers.try_join_next().is_some() {}
                groups_v6.retain(|index, reader| {
                    let stays = current.iter().any(|link| link.index == *index && has(link, true));
                    if !stays {
                        reader.abort();
                    }
                    stays
                });
                joined_v4.retain(|index| current.iter().any(|link| link.index == *index));
                browsed.keep(|(index, v6)| current.iter().any(|link| link.index == *index && has(link, *v6)), Instant::now());
                for link in current.iter() {
                    if has(link, true) && !groups_v6.contains_key(&link.index) {
                        match group_v6(link.index) {
                            Ok(socket) => {
                                let reader = readers.spawn(pump(Arc::new(socket), Socket::MdnsGroup, heard_tx.clone()));
                                groups_v6.insert(link.index, reader);
                            }
                            Err(error) => debug!(%error, on = %link.interface, "discovery: can't join the mDNS group over IPv6"),
                        }
                    }
                    if let Some(group) = &sockets.group_v4
                        && has(link, false)
                        && !joined_v4.contains(&link.index)
                    {
                        match group.join(IpAddr::V4(mdns::GROUP_V4), link.index) {
                            Ok(()) => { joined_v4.insert(link.index); }
                            Err(error) => debug!(%error, on = %link.interface, "discovery: can't join the mDNS group over IPv4"),
                        }
                    }
                    for &v6 in families {
                        if has(link, v6) && browsed.first((link.index, v6), Instant::now()) {
                            let browse = asked.browse(link, v6, Instant::now());
                            send(&sockets, &traffic, &current, browse).await;
                            if v6 {
                                for search in upnp.search(link, Instant::now()) {
                                    send(&sockets, &traffic, &current, Some(search)).await;
                                }
                            }
                        }
                    }
                }
            }
            _ = again.tick() => {
                for link in current.iter() {
                    for &v6 in families {
                        if has(link, v6) {
                            browsed.mark((link.index, v6), Instant::now());
                            let browse = asked.browse(link, v6, Instant::now());
                            send(&sockets, &traffic, &current, browse).await;
                            if v6 {
                                for search in upnp.search(link, Instant::now()) {
                                    send(&sockets, &traffic, &current, Some(search)).await;
                                }
                            }
                        }
                    }
                }
            }
            () = sleep_until(look) => {
                let now = Instant::now();
                let snapshot = hosts.now();
                for document in plan.documents(&snapshot, now, fetching.available_permits()) {
                    let Ok(permit) = Arc::clone(&fetching).try_acquire_owned() else { break };
                    ask_document(document, permit, &reports, &traffic, &told_tx);
                }
                for question in plan.questions(&snapshot, now) {
                    for datagram in asked.ask(&question, &current, now) {
                        send(&sockets, &traffic, &current, Some(datagram)).await;
                    }
                }
                look = plan.next().map_or(now + LOOK, |next| next.clamp(now + Duration::from_millis(100), now + LOOK));
            }
        }
    }
}

/// Fetches a device's document over HTTP, separately, and gives the table the name in it; and the
/// worker, which fetches it again before that name expires.
fn ask_document(
    document: upnp::Fetch,
    permit: tokio::sync::OwnedSemaphorePermit,
    reports: &Reports,
    traffic: &Traffic,
    told: &mpsc::Sender<upnp::Fetch>,
) {
    let (reports, told) = (reports.clone(), told.clone());
    // The document request, for the protocol that gave its location.
    traffic.sent(Some(&document.on), document.protocol);
    tokio::spawn(async move {
        let _permit = permit;
        let Some(text) = fetch::document(&document).await else {
            return;
        };
        let Some(name) = upnp::name(document.protocol, &text) else {
            return;
        };
        let from = IpAddr::V6(document.from);
        reports
            .tell(Event::Name(Claim {
                name,
                origin: NameOrigin::Protocol {
                    protocol: document.protocol,
                    on: Some(document.on.clone()),
                    reverse: false,
                },
                whose: Whose::Sender {
                    on: document.on.clone(),
                    from,
                    about: from,
                    via: None,
                },
                lifetime: None,
            }))
            .await;
        // A worker with too many forgets it, and a search finds it again.
        let _ = told.try_send(document);
    });
}

/// Whether the link has an address of the family to ask from.
fn has(link: &Link, v6: bool) -> bool {
    link.addresses.iter().any(|(ip, _)| ip.is_ipv6() == v6)
}

/// A socket bound to the mDNS group and port on one interface: to the group address, not to every
/// address, so that unicast traffic to this machine stays with its own responder.
fn group_v6(index: u32) -> io::Result<LinkUdp> {
    let at = SocketAddrV6::new(mdns::GROUP_V6, mdns::PORT, 0, index);
    let socket = LinkUdp::open(SocketAddr::V6(at), true)?;
    socket.join(IpAddr::V6(mdns::GROUP_V6), index)?;
    Ok(socket)
}

/// The protocol of what arrives or leaves on a socket.
fn protocol(socket: Socket) -> Protocol {
    match socket {
        Socket::Mdns | Socket::MdnsGroup => Protocol::Mdns,
        Socket::Llmnr => Protocol::Llmnr,
        Socket::Netbios => Protocol::Netbios,
        Socket::Dns => Protocol::Dns,
        Socket::Ssdp => Protocol::Ssdp,
        Socket::Wsd => Protocol::Wsd,
    }
}

async fn send(sockets: &Sockets, traffic: &Traffic, links: &[Link], datagram: Option<Send>) {
    let Some(datagram) = datagram else { return };
    let on = datagram
        .index
        .and_then(|index| links.iter().find(|link| link.index == index))
        .map(|link| &link.interface);
    let at = usize::from(datagram.to.is_ipv6());
    let sent = match (datagram.socket, datagram.index) {
        (Socket::Dns, _) => match &sockets.dns[at] {
            Some(socket) => {
                traffic.sent(None, Protocol::Dns);
                socket
                    .send_to(&datagram.data, datagram.to)
                    .await
                    .map(|_| ())
            }
            None => return,
        },
        (kind, Some(index)) => {
            let socket = match kind {
                Socket::Mdns => &sockets.mdns[at],
                Socket::Llmnr => &sockets.llmnr[at],
                Socket::Netbios => &sockets.netbios,
                Socket::Ssdp => &sockets.ssdp,
                Socket::Wsd => &sockets.wsd,
                Socket::MdnsGroup | Socket::Dns => return,
            };
            match socket {
                Some(socket) => {
                    traffic.sent(on, protocol(kind));
                    socket.send(&datagram.data, datagram.to, index).await
                }
                None => return,
            }
        }
        (_, None) => return,
    };
    if let Err(error) = sent {
        debug!(%error, to = %datagram.to, "discovery: a name query couldn't be sent");
    }
}
