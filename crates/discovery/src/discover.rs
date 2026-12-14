//! The discovery, whole: the table of hosts, and what tells it on this system.

use std::io;
use std::time::Duration;

use std::sync::Arc;

use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::links::Selection;
use crate::model::Config;
use crate::run::{Hosts, Reports};

/// What the discovery is told to do.
#[derive(Clone, Debug)]
pub struct Settings {
    /// The lifetimes of what the table keeps.
    pub table: Config,
    /// Whether this machine looks for IPv4 hosts itself: asks for them over ARP, hears ARP, and
    /// asks their names over IPv4. The IPv4 addresses told otherwise, by the system's own
    /// neighbor table, a plugin or a DHCP server, are kept without it.
    pub ipv4: bool,
    /// The interfaces it runs on.
    pub interfaces: Selection,
    /// How often every host is asked for again, whether or not something is about to expire.
    pub rediscover: Duration,
    /// The DNS servers asked for the name of an address: none, without any.
    pub name_servers: Vec<std::net::SocketAddr>,
    /// The MACs whose stable IPv6 address, the one made of the MAC, is asked for in each
    /// network every minute: none, without solicitation.
    pub solicit: Vec<crate::Mac>,
    /// The encrypted DNS resolvers that router advertisements tell, as they are at each
    /// moment: none, without any.
    pub announcements: Option<watch::Receiver<Arc<Vec<crate::advertise::Announcement>>>>,
    /// What the guard allows, and whether it runs.
    pub guard: crate::guard::Guarding,
    /// The file the table is kept in, so that a start finds again what the one before it
    /// found: none, without it.
    pub remember: Option<std::path::PathBuf>,
}

impl Default for Settings {
    /// Every interface, and all the hosts asked for again three times in a lifetime.
    fn default() -> Self {
        Self {
            table: Config::default(),
            ipv4: false,
            interfaces: Selection::default(),
            rediscover: Duration::from_secs(1200),
            name_servers: Vec::new(),
            solicit: Vec::new(),
            announcements: None,
            guard: crate::guard::Guarding::on(),
            remember: None,
        }
    }
}

/// The discovery, running.
pub struct Discovery {
    /// The hosts, for whoever reads them.
    pub hosts: Hosts,
    /// Where anything else that finds hosts tells them: a plugin, or a test.
    pub reports: Reports,
    /// What it sent and received.
    pub traffic: crate::traffic::Traffic,
    /// What the router advertisements of the encrypted DNS tell on each interface.
    pub advertising: watch::Receiver<Arc<Vec<crate::advertise::Advertising>>>,
    /// What the guard has: its alarms, and the routers and DHCP servers it heard.
    pub guarded: watch::Receiver<Arc<crate::guard::Guarded>>,
    tasks: JoinSet<()>,
}

impl Discovery {
    /// Starts the discovery, until `stop` is cancelled. It fails when the system refuses what
    /// it needs, as a socket it has no permission for.
    pub fn start(settings: Settings, stop: CancellationToken) -> io::Result<Self> {
        let mut tasks = JoinSet::new();
        let (reports, hosts, requests, guarded, table) = crate::run::start_guarded(
            settings.table,
            settings.guard.clone(),
            settings.remember.clone(),
            stop.clone(),
        );
        tasks.spawn(async move {
            let _ = table.await;
        });
        let traffic = crate::traffic::Traffic::new();
        let (advertising_tx, advertising) = watch::channel(Arc::new(Vec::new()));
        system::start(
            &settings,
            &reports,
            &hosts,
            &traffic,
            requests,
            advertising_tx,
            &stop,
            &mut tasks,
        )?;
        Ok(Self {
            hosts,
            reports,
            traffic,
            advertising,
            guarded,
            tasks,
        })
    }

    /// Waits for every task of the discovery to end, once its `stop` was cancelled.
    pub async fn stopped(mut self) {
        // Every task returns once `stop` is cancelled, whatever senders of reports are left;
        // this one goes first anyway.
        drop(self.reports);
        while self.tasks.join_next().await.is_some() {}
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod system {
    use std::io;
    use std::sync::Arc;

    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinSet;
    use tokio_util::sync::CancellationToken;
    use tracing::info;

    use super::Settings;
    use crate::links::{Link, Selection};
    use crate::model::Request;
    use crate::run::{Hosts, Reports};
    use crate::sys::{Icmp6Socket, watch_links};
    use crate::traffic::Traffic;

    /// How many requests wait for a protocol at most.
    const REQUESTS: usize = 256;

    #[allow(clippy::too_many_arguments)]
    pub(super) fn start(
        settings: &Settings,
        reports: &Reports,
        hosts: &Hosts,
        traffic: &Traffic,
        requests: mpsc::Receiver<Request>,
        advertising: watch::Sender<Arc<Vec<crate::advertise::Advertising>>>,
        stop: &CancellationToken,
        tasks: &mut JoinSet<()>,
    ) -> io::Result<()> {
        let socket = Icmp6Socket::open().map_err(|error| {
            io::Error::new(error.kind(), format!("discovery: the ICMPv6 socket can't be opened: {error}. Run ipv6ddns as root, or with the capability CAP_NET_RAW"))
        })?;
        if !socket.can_solicit() {
            info!(
                "discovery: without the right to a raw socket, the hosts are pinged and the kernel is asked for their MACs: run ipv6ddns as root to ask the hosts themselves"
            );
        }
        let packets = packets::open(settings)?;
        // What each interface may be sent, by all that asks on its own together.
        let budget = crate::pace::Budget::new();
        let (links_tx, links_rx) = watch::channel(Arc::new(Vec::new()));
        tasks.spawn(follow_links(
            settings.interfaces.clone(),
            reports.clone(),
            links_tx,
            stop.clone(),
        ));
        let (ndp_tx, ndp_requests) = mpsc::channel(REQUESTS);
        let (arp_tx, arp_requests) = mpsc::channel(REQUESTS);
        // The solicitations wait their turn with the table's requests.
        let (solicit_tx, solicited) = mpsc::channel(crate::pace::WAITING);
        if !settings.solicit.is_empty() {
            tasks.spawn(crate::solicit::running::run(
                settings.solicit.clone(),
                links_rx.clone(),
                solicit_tx,
                stop.clone(),
            ));
        }
        tasks.spawn(crate::pace::by_family(
            (requests, solicited),
            ndp_tx,
            arp_tx,
            stop.clone(),
        ));
        tasks.spawn(crate::ndp::run(
            socket,
            links_rx.clone(),
            reports.clone(),
            (traffic.clone(), budget.clone()),
            ndp_requests,
            settings.rediscover,
            (
                settings
                    .announcements
                    .clone()
                    .unwrap_or_else(|| watch::channel(Arc::new(Vec::new())).1),
                advertising,
            ),
            stop.clone(),
        ));
        if let Some(lifetime) = settings.table.names {
            tasks.spawn(crate::names::worker::run(
                crate::names::worker::Settings {
                    rediscover: settings.rediscover,
                    lifetime,
                    ipv4: settings.ipv4,
                    servers: settings.name_servers.clone(),
                },
                links_rx.clone(),
                hosts.clone(),
                reports.clone(),
                traffic.clone(),
                stop.clone(),
            ));
        }
        packets::start(
            packets,
            settings,
            links_rx,
            (reports, traffic, &budget),
            arp_requests,
            stop,
            tasks,
        );
        Ok(())
    }

    /// What reads and writes whole frames: ARP, and what is heard of DHCP and LLDP. Linux
    /// has packet sockets for it, and macOS a packet filter, for root alone.
    mod packets {
        use std::io;
        use std::sync::Arc;

        use tokio::sync::{mpsc, watch};
        use tokio::task::JoinSet;
        use tokio_util::sync::CancellationToken;
        #[allow(unused_imports)]
        use tracing::{info, warn};

        use super::Settings;
        use crate::links::Link;
        use crate::listen;
        use crate::model::Request;
        use crate::run::Reports;
        use crate::sys::PacketSocket;
        use crate::traffic::Traffic;

        const ETHERTYPE_ARP: u16 = 0x0806;

        pub(super) struct Packets {
            arp: Option<PacketSocket>,
            heard: Option<listen::Sockets>,
        }

        /// Opens the sockets, before anything starts.
        pub(super) fn open(settings: &Settings) -> io::Result<Packets> {
            let arp = match settings.ipv4.then(|| PacketSocket::open(ETHERTYPE_ARP)) {
                Some(Ok(socket)) => Some(socket),
                // Linux finds no IPv4 host without it.
                #[cfg(target_os = "linux")]
                Some(Err(error)) => {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "discovery: the ARP socket can't be opened: {error}. Run ipv6ddns as root, or with the capability CAP_NET_RAW"
                        ),
                    ));
                }
                #[cfg(not(target_os = "linux"))]
                Some(Err(error)) => {
                    info!(%error, "discovery.ipv4: without root there is no packet filter to ask the hosts over ARP: the system's own table is read");
                    None
                }
                None => None,
            };
            // What is only heard is done without.
            let heard = match settings.table.names.map(|_| listen::Sockets::open()) {
                Some(Ok(sockets)) => Some(sockets),
                #[cfg(target_os = "linux")]
                Some(Err(error)) => {
                    warn!(%error, "discovery: DHCP and LLDP can't be heard: the names said there are not known");
                    None
                }
                // Without root, as the log already says of the ping.
                #[cfg(not(target_os = "linux"))]
                Some(Err(_)) => None,
                None => None,
            };
            Ok(Packets { arp, heard })
        }

        pub(super) fn start(
            packets: Packets,
            settings: &Settings,
            links: watch::Receiver<Arc<Vec<Link>>>,
            // Where what is seen is told, and what is sent and received is counted.
            (reports, traffic, budget): (&Reports, &Traffic, &crate::pace::Budget),
            requests: mpsc::Receiver<Request>,
            stop: &CancellationToken,
            tasks: &mut JoinSet<()>,
        ) {
            if let Some(sockets) = packets.heard {
                let ask = listen::Ask {
                    v4: settings.guard.enabled && settings.ipv4,
                    v6: settings.guard.enabled,
                };
                tasks.spawn(listen::run(
                    sockets,
                    links.clone(),
                    reports.clone(),
                    traffic.clone(),
                    ask,
                    stop.clone(),
                ));
            }
            if !settings.ipv4 {
                return;
            }
            let (reports, traffic, rediscover, stop) = (
                reports.clone(),
                (traffic.clone(), budget.clone()),
                settings.rediscover,
                stop.clone(),
            );
            match packets.arp {
                Some(arp) => {
                    tasks.spawn(crate::arp::run(
                        arp, links, reports, traffic, requests, rediscover, stop,
                    ));
                }
                #[cfg(target_vendor = "apple")]
                None => {
                    tasks.spawn(crate::arp::by_kernel::run(
                        links, reports, traffic, requests, rediscover, stop,
                    ));
                }
                #[cfg(not(target_vendor = "apple"))]
                None => {}
            }
        }
    }

    /// Keeps the interfaces as the kernel tells them, tells the table what follows of each
    /// change, and publishes those the discovery runs on.
    async fn follow_links(
        selection: Selection,
        reports: Reports,
        usable: watch::Sender<Arc<Vec<Link>>>,
        stop: CancellationToken,
    ) {
        super::follow(selection, reports, usable, stop, watch_links).await;
    }
}

/// How long after the system's links could not be read they are read again, at first: twice as
/// long after each failure in a row, up to [`READ_AGAIN_MOST`].
#[cfg(any(target_os = "linux", target_vendor = "apple", test))]
const READ_AGAIN: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "linux", target_vendor = "apple", test))]
const READ_AGAIN_MOST: Duration = Duration::from_secs(300);
/// How long a reading of the links lasts for its failure to be of a new run of them, read again
/// soon.
#[cfg(any(target_os = "linux", target_vendor = "apple", test))]
const READ_LASTED: Duration = Duration::from_secs(60);

/// Keeps the interfaces as `watch` tells them, tells the table what follows of each change, and
/// publishes those the discovery runs on. When they can't be read, those it had stay, and are
/// read again from nothing later, longer after each failure: once whole, only what differs is
/// told and published, so the protocols don't ask the network again for nothing.
#[cfg(any(target_os = "linux", target_vendor = "apple", test))]
async fn follow<W, F>(
    selection: Selection,
    reports: Reports,
    usable: tokio::sync::watch::Sender<std::sync::Arc<Vec<crate::links::Link>>>,
    stop: CancellationToken,
    mut watch: W,
) where
    W: FnMut(tokio::sync::mpsc::Sender<crate::links::Change>) -> F,
    F: Future<Output = io::Result<()>>,
{
    use std::sync::Arc;

    use crate::links::{Change, Links};

    let mut links = Links::new(selection);
    let mut wait = READ_AGAIN;
    loop {
        let (changes_tx, mut changes) = tokio::sync::mpsc::channel::<Change>(256);
        let watcher = watch(changes_tx);
        tokio::pin!(watcher);
        let started = tokio::time::Instant::now();
        // The links as they are told again from nothing, until they are whole.
        let mut fresh = Some(links.empty());
        // The neighbors told with them, of links that may not be known before they are whole.
        let mut neighbors: Vec<Change> = Vec::new();
        let error = loop {
            tokio::select! {
                () = stop.cancelled() => return,
                result = &mut watcher => break result.err(),
                Some(change) = changes.recv() => {
                    let events = match (&mut fresh, change) {
                        (Some(_), Change::Whole) => {
                            let mut events = links.replace(fresh.take().unwrap_or_default());
                            for neighbor in neighbors.drain(..) {
                                events.extend(links.apply(neighbor));
                            }
                            events
                        }
                        (Some(_), neighbor @ Change::Neighbor { .. }) => {
                            neighbors.push(neighbor);
                            continue;
                        }
                        (Some(fresh), change @ (Change::Link { .. } | Change::LinkGone { .. } | Change::Address { .. } | Change::AddressGone { .. })) => {
                            fresh.apply(change);
                            continue;
                        }
                        (_, change) => links.apply(change),
                    };
                    for event in events {
                        reports.tell(event).await;
                    }
                    if fresh.is_some() {
                        continue;
                    }
                    let now = links.usable_links();
                    usable.send_if_modified(|current| {
                        let changed = **current != now;
                        if changed {
                            *current = Arc::new(now);
                        }
                        changed
                    });
                }
            }
        };
        let Some(error) = error else { return };
        if started.elapsed() >= READ_LASTED {
            wait = READ_AGAIN;
        }
        tracing::warn!(%error, "discovery: the kernel's links can't be read: those it had are kept, and they are read again in {} seconds", wait.as_secs());
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        wait = (wait * 2).min(READ_AGAIN_MOST);
    }
}

#[cfg(not(any(target_os = "linux", target_vendor = "apple")))]
mod system {
    use std::io;

    use tokio::sync::mpsc;
    use tokio::task::JoinSet;
    use tokio_util::sync::CancellationToken;

    use super::Settings;
    use crate::model::Request;
    use crate::run::{Hosts, Reports};

    /// Nothing of this system tells the table yet: it has what is reported to it.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn start(
        _: &Settings,
        _: &Reports,
        _: &Hosts,
        _: &crate::traffic::Traffic,
        mut requests: mpsc::Receiver<Request>,
        _: tokio::sync::watch::Sender<std::sync::Arc<Vec<crate::advertise::Advertising>>>,
        stop: &CancellationToken,
        tasks: &mut JoinSet<()>,
    ) -> io::Result<()> {
        let stop = stop.clone();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    request = requests.recv() => if request.is_none() { return },
                }
            }
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    use tokio::sync::{mpsc, watch};
    use tokio::time::{Instant, sleep};

    use super::*;
    use crate::Mac;
    use crate::links::{Change, Link};
    use crate::model::Event;
    use crate::run::Reports;

    /// What a reading of the links tells, and how long after it fails: never, without.
    type Reading = (Vec<Change>, Option<Duration>);

    fn eth(index: u32, ips: &[&str]) -> Vec<Change> {
        let mut changes = vec![Change::Link {
            index,
            name: format!("eth{index}"),
            mac: Some(Mac::new([2, 0, 0, 0, 0, index as u8])),
            up: true,
            loopback: false,
        }];
        changes.extend(ips.iter().map(|ip| Change::Address {
            index,
            ip: ip.parse().unwrap(),
            prefix_len: 64,
            tentative: false,
            temporary: false,
        }));
        changes
    }

    fn whole(mut changes: Vec<Change>) -> Vec<Change> {
        changes.push(Change::Whole);
        changes
    }

    struct Following {
        events: mpsc::Receiver<Event>,
        usable: watch::Receiver<Arc<Vec<Link>>>,
        started: Arc<Mutex<Vec<Instant>>>,
        stop: CancellationToken,
    }

    /// Follows links read as `readings` tell, one after the other, and then never told.
    fn following(readings: Vec<Reading>) -> Following {
        let (reports, events) = Reports::channel(64);
        let (usable_tx, usable) = watch::channel(Arc::new(Vec::new()));
        let readings = Arc::new(Mutex::new(VecDeque::from(readings)));
        let started = Arc::new(Mutex::new(Vec::new()));
        let stop = CancellationToken::new();
        let watch = {
            let started = started.clone();
            move |tell: mpsc::Sender<Change>| {
                started.lock().unwrap().push(Instant::now());
                let reading = readings.lock().unwrap().pop_front();
                async move {
                    let Some((changes, fails)) = reading else {
                        return std::future::pending().await;
                    };
                    for change in changes {
                        let _ = tell.send(change).await;
                    }
                    match fails {
                        Some(after) => {
                            sleep(after).await;
                            Err(io::Error::other("read failed"))
                        }
                        None => std::future::pending().await,
                    }
                }
            }
        };
        tokio::spawn(follow(
            Selection::default(),
            reports,
            usable_tx,
            stop.clone(),
            watch,
        ));
        Following {
            events,
            usable,
            started,
            stop,
        }
    }

    fn names(links: &[Link]) -> Vec<String> {
        links.iter().map(|l| l.interface.to_string()).collect()
    }

    fn told(events: &mut mpsc::Receiver<Event>) -> Vec<String> {
        std::iter::from_fn(|| events.try_recv().ok())
            .filter(|event| !matches!(event, Event::LocalMacs(_)))
            .map(|event| match event {
                Event::Own { ip, on, .. } => format!("own {ip} on {on}"),
                Event::OwnGone { ip, on } => format!("gone {ip} on {on}"),
                other => format!("{other:?}"),
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn links_that_cant_be_read_stay_as_they_were() {
        let mut f = following(vec![
            (
                whole(eth(2, &["2001:db8::1"])),
                Some(Duration::from_secs(1)),
            ),
            (whole(eth(2, &["2001:db8::1"])), None),
        ]);
        sleep(Duration::from_millis(500)).await;
        assert_eq!(names(&f.usable.borrow_and_update()), ["eth2"]);
        assert_eq!(told(&mut f.events), ["own 2001:db8::1 on eth2"]);

        sleep(Duration::from_secs(10)).await;
        assert_eq!(f.started.lock().unwrap().len(), 2, "read again");
        assert!(
            !f.usable.has_changed().unwrap(),
            "the links were not published again, empty or not"
        );
        assert!(told(&mut f.events).is_empty(), "nothing gone, nothing new");
        f.stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn links_read_again_change_what_changed_while_they_could_not_be_read() {
        let mut two = eth(2, &["2001:db8::1"]);
        two.extend(eth(3, &["2001:db8:3::1"]));
        let mut f = following(vec![
            (whole(two), Some(Duration::from_secs(1))),
            (whole(eth(2, &["2001:db8::2"])), None),
        ]);
        sleep(Duration::from_millis(500)).await;
        assert_eq!(names(&f.usable.borrow_and_update()), ["eth2", "eth3"]);
        told(&mut f.events);

        sleep(Duration::from_secs(10)).await;
        assert_eq!(
            told(&mut f.events),
            [
                "gone 2001:db8::1 on eth2",
                "gone 2001:db8:3::1 on eth3",
                "own 2001:db8::2 on eth2",
            ]
        );
        let usable = f.usable.borrow_and_update();
        assert_eq!(names(&usable), ["eth2"]);
        assert_eq!(usable[0].addresses, [("2001:db8::2".parse().unwrap(), 64)]);
        drop(usable);
        f.stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn the_neighbors_told_with_the_links_are_seen_once_they_are_whole() {
        let mut changes = eth(2, &["192.168.1.2"]);
        changes.push(Change::Neighbor {
            index: 2,
            ip: "192.168.1.7".parse().unwrap(),
            mac: Mac::new([2, 0, 0, 0, 0, 7]),
            age: Duration::ZERO,
        });
        let mut f = following(vec![(whole(changes), None)]);
        sleep(Duration::from_millis(500)).await;
        let told = told(&mut f.events);
        assert_eq!(told.len(), 2, "{told:?}");
        assert_eq!(told[0], "own 192.168.1.2 on eth2");
        assert!(told[1].contains("192.168.1.7"), "{told:?}");
        f.stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn nothing_is_published_until_the_links_are_whole() {
        let mut f = following(vec![(eth(2, &["2001:db8::1"]), None)]);
        sleep(Duration::from_secs(10)).await;
        assert!(!f.usable.has_changed().unwrap());
        assert!(told(&mut f.events).is_empty());
        f.stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn links_are_read_again_later_after_each_failure_in_a_row() {
        let fails = |after| (Vec::new(), Some(Duration::from_secs(after)));
        let mut readings: Vec<Reading> = (0..8).map(|_| fails(0)).collect();
        // One that lasted is of a new run of failures: it is read again soon.
        readings.push(fails(READ_LASTED.as_secs()));
        readings.push(fails(0));
        let f = following(readings);
        sleep(Duration::from_secs(3000)).await;
        let started = f.started.lock().unwrap().clone();
        let waits: Vec<u64> = started
            .windows(2)
            .map(|w| (w[1] - w[0]).as_secs())
            .collect();
        assert_eq!(waits, [5, 10, 20, 40, 80, 160, 300, 300, 60 + 5, 10]);
        f.stop.cancel();
    }
}
