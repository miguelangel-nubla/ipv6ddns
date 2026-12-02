//! The discovery, whole: the table of hosts, and what tells it on this system.

use std::io;
use std::time::Duration;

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
    tasks: JoinSet<()>,
}

impl Discovery {
    /// Starts the discovery, until `stop` is cancelled. It fails when the system refuses what
    /// it needs, as a socket it has no permission for.
    pub fn start(settings: Settings, stop: CancellationToken) -> io::Result<Self> {
        let mut tasks = JoinSet::new();
        let (reports, hosts, requests, table) = crate::run::start(settings.table, stop.clone());
        tasks.spawn(async move {
            let _ = table.await;
        });
        let traffic = crate::traffic::Traffic::new();
        system::start(
            &settings, &reports, &hosts, &traffic, requests, &stop, &mut tasks,
        )?;
        Ok(Self {
            hosts,
            reports,
            traffic,
            tasks,
        })
    }

    /// Waits for every task of the discovery to end, once its `stop` was cancelled.
    pub async fn stopped(mut self) {
        drop(self.reports);
        while self.tasks.join_next().await.is_some() {}
    }
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
mod system {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinSet;
    use tokio::time::sleep;
    use tokio_util::sync::CancellationToken;
    use tracing::{info, warn};

    use super::Settings;
    use crate::links::{Change, Link, Links, Selection};
    use crate::model::Request;
    use crate::run::{Hosts, Reports};
    use crate::sys::{Icmp6Socket, watch_links};
    use crate::traffic::Traffic;

    /// How many requests wait for a protocol at most.
    const REQUESTS: usize = 256;

    pub(super) fn start(
        settings: &Settings,
        reports: &Reports,
        hosts: &Hosts,
        traffic: &Traffic,
        requests: mpsc::Receiver<Request>,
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
                tasks.spawn(listen::run(
                    sockets,
                    links.clone(),
                    reports.clone(),
                    traffic.clone(),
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
        let mut links = Links::new(selection);
        loop {
            let (changes_tx, mut changes) = mpsc::channel::<Change>(256);
            let watcher = watch_links(changes_tx);
            tokio::pin!(watcher);
            let error = loop {
                tokio::select! {
                    () = stop.cancelled() => return,
                    result = &mut watcher => break result.err(),
                    Some(change) = changes.recv() => {
                        for event in links.apply(change) {
                            reports.tell(event).await;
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
            // Asked again from nothing: what the kernel no longer has is gone, and what it has
            // is told again.
            for event in links.clear() {
                reports.tell(event).await;
            }
            usable.send_replace(Arc::new(Vec::new()));
            match error {
                Some(error) => {
                    warn!(%error, "discovery: the kernel's links can't be read: it is tried again in 5 seconds")
                }
                None => return,
            }
            tokio::select! {
                () = stop.cancelled() => return,
                () = sleep(Duration::from_secs(5)) => {}
            }
        }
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
    pub(super) fn start(
        _: &Settings,
        _: &Reports,
        _: &Hosts,
        _: &crate::traffic::Traffic,
        mut requests: mpsc::Receiver<Request>,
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
