//! The task that owns the table of hosts.

use std::sync::Arc;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::guard::{Guard, Guarded, Guarding};
use crate::model::{Config, Event, Holder, Notice, Request, Snapshot};
use crate::table::Table;

/// How many events wait for the table at most: a protocol that tells more waits for it.
const EVENTS: usize = 1024;
/// How many requests of the table wait for the discovery at most: past that the table waits.
/// What takes them keeps its own queue, of thousands, and drops what is past it,
/// so the table never waits long.
const REQUESTS: usize = 256;

/// Where the protocols and the plugins tell what they see.
#[derive(Clone)]
pub struct Reports(mpsc::Sender<Event>);

impl Reports {
    /// Tells the table. It waits while the table has too much to take in, and tells nothing
    /// once the table stopped.
    pub async fn tell(&self, event: Event) {
        let _ = self.0.send(event).await;
    }

    /// Reports whose events are read from the receiver, for a test.
    #[cfg(test)]
    pub(crate) fn channel(size: usize) -> (Self, mpsc::Receiver<Event>) {
        let (tx, rx) = mpsc::channel(size);
        (Self(tx), rx)
    }
}

/// The hosts, for whoever reads them.
#[derive(Clone)]
pub struct Hosts(watch::Receiver<Arc<Snapshot>>);

impl Hosts {
    /// No hosts, and never any: for what needs the hosts where there is no discovery.
    pub fn none() -> Self {
        Self(watch::channel(Arc::new(Snapshot::default())).1)
    }

    /// The hosts as they are now.
    pub fn now(&self) -> Arc<Snapshot> {
        Arc::clone(&self.0.borrow())
    }

    /// Waits for the next snapshot, and returns it: none once the table stopped. Snapshots
    /// that came faster than they are read are read as one, the last.
    pub async fn next(&mut self) -> Option<Arc<Snapshot>> {
        self.0.changed().await.ok()?;
        Some(Arc::clone(&self.0.borrow_and_update()))
    }

    /// Waits for a snapshot in which a host, an address, a record or a name came or went since
    /// the one of `generation`, and returns it: none once the table stopped.
    pub async fn changed_since(&mut self, generation: u64) -> Option<Arc<Snapshot>> {
        self.0
            .wait_for(|s| s.generation != generation)
            .await
            .ok()
            .map(|s| Arc::clone(&s))
    }
}

/// What the table's task gives: where to tell it events, where to read the hosts, what it asks
/// of the discovery, what its guard has, and the task.
pub(crate) type Started = (
    Reports,
    Hosts,
    mpsc::Receiver<Request>,
    watch::Receiver<Arc<Guarded>>,
    JoinHandle<()>,
);

/// Starts the task that owns the table, until `stop` is cancelled. It returns where to tell it
/// events, where to read the hosts, what it asks of the discovery, and the task.
pub fn start(
    config: Config,
    stop: CancellationToken,
) -> (Reports, Hosts, mpsc::Receiver<Request>, JoinHandle<()>) {
    let (reports, hosts, requests, _, task) = start_guarded(config, Guarding::default(), stop);
    (reports, hosts, requests, task)
}

/// Starts the task that owns the table, and its guard, until `stop` is cancelled.
pub(crate) fn start_guarded(
    config: Config,
    guarding: Guarding,
    stop: CancellationToken,
) -> Started {
    let (events_tx, events_rx) = mpsc::channel(EVENTS);
    let (requests_tx, requests_rx) = mpsc::channel(REQUESTS);
    let (snapshots_tx, snapshots_rx) = watch::channel(Arc::new(Snapshot::default()));
    let guard = Guard::new(guarding, std::time::Instant::now());
    let (guarded_tx, guarded_rx) =
        watch::channel(Arc::new(guard.guarded(std::time::Instant::now())));
    let task = tokio::spawn(own(
        Table::new(config),
        guard,
        events_rx,
        requests_tx,
        (snapshots_tx, guarded_tx),
        stop,
    ));
    (
        Reports(events_tx),
        Hosts(snapshots_rx),
        requests_rx,
        guarded_rx,
        task,
    )
}

async fn own(
    mut table: Table,
    mut guard: Guard,
    mut events: mpsc::Receiver<Event>,
    requests: mpsc::Sender<Request>,
    (snapshots, guarded): (watch::Sender<Arc<Snapshot>>, watch::Sender<Arc<Guarded>>),
    stop: CancellationToken,
) {
    let mut batch = Vec::with_capacity(EVENTS);
    loop {
        let deadline = [
            table.next_deadline(),
            guard.next_deadline().map(Instant::from_std),
        ]
        .into_iter()
        .flatten()
        .min();
        // Not biased: a deadline that is due is taken at random against a batch of events, so a
        // flood of them can't keep the expiry from running.
        let mut effects = tokio::select! {
            () = stop.cancelled() => return,
            received = events.recv_many(&mut batch, EVENTS) => {
                if received == 0 {
                    // Nothing tells it any more.
                    return;
                }
                let now = Instant::now();
                let mut effects = crate::Effects::default();
                for event in batch.drain(..) {
                    // The guard sees each as it came, before the table makes anything of it.
                    match &event {
                        Event::DhcpServer(heard) => guard.server(heard, now.into_std()),
                        event => guard.event(event, now.into_std()),
                    }
                    effects.merge(table.apply(event, now));
                }
                effects
            }
            () = wait(deadline) => {
                let now = Instant::now();
                guard.expire(now.into_std());
                table.expire(now)
            }
        };
        let now = Instant::now();
        for notice in effects.notices.drain(..) {
            guard.notice(&notice, now.into_std());
            log(&notice);
        }
        if guard.take_changed(now.into_std()) {
            guarded.send_replace(Arc::new(guard.guarded(now.into_std())));
        }
        for request in effects.requests.drain(..) {
            // Nothing takes them any more once the discovery stopped.
            if requests.send(request).await.is_err() {
                break;
            }
        }
        // Every time: a snapshot whose number is the last one's has newer times, which those
        // who read the times want.
        snapshots.send_replace(Arc::new(table.snapshot()));
    }
}

/// Waits until the deadline, or for ever without one.
async fn wait(deadline: Option<Instant>) {
    match deadline {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

fn log(notice: &Notice) {
    match notice {
        Notice::Identified { mac, ip, origin } => info!(%mac, %ip, %origin, "host identified"),
        Notice::Expired { mac, ip } => info!(%mac, %ip, "host expired"),
        Notice::Removed { mac, ip } => info!(%mac, %ip, "host removed"),
        Notice::Moved {
            ip,
            from,
            to,
            scope,
            back_and_forth: false,
        } => info!(%ip, %from, %to, on = %scope, "address moved"),
        Notice::Moved {
            ip,
            from,
            to,
            scope,
            back_and_forth: true,
        } => {
            warn!(%ip, %from, %to, on = %scope, "address moves back and forth between two MACs: two devices with the same address?");
        }
        Notice::Named {
            of: Holder::Mac(mac),
            name,
            origin,
        } => info!(%mac, %name, %origin, "host named"),
        Notice::Named {
            of: Holder::Address(ip),
            name,
            origin,
        } => info!(%ip, %name, %origin, "address named"),
        Notice::NameExpired { of, name } => info!(%of, %name, "name expired"),
        Notice::NameWithdrawn { of, name, origin } => {
            info!(%of, %name, %origin, "name withdrawn");
        }
        Notice::Prefix { network, by } => info!(%network, %by, "network told of"),
        Notice::PrefixGone { network, by } => info!(%network, %by, "network no longer told of"),
        Notice::NameDropped { of, name } => {
            debug!(%of, %name, "name dropped: too many names were said, and it was said the longest ago");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::Mac;
    use crate::model::{Interface, Origin, Protocol, Sighting, Way};

    fn sighting(last: u8) -> Event {
        let origin = Origin::Protocol {
            protocol: Protocol::Ndp,
            way: Way::Answered,
            on: Interface::new("eth0"),
        };
        Event::Seen(Sighting::now(
            Mac::new([0, 0x11, 0x22, 0x33, 0x44, last]),
            format!("2001:db8::{last}").parse().unwrap(),
            origin,
        ))
    }

    #[tokio::test(start_paused = true)]
    async fn the_hosts_are_published_asked_for_and_expired_on_time() {
        let stop = CancellationToken::new();
        let (reports, mut hosts, mut requests, task) = start(Config::default(), stop.clone());
        assert!(hosts.now().hosts.is_empty());

        let began = Instant::now();
        reports.tell(sighting(1)).await;
        let snapshot = hosts.changed_since(0).await.unwrap();
        assert_eq!(snapshot.address_count(), 1);

        // The first probe, at two thirds of the hour, to the second.
        let request = requests.recv().await.unwrap();
        assert!(matches!(request, Request::Probe { .. }));
        assert_eq!(began.elapsed(), Duration::from_secs(2400));
        requests.recv().await.unwrap();
        requests.recv().await.unwrap();

        let snapshot = hosts.changed_since(snapshot.generation).await.unwrap();
        assert!(snapshot.hosts.is_empty());
        assert_eq!(began.elapsed(), Duration::from_secs(3600));

        stop.cancel();
        task.await.unwrap();
        assert!(hosts.next().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn events_that_come_together_are_one_snapshot() {
        let stop = CancellationToken::new();
        let (reports, mut hosts, _requests, task) = start(Config::default(), stop.clone());
        for last in 1..=50 {
            reports.tell(sighting(last)).await;
        }
        let snapshot = hosts.next().await.unwrap();
        assert_eq!(snapshot.hosts.len(), 50);
        drop(reports);
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn it_stops_when_nothing_tells_it_any_more() {
        let (reports, _hosts, _requests, task) = start(Config::default(), CancellationToken::new());
        drop(reports);
        task.await.unwrap();
    }
}
