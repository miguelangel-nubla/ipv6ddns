//! The task that owns the table of hosts.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};

use crate::guard::{Guard, Guarded, Guarding};
use crate::model::{Config, Effects, Event, Holder, Notice, Request, Snapshot};
use crate::remember::{self, Memory, Restore};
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

/// How often the table is written to its file, when it is kept: what was seen since is lost by
/// a stop that can't write it, as a crash's.
const SAVE_EVERY: Duration = Duration::from_secs(300);

/// Starts the task that owns the table, until `stop` is cancelled. It returns where to tell it
/// events, where to read the hosts, what it asks of the discovery, and the task.
pub fn start(
    config: Config,
    stop: CancellationToken,
) -> (Reports, Hosts, mpsc::Receiver<Request>, JoinHandle<()>) {
    let (reports, hosts, requests, _, task) =
        start_guarded(config, Guarding::default(), None, stop);
    (reports, hosts, requests, task)
}

/// Starts the task that owns the table, and its guard, until `stop` is cancelled. With `file`,
/// the table is kept there: what it has is taken again at the start, and it is written every
/// [`SAVE_EVERY`] and at the stop.
pub(crate) fn start_guarded(
    config: Config,
    guarding: Guarding,
    file: Option<PathBuf>,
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
        file,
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

/// Where the table is kept, and what of the file waits to be taken again.
struct Keeping {
    file: PathBuf,
    restore: Restore,
    /// When it is next written.
    next: Instant,
    /// Whether the last write failed: the log says it once, and again when one works.
    failing: bool,
}

impl Keeping {
    /// Reads the file into the table: a file that can't be read is passed over, as it keeps
    /// nothing that the discovery doesn't find again.
    async fn start(file: PathBuf, table: &mut Table) -> (Self, Effects) {
        let read = {
            let file = file.clone();
            tokio::task::spawn_blocking(move || remember::read(&file))
                .await
                .unwrap_or_else(|error| Err(error.to_string()))
        };
        let now = Instant::now();
        let memory = match read {
            Ok(None) => None,
            Ok(Some(text)) => match Memory::from_text(&text, now, remember::wall_now()) {
                Ok((memory, passed)) => {
                    if passed > 0 {
                        warn!(file = %file.display(), "{passed} entries of the discovery's file can't be read, and are passed over");
                    }
                    Some(memory)
                }
                Err(error) => {
                    warn!(file = %file.display(), "the discovery's file is not as ipv6ddns writes it, and is passed over: {error}. It is written again within {} minutes", SAVE_EVERY.as_secs() / 60);
                    None
                }
            },
            Err(error) => {
                warn!(file = %file.display(), "the discovery's file can't be read, and is passed over: {error}");
                None
            }
        };
        let (restore, effects) = match memory {
            Some(memory) => {
                let (addresses, names) = (memory.addresses.len(), memory.names.len());
                let (restore, effects) = Restore::start(memory, table, now);
                let hosts = table.snapshot().hosts.len();
                info!(file = %file.display(), "the discovery takes again what it found before the start: {hosts} hosts at once, of {addresses} records of addresses and {names} of names; the addresses of an IPv6 network wait until the network is known, and each expires as it would have");
                (restore, effects)
            }
            None => (Restore::default(), Effects::default()),
        };
        let keeping = Self {
            file,
            restore,
            next: now + SAVE_EVERY,
            failing: false,
        };
        (keeping, effects)
    }

    /// Writes the table to the file.
    async fn save(&mut self, table: &Table) {
        let now = Instant::now();
        self.next = now + SAVE_EVERY;
        let text = self.restore.kept(table).to_text(now, remember::wall_now());
        let file = self.file.clone();
        let written = tokio::task::spawn_blocking(move || remember::write(&file, &text))
            .await
            .unwrap_or_else(|error| Err(std::io::Error::other(error)));
        match written {
            Ok(()) => {
                if self.failing {
                    info!(file = %self.file.display(), "the discovery's file is written again");
                }
                self.failing = false;
            }
            Err(error) => {
                if !self.failing {
                    warn!(file = %self.file.display(), "the discovery's file can't be written: {error}. A restart finds the hosts again from nothing: is state_dir a folder ipv6ddns can write?");
                }
                self.failing = true;
            }
        }
    }
}

async fn own(
    mut table: Table,
    mut guard: Guard,
    file: Option<PathBuf>,
    mut events: mpsc::Receiver<Event>,
    requests: mpsc::Sender<Request>,
    (snapshots, guarded): (watch::Sender<Arc<Snapshot>>, watch::Sender<Arc<Guarded>>),
    stop: CancellationToken,
) {
    let mut keeping = None;
    let mut effects = Effects::default();
    if let Some(file) = file {
        let (kept, restored) = Keeping::start(file, &mut table).await;
        keeping = Some(kept);
        effects = restored;
    }
    // Nothing to show before the first change, but what the file gave.
    let mut publish = keeping.is_some();
    let mut batch = Vec::with_capacity(EVENTS);
    loop {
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
        if publish {
            snapshots.send_replace(Arc::new(table.snapshot()));
        }
        publish = true;

        let deadline = [
            table.next_deadline(),
            guard.next_deadline().map(Instant::from_std),
        ]
        .into_iter()
        .flatten()
        .min();
        let save = keeping.as_ref().map(|keeping| keeping.next);
        // Not biased: a deadline that is due is taken at random against a batch of events, so a
        // flood of them can't keep the expiry from running.
        effects = tokio::select! {
            () = stop.cancelled() => break,
            received = events.recv_many(&mut batch, EVENTS) => {
                if received == 0 {
                    // Nothing tells it any more.
                    break;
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
            () = wait(save) => {
                if let Some(keeping) = &mut keeping {
                    keeping.save(&table).await;
                }
                publish = false;
                Effects::default()
            }
        };
        // A network that came lets the addresses of it that wait be taken again.
        if let Some(keeping) = &mut keeping
            && !keeping.restore.is_empty()
            && effects.changed
        {
            effects.merge(keeping.restore.release(&mut table, Instant::now()));
        }
    }
    if let Some(keeping) = &mut keeping {
        keeping.save(&table).await;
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
    async fn a_start_takes_again_what_the_stop_before_it_kept() {
        let folder = std::env::temp_dir().join(format!("ipv6ddns-run-keep-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("discovery.json");
        let _ = std::fs::remove_file(&file);
        let ipv4 = |last: u8| {
            Event::Seen(Sighting::now(
                Mac::new([0, 0x11, 0x22, 0x33, 0x44, last]),
                format!("192.168.1.{last}").parse().unwrap(),
                Origin::Protocol {
                    protocol: Protocol::Arp,
                    way: Way::Answered,
                    on: Interface::new("eth0"),
                },
            ))
        };

        let stop = CancellationToken::new();
        let (reports, mut hosts, _requests, _, task) = start_guarded(
            Config::default(),
            Guarding::default(),
            Some(file.clone()),
            stop.clone(),
        );
        reports.tell(ipv4(5)).await;
        hosts.changed_since(0).await.unwrap();
        // Nothing is written before the stop, nor before the first SAVE_EVERY.
        assert!(!file.exists());
        stop.cancel();
        task.await.unwrap();
        assert!(file.exists(), "the stop writes it");

        let stop = CancellationToken::new();
        let (_reports, mut hosts, _requests, _, task) = start_guarded(
            Config::default(),
            Guarding::default(),
            Some(file.clone()),
            stop.clone(),
        );
        let snapshot = hosts.changed_since(0).await.unwrap();
        assert_eq!(snapshot.address_count(), 1, "taken again at the start");
        stop.cancel();
        task.await.unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn it_stops_when_nothing_tells_it_any_more() {
        let (reports, _hosts, _requests, task) = start(Config::default(), CancellationToken::new());
        drop(reports);
        task.await.unwrap();
    }
}
