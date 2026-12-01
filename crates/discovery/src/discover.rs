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
    /// The interfaces it runs on.
    pub interfaces: Selection,
    /// How often every host is asked for again, whether or not something is about to expire.
    pub rediscover: Duration,
}

impl Default for Settings {
    /// Every interface, and all the hosts asked for again three times in a lifetime.
    fn default() -> Self {
        Self {
            table: Config::default(),
            interfaces: Selection::default(),
            rediscover: Duration::from_secs(1200),
        }
    }
}

/// The discovery, running.
pub struct Discovery {
    /// The hosts, for whoever reads them.
    pub hosts: Hosts,
    /// Where anything else that finds hosts tells them: a plugin, or a test.
    pub reports: Reports,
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
        system::start(&settings, &reports, requests, &stop, &mut tasks)?;
        Ok(Self {
            hosts,
            reports,
            tasks,
        })
    }

    /// Waits for every task of the discovery to end, once its `stop` was cancelled.
    pub async fn stopped(mut self) {
        drop(self.reports);
        while self.tasks.join_next().await.is_some() {}
    }
}

#[cfg(target_os = "linux")]
mod system {
    use std::io;
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::sync::{mpsc, watch};
    use tokio::task::JoinSet;
    use tokio::time::sleep;
    use tokio_util::sync::CancellationToken;
    use tracing::warn;

    use super::Settings;
    use crate::links::{Change, Link, Links, Selection};
    use crate::model::Request;
    use crate::run::Reports;
    use crate::sys::{Icmp6Socket, watch_links};

    pub(super) fn start(
        settings: &Settings,
        reports: &Reports,
        requests: mpsc::Receiver<Request>,
        stop: &CancellationToken,
        tasks: &mut JoinSet<()>,
    ) -> io::Result<()> {
        let socket = Icmp6Socket::open().map_err(|error| {
            io::Error::new(error.kind(), format!("discovery: the ICMPv6 socket can't be opened: {error}. Run ipv6ddns as root, or with the capability CAP_NET_RAW"))
        })?;
        let (links_tx, links_rx) = watch::channel(Arc::new(Vec::new()));
        tasks.spawn(follow_links(
            settings.interfaces.clone(),
            reports.clone(),
            links_tx,
            stop.clone(),
        ));
        tasks.spawn(crate::ndp::run(
            socket,
            links_rx,
            reports.clone(),
            requests,
            settings.rediscover,
            stop.clone(),
        ));
        Ok(())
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

#[cfg(not(target_os = "linux"))]
mod system {
    use std::io;

    use tokio::sync::mpsc;
    use tokio::task::JoinSet;
    use tokio_util::sync::CancellationToken;

    use super::Settings;
    use crate::model::Request;
    use crate::run::Reports;

    /// Nothing of this system tells the table yet: it has what is reported to it.
    pub(super) fn start(
        _: &Settings,
        _: &Reports,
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
