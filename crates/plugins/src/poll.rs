//! The task of a plugin: it reads its router at once, and then every so often.

use std::time::Duration;

use discovery::{Reporter, Reports};
use tokio::sync::watch;
use tokio::time::{MissedTickBehavior, interval, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{Source, events};

/// How long one reading may take, with the connection and the login.
pub const READ_TIMEOUT: Duration = Duration::from_secs(30);

/// How a plugin is doing, for the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// How many times it read its router.
    pub readings: u64,
    /// How many neighbors the last reading had.
    pub neighbors: usize,
    pub leases: usize,
    /// Why the last reading failed: none when it did not.
    pub error: Option<String>,
}

/// Reads the router every `every`, and tells the discovery, until `stop`.
///
/// A reading that fails tells nothing, and removes nothing: what the last one told stays for
/// its lifetime, and the next is tried in its turn. An error is logged when it starts, and
/// when it is over: not at every reading while it lasts.
pub async fn run(
    mut source: Box<dyn Source>,
    by: Reporter,
    every: Duration,
    reports: Reports,
    status: watch::Sender<Status>,
    stop: CancellationToken,
) {
    let mut ticks = interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut failing: Option<String> = None;
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = ticks.tick() => {}
        }
        // A stop may drop a reading half-way: a reading only asks the router and writes
        // nothing, and the status and the events are told after it, so nothing is half-told.
        let read = tokio::select! {
            () = stop.cancelled() => return,
            read = timeout(READ_TIMEOUT, source.read()) => read,
        };
        let result = match read {
            Ok(Ok(report)) => Ok(report),
            Ok(Err(error)) => Err(error.to_string()),
            Err(_) => Err(format!(
                "it did not answer within {} seconds",
                READ_TIMEOUT.as_secs()
            )),
        };
        let mut now = status.borrow().clone();
        now.readings += 1;
        match result {
            Ok(report) => {
                if failing.take().is_some() {
                    info!(plugin = %by.name, "plugin {}: its router is read again", by.name);
                }
                now.neighbors = report.neighbors.len();
                now.leases = report.leases.len();
                now.error = None;
                for event in events(report, &by) {
                    reports.tell(event).await;
                }
            }
            Err(error) => {
                if failing.as_ref() != Some(&error) {
                    warn!(plugin = %by.name, "plugin {}: {error}: it is tried again every {} seconds", by.name, every.as_secs());
                }
                now.error = Some(error.clone());
                failing = Some(error);
            }
        }
        status.send_replace(now);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use discovery::Config;

    use super::*;
    use crate::{Error, Neighbor, Report};

    struct Fake(VecDeque<Result<Report, Error>>);

    #[async_trait::async_trait]
    impl Source for Fake {
        async fn read(&mut self) -> Result<Report, Error> {
            match self.0.pop_front() {
                Some(result) => result,
                None => std::future::pending().await,
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn it_reads_at_once_and_again_and_a_failure_removes_nothing() {
        let stop = CancellationToken::new();
        let (reports, mut hosts, _requests, table) =
            discovery::start(Config::default(), stop.clone());
        let neighbor = Neighbor {
            mac: crate::mac("2:0:0:0:0:9").unwrap(),
            ip: "2001:db8::9".parse().unwrap(),
        };
        let good = Report {
            neighbors: vec![neighbor],
            leases: Vec::new(),
        };
        let source = Fake(VecDeque::from([
            Ok(good),
            Err(Error("the router refused the password".into())),
        ]));
        let (status_tx, mut status) = watch::channel(Status::default());
        let every = Duration::from_secs(60);
        let plugin = tokio::spawn(run(
            Box::new(source),
            Reporter::plugin("router", "linux"),
            every,
            reports,
            status_tx,
            stop.clone(),
        ));

        status.changed().await.unwrap();
        assert_eq!(status.borrow().neighbors, 1);
        let snapshot = hosts.changed_since(0).await.unwrap();
        assert_eq!(snapshot.address_count(), 1);

        status.changed().await.unwrap();
        assert_eq!(
            status.borrow().error.as_deref(),
            Some("the router refused the password")
        );
        assert_eq!(hosts.now().address_count(), 1, "what was told stays");

        // The third reading never ends: it is given up after its time.
        status.changed().await.unwrap();
        assert_eq!(
            status.borrow().error.as_deref(),
            Some("it did not answer within 30 seconds")
        );
        assert_eq!(status.borrow().readings, 3);

        stop.cancel();
        plugin.await.unwrap();
        table.await.unwrap();
    }
}
