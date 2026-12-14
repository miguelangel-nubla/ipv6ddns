//! A source's task: it asks at once, then periodically.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::{MissedTickBehavior, interval};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{Kept, Remembered, Source};

/// How a source is doing, and what it gives now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// The addresses it gives now: the last it gave for each family, kept while it fails.
    pub addresses: BTreeSet<IpAddr>,
    /// The IPv6 prefix of its router's LAN, for a push source whose router sends it.
    pub prefix: Option<values::Prefix>,
    /// How many times it was asked, and how many of those went wrong.
    pub asked: u64,
    pub failed: u64,
    /// The wall-clock second it last answered without an error.
    pub last_success: Option<u64>,
    /// What went wrong last time: `None` when nothing did.
    pub error: Option<String>,
    /// What it is waiting for, for a Home Assistant source while Home Assistant is disconnected:
    /// meanwhile it gives what it last had.
    pub waiting: Option<Waiting>,
}

/// What a source waits for, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// What it waits for, as the report shows it after "waiting for".
    pub what: String,
    /// The wall-clock second it started waiting.
    pub since: u64,
}

impl Waiting {
    /// Waiting for Home Assistant to connect, from now.
    pub fn home_assistant() -> Self {
        Self {
            what: "Home Assistant to connect".into(),
            since: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |since| since.as_secs()),
        }
    }
}

/// How long one ask may take: most of the time until the next, so two never overlap, and a minute
/// at most.
fn within(every: Duration) -> Duration {
    every
        .saturating_sub(Duration::from_secs(1))
        .max(every / 2)
        .min(Duration::from_secs(60))
}

/// Asks the source every `every` and publishes what it gives, until `stop`. `changed` is notified
/// each time its addresses change. Its addresses stay while it fails, however long: see [`Kept`].
///
/// An error is logged when it starts and when it ends, not on every failure in between.
///
/// With `remembered`, it starts with the addresses it had before the start, which a failing run
/// keeps too, and it writes them each time they change.
pub async fn run(
    name: String,
    mut source: Box<dyn Source>,
    every: Duration,
    status: watch::Sender<Status>,
    changed: Arc<Notify>,
    remembered: Option<Remembered>,
    stop: CancellationToken,
) {
    let mut kept = Kept::default();
    if let Some(remembered) = &remembered {
        let before = remembered.read();
        if !before.is_empty() {
            kept.take(&crate::Outcome {
                addresses: before,
                error: None,
            });
            status.send_modify(|status| status.addresses.clone_from(kept.addresses()));
            changed.notify_one();
        }
    }
    let mut ticks = interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut failing: Option<String> = None;
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = ticks.tick() => {}
        }
        let outcome = tokio::select! {
            () = stop.cancelled() => return,
            outcome = source.ask(within(every)) => outcome,
        };
        let differs = kept.take(&outcome);
        let mut now = status.borrow().clone();
        now.asked += 1;
        match (&outcome.error, &failing) {
            (Some(error), was) if was.as_ref() != Some(error) => {
                warn!(source = %name, "source {name}: {error}: it keeps its earlier addresses for what this run couldn't get, and is asked again every {} seconds", every.as_secs());
            }
            (None, Some(_)) => info!(source = %name, "source {name}: it works again"),
            _ => {}
        }
        now.failed += u64::from(outcome.error.is_some());
        if outcome.error.is_none() {
            now.last_success = Some(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs()),
            );
        }
        failing.clone_from(&outcome.error);
        now.error = outcome.error;
        now.addresses.clone_from(kept.addresses());
        status.send_replace(now);
        if differs {
            if let Some(remembered) = &remembered {
                remembered.write(kept.addresses());
            }
            changed.notify_one();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::*;
    use crate::Outcome;

    struct Fake(VecDeque<Outcome>);

    #[async_trait::async_trait]
    impl Source for Fake {
        async fn ask(&mut self, _: Duration) -> Outcome {
            self.0
                .pop_front()
                .unwrap_or_else(|| Outcome::failed("no answer"))
        }
    }

    fn told(list: &[&str], error: Option<&str>) -> Outcome {
        Outcome {
            addresses: list.iter().map(|ip| ip.parse().unwrap()).collect(),
            error: error.map(str::to_string),
        }
    }

    fn addresses(status: &watch::Receiver<Status>) -> Vec<String> {
        status
            .borrow()
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn it_asks_at_once_and_again_and_keeps_what_it_told_while_it_fails() {
        let source = Fake(VecDeque::from([
            told(&["203.0.113.5"], None),
            told(&["203.0.113.6"], None),
        ]));
        let (tx, mut status) = watch::channel(Status::default());
        let (changed, stop) = (Arc::new(Notify::new()), CancellationToken::new());
        let every = Duration::from_secs(300);
        let task = tokio::spawn(run(
            "wan".into(),
            Box::new(source),
            every,
            tx,
            Arc::clone(&changed),
            None,
            stop.clone(),
        ));

        status.changed().await.unwrap();
        assert_eq!(addresses(&status), ["203.0.113.5"]);
        changed.notified().await;
        status.changed().await.unwrap();
        assert_eq!(
            addresses(&status),
            ["203.0.113.6"],
            "five minutes later, another"
        );

        // It fails from now on, for days: the address stays, and the error is reported.
        let start = tokio::time::Instant::now();
        status
            .wait_for(|status| status.failed >= 3 * 24 * 12)
            .await
            .unwrap();
        assert!(start.elapsed() >= Duration::from_secs(3 * 24 * 3600 - 300));
        assert_eq!(addresses(&status), ["203.0.113.6"]);
        assert_eq!(status.borrow().error.as_deref(), Some("no answer"));

        stop.cancel();
        task.await.unwrap();
        assert_eq!(within(Duration::from_secs(300)), Duration::from_secs(60));
        assert_eq!(within(Duration::from_secs(10)), Duration::from_secs(9));
        assert_eq!(within(Duration::from_secs(1)), Duration::from_millis(500));
    }

    #[tokio::test(start_paused = true)]
    async fn a_run_that_fails_in_part_tells_the_part_it_could() {
        let source = Fake(VecDeque::from([
            told(&["203.0.113.5", "2001:db8::1"], None),
            Outcome::failed("no answer"),
            told(
                &["2001:db8::2"],
                Some("no service returned the IPv4 address"),
            ),
            told(
                &["203.0.113.6"],
                Some("no service returned the IPv6 address"),
            ),
            told(&["203.0.113.7"], None),
        ]));
        let (tx, mut status) = watch::channel(Status::default());
        let (changed, stop) = (Arc::new(Notify::new()), CancellationToken::new());
        let task = tokio::spawn(run(
            "wan".into(),
            Box::new(source),
            Duration::from_secs(60),
            tx,
            changed,
            None,
            stop.clone(),
        ));
        let mut seen = Vec::new();
        for _ in 0..5 {
            status.changed().await.unwrap();
            seen.push(addresses(&status));
        }
        assert_eq!(
            seen,
            [
                vec!["203.0.113.5", "2001:db8::1"],
                vec!["203.0.113.5", "2001:db8::1"],
                vec!["203.0.113.5", "2001:db8::2"],
                vec!["203.0.113.6", "2001:db8::2"],
                vec!["203.0.113.7"],
            ]
        );
        assert_eq!(status.borrow().error, None);
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn with_remember_a_start_has_what_it_told_before_while_it_fails() {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-run-remember-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        Remembered::new("wan", &folder).write(&["203.0.113.5".parse().unwrap()].into());

        let source = Fake(VecDeque::from([
            Outcome::failed("no answer"),
            told(&["203.0.113.6"], None),
        ]));
        let (tx, mut status) = watch::channel(Status::default());
        let (changed, stop) = (Arc::new(Notify::new()), CancellationToken::new());
        let task = tokio::spawn(run(
            "wan".into(),
            Box::new(source),
            Duration::from_secs(60),
            tx,
            Arc::clone(&changed),
            Some(Remembered::new("wan", &folder)),
            stop.clone(),
        ));
        status.wait_for(|status| status.asked == 1).await.unwrap();
        assert_eq!(
            addresses(&status),
            ["203.0.113.5"],
            "a first run that fails keeps it"
        );
        status.wait_for(|status| status.asked == 2).await.unwrap();
        assert_eq!(
            addresses(&status),
            ["203.0.113.6"],
            "one that works takes its place"
        );
        assert_eq!(
            Remembered::new("wan", &folder).read(),
            ["203.0.113.6".parse().unwrap()].into()
        );
        stop.cancel();
        task.await.unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }

    /// A source that hangs on its second ask, until it is stopped.
    struct Hangs(bool);

    #[async_trait::async_trait]
    impl Source for Hangs {
        async fn ask(&mut self, _: Duration) -> Outcome {
            if std::mem::replace(&mut self.0, true) {
                std::future::pending::<()>().await;
            }
            told(&["203.0.113.5"], None)
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_while_it_asks_is_no_failure() {
        let (tx, mut status) = watch::channel(Status::default());
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(
            "wan".into(),
            Box::new(Hangs(false)),
            Duration::from_secs(60),
            tx,
            Arc::new(Notify::new()),
            None,
            stop.clone(),
        ));
        status.changed().await.unwrap();
        // During the second ask.
        tokio::time::sleep(Duration::from_secs(90)).await;
        stop.cancel();
        task.await.unwrap();
        let status = status.borrow();
        assert_eq!((status.asked, status.failed), (1, 0));
        assert_eq!(status.error, None);
        assert_eq!(addresses_of(&status), ["203.0.113.5"]);
    }

    fn addresses_of(status: &Status) -> Vec<String> {
        status.addresses.iter().map(ToString::to_string).collect()
    }
}
