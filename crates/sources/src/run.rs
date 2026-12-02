//! The task of a source: it asks at once, and then every so often.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{Kept, Source};

/// How a source is doing, and what it gives now.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// The addresses it gives now: what it last told, and has not expired.
    pub addresses: BTreeSet<IpAddr>,
    /// The IPv6 prefix of its router's LAN, of a push source whose router sends it.
    pub prefix: Option<values::Prefix>,
    /// How many times it was asked, and how many of them something went wrong.
    pub asked: u64,
    pub failed: u64,
    /// The second, of the clock of the wall, it last answered without an error.
    pub last_success: Option<u64>,
    /// What went wrong the last time: none when nothing did.
    pub error: Option<String>,
    /// What it waits for, of a source of Home Assistant's while Home Assistant is not
    /// connected: what it gives meanwhile is what it last had.
    pub waiting: Option<Waiting>,
}

/// What a source waits for, and since when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waiting {
    /// What it waits for, as the report says it after "waiting for".
    pub what: String,
    /// The second, of the clock of the wall, it started to.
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

/// How long one asking may take: most of the time until the next, so that two never overlap,
/// and a minute at the most.
fn within(every: Duration) -> Duration {
    every
        .saturating_sub(Duration::from_secs(1))
        .max(every / 2)
        .min(Duration::from_secs(60))
}

/// Asks the source every `every`, and publishes what it gives, until `stop`. `changed` is
/// told each time its addresses do, as when one expires.
///
/// An error is logged when it starts, and when it is over: not each time while it lasts.
pub async fn run(
    name: String,
    mut source: Box<dyn Source>,
    every: Duration,
    lifetime: Duration,
    status: watch::Sender<Status>,
    changed: Arc<Notify>,
    stop: CancellationToken,
) {
    let mut kept = Kept::default();
    let mut ticks = interval(every);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut failing: Option<String> = None;
    loop {
        let expiry = kept.next_expiry(Instant::now());
        let asks = tokio::select! {
            () = stop.cancelled() => return,
            _ = ticks.tick() => true,
            () = async { match expiry { Some(at) => sleep_until(at).await, None => std::future::pending().await } } => false,
        };
        let mut now = status.borrow().clone();
        if asks {
            let outcome = tokio::select! {
                () = stop.cancelled() => return,
                outcome = source.ask(within(every)) => outcome,
            };
            kept.take(&outcome, lifetime, Instant::now());
            now.asked += 1;
            match (&outcome.error, &failing) {
                (Some(error), was) if was.as_ref() != Some(error) => {
                    warn!(source = %name, "source {name}: {error}: what it told before stays for its lifetime, and it is asked again every {} seconds", every.as_secs());
                }
                (None, Some(_)) => info!(source = %name, "source {name}: it answers again"),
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
        }
        let addresses = kept.addresses(Instant::now());
        let differs = addresses != now.addresses;
        if !asks && !differs {
            continue;
        }
        if !asks {
            warn!(source = %name, "source {name}: an address it told expired, and it has not told it again");
        }
        now.addresses = addresses;
        status.send_replace(now);
        if differs {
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

    #[tokio::test(start_paused = true)]
    async fn it_asks_at_once_and_again_and_what_it_told_expires() {
        let told = |ip: &str| Outcome {
            addresses: [ip.parse().unwrap()].into(),
            error: None,
        };
        let source = Fake(VecDeque::from([told("203.0.113.5"), told("203.0.113.6")]));
        let (tx, mut status) = watch::channel(Status::default());
        let (changed, stop) = (Arc::new(Notify::new()), CancellationToken::new());
        let every = Duration::from_secs(300);
        let task = tokio::spawn(run(
            "wan".into(),
            Box::new(source),
            every,
            every * 3,
            tx,
            Arc::clone(&changed),
            stop.clone(),
        ));
        let addresses = |status: &watch::Receiver<Status>| -> Vec<String> {
            status
                .borrow()
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect()
        };

        status.changed().await.unwrap();
        assert_eq!(addresses(&status), ["203.0.113.5"]);
        changed.notified().await;
        status.changed().await.unwrap();
        assert_eq!(
            addresses(&status),
            ["203.0.113.6"],
            "five minutes later, another"
        );

        // It fails from now on: the address stays for its lifetime, and then goes.
        status.changed().await.unwrap();
        assert_eq!(addresses(&status), ["203.0.113.6"]);
        assert_eq!(status.borrow().error.as_deref(), Some("no answer"));
        let start = Instant::now();
        status
            .wait_for(|status| status.addresses.is_empty())
            .await
            .unwrap();
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(600),
            "a lifetime after it was last told"
        );
        assert_eq!(status.borrow().failed, 3);

        stop.cancel();
        task.await.unwrap();
        assert_eq!(within(Duration::from_secs(300)), Duration::from_secs(60));
        assert_eq!(within(Duration::from_secs(10)), Duration::from_secs(9));
        assert_eq!(within(Duration::from_secs(1)), Duration::from_millis(500));
    }
}
