//! What the discovery sent and received, by interface and protocol: so that anyone can see it
//! is no burden to the network, and a test can hold it to a budget.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};

use tokio::time::Instant;

use crate::model::{Interface, Protocol};

/// How many seconds the recent sends are kept for.
const RECENT: u64 = 60;

/// The counts of one protocol on one interface, or of everything together.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub sent: u64,
    pub received: u64,
    /// The packets sent in the last minute.
    pub last_minute: u64,
    /// The most packets sent in one second since the start.
    pub busiest_second: u64,
}

#[derive(Debug, Default)]
struct Counter {
    sent: u64,
    received: u64,
    /// The sends of each of the last seconds that had any: the second, since the start, and how
    /// many.
    recent: VecDeque<(u64, u64)>,
    busiest_second: u64,
}

impl Counter {
    fn send(&mut self, second: u64) {
        self.sent += 1;
        match self.recent.back_mut() {
            Some((at, count)) if *at == second => *count += 1,
            _ => self.recent.push_back((second, 1)),
        }
        self.forget(second);
        let now = self.recent.back().map_or(0, |(_, count)| *count);
        self.busiest_second = self.busiest_second.max(now);
    }

    fn forget(&mut self, second: u64) {
        while self
            .recent
            .front()
            .is_some_and(|(at, _)| at + RECENT <= second)
        {
            self.recent.pop_front();
        }
    }

    fn counts(&mut self, second: u64) -> Counts {
        self.forget(second);
        Counts {
            sent: self.sent,
            received: self.received,
            last_minute: self.recent.iter().map(|(_, count)| count).sum(),
            busiest_second: self.busiest_second,
        }
    }
}

/// Where a packet went or came: an interface, or none for a DNS server, which is reached by
/// whatever route the system takes.
pub type Where = Option<Interface>;

#[derive(Debug)]
struct Inner {
    started: Instant,
    each: BTreeMap<(Option<String>, Protocol), Counter>,
    all: Counter,
}

/// The counts, shared by every task of the discovery and whoever reads them.
#[derive(Clone, Debug)]
pub struct Traffic(Arc<Mutex<Inner>>);

impl Default for Traffic {
    fn default() -> Self {
        Self::new()
    }
}

/// What was sent and received, as it is now.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// By interface, of none for a DNS server, and protocol.
    pub each: Vec<(Option<String>, Protocol, Counts)>,
    /// Of everything together: its busiest second is the most the network got from it at once.
    pub all: Counts,
}

impl Traffic {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(Inner {
            started: Instant::now(),
            each: BTreeMap::new(),
            all: Counter::default(),
        })))
    }

    fn with<T>(&self, f: impl FnOnce(&mut Inner, u64) -> T) -> T {
        let mut inner = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let second = Instant::now()
            .saturating_duration_since(inner.started)
            .as_secs();
        f(&mut inner, second)
    }

    /// A packet of `protocol` was sent `on`.
    pub fn sent(&self, on: Option<&Interface>, protocol: Protocol) {
        self.with(|inner, second| {
            let key = (on.map(|on| on.name().to_string()), protocol);
            inner.each.entry(key).or_default().send(second);
            inner.all.send(second);
        });
    }

    /// A packet of `protocol` came `on`.
    pub fn received(&self, on: Option<&Interface>, protocol: Protocol) {
        self.with(|inner, _| {
            let key = (on.map(|on| on.name().to_string()), protocol);
            inner.each.entry(key).or_default().received += 1;
            inner.all.received += 1;
        });
    }

    pub fn report(&self) -> Report {
        self.with(|inner, second| Report {
            each: inner
                .each
                .iter_mut()
                .map(|((on, protocol), counter)| (on.clone(), *protocol, counter.counts(second)))
                .collect(),
            all: inner.all.counts(second),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn it_counts_the_last_minute_and_the_busiest_second() {
        let traffic = Traffic::new();
        let eth0 = Interface::new("eth0");
        for _ in 0..5 {
            traffic.sent(Some(&eth0), Protocol::Arp);
        }
        traffic.received(Some(&eth0), Protocol::Arp);
        tokio::time::advance(Duration::from_secs(30)).await;
        traffic.sent(Some(&eth0), Protocol::Ndp);
        traffic.sent(None, Protocol::Dns);

        let report = traffic.report();
        assert_eq!(
            report.all,
            Counts {
                sent: 7,
                received: 1,
                last_minute: 7,
                busiest_second: 5
            }
        );
        assert_eq!(
            report.each,
            [
                (
                    None,
                    Protocol::Dns,
                    Counts {
                        sent: 1,
                        received: 0,
                        last_minute: 1,
                        busiest_second: 1
                    }
                ),
                (
                    Some("eth0".into()),
                    Protocol::Ndp,
                    Counts {
                        sent: 1,
                        received: 0,
                        last_minute: 1,
                        busiest_second: 1
                    }
                ),
                (
                    Some("eth0".into()),
                    Protocol::Arp,
                    Counts {
                        sent: 5,
                        received: 1,
                        last_minute: 5,
                        busiest_second: 5
                    }
                ),
            ]
        );

        // A minute after, the first five are no longer of the last minute, and still the
        // busiest second.
        tokio::time::advance(Duration::from_secs(31)).await;
        let report = traffic.report();
        assert_eq!(report.all.last_minute, 2);
        assert_eq!(report.all.busiest_second, 5);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(traffic.report().all.last_minute, 0);
    }
}
