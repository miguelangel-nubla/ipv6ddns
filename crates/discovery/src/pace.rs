//! How fast what the table asks goes out: the addresses to check before they expire, and those
//! heard of that have no MAC yet. Each comes when its own time does, but many can come at once,
//! as after the network was away, or from someone sending from many addresses: they are
//! spaced, and those past what waits are dropped.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep};
use tokio_util::sync::CancellationToken;

use crate::model::Request;

/// The time between two requests, of both families together: a hundred a second at most.
pub const PACE: Duration = Duration::from_millis(10);

/// How many requests wait to go out at most: forty seconds of them. The checks of an address
/// are minutes apart, so one that waits that long is still in time.
pub const WAITING: usize = 4096;

/// Gives each request of the table, and of the solicitation, to the protocol of its address's
/// family, one each [`PACE`] of both together. One past the [`WAITING`], or that a protocol
/// has no room for, is dropped: an address not asked again expires on time, and one solicited
/// is asked again at the next minute.
#[cfg_attr(
    not(any(target_os = "linux", target_vendor = "apple")),
    allow(dead_code, reason = "only these systems send what the table asks")
)]
pub(crate) async fn by_family(
    (mut requests, mut solicited): (mpsc::Receiver<Request>, mpsc::Receiver<Request>),
    ndp: mpsc::Sender<Request>,
    arp: mpsc::Sender<Request>,
    stop: CancellationToken,
) {
    let mut waiting: VecDeque<Request> = VecDeque::new();
    let mut pace = interval(PACE);
    pace.set_missed_tick_behavior(MissedTickBehavior::Delay);
    // Whether the solicitation still sends: without it, only the table does.
    let mut soliciting = true;
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            request = requests.recv() => match request {
                Some(request) if waiting.len() < WAITING => waiting.push_back(request),
                Some(_) => {}
                None => return,
            },
            request = solicited.recv(), if soliciting => match request {
                Some(request) if waiting.len() < WAITING => waiting.push_back(request),
                Some(_) => {}
                None => soliciting = false,
            },
            _ = pace.tick(), if !waiting.is_empty() => {
                let Some(request) = waiting.pop_front() else { continue };
                let (Request::Probe { ip, .. } | Request::Resolve { ip, .. }) = &request;
                let _ = if ip.is_ipv4() { &arp } else { &ndp }.try_send(request);
            }
        }
    }
}

/// How many packets an interface is sent at most each second, kept up: of everything that
/// asks on its own, the ARP sweep, the checks of the table, the solicitations and the pings
/// together, so that what each paces can't add up past it.
pub const EACH_SECOND: u32 = 80;

/// How many packets an interface can be sent at once, after it was quiet.
pub const BURST: u32 = 16;

/// What each interface may still be sent: a bucket of [`BURST`] packets, filled again at
/// [`EACH_SECOND`], one per interface. Every sender that asks on its own takes from it, and
/// one that finds it empty waits.
#[derive(Clone, Default)]
pub struct Budget {
    buckets: Arc<Mutex<HashMap<u32, Bucket>>>,
}

#[derive(Clone, Copy)]
struct Bucket {
    tokens: f64,
    at: Instant,
}

impl Budget {
    /// A budget with every interface's bucket full.
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes a packet for the interface of `index` at once, or returns how long until one is
    /// there.
    pub fn try_take(&self, index: u32) -> Result<(), Duration> {
        let now = Instant::now();
        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = buckets.entry(index).or_insert(Bucket {
            tokens: f64::from(BURST),
            at: now,
        });
        let rate = f64::from(EACH_SECOND);
        bucket.tokens = (bucket.tokens + now.duration_since(bucket.at).as_secs_f64() * rate)
            .min(f64::from(BURST));
        bucket.at = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            Ok(())
        } else {
            // At least a millisecond, so that a waiter can't spin on a rounding.
            Err(Duration::from_secs_f64((1.0 - bucket.tokens) / rate).max(Duration::from_millis(1)))
        }
    }

    /// Takes a packet for the interface of `index`, waiting for it as long as it takes.
    pub async fn take(&self, index: u32) {
        while let Err(wait) = self.try_take(index) {
            sleep(wait).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Interface;

    #[tokio::test(start_paused = true)]
    async fn an_interface_is_sent_its_burst_then_its_rate() {
        let budget = Budget::new();
        let began = Instant::now();
        for _ in 0..BURST {
            assert!(budget.try_take(1).is_ok());
        }
        assert!(budget.try_take(1).is_err(), "past the burst");
        // Another interface has its own.
        assert!(budget.try_take(2).is_ok());
        // Two senders on the same interface share its rate.
        let (first, second) = (budget.clone(), budget.clone());
        let one = tokio::spawn(async move {
            for _ in 0..EACH_SECOND {
                first.take(1).await;
            }
        });
        let two = tokio::spawn(async move {
            for _ in 0..EACH_SECOND {
                second.take(1).await;
            }
        });
        one.await.unwrap();
        two.await.unwrap();
        let elapsed = began.elapsed();
        // Twice the rate, the burst already spent: 160 / 80 s.
        assert!(elapsed >= Duration::from_millis(1990), "{elapsed:?}");
        assert!(elapsed <= Duration::from_millis(2100), "{elapsed:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn no_second_sends_an_interface_more_than_its_rate_and_burst() {
        let budget = Budget::new();
        let began = Instant::now();
        let mut each_second: HashMap<u64, u32> = HashMap::new();
        for _ in 0..1000 {
            budget.take(7).await;
            *each_second.entry(began.elapsed().as_secs()).or_default() += 1;
        }
        let busiest = each_second.values().max().copied().unwrap_or(0);
        assert!(busiest <= EACH_SECOND + BURST, "{busiest}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_goes_out_a_hundred_a_second() {
        let (tx, rx) = mpsc::channel(256);
        let (ndp_tx, mut ndp) = mpsc::channel(256);
        let (arp_tx, mut arp) = mpsc::channel(256);
        let stop = CancellationToken::new();
        let task = tokio::spawn(by_family(
            (rx, mpsc::channel(1).1),
            ndp_tx,
            arp_tx,
            stop.clone(),
        ));
        for last in 0..200u16 {
            let ip = if last % 2 == 0 {
                format!("2001:db8::{last:x}")
            } else {
                format!("192.0.2.{}", last % 250)
            };
            tx.send(Request::Resolve {
                ip: ip.parse().unwrap(),
                on: Interface::new("eth0"),
            })
            .await
            .unwrap();
        }
        let began = Instant::now();
        for _ in 0..100 {
            ndp.recv().await.unwrap();
            arp.recv().await.unwrap();
        }
        // The two hundred took two seconds.
        assert!(
            began.elapsed() >= Duration::from_millis(1990),
            "{:?}",
            began.elapsed()
        );
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn the_solicitations_share_the_pace_of_the_table() {
        let (table_tx, table_rx) = mpsc::channel(256);
        let (solicit_tx, solicit_rx) = mpsc::channel(256);
        let (ndp_tx, mut ndp) = mpsc::channel(256);
        let (arp_tx, _arp) = mpsc::channel(256);
        let stop = CancellationToken::new();
        let task = tokio::spawn(by_family(
            (table_rx, solicit_rx),
            ndp_tx,
            arp_tx,
            stop.clone(),
        ));
        for n in 0..100u16 {
            let request = Request::Resolve {
                ip: format!("2001:db8::{n:x}").parse().unwrap(),
                on: Interface::new("eth0"),
            };
            table_tx.send(request.clone()).await.unwrap();
            solicit_tx.send(request).await.unwrap();
        }
        // The solicitation ending leaves the table's going.
        drop(solicit_tx);
        let began = Instant::now();
        for _ in 0..200 {
            ndp.recv().await.unwrap();
        }
        assert!(
            began.elapsed() >= Duration::from_millis(1990),
            "{:?}",
            began.elapsed()
        );
        table_tx
            .send(Request::Resolve {
                ip: "2001:db8::ffff".parse().unwrap(),
                on: Interface::new("eth0"),
            })
            .await
            .unwrap();
        assert!(ndp.recv().await.is_some());
        stop.cancel();
        task.await.unwrap();
    }

    /// The worst a network of a thousand hosts makes the table ask: every address seen in the
    /// same instant, so that all their checks are due together, and none of them answering, so
    /// that each is checked as often as it can be before it expires.
    #[tokio::test(start_paused = true)]
    async fn a_thousand_hosts_seen_at_once_are_checked_within_the_budget() {
        use std::collections::HashMap;

        use crate::Mac;
        use crate::model::{Config, Event, Origin, Protocol, Sighting, Way};

        const HOSTS: u16 = 1000;
        let stop = CancellationToken::new();
        let (reports, hosts, requests, table) = crate::run::start(Config::default(), stop.clone());
        let (ndp_tx, mut ndp) = mpsc::channel(256);
        let (arp_tx, _arp) = mpsc::channel(256);
        let pacer = tokio::spawn(by_family(
            (requests, mpsc::channel(1).1),
            ndp_tx,
            arp_tx,
            stop.clone(),
        ));
        let began = Instant::now();
        let origin = Origin::Protocol {
            protocol: Protocol::Ndp,
            way: Way::Answered,
            on: Interface::new("eth0"),
        };
        for n in 0..HOSTS {
            let [high, low] = n.to_be_bytes();
            let mac = Mac::new([2, 0, 0, 0, high, low]);
            for prefix in ["2001:db8::", "fe80::"] {
                let ip = format!("{prefix}{n:x}").parse().unwrap();
                reports
                    .tell(Event::Seen(Sighting::now(mac, ip, origin.clone())))
                    .await;
            }
        }
        let addresses = usize::from(HOSTS) * 2;

        // What goes out, by the second it goes out in, for three hours.
        let mut each_second: HashMap<u64, u32> = HashMap::new();
        let mut each_address: HashMap<std::net::IpAddr, u32> = HashMap::new();
        let end = began + Duration::from_secs(3 * 3600);
        while let Ok(Some(request)) = tokio::time::timeout_at(end, ndp.recv()).await {
            *each_second.entry(began.elapsed().as_secs()).or_default() += 1;
            let (Request::Probe { ip, .. } | Request::Resolve { ip, .. }) = request;
            *each_address.entry(ip).or_default() += 1;
        }
        let busiest = each_second.values().max().copied().unwrap_or(0);
        assert!(busiest <= 100, "{busiest} in a second");
        // Each address is checked three times, none is dropped, and none more.
        assert_eq!(each_address.len(), addresses);
        assert!(
            each_address.values().all(|&checks| checks == 3),
            "{each_address:?}"
        );
        // And as none answered, every one expired.
        assert_eq!(hosts.now().address_count(), 0);

        stop.cancel();
        pacer.await.unwrap();
        table.await.unwrap();
    }
}
