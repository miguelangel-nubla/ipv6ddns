//! The task of a zone: it owns the zone's [`Reconciler`], and is the only one to call the
//! zone's provider, one call at a time.

use std::sync::Arc;
use std::time::Duration;

use providers::{Provider, Values};
use tokio::sync::watch;
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_util::sync::CancellationToken;
use tracing::{debug, error, info, warn};
use values::Fqdn;

use crate::desired::Desired;
use crate::events::short;
use crate::reconcile::{NameStatus, Reconciler};
use crate::report::{Line, Mood, Role};

/// How long a whole update of a name may take, whatever its requests' own timeouts.
const UPDATE_TIMEOUT: Duration = Duration::from_secs(120);
/// How long an update that is running at the stop is waited for.
const STOP_GRACE: Duration = Duration::from_secs(10);

/// A zone's state, for the report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ZoneStatus {
    /// The zone's name in full: none, until its provider told it.
    pub zone: Option<Fqdn>,
    /// Why the zone's name could not be asked for, while it can't.
    pub error: Option<String>,
    pub names: Vec<NameStatus>,
}

/// What the task of a zone is given.
pub struct Zone {
    /// The name the configuration calls the zone.
    pub key: String,
    pub provider: Arc<dyn Provider>,
    pub debounce: Duration,
    pub retry: Duration,
    /// What every zone should have: this one reads its own.
    pub desired: watch::Receiver<Arc<Desired>>,
    pub status: watch::Sender<Arc<ZoneStatus>>,
    /// How many updates were asked for. Each is a pass of every name, though it came while the
    /// provider was being asked: the count is read once that is over.
    pub update_now: watch::Receiver<u64>,
    /// Where what was written, what failed and the warnings are told.
    pub events: crate::events::Events,
}

/// Keeps the zone as it should be, until `stop` is cancelled.
pub async fn run(mut zone: Zone, stop: CancellationToken) {
    let key = zone.key.clone();
    // The zone's name first: every name is in full before anything uses it. A provider that
    // must ask for it is asked again until it tells, so that a start needs no network.
    let mut failing = false;
    // It is not raced with the stop: each provider bounds its requests in time, so a stop
    // waits for one of them at the most.
    let origin = loop {
        match zone.provider.zone().await {
            Ok(origin) => break origin,
            Err(error) => {
                if !failing {
                    zone.events.push(
                        Mood::Fails,
                        Line::new("zone ").part(Role::Zone, &key).text(format!(
                            ": its name can't be asked of its provider: {}",
                            short(&error.to_string())
                        )),
                    );
                    failing = true;
                }
                warn!(zone = %key, %error, "the zone's name can't be asked of its provider: it is asked again in {:?}", zone.retry);
                zone.status.send_replace(Arc::new(ZoneStatus {
                    zone: None,
                    error: Some(error.to_string()),
                    names: Vec::new(),
                }));
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = sleep(zone.retry) => {}
                }
            }
        }
    };
    if failing {
        zone.events.push(
            Mood::Works,
            Line::new("zone ")
                .part(Role::Zone, &key)
                .text(": its name is ")
                .part(Role::Zone, origin.to_string()),
        );
    }
    let mut reconciler = Reconciler::new(origin.clone(), zone.debounce, zone.retry);
    let publish = |reconciler: &Reconciler| {
        zone.status.send_replace(Arc::new(ZoneStatus {
            zone: Some(origin.clone()),
            error: None,
            names: reconciler.status(),
        }));
    };
    let events = zone.events.clone();
    let took = |reconciler: &mut Reconciler, desired: &Desired| {
        if let Some(wanted) = desired.zones.get(&key) {
            for warning in reconciler.want(wanted, Instant::now()) {
                warn!(zone = %key, "{warning}");
                events.warn(crate::report::zone_warning(&key, &warning));
            }
        }
    };
    let current = Arc::clone(&zone.desired.borrow_and_update());
    took(&mut reconciler, &current);
    publish(&reconciler);

    // Whether anything can still ask for an update.
    let mut asks = true;
    loop {
        // After a stop, no update begins: the select below may find a name due as well.
        if stop.is_cancelled() {
            return;
        }
        let next = reconciler.next();
        tokio::select! {
            () = stop.cancelled() => return,
            changed = zone.desired.changed() => {
                if changed.is_err() {
                    return;
                }
                let current = Arc::clone(&zone.desired.borrow_and_update());
                took(&mut reconciler, &current);
            }
            asked = zone.update_now.changed(), if asks => match asked {
                Ok(()) => reconciler.update_now(Instant::now()),
                Err(_) => asks = false,
            },
            () = until(next) => {
                let Some((name, addresses)) = reconciler.take(Instant::now()) else { continue };
                // The report shows it being written.
                publish(&reconciler);
                debug!(zone = %key, %name, "making its records as they should be");
                let values = Values::Addresses(addresses.clone());
                let call = zone.provider.set(&name, &values);
                tokio::pin!(call);
                let too_long = |_| Err(providers::Error::new(format!("the update took longer than {UPDATE_TIMEOUT:?}")));
                let finished = tokio::select! {
                    result = timeout(UPDATE_TIMEOUT, &mut call) => Some(result.unwrap_or_else(too_long)),
                    () = stop.cancelled() => None,
                };
                // A stop waits a while for the update that is running, and no more.
                let result = match finished {
                    Some(result) => result,
                    None => timeout(STOP_GRACE, &mut call).await.unwrap_or_else(|_| Err(providers::Error::new("ipv6ddns stopped before the update ended"))),
                };
                match &result {
                    Ok(()) => {
                        let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
                        info!(zone = %key, %name, addresses = %list.join(" "), "updated");
                        let said = Line::empty().part(Role::Host, name.to_string()).text(" written in ").part(Role::Zone, &key).text(": ");
                        let said = if list.is_empty() { said.text("no address, its records removed") } else { said.list(Role::Address, &list, ", ") };
                        zone.events.push(Mood::Works, said);
                    }
                    Err(error) => {
                        error!(zone = %key, %name, %error, "the update failed");
                        zone.events.push(Mood::Fails, Line::new("writing ").part(Role::Host, name.to_string()).text(" in ").part(Role::Zone, &key).text(format!(" failed: {}", short(&error.to_string()))));
                    }
                }
                reconciler.done(&name, result, Instant::now());
            }
        }
        publish(&reconciler);
    }
}

/// Waits until the time, or for ever without one.
async fn until(at: Option<Instant>) {
    match at {
        Some(at) => sleep_until(at).await,
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::IpAddr;
    use std::sync::Mutex;

    use async_trait::async_trait;

    use super::*;
    use crate::desired::Wanted;

    /// A provider that keeps what it is given, takes a while, and fails when told to. It learns
    /// its zone late, as one that asks its server does.
    #[derive(Default)]
    struct Fake {
        records: Mutex<BTreeMap<String, BTreeSet<IpAddr>>>,
        calls: Mutex<Vec<String>>,
        failing: Mutex<bool>,
        zone_known: Mutex<bool>,
        running: Mutex<u32>,
    }

    #[async_trait]
    impl Provider for Fake {
        async fn zone(&self) -> Result<Fqdn, providers::Error> {
            if *self.zone_known.lock().unwrap() {
                Ok("example.com".parse().unwrap())
            } else {
                Err(providers::Error::new("no network"))
            }
        }

        async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), providers::Error> {
            let Values::Addresses(addresses) = values else {
                unreachable!()
            };
            {
                let mut running = self.running.lock().unwrap();
                assert_eq!(*running, 0, "one call at a time at a zone");
                *running += 1;
            }
            sleep(Duration::from_secs(2)).await;
            *self.running.lock().unwrap() -= 1;
            let list: Vec<String> = addresses.iter().map(ToString::to_string).collect();
            self.calls
                .lock()
                .unwrap()
                .push(format!("{name} = {}", list.join(" ")));
            if *self.failing.lock().unwrap() {
                return Err(providers::Error::new("the server can't be reached"));
            }
            self.records
                .lock()
                .unwrap()
                .insert(name.to_string(), addresses.clone());
            Ok(())
        }
    }

    struct Running {
        fake: Arc<Fake>,
        desired: watch::Sender<Arc<Desired>>,
        status: watch::Receiver<Arc<ZoneStatus>>,
        update_now: Arc<watch::Sender<u64>>,
        stop: CancellationToken,
        task: tokio::task::JoinHandle<()>,
        events: crate::events::Events,
    }

    fn start(zone_known: bool) -> Running {
        start_with(zone_known, Arc::new(watch::channel(0).0))
    }

    /// A zone told of the updates asked for by `update_now`, which others may share.
    fn start_with(zone_known: bool, update_now: Arc<watch::Sender<u64>>) -> Running {
        let fake = Arc::new(Fake::default());
        *fake.zone_known.lock().unwrap() = zone_known;
        let (desired, desired_rx) = watch::channel(Arc::new(Desired::default()));
        let (status_tx, status) = watch::channel(Arc::new(ZoneStatus::default()));
        let stop = CancellationToken::new();
        let events = crate::events::Events::default();
        let zone = Zone {
            key: "public".into(),
            provider: Arc::clone(&fake) as Arc<dyn Provider>,
            debounce: Duration::from_secs(10),
            retry: Duration::from_secs(60),
            desired: desired_rx,
            status: status_tx,
            update_now: update_now.subscribe(),
            events: events.clone(),
        };
        let task = tokio::spawn(run(zone, stop.clone()));
        Running {
            fake,
            desired,
            status,
            update_now,
            stop,
            task,
            events,
        }
    }

    fn ask_update(update_now: &watch::Sender<u64>) {
        update_now.send_modify(|count| *count += 1);
    }

    fn want(entries: &[(&str, &[&str], bool)]) -> Arc<Desired> {
        let names = entries
            .iter()
            .map(|(name, addresses, written)| {
                let wanted = Wanted {
                    addresses: addresses.iter().map(|a| a.parse().unwrap()).collect(),
                    written: *written,
                    tasks: BTreeSet::new(),
                    shadowed: false,
                };
                ((*name).to_string(), wanted)
            })
            .collect();
        Arc::new(Desired {
            zones: [("public".to_string(), names)].into(),
        })
    }

    fn calls(running: &Running) -> Vec<String> {
        std::mem::take(&mut *running.fake.calls.lock().unwrap())
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_is_written_after_its_debounce_and_again_when_it_changes() {
        let running = start(true);
        running
            .desired
            .send_replace(want(&[("nas", &["2001:db8::1"], true), ("www", &[], true)]));
        sleep(Duration::from_secs(9)).await;
        assert!(calls(&running).is_empty(), "within the debounce");
        sleep(Duration::from_secs(4)).await;
        assert_eq!(
            calls(&running),
            ["nas.example.com = 2001:db8::1"],
            "and nothing for the name without an address"
        );

        running.desired.send_replace(want(&[
            ("nas", &["2001:db8::2"], true),
            ("www", &["2001:db8::3"], true),
        ]));
        sleep(Duration::from_secs(15)).await;
        assert_eq!(
            calls(&running),
            [
                "nas.example.com = 2001:db8::2",
                "www.example.com = 2001:db8::3"
            ],
            "one after the other"
        );
        let status = running.status.borrow().clone();
        assert_eq!(status.zone.as_ref().unwrap().as_str(), "example.com");
        assert_eq!(status.names.len(), 2);
        assert!(
            status
                .names
                .iter()
                .all(|n| n.error.is_none() && n.updated.is_some() && n.due.is_none())
        );
        running.stop.cancel();
        running.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_provider_that_learns_its_zone_late_is_waited_for() {
        let running = start(false);
        // Two spellings of one name, told before the zone is known.
        running.desired.send_replace(want(&[
            ("nas", &["2001:db8::1"], true),
            ("nas.example.com", &["2001:db8::2"], true),
        ]));
        sleep(Duration::from_secs(100)).await;
        assert!(calls(&running).is_empty());
        assert_eq!(running.status.borrow().error.as_deref(), Some("no network"));

        *running.fake.zone_known.lock().unwrap() = true;
        sleep(Duration::from_secs(60)).await;
        assert_eq!(
            calls(&running),
            ["nas.example.com = 2001:db8::1 2001:db8::2"],
            "one name, from its first update on"
        );
        assert_eq!(running.status.borrow().error, None);
        running.stop.cancel();
        running.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_that_fails_is_tried_again_and_one_asked_for_goes_past_the_wait() {
        let running = start(true);
        *running.fake.failing.lock().unwrap() = true;
        running
            .desired
            .send_replace(want(&[("nas", &["2001:db8::1"], true)]));
        sleep(Duration::from_secs(11)).await;
        assert!(
            running.status.borrow().names[0].writing,
            "the report shows it being written"
        );
        sleep(Duration::from_secs(2)).await;
        assert_eq!(calls(&running).len(), 1);
        assert_eq!(
            running.status.borrow().names[0].error.as_deref(),
            Some("the server can't be reached")
        );
        assert_eq!(
            running.status.borrow().names[0].waits,
            Some(crate::reconcile::Why::Retry)
        );
        assert_eq!(
            running.events.recent()[0].text(),
            "writing nas.example.com in public failed: the server can't be reached"
        );
        sleep(Duration::from_secs(50)).await;
        assert!(calls(&running).is_empty(), "not before the retry");
        sleep(Duration::from_secs(15)).await;
        assert_eq!(calls(&running).len(), 1, "at the retry");

        *running.fake.failing.lock().unwrap() = false;
        ask_update(&running.update_now);
        sleep(Duration::from_secs(3)).await;
        assert_eq!(
            calls(&running),
            ["nas.example.com = 2001:db8::1"],
            "asked for: past the retry"
        );
        assert_eq!(
            running.events.recent()[0].text(),
            "nas.example.com written in public: 2001:db8::1"
        );
        assert_eq!(
            running.fake.records.lock().unwrap()["nas.example.com"].len(),
            1
        );
        running.stop.cancel();
        running.task.await.unwrap();
    }

    /// An update asked for while a zone's provider is being asked is not lost: each zone makes
    /// a pass once its own is over.
    #[tokio::test(start_paused = true)]
    async fn an_update_asked_for_during_a_pass_is_made_by_every_zone() {
        let update_now = Arc::new(watch::channel(0).0);
        let zones = [
            start_with(true, Arc::clone(&update_now)),
            start_with(true, Arc::clone(&update_now)),
        ];
        for (zone, address) in zones.iter().zip(["2001:db8::1", "2001:db8::2"]) {
            zone.desired
                .send_replace(want(&[("nas", &[address], true)]));
        }
        // Past the debounce, both providers are being asked: each takes two seconds.
        sleep(Duration::from_secs(11)).await;
        assert!(
            zones
                .iter()
                .all(|zone| *zone.fake.running.lock().unwrap() == 1)
        );
        ask_update(&update_now);
        sleep(Duration::from_secs(10)).await;
        for (zone, address) in zones.iter().zip(["2001:db8::1", "2001:db8::2"]) {
            let line = format!("nas.example.com = {address}");
            assert_eq!(
                calls(zone),
                [line.clone(), line],
                "the pass, and the one asked for"
            );
        }
        for zone in zones {
            zone.stop.cancel();
            zone.task.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_of_a_template_is_removed_when_its_host_goes() {
        let running = start(true);
        running
            .desired
            .send_replace(want(&[("printer", &["fd00::1"], false)]));
        sleep(Duration::from_secs(13)).await;
        running.desired.send_replace(want(&[]));
        sleep(Duration::from_secs(13)).await;
        assert_eq!(
            calls(&running),
            ["printer.example.com = fd00::1", "printer.example.com = "]
        );
        assert!(running.status.borrow().names.is_empty(), "and forgotten");
        running.stop.cancel();
        running.task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_stop_waits_for_the_update_that_is_running() {
        let running = start(true);
        running
            .desired
            .send_replace(want(&[("nas", &["2001:db8::1"], true)]));
        sleep(Duration::from_secs(11)).await;
        // The provider is being asked: it takes two seconds.
        running.stop.cancel();
        let fake = Arc::clone(&running.fake);
        running.task.await.unwrap();
        assert_eq!(
            *fake.calls.lock().unwrap(),
            ["nas.example.com = 2001:db8::1"],
            "the update that ran was let end"
        );
    }
}
