//! The addresses in a Home Assistant entity's state, or in one of its attributes: sent by Home
//! Assistant when it connects and when the state changes, never asked for.
//!
//! Nothing here expires with time: a state that doesn't change isn't sent again.
//!
//! - A new state replaces the old addresses at once. An empty state means no address.
//! - While the entity has no value, such as while its integration starts, the old addresses
//!   stay.
//! - While Home Assistant is disconnected, the old addresses stay, however long: Home Assistant
//!   sends every state again when it connects.
//! - A state that isn't an address, and a connection that sends no state for the entity, are
//!   errors, which keep the old addresses too.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{HomeAssistant, Outcome, Remembered, Status, Waiting};

/// How long Home Assistant may be connected without sending the entity's state before that is an
/// error: it has no such entity, or the entity has no such attribute.
const UNSENT: Duration = Duration::from_secs(30);

/// What a state is.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// No value yet: the source waits.
    Waiting,
    Told(Outcome),
}

/// The addresses in a Home Assistant state: one or more, separated by commas, semicolons or spaces.
fn read(state: &str) -> Read {
    let trimmed = state.trim();
    if ["unknown", "unavailable", "none"].contains(&trimmed.to_ascii_lowercase().as_str()) {
        return Read::Waiting;
    }
    let mut addresses = BTreeSet::new();
    for part in trimmed
        .split([',', ';', ' ', '\n', '\t'])
        .filter(|part| !part.is_empty())
    {
        match part.parse::<IpAddr>() {
            Ok(ip) => {
                addresses.insert(ip.to_canonical());
            }
            Err(_) => {
                return Read::Told(Outcome::failed(format!(
                    "its state has {part:?}, which is not an address: the state must hold only addresses, separated by commas or spaces"
                )));
            }
        }
    }
    Read::Told(Outcome {
        addresses,
        error: None,
    })
}

fn seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// A source from a Home Assistant entity.
pub struct Entity {
    name: String,
    pub entity: String,
    pub attribute: String,
    /// Whether the state was sent since Home Assistant last connected.
    told: Mutex<bool>,
    status: watch::Sender<Status>,
    changed: Arc<Notify>,
    /// Where its addresses are kept, with `remember`.
    remembered: Option<Remembered>,
}

impl Entity {
    /// The source, with the addresses it had before the start, from `remembered`: it gives those
    /// until Home Assistant sends the state again.
    pub fn new(
        name: &str,
        settings: &HomeAssistant,
        status: watch::Sender<Status>,
        changed: Arc<Notify>,
        remembered: Option<Remembered>,
    ) -> Arc<Self> {
        let before = remembered
            .as_ref()
            .map(Remembered::read)
            .unwrap_or_default();
        if !before.is_empty() {
            changed.notify_one();
        }
        // Until Home Assistant first connects, it waits.
        status.send_modify(|status| {
            status.waiting = Some(Waiting::home_assistant());
            status.addresses = before;
        });
        Arc::new(Self {
            name: name.to_string(),
            entity: settings.entity.clone(),
            attribute: settings.attribute.clone().unwrap_or_default(),
            told: Mutex::new(false),
            status,
            changed,
            remembered,
        })
    }

    fn what(&self) -> String {
        if self.attribute.is_empty() {
            self.entity.clone()
        } else {
            format!("{}, attribute {}", self.entity, self.attribute)
        }
    }

    /// Takes a state Home Assistant sent.
    pub fn tell(&self, state: &str) {
        *self.told.lock().unwrap_or_else(PoisonError::into_inner) = true;
        let outcome = match read(state) {
            Read::Waiting => {
                info!(source = %self.name, "source {}: {} is {state:?}, which has no value: the source waits, and keeps the addresses it had", self.name, self.what());
                return;
            }
            Read::Told(outcome) => outcome,
        };
        if let Some(error) = &outcome.error {
            warn!(source = %self.name, "source {}: {}: {error}", self.name, self.what());
        }
        let mut differs = false;
        self.status.send_modify(|status| {
            // A state that isn't an address keeps the old addresses.
            if outcome.error.is_none() {
                differs = status.addresses != outcome.addresses;
                status.addresses.clone_from(&outcome.addresses);
                status.last_success = Some(seconds_now());
            }
            status.asked += 1;
            status.failed += u64::from(outcome.error.is_some());
            status.error.clone_from(&outcome.error);
        });
        if differs {
            if let Some(remembered) = &self.remembered {
                remembered.write(&self.status.borrow().addresses);
            }
            self.changed.notify_one();
        }
    }

    /// Reports when Home Assistant is disconnected, and when it is connected but doesn't send the
    /// state, until `stop`.
    pub async fn run(
        self: Arc<Self>,
        mut connected: watch::Receiver<bool>,
        stop: CancellationToken,
    ) {
        // When Home Assistant connected, while it stays connected, and whether the missing state
        // was already reported.
        let mut since: Option<Instant> = None;
        let mut said = false;
        if *connected.borrow_and_update() {
            since = Some(Instant::now());
            self.status.send_modify(|status| status.waiting = None);
        }
        loop {
            let unsent = since.filter(|_| !said).map(|since| since + UNSENT);
            tokio::select! {
                () = stop.cancelled() => return,
                changed = connected.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    // Home Assistant sends every state again each time it connects.
                    if *connected.borrow_and_update() {
                        since = Some(Instant::now());
                        said = false;
                        *self.told.lock().unwrap_or_else(PoisonError::into_inner) = false;
                        self.status.send_modify(|status| status.waiting = None);
                        info!(source = %self.name, "source {}: Home Assistant is connected", self.name);
                    } else {
                        since = None;
                        self.status.send_modify(|status| {
                            status.waiting = Some(Waiting::home_assistant());
                        });
                        info!(source = %self.name, "source {}: Home Assistant is not connected: the source waits for it, and keeps the addresses it had", self.name);
                    }
                }
                () = async { match unsent { Some(at) => sleep_until(at).await, None => std::future::pending().await } } => {
                    said = true;
                    if !*self.told.lock().unwrap_or_else(PoisonError::into_inner) {
                        let error = format!(
                            "Home Assistant has been connected {} seconds without sending a state for {}: the entity, or its attribute, doesn't exist",
                            UNSENT.as_secs(),
                            self.what()
                        );
                        warn!(source = %self.name, "source {}: {error}", self.name);
                        self.status.send_modify(|status| status.error = Some(error));
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn a_state_is_addresses_or_no_value() {
        assert_eq!(
            read("203.0.113.7"),
            Read::Told(Outcome {
                addresses: set(&["203.0.113.7"]),
                error: None
            })
        );
        assert_eq!(
            read(" 203.0.113.7, 2001:db8::1;198.51.100.1 "),
            Read::Told(Outcome {
                addresses: set(&["203.0.113.7", "2001:db8::1", "198.51.100.1"]),
                error: None
            })
        );
        assert_eq!(
            read(""),
            Read::Told(Outcome::default()),
            "a cleared helper is no address"
        );
        assert_eq!(read(" \t "), Read::Told(Outcome::default()));
        assert_eq!(
            read("::ffff:192.0.2.1"),
            Read::Told(Outcome {
                addresses: set(&["192.0.2.1"]),
                error: None
            }),
            "an IPv4 address mapped is the IPv4 one"
        );
        for none in ["unknown", "unavailable", "None"] {
            assert_eq!(read(none), Read::Waiting, "{none}");
        }
        let Read::Told(outcome) = read("203.0.113.7, router") else {
            panic!()
        };
        assert!(
            outcome
                .error
                .unwrap()
                .contains("\"router\", which is not an address")
        );
    }

    struct Running {
        entity: Arc<Entity>,
        status: watch::Receiver<Status>,
        connected: watch::Sender<bool>,
        stop: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        fn start() -> Self {
            Self::start_with(None)
        }

        fn start_with(remembered: Option<Remembered>) -> Self {
            let settings = HomeAssistant {
                entity: "sensor.router_wan_ip".into(),
                attribute: None,
                remember: remembered.is_some(),
            };
            let (tx, status) = watch::channel(Status::default());
            let entity = Entity::new("wan", &settings, tx, Arc::new(Notify::new()), remembered);
            let (connected, receiver) = watch::channel(false);
            let stop = CancellationToken::new();
            let task = tokio::spawn(Arc::clone(&entity).run(receiver, stop.clone()));
            Self {
                entity,
                status,
                connected,
                stop,
                task,
            }
        }

        fn addresses(&self) -> Vec<String> {
            self.status
                .borrow()
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect()
        }

        async fn connect(&self, now: bool) {
            self.connected.send(now).unwrap();
            tokio::task::yield_now().await;
        }

        async fn end(self) {
            self.stop.cancel();
            self.task.await.unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_state_takes_the_place_of_the_last_and_stays_however_long() {
        let running = Running::start();
        running.connect(true).await;
        running.entity.tell("203.0.113.7");
        assert_eq!(running.addresses(), ["203.0.113.7"]);

        // No new state for hours: the address stays.
        tokio::time::sleep(Duration::from_secs(6 * 3600)).await;
        assert_eq!(running.addresses(), ["203.0.113.7"]);
        assert_eq!(running.status.borrow().error, None);

        for wait in ["unavailable", "unknown", "none"] {
            running.entity.tell(wait);
            assert_eq!(running.addresses(), ["203.0.113.7"], "{wait} is a wait");
        }
        running.entity.tell("203.0.113.7, router");
        assert_eq!(
            running.addresses(),
            ["203.0.113.7"],
            "a state that is no address keeps what it had"
        );
        assert!(running.status.borrow().error.is_some());

        running.entity.tell("203.0.113.8, 2001:db8::8");
        assert_eq!(running.addresses(), ["203.0.113.8", "2001:db8::8"]);
        assert_eq!(running.status.borrow().error, None);
        running.entity.tell("");
        assert!(
            running.addresses().is_empty(),
            "an empty state is no address"
        );
        running.end().await;
    }

    #[tokio::test(start_paused = true)]
    async fn while_home_assistant_is_not_connected_what_it_had_stays() {
        let running = Running::start();
        assert!(
            running.status.borrow().waiting.is_some(),
            "it waits for Home Assistant from the start"
        );
        running.connect(true).await;
        assert_eq!(running.status.borrow().waiting, None);
        running.entity.tell("203.0.113.7");

        // Home Assistant is gone for a day: the address stays, and the source says it is waiting.
        running.connect(false).await;
        let waiting = running.status.borrow().waiting.clone().unwrap();
        assert_eq!(waiting.what, "Home Assistant to connect");
        tokio::time::sleep(Duration::from_secs(86400)).await;
        assert_eq!(running.addresses(), ["203.0.113.7"]);
        assert_eq!(running.status.borrow().error, None);

        // It comes back with a new state, which replaces the old one.
        running.connect(true).await;
        assert_eq!(running.status.borrow().waiting, None);
        running.entity.tell("203.0.113.9");
        assert_eq!(running.addresses(), ["203.0.113.9"]);
        tokio::time::sleep(Duration::from_secs(60)).await;
        assert_eq!(running.status.borrow().error, None);

        // It goes and comes back with an empty state: no address.
        running.connect(false).await;
        running.connect(true).await;
        running.entity.tell("");
        assert!(running.addresses().is_empty());
        running.end().await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_connection_that_sends_no_state_is_an_error_and_keeps_what_it_had() {
        let running = Running::start();
        running.connect(true).await;
        running.entity.tell("203.0.113.7");
        running.connect(false).await;

        // It comes back and sends nothing for the entity.
        running.connect(true).await;
        tokio::time::sleep(Duration::from_secs(29)).await;
        assert_eq!(running.status.borrow().error, None);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(
            running
                .status
                .borrow()
                .error
                .as_ref()
                .unwrap()
                .contains("without sending a state for sensor.router_wan_ip")
        );
        assert_eq!(running.addresses(), ["203.0.113.7"]);

        // The state arrives late: the error is over.
        running.entity.tell("203.0.113.7");
        assert_eq!(running.status.borrow().error, None);
        running.end().await;
    }

    #[tokio::test(start_paused = true)]
    async fn what_it_told_before_the_start_stays_until_home_assistant_sends_the_state() {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-ha-remember-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        Remembered::new("wan", &folder).write(&["203.0.113.5".parse().unwrap()].into());

        let running = Running::start_with(Some(Remembered::new("wan", &folder)));
        assert_eq!(
            running.addresses(),
            ["203.0.113.5"],
            "at once, before Home Assistant connects"
        );
        assert!(running.status.borrow().waiting.is_some());

        running.entity.tell("203.0.113.9");
        assert_eq!(running.addresses(), ["203.0.113.9"]);
        assert_eq!(
            Remembered::new("wan", &folder).read(),
            ["203.0.113.9".parse().unwrap()].into(),
            "the new state is kept"
        );
        running.stop.cancel();
        running.task.await.unwrap();
        std::fs::remove_dir_all(&folder).unwrap();
    }
}
