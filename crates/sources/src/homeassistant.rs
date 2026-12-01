//! The addresses in the state of an entity of Home Assistant's, or of its attribute: given
//! by Home Assistant when it connects and when the state changes, and not asked for.
//!
//! - An empty state is no address: what it had goes at once.
//! - While Home Assistant is away, or the entity has no value, as while its integration
//!   starts, the source waits: what it had stays for its lifetime.
//! - A state that is no address is an error, which keeps what it had too.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::{HomeAssistant, Kept, Outcome, Status};

/// How long Home Assistant may be connected without sending the entity's state, before that
/// is an error: it has no such entity, or the entity no such attribute.
const UNSENT: Duration = Duration::from_secs(30);

/// What a state is.
#[derive(Debug, PartialEq, Eq)]
enum Read {
    /// No value yet: the source waits.
    Waiting,
    Told(Outcome),
}

/// What a state of Home Assistant's tells: one or more addresses, with commas, semicolons or
/// spaces between.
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
                    "its state has {part:?}, which is not an address: the state is to be addresses alone, with commas or spaces between"
                )));
            }
        }
    }
    Read::Told(Outcome {
        addresses,
        error: None,
    })
}

/// A source of an entity of Home Assistant's.
pub struct Entity {
    name: String,
    pub entity: String,
    pub attribute: String,
    lifetime: Duration,
    kept: Mutex<Kept>,
    /// Whether the state was told since Home Assistant last connected.
    told: Mutex<bool>,
    status: watch::Sender<Status>,
    changed: Arc<Notify>,
    updated: Notify,
}

impl Entity {
    pub fn new(
        name: &str,
        settings: &HomeAssistant,
        lifetime: Duration,
        status: watch::Sender<Status>,
        changed: Arc<Notify>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            entity: settings.entity.clone(),
            attribute: settings.attribute.clone().unwrap_or_default(),
            lifetime,
            kept: Mutex::default(),
            told: Mutex::new(false),
            status,
            changed,
            updated: Notify::new(),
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
        let now = Instant::now();
        let outcome = match read(state) {
            Read::Waiting => {
                info!(source = %self.name, "source {}: {} is {state:?}, which is no value: it waits, and what it had stays for its lifetime", self.name, self.what());
                return;
            }
            Read::Told(outcome) => outcome,
        };
        if let Some(error) = &outcome.error {
            warn!(source = %self.name, "source {}: {}: {error}", self.name, self.what());
        }
        self.kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take(&outcome, self.lifetime, now);
        self.publish(now, Some(&outcome));
        self.updated.notify_one();
    }

    fn publish(&self, now: Instant, outcome: Option<&Outcome>) {
        let addresses = self
            .kept
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .addresses(now);
        let mut differs = false;
        self.status.send_modify(|status| {
            differs = status.addresses != addresses;
            status.addresses = addresses;
            if let Some(outcome) = outcome {
                status.asked += 1;
                status.failed += u64::from(outcome.error.is_some());
                status.error.clone_from(&outcome.error);
                if outcome.error.is_none() {
                    status.last_success = Some(
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map_or(0, |since| since.as_secs()),
                    );
                }
            }
        });
        if differs {
            self.changed.notify_one();
        }
    }

    /// Takes away what expires, and says when Home Assistant is connected and doesn't send
    /// the state, until `stop`.
    pub async fn run(
        self: Arc<Self>,
        mut connected: watch::Receiver<bool>,
        stop: CancellationToken,
    ) {
        let mut since: Option<Instant> = None;
        let mut said = false;
        loop {
            let now = Instant::now();
            let expiry = self
                .kept
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .next_expiry(now);
            let unsent = since
                .filter(|_| !said && !*self.told.lock().unwrap_or_else(PoisonError::into_inner))
                .map(|since| since + UNSENT);
            let next = [expiry, unsent].into_iter().flatten().min();
            tokio::select! {
                () = stop.cancelled() => return,
                () = self.updated.notified() => continue,
                changed = connected.changed() => {
                    if changed.is_err() {
                        return;
                    }
                    // Home Assistant sends every state again each time it connects.
                    if *connected.borrow_and_update() {
                        since = Some(Instant::now());
                        said = false;
                        *self.told.lock().unwrap_or_else(PoisonError::into_inner) = false;
                        info!(source = %self.name, "source {}: Home Assistant is connected", self.name);
                    } else {
                        since = None;
                        info!(source = %self.name, "source {}: Home Assistant is away: the source waits, and what it had stays for its lifetime", self.name);
                    }
                    continue;
                }
                () = async { match next { Some(at) => sleep_until(at).await, None => std::future::pending().await } } => {}
            }
            let now = Instant::now();
            if unsent.is_some_and(|at| at <= now) {
                said = true;
                let error = format!(
                    "Home Assistant has been connected {} seconds, and sent no state of {}: it has no such entity, or the entity no such attribute",
                    UNSENT.as_secs(),
                    self.what()
                );
                warn!(source = %self.name, "source {}: {error}", self.name);
                self.status.send_modify(|status| status.error = Some(error));
            }
            let before = self.status.borrow().addresses.clone();
            self.publish(now, None);
            if self.status.borrow().addresses != before {
                warn!(source = %self.name, "source {}: an address expired, as Home Assistant did not send it again within the lifetime", self.name);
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

    #[tokio::test(start_paused = true)]
    async fn it_waits_while_home_assistant_is_away_and_says_when_a_state_never_comes() {
        let settings = HomeAssistant {
            entity: "sensor.router_wan_ip".into(),
            attribute: None,
            lifetime: None,
        };
        let (tx, status) = watch::channel(Status::default());
        let entity = Entity::new(
            "wan",
            &settings,
            Duration::from_secs(900),
            tx,
            Arc::new(Notify::new()),
        );
        let (connected_tx, connected) = watch::channel(false);
        let stop = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&entity).run(connected, stop.clone()));
        let addresses = |status: &watch::Receiver<Status>| {
            status
                .borrow()
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };

        connected_tx.send(true).unwrap();
        tokio::task::yield_now().await;
        entity.tell("203.0.113.7");
        assert_eq!(addresses(&status), ["203.0.113.7"]);
        entity.tell("unavailable");
        assert_eq!(
            addresses(&status),
            ["203.0.113.7"],
            "a value it doesn't have yet is a wait"
        );
        entity.tell("");
        assert!(
            addresses(&status).is_empty(),
            "an empty state is no address"
        );
        entity.tell("203.0.113.8");

        // Home Assistant goes: the address stays for its lifetime, and then goes.
        connected_tx.send(false).unwrap();
        tokio::time::sleep(Duration::from_secs(899)).await;
        assert_eq!(addresses(&status), ["203.0.113.8"]);
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(addresses(&status).is_empty());

        // It comes back, and sends nothing of the entity.
        connected_tx.send(true).unwrap();
        tokio::time::sleep(Duration::from_secs(31)).await;
        assert!(
            status
                .borrow()
                .error
                .as_ref()
                .unwrap()
                .contains("sent no state of sensor.router_wan_ip")
        );
        stop.cancel();
        task.await.unwrap();
    }
}
