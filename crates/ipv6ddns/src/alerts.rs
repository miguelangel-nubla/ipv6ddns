//! The guard's alarms as they begin and end: logged, kept in the events, and sent to an Apprise API
//! server (which forwards them to any of its services) and to webhooks, as JSON. The report,
//! `/status.json`, the metrics and Home Assistant's device read the alarms from the state
//! themselves.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use config::alerts::{Notify, NotifyKind};
use discovery::guard::{Alarm, Guarded, Kind};
use serde_json::{Value, json};
use tokio::sync::{mpsc, watch};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::events::Events;
use crate::report::{Line, Mood, Role};

/// The waits before each retry of an undelivered message; it is given up after the last.
#[cfg(not(test))]
const AGAIN: [Duration; 3] = [
    Duration::from_secs(10),
    Duration::from_secs(60),
    Duration::from_secs(300),
];
#[cfg(test)]
const AGAIN: [Duration; 3] = [Duration::from_millis(10); 3];
/// The most messages that may wait for one target; past that, the newest is not sent.
const WAITING: usize = 64;
/// The most alarms of one kind sent in a burst; after that, one more per [`REFILL`]. A flood of
/// made-up routers or servers shows in the log and the report, not as as many messages.
const BURST: u32 = 5;
const REFILL: Duration = Duration::from_secs(10 * 60);

/// How much of one kind of alarm may still be sent.
struct Budget {
    left: u32,
    since: tokio::time::Instant,
    /// The alarms of this kind held back since the last one sent.
    held: u64,
}

impl Budget {
    fn new() -> Self {
        Self {
            left: BURST,
            since: tokio::time::Instant::now(),
            held: 0,
        }
    }

    /// Whether one more may be sent now, and if so, how many were held back before it.
    fn take(&mut self) -> Option<u64> {
        let now = tokio::time::Instant::now();
        while self.left < BURST && now.duration_since(self.since) >= REFILL {
            self.left += 1;
            self.since += REFILL;
        }
        if self.left == BURST {
            self.since = now;
        }
        if self.left == 0 {
            self.held += 1;
            return None;
        }
        self.left -= 1;
        Some(std::mem::take(&mut self.held))
    }
}

/// Whether an alarm began or ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    Began,
    Ended,
}

impl Change {
    const fn name(self) -> &'static str {
        match self {
            Self::Began => "began",
            Self::Ended => "ended",
        }
    }
}

/// The state of sending to one target, for the report.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Delivery {
    /// The target, with its secrets removed.
    pub told: String,
    pub sent: u64,
    /// The messages given up.
    pub failed: u64,
    /// The last failure, if the last try failed.
    pub error: Option<String>,
    pub last: Option<SystemTime>,
}

/// The state of sending to each target, shared with the report.
#[derive(Clone, Default)]
pub struct Deliveries(Arc<Mutex<Vec<Delivery>>>);

impl Deliveries {
    pub fn now(&self) -> Vec<Delivery> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn with(&self, at: usize, change: impl FnOnce(&mut Delivery)) {
        if let Some(delivery) = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(at)
        {
            change(delivery);
        }
    }
}

/// The known alarms, by kind and subject, as last seen.
type Known = HashMap<(Kind, String), Alarm>;

/// What began and ended between the known alarms and `now`, which then becomes the known state. An
/// active alarm that disappears (the guard keeps only so many) ends; one that ended and began again
/// between two checks ends and begins.
fn changes(known: &mut Known, now: &Guarded) -> Vec<(Change, Alarm)> {
    let mut out = Vec::new();
    for alarm in &now.alarms {
        let key = (alarm.kind, alarm.subject.clone());
        let was = known.insert(key, alarm.clone());
        match was {
            None if alarm.active => out.push((Change::Began, alarm.clone())),
            None => {}
            Some(mut was) if was.raised < alarm.raised => {
                if was.active {
                    was.active = false;
                    out.push((Change::Ended, was));
                }
                if alarm.active {
                    out.push((Change::Began, alarm.clone()));
                }
            }
            Some(was) if was.active && !alarm.active => out.push((Change::Ended, alarm.clone())),
            Some(_) => {}
        }
    }
    let gone: Vec<(Kind, String)> = known
        .keys()
        .filter(|(kind, subject)| {
            !now.alarms
                .iter()
                .any(|alarm| alarm.kind == *kind && alarm.subject == *subject)
        })
        .cloned()
        .collect();
    for key in gone {
        if let Some(mut was) = known.remove(&key)
            && was.active
        {
            was.active = false;
            out.push((Change::Ended, was));
        }
    }
    out
}

fn rfc3339(at: SystemTime) -> String {
    let seconds = at
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    crate::report::date(seconds)
}

/// The alarm's title, for a notification.
fn title(change: Change, alarm: &Alarm, host: &str) -> String {
    let ended = match change {
        Change::Began => "",
        Change::Ended => "Ended: ",
    };
    format!("{ended}{} on {host}", alarm.kind.title())
}

/// A notification's text for the alarm, mentioning the `held` alarms of its kind not sent before
/// it.
fn body(change: Change, alarm: &Alarm, held: u64) -> String {
    // The text says where it was seen; a subject that is only an address doesn't.
    let on = alarm
        .on
        .as_ref()
        .filter(|on| !alarm.subject.ends_with(&format!(" on {on}")))
        .map_or_else(String::new, |on| format!(" on {on}"));
    let held = match held {
        0 => String::new(),
        n => format!(" ({n} more of this kind, too many to send each, are in the report.)"),
    };
    let said = match change {
        Change::Began => format!("{}.", alarm.text),
        Change::Ended => format!(
            "{}{on}: not seen again since {} ({} times in all, the first at {}).",
            alarm.subject,
            rfc3339(alarm.last),
            alarm.count,
            rfc3339(alarm.first)
        ),
    };
    format!("{said}{held}")
}

/// The JSON posted to an Apprise API server's `/notify/KEY`.
fn apprise(change: Change, alarm: &Alarm, held: u64, host: &str, tags: Option<&str>) -> Value {
    let mut message = json!({
        "title": title(change, alarm, host),
        "body": body(change, alarm, held),
        "type": match change {
            Change::Began => "failure",
            Change::Ended => "success",
        },
    });
    if let Some(tags) = tags {
        message["tag"] = Value::String(tags.to_string());
    }
    message
}

/// The JSON posted to a webhook: every field of the alarm, for a program to read.
fn webhook(change: Change, alarm: &Alarm, held: u64, host: &str) -> Value {
    json!({
        "source": "ipv6ddns",
        "host": host,
        "state": change.name(),
        "kind": alarm.kind.name(),
        "title": title(change, alarm, host),
        "message": body(change, alarm, held),
        "held_before": held,
        "subject": alarm.subject,
        "interface": alarm.on,
        "text": alarm.text,
        "first": rfc3339(alarm.first),
        "last": rfc3339(alarm.last),
        "count": alarm.count,
    })
}

/// Posts one message to a target. Errors never include its URL, which may hold a key.
async fn post(http: &reqwest::Client, target: &Notify, message: &Value) -> Result<(), String> {
    let mut request = http.post(target.url.expose()).json(message);
    if let Some((user, password)) = &target.login {
        request = request.basic_auth(user.expose(), Some(password.expose()));
    }
    let answer = request
        .send()
        .await
        .map_err(|error| crate::events::short(&error.without_url().to_string()))?;
    let status = answer.status();
    if status.is_success() {
        return Ok(());
    }
    let said = answer.text().await.unwrap_or_default();
    let said = crate::events::one_line(said.trim());
    let said: String = said.chars().take(200).collect();
    Err(if said.is_empty() {
        format!("it answered {status}")
    } else {
        format!("it answered {status}: {said}")
    })
}

/// Sends a target's messages one at a time, so they arrive in order, retrying each after each wait
/// in [`AGAIN`].
async fn deliver(
    http: reqwest::Client,
    target: Notify,
    at: usize,
    deliveries: Deliveries,
    mut messages: mpsc::Receiver<Value>,
    stop: CancellationToken,
) {
    loop {
        let message = tokio::select! {
            () = stop.cancelled() => return,
            message = messages.recv() => match message {
                Some(message) => message,
                None => return,
            },
        };
        let mut waits = AGAIN.iter();
        loop {
            match post(&http, &target, &message).await {
                Ok(()) => {
                    deliveries.with(at, |delivery| {
                        delivery.sent += 1;
                        delivery.error = None;
                        delivery.last = Some(SystemTime::now());
                    });
                    break;
                }
                Err(error) => {
                    deliveries.with(at, |delivery| delivery.error = Some(error.clone()));
                    let Some(wait) = waits.next() else {
                        warn!(to = %target.told, "alerts: an alarm can't be sent to {}, and is given up: {error}", target.told);
                        deliveries.with(at, |delivery| delivery.failed += 1);
                        break;
                    };
                    info!(to = %target.told, "alerts: an alarm can't be sent to {} yet, tried again in {}s: {error}", target.told, wait.as_secs());
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(*wait) => {}
                    }
                }
            }
        }
    }
}

/// This machine's name, so messages say where they come from.
fn host() -> String {
    #[cfg(unix)]
    if let Ok(name) = nix::unistd::gethostname()
        && let Some(name) = name.to_str().filter(|name| !name.is_empty())
    {
        return name.to_string();
    }
    "ipv6ddns".to_string()
}

/// Follows the guard's alarms until `stop`: each one that begins or ends is logged, kept in the
/// events, and sent to each target in `notify`.
pub async fn run(
    mut guarded: watch::Receiver<Arc<Guarded>>,
    notify: Vec<Notify>,
    http: reqwest::Client,
    events: Events,
    deliveries: Deliveries,
    stop: CancellationToken,
) {
    let host = host();
    *deliveries.0.lock().unwrap_or_else(PoisonError::into_inner) = notify
        .iter()
        .map(|target| Delivery {
            told: target.told.clone(),
            ..Delivery::default()
        })
        .collect();
    let mut targets = Vec::new();
    for (at, target) in notify.into_iter().enumerate() {
        let (send, receive) = mpsc::channel(WAITING);
        tokio::spawn(deliver(
            http.clone(),
            target.clone(),
            at,
            deliveries.clone(),
            receive,
            stop.clone(),
        ));
        targets.push((target, send));
    }
    let mut known = Known::new();
    let mut budgets: HashMap<Kind, Budget> = HashMap::new();
    // The alarms whose beginning was sent, by kind, subject and how many times it began: their end
    // is sent too.
    let mut sent: std::collections::HashSet<(Kind, String, u64)> = std::collections::HashSet::new();
    let mut learning = guarded.borrow().learning;
    loop {
        let now = Arc::clone(&guarded.borrow_and_update());
        if learning && !now.learning && now.enabled {
            let allowed = |heard: &[discovery::guard::Heard]| {
                heard.iter().filter(|heard| heard.allowed).count()
            };
            info!(
                "alerts: the guard learned {} routers and {} DHCP servers: those heard from now on that aren't them are alarms",
                allowed(&now.routers),
                allowed(&now.dhcp_servers)
            );
        }
        learning = now.learning;
        for (change, alarm) in changes(&mut known, &now) {
            let on = alarm.on.clone().unwrap_or_default();
            let line = Line::new(format!("{}: ", alarm.kind.title()))
                .part(Role::Address, &alarm.subject)
                .text(match change {
                    Change::Began => format!(": {}", alarm.text),
                    Change::Ended => " ended".to_string(),
                });
            match change {
                Change::Began => {
                    warn!(kind = alarm.kind.name(), subject = %alarm.subject, %on, "alarm: {}: {}", alarm.kind.title(), alarm.text);
                    events.push(Mood::Fails, line);
                }
                Change::Ended => {
                    info!(kind = alarm.kind.name(), subject = %alarm.subject, %on, "alarm ended: {}: {}", alarm.kind.title(), alarm.subject);
                    events.push(Mood::Works, line);
                }
            }
            if targets.is_empty() {
                continue;
            }
            let key = (alarm.kind, alarm.subject.clone(), alarm.raised);
            let held = match change {
                Change::Began => {
                    let budget = budgets.entry(alarm.kind).or_insert_with(Budget::new);
                    match budget.take() {
                        Some(held) => {
                            sent.insert(key);
                            held
                        }
                        None => {
                            if budget.held == 1 {
                                warn!(
                                    kind = alarm.kind.name(),
                                    "alerts: too many alarms of {} to send each: the next are in the log and the report, and the next sent says how many",
                                    alarm.kind.title()
                                );
                            }
                            continue;
                        }
                    }
                }
                Change::Ended if sent.remove(&key) => 0,
                Change::Ended => continue,
            };
            for (target, send) in &targets {
                let message = match &target.kind {
                    NotifyKind::Apprise { tags } => {
                        apprise(change, &alarm, held, &host, tags.as_deref())
                    }
                    NotifyKind::Webhook => webhook(change, &alarm, held, &host),
                };
                if send.try_send(message).is_err() {
                    warn!(to = %target.told, "alerts: {} waits for {WAITING} alarms already: this one is not sent to it", target.told);
                }
            }
        }
        tokio::select! {
            () = stop.cancelled() => return,
            changed = guarded.changed() => if changed.is_err() {
                return;
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use values::Secret;

    fn alarm(subject: &str, raised: u64, active: bool) -> Alarm {
        let at = SystemTime::UNIX_EPOCH + Duration::from_secs(1_765_000_000);
        Alarm::example(
            Kind::RogueDhcp,
            subject,
            Some("eth0"),
            "02:00:00:00:00:66 offered 192.168.1.50",
            at,
            raised,
            active,
        )
    }

    fn guarded(alarms: Vec<Alarm>) -> Guarded {
        Guarded {
            enabled: true,
            alarms,
            ..Guarded::default()
        }
    }

    #[test]
    fn an_alarm_begins_once_ends_once_and_begins_again_when_it_is_raised_again() {
        let mut known = Known::new();
        let began = changes(&mut known, &guarded(vec![alarm("192.168.1.66", 1, true)]));
        assert_eq!(began.len(), 1);
        assert_eq!(began[0].0, Change::Began);
        // Seen again while active: nothing new.
        assert!(changes(&mut known, &guarded(vec![alarm("192.168.1.66", 1, true)])).is_empty());
        let ended = changes(&mut known, &guarded(vec![alarm("192.168.1.66", 1, false)]));
        assert_eq!(ended[0].0, Change::Ended);
        assert!(changes(&mut known, &guarded(vec![alarm("192.168.1.66", 1, false)])).is_empty());
        let again = changes(&mut known, &guarded(vec![alarm("192.168.1.66", 2, true)]));
        assert_eq!(again[0].0, Change::Began);
        // One that ended before it was known says nothing; one that disappears is forgotten, and
        // ends if it was active.
        let said = changes(&mut known, &guarded(vec![alarm("10.0.0.1", 1, false)]));
        let said: Vec<(Change, &str)> =
            said.iter().map(|(c, a)| (*c, a.subject.as_str())).collect();
        assert_eq!(said, [(Change::Ended, "192.168.1.66")]);
        assert!(known.keys().all(|(_, subject)| subject == "10.0.0.1"));
        // An active one that disappears ends; one that ended and began again between two checks
        // ends and begins.
        changes(&mut known, &guarded(vec![alarm("10.0.0.2", 1, true)]));
        let gone = changes(&mut known, &guarded(Vec::new()));
        assert_eq!(gone.len(), 1);
        assert_eq!((gone[0].0, gone[0].1.active), (Change::Ended, false));
        changes(&mut known, &guarded(vec![alarm("10.0.0.3", 1, true)]));
        let again = changes(&mut known, &guarded(vec![alarm("10.0.0.3", 2, true)]));
        let said: Vec<(Change, u64)> = again.iter().map(|(c, a)| (*c, a.raised)).collect();
        assert_eq!(said, [(Change::Ended, 1), (Change::Began, 2)]);
    }

    #[test]
    fn apprise_is_told_a_failure_then_a_success_with_its_tags() {
        let began = apprise(
            Change::Began,
            &alarm("192.168.1.66", 1, true),
            0,
            "nas",
            Some("security"),
        );
        assert_eq!(began["type"], "failure");
        assert_eq!(began["tag"], "security");
        assert_eq!(began["title"], "Rogue DHCP server on nas");
        assert_eq!(began["body"], "02:00:00:00:00:66 offered 192.168.1.50.");
        let ended = apprise(
            Change::Ended,
            &alarm("192.168.1.66", 1, false),
            0,
            "nas",
            None,
        );
        assert_eq!(ended["type"], "success");
        assert!(ended.get("tag").is_none());
        assert!(ended["title"].as_str().unwrap().starts_with("Ended: "));
    }

    #[test]
    fn a_webhook_is_told_every_field() {
        let message = webhook(Change::Began, &alarm("192.168.1.66", 1, true), 3, "nas");
        assert_eq!(message["state"], "began");
        assert_eq!(message["kind"], "rogue_dhcp");
        assert_eq!(message["subject"], "192.168.1.66");
        assert_eq!(message["interface"], "eth0");
        assert_eq!(message["count"], 1);
        assert_eq!(message["first"], "2025-12-06T05:46:40Z");
        assert_eq!(message["held_before"], 3);
        assert!(
            message["message"]
                .as_str()
                .unwrap()
                .contains("3 more of this kind")
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_kind_is_sent_five_at_once_then_one_each_ten_minutes_saying_how_many_were_held() {
        let mut budget = Budget::new();
        for _ in 0..BURST {
            assert_eq!(budget.take(), Some(0));
        }
        assert_eq!(budget.take(), None);
        assert_eq!(budget.take(), None);
        tokio::time::advance(REFILL).await;
        assert_eq!(budget.take(), Some(2));
        assert_eq!(budget.take(), None);
        // Once quiet long enough, it gets its full burst back.
        tokio::time::advance(REFILL * BURST).await;
        for _ in 0..BURST {
            assert!(budget.take().is_some());
        }
        assert_eq!(budget.take(), None);
    }

    /// A server that answers each request with `status`, and reports what it was sent.
    async fn server(statuses: Vec<u16>) -> (String, mpsc::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let (tell, told) = mpsc::channel(16);
        tokio::spawn(async move {
            for status in statuses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut read = Vec::new();
                let mut buffer = [0u8; 4096];
                // The headers, then as much of the body as they announce.
                loop {
                    let n = stream.read(&mut buffer).await.unwrap();
                    read.extend_from_slice(&buffer[..n]);
                    let text = String::from_utf8_lossy(&read).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|n| n.trim().parse::<usize>().unwrap())
                            })
                            .unwrap_or(0);
                        if read.len() >= end + 4 + length || n == 0 {
                            break;
                        }
                    }
                }
                let _ = tell.send(String::from_utf8_lossy(&read).to_string()).await;
                let answer = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 2\r\nconnection: close\r\n\r\nno"
                );
                stream.write_all(answer.as_bytes()).await.unwrap();
            }
        });
        (format!("127.0.0.1:{}", at.port()), told)
    }

    fn target(url: &str) -> Notify {
        config::alerts::notify(&Secret::new(url)).unwrap()
    }

    #[tokio::test]
    async fn an_alarm_is_posted_to_apprise_with_its_login_and_tried_again_after_a_failure() {
        let (at, mut told) = server(vec![500, 200]).await;
        let http = providers::Http::new().unwrap();
        let (guard, guarded) = watch::channel(Arc::new(Guarded {
            learning: true,
            ..Guarded::default()
        }));
        let deliveries = Deliveries::default();
        let stop = CancellationToken::new();
        tokio::spawn(run(
            guarded,
            vec![target(&format!("apprise://me:pw@{at}/abc?tags=security"))],
            http.client().clone(),
            Events::default(),
            deliveries.clone(),
            stop.clone(),
        ));
        tokio::task::yield_now().await;
        guard.send_replace(Arc::new(guarded_now()));
        let first = told.recv().await.unwrap();
        assert!(first.starts_with("POST /notify/abc HTTP/1.1"), "{first}");
        // me:pw
        assert!(
            first
                .to_ascii_lowercase()
                .contains("authorization: basic bwu6chc="),
            "{first}"
        );
        assert!(first.contains(r#""tag":"security""#), "{first}");
        let again = told.recv().await.unwrap();
        assert!(again.contains(r#""type":"failure""#));
        for _ in 0..100 {
            if deliveries.now()[0].sent == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let delivery = &deliveries.now()[0];
        assert_eq!(
            (delivery.sent, delivery.failed, &delivery.error),
            (1, 0, &None)
        );
        assert_eq!(delivery.told, format!("apprise://{at}"));
        stop.cancel();
    }

    fn guarded_now() -> Guarded {
        guarded(vec![alarm("192.168.1.66", 1, true)])
    }
}
