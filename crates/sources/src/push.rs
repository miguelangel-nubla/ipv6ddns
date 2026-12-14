//! The addresses a router sends, as it would to a DynDNS service: they are not asked for,
//! and stay until the next update, however far, or for a lifetime where one is written.
//! They are kept in a file, so that a restart loses none: a router may send its address only
//! when it changes.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use values::{Prefix, Secret, Span};

use crate::Status;

/// The addresses a router sends, as it would to a DynDNS service, to the web server's
/// `/nic/update`, a script puts at `/push/<source>`, or a dynamic update of a resolver sends:
/// the name it sends is the source's.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// What the router sends as its password, or a script as its token: the name it sends is
    /// the source's. Without it, the source takes the updates of a key alone, and none at the
    /// web server.
    #[serde(default)]
    pub password: Option<Secret>,
    /// How long an address stays without being sent again: until the next update, without it,
    /// as some routers send only when the address changes.
    #[serde(default)]
    pub lifetime: Option<Span>,
}

#[derive(Default)]
struct Sent {
    /// Each address, and when it expires: never, of none.
    addresses: BTreeMap<IpAddr, Option<Instant>>,
    /// The IPv6 prefix of the router's LAN, where the router sends it.
    prefix: Option<(Prefix, Option<Instant>)>,
    /// When each was sent, by the clock of the wall: what the file has.
    at: BTreeMap<IpAddr, u64>,
    prefix_at: u64,
    updates: u64,
    /// The second, of the clock of the wall, anything was last sent: none, of a source sent
    /// nothing since its file was first written.
    last: Option<u64>,
    /// When the source has had nothing sent for its whole lifetime, of one with a lifetime
    /// that was sent anything: it fails from then.
    lapses: Option<Instant>,
}

/// What the file of a push source has: each address and the prefix, with the second it was sent.
#[derive(Default, Serialize, Deserialize)]
struct Kept {
    #[serde(default)]
    addresses: BTreeMap<IpAddr, u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prefix: Option<Prefix>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prefix_at: Option<u64>,
    /// When anything was last sent: kept apart, as an update that took every address away
    /// leaves none to tell it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last: Option<u64>,
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Writes a file whole, or not at all: beside it first, and then in its place. No one else
/// reads it.
pub(crate) fn write_whole(file: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let beside = file.with_extension("json.new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&beside).and_then(|mut written| {
        written.write_all(text.as_bytes())?;
        written.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&beside, file));
    // What failed leaves nothing beside.
    if result.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    result
}

/// A time as a lifetime is written: `15m`, `1h30m`, `2d4h`, `40s`.
fn written(time: Duration) -> String {
    let seconds = time.as_secs();
    let (days, hours, minutes, rest) = (
        seconds / 86400,
        seconds % 86400 / 3600,
        seconds % 3600 / 60,
        seconds % 60,
    );
    let mut text = String::new();
    for (value, unit) in [(days, "d"), (hours, "h"), (minutes, "m"), (rest, "s")] {
        if value > 0 {
            text.push_str(&format!("{value}{unit}"));
        }
    }
    if text.is_empty() { "0s".into() } else { text }
}

impl Sent {
    fn addresses(&self, now: Instant) -> BTreeSet<IpAddr> {
        let lasts = |until: &Option<Instant>| until.is_none_or(|until| until > now);
        self.addresses
            .iter()
            .filter(|(_, until)| lasts(until))
            .map(|(ip, _)| *ip)
            .collect()
    }

    fn prefix(&self, now: Instant) -> Option<Prefix> {
        self.prefix
            .filter(|(_, until)| until.is_none_or(|until| until > now))
            .map(|(prefix, _)| prefix)
    }

    fn next_expiry(&self, now: Instant) -> Option<Instant> {
        self.addresses
            .values()
            .copied()
            .chain(self.prefix.map(|(_, until)| until))
            .chain([self.lapses])
            .flatten()
            .filter(|until| *until > now)
            .min()
    }
}

/// A push source: what the web server gives the updates of its name to.
pub struct Push {
    name: String,
    password: Option<Secret>,
    lifetime: Option<Duration>,
    sent: Mutex<Sent>,
    /// Where what was sent is kept.
    file: PathBuf,
    status: watch::Sender<Status>,
    /// Told when what the source gives changed.
    changed: Arc<Notify>,
    /// Told at each update, so that the wait for the next expiry starts again.
    updated: Notify,
}

impl Push {
    /// The source, with what its file has of before: what has not expired since. `folder` is
    /// where the file is, `push-<name>.json`.
    pub fn new(
        name: &str,
        settings: &Settings,
        folder: &Path,
        status: watch::Sender<Status>,
        changed: Arc<Notify>,
    ) -> Result<Arc<Self>, String> {
        let file = folder.join(format!("push-{name}.json"));
        let lifetime = settings.lifetime.map(|span| span.0);
        let mut sent = Sent::default();
        match std::fs::read_to_string(&file) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(format!(
                    "the file of what its router sent, {}, can't be read: {error}",
                    file.display()
                ));
            }
            // 0.31 wrote a file of this name with the addresses as a list: what it has is
            // passed over, as the migration page says, and the router's next update writes
            // over it. A file of another shape is still refused, as no one knows what it lost.
            Ok(text)
                if serde_json::from_str::<serde_json::Value>(&text)
                    .is_ok_and(|kept| kept["addresses"].is_array()) =>
            {
                warn!(source = %name, "source {name}: the file of what its router sent, {}, is of ipv6ddns 0.31, and is passed over: the router's next update fills it again", file.display());
            }
            Ok(text) => {
                let kept: Kept = serde_json::from_str(&text)
                    .map_err(|error| format!("the file of what its router sent, {}, is not as ipv6ddns writes it: {error}. Remove it, and the router's next update fills it again", file.display()))?;
                let (now, wall) = (Instant::now(), seconds_now());
                // What is left of a lifetime, of what was sent that long ago: none, of one over.
                let until = |at: u64| match lifetime {
                    None => Some(None),
                    Some(lifetime) => lifetime
                        .checked_sub(Duration::from_secs(wall.saturating_sub(at)))
                        .filter(|left| !left.is_zero())
                        .map(|left| Some(now + left)),
                };
                sent.last = kept
                    .addresses
                    .values()
                    .copied()
                    .chain(kept.prefix_at)
                    .chain(kept.last)
                    .max();
                sent.lapses = sent.last.and_then(|last| {
                    let lifetime = lifetime?;
                    let ago = Duration::from_secs(wall.saturating_sub(last));
                    Some(now + lifetime.saturating_sub(ago))
                });
                for (ip, at) in kept.addresses {
                    if let Some(until) = until(at) {
                        sent.addresses.insert(ip.to_canonical(), until);
                        sent.at.insert(ip.to_canonical(), at);
                    }
                }
                if let (Some(prefix), Some(at)) = (kept.prefix, kept.prefix_at)
                    && let Some(until) = until(at)
                {
                    sent.prefix = Some((prefix, until));
                    sent.prefix_at = at;
                }
            }
        }
        let push = Arc::new(Self {
            name: name.to_string(),
            password: settings.password.clone(),
            lifetime,
            sent: Mutex::new(sent),
            file,
            status,
            changed,
            updated: Notify::new(),
        });
        {
            let sent = push.sent.lock().unwrap_or_else(PoisonError::into_inner);
            if !sent.addresses.is_empty() {
                let kept: Vec<String> = sent.addresses.keys().map(ToString::to_string).collect();
                info!(source = %name, "source {name}: {} kept from before the restart", kept.join(", "));
            }
            push.publish(&sent, Instant::now());
        }
        Ok(push)
    }

    /// Writes what was sent to the file. One that can't be written loses nothing now: only at
    /// the next restart, and the log says so.
    fn keep(&self, sent: &Sent, now: Instant) {
        let lasts = |until: &Option<Instant>| until.is_none_or(|until| until > now);
        let kept = Kept {
            addresses: sent
                .addresses
                .iter()
                .filter(|(_, until)| lasts(until))
                .map(|(ip, _)| (*ip, sent.at.get(ip).copied().unwrap_or_default()))
                .collect(),
            prefix: sent.prefix(now),
            prefix_at: sent.prefix(now).map(|_| sent.prefix_at),
            last: sent.last,
        };
        let written = serde_json::to_string(&kept)
            .map_err(std::io::Error::other)
            .and_then(|text| write_whole(&self.file, &text));
        if let Err(error) = written {
            warn!(source = %self.name, "source {}: what its router sent can't be kept in {}: {error}. A restart loses it until the router sends it again: is state_dir a folder ipv6ddns can write?", self.name, self.file.display());
        }
    }

    /// Whether that is the source's password: compared whole, however early it differs.
    pub fn accepts(&self, password: &str) -> bool {
        let Some(own) = &self.password else {
            return false;
        };
        let (given, own) = (password.as_bytes(), own.expose().as_bytes());
        let mut differs = u8::from(given.len() != own.len());
        for (i, byte) in own.iter().enumerate() {
            differs |= byte ^ given.get(i).copied().unwrap_or(0);
        }
        differs == 0 && !own.is_empty()
    }

    /// The addresses it gives now, IPv4 first.
    pub fn addresses(&self) -> BTreeSet<IpAddr> {
        self.sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .addresses(Instant::now())
    }

    /// Takes an update: the addresses replace those of the families they are of, and those of
    /// the other family stay, as routers send each family apart. It returns whether what the
    /// source gives changed.
    pub fn update(&self, addresses: &[IpAddr], prefix: Option<Prefix>) -> bool {
        let now = Instant::now();
        let until = self.lifetime.map(|lifetime| now + lifetime);
        let mut sent = self.sent.lock().unwrap_or_else(PoisonError::into_inner);
        let before = (sent.addresses(now), sent.prefix(now));
        let addresses: BTreeSet<IpAddr> = addresses.iter().map(IpAddr::to_canonical).collect();
        let (v4, v6) = (
            addresses.iter().any(IpAddr::is_ipv4),
            addresses.iter().any(IpAddr::is_ipv6),
        );
        sent.addresses
            .retain(|ip, _| if ip.is_ipv4() { !v4 } else { !v6 });
        let wall = seconds_now();
        for ip in addresses {
            sent.addresses.insert(ip, until);
            sent.at.insert(ip, wall);
        }
        let there: BTreeSet<IpAddr> = sent.addresses.keys().copied().collect();
        sent.at.retain(|ip, _| there.contains(ip));
        if let Some(prefix) = prefix {
            sent.prefix = Some((prefix, until));
            sent.prefix_at = wall;
        }
        sent.updates += 1;
        sent.last = Some(wall);
        sent.lapses = until;
        let after = (sent.addresses(now), sent.prefix(now));
        self.publish(&sent, now);
        self.keep(&sent, now);
        drop(sent);
        self.updated.notify_one();
        before != after
    }

    /// Takes a key's update, which says what changes and leaves the rest as it is: `change` is
    /// given the addresses the source has now, whoever sent them, and returns those it is to
    /// have and those the update sent, whose lifetime starts again. The others that stay keep
    /// theirs. Nothing else changes the source between: an error of `change` leaves it as it
    /// was. It returns whether what the source gives changed.
    pub fn change<E>(
        &self,
        change: impl FnOnce(&BTreeSet<IpAddr>) -> Result<(BTreeSet<IpAddr>, BTreeSet<IpAddr>), E>,
    ) -> Result<bool, E> {
        let now = Instant::now();
        let until = self.lifetime.map(|lifetime| now + lifetime);
        let mut sent = self.sent.lock().unwrap_or_else(PoisonError::into_inner);
        let before = sent.addresses(now);
        let (after, renewed) = change(&before)?;
        let wall = seconds_now();
        let after: BTreeSet<IpAddr> = after.iter().map(IpAddr::to_canonical).collect();
        let renewed: BTreeSet<IpAddr> = renewed.iter().map(IpAddr::to_canonical).collect();
        sent.addresses.retain(|ip, _| after.contains(ip));
        sent.at.retain(|ip, _| after.contains(ip));
        for ip in &after {
            if renewed.contains(ip) || !sent.addresses.contains_key(ip) {
                sent.addresses.insert(*ip, until);
                sent.at.insert(*ip, wall);
            }
        }
        sent.updates += 1;
        sent.last = Some(wall);
        sent.lapses = until;
        let changed = before != sent.addresses(now);
        self.publish(&sent, now);
        self.keep(&sent, now);
        drop(sent);
        self.updated.notify_one();
        Ok(changed)
    }

    fn publish(&self, sent: &Sent, now: Instant) {
        let (addresses, prefix) = (sent.addresses(now), sent.prefix(now));
        let error = self.lapsed(sent, now);
        let mut differs = false;
        self.status.send_modify(|status| {
            differs = status.addresses != addresses || status.prefix != prefix;
            status.addresses = addresses;
            status.prefix = prefix;
            status.asked = sent.updates;
            status.last_success = sent.last;
            status.error = error;
        });
        if differs {
            self.changed.notify_one();
        }
    }

    /// Why the source fails: of one with a lifetime that has had nothing sent within it, as of
    /// a script or a router that stopped. One never sent anything waits, and one without a
    /// lifetime keeps what it was sent: neither fails.
    fn lapsed(&self, sent: &Sent, now: Instant) -> Option<String> {
        let (lifetime, lapses, last) = (self.lifetime?, sent.lapses?, sent.last?);
        (now >= lapses).then(|| {
            format!(
                "nothing was sent within its lifetime, {}: the last update was {} ago. Is what sends it still running?",
                written(lifetime),
                written(Duration::from_secs(seconds_now().saturating_sub(last)))
            )
        })
    }

    /// Takes away what expires, when it does, until `stop`.
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        loop {
            let expiry = self
                .sent
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .next_expiry(Instant::now());
            tokio::select! {
                () = stop.cancelled() => return,
                () = self.updated.notified() => continue,
                () = async { match expiry { Some(at) => sleep_until(at).await, None => std::future::pending().await } } => {}
            }
            let now = Instant::now();
            let mut sent = self.sent.lock().unwrap_or_else(PoisonError::into_inner);
            let gone: Vec<String> = sent
                .addresses
                .iter()
                .filter(|(_, until)| until.is_some_and(|until| until <= now))
                .map(|(ip, _)| ip.to_string())
                .collect();
            sent.addresses
                .retain(|_, until| until.is_none_or(|until| until > now));
            if sent
                .prefix
                .is_some_and(|(_, until)| until.is_some_and(|until| until <= now))
            {
                sent.prefix = None;
                info!(source = %self.name, "source {}: the prefix its router sent expired: the filters that take it let every address pass until it is sent again", self.name);
            }
            if !gone.is_empty() {
                warn!(source = %self.name, "source {}: {} expired, as it was not sent again within the lifetime", self.name, gone.join(", "));
            }
            let failed = self.status.borrow().error.is_some();
            self.publish(&sent, now);
            if !failed && let Some(error) = &self.status.borrow().error {
                warn!(source = %self.name, "source {}: {error}", self.name);
            }
            self.keep(&sent, now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A folder of the test's own, empty.
    fn folder(of: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-push-{of}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    fn source(
        lifetime: Option<&str>,
        folder: &Path,
    ) -> (Arc<Push>, watch::Receiver<Status>, Arc<Notify>) {
        let mut settings = serde_json::json!({"password": "s3cret"});
        if let Some(lifetime) = lifetime {
            settings["lifetime"] = lifetime.into();
        }
        let (tx, rx) = watch::channel(Status::default());
        let changed = Arc::new(Notify::new());
        (
            Push::new(
                "wan",
                &serde_json::from_value(settings).unwrap(),
                folder,
                tx,
                Arc::clone(&changed),
            )
            .unwrap(),
            rx,
            changed,
        )
    }

    fn ips(list: &[&str]) -> Vec<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn told(status: &watch::Receiver<Status>) -> Vec<String> {
        status
            .borrow()
            .addresses
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_replaces_the_addresses_of_its_families_alone() {
        let (push, status, _) = source(None, &folder("families"));
        assert!(
            push.accepts("s3cret")
                && !push.accepts("s3cre")
                && !push.accepts("s3cret!")
                && !push.accepts("")
        );
        assert!(push.update(&ips(&["203.0.113.5"]), None));
        assert!(
            !push.update(&ips(&["203.0.113.5"]), None),
            "the same again changes nothing"
        );
        assert!(push.update(&ips(&["2001:db8::1"]), None));
        assert_eq!(
            told(&status),
            ["203.0.113.5", "2001:db8::1"],
            "the IPv4 one stays"
        );
        assert!(push.update(
            &ips(&["::ffff:203.0.113.6"]),
            "2001:db8:1::/64".parse().ok()
        ));
        assert_eq!(told(&status), ["203.0.113.6", "2001:db8::1"]);
        assert_eq!(
            status.borrow().prefix.map(|p| p.to_string()).as_deref(),
            Some("2001:db8:1::/64")
        );
        assert_eq!(status.borrow().asked, 4);
        // Without a lifetime, they stay however long.
        tokio::time::advance(Duration::from_secs(90 * 86400)).await;
        assert_eq!(push.addresses().len(), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn the_longest_lifetime_adds_to_the_clock_without_overflow() {
        let (push, status, _) = source(Some("3650d"), &folder("never"));
        assert!(push.update(&ips(&["203.0.113.5"]), "2001:db8:1::/64".parse().ok()));
        let more: BTreeSet<IpAddr> = ips(&["2001:db8::1"]).into_iter().collect();
        let changed = push.change(|now| {
            let mut after = now.clone();
            after.extend(&more);
            Ok::<_, ()>((after, more.clone()))
        });
        assert_eq!(changed, Ok(true));
        assert_eq!(told(&status), ["203.0.113.5", "2001:db8::1"]);
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_of_nothing_keeps_what_there_is() {
        let (push, status, _) = source(None, &folder("nothing"));
        assert!(push.update(&ips(&["203.0.113.5", "2001:db8::1"]), None));
        assert!(!push.update(&[], None), "it changes nothing");
        assert_eq!(told(&status), ["203.0.113.5", "2001:db8::1"]);
    }

    #[tokio::test(start_paused = true)]
    async fn with_a_lifetime_what_is_not_sent_again_goes() {
        let (push, mut status, changed) = source(Some("1h"), &folder("lifetime"));
        let stop = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&push).run(stop.clone()));
        push.update(&ips(&["203.0.113.5"]), "2001:db8:1::/64".parse().ok());
        tokio::time::sleep(Duration::from_secs(1800)).await;
        push.update(&ips(&["2001:db8::1"]), None);
        assert_eq!(told(&status), ["203.0.113.5", "2001:db8::1"]);
        changed.notified().await;

        let start = Instant::now();
        status
            .wait_for(|status| status.addresses.len() == 1)
            .await
            .unwrap();
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(1800),
            "an hour after it was sent"
        );
        assert_eq!(told(&status), ["2001:db8::1"]);
        assert_eq!(status.borrow().prefix, None, "the prefix goes with it");
        changed.notified().await;
        status
            .wait_for(|status| status.addresses.is_empty())
            .await
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(3600));
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_keys_change_leaves_what_it_doesnt_name_with_its_own_lifetime() {
        let (push, mut status, _) = source(Some("1h"), &folder("change"));
        let stop = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&push).run(stop.clone()));
        push.update(&ips(&["203.0.113.5"]), None);
        tokio::time::sleep(Duration::from_secs(1800)).await;
        let v6: BTreeSet<IpAddr> = ips(&["2001:db8::1"]).into_iter().collect();
        let changed = push.change(|before| {
            assert_eq!(before.len(), 1, "what the router sent is there");
            let mut after = before.clone();
            after.extend(&v6);
            Ok::<_, ()>((after, v6.clone()))
        });
        assert_eq!(changed, Ok(true));
        assert_eq!(told(&status), ["203.0.113.5", "2001:db8::1"]);
        let failed: Result<bool, &str> = push.change(|_| Err("refused"));
        assert_eq!(failed, Err("refused"));
        assert_eq!(told(&status), ["203.0.113.5", "2001:db8::1"], "as it was");

        // The IPv4 one expires an hour after the router sent it, not after the key's update.
        let start = Instant::now();
        status
            .wait_for(|status| status.addresses.len() == 1)
            .await
            .unwrap();
        assert_eq!(start.elapsed(), Duration::from_secs(1800));
        assert_eq!(told(&status), ["2001:db8::1"]);
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn a_restart_keeps_what_was_sent_for_what_is_left_of_its_lifetime() {
        let folder = folder("restart");
        let (push, _, _) = source(Some("1h"), &folder);
        push.update(
            &ips(&["203.0.113.5", "2001:db8::1"]),
            "2001:db8:1::/64".parse().ok(),
        );
        drop(push);
        let file = folder.join("push-wan.json");
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&file).unwrap().permissions()
            ) & 0o777,
            0o600
        );

        let (again, status, _) = source(Some("1h"), &folder);
        assert_eq!(told(&status), ["203.0.113.5", "2001:db8::1"]);
        assert_eq!(
            status.borrow().prefix.map(|p| p.to_string()).as_deref(),
            Some("2001:db8:1::/64")
        );
        assert!(
            !again.update(&ips(&["203.0.113.5"]), None),
            "the router sends the same: nothing changed"
        );

        // One sent longer ago than the lifetime is over, and one without a lifetime never is.
        let old = seconds_now() - 7200;
        std::fs::write(
            &file,
            format!(
                r#"{{"addresses":{{"203.0.113.5":{old},"2001:db8::1":{}}}}}"#,
                seconds_now() - 60
            ),
        )
        .unwrap();
        let (_, status, _) = source(Some("1h"), &folder);
        assert_eq!(told(&status), ["2001:db8::1"]);
        let (_, status, _) = source(None, &folder);
        assert_eq!(told(&status), ["203.0.113.5", "2001:db8::1"]);

        // A file that is not its own stops the start, and says what to do.
        std::fs::write(&file, "not json").unwrap();
        let (tx, _) = watch::channel(Status::default());
        let settings = serde_json::from_value(serde_json::json!({"password": "x"})).unwrap();
        let error = Push::new("wan", &settings, &folder, tx, Arc::new(Notify::new()))
            .err()
            .unwrap();
        assert!(
            error.contains("is not as ipv6ddns writes it") && error.contains("Remove it"),
            "{error}"
        );
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn a_file_of_0_31_is_passed_over() {
        let folder = folder("of-0-31");
        std::fs::write(
            folder.join("push-wan.json"),
            r#"{"addresses":["203.0.113.5"],"at":"2026-11-01T10:00:00Z","addresses_at":{"203.0.113.5":"2026-11-01T10:00:00Z"},"prefix_at":"2026-11-01T10:00:00Z"}"#,
        )
        .unwrap();
        let (push, _, _) = source(None, &folder);
        assert!(push.addresses().is_empty());
        push.update(&ips(&["203.0.113.6"]), None);
        let (push, _, _) = source(None, &folder);
        assert_eq!(
            push.addresses(),
            ips(&["203.0.113.6"]).into_iter().collect()
        );

        std::fs::write(folder.join("push-wan.json"), r#"{"addresses":7}"#).unwrap();
        let settings = serde_json::from_value(serde_json::json!({"password": "s3cret"})).unwrap();
        let (tx, _) = watch::channel(Status::default());
        assert!(Push::new("wan", &settings, &folder, tx, Arc::default()).is_err());
    }

    #[tokio::test]
    async fn without_a_password_it_accepts_none_not_even_an_empty_one() {
        let (tx, _rx) = watch::channel(Status::default());
        let push = Push::new(
            "wan",
            &serde_json::from_value(serde_json::json!({})).unwrap(),
            &folder("no-password"),
            tx,
            Arc::new(Notify::new()),
        )
        .unwrap();
        for password in ["", "s3cret", "\0"] {
            assert!(!push.accepts(password), "{password:?}");
        }
        assert!(
            push.update(&ips(&["203.0.113.5"]), None),
            "a key's updates are taken"
        );
    }

    #[tokio::test]
    async fn a_prefix_alone_is_an_update_and_stays_until_another() {
        let folder = folder("prefix");
        let (push, status, _) = source(None, &folder);
        let prefix = |text: &str| text.parse::<Prefix>().ok();
        let kept = || -> Option<String> {
            let text = std::fs::read_to_string(folder.join("push-wan.json")).unwrap();
            let kept: Kept = serde_json::from_str(&text).unwrap();
            kept.prefix.map(|prefix| prefix.to_string())
        };
        assert!(push.update(&[], prefix("2001:db8:1::/64")), "a change");
        assert_eq!(status.borrow().prefix, prefix("2001:db8:1::/64"));
        assert!(push.update(&ips(&["203.0.113.5"]), None));
        assert_eq!(status.borrow().prefix, prefix("2001:db8:1::/64"), "kept");
        assert!(push.update(&[], prefix("2001:db8:2::/64")));
        assert_eq!(status.borrow().prefix, prefix("2001:db8:2::/64"));
        assert_eq!(kept().as_deref(), Some("2001:db8:2::/64"));
        assert_eq!(told(&status), ["203.0.113.5"]);
        assert!(
            !push.update(&[], None),
            "an update of nothing changes nothing"
        );
        assert_eq!(told(&status), ["203.0.113.5"]);
        assert_eq!(status.borrow().prefix, prefix("2001:db8:2::/64"));
    }

    #[tokio::test]
    async fn an_update_that_cant_be_kept_is_taken_still() {
        let folder = folder("unwritable");
        let (push, status, _) = source(None, &folder);
        // A folder where the file goes: it can't be written.
        std::fs::create_dir_all(folder.join("push-wan.json/inside")).unwrap();
        assert!(push.update(&ips(&["203.0.113.5"]), None));
        assert_eq!(told(&status), ["203.0.113.5"]);
        assert!(
            folder.join("push-wan.json/inside").is_dir(),
            "the folder stays"
        );
        assert!(!folder.join("push-wan.json.new").exists(), "nothing beside");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn updates_at_once_of_both_families_each_build_on_the_one_before() {
        let folder = folder("concurrent");
        let (push, status, _) = source(None, &folder);
        let mut tasks = Vec::new();
        for i in 0..50u8 {
            let push = Arc::clone(&push);
            tasks.push(tokio::task::spawn_blocking(move || {
                push.update(&ips(&[&format!("203.0.113.{i}")]), None);
                push.update(&ips(&[&format!("2001:db8::{i:x}")]), None);
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let now = push.addresses();
        assert_eq!(
            (
                now.iter().filter(|ip| ip.is_ipv4()).count(),
                now.iter().filter(|ip| ip.is_ipv6()).count()
            ),
            (1, 1)
        );
        assert_eq!(status.borrow().addresses, now);
        let text = std::fs::read_to_string(folder.join("push-wan.json")).unwrap();
        let kept: Kept = serde_json::from_str(&text).unwrap();
        assert_eq!(kept.addresses.keys().copied().collect::<BTreeSet<_>>(), now);
    }

    #[test]
    fn a_file_is_written_whole_or_not_at_all() {
        let folder = folder("whole");
        let file = folder.join("push-wan.json");
        write_whole(&file, "one").unwrap();
        write_whole(&file, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");
        let over = folder.join("over.json");
        std::fs::create_dir_all(over.join("inside")).unwrap();
        assert!(write_whole(&over, "text").is_err());
        assert!(over.join("inside").is_dir());
        let left: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".new"))
            .collect();
        assert_eq!(left, Vec::<String>::new());
    }

    #[tokio::test(start_paused = true)]
    async fn a_source_sent_nothing_within_its_lifetime_fails_until_it_is_sent_again() {
        let (push, mut status, _) = source(Some("1h"), &folder("lapse"));
        let stop = CancellationToken::new();
        let task = tokio::spawn(Arc::clone(&push).run(stop.clone()));
        assert_eq!(status.borrow().error, None, "never sent anything: it waits");
        assert_eq!(status.borrow().last_success, None);
        push.update(&ips(&["203.0.113.5"]), None);
        assert!(status.borrow().last_success.is_some());
        // Sent none, on purpose, as a script with no address: the lifetime starts again.
        tokio::time::sleep(Duration::from_secs(1800)).await;
        assert_eq!(
            push.change(|_| Ok::<_, ()>((BTreeSet::new(), BTreeSet::new()))),
            Ok(true)
        );
        tokio::time::sleep(Duration::from_secs(3599)).await;
        assert_eq!(
            status.borrow().error,
            None,
            "none, sent within the lifetime"
        );
        let start = Instant::now();
        status
            .wait_for(|status| status.error.is_some())
            .await
            .unwrap();
        assert_eq!(
            start.elapsed(),
            Duration::from_secs(1),
            "an hour after the last update"
        );
        let error = status.borrow().error.clone().unwrap();
        assert!(
            error.contains("within its lifetime, 1h") && error.contains("still running"),
            "{error}"
        );
        push.update(&ips(&["203.0.113.6"]), None);
        assert_eq!(status.borrow().error, None, "sent again");
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn without_a_lifetime_a_source_never_lapses_and_a_restart_tells_when_it_lapsed() {
        let folder = folder("lapse-restart");
        let (push, status, _) = source(None, &folder);
        push.update(&ips(&["203.0.113.5"]), None);
        tokio::time::sleep(Duration::from_secs(86400 * 30)).await;
        assert_eq!(status.borrow().error, None);
        drop(push);
        // Its last update two hours before a start, of a lifetime of one: it failed then.
        let two_hours_ago = seconds_now() - 7200;
        std::fs::write(
            folder.join("push-wan.json"),
            format!(r#"{{"addresses":{{}},"last":{two_hours_ago}}}"#),
        )
        .unwrap();
        let (_, status, _) = source(Some("1h"), &folder);
        assert_eq!(status.borrow().last_success, Some(two_hours_ago));
        let error = status.borrow().error.clone().unwrap_or_default();
        assert!(error.contains("2h"), "{error}");
        // Of one with a lifetime the restart started within, it doesn't.
        std::fs::write(
            folder.join("push-wan.json"),
            format!(r#"{{"addresses":{{}},"last":{}}}"#, seconds_now() - 60),
        )
        .unwrap();
        let (_, status, _) = source(Some("1h"), &folder);
        assert_eq!(status.borrow().error, None);
    }
}
