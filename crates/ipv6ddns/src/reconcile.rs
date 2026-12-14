//! When each name of a zone is brought to what it should be: which name next, and when.
//!
//! A pass over a name is one call of [`providers::Provider::set`] with what the name should have:
//! the provider reads what is there, adds what is missing and removes the rest. Nothing a pass
//! wrote is remembered. A pass runs when what the name should have changes, when a failed pass's
//! retry comes due, and when one is requested, and each starts again from what the provider has.
//! Retries of individual requests are the provider's own business.
//!
//! It is a state machine with no I/O and no clock of its own, like the host table. One task owns
//! it, see [`crate::zone`], and that task calls the provider, so a zone gets one call at a time
//! without a lock.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use config::names::in_zone;
use tokio::time::Instant;
use values::Fqdn;

use crate::desired::Wanted;

/// The most texts about left-out names remembered, so that each is reported once.
const SAID_MOST: usize = 4096;

/// The shortest retry wait, whatever the configuration says.
const LEAST_RETRY: Duration = Duration::from_secs(1);

pub struct Reconciler {
    zone: Fqdn,
    debounce: Duration,
    retry: Duration,
    names: BTreeMap<Fqdn, NameState>,
    /// What was reported about left-out names, each once.
    said: BTreeSet<String>,
}

#[derive(Default)]
struct NameState {
    /// What the name should have now.
    wanted: BTreeSet<IpAddr>,
    /// Whether the configuration, or a host, still has the name.
    present: bool,
    tasks: BTreeSet<String>,
    /// Whether it ever had an address. No pass runs for a name before its first: at a start with
    /// nothing discovered yet, that would remove its records.
    had: bool,
    /// When its next pass runs.
    due: Option<Instant>,
    /// Until when a failed pass holds off the next one.
    retry_from: Option<Instant>,
    /// Whether the provider is being called now.
    writing: bool,
    /// Whether the due pass was requested.
    asked: bool,
    error: Option<String>,
    /// When its last pass succeeded.
    updated: Option<Instant>,
    /// How many passes ran, and how many of them failed.
    updates: u64,
    failures: u64,
    /// Whether it is a name written before the start that nothing has had since: its records are
    /// removed when its pass comes, unless something has it by then.
    orphan: bool,
}

/// A name's state, for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameStatus {
    pub name: Fqdn,
    pub tasks: Vec<String>,
    pub wanted: Vec<IpAddr>,
    /// Why the last pass failed, if it did.
    pub error: Option<String>,
    /// When its last pass succeeded.
    pub updated: Option<Instant>,
    /// How many passes ran, and how many of them failed.
    pub updates: u64,
    pub failures: u64,
    /// When its next pass runs, if one is waiting.
    pub due: Option<Instant>,
    /// Why the next pass waits until then.
    pub waits: Option<Why>,
    /// Whether its provider is being called now.
    pub writing: bool,
}

/// What a zone reports about the names it was given, once each: logged, and shown in the report
/// with each name in its color.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Warning {
    /// A name, as a task spells it, that isn't in the zone or isn't a valid name.
    LeftOut { text: String, why: String },
    /// A template gave a host the zone's own name.
    TheZone { name: Fqdn },
    /// A name written literally in a task, which a template also gave a host.
    Written { name: Fqdn },
}

impl Warning {
    /// For warnings that start with a name, the words after it.
    pub const WRITTEN: &str = " is a fixed name in the configuration, so it keeps its own addresses: hosts a template would give that name are left out";
    /// For a template's name of the zone itself, the words after it.
    pub const THE_ZONE: &str = ", which is the zone itself: the host is left out, and the zone's own records stay as they are. Only a fixed name in a task can be the zone itself";
}

impl std::fmt::Display for Warning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LeftOut { text, why } => write!(f, "the name {text:?} is left out: {why}"),
            Self::TheZone { name } => write!(
                f,
                "a template gives a host the name {name}{}",
                Self::THE_ZONE
            ),
            Self::Written { name } => write!(f, "{name}{}", Self::WRITTEN),
        }
    }
}

/// A warning is compared by its text.
impl PartialEq<&str> for Warning {
    fn eq(&self, other: &&str) -> bool {
        *other == self.to_string().as_str()
    }
}

/// Why a name's next pass runs when it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// What it should have changed: it waits for the debounce.
    Change,
    /// The last pass failed: it waits for the retry.
    Retry,
    /// An update was requested.
    Asked,
    /// It was written before the start, and nothing has had it since: its records are removed at
    /// that time, unless something has it by then.
    Orphan,
}

impl Why {
    /// As `/status.json` puts it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Change => "change",
            Self::Retry => "retry",
            Self::Asked => "asked",
            Self::Orphan => "orphan",
        }
    }
}

impl Reconciler {
    pub fn new(zone: Fqdn, debounce: Duration, retry: Duration) -> Self {
        Self {
            zone,
            debounce,
            retry: retry.max(LEAST_RETRY),
            names: BTreeMap::new(),
            said: BTreeSet::new(),
        }
    }

    /// Takes what the zone should have, with names as the tasks spell them. Returns what to log,
    /// each item once.
    pub fn want(&mut self, desired: &BTreeMap<String, Wanted>, now: Instant) -> Vec<Warning> {
        let mut warnings = Vec::new();
        let mut once = |said: &mut BTreeSet<String>, warning: Warning| {
            let text = warning.to_string();
            // Host names are made up freely on the network, and each produces a new text: past
            // SAID_MOST the remembered texts are forgotten, and a warning that still applies is
            // reported again.
            if said.len() >= SAID_MOST && !said.contains(&text) {
                said.clear();
            }
            if said.insert(text) {
                warnings.push(warning);
            }
        };
        // Each full name, with what every spelling of it gives. A fixed name keeps its own
        // addresses: a template's name of the same spelling is left out of it.
        let mut full: BTreeMap<Fqdn, Wanted> = BTreeMap::new();
        for (text, wanted) in desired {
            let name = match in_zone(text, &self.zone) {
                Ok(name) => name,
                Err(why) => {
                    once(
                        &mut self.said,
                        Warning::LeftOut {
                            text: text.clone(),
                            why: why.to_string(),
                        },
                    );
                    continue;
                }
            };
            if !wanted.written && name == self.zone {
                once(&mut self.said, Warning::TheZone { name: name.clone() });
                continue;
            }
            if wanted.written && wanted.shadowed {
                once(&mut self.said, Warning::Written { name: name.clone() });
            }
            match full.get_mut(&name) {
                None => {
                    full.insert(name, wanted.clone());
                }
                Some(entry) if entry.written == wanted.written => {
                    entry.addresses.extend(&wanted.addresses);
                    entry.tasks.extend(wanted.tasks.iter().cloned());
                }
                Some(entry) => {
                    once(&mut self.said, Warning::Written { name: name.clone() });
                    if wanted.written {
                        *entry = wanted.clone();
                    }
                }
            }
        }

        for state in self.names.values_mut() {
            state.present = false;
        }
        for (name, wanted) in full {
            let state = self.names.entry(name).or_default();
            state.present = true;
            state.orphan = false;
            state.tasks = wanted.tasks;
            Self::set(state, wanted.addresses, now, self.debounce);
        }
        // A name no host has any more: a pass empties it, and once one has, it is forgotten. One
        // that never had an address had no pass, so there is nothing to remove.
        let debounce = self.debounce;
        self.names.retain(|_, state| {
            if state.present {
                return true;
            }
            if !state.had {
                return false;
            }
            // Empty with no pass due or running: the last pass emptied it, and succeeded.
            let done = state.wanted.is_empty() && state.due.is_none() && !state.writing;
            Self::set(state, BTreeSet::new(), now, debounce);
            !done
        });
        warnings
    }

    fn set(state: &mut NameState, wanted: BTreeSet<IpAddr>, now: Instant, debounce: Duration) {
        if wanted == state.wanted {
            return;
        }
        state.had |= !wanted.is_empty();
        state.wanted = wanted;
        if !state.had {
            return;
        }
        let at = later(now, debounce);
        state.due = Some(state.retry_from.map_or(at, |retry| at.max(retry)));
        state.asked = false;
    }

    /// Takes the names written before the start: each one nothing has now gets its records removed
    /// at `until`, unless something has it by then. A name from another zone is skipped, such as
    /// one from the file of a zone whose name changed. Returns the names it took.
    pub fn orphans(&mut self, names: impl IntoIterator<Item = Fqdn>, until: Instant) -> Vec<Fqdn> {
        let mut taken = Vec::new();
        for name in names {
            if !name.is_within(&self.zone) || self.names.contains_key(&name) {
                continue;
            }
            self.names.insert(
                name.clone(),
                NameState {
                    had: true,
                    orphan: true,
                    due: Some(until),
                    ..NameState::default()
                },
            );
            taken.push(name);
        }
        taken
    }

    /// Whether the name was written before the start and nothing has had it since.
    pub fn is_orphan(&self, name: &Fqdn) -> bool {
        self.names.get(name).is_some_and(|state| state.orphan)
    }

    /// Forgets an orphan without a pass: its records are left as they are.
    pub fn let_go(&mut self, name: &Fqdn) {
        if self.names.get(name).is_some_and(|state| state.orphan) {
            self.names.remove(name);
        }
    }

    /// Requests a pass of every name now, overriding any retry. A name that never had an address is
    /// left alone, since a pass would remove its records. So is a name written before the start
    /// that nothing has had since, until its time: not all hosts may have been found again yet.
    pub fn update_now(&mut self, now: Instant) {
        for state in self
            .names
            .values_mut()
            .filter(|state| state.had && !state.orphan)
        {
            state.due = Some(now);
            state.asked = true;
        }
    }

    /// When [`Reconciler::take`] next has a name ready.
    pub fn next(&self) -> Option<Instant> {
        self.names
            .values()
            .filter(|state| !state.writing)
            .filter_map(|state| state.due)
            .min()
    }

    /// The name to pass now, with what it should have: the one that has waited longest. None when
    /// nothing is due.
    pub fn take(&mut self, now: Instant) -> Option<(Fqdn, BTreeSet<IpAddr>)> {
        let (name, state) = self
            .names
            .iter_mut()
            .filter(|(_, state)| !state.writing && state.due.is_some_and(|due| due <= now))
            .min_by_key(|(_, state)| state.due)?;
        state.due = None;
        state.asked = false;
        state.writing = true;
        Some((name.clone(), state.wanted.clone()))
    }

    /// Takes the result of the name's pass. A failure is retried after the retry delay, from
    /// scratch: the provider reads what is there again.
    pub fn done(&mut self, name: &Fqdn, result: Result<(), providers::Error>, now: Instant) {
        let Some(state) = self.names.get_mut(name) else {
            return;
        };
        state.writing = false;
        state.updates += 1;
        state.failures += u64::from(result.is_err());
        match result {
            Ok(()) => {
                state.retry_from = None;
                state.error = None;
                state.updated = Some(now);
                // A change that arrived meanwhile waited for a retry that is now over.
                state.due = state.due.map(|due| due.min(later(now, self.debounce)));
                // Nothing arrived meanwhile: the name has what it should, and one no host has is
                // now empty, so it is forgotten.
                if !state.present && state.due.is_none() {
                    self.names.remove(name);
                }
            }
            Err(error) => {
                // As long as the provider asked, if it did and that is longer, but at most an hour
                // (or the retry, if longer): a Retry-After of a year, from a proxy or a mistake,
                // would hold back every change to the name for that year.
                let wait = error.retry_after.map_or(self.retry, |asked| {
                    asked.min(ASKED_AT_MOST.max(self.retry)).max(self.retry)
                });
                let retry = later(now, wait);
                state.retry_from = Some(retry);
                state.error = Some(error.to_string());
                // A change that arrived meanwhile waits for the retry too.
                state.due = Some(state.due.map_or(retry, |due| due.max(retry)));
            }
        }
    }

    pub fn status(&self) -> Vec<NameStatus> {
        self.names
            .iter()
            .map(|(name, state)| NameStatus {
                name: name.clone(),
                tasks: state.tasks.iter().cloned().collect(),
                wanted: state.wanted.iter().copied().collect(),
                error: state.error.clone(),
                updated: state.updated,
                updates: state.updates,
                failures: state.failures,
                due: state.due,
                waits: state.due.map(|due| {
                    if state.asked {
                        Why::Asked
                    } else if state.retry_from.is_some_and(|retry| due <= retry) {
                        Why::Retry
                    } else if state.orphan {
                        Why::Orphan
                    } else {
                        Why::Change
                    }
                }),
                writing: state.writing,
            })
            .collect()
    }
}

/// The longest a provider's Retry-After can hold a name back, when the retry is shorter.
const ASKED_AT_MOST: Duration = Duration::from_secs(3600);

/// `now` plus `wait`. A wait beyond what an instant can hold (a provider's Retry-After, or a
/// debounce, of billions of years) is capped at a century: `+` would panic the zone's task.
fn later(now: Instant, wait: Duration) -> Instant {
    now.checked_add(wait)
        .or_else(|| now.checked_add(Duration::from_secs(100 * 365 * 86_400)))
        .unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DEBOUNCE: Duration = Duration::from_secs(10);
    const RETRY: Duration = Duration::from_secs(60);

    fn secs(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn reconciler() -> (Reconciler, Instant) {
        (
            Reconciler::new("example.com".parse().unwrap(), DEBOUNCE, RETRY),
            Instant::now(),
        )
    }

    fn set(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn written(list: &[&str]) -> Wanted {
        Wanted {
            addresses: set(list),
            written: true,
            tasks: ["t".to_string()].into(),
            ..Wanted::default()
        }
    }

    fn template(list: &[&str]) -> Wanted {
        Wanted {
            written: false,
            ..written(list)
        }
    }

    fn want(entries: &[(&str, Wanted)]) -> BTreeMap<String, Wanted> {
        entries
            .iter()
            .map(|(name, wanted)| ((*name).to_string(), wanted.clone()))
            .collect()
    }

    fn name(text: &str) -> Fqdn {
        text.parse().unwrap()
    }

    fn failed(message: &str) -> Result<(), providers::Error> {
        Err(providers::Error::new(message))
    }

    /// Writes what is due at `now`, successfully, and returns what was written.
    fn write(r: &mut Reconciler, now: Instant) -> Vec<String> {
        let mut all = Vec::new();
        while let Some((name, addresses)) = r.take(now) {
            all.push(format!(
                "{name} = {}",
                addresses
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(" ")
            ));
            r.done(&name, Ok(()), now);
        }
        all
    }

    #[test]
    fn nothing_is_written_for_a_name_before_its_first_address() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&[]))]), now);
        assert_eq!(
            r.next(),
            None,
            "a start with nothing discovered yet removes no record"
        );
        r.update_now(now);
        assert_eq!(r.next(), None, "nor does an update asked for");

        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now + secs(5));
        assert_eq!(r.next(), Some(now + secs(15)), "after the debounce");
        assert!(r.take(now + secs(14)).is_none());
        assert_eq!(
            write(&mut r, now + secs(15)),
            ["nas.example.com = 2001:db8::1"]
        );
        assert_eq!(r.next(), None);
    }

    #[test]
    fn a_name_written_before_the_start_that_nothing_has_is_removed_at_its_time() {
        let (mut r, now) = reconciler();
        let until = now + secs(3600);
        let taken = r.orphans(
            [
                name("old.example.com"),
                name("nas.example.com"),
                name("other.example.org"),
            ],
            until,
        );
        assert_eq!(
            taken,
            [name("old.example.com"), name("nas.example.com")],
            "a name of another zone is passed over"
        );
        r.want(&want(&[("nas", template(&["2001:db8::1"]))]), now);
        assert_eq!(
            write(&mut r, now + DEBOUNCE),
            ["nas.example.com = 2001:db8::1"],
            "one a host has again is written as any other"
        );
        r.update_now(now + secs(20));
        assert_eq!(
            write(&mut r, now + secs(20)),
            ["nas.example.com = 2001:db8::1"]
        );
        let waits: Vec<_> = r
            .status()
            .into_iter()
            .filter_map(|n| n.waits.map(|why| (n.name.to_string(), why)))
            .collect();
        assert_eq!(
            waits,
            [("old.example.com".to_string(), Why::Orphan)],
            "an update asked for leaves it to its time"
        );
        // Other changes meanwhile keep it.
        r.want(
            &want(&[("nas", template(&["2001:db8::2"]))]),
            now + secs(100),
        );
        write(&mut r, now + secs(110));
        assert!(r.take(until - secs(1)).is_none());
        assert_eq!(write(&mut r, until), ["old.example.com = "]);
        assert!(
            r.status().iter().all(|n| n.name != name("old.example.com")),
            "forgotten once its records are removed"
        );
    }

    #[test]
    fn a_name_written_before_the_start_that_a_host_has_again_in_time_stays() {
        let (mut r, now) = reconciler();
        let until = now + secs(3600);
        r.orphans([name("tv.example.com")], until);
        r.want(
            &want(&[("tv", template(&["2001:db8::7"]))]),
            now + secs(1800),
        );
        assert_eq!(
            write(&mut r, now + secs(1810)),
            ["tv.example.com = 2001:db8::7"]
        );
        assert!(
            write(&mut r, until).is_empty(),
            "nothing is removed at its time"
        );
        assert_eq!(r.next(), None);
    }

    #[test]
    fn a_name_of_the_configuration_is_no_orphan() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&[]))]), now);
        let taken = r.orphans([name("nas.example.com")], now + secs(3600));
        assert!(taken.is_empty(), "a task has it, with no address found yet");
        assert_eq!(r.next(), None, "and it is left alone, as at any start");
    }

    #[test]
    fn an_orphan_whose_removal_fails_is_tried_again() {
        let (mut r, now) = reconciler();
        let until = now + secs(60);
        r.orphans([name("old.example.com")], until);
        let (taken, _) = r.take(until).unwrap();
        r.done(&taken, failed("refused"), until);
        assert_eq!(r.next(), Some(until + RETRY));
        assert_eq!(write(&mut r, until + RETRY), ["old.example.com = "]);
        assert!(r.status().is_empty());
    }

    #[test]
    fn a_name_that_lost_its_addresses_has_its_records_removed() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        write(&mut r, now + DEBOUNCE);
        r.want(&want(&[("nas", written(&[]))]), now + secs(100));
        assert_eq!(write(&mut r, now + secs(110)), ["nas.example.com = "]);
        let status = r.status();
        assert_eq!(
            status.len(),
            1,
            "a name of a task stays known, with nothing"
        );
        assert!(status[0].wanted.is_empty());
        assert_eq!(r.next(), None);
    }

    #[test]
    fn changes_within_the_debounce_are_one_update_of_the_last() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        r.want(
            &want(&[("nas", written(&["2001:db8::1", "2001:db8::2"]))]),
            now + secs(4),
        );
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(8));
        assert_eq!(
            r.next(),
            Some(now + secs(18)),
            "the debounce runs from the last change"
        );
        assert_eq!(
            write(&mut r, now + secs(18)),
            ["nas.example.com = 2001:db8::2"]
        );

        // A name that goes and comes back within the debounce gets one pass with what it has:
        // nothing the last pass wrote is remembered, and the provider changes nothing.
        r.want(&want(&[("nas", written(&[]))]), now + secs(30));
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(35));
        assert_eq!(r.next(), Some(now + secs(45)));
        assert_eq!(
            write(&mut r, now + secs(45)),
            ["nas.example.com = 2001:db8::2"]
        );
        // And receiving the same state again changes nothing.
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(50));
        assert_eq!(r.next(), None);
    }

    #[test]
    fn an_update_that_failed_is_tried_again_after_the_retry() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        r.done(&nas, failed("the server can't be reached"), now + DEBOUNCE);
        assert_eq!(
            r.status()[0].error.as_deref(),
            Some("the server can't be reached")
        );
        assert_eq!(r.next(), Some(now + DEBOUNCE + RETRY));

        // A change meanwhile waits for the retry: a failing provider isn't called sooner.
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(20));
        assert_eq!(r.next(), Some(now + DEBOUNCE + RETRY));
        assert_eq!(
            write(&mut r, now + DEBOUNCE + RETRY),
            ["nas.example.com = 2001:db8::2"]
        );
        assert_eq!(r.status()[0].error, None);

        // Once it has succeeded, a change waits only for the debounce.
        r.want(
            &want(&[("nas", written(&["2001:db8::3"]))]),
            now + secs(200),
        );
        assert_eq!(r.next(), Some(now + secs(210)));
    }

    #[test]
    fn a_change_during_a_pass_that_fails_waits_for_the_retry() {
        // With no debounce, a change is due at once.
        let mut r = Reconciler::new(name("example.com"), Duration::ZERO, RETRY);
        let now = Instant::now();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now).unwrap();
        // While the provider is being called, the addresses change.
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(1));
        assert!(r.take(now + secs(1)).is_none(), "one pass at a time");
        r.done(&nas, failed("timed out"), now + secs(30));
        assert_eq!(
            r.next(),
            Some(now + secs(30) + RETRY),
            "it does not run at once after the failure"
        );
        assert_eq!(
            write(&mut r, now + secs(30) + RETRY),
            ["nas.example.com = 2001:db8::2"]
        );
    }

    #[test]
    fn a_change_during_a_pass_makes_another_after_it() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        r.want(
            &want(&[("nas", written(&["2001:db8::2"]))]),
            now + DEBOUNCE + secs(1),
        );
        r.done(&nas, Ok(()), now + DEBOUNCE + secs(2));
        assert_eq!(r.next(), Some(now + DEBOUNCE + secs(1) + DEBOUNCE));
        assert_eq!(
            write(&mut r, now + secs(30)),
            ["nas.example.com = 2001:db8::2"]
        );
        assert_eq!(r.next(), None);
    }

    /// A failed pass may have written part of what it was given: the retry stays, even though the
    /// name goes back to what an earlier pass wrote.
    #[test]
    fn a_retry_stays_when_the_name_goes_back_to_what_it_had() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        write(&mut r, now + DEBOUNCE);
        r.want(
            &want(&[("nas", written(&["2001:db8::2"]))]),
            now + secs(100),
        );
        let (nas, _) = r.take(now + secs(110)).unwrap();
        r.done(&nas, failed("timed out"), now + secs(110));
        r.want(
            &want(&[("nas", written(&["2001:db8::1"]))]),
            now + secs(120),
        );
        assert_eq!(r.next(), Some(now + secs(110) + RETRY));
        assert_eq!(
            write(&mut r, now + secs(110) + RETRY),
            ["nas.example.com = 2001:db8::1"]
        );
        assert_eq!(r.status()[0].error, None);
    }

    /// The first pass failed, maybe halfway: what it wrote is removed when the host goes.
    #[test]
    fn a_name_whose_first_pass_failed_is_emptied_when_its_host_goes() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("printer", template(&["fd00::1"]))]), now);
        let (printer, _) = r.take(now + DEBOUNCE).unwrap();
        r.done(&printer, failed("timed out"), now + DEBOUNCE);
        r.want(&want(&[]), now + secs(20));
        assert_eq!(r.status().len(), 1, "not forgotten");
        assert_eq!(r.next(), Some(now + DEBOUNCE + RETRY));
        assert_eq!(
            write(&mut r, now + DEBOUNCE + RETRY),
            ["printer.example.com = "]
        );
        assert!(r.status().is_empty(), "forgotten once emptied");
    }

    #[test]
    fn a_name_that_comes_back_while_its_removal_waits_is_kept() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("printer", template(&["fd00::1"]))]), now);
        write(&mut r, now + DEBOUNCE);
        r.want(&want(&[]), now + secs(100));
        r.want(
            &want(&[("printer", template(&["fd00::2"]))]),
            now + secs(105),
        );
        assert_eq!(
            write(&mut r, now + secs(115)),
            ["printer.example.com = fd00::2"]
        );
        assert_eq!(r.status().len(), 1);
    }

    #[test]
    fn a_name_that_goes_during_its_pass_is_emptied_after_it() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("printer", template(&["fd00::1"]))]), now);
        let (printer, _) = r.take(now + DEBOUNCE).unwrap();
        r.want(&want(&[]), now + DEBOUNCE + secs(1));
        r.done(&printer, Ok(()), now + DEBOUNCE + secs(2));
        assert_eq!(r.status().len(), 1, "what the pass wrote is still there");
        assert_eq!(write(&mut r, now + secs(30)), ["printer.example.com = "]);
        assert!(r.status().is_empty());
    }

    #[test]
    fn an_update_asked_for_during_a_pass_makes_another_after_it() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        r.update_now(now + secs(11));
        assert!(r.take(now + secs(11)).is_none(), "one pass at a time");
        r.done(&nas, Ok(()), now + secs(12));
        assert_eq!(
            write(&mut r, now + secs(12)),
            ["nas.example.com = 2001:db8::1"]
        );
    }

    #[test]
    fn a_provider_that_asks_for_longer_is_left_alone_for_longer() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        let mut limited = providers::Error::new("rate limited");
        limited.retry_after = Some(secs(300));
        r.done(&nas, Err(limited), now + DEBOUNCE);
        assert_eq!(r.next(), Some(now + DEBOUNCE + secs(300)));
        // And never less than the configured retry.
        let (nas, _) = r.take(now + secs(400)).unwrap();
        let mut brief = providers::Error::new("rate limited");
        brief.retry_after = Some(secs(2));
        r.done(&nas, Err(brief), now + secs(400));
        assert_eq!(r.next(), Some(now + secs(400) + RETRY));
    }

    #[test]
    fn a_provider_that_asks_for_a_year_is_left_alone_for_an_hour() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        let mut limited = providers::Error::new("rate limited");
        limited.retry_after = Some(secs(365 * 86_400));
        r.done(&nas, Err(limited), now + DEBOUNCE);
        assert_eq!(r.next(), Some(now + DEBOUNCE + secs(3600)));
    }

    #[test]
    fn an_update_asked_for_goes_past_the_retry_and_sends_what_did_not_change() {
        let (mut r, now) = reconciler();
        r.want(
            &want(&[("nas", written(&["2001:db8::1"])), ("never", written(&[]))]),
            now,
        );
        write(&mut r, now + DEBOUNCE);
        r.update_now(now + secs(50));
        assert_eq!(
            write(&mut r, now + secs(50)),
            ["nas.example.com = 2001:db8::1"],
            "again, though nothing changed, and not the name without an address"
        );

        r.want(
            &want(&[("nas", written(&["2001:db8::2"])), ("never", written(&[]))]),
            now + secs(60),
        );
        let (nas, _) = r.take(now + secs(70)).unwrap();
        r.done(&nas, failed("down"), now + secs(70));
        r.update_now(now + secs(80));
        assert_eq!(r.next(), Some(now + secs(80)), "past the retry");
    }

    #[test]
    fn a_name_says_why_its_next_pass_waits() {
        let (mut r, now) = reconciler();
        let why = |r: &Reconciler| (r.status()[0].waits, r.status()[0].writing);
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        assert_eq!(why(&r), (Some(Why::Change), false));
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        assert_eq!(why(&r), (None, true), "being written");
        r.done(&nas, failed("down"), now + DEBOUNCE);
        assert_eq!(why(&r), (Some(Why::Retry), false));
        // A change after the retry waits for the debounce after it.
        r.want(
            &want(&[("nas", written(&["2001:db8::2"]))]),
            now + DEBOUNCE + RETRY,
        );
        assert_eq!(why(&r), (Some(Why::Change), false));
        r.update_now(now + secs(100));
        assert_eq!(why(&r), (Some(Why::Asked), false));
        write(&mut r, now + secs(100));
        assert_eq!(why(&r), (None, false));
    }

    #[test]
    fn every_spelling_of_a_name_is_one_name() {
        let (mut r, now) = reconciler();
        let warnings = r.want(
            &want(&[
                ("nas", written(&["2001:db8::1"])),
                ("nas.example.com", written(&["2001:db8::2"])),
                ("@", written(&["2001:db8::3"])),
            ]),
            now,
        );
        assert!(warnings.is_empty());
        assert_eq!(
            write(&mut r, now + DEBOUNCE),
            [
                "example.com = 2001:db8::3",
                "nas.example.com = 2001:db8::1 2001:db8::2"
            ]
        );
    }

    #[test]
    fn a_name_of_a_template_is_removed_and_forgotten_once_no_host_has_it() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("printer", template(&["fd00::1"]))]), now);
        write(&mut r, now + DEBOUNCE);
        r.want(&want(&[]), now + secs(100));
        assert_eq!(r.status().len(), 1, "known until its records are removed");
        let (printer, addresses) = r.take(now + secs(110)).unwrap();
        assert!(addresses.is_empty());
        // The removal fails: the name is not forgotten with its records still there.
        r.done(&printer, failed("down"), now + secs(110));
        assert_eq!(r.status().len(), 1);
        assert_eq!(
            write(&mut r, now + secs(110) + RETRY),
            ["printer.example.com = "]
        );
        assert!(r.status().is_empty(), "forgotten once removed");
        assert_eq!(r.next(), None);
    }

    #[test]
    fn a_name_that_never_had_an_address_is_forgotten_at_once() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&[]))]), now);
        assert_eq!(r.status().len(), 1);
        r.want(&want(&[]), now + secs(5));
        assert!(r.status().is_empty());
        assert_eq!(r.next(), None);
    }

    /// For a host that came and went within the debounce, nothing is remembered about whether a
    /// pass wrote it: one pass empties the name, and then it is forgotten.
    #[test]
    fn a_name_of_a_template_that_went_before_its_pass_is_emptied_once() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("printer", template(&["fd00::1"]))]), now);
        r.want(&want(&[]), now + secs(5));
        assert_eq!(r.next(), Some(now + secs(15)));
        assert_eq!(write(&mut r, now + secs(15)), ["printer.example.com = "]);
        assert!(r.status().is_empty());
        r.want(&want(&[]), now + secs(20));
        assert_eq!(r.next(), None);
    }

    #[test]
    fn a_name_written_keeps_its_own_addresses_from_a_template() {
        let (mut r, now) = reconciler();
        let both = want(&[
            ("nas", template(&["fd00::9"])),
            ("nas.example.com", written(&["2001:db8::1"])),
        ]);
        let warnings = r.want(&both, now);
        assert_eq!(
            warnings,
            [
                "nas.example.com is a fixed name in the configuration, so it keeps its own addresses: hosts a template would give that name are left out"
            ]
        );
        assert!(r.want(&both, now + secs(1)).is_empty(), "said once");
        assert_eq!(
            write(&mut r, now + secs(11)),
            ["nas.example.com = 2001:db8::1"]
        );
    }

    /// With a single spelling, the template's host is left out, and the name says so.
    #[test]
    fn a_name_written_that_a_template_gave_a_host_says_so() {
        let (mut r, now) = reconciler();
        let mut nas = written(&["2001:db8::1"]);
        nas.shadowed = true;
        let warnings = r.want(&want(&[("nas", nas)]), now);
        assert_eq!(
            warnings,
            [
                "nas.example.com is a fixed name in the configuration, so it keeps its own addresses: hosts a template would give that name are left out"
            ]
        );
    }

    #[test]
    fn a_template_never_names_the_zone() {
        let (mut r, now) = reconciler();
        let warnings = r.want(
            &want(&[
                ("example.com", template(&["fd00::9"])),
                ("@", template(&["fd00::8"])),
            ]),
            now,
        );
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0].to_string().starts_with(
                "a template gives a host the name example.com, which is the zone itself"
            )
        );
        assert!(r.status().is_empty());

        // Written in a task, the zone apex is a name, with only its task's addresses.
        let (mut r, now) = reconciler();
        let warnings = r.want(
            &want(&[
                ("@", written(&["2001:db8::7"])),
                ("example.com", template(&["fd00::9"])),
            ]),
            now,
        );
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(write(&mut r, now + DEBOUNCE), ["example.com = 2001:db8::7"]);
    }

    #[test]
    fn a_name_that_is_not_of_the_zone_is_left_out_and_said() {
        let (mut r, now) = reconciler();
        let warnings = r.want(
            &want(&[
                ("nas.example.org.", written(&["2001:db8::1"])),
                ("ok", written(&["2001:db8::2"])),
            ]),
            now,
        );
        assert_eq!(warnings.len(), 1);
        assert!(
            warnings[0]
                .to_string()
                .contains("is not in the zone example.com"),
            "{warnings:?}"
        );
        assert_eq!(
            write(&mut r, now + DEBOUNCE),
            ["ok.example.com = 2001:db8::2"]
        );
    }

    #[test]
    fn a_wait_past_what_an_instant_holds_is_a_century() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        let mut error = providers::Error::new("busy");
        error.retry_after = Some(Duration::from_secs(u64::MAX));
        r.done(&nas, Err(error), now + DEBOUNCE);
        assert!(r.next().is_some());

        let mut r = Reconciler::new("example.com".parse().unwrap(), Duration::MAX, RETRY);
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        assert!(r.next().is_some());
    }

    #[test]
    fn a_change_during_an_update_asked_for_after_a_failure_waits_no_retry_once_it_worked() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, _) = r.take(now + DEBOUNCE).unwrap();
        r.done(&nas, failed("down"), now + DEBOUNCE);
        r.update_now(now + secs(15));
        let (nas, _) = r.take(now + secs(15)).unwrap();
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(16));
        r.done(&nas, Ok(()), now + secs(17));
        assert_eq!(r.next(), Some(now + secs(17) + DEBOUNCE));
    }

    #[test]
    fn what_is_said_of_names_left_out_is_bounded() {
        let (mut r, now) = reconciler();
        // Every label is 65 characters, over the 63 allowed, so every name is left out.
        let name = |n: usize| format!("{}{n:05}", "a".repeat(60));
        let mut said = 0;
        for n in 0..(SAID_MOST + 10) {
            said += r
                .want(
                    &want(&[(name(n).as_str(), template(&["2001:db8::1"]))]),
                    now,
                )
                .len();
            assert!(r.said.len() <= SAID_MOST);
        }
        assert_eq!(said, SAID_MOST + 10, "each name said once");
        let first = r.want(
            &want(&[(name(0).as_str(), template(&["2001:db8::1"]))]),
            now,
        );
        assert_eq!(first.len(), 1, "said again once forgotten");
    }
}
