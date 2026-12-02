//! What a zone has, against what it should have: which name to write next, and when.
//!
//! It is a state machine with no I/O and no clock of its own, as the table of hosts is. One
//! task owns it, see [`crate::zone`], which calls the provider: so one call is made at a time
//! at a zone, with no lock.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Duration;

use config::names::in_zone;
use tokio::time::Instant;
use values::Fqdn;

use crate::desired::Wanted;

/// The least a retry waits, whatever the configuration says.
const LEAST_RETRY: Duration = Duration::from_secs(1);

pub struct Reconciler {
    zone: Fqdn,
    debounce: Duration,
    retry: Duration,
    names: BTreeMap<Fqdn, NameState>,
    /// What was said of the names left out, each once.
    said: BTreeSet<String>,
}

#[derive(Default)]
struct NameState {
    /// What the name should have now.
    wanted: BTreeSet<IpAddr>,
    /// Whether the configuration, or a host, still has the name.
    present: bool,
    tasks: BTreeSet<String>,
    /// What the provider last took: none, of a name never written.
    sent: Option<BTreeSet<IpAddr>>,
    /// Whether it ever had an address. Nothing is written for a name before its first: at a
    /// start with nothing discovered yet, that would remove its records.
    had: bool,
    /// When it is written next.
    due: Option<Instant>,
    /// Until when an update that failed keeps the next one away.
    retry_from: Option<Instant>,
    /// Whether an update was asked for, which is made whether or not anything changed.
    asked: bool,
    /// Whether the provider is being asked now.
    writing: bool,
    error: Option<String>,
    updated: Option<Instant>,
    /// How many times the provider was asked, and how many of them it failed.
    updates: u64,
    failures: u64,
}

/// A name's state, for the report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameStatus {
    pub name: Fqdn,
    pub tasks: Vec<String>,
    pub wanted: Vec<IpAddr>,
    /// What the provider last took: none, of a name never written.
    pub written: Option<Vec<IpAddr>>,
    /// Why the last update failed, when it did.
    pub error: Option<String>,
    pub updated: Option<Instant>,
    /// How many times the provider was asked, and how many of them it failed.
    pub updates: u64,
    pub failures: u64,
    /// When it is written next, when something waits to be.
    pub due: Option<Instant>,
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

    /// Takes in what the zone should have, as the tasks spell its names. It returns what the
    /// log is to be told: each thing once.
    pub fn want(&mut self, desired: &BTreeMap<String, Wanted>, now: Instant) -> Vec<String> {
        let mut warnings = Vec::new();
        let mut once = |said: &mut BTreeSet<String>, text: String| {
            if said.insert(text.clone()) {
                warnings.push(text);
            }
        };
        // Each name in full, with what every spelling of it gives. A name a task writes keeps
        // its own addresses: a template's of the same name is left out of it.
        let mut full: BTreeMap<Fqdn, Wanted> = BTreeMap::new();
        for (text, wanted) in desired {
            let name = match in_zone(text, &self.zone) {
                Ok(name) => name,
                Err(why) => {
                    once(
                        &mut self.said,
                        format!("the name {text:?} is left out: {why}"),
                    );
                    continue;
                }
            };
            if !wanted.written && name == self.zone {
                once(
                    &mut self.said,
                    format!(
                        "a template gives a host the name {name}, which is the zone itself: the host is left out of it, and the zone's own records stay as they are. Only a name written in a task as it is can be the zone"
                    ),
                );
                continue;
            }
            if wanted.written && wanted.shadowed {
                once(
                    &mut self.said,
                    format!(
                        "{name} is written in the configuration, so it keeps its own addresses: hosts with that name, from a template, are left out of it"
                    ),
                );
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
                    once(
                        &mut self.said,
                        format!(
                            "{name} is written in the configuration, so it keeps its own addresses: hosts with that name, from a template, are left out of it"
                        ),
                    );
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
            state.tasks = wanted.tasks;
            Self::set(state, wanted.addresses, now, self.debounce);
        }
        // A name no host has any more: its records go, and then it is forgotten.
        for state in self.names.values_mut().filter(|state| !state.present) {
            Self::set(state, BTreeSet::new(), now, self.debounce);
            if state.sent.as_ref().is_none_or(BTreeSet::is_empty) {
                // Nothing of it is at the provider: nothing to remove.
                state.due = None;
            }
        }
        // One that is being written stays until that is over: what was written is to be removed.
        self.names.retain(|_, state| {
            state.present
                || state.writing
                || state.sent.as_ref().is_some_and(|sent| !sent.is_empty())
                || state.due.is_some()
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
        if state.sent.as_ref() == Some(&state.wanted) && !state.asked {
            // Back to what the provider has, within the debounce: nothing to write.
            state.due = None;
            return;
        }
        let at = now + debounce;
        state.due = Some(state.retry_from.map_or(at, |retry| at.max(retry)));
    }

    /// Asks for every name to be written again now, changed or not, past any retry. A name that
    /// never had an address is left alone: nothing was written for it.
    pub fn update_now(&mut self, now: Instant) {
        for state in self.names.values_mut().filter(|state| state.had) {
            state.asked = true;
            state.due = Some(now);
        }
    }

    /// When [`Reconciler::take`] next has a name to write.
    pub fn next(&self) -> Option<Instant> {
        self.names.values().filter_map(|state| state.due).min()
    }

    /// The name to write now, with what it should have: the one that waited longest. None,
    /// when none is due.
    pub fn take(&mut self, now: Instant) -> Option<(Fqdn, BTreeSet<IpAddr>)> {
        let (name, state) = self
            .names
            .iter_mut()
            .filter(|(_, state)| state.due.is_some_and(|due| due <= now))
            .min_by_key(|(_, state)| state.due)?;
        state.due = None;
        state.asked = false;
        state.writing = true;
        Some((name.clone(), state.wanted.clone()))
    }

    /// Takes in how writing `sent` to the name went.
    pub fn done(
        &mut self,
        name: &Fqdn,
        sent: BTreeSet<IpAddr>,
        result: Result<(), providers::Error>,
        now: Instant,
    ) {
        let Some(state) = self.names.get_mut(name) else {
            return;
        };
        state.writing = false;
        state.updates += 1;
        state.failures += u64::from(result.is_err());
        match result {
            Ok(()) => {
                state.sent = Some(sent);
                state.retry_from = None;
                state.error = None;
                state.updated = Some(now);
                if state.sent.as_ref() != Some(&state.wanted) && state.due.is_none() {
                    // It changed while it was written, and back within the debounce of that.
                    state.due = Some(now + self.debounce);
                }
            }
            Err(error) => {
                // As long as the provider asked, when it did and that is longer.
                let wait = error
                    .retry_after
                    .map_or(self.retry, |asked| asked.max(self.retry));
                let retry = now + wait;
                state.retry_from = Some(retry);
                state.error = Some(error.to_string());
                // A change that came meanwhile waits for the retry too.
                state.due = Some(state.due.map_or(retry, |due| due.max(retry)));
            }
        }
        if !state.present
            && state.due.is_none()
            && state.sent.as_ref().is_none_or(BTreeSet::is_empty)
        {
            self.names.remove(name);
        }
    }

    pub fn status(&self) -> Vec<NameStatus> {
        self.names
            .iter()
            .map(|(name, state)| NameStatus {
                name: name.clone(),
                tasks: state.tasks.iter().cloned().collect(),
                wanted: state.wanted.iter().copied().collect(),
                written: state
                    .sent
                    .as_ref()
                    .map(|sent| sent.iter().copied().collect()),
                error: state.error.clone(),
                updated: state.updated,
                updates: state.updates,
                failures: state.failures,
                due: state.due,
            })
            .collect()
    }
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

    /// Writes what is due at `now`, with success, and returns what was written.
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
            r.done(&name, addresses, Ok(()), now);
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
    fn a_name_that_lost_its_addresses_has_its_records_removed() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        write(&mut r, now + DEBOUNCE);
        r.want(&want(&[("nas", written(&[]))]), now + secs(100));
        assert_eq!(write(&mut r, now + secs(110)), ["nas.example.com = "]);
        assert_eq!(
            r.status()[0].written,
            Some(vec![]),
            "a name written stays known, with nothing"
        );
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

        // One that goes and comes back within the debounce is never written.
        r.want(&want(&[("nas", written(&[]))]), now + secs(30));
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(35));
        assert_eq!(r.next(), None);
        // And what is told again as it is changes nothing.
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(40));
        assert_eq!(r.next(), None);
    }

    #[test]
    fn an_update_that_failed_is_tried_again_after_the_retry() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, addresses) = r.take(now + DEBOUNCE).unwrap();
        r.done(
            &nas,
            addresses,
            failed("the server can't be reached"),
            now + DEBOUNCE,
        );
        assert_eq!(
            r.status()[0].error.as_deref(),
            Some("the server can't be reached")
        );
        assert_eq!(r.next(), Some(now + DEBOUNCE + RETRY));

        // A change meanwhile waits for the retry: a provider that fails is not asked sooner.
        r.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(20));
        assert_eq!(r.next(), Some(now + DEBOUNCE + RETRY));
        assert_eq!(
            write(&mut r, now + DEBOUNCE + RETRY),
            ["nas.example.com = 2001:db8::2"]
        );
        assert_eq!(r.status()[0].error, None);

        // Once it worked, a change waits the debounce alone.
        r.want(
            &want(&[("nas", written(&["2001:db8::3"]))]),
            now + secs(200),
        );
        assert_eq!(r.next(), Some(now + secs(210)));
    }

    #[test]
    fn a_change_during_an_update_that_fails_waits_for_the_retry() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, addresses) = r.take(now + DEBOUNCE).unwrap();
        // While the provider is asked, the addresses change: with no debounce, due at once.
        let mut quick = Reconciler::new(name("example.com"), Duration::ZERO, RETRY);
        quick.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (_, first) = quick.take(now).unwrap();
        quick.want(&want(&[("nas", written(&["2001:db8::2"]))]), now + secs(1));
        assert_eq!(quick.next(), Some(now + secs(1)));
        quick.done(&nas, first, failed("timed out"), now + secs(30));
        assert_eq!(
            quick.next(),
            Some(now + secs(30) + RETRY),
            "it does not run at once after the failure"
        );
        r.done(&nas, addresses, Ok(()), now + DEBOUNCE);
    }

    #[test]
    fn a_provider_that_asks_for_longer_is_left_alone_for_longer() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("nas", written(&["2001:db8::1"]))]), now);
        let (nas, addresses) = r.take(now + DEBOUNCE).unwrap();
        let mut limited = providers::Error::new("rate limited");
        limited.retry_after = Some(secs(300));
        r.done(&nas, addresses.clone(), Err(limited), now + DEBOUNCE);
        assert_eq!(r.next(), Some(now + DEBOUNCE + secs(300)));
        // And for no less than the configuration's retry.
        let (nas, _) = r.take(now + secs(400)).unwrap();
        let mut brief = providers::Error::new("rate limited");
        brief.retry_after = Some(secs(2));
        r.done(&nas, addresses, Err(brief), now + secs(400));
        assert_eq!(r.next(), Some(now + secs(400) + RETRY));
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

        let (nas, addresses) = {
            r.want(
                &want(&[("nas", written(&["2001:db8::2"])), ("never", written(&[]))]),
                now + secs(60),
            );
            r.take(now + secs(70)).unwrap()
        };
        r.done(&nas, addresses, failed("down"), now + secs(70));
        r.update_now(now + secs(80));
        assert_eq!(r.next(), Some(now + secs(80)), "past the retry");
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
        r.done(&printer, addresses, failed("down"), now + secs(110));
        assert_eq!(r.status().len(), 1);
        assert_eq!(
            write(&mut r, now + secs(110) + RETRY),
            ["printer.example.com = "]
        );
        assert!(r.status().is_empty(), "forgotten once removed");
        assert_eq!(r.next(), None);
    }

    #[test]
    fn a_name_of_a_template_never_written_is_forgotten_at_once() {
        let (mut r, now) = reconciler();
        r.want(&want(&[("printer", template(&["fd00::1"]))]), now);
        r.want(&want(&[]), now + secs(5));
        assert!(r.status().is_empty());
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
                "nas.example.com is written in the configuration, so it keeps its own addresses: hosts with that name, from a template, are left out of it"
            ]
        );
        assert!(r.want(&both, now + secs(1)).is_empty(), "said once");
        assert_eq!(
            write(&mut r, now + secs(11)),
            ["nas.example.com = 2001:db8::1"]
        );
    }

    /// Of one spelling, the template's host is left out before: the name says so.
    #[test]
    fn a_name_written_that_a_template_gave_a_host_says_so() {
        let (mut r, now) = reconciler();
        let mut nas = written(&["2001:db8::1"]);
        nas.shadowed = true;
        let warnings = r.want(&want(&[("nas", nas)]), now);
        assert_eq!(
            warnings,
            [
                "nas.example.com is written in the configuration, so it keeps its own addresses: hosts with that name, from a template, are left out of it"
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
            warnings[0].starts_with(
                "a template gives a host the name example.com, which is the zone itself"
            )
        );
        assert!(r.status().is_empty());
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
            warnings[0].contains("is not of the zone example.com"),
            "{warnings:?}"
        );
        assert_eq!(
            write(&mut r, now + DEBOUNCE),
            ["ok.example.com = 2001:db8::2"]
        );
    }
}
