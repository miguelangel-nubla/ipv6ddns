//! What happened lately, and the warnings: what the report shows of the past, which `--live`
//! shows in place of the log.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::app::State;
use crate::report::{Line, Mood, Role};

/// How many of the last events are kept.
pub const KEPT: usize = 30;

/// How long an error is in an event at the most: the report has it whole.
const SHORT: usize = 120;

/// Something that happened, at a second of the clock of the wall.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Event {
    pub at: i64,
    pub mood: Mood,
    /// What happened, in its parts: each thing in its color.
    pub said: Line,
}

impl Event {
    pub fn text(&self) -> &str {
        &self.said.text
    }
}

/// Something of the configuration that runs, and does nothing: said once, from when it first
/// was.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Warning {
    pub at: i64,
    /// What it says, in its parts: each thing in its color.
    pub said: Line,
}

impl Warning {
    pub fn text(&self) -> &str {
        &self.said.text
    }
}

#[derive(Default)]
struct Kept {
    recent: VecDeque<Event>,
    warnings: Vec<Warning>,
}

/// The last events and the warnings, shared by whoever tells them and the report.
#[derive(Clone, Default)]
pub struct Events(Arc<Mutex<Kept>>);

impl Events {
    fn kept(&self) -> std::sync::MutexGuard<'_, Kept> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Keeps an event: the oldest goes past [`KEPT`].
    pub fn push(&self, mood: Mood, said: impl Into<Line>) {
        let mut kept = self.kept();
        if kept.recent.len() == KEPT {
            kept.recent.pop_back();
        }
        kept.recent.push_front(Event {
            at: seconds_now(),
            mood,
            said: said.into(),
        });
    }

    /// Keeps a warning, once: it is an event too. The caller logs it.
    pub fn warn(&self, said: impl Into<Line>) {
        let said: Line = said.into();
        {
            let mut kept = self.kept();
            if kept
                .warnings
                .iter()
                .any(|warning| warning.said.text == said.text)
            {
                return;
            }
            // Some warnings carry a host's name, which the network makes up at will: past
            // WARNINGS_MOST, the oldest goes.
            if kept.warnings.len() >= WARNINGS_MOST {
                kept.warnings.remove(0);
            }
            kept.warnings.push(Warning {
                at: seconds_now(),
                said: said.clone(),
            });
        }
        self.push(Mood::Waits, Line::new("warning: ").then(said));
    }

    /// The last events, the newest first.
    pub fn recent(&self) -> Vec<Event> {
        self.kept().recent.iter().cloned().collect()
    }

    /// The warnings, in the order they were first said.
    pub fn warnings(&self) -> Vec<Warning> {
        self.kept().warnings.clone()
    }
}

fn seconds_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// An error in one line, cut where it is long.
pub fn short(error: &str) -> String {
    let line = one_line(error);
    match line.char_indices().nth(SHORT) {
        Some((at, _)) => format!("{}...", &line[..at]),
        None => line,
    }
}

/// The names of the hosts, each by its MAC, with what said it: to tell those given and those
/// withdrawn.
pub fn host_names(
    snapshot: &discovery::Snapshot,
) -> BTreeMap<(String, String), Vec<discovery::NameOrigin>> {
    snapshot
        .hosts
        .values()
        .flat_map(|host| {
            host.names.values().map(|name| {
                let by = name.said.iter().map(|said| said.origin.clone()).collect();
                ((host.mac.to_string(), name.name.as_str().to_string()), by)
            })
        })
        .collect()
}

/// Tells the names a host was given, and those it lost, from one snapshot to the next.
pub fn names_changed(
    events: &Events,
    before: &BTreeMap<(String, String), Vec<discovery::NameOrigin>>,
    now: &BTreeMap<(String, String), Vec<discovery::NameOrigin>>,
) {
    // A name has no control character: the discovery made each one a '?' where it read it.
    for ((mac, name), by) in now {
        if !before.contains_key(&(mac.clone(), name.clone())) {
            // What said it, as the report says it: `mdns on eth0`, `reported by router`.
            let mut said = Line::new("host ")
                .part(Role::Mac, mac)
                .text(" named ")
                .part(Role::Host, name)
                .text(": ");
            for (i, origin) in by.iter().enumerate() {
                if i > 0 {
                    said = said.text(", ");
                }
                said = said.then(crate::report::name_origin(origin));
            }
            events.push(Mood::Plain, said);
        }
    }
    for (mac, name) in before.keys() {
        if !now.contains_key(&(mac.clone(), name.clone())) {
            events.push(
                Mood::Plain,
                Line::new("host ")
                    .part(Role::Mac, mac)
                    .text(" no longer named ")
                    .part(Role::Host, name),
            );
        }
    }
}

/// What the report shows of a part, which an event is told of when it changes.
#[derive(Clone, Default, PartialEq, Eq)]
struct Seen {
    sources: BTreeMap<String, (Vec<String>, Option<String>)>,
    plugins: BTreeMap<String, Option<String>>,
    blocklists: BTreeMap<String, (Option<u64>, usize, Option<String>)>,
    certificates: BTreeMap<String, (Option<i64>, Option<String>)>,
    home_assistant: Option<bool>,
}

fn seen(state: &State) -> Seen {
    let sources = state
        .sources
        .iter()
        .map(|(name, (_, status))| {
            let status = status.borrow();
            let addresses = status.addresses.iter().map(ToString::to_string).collect();
            (name.clone(), (addresses, status.error.clone()))
        })
        .collect();
    let plugins = state
        .plugins
        .iter()
        .map(|(name, (_, status))| (name.clone(), status.borrow().error.clone()))
        .collect();
    let blocklists = state
        .blocklists
        .iter()
        .map(|(name, loaded)| {
            let loaded = loaded.borrow();
            (
                name.clone(),
                (
                    loaded.last_success,
                    loaded.list.len(),
                    loaded.last_error.clone(),
                ),
            )
        })
        .collect();
    let certificates = state
        .certificates
        .iter()
        .map(|certificate| {
            let getting = certificate
                .getting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .error
                .clone();
            let files = certificate
                .error
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clone();
            (
                certificate.name.clone(),
                (
                    certificate.shown().map(|shown| shown.not_after),
                    files.or(getting),
                ),
            )
        })
        .collect();
    Seen {
        sources,
        plugins,
        blocklists,
        certificates,
        home_assistant: state
            .home_assistant
            .as_ref()
            .map(|connected| *connected.borrow()),
    }
}

/// Of an error before and now: what to tell, when it started or ended.
fn turned(before: Option<&String>, now: Option<&String>) -> Option<Option<String>> {
    match (before, now) {
        (None, Some(error)) => Some(Some(short(error))),
        (Some(_), None) => Some(None),
        _ => None,
    }
}

/// The events of what changed from `before` to `now`.
fn compare(events: &Events, before: &Seen, now: &Seen) {
    for (name, (addresses, error)) in &now.sources {
        let (had, failed) = before
            .sources
            .get(name)
            .map_or((None, None), |(had, failed)| (Some(had), failed.as_ref()));
        if had.is_none_or(|had| had != addresses) && (had.is_some() || !addresses.is_empty()) {
            let said = Line::new("source ").part(Role::Object, name).text(": ");
            let said = if addresses.is_empty() {
                said.text("no address")
            } else {
                said.list(Role::Address, addresses, ", ")
            };
            events.push(Mood::Plain, said);
        }
        let source = || Line::new("source ").part(Role::Object, name);
        match turned(failed, error.as_ref()) {
            Some(Some(error)) => {
                events.push(Mood::Fails, source().text(format!(" failed: {error}")));
            }
            Some(None) => events.push(Mood::Works, source().text(" works again")),
            None => {}
        }
    }
    for (name, error) in &now.plugins {
        let failed = before.plugins.get(name).and_then(Option::as_ref);
        let plugin = || Line::new("plugin ").part(Role::Object, name);
        match turned(failed, error.as_ref()) {
            Some(Some(error)) => {
                events.push(
                    Mood::Fails,
                    plugin().text(format!(": reading failed: {error}")),
                );
            }
            Some(None) => events.push(Mood::Works, plugin().text(" reads again")),
            None => {}
        }
    }
    for (name, (success, names, error)) in &now.blocklists {
        let (had, failed) = before
            .blocklists
            .get(name)
            .map_or((None, None), |(had, _, failed)| (*had, failed.as_ref()));
        let blocklist = || Line::new("blocklist ").part(Role::Object, name);
        if success.is_some() && *success != had {
            events.push(
                Mood::Works,
                blocklist().text(format!(": downloaded, {names} names")),
            );
        }
        if let Some(Some(error)) = turned(failed, error.as_ref()) {
            events.push(
                Mood::Fails,
                blocklist().text(format!(": its download failed: {error}")),
            );
        }
    }
    for (name, (until, error)) in &now.certificates {
        let (had, failed) = before
            .certificates
            .get(name)
            .map_or((None, None), |(had, failed)| (*had, failed.as_ref()));
        let certificate = || Line::new("certificate ").part(Role::Object, name);
        if let Some(until) = until
            && Some(*until) != had
        {
            events.push(
                Mood::Works,
                certificate().text(format!(
                    ": {}, until {}",
                    if had.is_some() { "renewed" } else { "got" },
                    crate::report::date(*until)
                )),
            );
        }
        if let Some(Some(error)) = turned(failed, error.as_ref()) {
            events.push(Mood::Fails, certificate().text(format!(": {error}")));
        }
    }
    if let Some(connected) = now.home_assistant
        && now.home_assistant != before.home_assistant
        && (connected || before.home_assistant.is_some())
    {
        if connected {
            events.push(Mood::Works, "Home Assistant connected");
        } else {
            events.push(Mood::Waits, "Home Assistant went away");
        }
    }
}

/// How often the parts are looked at for what changed.
const LOOK: Duration = Duration::from_secs(1);

/// Tells an event when a source, a plugin, a blocklist, a certificate or Home Assistant
/// changes, until `stop`: each is looked at every second, as the report would.
pub async fn follow(state: State, stop: CancellationToken) {
    // What is there at the start, as a certificate read from its file, is no event: only what
    // changes after.
    let mut before = seen(&state);
    loop {
        let now = seen(&state);
        if now != before {
            compare(&state.events, &before, &now);
            before = now;
        }
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(LOOK) => {}
        }
    }
}

/// The most warnings kept.
const WARNINGS_MOST: usize = 256;

/// A text of a server or a program in one line, with a control that is not a space shown as
/// `?`: an escape of a terminal must not reach `--live` or `/status.txt`.
pub fn one_line(text: &str) -> String {
    let clean: String = text
        .chars()
        .map(|c| {
            if c.is_control() && !c.is_whitespace() {
                '?'
            } else {
                c
            }
        })
        .collect();
    clean.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_warnings_kept_are_bounded() {
        let events = Events::default();
        for i in 0..10_000 {
            events.warn(format!("warning {i}"));
        }
        assert_eq!(events.warnings().len(), WARNINGS_MOST);
    }

    #[test]
    fn a_control_of_an_error_is_shown_as_a_question_mark() {
        assert_eq!(one_line("a\x1b[2Jb\u{7}c\n  d"), "a?[2Jb?c d");
        assert_eq!(short("a\x1b[31mred"), "a?[31mred");
    }

    #[test]
    fn the_last_events_are_kept_the_newest_first() {
        let events = Events::default();
        for i in 0..KEPT + 5 {
            events.push(Mood::Plain, format!("event {i}"));
        }
        let recent = events.recent();
        assert_eq!(recent.len(), KEPT);
        assert_eq!(recent[0].text(), format!("event {}", KEPT + 4));
        assert_eq!(recent[KEPT - 1].text(), "event 5", "the oldest went");
    }

    #[test]
    fn a_warning_is_kept_once_and_is_an_event() {
        let events = Events::default();
        events.warn("zone lan: the name \"a b\" is left out");
        events.warn("zone lan: the name \"a b\" is left out");
        events.warn("there is a push source, and no web server");
        let warnings: Vec<String> = events
            .warnings()
            .into_iter()
            .map(|w| w.text().to_string())
            .collect();
        assert_eq!(
            warnings,
            [
                "zone lan: the name \"a b\" is left out",
                "there is a push source, and no web server"
            ]
        );
        assert_eq!(events.recent().len(), 2);
        assert_eq!(events.recent()[1].mood, Mood::Waits);
    }

    #[test]
    fn an_error_in_an_event_is_short() {
        assert_eq!(
            short("the server\n  answered 500"),
            "the server answered 500"
        );
        let long = "x".repeat(300);
        assert_eq!(short(&long).len(), SHORT + 3);
    }

    #[tokio::test]
    async fn a_source_that_changes_or_fails_is_told_once() {
        use tokio::sync::watch;
        let mut state = State::empty();
        let (tx, rx) = watch::channel(sources::Status::default());
        state.sources.insert("wan".into(), ("http", rx));
        let mut before = seen(&state);
        let mut look = |state: &State| {
            let now = seen(state);
            compare(&state.events, &before, &now);
            before = now;
        };
        look(&state);
        assert!(state.events.recent().is_empty(), "no address yet: nothing");
        tx.send_modify(|status| status.addresses = ["203.0.113.5".parse().unwrap()].into());
        look(&state);
        tx.send_modify(|status| status.error = Some("timed out".into()));
        look(&state);
        tx.send_modify(|status| status.error = Some("timed out again".into()));
        look(&state);
        tx.send_modify(|status| status.error = None);
        look(&state);
        let told: Vec<String> = state
            .events
            .recent()
            .into_iter()
            .map(|e| e.text().to_string())
            .collect();
        assert_eq!(
            told,
            [
                "source wan works again",
                "source wan failed: timed out",
                "source wan: 203.0.113.5"
            ]
        );
    }

    #[test]
    fn a_name_given_and_withdrawn_is_told() {
        let events = Events::default();
        let key = |name: &str| ("00:11:22:33:44:55".to_string(), name.to_string());
        let mdns = discovery::NameOrigin::Protocol {
            protocol: discovery::Protocol::Mdns,
            on: Some(discovery::Interface::new("eth0")),
        };
        let dhcp = discovery::NameOrigin::Reported {
            by: discovery::Reporter {
                name: "dhcp".into(),
                kind: "dhcp".into(),
            },
            from: None,
        };
        let before = [(key("nas.local"), vec![mdns])].into();
        let now = [(key("printer.local"), vec![dhcp])].into();
        names_changed(&events, &before, &now);
        let told: Vec<String> = events
            .recent()
            .into_iter()
            .map(|e| e.text().to_string())
            .collect();
        assert_eq!(
            told,
            [
                "host 00:11:22:33:44:55 no longer named nas.local",
                "host 00:11:22:33:44:55 named printer.local: reported by dhcp"
            ]
        );
    }
}
