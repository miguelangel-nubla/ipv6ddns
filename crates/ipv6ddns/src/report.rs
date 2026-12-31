//! The report: everything the program knows, as one tree, drawn as text, as a web page and in the
//! terminal. All three draw the same tree, so they can't disagree.

use std::fmt::Write as _;
use std::time::Duration;

use tokio::time::Instant;
use values::natural;

use crate::app::State;
use crate::reconcile::Why;

/// The state of what a line describes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mood {
    /// It says nothing about state.
    Plain,
    Works,
    /// It waits, or has no address.
    Waits,
    Fails,
}

/// What a part of a line is, shown by its color, one per kind of thing. The rest of the line is
/// plain, or in its mood's color when it waits or fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A section title.
    Heading,
    /// A zone, or its domain.
    Zone,
    /// A task.
    Task,
    /// A host: a name in DNS, or a name a host is found by.
    Host,
    /// A host's MAC.
    Mac,
    /// An interface, or a destination of discovery's packets, such as the DNS servers.
    Interface,
    /// Another part of the configuration: a listener, a resolver, a source, a plugin, a blocklist,
    /// a certificate, Home Assistant's device.
    Object,
    /// An address, or a place something listens on.
    Address,
    /// A detail: a time, how something was seen, a label.
    Quiet,
    /// A status, in its line's mood: `serving`.
    Status,
}

/// How a part of a line is drawn: in a role's color, or the line's mood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paint {
    Mood(Mood),
    Role(Role),
}

/// A report line, with the lines under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub mood: Mood,
    pub under: Vec<Line>,
    /// The byte ranges of the text that have a role, in order and non-overlapping. Only the builder
    /// writes them, as it adds each part: no text is searched to find what it is.
    marks: Vec<(std::ops::Range<usize>, Role)>,
    /// Whether a narrower screen wraps it onto several lines instead of cutting it: an error, which
    /// is read in full.
    pub wraps: bool,
    /// The page class given to this line and those under it, which a page toggle hides:
    /// `link-local` for a link-local address.
    pub hides: Option<&'static str>,
}

impl Line {
    pub fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            mood: Mood::Plain,
            under: Vec::new(),
            marks: Vec::new(),
            wraps: false,
            hides: None,
        }
    }

    /// A section's line: its title, then a summary of the whole section.
    pub fn section(title: &str) -> Self {
        Self::empty().part(Role::Heading, format!("{title}:"))
    }

    /// An empty line, which its parts fill.
    pub fn empty() -> Self {
        Self::new("")
    }

    /// A line that is entirely a detail.
    pub(crate) fn quiet(text: impl Into<String>) -> Self {
        Self::empty().part(Role::Quiet, text.into())
    }

    /// Adds plain text, with no role, in the line's mood when it waits or fails.
    pub fn text(mut self, text: impl AsRef<str>) -> Self {
        self.text.push_str(text.as_ref());
        self
    }

    /// Adds a part with a role, which sets its color.
    pub fn part(mut self, role: Role, text: impl AsRef<str>) -> Self {
        let start = self.text.len();
        self.text.push_str(text.as_ref());
        if self.text.len() > start {
            self.marks.push((start..self.text.len(), role));
        }
        self
    }

    /// Adds a list's items, each with the role, separated by `between`.
    pub fn list<T: AsRef<str>>(
        self,
        role: Role,
        items: impl IntoIterator<Item = T>,
        between: &str,
    ) -> Self {
        self.list_in(role, items, between, None)
    }

    /// Adds a list like [`Line::list`], with the separators in the role too: a detail list among
    /// details.
    pub fn list_in<T: AsRef<str>>(
        mut self,
        role: Role,
        items: impl IntoIterator<Item = T>,
        between: &str,
        between_role: Option<Role>,
    ) -> Self {
        for (i, item) in items.into_iter().enumerate() {
            if i > 0 {
                self = match between_role {
                    Some(of) => self.part(of, between),
                    None => self.text(between),
                };
            }
            self = self.part(role, item);
        }
        self
    }

    /// Adds another line's text and parts as they are: a description built once.
    pub fn then(mut self, other: Line) -> Self {
        let at = self.text.len();
        self.text.push_str(&other.text);
        self.marks.extend(
            other
                .marks
                .into_iter()
                .map(|(part, role)| (part.start + at..part.end + at, role)),
        );
        self
    }

    /// Pads with spaces up to column `at`, if not already past it: lines times up in columns.
    pub fn pad(self, at: usize) -> Self {
        let wide = self.text.chars().count();
        self.text(" ".repeat(at.saturating_sub(wide)))
    }

    pub fn mood(mut self, mood: Mood) -> Self {
        self.mood = mood;
        self
    }

    pub fn with(mut self, under: Vec<Line>) -> Self {
        self.under = under;
        self
    }

    /// Adds a list with each item on its own line under this one, even when there is only one:
    /// `--live` cuts lines at the screen width.
    pub fn each(mut self, items: Vec<Line>) -> Self {
        self.under.extend(items);
        self
    }

    /// Adds a list like [`Line::each`], each item entirely in the role.
    pub fn each_of<T: AsRef<str>>(self, role: Role, items: impl IntoIterator<Item = T>) -> Self {
        self.each(
            items
                .into_iter()
                .map(|item| Line::empty().part(role, item))
                .collect(),
        )
    }

    /// The line's text, without trailing spaces, in parts, each with how it is drawn. A part with a
    /// role is in its role's color, and a status in the line's mood; the rest is in the mood's
    /// color on a line that waits or fails, and plain on one that works.
    pub fn pieces(&self) -> Vec<(Paint, &str)> {
        let text = self.text.trim_end();
        let mood = Paint::Mood(self.mood);
        let rest = match self.mood {
            Mood::Works => Paint::Mood(Mood::Plain),
            _ => mood,
        };
        let mut ranges: Vec<(Paint, std::ops::Range<usize>)> = Vec::new();
        let mut push = |paint: Paint, range: std::ops::Range<usize>| {
            if range.is_empty() {
                return;
            }
            match ranges.last_mut() {
                Some((last, before)) if *last == paint && before.end == range.start => {
                    before.end = range.end
                }
                _ => ranges.push((paint, range)),
            }
        };
        let mut at = 0;
        for (part, role) in &self.marks {
            let (start, end) = (part.start.min(text.len()), part.end.min(text.len()));
            if start >= end {
                continue;
            }
            push(rest, at..start);
            let paint = match role {
                Role::Status => mood,
                role => Paint::Role(*role),
            };
            push(paint, start..end);
            at = end;
        }
        push(rest, at..text.len());
        ranges
            .into_iter()
            .map(|(paint, range)| (paint, &text[range]))
            .collect()
    }
}

/// A zone's warning, as the report shows it: `zone home: nas.lan.example.com is written in the
/// configuration, ...`, each name in its color.
pub(crate) fn zone_warning(key: &str, warning: &crate::reconcile::Warning) -> Line {
    use crate::reconcile::Warning;
    let line = Line::new("zone ").part(Role::Zone, key).text(": ");
    match warning {
        Warning::LeftOut { text, why } => line
            .text("the name ")
            .part(Role::Host, format!("{text:?}"))
            .text(format!(" is left out: {why}")),
        Warning::TheZone { name } => line
            .text("a template gives a host the name ")
            .part(Role::Zone, name.to_string())
            .text(Warning::THE_ZONE),
        Warning::Written { name } => line
            .part(Role::Host, name.to_string())
            .text(Warning::WRITTEN),
    }
}

/// Plain text as a line, with no role parts.
impl From<String> for Line {
    fn from(text: String) -> Self {
        Self::new(text)
    }
}

impl From<&str> for Line {
    fn from(text: &str) -> Self {
        Self::new(text)
    }
}

/// Why something failed, on its own line under it: one line however long, which `--live` wraps at
/// the screen width.
fn why(error: &str) -> Line {
    let mut line = Line::quiet(crate::events::one_line(error));
    line.wraps = true;
    line
}

/// A duration for humans: its two largest units, such as 3h59m or 2m51s.
pub fn lasting(time: Duration) -> String {
    let seconds = time.as_secs();
    let (days, hours, minutes, rest) = (
        seconds / 86400,
        seconds % 86400 / 3600,
        seconds % 3600 / 60,
        seconds % 60,
    );
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{rest}s"),
        (0, 0, _) => format!("{minutes}m{rest}s"),
        (0, _, _) => format!("{hours}h{minutes}m"),
        _ => format!("{days}d{hours}h"),
    }
}

/// A wall-clock second as a date: 2026-12-01T16:10:28Z.
pub fn date(seconds: i64) -> String {
    let (days, of_day) = (seconds.div_euclid(86400), seconds.rem_euclid(86400));
    // Days since 1970 as year, month and day, using the calendar's cycles.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60
    )
}

fn seconds_now() -> i64 {
    i64::try_from(crate::files::seconds_now()).unwrap_or(i64::MAX)
}

fn zones(state: &State, now: Instant) -> Line {
    let (mut all, mut with, mut failing) = (0, 0, 0);
    let mut under = Vec::new();
    for (key, (provider, status)) in &state.zones {
        let status = status.borrow().clone();
        let head = Line::empty().part(Role::Zone, key).text(": ");
        let head = match (&status.zone, &status.error) {
            (Some(zone), _) => head.part(Role::Zone, zone.to_string()),
            (None, Some(_)) => head.text("its name is not known yet: asking for it failed"),
            (None, None) => head.text("its name is not known yet"),
        };
        let head = head.text(format!(", at {provider}"));
        let mood = if status.zone.is_none() && status.error.is_some() {
            Mood::Fails
        } else {
            Mood::Plain
        };
        let mut names = Vec::new();
        for name in &status.names {
            all += 1;
            let in_ = |due: Instant| lasting(due.saturating_duration_since(now));
            let when = match (name.writing, name.due, name.waits, name.updated) {
                (true, _, _, _) => "writing now".to_string(),
                (false, Some(_), Some(Why::Asked), _) => "next update now, as asked".to_string(),
                (false, Some(due), Some(Why::Retry), _) => {
                    format!("retry in {}, after an error", in_(due))
                }
                (false, Some(due), Some(Why::Orphan), _) => format!(
                    "removed in {}, unless a host has it again: written before the start, and nothing has had it since",
                    in_(due)
                ),
                (false, Some(due), _, _) => format!("next update in {}, after a change", in_(due)),
                (false, None, _, Some(updated)) => format!(
                    "last update {} ago",
                    lasting(now.saturating_duration_since(updated))
                ),
                (false, None, _, None) => "never written".to_string(),
            };
            let (said, mood) = if name.error.is_some() {
                failing += 1;
                (": it failed ".to_string(), Mood::Fails)
            } else if name.wanted.is_empty() {
                (": no address ".to_string(), Mood::Waits)
            } else {
                with += 1;
                let mood = if name.due.is_some() || name.writing {
                    Mood::Waits
                } else {
                    Mood::Works
                };
                (": ".to_string(), mood)
            };
            // In its parentheses: the tasks that give it, then when.
            let line = Line::empty()
                .part(Role::Host, name.name.as_str())
                .text(said)
                .part(Role::Quiet, "(");
            let line = match name.tasks.len() {
                0 => line,
                n => line
                    .part(Role::Quiet, if n == 1 { "task " } else { "tasks " })
                    .list_in(Role::Task, &name.tasks, ", ", Some(Role::Quiet))
                    .part(Role::Quiet, "; "),
            }
            .part(Role::Quiet, format!("{when})"));
            let addresses = name
                .error
                .iter()
                .map(|error| why(error))
                .chain(
                    name.wanted
                        .iter()
                        .map(|ip| Line::empty().part(Role::Address, ip.to_string())),
                )
                .collect();
            names.push(line.mood(mood).with(addresses));
        }
        // Why its name is unknown, before its names.
        if status.zone.is_none()
            && let Some(error) = &status.error
        {
            names.insert(0, why(error));
        }
        under.push(head.mood(mood).with(names));
    }
    // Resolver zones have no updates: what they hold is what is answered.
    for (name, runtime) in &state.resolvers {
        for zone in runtime.zones(std::time::Instant::now()) {
            let mut names = Vec::new();
            for (host, addresses) in zone.1 {
                all += 1;
                let (mood, said) = if addresses.is_empty() {
                    (Mood::Waits, ": no address")
                } else {
                    (Mood::Works, ":")
                };
                with += usize::from(!addresses.is_empty());
                names.push(
                    Line::empty()
                        .part(Role::Host, &host)
                        .text(said)
                        .mood(mood)
                        .with(
                            addresses
                                .iter()
                                .map(|ip| Line::empty().part(Role::Address, ip.to_string()))
                                .collect(),
                        ),
                );
            }
            under.push(
                Line::empty()
                    .part(Role::Zone, &zone.0)
                    .text(", answered by the resolver ")
                    .part(Role::Object, name)
                    .with(names),
            );
        }
    }
    let mood = if failing > 0 {
        Mood::Fails
    } else {
        Mood::Plain
    };
    Line::section("DNS")
        .text(format!(
            " {all} names, {with} with addresses, {} without; {failing} failing",
            all - with - failing
        ))
        .mood(mood)
        .with(under)
}

fn resolvers(state: &State) -> Option<Line> {
    if state.resolvers.is_empty() {
        return None;
    }
    let mut under = Vec::new();
    let mut serving = 0;
    for (name, runtime) in &state.resolvers {
        let status = runtime.status();
        let sockets = runtime.sockets();
        serving += usize::from(sockets > 0);
        let head = if sockets > 0 {
            Line::empty()
                .part(Role::Object, name)
                .text(": ")
                .part(Role::Status, "serving")
                .mood(Mood::Works)
        } else {
            Line::empty()
                .part(Role::Object, name)
                .text(": not serving: none of its addresses is listened on")
                .mood(Mood::Fails)
        };
        let mut lines = Vec::new();
        let listening: Vec<String> = state
            .listening()
            .into_iter()
            .filter(|socket| socket.resolver.as_deref() == Some(name))
            .map(|socket| socket.told())
            .collect();
        if !listening.is_empty() {
            lines.push(Line::new("Listening:").each_of(Role::Address, &listening));
        }
        let of = |key: &str| status[key].as_array().cloned().unwrap_or_default();
        let zones = of("zones");
        if !zones.is_empty() {
            let zones = zones.iter().map(|zone| {
                Line::empty()
                    .part(Role::Zone, zone["zone"].as_str().unwrap_or_default())
                    .text(format!(
                        " ({} names, {} records, TTL {}s)",
                        zone["names"], zone["records"], zone["ttl"]
                    ))
            });
            lines.push(Line::new("Zones:").each(zones.collect()));
        }
        // Each server, with its failure count: one that failed is shown as waiting.
        let servers = |line: Line, list: &[serde_json::Value]| -> Line {
            let servers = list.iter().map(|server| {
                let failed = server["failures"].as_u64().unwrap_or(0) > 0;
                Line::empty()
                    .part(Role::Address, server["server"].as_str().unwrap_or_default())
                    .text(format!(" ({} failed)", server["failures"]))
                    .mood(if failed { Mood::Waits } else { Mood::Plain })
            });
            line.each(servers.collect())
        };
        lines.push(servers(Line::new("Upstream:"), &of("upstream")));
        for forward in of("forward") {
            let head = Line::new("Forward: ")
                .part(Role::Zone, forward["domain"].as_str().unwrap_or_default())
                .text(":");
            lines.push(servers(
                head,
                forward["upstream"]
                    .as_array()
                    .map_or(&[][..], Vec::as_slice),
            ));
        }
        if let Some(block) = status["block"].as_object() {
            let list = |key: &str| -> Vec<String> {
                block[key]
                    .as_array()
                    .map(|all| {
                        all.iter()
                            .filter_map(|one| one.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let mut of_block = vec![Line::new("lists:").each_of(Role::Object, list("lists"))];
            let allow = list("allow");
            if !allow.is_empty() {
                of_block.push(Line::new("never blocked:").each_of(Role::Host, allow));
            }
            lines.push(
                Line::new(format!(
                    "Block: answered {}, TTL {}s",
                    block["answer"].as_str().unwrap_or_default(),
                    block["ttl"]
                ))
                .with(of_block),
            );
        }
        let queries: Vec<String> = status["queries"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(kind, count)| format!("{kind} {count}"))
            .collect();
        lines.push(Line::new(format!("Queries: {}", queries.join(", "))));
        let stale: Vec<String> = status["cache_stale_answers"]
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, count)| count.as_u64().unwrap_or(0) > 0)
            .map(|(reason, count)| format!("{reason} {count}"))
            .collect();
        let mut cache = format!(
            "Cache: {} of {}",
            status["cache_entries"], status["cache_size"]
        );
        if status["cache_stale_entries"].as_u64().unwrap_or(0) > 0 {
            cache += &format!(", {} stale", status["cache_stale_entries"]);
        }
        if status["cache_prefetches"].as_u64().unwrap_or(0) > 0 {
            cache += &format!(", prefetched {}", status["cache_prefetches"]);
        }
        if !stale.is_empty() {
            cache += &format!(", told stale: {}", stale.join(", "));
        }
        lines.push(Line::new(cache));
        if let Some(keys) = status["keys"].as_object() {
            for (key, of) in keys {
                let permissions = of["permissions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|one| one.as_str())
                    .map(Line::new)
                    .collect();
                lines.push(
                    Line::new("Key ")
                        .part(Role::Object, key)
                        .text(format!(
                            ": {} updates applied, {} refused; it may update:",
                            of["applied"], of["refused"]
                        ))
                        .each(permissions),
                );
            }
        }
        under.push(head.with(lines));
    }
    let mood = if serving < state.resolvers.len() {
        Mood::Fails
    } else {
        Mood::Plain
    };
    Some(
        Line::section("Resolvers")
            .text(format!(" {}, {serving} serving", state.resolvers.len()))
            .mood(mood)
            .with(under),
    )
}

fn certificates(state: &State) -> Option<Line> {
    if state.certificates.is_empty() {
        return None;
    }
    let now = seconds_now();
    let under = state
        .certificates
        .iter()
        .map(|certificate| {
            let getting = certificate
                .getting
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone();
            let Some(shown) = certificate.shown() else {
                // One ipv6ddns obtains itself, and hasn't obtained yet.
                let said = if getting.error.is_some() {
                    format!(
                        ": getting it failed, and is tried again in {}",
                        lasting(Duration::from_secs(
                            getting
                                .next_attempt
                                .unwrap_or(0)
                                .saturating_sub(u64::try_from(now).unwrap_or(0))
                        ))
                    )
                } else {
                    ": it is being got".to_string()
                };
                let mood = if getting.error.is_some() {
                    Mood::Fails
                } else {
                    Mood::Waits
                };
                return Line::empty()
                    .part(Role::Object, &certificate.name)
                    .text(format!(": none yet{said}; for:"))
                    .mood(mood)
                    .with(getting.error.iter().map(|error| why(error)).collect())
                    .each_of(Role::Host, certificate.names());
            };
            let left = shown.not_after - now;
            // Amber from two weeks before it expires, and red once it has.
            let mood = if left <= 0 {
                Mood::Fails
            } else if left < 14 * 86400 {
                Mood::Waits
            } else {
                Mood::Works
            };
            let ends = if left <= 0 {
                format!("ended {}", date(shown.not_after))
            } else {
                format!("until {}", date(shown.not_after))
            };
            let mut line = Line::empty()
                .part(Role::Object, &certificate.name)
                .text(format!(": {ends}; for:"))
                .mood(mood);
            if let Some(error) = certificate
                .error
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .as_deref()
            {
                line.under.push(
                    Line::new(
                        "its files changed, and don't read: the one before is shown meanwhile",
                    )
                    .mood(Mood::Fails)
                    .with(vec![why(error)]),
                );
            }
            if let Some(error) = &getting.error {
                line.under.push(
                    Line::new(
                        "its renewal failed, and is tried again: the one it has is shown meanwhile",
                    )
                    .mood(Mood::Waits)
                    .with(vec![why(error)]),
                );
            }
            // The failure first, then the names.
            line.each_of(Role::Host, &shown.names)
        })
        .collect();
    Some(Line::section("Certificates").with(under))
}

fn listeners(state: &State) -> Option<Line> {
    let sockets = state.listening();
    if sockets.is_empty() {
        return None;
    }
    // Each listener's sockets, in order of first appearance: DNS, then encrypted, IPv4 first.
    let rank = |scheme: &str| {
        ["dns", "tls", "quic", "https", "http", "esphome"]
            .iter()
            .position(|of| *of == scheme)
            .unwrap_or(usize::MAX)
    };
    let mut listeners: Vec<(String, Vec<crate::app::Socket>)> = Vec::new();
    for socket in sockets {
        match listeners
            .iter_mut()
            .find(|(name, _)| *name == socket.listener)
        {
            Some((_, of)) => of.push(socket),
            None => listeners.push((socket.listener.clone(), vec![socket])),
        }
    }
    let wide = listeners
        .iter()
        .flat_map(|(_, of)| of.iter().map(|socket| socket.told().chars().count()))
        .max()
        .unwrap_or(0);
    let under = listeners
        .into_iter()
        .map(|(name, mut of)| {
            of.sort_by(|a, b| {
                (rank(a.scheme), a.at.is_ipv6(), a.at.ip(), a.at.port()).cmp(&(
                    rank(b.scheme),
                    b.at.is_ipv6(),
                    b.at.ip(),
                    b.at.port(),
                ))
            });
            let lines = of.iter().map(listening).map(|(told, names)| {
                let pad = wide.saturating_sub(told.chars().count());
                let line = Line::empty().part(Role::Address, &told);
                match names {
                    None => line,
                    Some(names) => {
                        let names = names.into_iter().map(|(name, covered)| {
                            let line = match name {
                                Some(name) => Line::empty().part(Role::Host, name),
                                None => Line::new("no name"),
                            };
                            if covered {
                                line
                            } else {
                                line.text(" (not in its certificate)").mood(Mood::Waits)
                            }
                        });
                        line.text(format!("{:pad$}    as:", ""))
                            .each(names.collect())
                    }
                }
            });
            Line::empty()
                .part(Role::Object, &name)
                .text(":")
                .with(lines.collect())
        })
        .collect();
    Some(Line::section("Listeners").with(under))
}

/// What router advertisements say about each listener's encrypted DNS, on each interface, or why
/// they don't.
fn advertised(state: &State) -> Option<Line> {
    let advertising = std::sync::Arc::clone(&state.advertising.borrow());
    if advertising.is_empty() {
        return None;
    }
    let under = advertising
        .iter()
        .map(|of| {
            let head = Line::empty().part(Role::Object, &of.listener);
            let head = match &of.interface {
                Some(interface) => head.text(" on ").part(Role::Interface, interface),
                None => head,
            };
            if let Some(problem) = &of.problem {
                return head
                    .text(format!(": not told: {problem}"))
                    .mood(Mood::Waits);
            }
            let last = of.last.map_or_else(
                || "none sent yet".to_string(),
                |at| format!("{} sent, the last {}s ago", of.sent, ago(at)),
            );
            let solicited = match of.solicited {
                0 => String::new(),
                n => format!(", {n} asked for by hosts"),
            };
            let resolvers = of.told.iter().map(|dnr| {
                let mut line = Line::empty()
                    .text(format!("{} ", dnr.priority))
                    .part(Role::Host, &dnr.name)
                    .text(format!(" {}", dnr.alpn.join(",")));
                if let Some(port) = dnr.port {
                    line = line.text(format!(" port {port}"));
                }
                line.text(" at ").each_of(
                    Role::Address,
                    dnr.addresses
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>(),
                )
            });
            head.text(format!(": {last}{solicited}"))
                .mood(Mood::Works)
                .with(resolvers.collect())
        })
        .collect();
    Some(Line::section("Router advertisements of encrypted DNS").with(under))
}

/// Seconds since a wall-clock time.
fn ago(at: std::time::SystemTime) -> i64 {
    let at = at
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |at| i64::try_from(at.as_secs()).unwrap_or(i64::MAX));
    seconds_now().saturating_sub(at)
}

/// The guard: its alarms, the routers and DHCP servers it heard, and the state of sending its
/// alarms.
/// An alarm as reported: what it is about, what was seen, and when; in red while it is ongoing.
fn alarm(alarm: &discovery::guard::Alarm) -> Line {
    let mut line = Line::new(format!("{}: ", alarm.kind.title()))
        .part(Role::Address, &alarm.subject)
        .text(format!(": {}", alarm.text));
    if let Some(on) = &alarm.on {
        line = line.text(" on ").part(Role::Interface, on);
    }
    let times = match alarm.count {
        1 => String::new(),
        n => format!(", {n} times since {}s ago", ago(alarm.first)),
    };
    line = line.part(
        Role::Quiet,
        format!(" (the last {}s ago{times})", ago(alarm.last)),
    );
    if alarm.active {
        line.mood(Mood::Fails)
    } else {
        line.text(": ended")
    }
}

fn guard(state: &State) -> Option<Line> {
    let guarded = std::sync::Arc::clone(&state.guarded.borrow());
    if !guarded.enabled {
        return None;
    }
    let mut under = Vec::new();
    if guarded.learning {
        under.push(
            Line::new("learning the routers and DHCP servers there are, for its first 10 minutes")
                .mood(Mood::Waits),
        );
    }
    if guarded.alarms.is_empty() {
        under.push(Line::new("no alarm in the last day").mood(Mood::Works));
    }
    under.extend(guarded.alarms.iter().map(alarm));
    let heard = |what: &str, all: &[discovery::guard::Heard]| {
        if all.is_empty() {
            return None;
        }
        let each = all.iter().map(|heard| {
            let mut line = Line::empty().part(Role::Address, heard.from.to_string());
            if let Some(mac) = heard.mac {
                line = line.text(" ").part(Role::Mac, mac.to_string());
            }
            line = line
                .text(" on ")
                .part(Role::Interface, &heard.on)
                .part(Role::Quiet, format!(", {}s ago", ago(heard.last)));
            if heard.allowed {
                line.mood(Mood::Works)
            } else {
                line.text(": not allowed").mood(Mood::Fails)
            }
        });
        Some(Line::new(what).with(each.collect()))
    };
    under.extend(heard("routers heard", &guarded.routers));
    under.extend(heard("DHCP servers heard", &guarded.dhcp_servers));
    for delivery in state.deliveries.now() {
        let line = Line::new("sent to ").part(Role::Object, &delivery.told);
        let failed = match delivery.failed {
            0 => String::new(),
            n => format!(", {n} given up"),
        };
        under.push(match &delivery.error {
            Some(error) => line
                .text(format!(
                    ": {} sent{failed}, the last try failed: {error}",
                    delivery.sent
                ))
                .mood(Mood::Fails),
            None => line.text(format!(": {} sent{failed}", delivery.sent)).mood(
                if delivery.failed == 0 {
                    Mood::Works
                } else {
                    Mood::Waits
                },
            ),
        });
    }
    Some(Line::section("Guard").with(under))
}

/// A socket as reported: where it is, and for an encrypted one, the names that reach it, each with
/// whether its certificate covers it, plus none for a client that sends no name.
type Told = (String, Option<Vec<(Option<String>, bool)>>);

fn listening(socket: &crate::app::Socket) -> Told {
    let told = socket.told();
    if socket.names.is_empty() && !socket.default {
        return (told, None);
    }
    let names = socket.names.iter().cloned();
    let mut names: Vec<_> = names.map(|(name, covered)| (Some(name), covered)).collect();
    if socket.default {
        names.push((None, true));
    }
    (told, Some(names))
}

fn sources(state: &State) -> Option<Line> {
    if state.sources.is_empty() {
        return None;
    }
    let now = u64::try_from(seconds_now()).unwrap_or(0);
    let under = state
        .sources
        .iter()
        .map(|(name, (kind, status))| {
            let status = status.borrow().clone();
            let mut addresses: Vec<Line> = status
                .addresses
                .iter()
                .map(|ip| Line::empty().part(Role::Address, ip.to_string()))
                .collect();
            let waiting = status.waiting.as_ref().map_or(String::new(), |waiting| {
                format!(
                    "waiting for {}, for {}; ",
                    waiting.what,
                    lasting(Duration::from_secs(now.saturating_sub(waiting.since)))
                )
            });
            let (mood, told) = match (&status.error, addresses.is_empty()) {
                (Some(_), _) => (Mood::Fails, format!("it failed; {waiting}")),
                (None, _) if status.waiting.is_some() => (Mood::Waits, waiting),
                (None, true) => (Mood::Waits, String::new()),
                (None, false) => (Mood::Works, String::new()),
            };
            let none = if addresses.is_empty() {
                "no address; "
            } else {
                ""
            };
            if let Some(prefix) = status.prefix {
                addresses.push(Line::new("the prefix ").part(Role::Address, prefix.to_string()));
            }
            let given = if addresses.is_empty() { "" } else { "; gives:" };
            // A push source receives updates rather than polling: when it last did shows one whose
            // sender stopped.
            let last = match (*kind, status.last_success) {
                ("push", Some(at)) => format!(
                    ", last sent {} ago",
                    lasting(Duration::from_secs(now.saturating_sub(at)))
                ),
                ("push", None) => ", never sent".to_string(),
                _ => String::new(),
            };
            Line::empty()
                .part(Role::Object, name)
                .text(format!(
                    " ({kind}): {told}{none}asked {}, failed {}{last}{given}",
                    status.asked, status.failed
                ))
                .mood(mood)
                .with(status.error.iter().map(|error| why(error)).collect())
                .each(addresses)
        })
        .collect();
    Some(Line::section("Sources").with(under))
}

fn plugins(state: &State) -> Option<Line> {
    if state.plugins.is_empty() {
        return None;
    }
    let under = state
        .plugins
        .iter()
        .map(|(name, (kind, status))| {
            let status = status.borrow().clone();
            match &status.error {
                Some(error) => Line::empty()
                    .part(Role::Object, name)
                    .text(format!(
                        " ({kind}): it failed; read {} times",
                        status.readings
                    ))
                    .mood(Mood::Fails)
                    .with(vec![why(error)]),
                None => Line::empty()
                    .part(Role::Object, name)
                    .text(format!(
                        " ({kind}): {} neighbors, {} leases{}; read {} times",
                        status.neighbors,
                        status.leases,
                        match (status.addresses, status.networks) {
                            (0, 0) => String::new(),
                            (addresses, 0) => format!(", {addresses} own addresses"),
                            (addresses, networks) => {
                                format!(", {addresses} own addresses in {networks} networks")
                            }
                        },
                        status.readings
                    ))
                    .mood(if status.readings == 0 {
                        Mood::Waits
                    } else {
                        Mood::Works
                    })
                    .with(status.notes.iter().map(|note| why(note)).collect()),
            }
        })
        .collect();
    Some(Line::section("Plugins").with(under))
}

fn blocklists(state: &State) -> Option<Line> {
    if state.blocklists.is_empty() {
        return None;
    }
    let now = u64::try_from(seconds_now()).unwrap_or(0);
    let under =
        state
            .blocklists
            .iter()
            .map(|(name, loaded)| {
                let loaded = loaded.borrow().clone();
                let ago = |at: Option<u64>| {
                    at.map_or("never".to_string(), |at| {
                        format!(
                            "{} ago",
                            lasting(Duration::from_secs(now.saturating_sub(at)))
                        )
                    })
                };
                // One without names, because no download has succeeded yet, is in red.
                let mood = match (loaded.list.is_empty(), loaded.last_error.is_some()) {
                    (true, _) => Mood::Fails,
                    (false, true) => Mood::Waits,
                    (false, false) => Mood::Works,
                };
                let failed = if loaded.last_error.is_some() {
                    "; its last download failed".to_string()
                } else {
                    String::new()
                };
                let next = loaded.next_refresh.map_or(String::new(), |at| {
                    format!(
                        "; next in {}",
                        lasting(Duration::from_secs(at.saturating_sub(now)))
                    )
                });
                Line::empty().part(Role::Object, name).text(format!(
                ": {} names, {} KiB, {} lines it could not read; last success {}{failed}{next}",
                loaded.list.len(),
                loaded.list.bytes() / 1024,
                loaded.list.unreadable,
                ago(loaded.last_success)
            ))
            .mood(mood)
            .with(loaded.last_error.iter().map(|error| why(error)).collect())
            })
            .collect();
    Some(Line::section("Blocklists").with(under))
}

fn discovery(state: &State, now: Instant) -> Line {
    let snapshot = state.hosts.now();
    let named = snapshot
        .hosts
        .values()
        .filter(|host| !host.names.is_empty())
        .count();
    let addresses: usize = snapshot
        .hosts
        .values()
        .map(|host| host.addresses.len())
        .sum();
    // The names each address went to, from the tasks; none without a configuration.
    let trace = crate::insight::trace(state, &snapshot);
    let mut hosts: Vec<&discovery::Host> = snapshot.hosts.values().map(|host| &**host).collect();
    hosts.sort_by(|a, b| host_order(a, b));
    let under = hosts
        .into_iter()
        .map(|host| host_report(host, &snapshot, now, trace.as_ref()))
        .collect();
    Line::section("Discovery")
        .text(format!(
            " {} hosts, {named} named, {addresses} addresses",
            snapshot.hosts.len()
        ))
        .with(under)
}

/// The plugin that read a network on one of its router's interfaces with this MAC: the MAC is that
/// router's.
fn plugin_of(snapshot: &discovery::Snapshot, mac: discovery::Mac) -> Option<String> {
    snapshot
        .prefixes
        .values()
        .flat_map(|prefix| prefix.told.iter())
        .find_map(|told| match &told.by {
            discovery::Teller::Reported {
                by, mac: Some(its), ..
            } if *its == mac => Some(by.name.to_string()),
            _ => None,
        })
}

/// How to call the router that announced a network: by its host's first name, or else by the plugin
/// that reads it, its MAC, or the address it advertised from. None for this machine itself.
fn router(snapshot: &discovery::Snapshot, told: &discovery::Told) -> Option<(Role, String)> {
    let mac = snapshot.router(told);
    let named = mac.map(|mac| crate::insight::label(snapshot, mac));
    match (&told.by, named) {
        (discovery::Teller::Own { .. }, _) => None,
        (_, Some((Role::Host, name))) => Some((Role::Host, name)),
        (discovery::Teller::Reported { by, .. }, _) => Some((Role::Object, by.name.to_string())),
        (discovery::Teller::Advertised { from, .. }, None) => {
            Some((Role::Address, from.to_string()))
        }
        (discovery::Teller::Advertised { .. }, Some(by_mac)) => Some(
            mac.and_then(|mac| plugin_of(snapshot, mac))
                .map_or(by_mac, |plugin| (Role::Object, plugin)),
        ),
    }
}

/// A network's routers, each once, after ` of `: `this machine` for one known only from this
/// machine's own addresses, which may be its router.
fn routers(line: Line, snapshot: &discovery::Snapshot, prefix: &discovery::Prefix) -> Line {
    let mut labels: Vec<(Role, String)> = Vec::new();
    for label in prefix.told.iter().filter_map(|told| router(snapshot, told)) {
        if !labels.contains(&label) {
            labels.push(label);
        }
    }
    if labels.is_empty() {
        return line.part(Role::Quiet, " of this machine");
    }
    let mut line = line.part(Role::Quiet, " of ");
    for (at, (role, label)) in labels.iter().enumerate() {
        if at > 0 {
            line = line.part(Role::Quiet, ", ");
        }
        line = line.part(*role, label);
    }
    line
}

/// Under an address, the network it is in and whose that is: `in 2001:db8:1::/64 of router`.
fn network_of(snapshot: &discovery::Snapshot, prefix: &discovery::Prefix) -> Line {
    let line = Line::quiet("in ").part(Role::Address, prefix.network.to_string());
    routers(line, snapshot, prefix)
}

/// Whether a router said the network is being phased out: new connections no longer use it.
fn deprecated(told: &discovery::Told, now: Instant) -> bool {
    matches!(&told.by, discovery::Teller::Advertised { preferred: Some(until), .. } if *until <= now)
}

/// What a source of a network says about it, in a few words.
fn network_words(by: &discovery::Teller) -> Vec<&'static str> {
    match by {
        discovery::Teller::Advertised {
            on_link,
            autonomous,
            managed,
            router,
            ..
        } => [
            (*autonomous, "slaac"),
            (*managed, "dhcpv6"),
            (!*on_link, "not on-link"),
            (*router, "default router"),
        ]
        .into_iter()
        .filter_map(|(is, word)| is.then_some(word))
        .collect(),
        discovery::Teller::Reported {
            advertised: Some(true),
            ..
        } => vec!["advertised"],
        discovery::Teller::Reported {
            advertised: Some(false),
            ..
        } => vec!["not advertised"],
        discovery::Teller::Reported { .. } | discovery::Teller::Own { .. } => Vec::new(),
    }
}

/// The links' IPv6 networks, each with its sources under it: the routers that advertise it, the
/// plugins that read it, and this machine's own interfaces. None when there are none.
fn networks(state: &State, now: Instant) -> Option<Line> {
    let snapshot = state.hosts.now();
    if snapshot.prefixes.is_empty() {
        return None;
    }
    let seen = seen_at(now);
    let under = snapshot
        .prefixes
        .values()
        .map(|prefix| {
            let told = prefix
                .told
                .iter()
                .map(|told| {
                    let line = match &told.by {
                        discovery::Teller::Advertised { on, from, .. } => {
                            let line = Line::quiet("advertised by ");
                            let line = match router(&snapshot, told) {
                                Some((Role::Address, _)) | None => line,
                                Some((role, label)) => {
                                    line.part(role, label).part(Role::Quiet, " from ")
                                }
                            };
                            line.part(Role::Address, from.to_string())
                                .part(Role::Quiet, " on ")
                                .part(Role::Interface, on.name())
                        }
                        discovery::Teller::Reported { by, interface, .. } => {
                            Line::quiet("reported by ")
                                .part(Role::Object, &*by.name)
                                .part(Role::Quiet, " on its ")
                                .part(Role::Interface, &**interface)
                        }
                        discovery::Teller::Own { on } => {
                            Line::quiet("own on ").part(Role::Interface, on.name())
                        }
                    };
                    let mut words: String = network_words(&told.by)
                        .iter()
                        .map(|word| format!("  {word}"))
                        .collect();
                    // What the router says, with the time before it being how long the network is
                    // kept without hearing about it again.
                    if let discovery::Teller::Advertised { valid, .. } = &told.by {
                        words += &match valid {
                            None => "  valid for ever".to_string(),
                            // The router withdrew it: it says it no longer holds.
                            Some(until) if *until <= now => "  withdrawn".to_string(),
                            Some(until) => {
                                format!("  valid {}", lasting(until.saturating_duration_since(now)))
                            }
                        };
                    }
                    let line = line.pad(66).part(
                        Role::Quiet,
                        format!(" {}{words}", seen(told.first_seen, told.expires)),
                    );
                    if deprecated(told, now) {
                        line.text("  ! no longer preferred").mood(Mood::Waits)
                    } else {
                        line
                    }
                })
                .collect();
            let line = Line::empty().part(Role::Address, prefix.network.to_string());
            routers(line, &snapshot, prefix).with(told)
        })
        .collect();
    Some(
        Line::section("Networks")
            .text(format!(" {}", snapshot.prefixes.len()))
            .with(under),
    )
}

/// The networks for `/status.json`, each with who announced it.
pub(crate) fn networks_json(snapshot: &discovery::Snapshot, now: Instant) -> serde_json::Value {
    use serde_json::json;
    let until = |at: Instant| at.saturating_duration_since(now).as_secs();
    let since = |at: Instant| now.saturating_duration_since(at).as_secs();
    snapshot
        .prefixes
        .values()
        .map(|prefix| {
            let told: Vec<serde_json::Value> = prefix
                .told
                .iter()
                .map(|told| {
                    let mac = snapshot.router(told);
                    let names: Vec<&str> = mac
                        .and_then(|mac| snapshot.hosts.get(&mac))
                        .map(|host| host.names.keys().map(|name| name.as_str()).collect())
                        .unwrap_or_default();
                    let mut value = match &told.by {
                        discovery::Teller::Advertised {
                            on,
                            from,
                            on_link,
                            autonomous,
                            managed,
                            router,
                            preferred,
                            valid,
                            ..
                        } => json!({
                            "how": "advertised",
                            "on": on.name(),
                            "from": from,
                            "on_link": on_link,
                            "autonomous": autonomous,
                            "managed": managed,
                            "default_router": router,
                            "preferred_in_seconds": preferred.map(until),
                            "valid_in_seconds": valid.map(until),
                        }),
                        discovery::Teller::Reported {
                            by,
                            interface,
                            advertised,
                            ..
                        } => json!({
                            "how": "reported",
                            "by": &*by.name,
                            "interface": &**interface,
                            "advertised": advertised,
                        }),
                        discovery::Teller::Own { on } => json!({"how": "own", "on": on.name()}),
                    };
                    value["mac"] = json!(mac.map(|mac| mac.to_string()));
                    value["names"] = json!(names);
                    value["first_seen_seconds_ago"] = json!(since(told.first_seen));
                    value["expires_in_seconds"] = json!(told.expires.map(until));
                    value
                })
                .collect();
            json!({"network": prefix.network.to_string(), "told": told})
        })
        .collect()
}

/// Who made a MAC's network card, per the IEEE registry, or that software assigned it: a phone's
/// private address, a container's or a virtual machine's. None for a block no list has.
pub fn maker(mac: discovery::Mac) -> Option<String> {
    match mac.is_local() {
        true => Some("locally administered".to_string()),
        false => discovery::vendor::of(mac),
    }
}

/// How long ago it was first seen, and how long it stays, in two columns.
fn seen_at(now: Instant) -> impl Fn(Instant, Option<Instant>) -> String {
    move |first: Instant, expires: Option<Instant>| {
        let left = expires.map_or("this machine's".to_string(), |at| {
            lasting(at.saturating_duration_since(now))
        });
        format!(
            "{:>10} {:>10}",
            lasting(now.saturating_duration_since(first)),
            left
        )
    }
}

/// How an address was seen, as a detail, with what saw it and where in their colors: `ndp:answered
/// on eth0`, `reported by router from neighbors on eth0`.
pub(crate) fn origin(origin: &discovery::Origin) -> Line {
    let on = |line: Line, on: &discovery::Interface| {
        line.part(Role::Quiet, " on ")
            .part(Role::Interface, on.name())
    };
    match origin {
        discovery::Origin::Protocol {
            protocol,
            way,
            on: at,
        } => on(Line::quiet(format!("{protocol}:{way}")), at),
        discovery::Origin::Reported { by, from, on: at } => {
            let line = Line::quiet("reported by ")
                .part(Role::Object, &*by.name)
                .part(Role::Quiet, format!(" from {}", from.name()));
            match at {
                Some(at) => on(line, at),
                None => line,
            }
        }
        discovery::Origin::Own { on: at } => on(Line::quiet("own"), at),
    }
}

/// What reported a host's name, as a detail, in the same way, by the source a task's `sources`
/// names: `mdns_reverse on eth0`, `lease reported by router`.
pub(crate) fn name_origin(origin: &discovery::NameOrigin) -> Line {
    let source = origin.source().name();
    match origin {
        discovery::NameOrigin::Protocol { on, .. } => {
            let line = Line::quiet(source);
            match on {
                Some(on) => line
                    .part(Role::Quiet, " on ")
                    .part(Role::Interface, on.name()),
                None => line,
            }
        }
        discovery::NameOrigin::Reported { by, .. } => {
            Line::quiet(format!("{source} reported by ")).part(Role::Object, &*by.name)
        }
    }
}

/// A host's line, with its names, services and addresses under it.
fn host_report(
    host: &discovery::Host,
    snapshot: &discovery::Snapshot,
    now: Instant,
    trace: Option<&crate::desired::Trace>,
) -> Line {
    let seen = seen_at(now);
    // A child line shows times only where they differ from its parent's: a name's sources from the
    // name, an address's records from the address, and in an instance with several services, the
    // others from the first service.
    let unless = |times: String, parent: &str| {
        if times == parent {
            String::new()
        } else {
            times
        }
    };
    let mut lines = Vec::new();
    if !host.names.is_empty() {
        let names = host
            .names
            .values()
            .map(|name| {
                let own = seen(name.first_seen, Some(name.expires));
                let said = name
                    .said
                    .iter()
                    .map(|said| {
                        let times = unless(seen(said.first_seen, Some(said.expires)), &own);
                        name_origin(&said.origin)
                            .pad(44)
                            .part(Role::Quiet, format!(" {times}"))
                    })
                    .collect();
                let shown = match name.name.unicode() {
                    Some(unicode) => format!("{} ({unicode})", name.name),
                    None => name.name.to_string(),
                };
                Line::empty()
                    .part(Role::Host, shown)
                    .pad(48)
                    .part(Role::Quiet, format!(" {own}"))
                    .with(said)
            })
            .collect();
        lines.push(Line::quiet("names:").with(names));
    }
    if !host.services.is_empty() {
        lines.push(Line::quiet("services:").with(services(host, &seen)));
    }
    let of_host = host
        .addresses
        .values()
        .map(|address| {
            let own = seen(address.first_seen(), address.expires);
            let records = address
                .records
                .iter()
                .map(|record| {
                    let times = unless(seen(record.first_seen, record.expires), &own);
                    origin(&record.origin)
                        .pad(44)
                        .part(Role::Quiet, format!(" {times}"))
                })
                .collect();
            let ip = address.ip.to_string();
            // Its kinds, as a filter's `type` names them, using the filter's own test. None, as for
            // an IPv4-mapped address, leaves no space after the times.
            let of_kinds = config::filter::kinds_of(host.mac, address);
            let kinds: String = of_kinds.iter().map(|kind| format!("  {kind}")).collect();
            let line = Line::empty().part(Role::Address, &ip).pad(48);
            let mut line =
                found_and_checking(line, format!(" {own}{kinds}"), address, now).with(records);
            if let Some(prefix) = snapshot.prefix_of(address.ip) {
                line.under.push(network_of(snapshot, prefix));
            }
            if of_kinds.contains(&"link_local") {
                line.hides = Some("link-local");
            }
            match &trace {
                Some(trace) => crate::insight::with_taken(line, &trace.of(host.mac, address.ip)),
                None => line,
            }
        })
        .collect();
    lines.push(Line::quiet("addresses:").with(of_host));
    host_line(host).with(lines)
}

/// A host's services, by instance: a line with the instance name, and under it one line per
/// service. Types and locations line up in columns across all the host's instances, so the times
/// line up whatever the instance names. The location is `:port` when the target is one of the
/// host's own names, else `target:port`. The first service of an instance always shows its times;
/// the others only where they differ from the first's.
fn services(
    host: &discovery::Host,
    seen: &dyn Fn(Instant, Option<Instant>) -> String,
) -> Vec<Line> {
    let own = |target: &str| {
        let label = target.trim_end_matches('.').trim_end_matches(".local");
        host.names
            .keys()
            .any(|name| name.as_str().eq_ignore_ascii_case(label))
    };
    let mut instances: Vec<(&str, Vec<&discovery::Service>)> = Vec::new();
    for service in &host.services {
        let instance = service.service.instance.as_str();
        match instances.iter_mut().find(|(name, _)| *name == instance) {
            Some((_, of)) => of.push(service),
            None => instances.push((instance, vec![service])),
        }
    }
    instances.sort_by(|a, b| natural(a.0, b.0));
    let at = |service: &discovery::Service| {
        let said = &service.service;
        match own(&said.target) {
            true => format!(":{}", said.port),
            false => format!("{}:{}", said.target, said.port),
        }
    };
    let kind = host
        .services
        .iter()
        .map(|s| s.service.kind.len())
        .max()
        .unwrap_or(0);
    let place = host.services.iter().map(|s| at(s).len()).max().unwrap_or(0);
    instances
        .into_iter()
        .map(|(instance, of)| {
            let first = seen(of[0].first_seen, Some(of[0].expires));
            let under = of
                .iter()
                .enumerate()
                .map(|(i, service)| {
                    let times = seen(service.first_seen, Some(service.expires));
                    let times = if i > 0 && times == first {
                        String::new()
                    } else {
                        times
                    };
                    // The location: for another host, that host's name, in its color.
                    let said = &service.service;
                    let line = Line::quiet(format!("{:<kind$} ", said.kind));
                    let line = match own(&said.target) {
                        true => line.part(Role::Quiet, format!(":{}", said.port)),
                        false => line
                            .part(Role::Host, &said.target)
                            .part(Role::Quiet, format!(":{}", said.port)),
                    };
                    // Its times end in the same column as the names' and addresses'.
                    let line = line
                        .pad(kind + 1 + place)
                        .pad(44)
                        .part(Role::Quiet, format!(" {times}"));
                    // Its TXT record, on one line under it, for a filter's txt and {txt:KEY}.
                    match said.txt.is_empty() {
                        true => line,
                        false => line.with(vec![Line::quiet(txt(&said.txt))]),
                    }
                })
                .collect();
            Line::empty().part(Role::Host, instance).with(under)
        })
        .collect()
}

/// A TXT record's keys and values on one line, `key=value`, or the key alone when it has no
/// value; a value with a space or a quote is quoted: `fn="Living Room" md=Chromecast`.
fn txt(pairs: &[(String, Option<String>)]) -> String {
    pairs
        .iter()
        .map(|(key, value)| match value {
            None => key.clone(),
            Some(value) if value.contains([' ', '"']) || value.is_empty() => {
                format!("{key}={value:?}")
            }
            Some(value) => format!("{key}={value}"),
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The host order, stable between refreshes: named hosts first, by first name in [`natural`] order;
/// then unnamed ones, by first address, IPv4 before IPv6 and each by value; then by MAC.
pub fn host_order(a: &discovery::Host, b: &discovery::Host) -> std::cmp::Ordering {
    use std::cmp::Ordering::{Greater, Less};
    let name = |host: &discovery::Host| host.names.keys().next().map(|n| n.as_str().to_string());
    let first = |host: &discovery::Host| host.addresses.keys().next().copied();
    let order = match (name(a), name(b)) {
        (Some(x), Some(y)) => natural(&x, &y),
        (Some(_), None) => Less,
        (None, Some(_)) => Greater,
        (None, None) => match (first(a), first(b)) {
            (Some(_), None) => Less,
            (None, Some(_)) => Greater,
            (x, y) => x.cmp(&y),
        },
    };
    order.then_with(|| a.mac.cmp(&b.mac))
}

/// A host's line: its MAC, followed by the card's maker as a detail. Its names go under it, not
/// here.
fn host_line(host: &discovery::Host) -> Line {
    let at = host.mac.to_string();
    match maker(host.mac) {
        Some(maker) => Line::empty()
            .part(Role::Mac, &at)
            .part(Role::Quiet, format!(" {maker}")),
        None => Line::empty().part(Role::Mac, &at),
    }
}

/// How soon before expiry an address not being probed is marked as about to expire.
const EXPIRES_SOON: Duration = Duration::from_secs(60);

/// What an address's line says after its kinds: how it was found, in a few words, and, in the
/// waiting mood, that it is being probed or about to expire. The times and how it was found are a
/// detail; the mark isn't, so it shows in the mood's color.
fn found_and_checking(
    line: Line,
    times: String,
    address: &discovery::Address,
    now: Instant,
) -> Line {
    let mut quiet = times.trim_end().to_string();
    let found = address.found_by();
    if !found.is_empty() {
        quiet = format!("{quiet}  via {}", found.join(", "));
    }
    let line = line.part(Role::Quiet, quiet);
    match checking(address, now) {
        Some(mark) => line.text(format!("  {mark}")).mood(Mood::Waits),
        None => line,
    }
}

/// Whether an address is being probed or about to expire, as its line marks.
fn checking(address: &discovery::Address, now: Instant) -> Option<String> {
    if address.probes > 0 {
        return Some(format!(
            "! checking now, {} of {} asked",
            address.probes,
            discovery::PROBES
        ));
    }
    let left = address.expires?.saturating_duration_since(now);
    (left <= EXPIRES_SOON).then(|| format!("! expires in {}", lasting(left)))
}

/// The lines that fail under a line, each with the lines it is under, and the rest left out: what
/// a section says is wrong, as the section says it. A failing line keeps what is under it, which
/// is why it fails; a section's title keeps only the failing lines. Counts the failing lines that
/// have none failing under them.
fn failing(line: &Line, depth: usize, count: &mut usize) -> Option<Line> {
    let alone = || Line {
        text: line.text.clone(),
        mood: line.mood,
        under: Vec::new(),
        marks: line.marks.clone(),
        wraps: line.wraps,
        hides: line.hides,
    };
    let under: Vec<Line> = line
        .under
        .iter()
        .filter_map(|under| failing(under, depth + 1, count))
        .collect();
    if !under.is_empty() {
        return Some(alone().with(under));
    }
    if line.mood != Mood::Fails {
        return None;
    }
    *count += 1;
    Some(if depth == 0 { alone() } else { line.clone() })
}

/// What is wrong, by how much it matters: what fails now, each line under its section's title as
/// that section says it; the guard's alarms that ended in the last day; and the parts of the
/// configuration that run but do nothing, as logged, once each. The report's first section, the
/// Home Assistant device and `/status.json` all read it, so they agree.
pub struct Problems {
    /// How many lines fail now.
    pub failing: usize,
    fails: Vec<Line>,
    ended: Vec<Line>,
    warnings: Vec<Line>,
}

impl Problems {
    /// What is wrong in these sections, and what the guard and the warnings add.
    fn of(state: &State, sections: &[Line]) -> Self {
        let mut count = 0;
        let fails = sections
            .iter()
            .filter_map(|section| failing(section, 0, &mut count))
            .collect();
        let guarded = std::sync::Arc::clone(&state.guarded.borrow());
        let ended = guarded
            .alarms
            .iter()
            .filter(|alarm| guarded.enabled && !alarm.active)
            .map(|ended| alarm(ended).mood(Mood::Waits))
            .collect();
        let warnings = state
            .events
            .warnings()
            .iter()
            .map(|warning| {
                let mut line = warning
                    .said
                    .clone()
                    .part(Role::Quiet, format!(" (since {})", date(warning.at)))
                    .mood(Mood::Waits);
                line.wraps = true;
                line
            })
            .collect();
        Self {
            failing: count,
            fails,
            ended,
            warnings,
        }
    }

    /// How many of the guard's alarms ended in the last day.
    pub fn ended(&self) -> usize {
        self.ended.len()
    }

    /// How many parts of the configuration run but do nothing.
    pub fn warnings(&self) -> usize {
        self.warnings.len()
    }

    /// The report's section: none when nothing is wrong.
    fn section(self) -> Option<Line> {
        let many = |n: usize, one: &str, more: &str| match n {
            1 => format!("1 {one}"),
            n => format!("{n} {more}"),
        };
        let mut said = Vec::new();
        let mut under = Vec::new();
        if self.failing > 0 {
            said.push(format!("{} failing", self.failing));
            under.push(Line::new("failing:").mood(Mood::Fails).with(self.fails));
        }
        if !self.ended.is_empty() {
            said.push(many(self.ended.len(), "alarm ended", "alarms ended"));
            under.push(
                Line::new("alarms that ended in the last day:")
                    .mood(Mood::Waits)
                    .with(self.ended),
            );
        }
        if !self.warnings.is_empty() {
            said.push(many(self.warnings.len(), "warning", "warnings"));
            under.push(Line::new("warnings:").mood(Mood::Waits).with(self.warnings));
        }
        if under.is_empty() {
            return None;
        }
        let mood = if self.failing > 0 {
            Mood::Fails
        } else {
            Mood::Waits
        };
        Some(
            Line::section("Problems")
                .text(format!(" {}", said.join(", ")))
                .mood(mood)
                .with(under),
        )
    }
}

/// The sections that can say something fails, without those that only describe what was found
/// (the tasks, the networks, the discovered hosts, the traffic, the configuration, the process):
/// those are long, and nothing in them fails.
fn checked(state: &State, now: Instant) -> Vec<Line> {
    let mut sections = vec![zones(state, now)];
    sections.extend(sources(state));
    sections.extend(plugins(state));
    sections.extend(resolvers(state));
    sections.extend(listeners(state));
    sections.extend(advertised(state));
    sections.extend(guard(state));
    sections.extend(certificates(state));
    sections.extend(blocklists(state));
    sections.extend(device(state));
    sections
}

/// What is wrong now, without building the whole report: for what asks often, such as the Home
/// Assistant device.
pub fn problems(state: &State) -> Problems {
    Problems::of(state, &checked(state, Instant::now()))
}

/// Recent events, newest first, each with its time.
fn recent(state: &State) -> Option<Line> {
    let events = state.events.recent();
    if events.is_empty() {
        return None;
    }
    let under = events
        .iter()
        .map(|event| {
            Line::quiet(date(event.at))
                .text(" ")
                .then(event.said.clone())
                .mood(event.mood)
        })
        .collect();
    Some(Line::section("Recent").with(under))
}

/// The configuration as read, without any secrets: what each task takes and names, and what each
/// zone is.
fn configuration(state: &State) -> Option<Line> {
    let config = state.config.as_ref()?;
    let mut under = vec![
        Line::new(format!("State folder: {}", config.state_dir.display())),
        Line::new(format!(
            "Log level: {}",
            format!("{:?}", config.log.level).to_lowercase()
        )),
    ];
    let tasks = config
        .tasks
        .iter()
        .map(|(name, task)| {
            let mut lines = Vec::new();
            if !task.hosts.is_empty() {
                lines.push(Line::new(format!("hosts: {} filters", task.hosts.len())));
            }
            if !task.sources.is_empty() {
                lines.push(Line::new("sources:").each_of(Role::Object, &task.sources));
            }
            for (zone, names) in &task.names {
                lines.push(
                    Line::new("names in ")
                        .part(Role::Zone, zone)
                        .text(":")
                        .each_of(Role::Host, names.iter().map(config::NameSpec::as_str)),
                );
            }
            Line::empty().part(Role::Task, name).text(":").with(lines)
        })
        .collect();
    under.push(discovery_settings(&config.discovery));
    under.push(Line::new("Tasks:").with(tasks));
    let mut zones: Vec<Line> = config
        .zones
        .iter()
        .map(|(name, zone)| {
            Line::empty().part(Role::Zone, name).text(format!(
                ": at {}, written {} after a change, tried again {} after a failure",
                zone.settings.provider(),
                lasting(zone.debounce),
                lasting(zone.retry)
            ))
        })
        .collect();
    zones.extend(config.local_zones.iter().map(|(name, zone)| {
        Line::empty()
            .part(Role::Zone, name)
            .text(": ")
            .part(Role::Zone, zone.zone.to_string())
            .text(format!(
                "; TTL {}, {} records written; answered by:",
                lasting(zone.ttl),
                zone.records.values().map(Vec::len).sum::<usize>()
            ))
            .each_of(Role::Object, &zone.resolvers)
    }));
    under.push(Line::new("Zones:").with(zones));
    Some(Line::section("Config").with(under))
}

/// How discovery is configured.
fn discovery_settings(settings: &discovery::Settings) -> Line {
    let (only, except) = (&settings.interfaces.only, &settings.interfaces.except);
    let interfaces = if only.is_empty() {
        Line::new("Interfaces: all")
    } else {
        Line::new("Interfaces:").each_of(Role::Interface, only)
    };
    let kept = |lifetime: Option<Duration>, off: &str| {
        lifetime.map_or(off.to_string(), |lifetime| {
            format!("kept {} after they were last seen", lasting(lifetime))
        })
    };
    let mut under = vec![interfaces];
    if !except.is_empty() {
        under.push(Line::new("Interfaces left out:").each_of(Role::Interface, except));
    }
    under.extend([
        Line::new(format!(
            "IPv6 addresses: {}",
            kept(settings.table.ipv6, "not kept")
        )),
        Line::new(format!(
            "IPv4 addresses: {}; {}",
            kept(settings.table.ipv4, "not kept"),
            if settings.ipv4 {
                "looked for over ARP"
            } else {
                "not looked for, only those told of"
            }
        )),
        Line::new(format!(
            "Names: {}",
            kept(settings.table.names, "not asked for")
        )),
        Line::new(format!(
            "Every host asked for again every {}",
            lasting(settings.rediscover)
        )),
    ]);
    if !settings.name_servers.is_empty() {
        let servers: Vec<String> = settings
            .name_servers
            .iter()
            .map(ToString::to_string)
            .collect();
        under.push(Line::new("Name servers:").each_of(Role::Address, &servers));
    }
    if !settings.solicit.is_empty() {
        under.push(Line::new(format!(
            "Solicited every minute: the stable IPv6 address of {} MACs",
            settings.solicit.len()
        )));
    }
    Line::new("Discovery:").with(under)
}

/// What discovery sent and received: the most it sent in one second shows whether it burdens the
/// network, and its limits are listed below.
fn traffic(state: &State) -> Line {
    use discovery::traffic::Counts;
    let report = state.traffic.report();
    let told = |counts: &Counts| {
        format!(
            "sent {}, received {}; {} sent in the last minute; at most {} in one second",
            counts.sent, counts.received, counts.last_minute, counts.busiest_second
        )
    };
    // A table under each interface: a header row, then one line per protocol.
    let columns = Line::quiet(format!(
        "{:<8} {:>8} {:>9} {:>12} {:>15}",
        "", "sent", "received", "last minute", "busiest second"
    ));
    let mut under: Vec<Line> = Vec::new();
    for (on, protocol, counts) in &report.each {
        let place = on.clone().unwrap_or_else(|| "DNS servers".to_string());
        let line = Line::new(format!(
            "{:<8} {:>8} {:>9} {:>12} {:>15}",
            protocol.name(),
            counts.sent,
            counts.received,
            counts.last_minute,
            counts.busiest_second
        ));
        // "DNS servers" are where discovery's name queries go: a place, like an interface.
        match under
            .iter_mut()
            .find(|line| line.text == format!("{place}:"))
        {
            Some(head) => head.under.push(line),
            None => under.push(
                Line::empty()
                    .part(Role::Interface, &place)
                    .text(":")
                    .with(vec![columns.clone(), line]),
            ),
        }
    }
    under.push(Line::quiet(format!(
        "it sends at most {} ARP questions a second, {} checks of addresses, and {} questions for names",
        1000 / discovery::arp::PACE.as_millis(),
        1000 / discovery::pace::PACE.as_millis(),
        discovery::names::EACH_SECOND,
    )));
    Line::section("Traffic")
        .text(format!(" {}", told(&report.all)))
        .with(under)
}

/// The program itself: its version, its uptime, and what the system reports about it.
fn process(state: &State) -> Line {
    let mut told = vec![format!("up {}", lasting(state.started.elapsed()))];
    told.extend(system());
    Line::section(&format!("ipv6ddns {}", env!("CARGO_PKG_VERSION")))
        .text(format!(" {}", told.join(", ")))
}

/// What the system reports about the program, on Linux: its memory and open files.
#[cfg(target_os = "linux")]
fn system() -> Vec<String> {
    let mut told = Vec::new();
    if let Some(bytes) = crate::metrics::resident() {
        told.push(format!("{} MiB of memory", bytes / 1024 / 1024));
    }
    if let Ok(files) = std::fs::read_dir("/proc/self/fd") {
        told.push(format!("{} files open", files.count()));
    }
    told
}

#[cfg(not(target_os = "linux"))]
fn system() -> Vec<String> {
    Vec::new()
}

/// Home Assistant's device: its identity, whether it has its key, and whether Home Assistant is
/// connected.
fn device(state: &State) -> Option<Line> {
    let server = state.device.as_ref()?;
    let connected = state
        .home_assistant
        .as_ref()
        .is_some_and(|connected| *connected.borrow());
    let has_key = server
        .key
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .is_some();
    let (mood, told) = match (has_key, connected) {
        (false, _) => (
            Mood::Waits,
            "it waits for Home Assistant to give it its key: add it there",
        ),
        (true, false) => (Mood::Waits, "Home Assistant is not connected"),
        (true, true) => (Mood::Works, "Home Assistant is connected"),
    };
    Some(
        Line::section("Home Assistant")
            .text(" ")
            .part(Role::Object, &server.device.name)
            .text(" (")
            .part(Role::Mac, &server.device.mac)
            .text(format!("): {told}"))
            .mood(mood),
    )
}

/// The report of the current state: its sections, each with its contents.
pub fn report(state: &State) -> Vec<Line> {
    let now = Instant::now();
    // What there is: the names, and recent events.
    let mut sections = vec![zones(state, now)];
    sections.extend(recent(state));
    // Why: the tasks that give the names and what they take from, the sources, and what discovery
    // found, with the plugins that feed it.
    sections.extend(crate::insight::tasks(state, &state.hosts.now()));
    sections.extend(sources(state));
    sections.extend(plugins(state));
    sections.extend(networks(state, now));
    sections.push(discovery(state, now));
    // The services, and the program itself.
    sections.extend(resolvers(state));
    sections.extend(listeners(state));
    sections.extend(advertised(state));
    sections.extend(guard(state));
    sections.extend(certificates(state));
    sections.extend(blocklists(state));
    sections.extend(device(state));
    sections.push(traffic(state));
    sections.extend(configuration(state));
    sections.push(process(state));
    // First of all, what is wrong in any of them.
    if let Some(problems) = Problems::of(state, &sections).section() {
        sections.insert(0, problems);
    }
    sections
}

/// The report as text: each level indented four more spaces, and a blank line between sections.
pub fn text(sections: &[Line]) -> String {
    fn draw(line: &Line, depth: usize, out: &mut String) {
        let _ = writeln!(out, "{}{}", "    ".repeat(depth), line.text.trim_end());
        for under in &line.under {
            draw(under, depth + 1, out);
        }
    }
    let mut out = String::new();
    for (i, section) in sections.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        draw(section, 0, &mut out);
    }
    out
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The page class for how a part is drawn; none for plain text.
pub fn class(paint: Paint) -> Option<&'static str> {
    match paint {
        Paint::Mood(Mood::Plain) => None,
        Paint::Mood(Mood::Works) => Some("works"),
        Paint::Mood(Mood::Waits) => Some("waits"),
        Paint::Mood(Mood::Fails) => Some("fails"),
        Paint::Role(Role::Heading) => Some("heading"),
        Paint::Role(Role::Zone) => Some("zone"),
        Paint::Role(Role::Task) => Some("task"),
        Paint::Role(Role::Host) => Some("host"),
        Paint::Role(Role::Mac) => Some("mac"),
        Paint::Role(Role::Interface) => Some("interface"),
        Paint::Role(Role::Object) => Some("object"),
        Paint::Role(Role::Address) => Some("address"),
        // A status is drawn in its line's mood, never as a role.
        Paint::Role(Role::Status) => None,
        Paint::Role(Role::Quiet) => Some("quiet"),
    }
}

/// The page colors for each class, in the light and dark themes: the documentation's pictures use
/// them too.
pub const COLORS: &[(&str, &str, &str)] = &[
    ("background", "#ffffff", "#0b0e14"),
    ("text", "#1e293b", "#e2e8f0"),
    ("works", "#15803d", "#4ade80"),
    ("waits", "#b45309", "#fbbf24"),
    ("fails", "#dc2626", "#f87171"),
    ("heading", "#0f172a", "#f8fafc"),
    ("zone", "#7e22ce", "#c084fc"),
    ("task", "#be185d", "#f472b6"),
    ("host", "#15803d", "#4ade80"),
    ("mac", "#c2410c", "#fb923c"),
    ("interface", "#0369a1", "#7dd3fc"),
    ("object", "#4338ca", "#818cf8"),
    ("address", "#0e7490", "#22d3ee"),
    ("quiet", "#64748b", "#94a3b8"),
];

/// The page, with a place for each of its parts, as `{{folds.js}}`: see [`filled`].
const PAGE: &str = include_str!("report/page.html");

const STYLE: &str = include_str!("report/page.css");

/// How the page redraws itself: every five seconds it fetches itself and replaces its lines with
/// the new report's, where it has them. It waits while text is selected, and while the page is
/// hidden. Without scripts, the page stays as sent.
const REFRESH: &str = include_str!("report/refresh.js");

/// What folds and filters the page. A line with lines under it folds at its mark, and a section at
/// its title too; what the reader folded or opened is remembered in browser storage, by line key,
/// and restored each time the page redraws. A link opens whatever its target is folded in. The
/// filter shows only the lines directly under a title, and a zone's names, that contain its text.
/// Without JavaScript nothing folds.
const FOLDS: &str = include_str!("report/folds.js");

/// Remembers the box that hides the link-local addresses, with everything under each, in browser
/// storage. CSS hides them while the box is ticked, without a script. The box stays outside the
/// lines the page redraws.
const TOGGLES: &str = include_str!("report/toggles.js");

/// A template with its parts in their places. It goes over the template once, so a part that
/// contains the mark of a place, as a name in the report may, is drawn as it is.
fn filled(template: &str, parts: &[(&str, &str)]) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some((before, after)) = rest.split_once("{{") {
        out.push_str(before);
        let part = after.split_once("}}").and_then(|(name, after)| {
            let (_, part) = parts.iter().find(|(of, _)| *of == name)?;
            Some((part, after))
        });
        match part {
            Some((part, after)) => {
                out.push_str(part);
                rest = after;
            }
            // Not a place: as it is.
            None => {
                out.push_str("{{");
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// A section's title, without its colon: `Discovery`.
fn title(section: &Line) -> &str {
    match section.marks.first() {
        Some((part, Role::Heading)) => section.text[part.clone()].trim_end_matches(':'),
        _ => "",
    }
}

/// What a line is the anchor for, by its first part, within a section, so many lines under its
/// title. A zone's anchor is where its names are, a host's where discovery found it, a task's where
/// it says what it took. The page links there from everywhere else the thing is named.
fn place(section: &str, depth: usize, role: Role) -> Option<&'static str> {
    Some(match (section, depth, role) {
        ("DNS", 1, Role::Zone) => "zone",
        ("DNS", 2, Role::Host) => "name",
        ("Resolvers", 1, Role::Object) => "resolver",
        ("Listeners", 1, Role::Object) => "listener",
        ("Sources", 1, Role::Object) => "source",
        ("Plugins", 1, Role::Object) => "plugin",
        ("Blocklists", 1, Role::Object) => "blocklist",
        ("Networks", 1, Role::Address) => "network",
        ("Discovery", 1, Role::Mac) => "host",
        ("Discovery", 3, Role::Address) => "address",
        ("Tasks", 1, Role::Task) => "task",
        _ => return None,
    })
}

/// When a line has more than this many lines under it, they start folded in the page: a network
/// with many hosts becomes one line per host.
const MANY: usize = 20;

/// What a folded line shows about its contents, beside its own text: a zone its name count, a name
/// its addresses, a host its names and address count.
fn folded(section: &str, depth: usize, line: &Line) -> Option<String> {
    let head = |line: &Line| Some(line.pieces().first()?.1.trim().to_string());
    match (section, depth) {
        ("DNS", 1) => Some(match line.under.len() {
            1 => "1 name".to_string(),
            n => format!("{n} names"),
        }),
        ("DNS", 2) => {
            let addresses: Vec<String> = line
                .under
                .iter()
                .filter(|under| matches!(under.marks.first(), Some((_, Role::Address))))
                .filter_map(head)
                .collect();
            (!addresses.is_empty()).then(|| addresses.join(", "))
        }
        ("Discovery", 1) => {
            let of = |title: &str| {
                line.under
                    .iter()
                    .find(|under| under.text.trim() == title)
                    .map_or(&[][..], |under| &under.under[..])
            };
            let mut said: Vec<String> = of("names:").iter().filter_map(head).collect();
            said.push(match of("addresses:").len() {
                1 => "1 address".to_string(),
                n => format!("{n} addresses"),
            });
            Some(said.join(", "))
        }
        _ => None,
    }
}

/// A text as part of a page key: characters allowed in a URL fragment as they are, and the others
/// by their code.
fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        match c {
            c if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':') => out.push(c),
            c => {
                let _ = write!(out, "_{:x}", c as u32);
            }
        }
    }
    out
}

/// An anchor name in the page: its kind and its text, with characters allowed in a URL fragment as
/// they are, and the others by their code.
fn anchor(kind: &str, text: &str) -> String {
    format!("{kind}-{}", slug(text))
}

/// The page's anchors, and the names its hosts are known by: what a part of a line may link to.
struct Links {
    places: std::collections::HashSet<String>,
    /// A name a host claims, mapped to the host's anchor; none for a name two hosts claim.
    named: std::collections::HashMap<String, Option<String>>,
    /// The anchors already drawn: the first line of each is the anchor.
    placed: std::collections::HashSet<String>,
}

impl Links {
    fn of(sections: &[Line]) -> Self {
        fn walk(line: &Line, at: (&str, usize), host: Option<&str>, links: &mut Links) {
            let (section, depth) = at;
            let head = line.marks.first().and_then(|(part, role)| {
                let text = line.text.get(part.clone())?;
                (part.start == 0).then_some((*role, text))
            });
            let mut host = host.map(str::to_string);
            if let Some((role, text)) = head {
                if let Some(kind) = place(section, depth, role) {
                    let id = anchor(kind, text);
                    if kind == "host" {
                        host = Some(id.clone());
                    }
                    links.places.insert(id);
                }
                if let (("Discovery", 3, Role::Host), Some(host)) = ((section, depth, role), &host)
                {
                    links
                        .named
                        .entry(text.to_string())
                        .and_modify(|of| {
                            if of.as_deref() != Some(host) {
                                *of = None
                            }
                        })
                        .or_insert_with(|| Some(host.clone()));
                }
            }
            for under in &line.under {
                walk(under, (section, depth + 1), host.as_deref(), links);
            }
        }
        let mut links = Links {
            places: Default::default(),
            named: Default::default(),
            placed: Default::default(),
        };
        for section in sections {
            walk(section, (title(section), 0), None, &mut links);
        }
        links
    }

    /// Where a part of a line links to: the anchor of what it names, if the page has one. A name
    /// links to its records, or to the host claiming it; an address to its network, or to the host
    /// that has it; a part of the configuration to its own section, the first one the line's
    /// section refers to.
    fn to(&self, section: &str, role: Role, text: &str) -> Option<String> {
        let kinds: &[&str] = match role {
            Role::Zone => &["zone"],
            Role::Task => &["task"],
            Role::Mac => &["host"],
            Role::Host => &["name"],
            Role::Address => &["network", "address"],
            Role::Object => match section {
                "DNS" | "Resolvers" => &["resolver", "listener", "source", "plugin", "blocklist"],
                "Listeners" => &["listener", "resolver", "source", "plugin", "blocklist"],
                _ => &["plugin", "source", "resolver", "listener", "blocklist"],
            },
            _ => &[],
        };
        kinds
            .iter()
            .map(|kind| anchor(kind, text))
            .find(|id| self.places.contains(id))
            .or_else(|| match role {
                Role::Host => self.named.get(text).cloned().flatten(),
                _ => None,
            })
    }
}

/// The report as a page: the same lines, each kind of thing in its own color (zones violet, tasks
/// pink, hosts green, MACs orange, interfaces blue, the rest of the configuration indigo, addresses
/// cyan, details grey, titles bold), failures red and waits amber, in the browser's light or dark
/// theme. Whatever names something the page has an anchor for links there: a host, a task, a zone,
/// an address.
pub fn page(sections: &[Line]) -> String {
    /// Where a line is: its section, its depth under the title, the key of its parent line, and
    /// whether its siblings are numerous enough to start folded.
    struct At<'a> {
        section: &'a str,
        depth: usize,
        above: &'a str,
        many: bool,
        /// Whether another section follows: the blank line between them belongs to this one, so it
        /// folds with it and every page line starts a line.
        followed: bool,
    }
    fn draw(line: &Line, at: &At, links: &mut Links, out: &mut String) {
        let (section, depth) = (at.section, at.depth);
        if let Some(hides) = line.hides {
            let _ = write!(out, "<f-x class=\"{hides}\">");
        }
        // A line with lines under it folds; one directly under a title, or a zone's name, is what
        // the filter shows or hides, as a whole.
        let folds = depth == 0 || !line.under.is_empty();
        let unit = depth == 1 || (section, depth) == ("DNS", 2);
        let pieces = line.pieces();
        let key = match depth {
            0 => slug(section),
            _ => format!(
                "{}/{}",
                at.above,
                slug(pieces.first().map_or("", |(_, piece)| piece.trim()))
            ),
        };
        let classes = [unit.then_some("u"), (folds && at.many).then_some("d")]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" ");
        let _ = match (folds, unit) {
            (true, _) => write!(out, "<f-e class=\"{classes}\" data-k=\"{key}\"><f-h>"),
            (false, true) => write!(out, "<f-u class=\"u\">"),
            (false, false) => Ok(()),
        };
        out.push_str(&"    ".repeat(depth));
        if folds {
            out.push_str("<f-t></f-t>");
        }
        let mut head = true;
        for (paint, piece) in pieces {
            let Some(class) = class(paint) else {
                out.push_str(&escaped(piece));
                continue;
            };
            let drawn = format!("<span class=\"{class}\">{}</span>", escaped(piece));
            let role = match paint {
                Paint::Role(role) => Some(role),
                Paint::Mood(_) => None,
            };
            let here = role
                .filter(|_| head)
                .and_then(|role| place(section, depth, role))
                .map(|kind| anchor(kind, piece));
            // A name a host claims, under the host: it belongs to that anchor, and links nowhere.
            let own = head && matches!((section, depth, role), ("Discovery", 3, Some(Role::Host)));
            head = false;
            let to = role
                .filter(|_| !own)
                .and_then(|role| links.to(section, role, piece));
            let _ = match (here, to) {
                // The thing's own anchor, once: what the other mentions link to.
                (Some(id), _) if links.placed.insert(id.clone()) => {
                    write!(out, "<a id=\"{id}\">{drawn}</a>")
                }
                (None, Some(id)) => write!(out, "<a href=\"#{id}\">{drawn}</a>"),
                _ => write!(out, "{drawn}"),
            };
        }
        if let Some(short) = folds.then(|| folded(section, depth, line)).flatten() {
            let _ = write!(out, "<f-s>  {}</f-s>", escaped(&short));
        }
        out.push('\n');
        if folds {
            out.push_str("</f-h><f-b>");
        }
        let under = At {
            section,
            depth: depth + 1,
            above: &key,
            many: line.under.len() > MANY,
            followed: false,
        };
        for line in &line.under {
            draw(line, &under, links, out);
        }
        if at.followed {
            out.push('\n');
        }
        out.push_str(match (folds, unit) {
            (true, _) => "</f-b></f-e>",
            (false, true) => "</f-u>",
            (false, false) => "",
        });
        if line.hides.is_some() {
            out.push_str("</f-x>");
        }
    }
    let mut links = Links::of(sections);
    let mut body = String::new();
    for (i, section) in sections.iter().enumerate() {
        let at = At {
            section: title(section),
            depth: 0,
            above: "",
            many: false,
            followed: i + 1 < sections.len(),
        };
        draw(section, &at, &mut links, &mut body);
    }
    let variables = |dark: bool| {
        COLORS
            .iter()
            .map(|(name, light, night)| format!("--{name}: {};", if dark { night } else { light }))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let (light, dark) = (variables(false), variables(true));
    // A class per color except background and text: the bold ones have more weight.
    let classes: String = COLORS
        .iter()
        .filter(|(name, _, _)| !matches!(*name, "background" | "text"))
        .map(|(name, _, _)| {
            let weight = if matches!(*name, "fails" | "heading") {
                " font-weight: 600;"
            } else {
                ""
            };
            format!(".{name} {{ color: var(--{name});{weight} }}\n")
        })
        .collect();
    let colors = format!(
        ":root {{ {light} }}\n@media (prefers-color-scheme: dark) {{ :root {{ {dark} }} }}\n{classes}"
    );
    filled(
        PAGE,
        &[
            ("colors", colors.trim_end()),
            ("page.css", STYLE.trim_end()),
            ("toggles.js", TOGGLES.trim_end()),
            ("report", &body),
            ("folds.js", FOLDS.trim_end()),
            ("refresh.js", REFRESH.trim_end()),
        ],
    )
}

#[cfg(test)]
#[path = "report_tests.rs"]
mod tests;
