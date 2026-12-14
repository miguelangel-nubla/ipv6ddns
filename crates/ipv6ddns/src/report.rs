//! The report: everything the program knows, as one tree, which is drawn as text, as a page
//! and in the terminal. The three draw the same tree, so they can't differ.

use std::fmt::Write as _;
use std::time::Duration;

use tokio::time::Instant;
use values::natural;

use crate::app::State;
use crate::reconcile::Why;

/// How what a line says is doing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mood {
    /// It says nothing of how anything is doing.
    Plain,
    Works,
    /// It waits, or has no address.
    Waits,
    Fails,
}

/// What a part of a line is, which its color shows, each kind of thing in its own: the rest
/// of the line is plain, or in its mood's when it waits or fails.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// The title of a section.
    Heading,
    /// A zone, or the domain of one.
    Zone,
    /// A task.
    Task,
    /// A host: a name in DNS, or one a host is found by.
    Host,
    /// A host's MAC.
    Mac,
    /// An interface, or where discovery's packets go, as the DNS servers.
    Interface,
    /// Another part of the configuration: a listener, a resolver, a source, a plugin, a
    /// blocklist, a certificate, the device of Home Assistant.
    Object,
    /// An address, or where something listens.
    Address,
    /// A detail: a time, how something was seen, a label.
    Quiet,
    /// How something is doing, in its line's mood: `serving`.
    Status,
}

/// How a part of a line is drawn: in the color of a role, or of the line's mood.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Paint {
    Mood(Mood),
    Role(Role),
}

/// A line of the report, with those under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub mood: Mood,
    pub under: Vec<Line>,
    /// The parts of the text that have a role, by their bytes: in order, and apart. Only the
    /// builder writes them, as it adds each part: no text is searched for what it is.
    marks: Vec<(std::ops::Range<usize>, Role)>,
    /// Whether a screen narrower than it shows it on several lines, rather than cut: an
    /// error, which is read whole.
    pub wraps: bool,
    /// The class the page gives this line and those under it, that a toggle of the page hides:
    /// `link-local` of a link-local address.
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

    /// The line of a section: its title, then what it says of all of it.
    pub fn section(title: &str) -> Self {
        Self::empty().part(Role::Heading, format!("{title}:"))
    }

    /// A line of no text yet, which its parts make.
    pub fn empty() -> Self {
        Self::new("")
    }

    /// A line that is all a detail.
    pub(crate) fn quiet(text: impl Into<String>) -> Self {
        Self::empty().part(Role::Quiet, text.into())
    }

    /// Adds plain text: of no role, in the line's mood when it waits or fails.
    pub fn text(mut self, text: impl AsRef<str>) -> Self {
        self.text.push_str(text.as_ref());
        self
    }

    /// Adds a part of a role: what it is gives its color.
    pub fn part(mut self, role: Role, text: impl AsRef<str>) -> Self {
        let start = self.text.len();
        self.text.push_str(text.as_ref());
        if self.text.len() > start {
            self.marks.push((start..self.text.len(), role));
        }
        self
    }

    /// Adds the parts of a list, each of the role, with `between` between them.
    pub fn list<T: AsRef<str>>(
        self,
        role: Role,
        items: impl IntoIterator<Item = T>,
        between: &str,
    ) -> Self {
        self.list_in(role, items, between, None)
    }

    /// Adds a list as [`Line::list`], with what is between its parts of a role too: a detail,
    /// in a list among details.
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

    /// Adds the text and parts of another line, as they are: what is said of a thing, made once.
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

    /// Adds spaces up to the column `at`, if it is not past it: what lines up times in columns.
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

    /// Adds a list, each item on a line of its own under this one, even when it is the only one:
    /// `--live` cuts a line at the screen's width.
    pub fn each(mut self, items: Vec<Line>) -> Self {
        self.under.extend(items);
        self
    }

    /// Adds a list as [`Line::each`], each item all of the role.
    pub fn each_of<T: AsRef<str>>(self, role: Role, items: impl IntoIterator<Item = T>) -> Self {
        self.each(
            items
                .into_iter()
                .map(|item| Line::empty().part(role, item))
                .collect(),
        )
    }

    /// The line's text, without the spaces at its end, in parts, each with how it is drawn. A
    /// part with a role is in its role's color, a status in the line's mood; the rest is in the
    /// mood of a line that waits or fails, which it says, and plain in one that works.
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
            .text(", which is the zone itself: the host is left out of it, and the zone's own records stay as they are. Only a name written in a task as it is can be the zone"),
        Warning::Written { name } => line
            .part(Role::Host, name.to_string())
            .text(Warning::WRITTEN),
    }
}

/// Plain text, as a line: what has no part of a role.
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

/// Why something failed, on a line of its own under it: in one line, as long as it is, which
/// `--live` wraps at the screen's width.
fn why(error: &str) -> Line {
    let mut line = Line::quiet(crate::events::one_line(error));
    line.wraps = true;
    line
}

/// A time as a person reads it: its two largest parts, as 3h59m or 2m51s.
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

/// A second of the clock of the wall, as a date: 2026-12-01T16:10:28Z.
pub fn date(seconds: i64) -> String {
    let (days, of_day) = (seconds.div_euclid(86400), seconds.rem_euclid(86400));
    // The days since 1970 as a year, a month and a day, by the calendar's own cycles.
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
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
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
            // In its parentheses, the tasks that give it, then when.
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
        // Why its name is not known, before its names.
        if status.zone.is_none()
            && let Some(error) = &status.error
        {
            names.insert(0, why(error));
        }
        under.push(head.mood(mood).with(names));
    }
    // The zones the resolvers answer have no update: what they have is what is answered.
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
        // Each server, with how often it failed: one that failed waits.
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
                // One that ipv6ddns gets by itself, and has not got yet.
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
            // Amber two weeks before it ends, and red once it has.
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
            // What failed first, then the names.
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
    // Each listener's, in the order it was first met: DNS, then the encrypted, IPv4 first.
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

/// What router advertisements tell of each listener's encrypted DNS, on each interface, or why
/// they don't.
fn advertised(state: &State) -> Option<Line> {
    let advertising = std::sync::Arc::clone(&state.advertising.borrow());
    if advertising.is_empty() {
        return None;
    }
    let now = seconds_now();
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
                |at| {
                    let at = at
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |at| i64::try_from(at.as_secs()).unwrap_or(i64::MAX));
                    format!("{} sent, the last {}s ago", of.sent, now.saturating_sub(at))
                },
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

/// Seconds since a time of the wall clock.
fn ago(at: std::time::SystemTime) -> i64 {
    let at = at
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |at| i64::try_from(at.as_secs()).unwrap_or(i64::MAX));
    seconds_now().saturating_sub(at)
}

/// The guard: its alarms, the routers and DHCP servers it heard, and how the sending of its
/// alarms goes.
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
    for alarm in &guarded.alarms {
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
        under.push(if alarm.active {
            line.mood(Mood::Fails)
        } else {
            line.text(": ended")
        });
    }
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

/// A socket as it is told: where, and of an encrypted one, the names it is reached by, each with
/// whether its certificate has it, and none for a client that gives no name.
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
            // A push source is sent, not asked: when it last was tells one whose sender stopped.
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
                // One without names, which none of its downloads got yet, is in red.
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
    // The names each address went to, of the tasks: none, without a configuration.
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

/// The plugin that read a network of one of its router's interfaces with this MAC: the MAC is
/// that router's.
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

/// How the router that told of a network is called: by its host's first name, or else by the
/// plugin that reads it, its MAC, or the address it advertised from. None, of this machine's own.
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

/// The routers of a network, each once, after ` of `: `this machine`, of one that only this
/// machine's own addresses tell of, which it may be the router of.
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

/// Whether a router said the network is on its way out: new connections no longer use it.
fn deprecated(told: &discovery::Told, now: Instant) -> bool {
    matches!(&told.by, discovery::Teller::Advertised { preferred: Some(until), .. } if *until <= now)
}

/// What one that told of a network says of it, in a few words.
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

/// The IPv6 networks of the links, each with who told of it under it: the routers that
/// advertise it, those a plugin read it of, and this machine's own interfaces. None, without
/// any.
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
                    // What the router says, where the time before it is how long the network
                    // is kept without hearing of it again.
                    if let discovery::Teller::Advertised { valid, .. } = &told.by {
                        words += &match valid {
                            None => "  valid for ever".to_string(),
                            // The router took it back: it says it holds no longer.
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

/// The networks for `/status.json`: each with who told of it.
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

/// Who made a MAC's card, as the IEEE's registry says, or that software gave it: a phone's
/// private address, a container's or a virtual machine's. None for a block no list has.
pub fn maker(mac: discovery::Mac) -> Option<String> {
    match mac.is_local() {
        true => Some("locally administered".to_string()),
        false => discovery::vendor::of(mac),
    }
}

/// How long ago it was first seen, and how long it stays: in two columns.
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

/// How an address was seen, as a detail, of what it was seen by and on in their colors:
/// `ndp:answered on eth0`, `reported by router from neighbors on eth0`.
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

/// What said a host's name, as a detail, in the same way: `mdns on eth0`, `reported by router
/// from leases`.
pub(crate) fn name_origin(origin: &discovery::NameOrigin) -> Line {
    match origin {
        discovery::NameOrigin::Protocol { protocol, on } => {
            let line = Line::quiet(protocol.to_string());
            match on {
                Some(on) => line
                    .part(Role::Quiet, " on ")
                    .part(Role::Interface, on.name()),
                None => line,
            }
        }
        discovery::NameOrigin::Reported { by, from } => {
            let line = Line::quiet("reported by ").part(Role::Object, &*by.name);
            match from {
                Some(from) => line.part(Role::Quiet, format!(" from {}", from.name())),
                None => line,
            }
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
    // A child's times show only where they differ from those of the line it is under: the
    // name's of what said it, the address's of each record, and, of an instance with several
    // services, the first service's of the others.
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
                Line::empty()
                    .part(Role::Host, name.name.as_str())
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
            // Its kinds, as a filter's `type` names them and by the filter's own test.
            // None, as of an IPv4-mapped address, leaves no space after the times.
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

/// A host's services, by instance: a line of the instance's name, with a line under it of each
/// of its services, the types and places in columns across all the host's instances, so the
/// times line up whatever the instances' names. Where it is is `:port` when the
/// target is one of the host's own names, else `target:port`. The first service under an
/// instance always shows its times; each after it, only where they differ from the first's.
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
                    // Where it is: of another host, that host's name, in its color.
                    let said = &service.service;
                    let line = Line::quiet(format!("{:<kind$} ", said.kind));
                    let line = match own(&said.target) {
                        true => line.part(Role::Quiet, format!(":{}", said.port)),
                        false => line
                            .part(Role::Host, &said.target)
                            .part(Role::Quiet, format!(":{}", said.port)),
                    };
                    // Its times end in the column of the names' and the addresses'.
                    line.pad(kind + 1 + place)
                        .pad(44)
                        .part(Role::Quiet, format!(" {times}"))
                })
                .collect();
            Line::empty().part(Role::Host, instance).with(under)
        })
        .collect()
}

/// The order of the hosts, the same from one refresh to the next: those with a name first, by
/// their first name in the order of [`natural`]; then those without, by their first address,
/// an IPv4 one before IPv6 and each by its value; then by MAC.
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

/// A host's line: its MAC, and after it, as a detail, who made its card. Its names are
/// under it, not here.
fn host_line(host: &discovery::Host) -> Line {
    let at = host.mac.to_string();
    match maker(host.mac) {
        Some(maker) => Line::empty()
            .part(Role::Mac, &at)
            .part(Role::Quiet, format!(" {maker}")),
        None => Line::empty().part(Role::Mac, &at),
    }
}

/// How soon before it expires an address not being asked for is marked as about to.
const EXPIRES_SOON: Duration = Duration::from_secs(60);

/// What an address's line says after its kinds: how it was found, in a few words, and, in the
/// mood of what waits, that it is being asked for or is about to expire. The times and how it
/// was found are a detail; the mark is not, so it shows in the mood's color.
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

/// Whether an address is being asked for, or about to expire: what its line marks.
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

/// What in the configuration runs, and does nothing: as the log said it, once.
fn warnings(state: &State) -> Option<Line> {
    let warnings = state.events.warnings();
    if warnings.is_empty() {
        return None;
    }
    let under = warnings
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
    Some(
        Line::section("Warnings")
            .text(format!(" {}", warnings.len()))
            .mood(Mood::Waits)
            .with(under),
    )
}

/// The last things that happened, the newest first, each with its time.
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

/// The configuration as it was read, with nothing of it that is a secret: what each task
/// takes and names, and what each zone is.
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

/// What the discovery was told to do.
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

/// What the discovery sent and received: the most it sent in a second shows whether it is a
/// burden to the network, and the limits it keeps to are said under.
fn traffic(state: &State) -> Line {
    use discovery::traffic::Counts;
    let report = state.traffic.report();
    let told = |counts: &Counts| {
        format!(
            "sent {}, received {}; {} sent in the last minute; at most {} in one second",
            counts.sent, counts.received, counts.last_minute, counts.busiest_second
        )
    };
    // A table under each interface: what the columns are, then a protocol a line.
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
        // "DNS servers" are where the discovery's questions of names go: a place, as an
        // interface is.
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

/// The program itself: its version, how long it runs, and what the system tells of it.
fn process(state: &State) -> Line {
    let mut told = vec![format!("up {}", lasting(state.started.elapsed()))];
    told.extend(system());
    Line::section(&format!("ipv6ddns {}", env!("CARGO_PKG_VERSION")))
        .text(format!(" {}", told.join(", ")))
}

/// What the system tells of the program: Linux, its memory and its open files.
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

/// The device of Home Assistant: who it is, whether it has its key, and whether Home
/// Assistant is connected.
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

/// The report of the state as it is now: its sections, each with what is under it.
pub fn report(state: &State) -> Vec<Line> {
    let now = Instant::now();
    // What there is: what is wrong, the names, and what happened lately.
    let mut sections: Vec<Line> = warnings(state).into_iter().collect();
    sections.push(zones(state, now));
    sections.extend(recent(state));
    // Why: the tasks that give the names, and what they take from, the sources and what
    // discovery found, with the plugins that tell it.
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
    sections
}

/// The report as text: each line under another four spaces further in, and a blank line
/// between the sections.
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

/// The class of the page for how a part is drawn: none for plain text.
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

/// The colors of the page, in the light theme and the dark one, of each class: the pictures
/// of the documentation are drawn in them too.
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

/// How the page draws itself again: every five seconds, it asks for itself, and puts the new
/// report's lines in place of its own, where one is in it. It waits while text is selected,
/// and while the page is not seen. Without scripts, the page is as it was sent.
pub const REFRESH: &str = r#"<script>
(function () {
  var pre = document.querySelector("pre");
  if (!pre || !window.fetch || !window.DOMParser) return;
  var selecting = function () {
    var selection = window.getSelection && window.getSelection();
    return selection && !selection.isCollapsed;
  };
  setInterval(function () {
    if (document.hidden || selecting()) return;
    fetch(location.href, { headers: { Accept: "text/html" }, cache: "no-store" })
      .then(function (response) { return response.ok ? response.text() : null; })
      .then(function (html) {
        if (html === null || selecting()) return;
        var fresh = new DOMParser().parseFromString(html, "text/html").querySelector("pre");
        if (!fresh) return;
        var x = window.scrollX, y = window.scrollY, left = pre.scrollLeft;
        pre.innerHTML = fresh.innerHTML;
        if (window.ipv6ddnsDrawn) window.ipv6ddnsDrawn();
        window.scrollTo(x, y);
        pre.scrollLeft = left;
      })
      .catch(function () {});
  }, 5000);
})();
</script>"#;

/// What folds the page and filters it. A line with lines under it folds at its mark, a section
/// at its title too; what the reader folded or opened is remembered in the browser's storage,
/// by the line's key, and put back each time the page draws its lines again. A link opens what
/// its place is folded in. The filter shows the lines right under a title, and a zone's names,
/// that have its text, and no others. Without JavaScript nothing folds.
pub const FOLDS: &str = r#"<script>
(function () {
  var pre = document.querySelector("pre");
  if (!pre || !pre.closest) return;
  var filter = document.getElementById("filter");
  var folds = {};
  try { folds = JSON.parse(localStorage.getItem("folds") || "{}") || {}; } catch (e) {}
  var save = function () {
    try { localStorage.setItem("folds", JSON.stringify(folds)); } catch (e) {}
  };
  var folded = function (entry) {
    return entry.classList.contains("shut") ||
      (entry.classList.contains("d") && !entry.classList.contains("open"));
  };
  var set = function (entry, shut) {
    entry.classList.toggle("shut", shut);
    entry.classList.toggle("open", !shut);
    folds[entry.getAttribute("data-k")] = shut ? 1 : 0;
  };
  var drawn = function () {
    var entries = pre.querySelectorAll("f-e");
    for (var i = 0; i < entries.length; i++) {
      var key = entries[i].getAttribute("data-k");
      if (Object.prototype.hasOwnProperty.call(folds, key)) {
        entries[i].classList.add(folds[key] ? "shut" : "open");
      }
    }
    var text = filter ? filter.value.trim().toLowerCase() : "";
    var units = pre.querySelectorAll(".u");
    for (var j = 0; j < units.length; j++) {
      units[j].classList.toggle(
        "x", text !== "" && units[j].textContent.toLowerCase().indexOf(text) < 0);
    }
  };
  var reveal = function (hash) {
    var id = hash.slice(1);
    try { id = decodeURIComponent(id); } catch (e) {}
    var place = id && document.getElementById(id);
    if (!place) return null;
    for (var entry = place.closest("f-e"); entry;
         entry = entry.parentElement && entry.parentElement.closest("f-e")) {
      if (folded(entry)) set(entry, false);
    }
    if (place.closest(".u.x") && filter) { filter.value = ""; drawn(); }
    save();
    return place;
  };
  pre.addEventListener("click", function (event) {
    var link = event.target.closest("a[href^='#']");
    if (link) { reveal(link.getAttribute("href")); return; }
    var mark = event.target.closest("f-t, .heading");
    var entry = mark && mark.closest("f-e");
    if (!entry) return;
    set(entry, !folded(entry));
    save();
  });
  window.addEventListener("hashchange", function () {
    var place = reveal(location.hash);
    if (place) place.scrollIntoView();
  });
  if (filter) filter.addEventListener("input", drawn);
  window.ipv6ddnsDrawn = drawn;
  drawn();
  if (location.hash) {
    var place = reveal(location.hash);
    if (place) place.scrollIntoView();
  }
})();
</script>"#;

/// What the page lets its reader hide: the link-local addresses, with what is under each. The
/// CSS hides them while the box is ticked, with no script; the script remembers the box in the
/// browser's storage. The box stays out of the lines the page draws again.
pub const TOGGLES: &str = r#"<div class="toggles"><input type="search" id="filter" placeholder="filter: a name, a MAC, an address" size="34"> <label><input type="checkbox" id="hide-link-local"> hide link-local</label></div>
<script>
(function () {
  var box = document.getElementById("hide-link-local");
  try {
    box.checked = localStorage.getItem("hide-link-local") === "1";
    box.addEventListener("change", function () {
      localStorage.setItem("hide-link-local", box.checked ? "1" : "0");
    });
  } catch (e) {}
})();
</script>"#;

/// The title of a section, without its colon: `Discovery`.
fn title(section: &Line) -> &str {
    match section.marks.first() {
        Some((part, Role::Heading)) => section.text[part.clone()].trim_end_matches(':'),
        _ => "",
    }
}

/// What a line is the place of, by the part it starts with: in a section, so many lines
/// under its title. A zone is where its names are, a host where discovery found it, a task
/// where it says what it took. The page leads there from wherever else the thing is named.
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

/// So many lines under one, and more, start folded in the page: a network of many hosts is
/// then a page of a line each.
const MANY: usize = 20;

/// What a folded line says of what is under it, beside its own words: a zone how many names,
/// a name its addresses, a host its names and how many addresses.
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

/// A text as a part of a key of the page: the characters an address of the page takes as
/// they are, and the others by their code.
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

/// The name of a place in the page: its kind and its text, of the characters an address of
/// the page takes as they are, and the others by their code.
fn anchor(kind: &str, text: &str) -> String {
    format!("{kind}-{}", slug(text))
}

/// The places of the page, and the names its hosts are known by: what a part of a line may
/// lead to.
struct Links {
    places: std::collections::HashSet<String>,
    /// A name a host says it has, to the host's place: none of a name two hosts say.
    named: std::collections::HashMap<String, Option<String>>,
    /// The places already drawn: the first line of one is it.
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

    /// Where a part of a line leads: the place of what it names, if the page has it. A name
    /// leads to its records, or to the host that says it; an address to its network, or to
    /// the host that has it; a part of the configuration to its own section, the one the
    /// line's section speaks of first.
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

/// The report as a page: the same lines, each kind of thing in a color of its own, zones in
/// violet, tasks in pink, hosts in green, MACs in orange, interfaces in blue, the rest of the
/// configuration in indigo and addresses in cyan, the details in grey and the titles in bold;
/// what fails in red and what waits in amber; in the browser's light or dark theme. What names
/// a thing the page has a place of leads there: a host, a task, a zone, an address.
pub fn page(sections: &[Line]) -> String {
    /// Where a line is: its section, how far under the title, the key of the line above it,
    /// and whether the lines beside it are so many that they start folded.
    struct At<'a> {
        section: &'a str,
        depth: usize,
        above: &'a str,
        many: bool,
        /// Whether a section follows this one: the empty line between them is this one's
        /// last, so that it folds with it and every line of the page starts a line.
        followed: bool,
    }
    fn draw(line: &Line, at: &At, links: &mut Links, out: &mut String) {
        let (section, depth) = (at.section, at.depth);
        if let Some(hides) = line.hides {
            let _ = write!(out, "<f-x class=\"{hides}\">");
        }
        // A line with lines under it folds; one right under a title, or a name of a zone, is
        // what the filter shows or hides, whole.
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
            // The name a host says, under the host: it is of that place, and leads nowhere.
            let own = head && matches!((section, depth, role), ("Discovery", 3, Some(Role::Host)));
            head = false;
            let to = role
                .filter(|_| !own)
                .and_then(|role| links.to(section, role, piece));
            let _ = match (here, to) {
                // The place of the thing itself, once: what the others lead to.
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
    // A class of each color but the ground's and the text's: the bold ones weigh more.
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
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n<title>ipv6ddns</title>\n<style>\n:root {{ {light} }}\n@media (prefers-color-scheme: dark) {{ :root {{ {dark} }} }}\nbody {{ margin: 0; background: var(--background); color: var(--text); }}\npre {{ margin: 0; padding: 16px; overflow-x: auto; font: 13px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}\nf-t, .heading {{ cursor: pointer; }}\nf-t::before {{ content: \"\\25be\"; position: absolute; margin-left: -1.6ch; color: var(--quiet); }}\nf-e.shut > f-h > f-t::before, .js f-e.d:not(.open) > f-h > f-t::before {{ content: \"\\25b8\"; }}\nf-e.shut > f-b, .js f-e.d:not(.open) > f-b {{ display: none; }}\nf-s {{ display: none; color: var(--quiet); }}\nf-e.shut > f-h > f-s, .js f-e.d:not(.open) > f-h > f-s {{ display: inline; }}\n.u.x {{ display: none; }}\na {{ color: inherit; text-decoration: none; }}\na[href]:hover {{ text-decoration: underline; }}\na:target {{ outline: 1px solid var(--quiet); outline-offset: 2px; }}\n{classes}.toggles {{ padding: 8px 16px 0; font: 13px ui-sans-serif, system-ui, sans-serif; color: var(--quiet); }}\nbody:has(#hide-link-local:checked) .link-local {{ display: none; }}\n</style>\n<script>document.documentElement.className = \"js\";</script>\n</head>\n<body>\n{TOGGLES}\n<pre>{body}</pre>\n{FOLDS}\n{REFRESH}\n</body>\n</html>\n"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_time_and_a_date_are_said_as_a_person_reads_them() {
        let told: Vec<String> = [5, 171, 3600 * 3 + 59 * 60 + 12, 86400 * 12 + 3600 * 5]
            .iter()
            .map(|seconds| lasting(Duration::from_secs(*seconds)))
            .collect();
        assert_eq!(told, ["5s", "2m51s", "3h59m", "12d5h"]);
        assert_eq!(date(0), "1970-01-01T00:00:00Z");
        assert_eq!(date(1_796_141_428), "2026-12-01T16:10:28Z");
        assert_eq!(date(1_709_251_199), "2024-02-29T23:59:59Z", "a leap day");
        assert_eq!(date(951_782_400), "2000-02-29T00:00:00Z");
    }

    /// The page without what folds it: its lines, with their links.
    fn unfolded(page: &str) -> String {
        let mut out = String::new();
        let mut rest = page;
        while let Some(at) = rest.find("<f-s>") {
            out.push_str(&rest[..at]);
            rest = rest[at..].split_once("</f-s>").unwrap().1;
        }
        let page = out + rest;
        let (mut out, mut rest) = (String::new(), page.as_str());
        while let Some(at) = rest.find("<f-").or_else(|| rest.find("</f-")) {
            let at = rest.find("</f-").map_or(at, |close| close.min(at));
            out.push_str(&rest[..at]);
            rest = rest[at..].split_once('>').unwrap().1;
        }
        out + rest
    }

    /// The page without its links and what folds it: the lines as they are drawn.
    fn unlinked(page: &str) -> String {
        let page = unfolded(page);
        let mut out = String::new();
        let mut rest = page.as_str();
        while let Some(at) = rest.find("<a ") {
            out.push_str(&rest[..at]);
            rest = rest[at..].split_once('>').unwrap().1;
        }
        (out + rest).replace("</a>", "")
    }

    #[test]
    fn the_page_leads_from_what_names_a_thing_to_its_place() {
        let host = |mac: &str, name: &str, ip: &str| {
            Line::empty().part(Role::Mac, mac).with(vec![
                Line::quiet("names:").with(vec![Line::empty().part(Role::Host, name)]),
                Line::quiet("addresses:").with(vec![Line::empty().part(Role::Address, ip).with(
                    vec![
                        Line::quiet("task ").part(Role::Task, "a b").with(vec![
                            Line::empty().part(Role::Host, "nas.example.com"),
                        ]),
                        Line::quiet("in ")
                            .part(Role::Address, "2001:db8::/64")
                            .part(Role::Quiet, " of ")
                            .part(Role::Host, "router"),
                    ],
                )]),
            ])
        };
        let sections = vec![
            Line::section("DNS").with(vec![
                Line::empty()
                    .part(Role::Zone, "example.com")
                    .text(", answered by the resolver ")
                    .part(Role::Object, "lan")
                    .with(vec![
                        Line::empty().part(Role::Host, "nas.example.com").with(vec![
                            Line::empty().part(Role::Address, "2001:db8::5"),
                            Line::empty().part(Role::Address, "192.0.2.9"),
                        ]),
                    ]),
            ]),
            Line::section("Resolvers").with(vec![
                Line::empty()
                    .part(Role::Object, "lan")
                    .with(vec![Line::empty().part(Role::Zone, "example.com")]),
            ]),
            Line::section("Listeners").with(vec![Line::empty().part(Role::Object, "lan")]),
            Line::section("Networks").with(vec![
                Line::empty()
                    .part(Role::Address, "2001:db8::/64")
                    .part(Role::Quiet, " of ")
                    .part(Role::Host, "router"),
            ]),
            Line::section("Discovery").with(vec![
                host("00:11:22:33:44:55", "nas", "2001:db8::5"),
                host("00:11:22:33:44:01", "router", "2001:db8::1"),
                // Two hosts say the same name: it leads to neither.
                host("00:11:22:33:44:02", "twin", "2001:db8::2"),
                host("00:11:22:33:44:03", "twin", "2001:db8::3"),
            ]),
            Line::section("Tasks").with(vec![Line::empty().part(Role::Task, "a b").with(vec![
                Line::empty().part(Role::Host, "nas"),
                Line::empty().part(Role::Host, "twin"),
                Line::empty().part(Role::Mac, "00:11:22:33:44:01"),
                Line::empty().part(Role::Mac, "00:11:22:33:44:99"),
            ])]),
        ];
        let page = unfolded(&page(&sections));
        for drawn in [
            // Each thing's own place, once, and what names it elsewhere leads there.
            "    <a id=\"zone-example.com\"><span class=\"zone\">example.com</span></a>, answered by the resolver <a href=\"#resolver-lan\"><span class=\"object\">lan</span></a>\n",
            "        <a id=\"name-nas.example.com\"><span class=\"host\">nas.example.com</span></a>\n",
            // An address of a name leads to the host that has it; one no host has, nowhere.
            "            <a href=\"#address-2001:db8::5\"><span class=\"address\">2001:db8::5</span></a>\n",
            "            <span class=\"address\">192.0.2.9</span>\n",
            "    <a id=\"resolver-lan\"><span class=\"object\">lan</span></a>\n        <a href=\"#zone-example.com\"><span class=\"zone\">example.com</span></a>\n",
            // A listener and a resolver of one name are two places.
            "    <a id=\"listener-lan\"><span class=\"object\">lan</span></a>\n",
            "    <a id=\"network-2001:db8::_2f64\"><span class=\"address\">2001:db8::/64</span></a><span class=\"quiet\"> of </span><a href=\"#host-00:11:22:33:44:01\"><span class=\"host\">router</span></a>\n",
            "    <a id=\"host-00:11:22:33:44:55\"><span class=\"mac\">00:11:22:33:44:55</span></a>\n",
            // The name a host says is of its own place: it leads nowhere there.
            "            <span class=\"host\">nas</span>\n",
            "            <a id=\"address-2001:db8::5\"><span class=\"address\">2001:db8::5</span></a>\n",
            "<span class=\"quiet\">task </span><a href=\"#task-a_20b\"><span class=\"task\">a b</span></a>\n",
            "                    <a href=\"#name-nas.example.com\"><span class=\"host\">nas.example.com</span></a>\n",
            "<span class=\"quiet\">in </span><a href=\"#network-2001:db8::_2f64\"><span class=\"address\">2001:db8::/64</span></a>",
            "    <a id=\"task-a_20b\"><span class=\"task\">a b</span></a>\n",
            "        <a href=\"#host-00:11:22:33:44:55\"><span class=\"host\">nas</span></a>\n",
            "        <span class=\"host\">twin</span>\n",
            "        <a href=\"#host-00:11:22:33:44:01\"><span class=\"mac\">00:11:22:33:44:01</span></a>\n",
            // A host the page has no place of.
            "        <span class=\"mac\">00:11:22:33:44:99</span>\n",
        ] {
            assert!(page.contains(drawn), "{drawn} in {page}");
        }
        // No place twice, and every link to a place there is.
        let ids: Vec<&str> = page
            .split("<a id=\"")
            .skip(1)
            .map(|r| r.split('"').next().unwrap())
            .collect();
        let once: std::collections::HashSet<&str> = ids.iter().copied().collect();
        assert_eq!(ids.len(), once.len(), "{ids:?}");
        for to in page
            .split("<a href=\"#")
            .skip(1)
            .map(|r| r.split('"').next().unwrap())
        {
            assert!(once.contains(to), "{to}");
        }
    }

    #[test]
    fn the_page_folds_what_has_lines_under_it_and_many_start_folded() {
        let host = |n: usize| {
            Line::empty()
                .part(Role::Mac, format!("00:11:22:33:44:{n:02x}"))
                .with(vec![
                    Line::quiet("names:").with(vec![
                        Line::empty().part(Role::Host, format!("host{n}")),
                        Line::empty().part(Role::Host, "a<b"),
                    ]),
                    Line::quiet("addresses:").with(vec![
                        Line::empty()
                            .part(Role::Address, format!("2001:db8::{n}"))
                            .with(vec![Line::quiet("taken by no task")]),
                    ]),
                ])
        };
        let name = |n: usize| {
            Line::empty()
                .part(Role::Host, format!("n{n}.example.com"))
                .with(vec![
                    Line::empty().part(Role::Address, "192.0.2.1"),
                    Line::empty().part(Role::Address, "2001:db8::1"),
                    Line::quiet("a detail"),
                ])
        };
        let sections = |hosts: usize| {
            vec![
                Line::section("DNS").with(vec![
                    Line::empty()
                        .part(Role::Zone, "example.com")
                        .with((0..2).map(name).collect()),
                ]),
                Line::section("Recent").with(vec![Line::quiet("a thing that happened")]),
                Line::section("Discovery")
                    .text(" some hosts")
                    .with((0..hosts).map(host).collect()),
            ]
        };
        let few = page(&sections(MANY));
        // A section folds, and never starts folded; a line right under it is what the filter
        // shows or hides, and folds if it has lines under it, with a key of its own.
        for drawn in [
            "<f-e class=\"\" data-k=\"DNS\"><f-h><f-t></f-t><span class=\"heading\">DNS:</span>\n</f-h><f-b>",
            "<f-e class=\"u\" data-k=\"DNS/example.com\"><f-h>    <f-t></f-t><a id=\"zone-example.com\"><span class=\"zone\">example.com</span></a><f-s>  2 names</f-s>\n</f-h><f-b>",
            // A name of a zone too, and folded it says its addresses.
            "<f-e class=\"u\" data-k=\"DNS/example.com/n1.example.com\"><f-h>        <f-t></f-t><a id=\"name-n1.example.com\"><span class=\"host\">n1.example.com</span></a><f-s>  192.0.2.1, 2001:db8::1</f-s>\n</f-h><f-b>",
            // A line with none under it does not fold.
            "<f-u class=\"u\">    <span class=\"quiet\">a thing that happened</span>\n</f-u>\n</f-b></f-e><f-e class=\"\" data-k=\"Discovery\">",
            "<f-e class=\"u\" data-k=\"Discovery/00:11:22:33:44:03\"><f-h>    <f-t></f-t>",
            // A folded host says its names and how many addresses.
            "<f-s>  host3, a&lt;b, 1 address</f-s>\n</f-h><f-b>",
            // Lines further in fold, and the filter leaves them to their host.
            "<f-e class=\"\" data-k=\"Discovery/00:11:22:33:44:03/names:\"><f-h>        <f-t></f-t><span class=\"quiet\">names:</span>\n</f-h><f-b>            <span class=\"host\">host3</span>\n",
        ] {
            assert!(few.contains(drawn), "{drawn} in {few}");
        }
        assert!(!few.contains("class=\"u d\""), "{few}");
        // More lines under one than so many: each starts folded, where the page has its script.
        let many = page(&sections(MANY + 1));
        assert_eq!(
            many.matches("<f-e class=\"u d\" data-k=\"Discovery/")
                .count(),
            MANY + 1
        );
        assert!(
            many.contains("<f-e class=\"\" data-k=\"Discovery\">"),
            "{many}"
        );
        assert!(
            many.contains("<f-e class=\"u\" data-k=\"DNS/example.com\">"),
            "{many}"
        );
        // Every key once, every mark closed, and the lines are the text's.
        let keys: Vec<&str> = many
            .split("data-k=\"")
            .skip(1)
            .map(|r| r.split('"').next().unwrap())
            .collect();
        let once: std::collections::HashSet<&str> = keys.iter().copied().collect();
        assert_eq!(keys.len(), once.len());
        for mark in ["f-e", "f-h", "f-b", "f-u", "f-s", "f-t"] {
            assert_eq!(
                many.matches(&format!("<{mark}")).count(),
                many.matches(&format!("</{mark}>")).count(),
                "{mark}"
            );
        }
        let lines = unlinked(&many);
        let lines = lines
            .split("<pre>")
            .nth(1)
            .unwrap()
            .split("</pre>")
            .next()
            .unwrap();
        let mut plain = String::new();
        let mut rest = lines;
        while let Some(at) = rest.find('<') {
            plain.push_str(&rest[..at]);
            rest = rest[at..].split_once('>').unwrap().1;
        }
        plain.push_str(rest);
        assert_eq!(plain.replace("&lt;", "<"), text(&sections(MANY + 1)));
        // What folds it and filters it is in the page, and the lines drawn again are folded
        // again.
        assert!(many.contains(FOLDS) && many.contains("id=\"filter\""));
        assert!(many.contains("<script>document.documentElement.className = \"js\";</script>"));
        assert!(REFRESH.contains("window.ipv6ddnsDrawn()"));
        assert!(
            many.contains(".js f-e.d:not(.open) > f-b { display: none; }"),
            "{many}"
        );
    }

    #[test]
    fn the_text_and_the_page_draw_the_same_lines() {
        let sections = vec![
            Line::section("DNS").text(" 1 names").with(vec![
                Line::empty()
                    .part(Role::Zone, "lan")
                    .text(": lan.example.com")
                    .with(vec![
                        Line::empty()
                            .part(Role::Host, "nas")
                            .text(": <ok> & more")
                            .mood(Mood::Works)
                            .with(vec![Line::empty().part(Role::Address, "2001:db8::1")]),
                        Line::empty()
                            .part(Role::Host, "gone")
                            .text(": no address ")
                            .part(Role::Quiet, "(a while)")
                            .mood(Mood::Waits),
                    ]),
            ]),
            Line::new("Resolvers: 1, 0 serving").mood(Mood::Fails),
        ];
        assert_eq!(
            text(&sections),
            "DNS: 1 names\n    lan: lan.example.com\n        nas: <ok> & more\n            2001:db8::1\n        gone: no address (a while)\n\nResolvers: 1, 0 serving\n"
        );
        let page = unlinked(&page(&sections));
        for drawn in [
            "<span class=\"heading\">DNS:</span> 1 names\n",
            "    <span class=\"zone\">lan</span>: lan.example.com\n",
            // A line that works is plain past its parts: the host's color says it.
            "        <span class=\"host\">nas</span>: &lt;ok&gt; &amp; more\n",
            "            <span class=\"address\">2001:db8::1</span>\n",
            // One that waits says so in its mood, past its parts.
            "        <span class=\"host\">gone</span><span class=\"waits\">: no address </span><span class=\"quiet\">(a while)</span>\n",
            "\n<span class=\"fails\">Resolvers: 1, 0 serving</span>",
        ] {
            assert!(page.contains(drawn), "{drawn} in {page}");
        }
        // It draws itself again, by a script of its own, with nothing from elsewhere.
        assert!(page.contains(REFRESH), "{page}");
        assert!(!page.contains("src="), "{page}");
        // The page with its marks taken out is the text.
        let body = page
            .split("<pre>")
            .nth(1)
            .unwrap()
            .split("</pre>")
            .next()
            .unwrap();
        let mut plain = String::new();
        let mut inside = false;
        for c in body.chars() {
            match c {
                '<' => inside = true,
                '>' => inside = false,
                c if !inside => plain.push(c),
                _ => {}
            }
        }
        assert_eq!(
            plain
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&"),
            text(&sections)
        );
    }

    /// A line is made of its parts: each keeps its role, the text between them none, and an
    /// empty part is no part.
    #[test]
    fn a_line_is_its_parts_each_with_its_role() {
        let line = Line::new("host ")
            .part(Role::Mac, "00:11:22:33:44:55")
            .text(" named ")
            .part(Role::Host, "nas")
            .part(Role::Quiet, "")
            .text(": ")
            .then(Line::quiet("mdns on ").part(Role::Interface, "eth0"));
        assert_eq!(line.text, "host 00:11:22:33:44:55 named nas: mdns on eth0");
        assert_eq!(
            line.pieces(),
            [
                (Paint::Mood(Mood::Plain), "host "),
                (Paint::Role(Role::Mac), "00:11:22:33:44:55"),
                (Paint::Mood(Mood::Plain), " named "),
                (Paint::Role(Role::Host), "nas"),
                (Paint::Mood(Mood::Plain), ": "),
                (Paint::Role(Role::Quiet), "mdns on "),
                (Paint::Role(Role::Interface), "eth0"),
            ]
        );
        // A list, and what is padded to a column.
        let line = Line::empty()
            .list(Role::Zone, ["a", "b"], ", ")
            .pad(8)
            .text("|");
        assert_eq!(line.text, "a, b    |");
        assert_eq!(
            line.pieces()[..3],
            [
                (Paint::Role(Role::Zone), "a"),
                (Paint::Mood(Mood::Plain), ", "),
                (Paint::Role(Role::Zone), "b"),
            ]
        );
    }

    /// Every class a part is drawn in has its color in the page.
    #[test]
    fn every_class_of_the_page_has_its_color() {
        let page = page(&[]);
        let paints = [
            Paint::Mood(Mood::Works),
            Paint::Mood(Mood::Waits),
            Paint::Mood(Mood::Fails),
            Paint::Role(Role::Heading),
            Paint::Role(Role::Zone),
            Paint::Role(Role::Task),
            Paint::Role(Role::Host),
            Paint::Role(Role::Mac),
            Paint::Role(Role::Interface),
            Paint::Role(Role::Object),
            Paint::Role(Role::Address),
            Paint::Role(Role::Quiet),
        ];
        for paint in paints {
            let class = class(paint).unwrap();
            assert!(
                page.contains(&format!(".{class} {{ color: var(--{class});")),
                "{class}"
            );
        }
    }

    /// Each color of the page can be read on its ground: 4.5 to 1 at least, as WCAG asks of
    /// text.
    #[test]
    fn every_color_can_be_read_on_its_theme() {
        fn luminance(hex: &str) -> f64 {
            let channel = |at: usize| {
                let value = f64::from(u8::from_str_radix(&hex[at..at + 2], 16).unwrap()) / 255.0;
                if value <= 0.039_28 {
                    value / 12.92
                } else {
                    ((value + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
        }
        let contrast = |a: &str, b: &str| {
            let (a, b) = (luminance(a), luminance(b));
            (a.max(b) + 0.05) / (a.min(b) + 0.05)
        };
        let (_, light_ground, dark_ground) = COLORS[0];
        for (name, light, dark) in &COLORS[1..] {
            assert!(
                contrast(light, light_ground) >= 4.5,
                "{name} in the light theme"
            );
            assert!(
                contrast(dark, dark_ground) >= 4.5,
                "{name} in the dark theme"
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn what_fails_has_its_error_under_it() {
        use std::sync::Arc;
        use tokio::sync::watch;
        let mut state = State::empty();
        let name = crate::reconcile::NameStatus {
            name: "nas.lan.example.com".parse().unwrap(),
            tasks: vec!["lan".into()],
            wanted: vec!["2001:db8::1".parse().unwrap()],
            error: Some("the provider answered 403:\n  the token may not write".into()),
            updated: None,
            updates: 1,
            failures: 1,
            due: Some(Instant::now() + Duration::from_secs(60)),
            waits: Some(Why::Retry),
            writing: false,
        };
        let zone = crate::zone::ZoneStatus {
            zone: Some("lan.example.com".parse().unwrap()),
            error: None,
            names: vec![name],
        };
        state.zones.insert(
            "lan".into(),
            ("technitium", watch::channel(Arc::new(zone)).1),
        );
        let gone = crate::zone::ZoneStatus {
            zone: None,
            error: Some("no answer from 192.0.2.1".into()),
            names: Vec::new(),
        };
        state.zones.insert(
            "public".into(),
            ("cloudflare", watch::channel(Arc::new(gone)).1),
        );
        let source = sources::Status {
            addresses: ["203.0.113.5".parse().unwrap()].into(),
            asked: 3,
            failed: 1,
            error: Some("api.ipify.org: the connection timed out".into()),
            ..sources::Status::default()
        };
        state
            .sources
            .insert("wan".into(), ("http", watch::channel(source).1));
        let waiting = sources::Status {
            addresses: ["203.0.113.7".parse().unwrap()].into(),
            waiting: Some(sources::Waiting::home_assistant()),
            ..sources::Status::default()
        };
        state
            .sources
            .insert("ha".into(), ("homeassistant", watch::channel(waiting).1));
        let now = u64::try_from(seconds_now()).unwrap();
        let lapsed = sources::Status {
            asked: 9,
            last_success: Some(now - 7200),
            error: Some("nothing was sent within its lifetime, 15m".into()),
            ..sources::Status::default()
        };
        state
            .sources
            .insert("script".into(), ("push", watch::channel(lapsed).1));
        state.sources.insert(
            "router".into(),
            ("push", watch::channel(sources::Status::default()).1),
        );
        let plugin = plugins::Status {
            readings: 2,
            error: Some("ssh: the host key differs".into()),
            ..plugins::Status::default()
        };
        state
            .plugins
            .insert("router".into(), ("openwrt", watch::channel(plugin).1));
        let list = crate::blocklists::Loaded {
            last_error: Some("the server answered 404".into()),
            ..crate::blocklists::Loaded::default()
        };
        state
            .blocklists
            .insert("ads".into(), watch::channel(list).1);

        let drawn = text(&report(&state));
        for said in [
            "    lan: lan.example.com, at technitium\n        nas.lan.example.com: it failed (task lan; retry in 1m0s, after an error)\n            the provider answered 403: the token may not write\n            2001:db8::1\n",
            "    public: its name is not known yet: asking for it failed, at cloudflare\n        no answer from 192.0.2.1\n",
            "    wan (http): it failed; asked 3, failed 1; gives:\n        api.ipify.org: the connection timed out\n        203.0.113.5\n",
            "    ha (homeassistant): waiting for Home Assistant to connect, for 0s; asked 0, failed 0; gives:\n        203.0.113.7\n",
            "    script (push): it failed; no address; asked 9, failed 0, last sent 2h0m ago\n        nothing was sent within its lifetime, 15m\n",
            "    router (push): no address; asked 0, failed 0, never sent\n",
            "    router (openwrt): it failed; read 2 times\n        ssh: the host key differs\n",
            "; its last download failed\n        the server answered 404\n",
        ] {
            assert!(drawn.contains(said), "{said}\nin\n{drawn}");
        }
        assert!(!drawn.contains("the log"), "{drawn}");
        assert!(
            !drawn.contains("Warnings:") && !drawn.contains("Recent:"),
            "none yet"
        );
        // The page has the same errors, in the color of a detail.
        let page = page(&report(&state));
        assert!(
            page.contains("<span class=\"quiet\">api.ipify.org: the connection timed out</span>"),
            "{page}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_says_why_it_waits_and_the_warnings_and_events_are_shown() {
        use std::sync::Arc;
        use tokio::sync::watch;
        let mut state = State::empty();
        let now = Instant::now();
        let name = |text: &str, waits: Option<Why>, writing| crate::reconcile::NameStatus {
            name: text.parse().unwrap(),
            tasks: vec!["lan".into(), "nas".into()],
            wanted: vec!["2001:db8::1".parse().unwrap()],
            error: None,
            updated: Some(now),
            updates: 1,
            failures: 0,
            due: waits.map(|_| now + Duration::from_secs(8)),
            waits,
            writing,
        };
        let zone = crate::zone::ZoneStatus {
            zone: Some("lan.example.com".parse().unwrap()),
            error: None,
            names: vec![
                name("a.lan.example.com", None, true),
                name("b.lan.example.com", Some(Why::Change), false),
                name("c.lan.example.com", Some(Why::Asked), false),
                name("d.lan.example.com", None, false),
            ],
        };
        state.zones.insert(
            "lan".into(),
            ("technitium", watch::channel(Arc::new(zone)).1),
        );
        state.events.warn(zone_warning(
            "lan",
            &crate::reconcile::Warning::LeftOut {
                text: "a b".to_string(),
                why: "it is not a name".to_string(),
            },
        ));
        state
            .events
            .push(Mood::Works, "a.lan.example.com written in lan: 2001:db8::1");
        let sections = report(&state);
        assert!(sections[0].text.starts_with("Warnings: 1"), "near the top");
        let drawn = text(&sections);
        for said in [
            "a.lan.example.com: (tasks lan, nas; writing now)\n",
            "b.lan.example.com: (tasks lan, nas; next update in 8s, after a change)\n",
            "c.lan.example.com: (tasks lan, nas; next update now, as asked)\n",
            "d.lan.example.com: (tasks lan, nas; last update 0s ago)\n",
            "Warnings: 1\n    zone lan: the name \"a b\" is left out: it is not a name (since ",
            "Recent:\n    ",
            "Z a.lan.example.com written in lan: 2001:db8::1\n",
            "Z warning: zone lan: the name \"a b\" is left out: it is not a name\n",
        ] {
            assert!(drawn.contains(said), "{said}\nin\n{drawn}");
        }
        // The newest first.
        assert!(drawn.find("written in lan").unwrap() < drawn.find("Z warning:").unwrap());
        // The time is a detail, the tasks in their own color; the warning's time a detail too.
        let page = unlinked(&page(&sections));
        assert!(
            page.contains("<span class=\"quiet\">(tasks </span><span class=\"task\">lan</span><span class=\"quiet\">, </span><span class=\"task\">nas</span><span class=\"quiet\">; writing now)</span>"),
            "{page}"
        );
        assert!(
            page.contains("<span class=\"waits\">zone </span><span class=\"zone\">lan</span><span class=\"waits\">: the name </span><span class=\"host\">\"a b\"</span><span class=\"waits\"> is left out: it is not a name</span><span class=\"quiet\"> (since "),
            "{page}");
    }

    #[tokio::test]
    async fn the_traffic_is_a_table_under_each_interface() {
        let state = State::empty();
        let eth0 = discovery::Interface::new("eth0");
        state.traffic.sent(Some(&eth0), discovery::Protocol::Arp);
        state.traffic.sent(Some(&eth0), discovery::Protocol::Arp);
        state
            .traffic
            .received(Some(&eth0), discovery::Protocol::Arp);
        state.traffic.sent(None, discovery::Protocol::Dns);
        let drawn = text(&[traffic(&state)]);
        let words: Vec<Vec<&str>> = drawn
            .lines()
            .map(|line| line.split_whitespace().collect())
            .collect();
        assert_eq!(
            drawn.lines().next(),
            Some("Traffic: sent 3, received 1; 3 sent in the last minute; at most 3 in one second")
        );
        assert_eq!(words[1], ["DNS", "servers:"]);
        assert_eq!(
            words[2],
            ["sent", "received", "last", "minute", "busiest", "second"]
        );
        assert_eq!(words[3], ["dns", "1", "0", "1", "1"]);
        assert_eq!(words[4], ["eth0:"]);
        assert_eq!(words[6], ["arp", "2", "1", "2", "2"]);
        assert!(drawn.ends_with("and 10 questions for names\n"), "{drawn}");
    }

    const RESOLVERS: &str = r#"
listeners:
  lan:
    listen:
      - dns://192.168.1.2
  guest:
    listen:
      - dns://192.168.2.2
resolvers:
  lan:
    listeners:
      - lan
    upstream: 127.0.0.1:1
    forward:
      - domain: corp.example.net
        upstream: 127.0.0.1:2
  guest:
    listeners:
      - guest
    upstream: 127.0.0.1:1
    block:
      lists:
        - pro
      allow:
        - ok.example.org
blocklists:
  pro:
    url: https://lists.example/pro.txt
"#;

    fn socket(
        listener: &str,
        resolver: Option<&str>,
        scheme: &'static str,
        at: &str,
    ) -> crate::app::Socket {
        crate::app::Socket {
            listener: listener.into(),
            names: Vec::new(),
            default: false,
            resolver: resolver.map(Into::into),
            scheme,
            at: at.parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn a_shared_encrypted_socket_tells_the_name_that_reaches_each_listener() {
        let state = State::empty();
        let with = |listener: &str,
                    scheme: &'static str,
                    at: &str,
                    names: &[(&str, bool)],
                    default: bool| {
            crate::app::Socket {
                names: names
                    .iter()
                    .map(|(name, covered)| (name.to_string(), *covered))
                    .collect(),
                default,
                ..socket(listener, None, scheme, at)
            }
        };
        *state.sockets.write().unwrap() = vec![
            with(
                "lan",
                "https",
                "10.0.0.1:443",
                &[("dns.example", true)],
                true,
            ),
            with(
                "lan",
                "tls",
                "[fd00::1]:853",
                &[("dns.example", true)],
                true,
            ),
            with("lan", "dns", "[fd00::1]:53", &[], false),
            with("lan", "tls", "10.0.0.1:853", &[("dns.example", true)], true),
            with("lan", "dns", "10.0.0.1:53", &[], false),
            with(
                "kids",
                "tls",
                "10.0.0.1:853",
                &[("kids.example", false)],
                false,
            ),
            with("kids", "dns", "10.0.0.1:5300", &[], false),
        ];
        let drawn = text(&[listeners(&state).unwrap()]);
        let lines: Vec<&str> = drawn.lines().map(str::trim_end).collect();
        assert_eq!(
            lines,
            [
                "Listeners:",
                "    lan:",
                "        dns://10.0.0.1:53",
                "        dns://[fd00::1]:53",
                "        tls://10.0.0.1:853      as:",
                "            dns.example",
                "            no name",
                "        tls://[fd00::1]:853     as:",
                "            dns.example",
                "            no name",
                "        https://10.0.0.1:443    as:",
                "            dns.example",
                "            no name",
                "    kids:",
                "        dns://10.0.0.1:5300",
                "        tls://10.0.0.1:853      as:",
                "            kids.example (not in its certificate)",
            ],
            "{drawn}"
        );
        let json = crate::web::status(&state);
        let kids = &json["listeners"].as_array().unwrap()[5];
        assert_eq!(kids["listener"], "kids");
        assert_eq!(kids["default"], false);
        assert_eq!(
            kids["names"],
            serde_json::json!([{"name": "kids.example", "certificate_covers": false}])
        );
    }

    #[tokio::test]
    async fn a_resolver_tells_whether_it_serves_its_sockets_servers_block_and_keys() {
        let config = config::load(RESOLVERS, &config::Sources::none()).unwrap();
        let mut state = State::empty();
        for (name, settings) in &config.resolvers {
            state
                .resolvers
                .insert(name.clone(), crate::dns::Runtime::new(name, settings));
        }
        state.resolvers["lan"].set_sockets(1);
        let stop = tokio_util::sync::CancellationToken::new();
        let (reports, _, _, _) = discovery::start(discovery::Config::default(), stop.clone());
        let key = crate::updates::KeyAtWork::new(
            "kea",
            b"0123456789abcdef0123456789abcdef".to_vec(),
            None,
            vec![crate::updates::Grant::Names {
                origin: hickory_proto::rr::Name::from_ascii("lan.example.com.").unwrap(),
                reports,
                reporter: discovery::Reporter::plugin("kea", "update"),
                file: None,
            }],
        )
        .unwrap();
        state.resolvers["lan"].set_updates(crate::updates::Updates {
            keys: vec![key],
            allow: None,
        });
        *state.sockets.write().unwrap() = vec![
            socket("lan", Some("lan"), "dns", "192.168.1.2:53"),
            socket("lan", None, "https", "192.168.1.2:443"),
            socket("guest", Some("guest"), "dns", "192.168.2.2:53"),
        ];
        // The guest's socket is listed, and none is open: it serves no one.
        let drawn = text(&report(&state));
        for said in [
            "Resolvers: 2, 1 serving\n",
            "    lan: serving\n        Listening:\n            dns://192.168.1.2:53\n",
            "        Upstream:\n            127.0.0.1:1 (0 failed)\n        Forward: corp.example.net:\n            127.0.0.1:2 (0 failed)\n",
            "        Key kea: 0 updates applied, 0 refused; it may update:\n            names\n",
            "    guest: not serving: none of its addresses is listened on\n        Listening:\n            dns://192.168.2.2:53\n",
            "        Block: answered nxdomain, TTL 60s\n            lists:\n                pro\n            never blocked:\n                ok.example.org\n",
            "Listeners:\n    lan:\n        dns://192.168.1.2:53\n        https://192.168.1.2:443\n    guest:\n        dns://192.168.2.2:53\n",
        ] {
            assert!(drawn.contains(said), "{said}\nin\n{drawn}");
        }
        let page = unlinked(&page(&report(&state)));
        assert!(
            page.contains("<span class=\"fails\"> 2, 1 serving</span>"),
            "{page}"
        );
        assert!(
            page.contains(
                "<span class=\"object\">lan</span>: <span class=\"works\">serving</span>"
            ),
            "{page}"
        );
        stop.cancel();
    }

    /// A certificate of that name, valid until that many days from now.
    fn certificate(of: &str, days: i64) -> Arc<crate::certs::Cert> {
        let folder = crate::certs::testing::folder(of);
        let mut params = rcgen::CertificateParams::new(vec![format!("{of}.example.com")]).unwrap();
        let ymd = |seconds: i64| {
            let told = date(seconds);
            let part = |range: std::ops::Range<usize>| told[range].parse::<u32>().unwrap();
            rcgen::date_time_ymd(
                i32::try_from(part(0..4)).unwrap(),
                u8::try_from(part(5..7)).unwrap(),
                u8::try_from(part(8..10)).unwrap(),
            )
        };
        let now = seconds_now();
        params.not_before = ymd(now - 100 * 86400);
        params.not_after = ymd(now + days * 86400);
        let key = rcgen::KeyPair::generate().unwrap();
        let made = params.self_signed(&key).unwrap();
        let files = config::Certificate {
            certificate: folder.join("fullchain.pem"),
            key: folder.join("key.pem"),
            acme: None,
        };
        std::fs::write(&files.certificate, made.pem()).unwrap();
        std::fs::write(&files.key, key.serialize_pem()).unwrap();
        crate::certs::Cert::new(of, &files).unwrap()
    }

    use std::sync::Arc;

    #[tokio::test]
    async fn a_certificate_tells_its_names_its_end_and_what_failed() {
        let mut state = State::empty();
        let fine = certificate("fine", 60);
        *fine.error.lock().unwrap() = Some("no key in key.pem".into());
        let soon = certificate("soon", 7);
        soon.getting.lock().unwrap().error = Some("the authority answered 429".into());
        let ended = certificate("ended", -3);
        let mut files = crate::certs::testing::write(
            &crate::certs::testing::folder("none"),
            "fullchain",
            &["none.example.com"],
        );
        std::fs::remove_file(&files.certificate).unwrap();
        files.acme = Some(
            serde_json::from_value(serde_json::json!({
                "names": ["none"],
                "zone": "public",
            }))
            .unwrap(),
        );
        let none = crate::certs::Cert::new("none", &files).unwrap();
        {
            let mut getting = none.getting.lock().unwrap();
            getting.error = Some("no answer from the authority".into());
            getting.next_attempt = Some(u64::try_from(seconds_now()).unwrap() + 3600);
        }
        state.certificates = vec![fine, soon, ended, none];
        let drawn = text(&report(&state));
        for said in [
            "Certificates:\n    fine: until ",
            "        its files changed, and don't read: the one before is shown meanwhile\n            no key in key.pem\n",
            "    soon: until ",
            "        its renewal failed, and is tried again: the one it has is shown meanwhile\n            the authority answered 429\n",
            "    ended: ended ",
            "; for:\n        ended.example.com\n",
            "    none: none yet: getting it failed, and is tried again in 1h0m; for:\n        no answer from the authority\n        none\n",
        ] {
            assert!(drawn.contains(said), "{said}\nin\n{drawn}");
        }
        let page = page(&report(&state));
        for drawn in [
            "<span class=\"object\">fine</span>: until",
            "<span class=\"object\">soon</span><span class=\"waits\">: until",
            "<span class=\"object\">ended</span><span class=\"fails\">: ended",
            "<span class=\"object\">none</span><span class=\"fails\">: none yet",
            "<span class=\"fails\">its files changed",
        ] {
            assert!(page.contains(drawn), "{drawn} in {page}");
        }
    }

    #[tokio::test]
    async fn the_device_tells_its_key_and_connection_the_process_its_version_and_a_list_never_got_is_red()
     {
        let (connected, home_assistant) = tokio::sync::watch::channel(false);
        let server = Arc::new(esphome::Server {
            device: esphome::Device {
                name: "ipv6ddns".into(),
                friendly_name: "ipv6ddns".into(),
                mac: "02:11:22:33:44:55".into(),
                version: "0.0.0".into(),
                devices: Vec::new(),
            },
            entities: tokio::sync::watch::channel(Arc::new(Vec::new())).1,
            wanted: Vec::new(),
            key: std::sync::RwLock::new(None),
            provisioning: true,
            told: tokio::sync::mpsc::channel(1).0,
            trusted: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut state = State::empty();
        state.device = Some(Arc::clone(&server));
        state.home_assistant = Some(home_assistant);
        state.blocklists.insert(
            "ads".into(),
            tokio::sync::watch::channel(crate::blocklists::Loaded::default()).1,
        );
        let head = || text(&report(&state));
        assert!(
            head().contains("Home Assistant: ipv6ddns (02:11:22:33:44:55): it waits for Home Assistant to give it its key: add it there\n"),
            "{}",
            head()
        );
        *server.key.write().unwrap() = Some([7; 32]);
        assert!(head().contains("(02:11:22:33:44:55): Home Assistant is not connected\n"));
        connected.send(true).unwrap();
        assert!(head().contains("(02:11:22:33:44:55): Home Assistant is connected\n"));
        let drawn = head();
        assert!(
            drawn.contains(&format!("ipv6ddns {}: up ", env!("CARGO_PKG_VERSION"))),
            "{drawn}"
        );
        #[cfg(target_os = "linux")]
        assert!(
            drawn.contains(" MiB of memory, ") && drawn.contains(" files open"),
            "{drawn}"
        );
        let page = unlinked(&page(&report(&state)));
        assert!(
            page.contains("<span class=\"object\">ads</span><span class=\"fails\">: 0 names"),
            "{page}"
        );
    }

    /// A host of that MAC, with those names and addresses, each said or seen a minute ago and
    /// staying an hour, by mDNS on eth0.
    fn host(mac: [u8; 6], names: &[&str], ips: &[&str], now: Instant) -> discovery::Host {
        let on = discovery::Interface::new("eth0");
        let (first, expires) = (
            now - Duration::from_secs(60),
            now + Duration::from_secs(3600),
        );
        discovery::Host {
            mac: discovery::Mac::new(mac),
            names: names
                .iter()
                .map(|name| {
                    let name = discovery::HostName::clean(name).unwrap();
                    let said = discovery::Said {
                        origin: discovery::NameOrigin::Protocol {
                            protocol: discovery::Protocol::Mdns,
                            on: Some(on.clone()),
                        },
                        first_seen: first,
                        last_seen: now,
                        expires,
                    };
                    let of = discovery::Name {
                        name: name.clone(),
                        said: vec![said],
                        first_seen: first,
                        expires,
                    };
                    (name, of)
                })
                .collect(),
            addresses: ips
                .iter()
                .map(|ip| {
                    let ip: std::net::IpAddr = ip.parse().unwrap();
                    let record = discovery::Record {
                        origin: discovery::Origin::Protocol {
                            protocol: discovery::Protocol::Ndp,
                            way: discovery::Way::Answered,
                            on: on.clone(),
                        },
                        first_seen: first,
                        last_seen: now,
                        expires: Some(expires),
                    };
                    let address = discovery::Address {
                        ip,
                        records: vec![record],
                        expires: Some(expires),
                        own: false,
                        temporary: false,
                        deprecated: false,
                        probes: 0,
                    };
                    (ip, address)
                })
                .collect(),
            services: Vec::new(),
        }
    }

    fn service(
        instance: &str,
        kind: &str,
        target: &str,
        port: u16,
        first: Instant,
        expires: Instant,
    ) -> discovery::Service {
        discovery::Service {
            service: discovery::Announced {
                kind: kind.into(),
                instance: instance.into(),
                port,
                target: target.into(),
                txt: Vec::new(),
            },
            on: vec![discovery::Interface::new("eth0")],
            first_seen: first,
            last_seen: first,
            expires,
        }
    }

    #[test]
    fn a_host_says_its_mac_then_who_made_its_card_and_not_its_name() {
        let now = Instant::now();
        for (mac, names, drawn) in [
            (
                [0x00, 0x03, 0x93, 1, 2, 3],
                &["mac-mini"][..],
                "00:03:93:01:02:03 Apple, Inc.",
            ),
            (
                [0x00, 0x03, 0x93, 1, 2, 3],
                &[][..],
                "00:03:93:01:02:03 Apple, Inc.",
            ),
            (
                [0x02, 0x03, 0x93, 1, 2, 3],
                &["phone"][..],
                "02:03:93:01:02:03 locally administered",
            ),
            (
                [0xda, 0xa1, 0x19, 1, 2, 3],
                &[][..],
                "da:a1:19:01:02:03 locally administered",
            ),
            // A block no list has: the MAC alone.
            ([0xfc, 0x00, 0x00, 1, 2, 3], &[][..], "fc:00:00:01:02:03"),
        ] {
            let line = host_line(&host(mac, names, &[], now));
            assert_eq!(line.text, drawn);
            let paints: Vec<_> = line.pieces();
            let mac = mac.map(|b| format!("{b:02x}")).join(":");
            assert!(
                paints.contains(&(Paint::Role(Role::Mac), mac.as_str())),
                "{paints:?}"
            );
            assert!(names.iter().all(|name| !line.text.contains(name)));
        }
    }

    #[test]
    fn the_services_go_under_their_instance_and_a_child_shows_only_times_that_differ() {
        let now = Instant::now();
        let mut printer = host(
            [0x2c, 0xa5, 0x9c, 0x11, 0x22, 0x33],
            &["i91bf20210111aawrf01234567"],
            &["192.168.1.64", "fe80::2ea5:9cff:fe11:2233"],
            now,
        );
        let (first, expires) = (
            now - Duration::from_secs(60),
            now + Duration::from_secs(3600),
        );
        let camera = "HIKVISION I91BF - F01234567";
        let own = "i91bf20210111aawrf01234567.local";
        printer.services = vec![
            service(camera, "_cgi._tcp", own, 80, first, expires),
            service(camera, "_http._tcp", own, 80, first, expires),
            service(camera, "_psia._tcp", "other.local", 8080, first, now),
            service("Printer", "_ipp._tcp", own, 631, first, expires),
        ];
        // A source that differs from its name's times shows them.
        let name = printer.names.values_mut().next().unwrap();
        name.said.push(discovery::Said {
            origin: discovery::NameOrigin::Protocol {
                protocol: discovery::Protocol::Llmnr,
                on: None,
            },
            first_seen: now,
            last_seen: now,
            expires,
        });
        let drawn = text(&[host_report(
            &printer,
            &discovery::Snapshot::default(),
            now,
            None,
        )]);
        let lines: Vec<&str> = drawn.lines().map(str::trim_end).collect();
        let words = |at: usize| lines[at].split_whitespace().collect::<Vec<_>>();
        assert_eq!(
            lines[0], "2c:a5:9c:11:22:33 Hangzhou Hikvision Digital Technology Co.,Ltd.",
            "{drawn}"
        );
        assert_eq!(lines[1], "    names:");
        assert_eq!(words(2), ["i91bf20210111aawrf01234567", "1m0s", "1h0m"]);
        // The source that agrees with its name says no times; the one that doesn't, does.
        assert_eq!(words(3), ["mdns", "on", "eth0"], "{drawn}");
        assert_eq!(words(4), ["llmnr", "0s", "1h0m"], "{drawn}");
        assert_eq!(lines[5], "    services:");
        assert_eq!(lines[6], format!("        {camera}"));
        // The types in a column, the host's own target as its port alone.
        assert!(
            lines[7].starts_with("            _cgi._tcp  :80         "),
            "{drawn}"
        );
        assert_eq!(words(7), ["_cgi._tcp", ":80", "1m0s", "1h0m"]);
        assert_eq!(lines[8], "            _http._tcp :80", "{drawn}");
        assert_eq!(words(9), ["_psia._tcp", "other.local:8080", "1m0s", "0s"]);
        assert_eq!(words(10), ["Printer"]);
        assert_eq!(words(11), ["_ipp._tcp", ":631", "1m0s", "1h0m"]);
        // Every time ends in the same column, whatever the instance.
        for at in [7, 9, 11] {
            assert_eq!(lines[at].len(), lines[2].len(), "{drawn}");
        }
        assert_eq!(lines[12], "    addresses:");
        assert_eq!(words(13)[..3], ["192.168.1.64", "1m0s", "1h0m"]);
        assert_eq!(words(14), ["ndp:answered", "on", "eth0"], "{drawn}");
        assert_eq!(
            words(15)[..4],
            ["fe80::2ea5:9cff:fe11:2233", "1m0s", "1h0m", "link_local"]
        );
        // The page puts the link-local address, with what is under it, in what its toggle
        // hides, and has the toggle.
        let page = page(&[host_report(
            &printer,
            &discovery::Snapshot::default(),
            now,
            None,
        )]);
        let hidden = page.split("<f-x class=\"link-local\">").nth(1).unwrap();
        let hidden = hidden.split("</f-x>").next().unwrap();
        assert!(hidden.contains("fe80::2ea5:9cff:fe11:2233"), "{page}");
        assert!(!hidden.contains("192.168.1.64"), "{page}");
        assert_eq!(page.matches("<f-x").count(), 1, "{page}");
        assert!(page.contains("<input type=\"checkbox\" id=\"hide-link-local\">"));
        assert!(page.contains("body:has(#hide-link-local:checked) .link-local { display: none; }"));
        assert!(page.contains("localStorage"));
    }

    #[test]
    fn the_hosts_go_named_from_a_to_z_then_unnamed_by_their_first_address() {
        let now = Instant::now();
        let hosts = [
            host([0, 0, 0, 0, 0, 1], &[], &["fd00::1"], now),
            host([0, 0, 0, 0, 0, 2], &["nas10"], &["192.168.1.9"], now),
            host([0, 0, 0, 0, 0, 3], &[], &["192.168.1.10", "fd00::2"], now),
            host([0, 0, 0, 0, 0, 4], &["Apple-TV"], &[], now),
            host([0, 0, 0, 0, 0, 5], &["nas2"], &[], now),
            host([0, 0, 0, 0, 0, 6], &[], &["192.168.1.9"], now),
            host([0, 0, 0, 0, 0, 7], &["zebra"], &[], now),
            host([0, 0, 0, 0, 0, 8], &["bravo"], &[], now),
        ];
        let mut order: Vec<&discovery::Host> = hosts.iter().collect();
        order.sort_by(|a, b| host_order(a, b));
        assert_eq!(
            order.iter().map(|h| h.mac.to_string()).collect::<Vec<_>>(),
            [4, 8, 5, 2, 7, 6, 3, 1].map(|n| format!("00:00:00:00:00:{n:02x}")),
        );
        assert!(natural("host2", "host10").is_lt());
        assert!(natural("Alpha", "beta").is_lt());
        assert!(natural("a01", "a1").is_ne());
    }

    #[tokio::test]
    async fn the_discovery_lists_each_host_with_its_names_and_addresses_and_who_told() {
        let stop = tokio_util::sync::CancellationToken::new();
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let mac = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let eth0 = discovery::Interface::new("eth0");
        for ip in ["fd00::55", "192.168.1.55"] {
            reports
                .tell(discovery::Event::Seen(discovery::Sighting::now(
                    mac,
                    ip.parse().unwrap(),
                    discovery::Origin::Protocol {
                        protocol: discovery::Protocol::Ndp,
                        way: discovery::Way::Answered,
                        on: eth0.clone(),
                    },
                )))
                .await;
        }
        reports
            .tell(discovery::Event::Service(discovery::Offer {
                on: eth0.clone(),
                from: "fd00::55".parse().unwrap(),
                service: discovery::Announced {
                    kind: "_ssh._tcp".into(),
                    instance: "Laptop".into(),
                    port: 22,
                    target: "laptop.local".into(),
                    txt: vec![("v".into(), Some("1".into()))],
                },
                lifetime: None,
            }))
            .await;
        reports
            .tell(discovery::Event::Name(discovery::Claim {
                name: "laptop".into(),
                origin: discovery::NameOrigin::Protocol {
                    protocol: discovery::Protocol::Mdns,
                    on: Some(eth0),
                },
                whose: discovery::Whose::Mac(mac),
                lifetime: Some(Duration::from_secs(120)),
            }))
            .await;
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let now = hosts.now();
                if now.hosts.get(&mac).is_some_and(|host| {
                    !host.names.is_empty() && host.addresses.len() == 2 && !host.services.is_empty()
                }) {
                    return;
                }
                hosts.next().await;
            }
        })
        .await
        .expect("the host is not seen");
        let mut state = State::empty();
        state.hosts = hosts;
        let drawn = text(&[discovery(&state, Instant::now())]);
        let lines: Vec<&str> = drawn.lines().collect();
        let words = |at: usize| lines[at].split_whitespace().collect::<Vec<_>>();
        assert_eq!(
            lines[..3],
            [
                "Discovery: 1 hosts, 1 named, 2 addresses",
                "    00:11:22:33:44:55 CIMSYS Inc",
                "        names:",
            ],
            "{drawn}"
        );
        assert_eq!(words(3), ["laptop", "0s", "1m59s"]);
        assert_eq!(words(4), ["mdns", "on", "eth0"]);
        assert_eq!(lines[5], "        services:", "{drawn}");
        assert_eq!(words(6), ["Laptop"]);
        assert_eq!(words(7), ["_ssh._tcp", ":22", "0s", "59m59s"]);
        assert_eq!(lines[8], "        addresses:");
        let json = crate::web::status(&state);
        assert_eq!(json["hosts"][0]["maker"], "CIMSYS Inc");
        assert_eq!(json["hosts"][0]["locally_administered"], false);
        assert_eq!(
            json["hosts"][0]["services"],
            serde_json::json!([{
                "type": "_ssh._tcp",
                "instance": "Laptop",
                "port": 22,
                "host": "laptop.local",
                "txt": {"v": "1"},
                "on": ["eth0"],
                "first_seen_seconds_ago": 0,
                "expires_in_seconds": 3599,
            }])
        );
        // Each address with its kinds after its times, as a filter's `type` names them.
        for (at, ip, kinds) in [
            (9, "192.168.1.55", &["private"][..]),
            (11, "fd00::55", &["ula", "random"][..]),
        ] {
            assert_eq!(words(at)[..3], [ip, "0s", "59m59s"]);
            let n = words(at).len();
            assert_eq!(words(at)[3..n - 2], *kinds, "{drawn}");
            // And how it was found, in a few words.
            assert_eq!(words(at)[n - 2..], ["via", "ndp"], "{drawn}");
            assert_eq!(words(at + 1), ["ndp:answered", "on", "eth0"]);
        }
        // In columns: each time ends where the one above it does.
        assert_eq!(lines[7].len(), lines[3].len(), "{drawn}");
        for at in [9, 11] {
            assert_eq!(
                lines[at].find("59m59s"),
                lines[3].find("1m59s").map(|end| end - 1),
                "{drawn}"
            );
        }
        assert_eq!(
            json["hosts"][0]["addresses"]
                .as_array()
                .unwrap()
                .iter()
                .map(|a| (
                    a["address"].clone(),
                    a["types"].clone(),
                    a["found_by"].clone(),
                    a["checking"].clone()
                ))
                .collect::<Vec<_>>(),
            [
                (
                    serde_json::json!("192.168.1.55"),
                    serde_json::json!(["private"]),
                    serde_json::json!(["ndp"]),
                    serde_json::Value::Null,
                ),
                (
                    serde_json::json!("fd00::55"),
                    serde_json::json!(["ula", "random"]),
                    serde_json::json!(["ndp"]),
                    serde_json::Value::Null,
                ),
            ]
        );
        stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn a_router_without_a_name_is_called_by_the_plugin_that_reads_it() {
        let stop = tokio_util::sync::CancellationToken::new();
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let router = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 1]);
        let network = |text: &str| discovery::Network::new(text.parse().unwrap(), 64).unwrap();
        let said = |of: &str| discovery::Advertised {
            network: network(of),
            on_link: true,
            autonomous: true,
            valid: Some(Duration::from_secs(86400)),
            preferred: Some(Duration::from_secs(600)),
        };
        reports
            .tell(discovery::Event::Advertised(discovery::Advertisement {
                on: discovery::Interface::new("eth0"),
                from: "fe80::1".parse().unwrap(),
                mac: Some(router),
                router: false,
                managed: false,
                prefixes: vec![said("2001:db8:1::"), said("2001:db8:2::")],
            }))
            .await;
        reports
            .tell(discovery::Event::Networks {
                by: discovery::Reporter::plugin("router-9", "linux"),
                networks: vec![discovery::Listed {
                    network: network("2001:db8:1::"),
                    interface: "lan0".into(),
                    mac: Some(router),
                    advertised: None,
                }],
            })
            .await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while hosts.now().prefixes.len() < 2
                || hosts
                    .now()
                    .prefixes
                    .values()
                    .map(|p| p.told.len())
                    .sum::<usize>()
                    < 3
            {
                hosts.next().await;
            }
        })
        .await
        .expect("the networks are not told");
        let mut state = State::empty();
        state.hosts = hosts;
        let drawn = text(&[networks(&state, Instant::now()).unwrap()]);
        let squeezed: Vec<String> = drawn
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(squeezed[1], "2001:db8:1::/64 of router-9", "{drawn}");
        // The plugin read nothing of the second network: its router is known by its MAC.
        assert_eq!(squeezed[4], "2001:db8:2::/64 of router-9", "{drawn}");
        assert_eq!(
            squeezed[5], "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac valid 1d0h",
            "{drawn}"
        );
        // The router takes the second back: it is kept, and said to be on its way out.
        reports
            .tell(discovery::Event::Advertised(discovery::Advertisement {
                on: discovery::Interface::new("eth0"),
                from: "fe80::1".parse().unwrap(),
                mac: Some(router),
                router: false,
                managed: false,
                prefixes: vec![discovery::Advertised {
                    valid: Some(Duration::ZERO),
                    ..said("2001:db8:2::")
                }],
            }))
            .await;
        let taken_back = |snapshot: &discovery::Snapshot| {
            snapshot.prefixes[&network("2001:db8:2::")]
                .told
                .iter()
                .any(|told| {
                    matches!(&told.by, discovery::Teller::Advertised { valid: Some(until), .. } if *until <= Instant::now())
                })
        };
        tokio::time::timeout(Duration::from_secs(5), async {
            while !taken_back(&state.hosts.now()) {
                state.hosts.next().await;
            }
        })
        .await
        .expect("the network is not taken back");
        let drawn = text(&[networks(&state, Instant::now()).unwrap()]);
        assert!(
            drawn.lines().any(|line| {
                line.split_whitespace().collect::<Vec<_>>().join(" ")
                    == "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac withdrawn ! no longer preferred"
            }),
            "{drawn}"
        );
        stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn a_network_says_its_routers_and_an_address_the_network_it_is_in() {
        let stop = tokio_util::sync::CancellationToken::new();
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let router = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 1]);
        let eth0 = discovery::Interface::new("eth0");
        let network = |text: &str| discovery::Network::new(text.parse().unwrap(), 64).unwrap();
        let said = |of: &str, preferred| discovery::Advertised {
            network: network(of),
            on_link: true,
            autonomous: true,
            valid: Some(Duration::from_secs(86400)),
            preferred: Some(Duration::from_secs(preferred)),
        };
        reports
            .tell(discovery::Event::Advertised(discovery::Advertisement {
                on: eth0.clone(),
                from: "fe80::1".parse().unwrap(),
                mac: Some(router),
                router: true,
                managed: false,
                prefixes: vec![said("2001:db8:1::", 600), said("2001:db8:2::", 0)],
            }))
            .await;
        reports
            .tell(discovery::Event::Name(discovery::Claim {
                name: "router-9".into(),
                origin: discovery::NameOrigin::Protocol {
                    protocol: discovery::Protocol::Mdns,
                    on: Some(eth0.clone()),
                },
                whose: discovery::Whose::Mac(router),
                lifetime: None,
            }))
            .await;
        reports
            .tell(discovery::Event::Networks {
                by: discovery::Reporter::plugin("other", "mikrotik"),
                networks: vec![discovery::Listed {
                    network: network("2001:db8:3::"),
                    interface: "guest".into(),
                    mac: None,
                    advertised: Some(true),
                }],
            })
            .await;
        for (ip, prefix_len) in [("2001:db8:1::5", 64), ("fd00:5::5", 64)] {
            reports
                .tell(discovery::Event::Own {
                    mac: discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 5]),
                    ip: ip.parse().unwrap(),
                    on: eth0.clone(),
                    temporary: false,
                    prefix_len,
                })
                .await;
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            while hosts.now().prefixes.len() < 4 || hosts.now().hosts.len() < 2 {
                hosts.next().await;
            }
        })
        .await
        .expect("the networks are not told");
        let mut state = State::empty();
        state.hosts = hosts;
        let now = Instant::now();
        let drawn = text(&[networks(&state, now).unwrap()]);
        let squeezed: Vec<String> = drawn
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(
            squeezed,
            [
                "Networks: 4",
                "2001:db8:1::/64 of router-9",
                "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac default router valid 1d0h",
                "own on eth0 0s this machine's",
                "2001:db8:2::/64 of router-9",
                "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac default router valid 1d0h ! no longer preferred",
                "2001:db8:3::/64 of other",
                "reported by other on its guest 0s 1h0m advertised",
                "fd00:5::/64 of this machine",
                "own on eth0 0s this machine's",
            ],
            "{drawn}"
        );
        let drawn = text(&[discovery(&state, now)]);
        assert!(
            drawn.contains("            in 2001:db8:1::/64 of router-9\n"),
            "{drawn}"
        );
        assert!(
            drawn.contains("            in fd00:5::/64 of this machine\n"),
            "{drawn}"
        );
        assert!(!drawn.contains("in fe80"), "{drawn}");
        let json = crate::web::status(&state);
        assert_eq!(json["networks"][0]["network"], "2001:db8:1::/64");
        assert_eq!(
            json["networks"][0]["told"][0],
            serde_json::json!({
                "how": "advertised",
                "on": "eth0",
                "from": "fe80::1",
                "on_link": true,
                "autonomous": true,
                "managed": false,
                "default_router": true,
                "preferred_in_seconds": 600,
                "valid_in_seconds": 86400,
                "mac": "00:11:22:33:44:01",
                "names": ["router-9"],
                "first_seen_seconds_ago": 0,
                "expires_in_seconds": 7200,
            })
        );
        assert_eq!(json["networks"][2]["told"][0]["how"], "reported");
        assert_eq!(json["networks"][3]["told"][0]["how"], "own");
        let own = json["hosts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|host| host["mac"] == "00:11:22:33:44:05")
            .unwrap();
        assert_eq!(own["addresses"][0]["network"], "2001:db8:1::/64");
        stop.cancel();
    }

    fn address(probes: usize, expires_in: Option<u64>, now: Instant) -> discovery::Address {
        let on = discovery::Interface::new("eth0");
        let record = |origin| discovery::Record {
            origin,
            first_seen: now,
            last_seen: now,
            expires: expires_in.map(|s| now + Duration::from_secs(s)),
        };
        discovery::Address {
            ip: "2001:db8::1".parse().unwrap(),
            records: vec![
                record(discovery::Origin::Protocol {
                    protocol: discovery::Protocol::Ndp,
                    way: discovery::Way::Answered,
                    on: on.clone(),
                }),
                record(discovery::Origin::Protocol {
                    protocol: discovery::Protocol::Mdns,
                    way: discovery::Way::Announced,
                    on,
                }),
            ],
            expires: expires_in.map(|s| now + Duration::from_secs(s)),
            own: false,
            temporary: false,
            deprecated: false,
            probes,
        }
    }

    #[test]
    fn an_address_being_asked_for_or_about_to_expire_is_marked_in_the_mood_of_what_waits() {
        let now = Instant::now();
        let ip = "2001:db8::1";
        let draw = |a: &discovery::Address| {
            found_and_checking(
                Line::empty().part(Role::Address, ip),
                "  0s".to_string(),
                a,
                now,
            )
        };
        let asked = draw(&address(2, Some(600), now));
        assert_eq!(
            asked.text,
            "2001:db8::1  0s  via ndp, mdns  ! checking now, 2 of 3 asked"
        );
        assert_eq!(asked.mood, Mood::Waits);
        // The mark is in the mood's color; what is before it is a detail.
        assert_eq!(
            asked.pieces(),
            [
                (Paint::Role(Role::Address), ip),
                (Paint::Role(Role::Quiet), "  0s  via ndp, mdns"),
                (Paint::Mood(Mood::Waits), "  ! checking now, 2 of 3 asked"),
            ]
        );
        let soon = draw(&address(0, Some(30), now));
        assert_eq!(
            soon.text,
            "2001:db8::1  0s  via ndp, mdns  ! expires in 30s"
        );
        assert_eq!(soon.mood, Mood::Waits);
        for calm in [address(0, Some(600), now), address(0, None, now)] {
            let line = draw(&calm);
            assert_eq!(line.text, "2001:db8::1  0s  via ndp, mdns");
            assert_eq!(line.mood, Mood::Plain);
        }
    }
}
