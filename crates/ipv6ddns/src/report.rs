//! The report: everything the program knows, as one tree, which is drawn as text, as a page
//! and in the terminal. The three draw the same tree, so they can't differ.

use std::fmt::Write as _;
use std::time::Duration;

use tokio::time::Instant;

use crate::app::State;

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

/// A line of the report, with those under it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    pub text: String,
    pub mood: Mood,
    pub under: Vec<Line>,
}

impl Line {
    fn new(text: impl Into<String>) -> Self {
        Self {
            text: text.into(),
            mood: Mood::Plain,
            under: Vec::new(),
        }
    }

    fn mood(mut self, mood: Mood) -> Self {
        self.mood = mood;
        self
    }

    fn with(mut self, under: Vec<Line>) -> Self {
        self.under = under;
        self
    }
}

/// What an error is said as, where anyone who reaches the report reads it: a provider's own
/// words can have what is no one else's to see.
const HIDDEN: &str = "it failed: the log says why";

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
        let told = match (&status.zone, &status.error) {
            (Some(zone), _) => zone.to_string(),
            (None, Some(_)) => format!("its name is not known yet: {HIDDEN}"),
            (None, None) => "its name is not known yet".to_string(),
        };
        let mood = if status.zone.is_none() && status.error.is_some() {
            Mood::Fails
        } else {
            Mood::Plain
        };
        let mut names = Vec::new();
        for name in &status.names {
            all += 1;
            let when = match (name.updated, name.due) {
                (_, Some(due)) => format!(
                    "next update in {}",
                    lasting(due.saturating_duration_since(now))
                ),
                (Some(updated), None) => format!(
                    "last update {} ago",
                    lasting(now.saturating_duration_since(updated))
                ),
                (None, None) => "never written".to_string(),
            };
            let (text, mood) = if name.error.is_some() {
                failing += 1;
                (format!("{}: {HIDDEN} ({when})", name.name), Mood::Fails)
            } else if name.wanted.is_empty() {
                (format!("{}: no address ({when})", name.name), Mood::Waits)
            } else {
                with += 1;
                let mood = if name.due.is_some() {
                    Mood::Waits
                } else {
                    Mood::Works
                };
                (format!("{}: ({when})", name.name), mood)
            };
            let addresses = name
                .wanted
                .iter()
                .map(|ip| Line::new(ip.to_string()))
                .collect();
            names.push(Line::new(text).mood(mood).with(addresses));
        }
        under.push(
            Line::new(format!("{key}: {told}, at {provider}"))
                .mood(mood)
                .with(names),
        );
    }
    // The zones the resolvers answer have no update: what they have is what is answered.
    for (name, runtime) in &state.resolvers {
        for zone in runtime.zones(std::time::Instant::now()) {
            let mut names = Vec::new();
            for (host, addresses) in zone.1 {
                all += 1;
                let (mood, text) = if addresses.is_empty() {
                    (Mood::Waits, format!("{host}: no address"))
                } else {
                    (Mood::Works, format!("{host}:"))
                };
                with += usize::from(!addresses.is_empty());
                names.push(
                    Line::new(text).mood(mood).with(
                        addresses
                            .iter()
                            .map(|ip| Line::new(ip.to_string()))
                            .collect(),
                    ),
                );
            }
            under.push(
                Line::new(format!("{}, answered by the resolver {name}", zone.0)).with(names),
            );
        }
    }
    let mood = if failing > 0 {
        Mood::Fails
    } else {
        Mood::Plain
    };
    Line::new(format!(
        "DNS: {all} names, {with} with addresses, {} without; {failing} failing",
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
            Line::new(format!("{name}: serving")).mood(Mood::Works)
        } else {
            Line::new(format!(
                "{name}: not serving: none of its addresses is listened on"
            ))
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
            lines.push(Line::new(format!("Listening: {}", listening.join(", "))));
        }
        let of = |key: &str| status[key].as_array().cloned().unwrap_or_default();
        let zones: Vec<String> = of("zones")
            .iter()
            .map(|zone| {
                format!(
                    "{} ({} names, {} records, TTL {}s)",
                    zone["zone"].as_str().unwrap_or_default(),
                    zone["names"],
                    zone["records"],
                    zone["ttl"]
                )
            })
            .collect();
        if !zones.is_empty() {
            lines.push(Line::new(format!("Zones: {}", zones.join(", "))));
        }
        let servers = |list: &[serde_json::Value]| -> (String, bool) {
            let told: Vec<String> = list
                .iter()
                .map(|server| {
                    format!(
                        "{} ({} failed)",
                        server["server"].as_str().unwrap_or_default(),
                        server["failures"]
                    )
                })
                .collect();
            (
                told.join(", "),
                list.iter()
                    .any(|server| server["failures"].as_u64().unwrap_or(0) > 0),
            )
        };
        let (upstream, failed) = servers(&of("upstream"));
        lines.push(Line::new(format!("Upstream: {upstream}")).mood(if failed {
            Mood::Waits
        } else {
            Mood::Plain
        }));
        for forward in of("forward") {
            let (told, failed) = servers(
                forward["upstream"]
                    .as_array()
                    .map_or(&[][..], Vec::as_slice),
            );
            lines.push(
                Line::new(format!(
                    "Forward: {}: {told}",
                    forward["domain"].as_str().unwrap_or_default()
                ))
                .mood(if failed { Mood::Waits } else { Mood::Plain }),
            );
        }
        if let Some(block) = status["block"].as_object() {
            let list = |key: &str| {
                block[key]
                    .as_array()
                    .map(|all| {
                        all.iter()
                            .filter_map(|one| one.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default()
            };
            lines.push(Line::new(format!(
                "Block: the lists {}; never {}; answered {}, TTL {}s",
                list("lists"),
                if list("allow").is_empty() {
                    "nothing".to_string()
                } else {
                    list("allow")
                },
                block["answer"].as_str().unwrap_or_default(),
                block["ttl"]
            )));
        }
        let queries: Vec<String> = status["queries"]
            .as_object()
            .into_iter()
            .flatten()
            .map(|(kind, count)| format!("{kind} {count}"))
            .collect();
        lines.push(Line::new(format!("Queries: {}", queries.join(", "))));
        lines.push(Line::new(format!(
            "Cache: {} of {}",
            status["cache_entries"], status["cache_size"]
        )));
        if let Some(keys) = status["keys"].as_object() {
            for (key, of) in keys {
                let permissions: Vec<&str> = of["permissions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|one| one.as_str())
                    .collect();
                lines.push(Line::new(format!(
                    "Key {key}: {}; {} updates applied, {} refused",
                    permissions.join(", "),
                    of["applied"],
                    of["refused"]
                )));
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
        Line::new(format!(
            "Resolvers: {}, {serving} serving",
            state.resolvers.len()
        ))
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
            let getting = certificate.getting.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            let Some(shown) = certificate.shown() else {
                // One that ipv6ddns gets by itself, and has not got yet.
                let why = if getting.error.is_some() { format!(": getting it failed, and is tried again in {}: the log says why", lasting(Duration::from_secs(getting.next_attempt.unwrap_or(0).saturating_sub(u64::try_from(now).unwrap_or(0))))) } else { ": it is being got".to_string() };
                let mood = if getting.error.is_some() { Mood::Fails } else { Mood::Waits };
                return Line::new(format!("{}: for {}; none yet{why}", certificate.name, certificate.names().join(", "))).mood(mood);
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
            let ends = if left <= 0 { format!("ended {}", date(shown.not_after)) } else { format!("until {}", date(shown.not_after)) };
            let mut line = Line::new(format!("{}: for {}; {ends}", certificate.name, shown.names.join(", "))).mood(mood);
            if certificate.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner).is_some() {
                line.under.push(Line::new("its files changed, and don't read: the one before is shown meanwhile, and the log says why").mood(Mood::Fails));
            }
            if getting.error.is_some() {
                line.under.push(Line::new("its renewal failed, and is tried again: the one it has is shown meanwhile, and the log says why").mood(Mood::Waits));
            }
            line
        })
        .collect();
    Some(Line::new("Certificates:").with(under))
}

fn listeners(state: &State) -> Option<Line> {
    let sockets = state.listening();
    if sockets.is_empty() {
        return None;
    }
    let mut under: Vec<Line> = Vec::new();
    for socket in sockets {
        match under
            .iter_mut()
            .find(|line| line.text == format!("{}:", socket.listener))
        {
            Some(line) => line.under.push(Line::new(socket.told())),
            None => under.push(
                Line::new(format!("{}:", socket.listener)).with(vec![Line::new(socket.told())]),
            ),
        }
    }
    Some(Line::new("Listeners:").with(under))
}

fn sources(state: &State) -> Option<Line> {
    if state.sources.is_empty() {
        return None;
    }
    let under = state
        .sources
        .iter()
        .map(|(name, (kind, status))| {
            let status = status.borrow().clone();
            let addresses: Vec<String> = status.addresses.iter().map(ToString::to_string).collect();
            let prefix = status
                .prefix
                .map(|prefix| format!(", and the prefix {prefix}"))
                .unwrap_or_default();
            let (mood, told) = match (&status.error, addresses.is_empty()) {
                (Some(_), _) => (Mood::Fails, format!("{HIDDEN}; ")),
                (None, true) => (Mood::Waits, String::new()),
                (None, false) => (Mood::Works, String::new()),
            };
            let has = if addresses.is_empty() {
                "no address".to_string()
            } else {
                addresses.join(", ")
            };
            Line::new(format!(
                "{name} ({kind}): {told}{has}{prefix}; asked {}, failed {}",
                status.asked, status.failed
            ))
            .mood(mood)
        })
        .collect();
    Some(Line::new("Sources:").with(under))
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
            match status.error {
                Some(_) => Line::new(format!(
                    "{name} ({kind}): {HIDDEN}; read {} times",
                    status.readings
                ))
                .mood(Mood::Fails),
                None => Line::new(format!(
                    "{name} ({kind}): {} neighbors, {} leases; read {} times",
                    status.neighbors, status.leases, status.readings
                ))
                .mood(if status.readings == 0 {
                    Mood::Waits
                } else {
                    Mood::Works
                }),
            }
        })
        .collect();
    Some(Line::new("Plugins:").with(under))
}

fn blocklists(state: &State) -> Option<Line> {
    if state.blocklists.is_empty() {
        return None;
    }
    let now = u64::try_from(seconds_now()).unwrap_or(0);
    let under = state
        .blocklists
        .iter()
        .map(|(name, loaded)| {
            let loaded = loaded.borrow().clone();
            let ago = |at: Option<u64>| at.map_or("never".to_string(), |at| format!("{} ago", lasting(Duration::from_secs(now.saturating_sub(at)))));
            // One without names, which none of its downloads got yet, is in red.
            let mood = match (loaded.list.is_empty(), loaded.last_error.is_some()) {
                (true, _) => Mood::Fails,
                (false, true) => Mood::Waits,
                (false, false) => Mood::Works,
            };
            let failed = if loaded.last_error.is_some() { format!("; its last download failed: {HIDDEN}") } else { String::new() };
            let next = loaded.next_refresh.map_or(String::new(), |at| format!("; next in {}", lasting(Duration::from_secs(at.saturating_sub(now)))));
            Line::new(format!(
                "{name}: {} names, {} KiB, {} lines it could not read; last success {}{failed}{next}",
                loaded.list.len(),
                loaded.list.bytes() / 1024,
                loaded.list.unreadable,
                ago(loaded.last_success)
            ))
            .mood(mood)
        })
        .collect();
    Some(Line::new("Blocklists:").with(under))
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
    let seen = |first: Instant, expires: Option<Instant>| {
        let left = expires.map_or("this machine's".to_string(), |at| {
            lasting(at.saturating_duration_since(now))
        });
        format!(
            "{:>10} {:>10}",
            lasting(now.saturating_duration_since(first)),
            left
        )
    };
    let under = snapshot
        .hosts
        .values()
        .map(|host| {
            let mut lines = Vec::new();
            if !host.names.is_empty() {
                let names = host
                    .names
                    .values()
                    .map(|name| {
                        let said = name
                            .said
                            .iter()
                            .map(|said| {
                                Line::new(format!(
                                    "{:<44} {}",
                                    said.origin.to_string(),
                                    seen(said.first_seen, Some(said.expires))
                                ))
                            })
                            .collect();
                        Line::new(format!(
                            "{:<48} {}",
                            name.name.as_str(),
                            seen(name.first_seen, Some(name.expires))
                        ))
                        .with(said)
                    })
                    .collect();
                lines.push(Line::new("names:").with(names));
            }
            let of_host = host
                .addresses
                .values()
                .map(|address| {
                    let records = address
                        .records
                        .iter()
                        .map(|record| {
                            Line::new(format!(
                                "{:<44} {}",
                                record.origin.to_string(),
                                seen(record.first_seen, record.expires)
                            ))
                        })
                        .collect();
                    Line::new(format!(
                        "{:<48} {}",
                        address.ip.to_string(),
                        seen(address.first_seen(), address.expires)
                    ))
                    .with(records)
                })
                .collect();
            lines.push(Line::new("addresses:").with(of_host));
            Line::new(host.mac.to_string()).with(lines)
        })
        .collect();
    Line::new(format!(
        "Discovery: {} hosts, {named} named, {addresses} addresses",
        snapshot.hosts.len()
    ))
    .with(under)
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
                lines.push(Line::new(format!("sources: {}", task.sources.join(", "))));
            }
            for (zone, names) in &task.names {
                let names: Vec<&str> = names.iter().map(config::NameSpec::as_str).collect();
                lines.push(Line::new(format!("names in {zone}: {}", names.join(", "))));
            }
            Line::new(format!("{name}:")).with(lines)
        })
        .collect();
    under.push(Line::new("Tasks:").with(tasks));
    let mut zones: Vec<Line> = config
        .zones
        .iter()
        .map(|(name, zone)| {
            Line::new(format!(
                "{name}: at {}, written {} after a change, tried again {} after a failure",
                zone.settings.provider(),
                lasting(zone.debounce),
                lasting(zone.retry)
            ))
        })
        .collect();
    zones.extend(config.local_zones.iter().map(|(name, zone)| {
        Line::new(format!(
            "{name}: {}, answered by the resolvers {}; TTL {}, {} records written",
            zone.zone,
            zone.resolvers.join(", "),
            lasting(zone.ttl),
            zone.records.values().map(Vec::len).sum::<usize>()
        ))
    }));
    under.push(Line::new("Zones:").with(zones));
    Some(Line::new("Config:").with(under))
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
    let head = Line::new(format!(
        "Home Assistant: {} ({}): {told}",
        server.device.name, server.device.mac
    ))
    .mood(mood);
    Some(head)
}

/// The report of the state as it is now: its sections, each with what is under it.
pub fn report(state: &State) -> Vec<Line> {
    let now = Instant::now();
    let mut sections = vec![zones(state, now)];
    sections.extend(resolvers(state));
    sections.extend(certificates(state));
    sections.extend(listeners(state));
    sections.extend(sources(state));
    sections.extend(plugins(state));
    sections.extend(device(state));
    sections.extend(blocklists(state));
    sections.push(discovery(state, now));
    sections.extend(configuration(state));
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

/// The report as a page: the same lines, with red for what fails, amber for what waits or
/// has no address, and green for what works, in the browser's light or dark theme.
pub fn page(sections: &[Line]) -> String {
    fn draw(line: &Line, depth: usize, out: &mut String) {
        let class = match line.mood {
            Mood::Plain => "",
            Mood::Works => " class=\"works\"",
            Mood::Waits => " class=\"waits\"",
            Mood::Fails => " class=\"fails\"",
        };
        let _ = writeln!(
            out,
            "{}<span{class}>{}</span>",
            "    ".repeat(depth),
            escaped(line.text.trim_end())
        );
        for under in &line.under {
            draw(under, depth + 1, out);
        }
    }
    let mut body = String::new();
    for (i, section) in sections.iter().enumerate() {
        if i > 0 {
            body.push('\n');
        }
        draw(section, 0, &mut body);
    }
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"color-scheme\" content=\"light dark\">\n<title>ipv6ddns</title>\n<style>\n:root {{ --works: #1a7f37; --waits: #9a6700; --fails: #cf222e; }}\n@media (prefers-color-scheme: dark) {{ :root {{ --works: #3fb950; --waits: #d29922; --fails: #f85149; }} }}\nbody {{ margin: 1rem; }}\npre {{ font: 13px/1.45 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}\n.works {{ color: var(--works); }}\n.waits {{ color: var(--waits); }}\n.fails {{ color: var(--fails); font-weight: 600; }}\n</style>\n</head>\n<body>\n<pre>{body}</pre>\n</body>\n</html>\n"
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

    #[test]
    fn the_text_and_the_page_draw_the_same_lines() {
        let sections = vec![
            Line::new("DNS: 1 names").with(vec![Line::new("lan: lan.example.com").with(vec![
                Line::new("nas: <ok> & more").mood(Mood::Works),
                Line::new("gone: no address").mood(Mood::Waits),
            ])]),
            Line::new("Resolvers: 1, 0 serving").mood(Mood::Fails),
        ];
        assert_eq!(
            text(&sections),
            "DNS: 1 names\n    lan: lan.example.com\n        nas: <ok> & more\n        gone: no address\n\nResolvers: 1, 0 serving\n"
        );
        let page = page(&sections);
        assert!(page.contains("        <span class=\"works\">nas: &lt;ok&gt; &amp; more</span>\n        <span class=\"waits\">gone: no address</span>\n\n<span class=\"fails\">Resolvers: 1, 0 serving</span>"), "{page}");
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
}
