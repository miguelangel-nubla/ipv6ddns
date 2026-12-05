//! What the tasks take, for the report, `--live` and `/status.json`: of each address, the names
//! it went to, and of each task, the hosts each filter took and why it left the others. Of the
//! same code that makes the records, [`crate::desired`], so the two can't differ.

use discovery::{Host, Mac, Snapshot};
use serde_json::{Value, json};

use crate::app::State;
use crate::desired::{self, Taken, Trace};
use crate::report::{Line, Role};

/// Past this many characters, an address's line has the names it went to on a line of their own
/// under it: with the 12 of its indent, the line fits a screen of 100 columns, as `--live` cuts
/// a line at the screen's width and the names, last on it, would be what it cut.
pub const WIDE: usize = 88;

/// How many hosts a line lists before it says how many more.
const LISTED: usize = 6;

/// Which names each address went to now: none, of a state with no configuration.
pub fn trace(state: &State, snapshot: &Snapshot) -> Option<Trace> {
    let config = state.config.as_ref()?;
    let given = desired::given_of(&state.sources);
    Some(desired::traced(config, snapshot, &given).1)
}

/// What an address went to, in a few words, as a detail with each task and name in its color:
/// `→ nas: nas.lan, *.nas.lan; also: nas.lan`, by task, or `taken by no task`. A name two zones
/// have is said once.
pub fn taken_line(taken: &[&Taken]) -> Line {
    if taken.is_empty() {
        return Line::quiet("taken by no task");
    }
    // In the trace's order, by task first: each task once.
    let mut by_task: Vec<(&str, Vec<&str>)> = Vec::new();
    for one in taken {
        match by_task.last_mut() {
            Some((task, names)) if *task == one.task => {
                if !names.contains(&one.name.as_str()) {
                    names.push(&one.name);
                }
            }
            _ => by_task.push((&one.task, vec![&one.name])),
        }
    }
    let mut line = Line::quiet("→ ");
    for (i, (task, names)) in by_task.iter().enumerate() {
        if i > 0 {
            line = line.part(Role::Quiet, "; ");
        }
        line = line.part(Role::Task, task).part(Role::Quiet, ": ");
        for (j, name) in names.iter().enumerate() {
            if j > 0 {
                line = line.part(Role::Quiet, ", ");
            }
            line = line.part(Role::Host, name);
        }
    }
    line
}

/// An address's line with what it went to: at its end, or, when that would be wider than
/// [`WIDE`], on a line of its own first under it.
pub fn with_taken(mut line: Line, taken: &[&Taken]) -> Line {
    let said = taken_line(taken);
    if line.text.trim_end().chars().count() + 2 + said.text.chars().count() <= WIDE {
        line.trimmed().text("  ").then(said)
    } else {
        line.under.insert(0, said);
        line
    }
}

/// How a host is called in a list: by its first name, or else by its MAC, each as what it is.
fn label(snapshot: &Snapshot, mac: Mac) -> (Role, String) {
    snapshot
        .hosts
        .get(&mac)
        .and_then(|host: &std::sync::Arc<Host>| host.names.keys().next())
        .map_or_else(
            || (Role::Mac, mac.to_string()),
            |name| (Role::Host, name.to_string()),
        )
}

/// Some of the hosts, by name, and how many more.
fn listed(mut line: Line, labels: &[(Role, String)]) -> Line {
    for (i, (role, label)) in labels.iter().take(LISTED).enumerate() {
        if i > 0 {
            line = line.text(", ");
        }
        line = line.part(*role, label);
    }
    if labels.len() > LISTED {
        line = line.text(format!(", and {} more", labels.len() - LISTED));
    }
    line
}

fn hosts(n: usize) -> String {
    if n == 1 {
        "1 host".to_string()
    } else {
        format!("{n} hosts")
    }
}

/// The report's section of the tasks: of each, how many hosts each filter took, and the hosts
/// it took nothing of, by the reason of the filter that came nearest.
pub fn tasks(state: &State, snapshot: &Snapshot) -> Option<Line> {
    let config = state.config.as_ref()?;
    if config.tasks.is_empty() {
        return None;
    }
    let given = desired::given_of(&state.sources);
    let under = config
        .tasks
        .iter()
        .map(|(name, task)| {
            if task.hosts.is_empty() {
                return Line::empty()
                    .part(Role::Task, name)
                    .text(": no filter, so no host: its sources' addresses alone");
            }
            let sorted = desired::sort(task, snapshot, &given);
            let taken = snapshot.hosts.len() - sorted.left.len();
            let mut lines: Vec<Line> = sorted
                .filters
                .iter()
                .enumerate()
                .map(|(i, macs)| {
                    let labels: Vec<(Role, String)> =
                        macs.iter().map(|mac| label(snapshot, *mac)).collect();
                    let head = Line::new(format!("filter {}: took {}", i + 1, hosts(macs.len())));
                    if labels.is_empty() {
                        head
                    } else {
                        listed(head.text(": "), &labels)
                    }
                })
                .collect();
            // The hosts left, by the filter and the reason that came nearest, the most first.
            let mut reasons: Vec<(String, Vec<(Role, String)>)> = Vec::new();
            for (mac, near) in &sorted.left {
                let why = near.as_ref().map_or_else(
                    || "it has no address".to_string(),
                    |(i, why)| format!("filter {}: {why}", i + 1),
                );
                let host = label(snapshot, *mac);
                match reasons.iter_mut().find(|(said, _)| *said == why) {
                    Some((_, of)) => of.push(host),
                    None => reasons.push((why, vec![host])),
                }
            }
            reasons.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
            if !reasons.is_empty() {
                let left = reasons
                    .iter()
                    .map(|(why, of)| {
                        // The hosts in their colors, among the detail.
                        listed(Line::quiet(format!("{why}: {}: ", hosts(of.len()))), of)
                    })
                    .collect();
                lines.push(Line::new(format!("left {}:", hosts(sorted.left.len()))).with(left));
            }
            Line::empty()
                .part(Role::Task, name)
                .text(format!(": took {taken} of {}", hosts(snapshot.hosts.len())))
                .with(lines)
        })
        .collect();
    Some(Line::section("Tasks").with(under))
}

/// An address's names, for `/status.json`: each `{"task", "zone", "name"}`.
pub fn taken_json(trace: Option<&Trace>, mac: Mac, ip: std::net::IpAddr) -> Value {
    json!(trace.map(|trace| trace.of(mac, ip)).unwrap_or_default())
}

/// The tasks, for `/status.json`: of each, the hosts each filter took, by MAC, and those it
/// took nothing of, each with the filter that came nearest, from 1, and its reason.
pub fn tasks_json(state: &State, snapshot: &Snapshot) -> Value {
    let Some(config) = state.config.as_ref() else {
        return json!({});
    };
    let given = desired::given_of(&state.sources);
    let tasks: serde_json::Map<String, Value> = config
        .tasks
        .iter()
        .map(|(name, task)| {
            let sorted = desired::sort(task, snapshot, &given);
            let filters: Vec<Value> = sorted
                .filters
                .iter()
                .map(|macs| json!({"hosts": macs.iter().map(ToString::to_string).collect::<Vec<_>>()}))
                .collect();
            let left: Vec<Value> = sorted
                .left
                .iter()
                .map(|(mac, near)| {
                    json!({
                        "mac": mac.to_string(),
                        "filter": near.as_ref().map(|(i, _)| i + 1),
                        "reason": near.as_ref().map_or_else(|| "it has no address".to_string(), |(_, why)| why.to_string()),
                    })
                })
                .collect();
            (name.clone(), json!({"filters": filters, "left": left}))
        })
        .collect();
    Value::Object(tasks)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::report::{report, text};

    const CONFIG: &str = r#"
zones:
  lan:
    provider: technitium
    url: http://192.168.1.2:5380
    token: t
    zone: lan
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    names:
      lan:
        - nas
"#;

    /// A state of that configuration, with a NAS of two addresses and another host.
    async fn state(stop: &tokio_util::sync::CancellationToken) -> State {
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let eth0 = discovery::Interface::new("eth0");
        let seen = [
            (0x55, "2001:db8::55"),
            (0x55, "fd00::55"),
            (0x66, "fd00::66"),
        ];
        for (last, ip) in seen {
            reports
                .tell(discovery::Event::Seen(discovery::Sighting::now(
                    Mac::new([0, 0x11, 0x22, 0x33, 0x44, last]),
                    ip.parse().unwrap(),
                    discovery::Origin::Protocol {
                        protocol: discovery::Protocol::Ndp,
                        way: discovery::Way::Answered,
                        on: eth0.clone(),
                    },
                )))
                .await;
        }
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let now = hosts.now();
                if now.hosts.values().map(|h| h.addresses.len()).sum::<usize>() == 3 {
                    return;
                }
                hosts.next().await;
            }
        })
        .await
        .expect("the hosts are not seen");
        let mut state = State::empty();
        state.hosts = hosts;
        state.config = Some(std::sync::Arc::new(
            config::load(CONFIG, &config::Sources::none()).unwrap(),
        ));
        state
    }

    #[tokio::test]
    async fn each_address_says_the_names_it_went_to_and_each_task_what_its_filters_took() {
        let stop = tokio_util::sync::CancellationToken::new();
        let state = state(&stop).await;
        let drawn = text(&report(&state));
        // An address's line, and the one under it.
        let line = |starting: &str| {
            let lines: Vec<&str> = drawn.lines().collect();
            let at = lines
                .iter()
                .position(|line| line.trim_start().starts_with(starting))
                .unwrap_or_else(|| panic!("no {starting}: {drawn}"));
            (lines[at].to_string(), lines[at + 1].trim().to_string())
        };
        // Too wide for a screen of 100 columns beside the address: on a line of their own, where
        // --live, which cuts a line at the screen's width, still shows them.
        let (global, names) = line("2001:db8::55");
        assert!(global.ends_with("  global  random  via ndp"), "{drawn}");
        assert_eq!(names, "→ nas: nas.lan", "{drawn}");
        let (ula, names) = line("fd00::55");
        assert!(ula.ends_with("random  via ndp"), "{drawn}");
        assert_eq!(names, "taken by no task", "{drawn}");
        let tasks = &drawn[drawn.find("\nTasks:\n").unwrap() + 1..];
        let tasks = &tasks[..tasks.find("\n\n").unwrap()];
        assert_eq!(
            tasks,
            "\
Tasks:
    nas: took 1 of 2 hosts
        filter 1: took 1 host: 00:11:22:33:44:55
        left 1 host:
            filter 1: its MAC is none of mac: 1 host: 00:11:22:33:44:66"
        );
        let json = crate::web::status(&state);
        let nas = &json["hosts"][0]["addresses"];
        assert_eq!(
            nas[0]["taken"],
            serde_json::json!([{"task": "nas", "zone": "lan", "name": "nas.lan"}])
        );
        assert_eq!(nas[1]["taken"], serde_json::json!([]));
        assert_eq!(
            json["tasks"],
            serde_json::json!({"nas": {
                "filters": [{"hosts": ["00:11:22:33:44:55"]}],
                "left": [{"mac": "00:11:22:33:44:66", "filter": 1, "reason": "its MAC is none of mac"}],
            }})
        );
        stop.cancel();
    }

    #[test]
    fn names_too_wide_for_the_address_s_line_go_on_one_of_their_own_under_it() {
        let taken = |name: &str| Taken {
            task: "everyone".into(),
            zone: "lan".into(),
            name: name.into(),
        };
        let line = Line::new(format!("{:<60}", "2001:db8::55   1m   59m"));
        let short = taken("nas.lan");
        let beside = with_taken(line.clone(), &[&short]);
        assert_eq!(beside.text, "2001:db8::55   1m   59m  → everyone: nas.lan");
        assert!(beside.under.is_empty());
        let long = taken(&format!("{}.lan", "a".repeat(100)));
        let under = with_taken(line.clone().with(vec![Line::new("ndp")]), &[&short, &long]);
        assert_eq!(under.text, line.text, "the address's line is as it was");
        assert_eq!(
            under.under[0].text,
            format!("→ everyone: nas.lan, {}.lan", "a".repeat(100))
        );
        assert_eq!(under.under[1].text, "ndp");
        assert_eq!(taken_line(&[]).text, "taken by no task");
    }
}
