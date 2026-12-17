//! What the tasks take, for the report, `--live` and `/status.json`: for each address, the names it
//! went to, and for each task, the hosts each filter took and why it left the others. It uses the
//! same code that makes the records, [`crate::desired`], so the two can't disagree.

use discovery::{Host, Mac, Snapshot};
use serde_json::{Value, json};

use crate::app::State;
use crate::desired::{self, Taken, Trace};
use crate::report::{Line, Role};

/// How many hosts a list shows before it says how many more there are.
const LISTED: usize = 6;

/// Which names each address goes to now; none when the state has no configuration.
pub fn trace(state: &State, snapshot: &Snapshot) -> Option<Trace> {
    let config = state.config.as_ref()?;
    let given = desired::given_of(&state.sources);
    Some(desired::traced(config, snapshot, &given).1)
}

/// What an address went to: `task nas:`, with each name on its own line under it, each task and
/// name in its color. A name in two zones is shown once.
fn taken_lines(taken: &[&Taken]) -> Vec<Line> {
    // In the trace's order, grouped by task: each task once.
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
    by_task
        .into_iter()
        .map(|(task, names)| {
            Line::quiet("task ")
                .part(Role::Task, task)
                .part(Role::Quiet, ":")
                .each_of(Role::Host, names)
        })
        .collect()
}

/// An address's line, followed by what it went to, or that no task took it.
pub fn with_taken(mut line: Line, taken: &[&Taken]) -> Line {
    let mut said = taken_lines(taken);
    if said.is_empty() {
        said.push(Line::quiet("taken by no task"));
    }
    line.under.splice(0..0, said);
    line
}

/// How a host is shown in a list: by its first name, or else by its MAC, each styled as what it is.
pub(crate) fn label(snapshot: &Snapshot, mac: Mac) -> (Role, String) {
    snapshot
        .hosts
        .get(&mac)
        .and_then(|host: &std::sync::Arc<Host>| host.names.keys().next())
        .map_or_else(
            || (Role::Mac, mac.to_string()),
            |name| (Role::Host, name.to_string()),
        )
}

/// Those hosts as a list shows them, in the order of the discovery section, so a host has the same
/// place in both: named hosts first, by name, then the others, by address.
fn labels(snapshot: &Snapshot, macs: impl IntoIterator<Item = Mac>) -> Vec<(Role, String)> {
    use std::cmp::Ordering::{Greater, Less};
    let mut macs: Vec<Mac> = macs.into_iter().collect();
    macs.sort_by(
        |a, b| match (snapshot.hosts.get(a), snapshot.hosts.get(b)) {
            (Some(x), Some(y)) => crate::report::host_order(x, y),
            (Some(_), None) => Less,
            (None, Some(_)) => Greater,
            (None, None) => a.cmp(b),
        },
    );
    macs.into_iter().map(|mac| label(snapshot, mac)).collect()
}

/// Some of the hosts, by name, each on its own line, and how many more there are.
fn listed(line: Line, labels: &[(Role, String)]) -> Line {
    let mut items: Vec<Line> = labels
        .iter()
        .take(LISTED)
        .map(|(role, label)| Line::empty().part(*role, label))
        .collect();
    if labels.len() > LISTED {
        items.push(Line::quiet(format!("and {} more", labels.len() - LISTED)));
    }
    line.each(items)
}

fn hosts(n: usize) -> String {
    if n == 1 {
        "1 host".to_string()
    } else {
        format!("{n} hosts")
    }
}

/// The report's tasks section: for each task, how many hosts each filter took, and the hosts it
/// took nothing from, grouped by the reason of the filter that came closest.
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
                    let labels = labels(snapshot, macs.iter().copied());
                    let head = Line::new(format!("filter {}: took {}", i + 1, hosts(macs.len())));
                    if labels.is_empty() {
                        head
                    } else {
                        listed(head.text(":"), &labels)
                    }
                })
                .collect();
            // The hosts left, by the closest filter and its reason, largest group first.
            let mut reasons: Vec<(String, Vec<Mac>)> = Vec::new();
            for (mac, near) in &sorted.left {
                let why = near.as_ref().map_or_else(
                    || "it has no address".to_string(),
                    |(i, why)| format!("filter {}: {why}", i + 1),
                );
                match reasons.iter_mut().find(|(said, _)| *said == why) {
                    Some((_, of)) => of.push(*mac),
                    None => reasons.push((why, vec![*mac])),
                }
            }
            reasons.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then_with(|| a.0.cmp(&b.0)));
            if !reasons.is_empty() {
                let left = reasons
                    .into_iter()
                    .map(|(why, of)| {
                        // The hosts in their colors, within the detail.
                        let head = Line::quiet(format!("{why} ({}):", hosts(of.len())));
                        listed(head, &labels(snapshot, of))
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

/// The tasks, for `/status.json`: for each, the hosts each filter took, by MAC, and those it took
/// nothing from, each with the closest filter (counted from 1) and its reason.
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

    /// A state for that configuration, with a NAS that has two addresses, and another host.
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
        // An address's line, and the line under it.
        let line = |starting: &str| {
            let lines: Vec<&str> = drawn.lines().collect();
            let at = lines
                .iter()
                .position(|line| line.trim_start().starts_with(starting))
                .unwrap_or_else(|| panic!("no {starting}: {drawn}"));
            (lines[at].to_string(), lines[at + 1].trim().to_string())
        };
        let (global, names) = line("2001:db8::55");
        assert!(global.ends_with("  global  random  via ndp"), "{drawn}");
        assert_eq!(names, "task nas:", "{drawn}");
        assert!(
            drawn.contains("task nas:\n                    nas.lan\n"),
            "{drawn}"
        );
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
        filter 1: took 1 host:
            00:11:22:33:44:55
        left 1 host:
            filter 1: its MAC is none of mac (1 host):
                00:11:22:33:44:66"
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
    fn a_tasks_hosts_are_listed_as_the_discovery_lists_them_those_with_a_name_first() {
        use discovery::{
            Claim, Event, Interface, NameOrigin, Origin, Protocol, Sighting, Table, Way, Whose,
        };
        let mac = |last: u8| Mac::new([0, 0x11, 0x22, 0x33, 0x44, last]);
        let mut table = Table::new(discovery::Config::default());
        let now = tokio::time::Instant::now();
        let on = Interface::new("eth0");
        let seen = [
            (0x01, "fd00::1"),
            (0x02, "192.168.1.2"),
            (0x03, "fd00::3"),
            (0x04, "fd00::4"),
            (0x05, "fd00::5"),
        ];
        for (last, ip) in seen {
            let origin = Origin::Protocol {
                protocol: Protocol::Ndp,
                way: Way::Answered,
                on: on.clone(),
            };
            let sighting = Sighting::now(mac(last), ip.parse().unwrap(), origin);
            table.apply(Event::Seen(sighting), now);
        }
        for (last, name) in [(0x03, "zeta"), (0x04, "alpha10"), (0x05, "alpha2")] {
            let origin = NameOrigin::Protocol {
                protocol: Protocol::Mdns,
                on: Some(on.clone()),
                reverse: false,
            };
            let claim = Claim {
                name: name.to_string(),
                origin,
                whose: Whose::Mac(mac(last)),
                lifetime: None,
            };
            table.apply(Event::Name(claim), now);
        }
        let snapshot = table.snapshot();
        let told: Vec<String> = labels(&snapshot, (1..=5).map(mac))
            .into_iter()
            .map(|(_, label)| label)
            .collect();
        assert_eq!(
            told,
            [
                "alpha2",
                "alpha10",
                "zeta",
                "00:11:22:33:44:02",
                "00:11:22:33:44:01"
            ],
            "by name, then by address, IPv4 first"
        );
    }

    #[test]
    fn the_names_go_under_the_address_by_task_each_on_its_own_line() {
        let taken = |task: &str, name: &str| Taken {
            task: task.into(),
            zone: "lan".into(),
            name: name.into(),
        };
        let line = Line::new("2001:db8::55   1m   59m   ").with(vec![Line::new("ndp")]);
        let (a, b, c) = (
            taken("everyone", "nas.lan"),
            taken("everyone", "x.lan"),
            taken("nas", "nas.lan"),
        );
        assert_eq!(
            text(&[with_taken(line.clone(), &[&a, &a, &b, &c])]).trim_end(),
            "\
2001:db8::55   1m   59m
    task everyone:
        nas.lan
        x.lan
    task nas:
        nas.lan
    ndp"
        );
        assert_eq!(with_taken(line, &[]).under[0].text, "taken by no task");
    }
}
