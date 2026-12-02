//! The records every name should have: a pure function of the hosts and the configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use config::{Config, Task};
use discovery::{Host, Mac, Snapshot};

/// What the sources give now, each by its name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Given {
    pub addresses: BTreeMap<String, BTreeSet<IpAddr>>,
    /// The IPv6 prefix of the LAN, of a push source whose router sent one.
    pub prefixes: BTreeMap<String, values::Prefix>,
}

/// What every zone should have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Desired {
    /// By the name the configuration calls each zone, and then by each name as the task spells
    /// it, in lower case. The zone's reconciler makes each a name in full, once it knows the
    /// zone: two spellings of one name are one there.
    pub zones: BTreeMap<String, BTreeMap<String, Wanted>>,
}

/// What a name should have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    pub addresses: BTreeSet<IpAddr>,
    /// Whether a task writes the name as it is. One a template makes is there only while a host
    /// has it, and gives way to one written.
    pub written: bool,
    /// Whether a template gave a host this name, written in a task, and the host was left out
    /// of it: for the log.
    pub shadowed: bool,
    /// The tasks that give it addresses.
    pub tasks: BTreeSet<String>,
}

/// The records every name should have, of these hosts and of what the sources give.
///
/// A source's addresses go to the names its tasks write as they are: a template's name is a
/// host's, and a source has none.
///
/// A name written in a task is always there, with no address when no host matches: so that one
/// that had addresses and lost them is told from one that never had any. A name a template
/// makes is there while a host has it.
///
/// A name written wins: any device can say it is called `nas`, so a template's name that a
/// task of the zone writes as it is gets nothing from the template. It has its own tasks'
/// addresses alone.
pub fn desired(config: &Config, hosts: &Snapshot, given: &Given) -> Desired {
    let mut desired = Desired::default();
    for name in config.zones.keys().chain(config.local_zones.keys()) {
        desired.zones.insert(name.clone(), BTreeMap::new());
    }
    // The names written as they are, by zone, in lower case.
    let mut written: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for task in config.tasks.values() {
        for (zone, specs) in &task.names {
            for spec in specs.iter().filter(|spec| !spec.is_template()) {
                written
                    .entry(zone.as_str())
                    .or_default()
                    .insert(spec.as_str().to_ascii_lowercase());
            }
        }
    }
    for (task_name, task) in &config.tasks {
        // The hosts the task takes addresses of, each with those addresses: by MAC's order.
        let taken: Vec<(&Host, BTreeSet<IpAddr>)> = hosts
            .hosts
            .values()
            .map(|host| (&**host, matched(task, host, given)))
            .filter(|(_, addresses)| !addresses.is_empty())
            .collect();
        for (zone, specs) in &task.names {
            let Some(names) = desired.zones.get_mut(zone) else {
                continue;
            };
            let written_here = written.get(zone.as_str());
            for spec in specs {
                let mut give = |name: String, addresses: &BTreeSet<IpAddr>, is_written: bool| {
                    let name = name.to_ascii_lowercase();
                    if !is_written && written_here.is_some_and(|names| names.contains(&name)) {
                        names.entry(name).or_default().shadowed = true;
                        return;
                    }
                    let wanted = names.entry(name).or_default();
                    wanted.addresses.extend(addresses);
                    wanted.written |= is_written;
                    wanted.tasks.insert(task_name.clone());
                };
                if !spec.is_template() {
                    let all: BTreeSet<IpAddr> = taken
                        .iter()
                        .flat_map(|(_, addresses)| addresses)
                        .chain(
                            task.sources
                                .iter()
                                .filter_map(|source| given.addresses.get(source))
                                .flatten(),
                        )
                        .copied()
                        .collect();
                    give(spec.as_str().to_string(), &all, true);
                } else if !spec.uses_hostname() {
                    for (host, addresses) in &taken {
                        give(spec.expand(None, 1, host.mac), addresses, false);
                    }
                } else {
                    // The hosts of each name, by MAC's order: a host's place among them is {n}.
                    let mut called: BTreeMap<&str, Vec<(Mac, &BTreeSet<IpAddr>)>> = BTreeMap::new();
                    for (host, addresses) in &taken {
                        for name in host.names.keys() {
                            called
                                .entry(name.as_str())
                                .or_default()
                                .push((host.mac, addresses));
                        }
                    }
                    for (hostname, of) in called {
                        for (i, (mac, addresses)) in of.into_iter().enumerate() {
                            give(spec.expand(Some(hostname), i + 1, mac), addresses, false);
                        }
                    }
                }
            }
        }
    }
    desired
}

/// The addresses of the host that any filter of the task matches.
fn matched(task: &Task, host: &Host, given: &Given) -> BTreeSet<IpAddr> {
    // A filter with prefix_source takes only the IPv6 addresses in the prefix that source's
    // router sent last: an IPv4 address passes, and every address until a prefix is sent.
    let in_the_prefix = |filter: &config::Filter, ip: IpAddr| {
        let sent = filter
            .address
            .prefix_source
            .as_ref()
            .and_then(|source| given.prefixes.get(source));
        ip.is_ipv4() || sent.is_none_or(|prefix| prefix.contains(ip))
    };
    host.addresses
        .values()
        .filter(|address| {
            task.hosts
                .iter()
                .any(|filter| filter.matches(host, address) && in_the_prefix(filter, address.ip))
        })
        .map(|address| address.ip)
        .collect()
}

#[cfg(test)]
mod tests {
    use config::Sources;
    use discovery::{
        Claim, Event, Interface, NameOrigin, Origin, Protocol, Sighting, Table, Way, Whose,
    };
    use tokio::time::Instant;

    use super::*;

    const CONFIG: &str = r#"
zones:
  lan:
    provider: technitium
    url: http://192.168.1.2:5380
    token: t
    zone: lan
  public:
    provider: cloudflare
    token: t
    zone: example.com
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type: [global]
      - mac: 00:11:22:33:44:66
    names:
      lan: [NAS, "*.nas"]
      public: [nas.example.com]
  also:
    hosts:
      - mac: 00:11:22:33:44:77
    names:
      lan: [nas]
  everyone:
    hosts:
      - address:
          type: [ula]
    names:
      lan: ["{hostname}", "{n}.{hostname}", "dev-{mac}"]
"#;

    /// The same, with two sources, and a task that takes one beside a host's addresses.
    const WITH_SOURCES: &str = r#"
sources:
  wan:
    type: dns
  fixed:
    type: static
    addresses: [198.51.100.7]
zones:
  public:
    provider: cloudflare
    token: t
    zone: example.com
tasks:
  web:
    hosts:
      - mac: 00:11:22:33:44:55
    sources: [wan]
    names:
      public: [www, "{hostname}"]
  only:
    sources: [wan, fixed]
    names:
      public: [vpn]
"#;

    fn mac(last: u8) -> Mac {
        Mac::new([0x00, 0x11, 0x22, 0x33, 0x44, last])
    }

    fn hosts(seen: &[(u8, &str)], named: &[(u8, &str)]) -> Snapshot {
        let mut table = Table::new(discovery::Config::default());
        let now = Instant::now();
        let on = Interface::new("eth0");
        for (last, ip) in seen {
            let origin = Origin::Protocol {
                protocol: Protocol::Ndp,
                way: Way::Answered,
                on: on.clone(),
            };
            table.apply(
                Event::Seen(Sighting::now(mac(*last), ip.parse().unwrap(), origin)),
                now,
            );
        }
        for (last, name) in named {
            let origin = NameOrigin::Protocol {
                protocol: Protocol::Mdns,
                on: Some(on.clone()),
            };
            table.apply(
                Event::Name(Claim {
                    name: (*name).to_string(),
                    origin,
                    whose: Whose::Mac(mac(*last)),
                    lifetime: None,
                }),
                now,
            );
        }
        table.snapshot()
    }

    fn of(desired: &Desired, zone: &str) -> Vec<String> {
        desired.zones[zone]
            .iter()
            .map(|(name, wanted)| {
                let addresses: Vec<String> =
                    wanted.addresses.iter().map(ToString::to_string).collect();
                format!(
                    "{name}{} = {}",
                    if wanted.written { "" } else { " (template)" },
                    addresses.join(" ")
                )
            })
            .collect()
    }

    fn config() -> Config {
        config::load(CONFIG, &Sources::none()).unwrap()
    }

    #[test]
    fn a_name_written_is_there_with_no_address_when_no_host_matches() {
        let desired = desired(&config(), &hosts(&[], &[]), &Given::default());
        assert_eq!(of(&desired, "lan"), ["*.nas = ", "nas = "]);
        assert_eq!(of(&desired, "public"), ["nas.example.com = "]);
    }

    #[test]
    fn a_name_gets_the_addresses_its_tasks_filters_match() {
        let seen = [
            (0x55, "2001:db8::55"),
            (0x55, "fd00::55"),
            (0x55, "fe80::55"),
            (0x66, "fd00::66"),
            (0x77, "2001:db8::77"),
            (0x88, "2001:db8::88"),
        ];
        let desired = desired(&config(), &hosts(&seen, &[]), &Given::default());
        // Of the first host its global address alone, of the second all that work past the
        // link, and the third's from another task that names it too, spelled another way.
        assert_eq!(
            desired.zones["lan"]["nas"]
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            ["2001:db8::55", "2001:db8::77", "fd00::66"]
        );
        assert_eq!(
            desired.zones["lan"]["nas"].tasks.iter().collect::<Vec<_>>(),
            ["also", "nas"]
        );
        assert_eq!(of(&desired, "lan")[0], "*.nas = 2001:db8::55 fd00::66");
        assert_eq!(
            of(&desired, "public"),
            ["nas.example.com = 2001:db8::55 fd00::66"]
        );
    }

    #[test]
    fn a_template_makes_a_name_for_each_host_while_it_is_there() {
        let seen = [
            (0x01, "fd00::1"),
            (0x02, "fd00::2"),
            (0x03, "fd00::3"),
            (0x04, "2001:db8::4"),
        ];
        let named = [
            (0x01, "printer"),
            (0x02, "Printer"),
            (0x03, "cam"),
            (0x03, "camera"),
            (0x04, "tv"),
        ];
        let desired = desired(&config(), &hosts(&seen, &named), &Given::default());
        assert_eq!(
            of(&desired, "lan"),
            [
                "*.nas = ",
                "1.cam (template) = fd00::3",
                "1.camera (template) = fd00::3",
                "1.printer (template) = fd00::1",
                "2.printer (template) = fd00::2",
                "cam (template) = fd00::3",
                "camera (template) = fd00::3",
                "dev-001122334401 (template) = fd00::1",
                "dev-001122334402 (template) = fd00::2",
                "dev-001122334403 (template) = fd00::3",
                "nas = ",
                "printer (template) = fd00::1 fd00::2",
            ],
            "two hosts of one name share it, and are told apart by their number; a host the task takes no address of has no name"
        );
        // The host gone, its names are gone: not left with no address.
        let fewer = super::desired(
            &config(),
            &hosts(&seen[..1], &named[..1]),
            &Given::default(),
        );
        assert_eq!(
            of(&fewer, "lan"),
            [
                "*.nas = ",
                "1.printer (template) = fd00::1",
                "dev-001122334401 (template) = fd00::1",
                "nas = ",
                "printer (template) = fd00::1"
            ]
        );
        // The first of a shared name gone, the next is its first, and keeps the name: the
        // second's number is no one's.
        let first_gone = super::desired(
            &config(),
            &hosts(&seen[1..2], &named[1..2]),
            &Given::default(),
        );
        assert_eq!(
            of(&first_gone, "lan"),
            [
                "*.nas = ",
                "1.printer (template) = fd00::2",
                "dev-001122334402 (template) = fd00::2",
                "nas = ",
                "printer (template) = fd00::2"
            ]
        );
        // Back, the names are as before.
        let back = super::desired(&config(), &hosts(&seen, &named), &Given::default());
        assert_eq!(of(&back, "lan"), of(&desired, "lan"));
    }

    #[test]
    fn a_host_that_calls_itself_a_name_written_gets_nothing_of_it() {
        // A host the template task takes, which says it is nas: nas is written by two tasks.
        let seen = [(0x55, "2001:db8::55"), (0x09, "fd00::9")];
        let named = [(0x09, "nas"), (0x09, "NAS")];
        let desired = desired(&config(), &hosts(&seen, &named), &Given::default());
        assert_eq!(
            of(&desired, "lan"),
            [
                "*.nas = 2001:db8::55",
                "1.nas (template) = fd00::9",
                "dev-001122334409 (template) = fd00::9",
                "nas = 2001:db8::55",
            ],
            "the written name keeps its own tasks' addresses alone"
        );
        // The two tasks that write it, and not the template's.
        assert_eq!(
            desired.zones["lan"]["nas"].tasks.iter().collect::<Vec<_>>(),
            ["also", "nas"]
        );
    }

    #[test]
    fn the_same_hosts_give_the_same_records() {
        let seen = [(0x55, "2001:db8::55"), (0x01, "fd00::1")];
        assert_eq!(
            desired(&config(), &hosts(&seen, &[(0x01, "a")]), &Given::default()),
            desired(&config(), &hosts(&seen, &[(0x01, "a")]), &Given::default())
        );
    }

    #[test]
    fn a_source_gives_its_addresses_to_the_names_written_and_to_no_template() {
        let config = config::load(WITH_SOURCES, &Sources::none()).unwrap();
        let set = |list: &[&str]| -> BTreeSet<IpAddr> {
            list.iter().map(|a| a.parse().unwrap()).collect()
        };
        let seen = hosts(&[(0x55, "2001:db8::55")], &[(0x55, "nas")]);
        // Before the source told anything, and one that tells nothing yet.
        let none = desired(&config, &seen, &Given::default());
        assert_eq!(
            of(&none, "public"),
            [
                "nas (template) = 2001:db8::55",
                "vpn = ",
                "www = 2001:db8::55"
            ]
        );

        let mut given = Given::default();
        given.addresses.insert("wan".into(), set(&["203.0.113.5"]));
        given
            .addresses
            .insert("fixed".into(), set(&["198.51.100.7"]));
        let with = desired(&config, &seen, &given);
        assert_eq!(
            of(&with, "public"),
            [
                "nas (template) = 2001:db8::55",
                "vpn = 198.51.100.7 203.0.113.5",
                "www = 203.0.113.5 2001:db8::55"
            ]
        );
        // A filter that takes the prefix a router sent: the address of the prefix before goes.
        let text = WITH_SOURCES.replace("      - mac: 00:11:22:33:44:55\n    sources: [wan]", "      - mac: 00:11:22:33:44:55\n        address:\n          family: [4, 6]\n          prefix_source: wan\n    sources: [wan]");
        let config_with_rule = config::load(
            &text.replace("type: dns", "type: push\n    password: x"),
            &Sources::none(),
        )
        .unwrap();
        let both = hosts(
            &[
                (0x55, "2001:db8:1::55"),
                (0x55, "2001:db8:2::55"),
                (0x55, "192.168.1.5"),
            ],
            &[],
        );
        let www = |given: &Given| {
            of(&desired(&config_with_rule, &both, given), "public")
                .pop()
                .unwrap()
        };
        assert_eq!(
            www(&Given::default()),
            "www = 192.168.1.5 2001:db8:1::55 2001:db8:2::55",
            "until a prefix is sent"
        );
        let mut sent = Given::default();
        sent.prefixes
            .insert("wan".into(), "2001:db8:2::/64".parse().unwrap());
        assert_eq!(
            www(&sent),
            "www = 192.168.1.5 2001:db8:2::55",
            "an IPv4 address passes"
        );

        // The host goes: the name keeps the source's address.
        let alone = desired(&config, &hosts(&[], &[]), &given);
        assert_eq!(
            of(&alone, "public"),
            ["vpn = 198.51.100.7 203.0.113.5", "www = 203.0.113.5"]
        );
    }
}
