//! The records every name should have: a pure function of the hosts and the configuration.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;

use config::filter::Refusal;
use config::names::Fill;
use config::{Config, Filter, NameSpec, Task};
use discovery::{Address, Host, HostName, Mac, Snapshot};

/// What the sources give now, by source name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Given {
    pub addresses: BTreeMap<String, BTreeSet<IpAddr>>,
    /// The LAN's IPv6 prefix, for a push source whose router sent one.
    pub prefixes: BTreeMap<String, values::Prefix>,
}

/// What every zone should have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Desired {
    /// By configuration zone name, then by each name as the task spells it, in lower case. The
    /// zone's reconciler makes each name full once it knows the zone, so two spellings of one name
    /// become one there.
    pub zones: BTreeMap<String, BTreeMap<String, Wanted>>,
}

/// What a name should have.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wanted {
    pub addresses: BTreeSet<IpAddr>,
    /// Whether a task writes the name literally. A name from a template exists only while a host
    /// has it, and yields to a literal one.
    pub written: bool,
    /// Whether a template gave a host this name, which a task writes literally, so the host was
    /// left out of it. For the log.
    pub shadowed: bool,
    /// The tasks that give it addresses.
    pub tasks: BTreeSet<String>,
    /// The addresses whose reverse lookup it may answer, each with its rank there: the lowest
    /// rank among the names an address has answers it. An address it has without a rank, from
    /// names written with `ptr: false`, is not answered with it.
    pub ptr: BTreeMap<IpAddr, Rank>,
}

/// Where a name stands for the reverse lookup of an address, lowest first: its task's position
/// among the tasks, then its own among the task's names in the zone, then the position of the source
/// of the host's name it was made from, among the name's `sources`.
pub type Rank = (usize, usize, usize);

/// The records every name should have, from these hosts and what the sources give.
///
/// A source's addresses go to the fixed names of its tasks: a template's name belongs to a host,
/// and a source has none.
///
/// A fixed name in a task always exists, with no address when no host matches, so a name that
/// lost its addresses can be told from one that never had any. A name a template makes exists while
/// a host has it.
///
/// A fixed name wins: any device can claim to be called `nas`, so a template name that a task in
/// the zone also writes literally gets nothing from the template. It has only its own tasks'
/// addresses.
pub fn desired(config: &Config, hosts: &Snapshot, given: &Given) -> Desired {
    build(config, hosts, given, None)
}

/// The records every name should have, as [`desired`] makes them, plus which names each address of
/// each host went to: for the report and `--explain`, from the same code.
pub fn traced(config: &Config, hosts: &Snapshot, given: &Given) -> (Desired, Trace) {
    let mut trace = Trace::default();
    let desired = build(config, hosts, given, Some(&mut trace));
    (desired, trace)
}

fn build(
    config: &Config,
    hosts: &Snapshot,
    given: &Given,
    mut trace: Option<&mut Trace>,
) -> Desired {
    let mut desired = Desired::default();
    for name in config.zones.keys().chain(config.local_zones.keys()) {
        desired.zones.insert(name.clone(), BTreeMap::new());
    }
    // The fixed names, by zone, in lower case.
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
    for (task_index, (task_name, task)) in config.tasks.iter().enumerate() {
        // The hosts the task takes addresses from, each with those addresses, in MAC order.
        let taken: Vec<(&Host, BTreeSet<IpAddr>)> = hosts
            .hosts
            .values()
            .map(|host| (&**host, matched(task, host, hosts, given)))
            .filter(|(_, addresses)| !addresses.is_empty())
            .collect();
        for (zone, specs) in &task.names {
            let Some(names) = desired.zones.get_mut(zone) else {
                continue;
            };
            let written_here = written.get(zone.as_str());
            for (spec_index, spec) in specs.iter().enumerate() {
                // The name, in lower case, if it got the addresses; none if a fixed name shadows
                // it. `source` is the position of the source of the host name it was made from.
                let mut give = |name: String,
                                addresses: &BTreeSet<IpAddr>,
                                is_written: bool,
                                source: usize| {
                    let name = name.to_ascii_lowercase();
                    if !is_written && written_here.is_some_and(|names| names.contains(&name)) {
                        names.entry(name).or_default().shadowed = true;
                        return None;
                    }
                    let wanted = names.entry(name.clone()).or_default();
                    wanted.addresses.extend(addresses);
                    wanted.written |= is_written;
                    wanted.tasks.insert(task_name.clone());
                    if spec.ptr() {
                        let rank = (task_index, spec_index, source);
                        for ip in addresses {
                            wanted
                                .ptr
                                .entry(*ip)
                                .and_modify(|had| *had = (*had).min(rank))
                                .or_insert(rank);
                        }
                    }
                    Some(name)
                };
                let mut record = |name: Option<String>, mac: Mac, addresses: &BTreeSet<IpAddr>| {
                    if let (Some(trace), Some(name)) = (trace.as_deref_mut(), name) {
                        trace.record(config, task_name, zone, &name, mac, addresses);
                    }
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
                    let name = give(spec.as_str().to_string(), &all, true, 0);
                    for (host, addresses) in &taken {
                        record(name.clone(), host.mac, addresses);
                    }
                } else {
                    // The hosts that fill the template the same way, in MAC order: a host's
                    // position among them is {n}.
                    // Each with the position of the source of the host name that fills it.
                    let mut filled: BTreeMap<Filling, Vec<FilledBy<'_>>> = BTreeMap::new();
                    for (host, addresses) in &taken {
                        for (filling, source) in fillings(spec, task, host) {
                            let hosts = filled.entry(filling).or_default();
                            if hosts.last().is_none_or(|(mac, _, _)| *mac != host.mac) {
                                hosts.push((host.mac, addresses, source));
                            }
                        }
                    }
                    for ((hostname, values), of) in &filled {
                        for (i, (mac, addresses, source)) in of.iter().enumerate() {
                            let fill = Fill {
                                hostname: hostname.as_ref().map(HostName::as_str),
                                service: values,
                                number: i + 1,
                                mac: *mac,
                            };
                            let name = give(spec.expand(fill), addresses, false, *source);
                            record(name, *mac, addresses);
                        }
                    }
                }
            }
        }
    }
    desired
}

/// A host that fills a template one way: its MAC, its addresses, and the position of the source of
/// its name.
type FilledBy<'a> = (Mac, &'a BTreeSet<IpAddr>, usize);

/// What a host fills a template with: a name of the host for `{hostname}`, and what one of
/// its services gives the template's service placeholders. None or empty when the template
/// doesn't have them.
type Filling = (Option<HostName>, Vec<HostName>);

/// Every way a host fills a template: one per name of the host if it has `{hostname}`, as the
/// name's `sources` and `pick` choose them, times one per service of the task's if it has
/// `{service}`, `{instance}` or `{txt:KEY}`. Each with the position of the host name's source.
/// None when the host lacks what the template needs.
fn fillings(spec: &NameSpec, task: &Task, host: &Host) -> BTreeMap<Filling, usize> {
    let hostnames: Vec<(Option<HostName>, usize)> = if spec.uses_hostname() {
        spec.hostnames(host)
            .into_iter()
            .map(|(name, source)| (Some(name.clone()), source))
            .collect()
    } else {
        vec![(None, 0)]
    };
    let services: BTreeSet<Vec<HostName>> = if spec.uses_service() {
        task.services(host)
            .filter_map(|service| spec.service_values(service))
            .collect()
    } else {
        BTreeSet::from([Vec::new()])
    };
    hostnames
        .iter()
        .flat_map(|(hostname, source)| {
            services
                .iter()
                .map(move |values| ((hostname.clone(), values.clone()), *source))
        })
        .collect()
}

/// The tasks named in some `allow`, each once.
pub fn admitted_tasks(config: &Config) -> BTreeSet<String> {
    config::dns::admitted_tasks(config.listeners.values(), config.resolvers.values())
}

/// The addresses each of `tasks` takes now: those its filters match on every host, plus its
/// sources'. The same addresses a task's fixed names get.
pub fn task_addresses(
    config: &Config,
    tasks: &BTreeSet<String>,
    hosts: &Snapshot,
    given: &Given,
) -> crate::dns::TaskAddresses {
    tasks
        .iter()
        .filter_map(|name| Some((name, config.tasks.get(name)?)))
        .map(|(name, task)| {
            let addresses = hosts
                .hosts
                .values()
                .flat_map(|host| matched(task, host, hosts, given))
                .chain(
                    task.sources
                        .iter()
                        .filter_map(|source| given.addresses.get(source))
                        .flatten()
                        .copied(),
                )
                .map(|ip| ip.to_canonical())
                .collect();
            (name.clone(), addresses)
        })
        .collect()
}

/// The host's addresses that any of the task's filters match.
fn matched(task: &Task, host: &Host, hosts: &Snapshot, given: &Given) -> BTreeSet<IpAddr> {
    host.addresses
        .values()
        .filter(|address| {
            task.hosts
                .iter()
                .any(|filter| verdict(filter, host, address, hosts, given).is_none())
        })
        .map(|address| address.ip)
        .collect()
}

/// Why one of a task's filters leaves a host's address; none when it takes it. [`desired`] uses
/// this same test, so the reason is always the real one.
pub fn verdict(
    filter: &Filter,
    host: &Host,
    address: &Address,
    hosts: &Snapshot,
    given: &Given,
) -> Option<Why> {
    if let Some(refusal) = filter.refusal(host, address) {
        return Some(Why::Filter(refusal));
    }
    let prefix = filter.address.prefix.as_ref()?;
    // The prefix a push source's router sent last: no address is in it until one is sent.
    if let Some(source) = &prefix.source {
        let sent = given.prefixes.get(source).copied();
        if !sent.is_some_and(|sent| sent.contains(address.ip)) {
            return Some(Why::Source {
                source: source.clone(),
                prefix: sent,
            });
        }
    }
    // A network advertised by the router of one of the plugins.
    if !prefix.plugin.is_empty() {
        let within = |plugin: &String| {
            let std::net::IpAddr::V6(ip) = address.ip.to_canonical() else {
                return false;
            };
            hosts
                .networks_of(plugin)
                .iter()
                .any(|network| network.contains(ip))
        };
        if !prefix.plugin.iter().any(within) {
            return Some(Why::Plugin {
                plugins: prefix.plugin.clone(),
                network: hosts.prefix_of(address.ip).map(|prefix| prefix.network),
            });
        }
    }
    None
}

/// Why a task's filter leaves an address.
#[derive(Clone, Debug, PartialEq)]
pub enum Why {
    /// A rule of the filter doesn't match.
    Filter(Refusal),
    /// The address is outside the IPv6 prefix the push source's router sent last, or the router
    /// hasn't sent one yet.
    Source {
        source: String,
        prefix: Option<values::Prefix>,
    },
    /// The address is in no network advertised by a plugin's router: in this one, if one is known
    /// to contain it.
    Plugin {
        plugins: Vec<String>,
        network: Option<discovery::Network>,
    },
}

impl Why {
    /// How close the filter came to taking the address: higher is closer.
    pub fn stage(&self) -> u8 {
        match self {
            Self::Filter(refusal) => refusal.stage(),
            Self::Source { .. } => u8::MAX - 1,
            Self::Plugin { .. } => u8::MAX,
        }
    }
}

impl fmt::Display for Why {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Filter(refusal) => refusal.fmt(f),
            Self::Source {
                source,
                prefix: Some(prefix),
            } => write!(
                f,
                "it is not in {prefix}, the prefix {source} sent: prefix source"
            ),
            Self::Source {
                source,
                prefix: None,
            } => write!(f, "{source} has sent no prefix yet: prefix source"),
            Self::Plugin { plugins, network } => {
                let whose = plugins.join(" or ");
                match network {
                    Some(network) => write!(
                        f,
                        "its network {network} is not one {whose} advertises: prefix plugin"
                    ),
                    None => write!(f, "it is in no network {whose} advertises: prefix plugin"),
                }
            }
        }
    }
}

/// A name an address went to, from a task, in a zone: ordered by task, then zone, then name, in
/// [`values::name_order`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Taken {
    pub task: String,
    /// The zone's configuration name.
    pub zone: String,
    /// The full name where the configuration gives the zone's name, else as the task spells it; in
    /// lower case.
    pub name: String,
}

impl Ord for Taken {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        (self.task.cmp(&other.task))
            .then_with(|| self.zone.cmp(&other.zone))
            .then_with(|| values::name_order(&self.name, &other.name))
    }
}

impl PartialOrd for Taken {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Which names each address of each host went to, as [`desired`] assigned them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Trace {
    taken: BTreeMap<(Mac, IpAddr), BTreeSet<Taken>>,
}

impl Trace {
    fn record(
        &mut self,
        config: &Config,
        task: &str,
        zone: &str,
        name: &str,
        mac: Mac,
        addresses: &BTreeSet<IpAddr>,
    ) {
        let taken = Taken {
            task: task.to_string(),
            zone: zone.to_string(),
            name: full_name(config, zone, name),
        };
        for ip in addresses {
            self.taken
                .entry((mac, *ip))
                .or_default()
                .insert(taken.clone());
        }
    }

    /// The names this address of the host with that MAC went to, by task, zone and name; none if no
    /// task took it, or a fixed name shadows its names.
    pub fn of(&self, mac: Mac, ip: IpAddr) -> Vec<&Taken> {
        self.taken
            .get(&(mac, ip))
            .map(|taken| taken.iter().collect())
            .unwrap_or_default()
    }
}

/// The full name, in the zone with that configuration name, when the configuration gives the zone's
/// name; otherwise as it is.
fn full_name(config: &Config, zone: &str, name: &str) -> String {
    let origin = config
        .zones
        .get(zone)
        .and_then(|zone| zone.settings.zone())
        .or_else(|| config.local_zones.get(zone).map(|zone| &zone.zone));
    origin
        .and_then(|origin| config::names::in_zone(name, origin).ok())
        .map_or_else(|| name.to_string(), |full| full.to_string())
}

/// Which hosts each of a task's filters takes, and the hosts it takes none of, each with the reason
/// from the closest filter.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sorted {
    /// By filter, in the task's order: the hosts with an address this filter is the first to take.
    pub filters: Vec<BTreeSet<Mac>>,
    /// The hosts the task takes no address from, in MAC order, each with the closest filter's
    /// position and reason; none for a host with no address.
    pub left: Vec<(Mac, Option<(usize, Why)>)>,
}

/// Sorts the hosts by the task's filters, using the same test [`desired`] uses.
pub fn sort(task: &Task, hosts: &Snapshot, given: &Given) -> Sorted {
    let mut sorted = Sorted {
        filters: vec![BTreeSet::new(); task.hosts.len()],
        left: Vec::new(),
    };
    for host in hosts.hosts.values() {
        let mut nearest: Option<(usize, Why)> = None;
        let mut took = false;
        for address in host.addresses.values() {
            for (i, filter) in task.hosts.iter().enumerate() {
                match verdict(filter, host, address, hosts, given) {
                    None => {
                        sorted.filters[i].insert(host.mac);
                        took = true;
                        break;
                    }
                    Some(why) => {
                        if nearest
                            .as_ref()
                            .is_none_or(|(_, near)| why.stage() > near.stage())
                        {
                            nearest = Some((i, why));
                        }
                    }
                }
            }
        }
        if !took {
            sorted.left.push((host.mac, nearest));
        }
    }
    sorted
}

/// What the sources give now, from their states.
pub fn given_of(
    sources: &indexmap::IndexMap<
        String,
        (&'static str, tokio::sync::watch::Receiver<sources::Status>),
    >,
) -> Given {
    let mut given = Given::default();
    for (name, (_, status)) in sources {
        let status = status.borrow();
        given
            .addresses
            .insert(name.clone(), status.addresses.clone());
        if let Some(prefix) = status.prefix {
            given.prefixes.insert(name.clone(), prefix);
        }
    }
    given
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

    /// The same, with two sources, and a task that takes one besides a host's addresses.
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
                reverse: false,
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

    #[test]
    fn a_task_takes_a_host_by_its_routers_network_and_leaves_what_is_deprecated() {
        let config = config::load(
            r#"
plugins:
  fibre:
    type: mikrotik
    address: 192.168.1.1
    username: ipv6ddns
    password: x
    own_addresses:
      enabled: true
zones:
  public:
    provider: cloudflare
    token: t
    zone: example.com
tasks:
  line:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
          prefix:
            plugin: fibre
    names:
      public:
        - nas.fibre
  any:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
    names:
      public:
        - nas
  both:
    hosts:
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
      - mac: 00:11:22:33:44:55
        address:
          type:
            - global
            - deprecated
    names:
      public:
        - nas.all
"#,
            &Sources::none(),
        )
        .unwrap_or_else(|problems| panic!("{problems:#?}"));
        let mut table = Table::new(discovery::Config::default());
        let now = Instant::now();
        let on = Interface::new("eth0");
        let network = |text: &str| discovery::Network::new(text.parse().unwrap(), 64).unwrap();
        for ip in ["2001:db8:a::55", "2001:db8:b::55", "2001:db8:c::55"] {
            let origin = Origin::Protocol {
                protocol: Protocol::Ndp,
                way: Way::Answered,
                on: on.clone(),
            };
            table.apply(
                Event::Seen(Sighting::now(mac(0x55), ip.parse().unwrap(), origin)),
                now,
            );
        }
        // The fibre router advertises a, and b, its previous prefix, as withdrawn; c is another
        // router's, which no plugin reads.
        let advertised = |from: &str, m: Mac, of: &str, valid: u64| {
            Event::Advertised(discovery::Advertisement {
                on: on.clone(),
                from: from.parse().unwrap(),
                mac: Some(m),
                router: true,
                managed: false,
                prefixes: vec![discovery::Advertised {
                    network: network(of),
                    on_link: true,
                    autonomous: true,
                    valid: Some(std::time::Duration::from_secs(valid)),
                    preferred: Some(std::time::Duration::from_secs(600)),
                }],
            })
        };
        table.apply(advertised("fe80::1", mac(1), "2001:db8:a::", 7200), now);
        table.apply(advertised("fe80::1", mac(1), "2001:db8:b::", 0), now);
        table.apply(advertised("fe80::2", mac(2), "2001:db8:c::", 7200), now);
        table.apply(
            Event::Networks {
                by: discovery::Reporter::plugin("fibre", "mikrotik"),
                networks: vec![discovery::Listed {
                    network: network("2001:db8:a::"),
                    interface: "lan".into(),
                    mac: Some(mac(1)),
                    advertised: Some(true),
                }],
            },
            now,
        );
        let wanted = desired(&config, &table.snapshot(), &Given::default());
        assert_eq!(
            of(&wanted, "public"),
            [
                "nas = 2001:db8:a::55 2001:db8:c::55",
                "nas.all = 2001:db8:a::55 2001:db8:b::55 2001:db8:c::55",
                "nas.fibre = 2001:db8:a::55",
            ]
        );
    }

    #[test]
    fn a_prefix_of_a_plugin_takes_the_addresses_in_the_networks_its_router_advertises() {
        let mut table = Table::new(discovery::Config::default());
        let now = Instant::now();
        let on = Interface::new("eth0");
        let network = |text: &str| discovery::Network::new(text.parse().unwrap(), 64).unwrap();
        let nas = mac(0x55);
        for ip in [
            "2001:db8:a::55",
            "2001:db8:b::55",
            "2001:db8:c::55",
            "192.168.1.5",
        ] {
            let origin = Origin::Protocol {
                protocol: Protocol::Ndp,
                way: Way::Answered,
                on: on.clone(),
            };
            table.apply(
                Event::Seen(Sighting::now(nas, ip.parse().unwrap(), origin)),
                now,
            );
        }
        // The main line's router advertises a, and the backup's advertises b as no longer
        // preferred. The backup's plugin reads b on its router's lan, and c on an interface it
        // doesn't advertise on; nobody reads the main line's router.
        let advertised = |from: &str, m: Mac, of: &str, preferred: u64| {
            Event::Advertised(discovery::Advertisement {
                on: on.clone(),
                from: from.parse().unwrap(),
                mac: Some(m),
                router: true,
                managed: false,
                prefixes: vec![discovery::Advertised {
                    network: network(of),
                    on_link: true,
                    autonomous: true,
                    valid: Some(std::time::Duration::from_secs(7200)),
                    preferred: Some(std::time::Duration::from_secs(preferred)),
                }],
            })
        };
        table.apply(advertised("fe80::9", mac(9), "2001:db8:a::", 600), now);
        table.apply(advertised("fe80::1", mac(1), "2001:db8:b::", 0), now);
        let listed = |of: &str, interface: &str, m: Option<Mac>, advertised| discovery::Listed {
            network: network(of),
            interface: interface.into(),
            mac: m,
            advertised,
        };
        table.apply(
            Event::Networks {
                by: discovery::Reporter::plugin("backup", "mikrotik"),
                networks: vec![
                    listed("2001:db8:b::", "lan", Some(mac(1)), Some(true)),
                    listed("2001:db8:c::", "tunnel", None, Some(false)),
                ],
            },
            now,
        );
        let snapshot = table.snapshot();
        let host = &snapshot.hosts[&nas];
        let said = |yaml: &str| -> Vec<String> {
            let filter: Filter = serde_json::from_value(config::yaml::tree(yaml).unwrap()).unwrap();
            host.addresses
                .values()
                .map(|address| {
                    let why = verdict(&filter, host, address, &snapshot, &Given::default());
                    format!(
                        "{}: {}",
                        address.ip,
                        why.map_or("taken".into(), |w| w.to_string())
                    )
                })
                .collect()
        };
        // The backup line's address is deprecated: left out by default, whatever else is written.
        assert_eq!(
            said("address:\n  prefix:\n    plugin: backup"),
            [
                "192.168.1.5: it is in no network backup advertises: prefix plugin",
                "2001:db8:a::55: its network 2001:db8:a::/64 is not one backup advertises: prefix plugin",
                "2001:db8:b::55: it is deprecated, its network no longer preferred, which type doesn't ask for",
                "2001:db8:c::55: its network 2001:db8:c::/64 is not one backup advertises: prefix plugin",
            ]
        );
        assert_eq!(
            said("address:\n  type: [deprecated]\n  prefix:\n    plugin: backup")[2],
            "2001:db8:b::55: taken"
        );
        // Once the backup is the line in use, its address is taken without writing anything more.
        table.apply(advertised("fe80::1", mac(1), "2001:db8:b::", 600), now);
        let snapshot = table.snapshot();
        let host = &snapshot.hosts[&nas];
        let filter: Filter = serde_json::from_value(
            config::yaml::tree("address:\n  prefix:\n    plugin: [other, backup]").unwrap(),
        )
        .unwrap();
        let taken: Vec<String> = host
            .addresses
            .values()
            .filter(|a| verdict(&filter, host, a, &snapshot, &Given::default()).is_none())
            .map(|a| a.ip.to_string())
            .collect();
        assert_eq!(taken, ["2001:db8:b::55"]);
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
        // Only the first host's global address; all of the second's that work beyond the link; and
        // the third's from another task that names it too, spelled differently.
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
        // Once the host is gone, its names are gone, not left without an address.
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
        // When the first host of a shared name goes, the next becomes first and keeps the name: the
        // second's number belongs to no one.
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
        // Once it is back, the names are as before.
        let back = super::desired(&config(), &hosts(&seen, &named), &Given::default());
        assert_eq!(of(&back, "lan"), of(&desired, "lan"));
    }

    #[test]
    fn a_template_makes_a_name_for_each_service_the_task_selects() {
        let config = config::load(
            r#"
zones:
  lan:
    provider: technitium
    url: http://192.168.1.2:5380
    token: t
    zone: lan
tasks:
  spotify:
    hosts:
      - service:
          type: _spotify-connect._tcp
          port: 4070
    names:
      lan: ["{service}", "{n}.{service}", "{instance}.{hostname}", "{txt:fn}.speakers"]
  services:
    hosts:
      - address:
          type: [ula]
    names:
      lan: ["{service}.{hostname}"]
"#,
            &Sources::none(),
        )
        .unwrap();
        let mut snapshot = hosts(
            &[(0x01, "fd00::1"), (0x02, "fd00::2"), (0x03, "fd00::3")],
            &[(0x01, "echo"), (0x02, "kitchen"), (0x03, "pc")],
        );
        let offer = |kind: &str, instance: &str, port: u16| discovery::Service {
            service: discovery::Announced {
                kind: kind.into(),
                instance: instance.into(),
                port,
                target: String::new(),
                txt: Vec::new(),
            },
            on: vec![Interface::new("eth0")],
            first_seen: Instant::now(),
            last_seen: Instant::now(),
            expires: Instant::now(),
        };
        let mut offers = |last: u8, services: Vec<discovery::Service>| {
            let host = std::sync::Arc::make_mut(snapshot.hosts.get_mut(&mac(last)).unwrap());
            host.services = services;
        };
        offers(
            0x01,
            vec![
                offer("_spotify-connect._tcp", "SpotifyConnect #4", 4070),
                offer("_matter._tcp", "E1077ACBE2ED0259", 5541),
            ],
        );
        offers(0x02, vec![offer("_spotify-connect._tcp", "Kitchen", 4070)]);
        // Another port: not the one the task selects.
        offers(0x03, vec![offer("_spotify-connect._tcp", "PC", 57621)]);
        // The kitchen speaker's friendly name, in its TXT record; the others have none.
        let kitchen = std::sync::Arc::make_mut(snapshot.hosts.get_mut(&mac(0x02)).unwrap());
        kitchen.services[0].service.txt = vec![("fn".into(), Some("Kitchen Speaker".into()))];
        let desired = desired(&config, &snapshot, &Given::default());
        assert_eq!(
            of(&desired, "lan"),
            [
                "1.spotify-connect (template) = fd00::1",
                "2.spotify-connect (template) = fd00::2",
                "kitchen-speaker.speakers (template) = fd00::2",
                "kitchen.kitchen (template) = fd00::2",
                "matter.echo (template) = fd00::1",
                "spotify-connect (template) = fd00::1 fd00::2",
                "spotify-connect.echo (template) = fd00::1",
                "spotify-connect.kitchen (template) = fd00::2",
                "spotify-connect.pc (template) = fd00::3",
                "spotifyconnect-4.echo (template) = fd00::1",
            ],
            "the task's service filter picks the services and hosts; a task without one names every service"
        );
    }

    #[test]
    fn a_host_that_calls_itself_a_name_written_gets_nothing_of_it() {
        // A host the template task takes, which claims to be nas: nas is written by two tasks.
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
        // The two tasks that write it, not the template's.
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
    fn a_task_an_allow_names_admits_the_addresses_its_names_get() {
        let text = format!(
            "{WITH_SOURCES}listeners:\n  lan:\n    listen: dns://127.0.0.1\nresolvers:\n  lan:\n    listeners: [lan]\n    upstream: 127.0.0.1:1\n    allow:\n      - 10.0.0.0/8\n      - task: web\n      - task: only\n"
        );
        let config = config::load(&text, &Sources::none()).unwrap();
        let tasks = admitted_tasks(&config);
        assert_eq!(tasks.iter().collect::<Vec<_>>(), ["only", "web"]);
        let seen = hosts(
            &[(0x55, "2001:db8::55"), (0x66, "2001:db8::66")],
            &[(0x55, "nas")],
        );
        let mut given = Given::default();
        given
            .addresses
            .insert("wan".into(), ["203.0.113.5".parse().unwrap()].into());
        let admitted = task_addresses(&config, &tasks, &seen, &given);
        let of = |task: &str| -> Vec<String> {
            admitted[task].iter().map(ToString::to_string).collect()
        };
        // The host its filter takes, plus its source: the addresses the name www gets.
        assert_eq!(of("web"), ["203.0.113.5", "2001:db8::55"]);
        assert_eq!(
            desired(&config, &seen, &given).zones["public"]["www"]
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            of("web")
        );
        // A source that has reported nothing yet gives nothing: the task admits no one through it.
        assert_eq!(of("only"), ["203.0.113.5"]);
        let nothing = task_addresses(&config, &tasks, &hosts(&[], &[]), &Given::default());
        assert!(nothing.values().all(BTreeSet::is_empty), "{nothing:?}");
    }

    #[test]
    fn a_source_gives_its_addresses_to_the_names_written_and_to_no_template() {
        let config = config::load(WITH_SOURCES, &Sources::none()).unwrap();
        let set = |list: &[&str]| -> BTreeSet<IpAddr> {
            list.iter().map(|a| a.parse().unwrap()).collect()
        };
        let seen = hosts(&[(0x55, "2001:db8::55")], &[(0x55, "nas")]);
        // Before the source reports anything, and one that has reported nothing yet.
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
        // A filter that takes the prefix a router sent: the address in the previous prefix goes.
        let text = WITH_SOURCES.replace("      - mac: 00:11:22:33:44:55\n    sources: [wan]", "      - mac: 00:11:22:33:44:55\n        address:\n          family: [4, 6]\n          prefix:\n            source: wan\n    sources: [wan]");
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
                .into_iter()
                .filter(|name| name.starts_with("www "))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            www(&Given::default()),
            ["www = "],
            "no address is in it until a prefix is sent"
        );
        let mut sent = Given::default();
        sent.prefixes
            .insert("wan".into(), "2001:db8:2::/64".parse().unwrap());
        assert_eq!(
            www(&sent),
            ["www = 2001:db8:2::55"],
            "an address of the other family is not in it"
        );

        // The host goes: the name keeps the source's address.
        let alone = desired(&config, &hosts(&[], &[]), &given);
        assert_eq!(
            of(&alone, "public"),
            ["vpn = 198.51.100.7 203.0.113.5", "www = 203.0.113.5"]
        );
    }

    #[test]
    fn the_trace_tells_the_names_each_address_went_to_as_the_records_have_them() {
        let seen = [
            (0x55, "2001:db8::55"),
            (0x55, "fd00::55"),
            (0x55, "fe80::55"),
            (0x66, "fd00::66"),
            (0x77, "2001:db8::77"),
            (0x01, "fd00::1"),
            (0x09, "fd00::9"),
        ];
        let named = [(0x01, "printer"), (0x09, "nas")];
        let config = config();
        let snapshot = hosts(&seen, &named);
        let (traced, trace) = traced(&config, &snapshot, &Given::default());
        assert_eq!(traced, desired(&config, &snapshot, &Given::default()));
        let names = |last: u8, ip: &str| -> Vec<String> {
            trace
                .of(mac(last), ip.parse().unwrap())
                .iter()
                .map(|t| format!("{} {} {}", t.task, t.zone, t.name))
                .collect()
        };
        // A name before the names under it, including its wildcard.
        assert_eq!(
            names(0x55, "2001:db8::55"),
            [
                "nas lan nas.lan",
                "nas lan *.nas.lan",
                "nas public nas.example.com"
            ]
        );
        assert_eq!(
            names(0x55, "fd00::55"),
            ["everyone lan dev-001122334455.lan"],
            "a host with no name has none of {{hostname}}, and its ula is not the nas task's"
        );
        assert!(names(0x55, "fe80::55").is_empty(), "taken by no task");
        assert_eq!(
            names(0x01, "fd00::1"),
            [
                "everyone lan dev-001122334401.lan",
                "everyone lan printer.lan",
                "everyone lan 1.printer.lan"
            ]
        );
        // A fixed name shadows the template's: the host's address goes only to the others.
        assert_eq!(
            names(0x09, "fd00::9"),
            [
                "everyone lan dev-001122334409.lan",
                "everyone lan 1.nas.lan"
            ]
        );
        // Every address of every name in the trace is in the name's records, and the other way
        // round.
        for (zone, names) in &traced.zones {
            for (name, wanted) in names {
                let full = full_name(&config, zone, name);
                let of_trace: BTreeSet<IpAddr> = snapshot
                    .hosts
                    .values()
                    .flat_map(|host| host.addresses.keys().map(|ip| (host.mac, *ip)))
                    .filter(|(mac, ip)| {
                        trace
                            .of(*mac, *ip)
                            .iter()
                            .any(|t| t.zone == *zone && t.name == full)
                    })
                    .map(|(_, ip)| ip)
                    .collect();
                assert_eq!(of_trace, wanted.addresses, "{zone} {name}");
            }
        }
    }

    #[test]
    fn a_task_sorts_its_hosts_by_the_filter_that_takes_them_and_the_nearest_reason() {
        let seen = [
            (0x55, "fd00::55"),
            (0x66, "fd00::66"),
            (0x66, "fe80::66"),
            (0x77, "2001:db8::77"),
        ];
        let config = config();
        let sorted = sort(&config.tasks["nas"], &hosts(&seen, &[]), &Given::default());
        assert_eq!(
            sorted.filters,
            [BTreeSet::new(), BTreeSet::from([mac(0x66)])]
        );
        let left: Vec<(Mac, Option<(usize, String)>)> = sorted
            .left
            .iter()
            .map(|(mac, near)| (*mac, near.as_ref().map(|(i, why)| (*i, why.to_string()))))
            .collect();
        assert_eq!(
            left,
            [
                (
                    mac(0x55),
                    Some((0, "it is not global: type global".to_string()))
                ),
                (mac(0x77), Some((0, "its MAC is none of mac".to_string()))),
            ]
        );
        // A prefix a push source sent excludes what is outside it, last of all.
        let config = config::load(
            &WITH_SOURCES
                .replace(
                    "      - mac: 00:11:22:33:44:55\n    sources: [wan]",
                    "      - mac: 00:11:22:33:44:55\n        address:\n          prefix:\n            source: wan\n    sources: [wan]",
                )
                .replace("type: dns", "type: push\n    password: x"),
            &Sources::none(),
        )
        .unwrap();
        let mut sent = Given::default();
        sent.prefixes
            .insert("wan".into(), "2001:db8:2::/64".parse().unwrap());
        let sorted = sort(
            &config.tasks["web"],
            &hosts(&[(0x55, "2001:db8:1::55")], &[]),
            &sent,
        );
        assert_eq!(
            sorted.left[0].1.as_ref().map(|(_, why)| why.to_string()),
            Some("it is not in 2001:db8:2::/64, the prefix wan sent: prefix source".to_string())
        );
    }

    /// A host's names, each from the source given: `mdns_reverse` for an mDNS answer for its
    /// address, `mdns_address` for an address record it announces, `dhcp` for its DHCP request.
    fn hosts_named_by(seen: &[(u8, &str)], named: &[(u8, &str, &str)]) -> Snapshot {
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
        for (last, name, source) in named {
            let (protocol, reverse) = match *source {
                "mdns_reverse" => (Protocol::Mdns, true),
                "mdns_address" => (Protocol::Mdns, false),
                "dhcp" => (Protocol::Dhcp, false),
                other => panic!("no source {other} here"),
            };
            table.apply(
                Event::Name(Claim {
                    name: (*name).to_string(),
                    origin: NameOrigin::Protocol {
                        protocol,
                        on: Some(on.clone()),
                        reverse,
                    },
                    whose: Whose::Mac(mac(*last)),
                    lifetime: None,
                }),
                now,
            );
        }
        table.snapshot()
    }

    /// A name's addresses, and those whose reverse lookup it may answer, with its rank there.
    type Shown = (Vec<String>, Vec<(String, Rank)>);

    #[test]
    fn a_name_takes_the_host_names_of_its_sources_and_ranks_them_for_the_reverse_lookup() {
        let config = config::load(
            r#"
zones:
  lan:
    provider: technitium
    url: http://192.168.1.2:5380
    token: t
    zone: lan
tasks:
  ssh:
    hosts:
      - mac: 00:11:22:33:44:77
    names:
      lan:
        - name: shell
          ptr: false
  everyone:
    hosts:
      - address:
          type: [ula]
    names:
      lan:
        - name: "{hostname}"
          sources: [mdns_reverse, dhcp, mdns_address]
          pick: first
        - name: "{hostname}.apps"
          sources: [mdns_address]
          ptr: false
        - "dev-{mac}"
"#,
            &Sources::none(),
        )
        .unwrap_or_else(|problems| panic!("{problems:#?}"));
        let hosts = hosts_named_by(
            &[(0x55, "fd00::55"), (0x66, "fd00::66"), (0x77, "fd00::77")],
            &[
                // A computer: its own name, and the names two programs on it announce.
                (0x55, "macmini", "mdns_reverse"),
                (0x55, "esphome-builder-i33gjnnc", "mdns_address"),
                (0x55, "683cfa63-8a8a-4288-beac-af2e034cd6a3", "mdns_address"),
                // A sensor that only announces its address, and sends its name over DHCP.
                (0x66, "living-room", "mdns_address"),
                (0x66, "esp32-1a2b3c", "dhcp"),
                // A device with only an announced name.
                (0x77, "printer", "mdns_address"),
            ],
        );
        let lan = &desired(&config, &hosts, &Given::default()).zones["lan"];
        let names: BTreeMap<&str, Shown> = lan
            .iter()
            .map(|(name, wanted)| {
                let addresses = wanted.addresses.iter().map(ToString::to_string).collect();
                let ptr = wanted
                    .ptr
                    .iter()
                    .map(|(ip, rank)| (ip.to_string(), *rank))
                    .collect();
                (name.as_str(), (addresses, ptr))
            })
            .collect();
        let ula = |ip: &str| vec![ip.to_string()];
        let ranked = |ip: &str, rank: Rank| vec![(ip.to_string(), rank)];
        assert_eq!(
            names,
            BTreeMap::from([
                // pick: first takes the names of the first source that has any, ranked by it.
                ("macmini", (ula("fd00::55"), ranked("fd00::55", (1, 0, 0)))),
                (
                    "esp32-1a2b3c",
                    (ula("fd00::66"), ranked("fd00::66", (1, 0, 1)))
                ),
                ("printer", (ula("fd00::77"), ranked("fd00::77", (1, 0, 2)))),
                // ptr: false: forward only.
                ("esphome-builder-i33gjnnc.apps", (ula("fd00::55"), vec![])),
                (
                    "683cfa63-8a8a-4288-beac-af2e034cd6a3.apps",
                    (ula("fd00::55"), vec![])
                ),
                ("living-room.apps", (ula("fd00::66"), vec![])),
                ("printer.apps", (ula("fd00::77"), vec![])),
                ("shell", (ula("fd00::77"), vec![])),
                // A template without {hostname} ranks as its first source.
                (
                    "dev-001122334455",
                    (ula("fd00::55"), ranked("fd00::55", (1, 2, 0)))
                ),
                (
                    "dev-001122334466",
                    (ula("fd00::66"), ranked("fd00::66", (1, 2, 0)))
                ),
                (
                    "dev-001122334477",
                    (ula("fd00::77"), ranked("fd00::77", (1, 2, 0)))
                ),
            ])
        );
    }

    #[test]
    fn a_name_written_as_a_string_takes_every_host_name_of_every_source() {
        let config = config::load(CONFIG, &Sources::none()).unwrap();
        let hosts = hosts_named_by(
            &[(0x55, "fd00::55")],
            &[
                (0x55, "macmini", "mdns_reverse"),
                (0x55, "esphome-builder-i33gjnnc", "mdns_address"),
            ],
        );
        let lan = &desired(&config, &hosts, &Given::default()).zones["lan"];
        // Ranked by the position of each name's source among every source.
        assert_eq!(
            lan["macmini"].ptr.values().collect::<Vec<_>>(),
            [&(2, 0, 0)]
        );
        assert_eq!(
            lan["esphome-builder-i33gjnnc"]
                .ptr
                .values()
                .collect::<Vec<_>>(),
            [&(2, 0, 9)]
        );
    }
}
