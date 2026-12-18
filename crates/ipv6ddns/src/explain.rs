//! `--explain`: why a configuration's tasks take or leave each address of a host.
//!
//! The configuration is the one on disk now, which may not be running yet. The hosts are those the
//! running ipv6ddns knows: its `/status.json` is fetched from the first of its web server's
//! listener entries that answers, and the hosts are rebuilt from it, with how each address was
//! seen. Each filter of each task is then tried on each address with [`crate::desired::verdict`],
//! the same test the records are made by, and the names are those [`crate::desired::traced`] gives.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use config::Config;
use config::dns::{At, Scheme};
use discovery::{
    Address, Announced, Host, HostName, Interface, Listing, Mac, Name, Origin, Protocol, Record,
    Reporter, Service, Snapshot, Way,
};
use serde_json::Value;
use tokio::time::Instant;

use crate::desired::{self, Given};

/// How long to wait for the running ipv6ddns, at each address.
const WAIT: Duration = Duration::from_secs(5);

/// The `/status.json` URLs of the configuration's web server, in the order its listener entries are
/// written. An entry on every address is asked on the loopback, and a network entry at the
/// machine's addresses in it, as the server binds them.
pub fn urls(config: &Config) -> Vec<String> {
    let Some(web) = &config.web else {
        return Vec::new();
    };
    let mut urls = Vec::new();
    for listener in web
        .listeners
        .iter()
        .filter_map(|name| config.listeners.get(name))
    {
        for entry in &listener.listen {
            let scheme = match entry.scheme {
                Scheme::Http => "http",
                Scheme::Https => "https",
                _ => continue,
            };
            let host = match &entry.at {
                At::Every => "127.0.0.1".to_string(),
                At::Address(IpAddr::V4(ip)) if ip.is_unspecified() => "127.0.0.1".to_string(),
                At::Address(IpAddr::V6(ip)) if ip.is_unspecified() => "[::1]".to_string(),
                At::Address(IpAddr::V4(ip)) => ip.to_string(),
                At::Address(IpAddr::V6(ip)) => format!("[{ip}]"),
                At::Host(name) => name.clone(),
                At::Network(network) => {
                    for local in crate::listen::machine()
                        .iter()
                        .filter(|local| network.contains(local.ip))
                    {
                        let host = match local.ip {
                            IpAddr::V4(ip) => ip.to_string(),
                            IpAddr::V6(ip) if local.scope != 0 => {
                                format!("[{ip}%25{}]", local.scope)
                            }
                            IpAddr::V6(ip) => format!("[{ip}]"),
                        };
                        urls.push(format!("{scheme}://{host}:{}/status.json", entry.port));
                    }
                    continue;
                }
            };
            urls.push(format!("{scheme}://{host}:{}/status.json", entry.port));
        }
    }
    urls
}

/// Fetches `/status.json` from the running ipv6ddns, at the first of [`urls`] that answers.
pub async fn fetch(config: &Config) -> Result<Value, String> {
    let urls = urls(config);
    if urls.is_empty() && config.web.is_some() {
        return Err("the configuration's web server has no address to reach the running ipv6ddns at: its http:// and https:// entries are networks that hold none of this machine's addresses. --explain reads the hosts from /status.json: add an entry with an address, such as http://127.0.0.1:8053".to_string());
    }
    if urls.is_empty() {
        return Err("the configuration has no web server to reach the running ipv6ddns at: --explain reads the hosts from /status.json, so add the web: block, with a listener that has an http:// entry".to_string());
    }
    let _ = routers::tls::provider().install_default();
    // Its certificate is for a name and we connect to an address. That is acceptable here: we only
    // read the report and send nothing.
    let client = reqwest::Client::builder()
        .timeout(WAIT)
        .no_proxy()
        .danger_accept_invalid_certs(true)
        .build()
        .map_err(|error| format!("no HTTP client: {error}"))?;
    let mut failed = Vec::new();
    for url in &urls {
        let answer = async {
            let response = client.get(url).send().await?.error_for_status()?;
            response.json::<Value>().await
        };
        match answer.await {
            Ok(status) => return Ok(status),
            Err(error) => failed.push(format!("{url}: {error}")),
        }
    }
    Err(format!(
        "can't get the hosts from the running ipv6ddns: {}",
        failed.join("; ")
    ))
}

/// How an address was seen, as `/status.json` puts it: `ndp:answered on eth0`, `reported by router
/// from leases on bridge`, or `own on eth0`. A plugin's type is the configuration's.
fn origin(text: &str, config: &Config) -> Option<Origin> {
    if let Some(on) = text.strip_prefix("own on ") {
        return Some(Origin::Own {
            on: Interface::new(on),
        });
    }
    if let Some(rest) = text.strip_prefix("reported by ") {
        let (by, rest) = rest.rsplit_once(" from ")?;
        let (from, on) = match rest.split_once(" on ") {
            Some((from, on)) => (from, Some(Interface::new(on))),
            None => (rest, None),
        };
        let from = [Listing::Neighbors, Listing::Leases, Listing::Addresses]
            .into_iter()
            .find(|listing| listing.name() == from)?;
        let by = if by == "kernel" {
            Reporter::kernel()
        } else {
            let kind = config
                .plugins
                .get(by)
                .map_or(by, |plugin| plugin.settings.kind());
            Reporter::plugin(by, kind)
        };
        return Some(Origin::Reported { by, from, on });
    }
    let (how, on) = text.split_once(" on ")?;
    let (protocol, way) = how.split_once(':')?;
    let protocol = [
        Protocol::Ndp,
        Protocol::Ping,
        Protocol::Arp,
        Protocol::Mdns,
        Protocol::Llmnr,
        Protocol::Netbios,
        Protocol::Dhcp,
        Protocol::Lldp,
        Protocol::Ssdp,
        Protocol::Wsd,
        Protocol::Dns,
    ]
    .into_iter()
    .find(|known| known.name() == protocol)?;
    let way = [Way::Announced, Way::Answered, Way::Heard]
        .into_iter()
        .find(|known| known.name() == way)?;
    Some(Origin::Protocol {
        protocol,
        way,
        on: Interface::new(on),
    })
}

/// The hosts and what the sources give, rebuilt from a `/status.json`: what a filter tests, as of
/// now.
pub fn read(status: &Value, config: &Config) -> Result<(Snapshot, Given), String> {
    let wrong = |what: &str| {
        format!(
            "the running ipv6ddns's /status.json isn't in the format this version reads: {what}"
        )
    };
    let now = Instant::now();
    let later = now + Duration::from_secs(3600);
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut hosts = BTreeMap::new();
    for host in status["hosts"]
        .as_array()
        .ok_or_else(|| wrong("no hosts"))?
    {
        let mac: Mac = host["mac"]
            .as_str()
            .and_then(|mac| mac.parse().ok())
            .ok_or_else(|| wrong("a host with no MAC"))?;
        let mut addresses = BTreeMap::new();
        for address in host["addresses"].as_array().into_iter().flatten() {
            let Some(ip) = address["address"]
                .as_str()
                .and_then(|ip| ip.parse::<IpAddr>().ok())
            else {
                continue;
            };
            let records = strings(&address["seen"])
                .iter()
                .filter_map(|seen| origin(seen, config))
                .map(|origin| Record {
                    origin,
                    first_seen: now,
                    last_seen: now,
                    expires: Some(later),
                })
                .collect();
            addresses.insert(
                ip,
                Address {
                    ip,
                    records,
                    expires: Some(later),
                    own: address["own"].as_bool().unwrap_or(false),
                    temporary: address["temporary"].as_bool().unwrap_or(false),
                    deprecated: address["deprecated"].as_bool().unwrap_or(false),
                    probes: 0,
                },
            );
        }
        let names = host["names"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|name| Some((HostName::clean(name["name"].as_str()?)?, name)))
            .map(|(name, value)| {
                // The sources that said it, which choose the names that fill {hostname}. An
                // instance from before they were shown said none: the name counts as said by
                // every source.
                let sources: Vec<discovery::NameSource> = match value.get("sources") {
                    Some(sources) => strings(sources)
                        .iter()
                        .filter_map(|source| discovery::NameSource::parse(source))
                        .collect(),
                    None => discovery::NameSource::ALL.to_vec(),
                };
                let said = sources
                    .into_iter()
                    .map(|source| discovery::Said {
                        origin: source.origin(),
                        first_seen: now,
                        last_seen: now,
                        expires: later,
                    })
                    .collect();
                let named = Name {
                    name: name.clone(),
                    said,
                    first_seen: now,
                    expires: later,
                };
                (name, named)
            })
            .collect();
        let services = host["services"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|service| Service {
                service: Announced {
                    kind: service["type"].as_str().unwrap_or_default().to_string(),
                    instance: service["instance"].as_str().unwrap_or_default().to_string(),
                    port: service["port"]
                        .as_u64()
                        .and_then(|port| u16::try_from(port).ok())
                        .unwrap_or_default(),
                    target: service["host"].as_str().unwrap_or_default().to_string(),
                    txt: service["txt"]
                        .as_object()
                        .into_iter()
                        .flatten()
                        .map(|(key, value)| (key.clone(), value.as_str().map(str::to_string)))
                        .collect(),
                },
                on: strings(&service["on"])
                    .iter()
                    .map(|on| Interface::new(on))
                    .collect(),
                first_seen: now,
                last_seen: now,
                expires: later,
            })
            .collect();
        hosts.insert(
            mac,
            Arc::new(Host {
                mac,
                addresses,
                names,
                services,
            }),
        );
    }
    let mut given = Given::default();
    for (name, source) in status["sources"].as_object().into_iter().flatten() {
        let addresses = strings(&source["addresses"])
            .iter()
            .filter_map(|ip| ip.parse().ok())
            .collect();
        given.addresses.insert(name.clone(), addresses);
        if let Some(prefix) = source["prefix"].as_str().and_then(|p| p.parse().ok()) {
            given.prefixes.insert(name.clone(), prefix);
        }
    }
    // The networks, with who announced each: what a filter's prefix plugin is tested against.
    let mut prefixes = BTreeMap::new();
    for network in status["networks"].as_array().into_iter().flatten() {
        let Some(of) = network["network"].as_str().and_then(|text| {
            let (address, length) = text.split_once('/')?;
            discovery::Network::new(address.parse().ok()?, length.parse().ok()?)
        }) else {
            continue;
        };
        let told = network["told"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|told| {
                let mac = told["mac"].as_str().and_then(|mac| mac.parse().ok());
                let text = |key: &str| told[key].as_str().unwrap_or_default();
                let by = match text("how") {
                    "advertised" => discovery::Teller::Advertised {
                        on: Interface::new(text("on")),
                        from: text("from").parse().ok()?,
                        mac,
                        on_link: told["on_link"].as_bool().unwrap_or(false),
                        autonomous: told["autonomous"].as_bool().unwrap_or(false),
                        managed: told["managed"].as_bool().unwrap_or(false),
                        router: told["default_router"].as_bool().unwrap_or(false),
                        preferred: told["preferred_in_seconds"]
                            .as_u64()
                            .map(|left| now + Duration::from_secs(left)),
                        valid: told["valid_in_seconds"]
                            .as_u64()
                            .and_then(|left| now.checked_add(Duration::from_secs(left))),
                    },
                    "reported" => discovery::Teller::Reported {
                        by: discovery::Reporter::plugin(text("by"), ""),
                        interface: text("interface").into(),
                        mac,
                        advertised: told["advertised"].as_bool(),
                    },
                    "own" => discovery::Teller::Own {
                        on: Interface::new(text("on")),
                    },
                    _ => return None,
                };
                Some(discovery::Told {
                    by,
                    first_seen: now,
                    last_seen: now,
                    expires: Some(later),
                })
            })
            .collect();
        prefixes.insert(of, discovery::Prefix { network: of, told });
    }
    Ok((
        Snapshot {
            generation: 0,
            hosts,
            prefixes: Arc::new(prefixes),
        },
        given,
    ))
}

/// What each filter of each task says about each address of the hosts matching the query: a MAC, an
/// address, one of a host's names, or a name a task gives it.
pub fn explain(
    config: &Config,
    snapshot: &Snapshot,
    given: &Given,
    query: &str,
) -> Result<String, String> {
    let (_, trace) = desired::traced(config, snapshot, given);
    let query = query.trim();
    let wanted: Vec<&Host> = if let Ok(mac) = query.parse::<Mac>() {
        snapshot
            .hosts
            .get(&mac)
            .map(|host| &**host)
            .into_iter()
            .collect()
    } else if let Ok(ip) = query.parse::<IpAddr>() {
        snapshot
            .hosts
            .values()
            .filter(|host| host.addresses.contains_key(&ip))
            .map(|host| &**host)
            .collect()
    } else {
        let name = HostName::clean(query);
        let full = query.trim_end_matches('.').to_ascii_lowercase();
        snapshot
            .hosts
            .values()
            .filter(|host| {
                name.as_ref()
                    .is_some_and(|name| host.names.contains_key(name))
                    || host.addresses.keys().any(|ip| {
                        trace
                            .of(host.mac, *ip)
                            .iter()
                            .any(|taken| taken.name.trim_end_matches('.') == full)
                    })
            })
            .map(|host| &**host)
            .collect()
    };
    if wanted.is_empty() {
        return Err(format!(
            "none of the {} hosts the running ipv6ddns knows is {query}: give a host's MAC, address or name",
            snapshot.hosts.len()
        ));
    }
    let mut out = String::new();
    for (i, host) in wanted.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let names: Vec<&str> = host.names.keys().map(HostName::as_str).collect();
        let _ = writeln!(
            out,
            "{}{}: {} addresses",
            host.mac,
            if names.is_empty() {
                String::new()
            } else {
                format!(" {}", names.join(", "))
            },
            host.addresses.len()
        );
        let width = host
            .addresses
            .keys()
            .map(|ip| ip.to_string().len())
            .max()
            .unwrap_or(0);
        for (name, task) in &config.tasks {
            if task.hosts.is_empty() {
                let _ = writeln!(out, "    task {name}: no filter, so no host");
                continue;
            }
            let _ = writeln!(out, "    task {name}:");
            for (n, filter) in task.hosts.iter().enumerate() {
                let _ = writeln!(out, "        filter {}:", n + 1);
                for address in host.addresses.values() {
                    let said = match desired::verdict(filter, host, address, snapshot, given) {
                        None => {
                            let names: Vec<&str> = trace
                                .of(host.mac, address.ip)
                                .into_iter()
                                .filter(|taken| taken.task == *name)
                                .map(|taken| taken.name.as_str())
                                .collect();
                            if names.is_empty() {
                                "takes".to_string()
                            } else {
                                format!("takes  → {}", names.join(", "))
                            }
                        }
                        Some(why) => format!("leaves: {why}"),
                    };
                    let _ = writeln!(
                        out,
                        "            {:<width$}  {said}",
                        address.ip.to_string()
                    );
                }
            }
        }
    }
    Ok(out)
}

/// `--explain`: fetches the hosts from the running ipv6ddns, and says what the configuration's
/// tasks make of those matching the query.
pub async fn run(config: &Config, query: &str) -> Result<String, String> {
    let status = fetch(config).await?;
    let (snapshot, given) = read(&status, config)?;
    explain(config, &snapshot, &given, query)
}

#[cfg(test)]
mod tests {
    use config::Sources;

    use super::*;

    const CONFIG: &str = r#"
listeners:
  web:
    listen:
      - http://0.0.0.0:8080
      - http://192.168.1.2:8081
  lan:
    listen:
      - http://[::]:9090
web:
  listeners:
    - web
    - lan
plugins:
  router:
    type: mikrotik
    address: 192.168.1.1
    username: u
    password: p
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
      - mac: 00:11:22:33:44:55
        address:
          seen:
            - reported:
                by: mikrotik
                from: leases
    names:
      lan:
        - nas
  everyone:
    hosts:
      - address:
          type:
            - ula
    names:
      lan:
        - "{hostname}"
"#;

    fn config() -> Config {
        config::load(CONFIG, &Sources::none()).unwrap()
    }

    #[test]
    fn the_running_instance_is_asked_at_each_entry_of_its_web_server() {
        assert_eq!(
            urls(&config()),
            [
                "http://127.0.0.1:8080/status.json",
                "http://192.168.1.2:8081/status.json",
                "http://[::1]:9090/status.json",
            ]
        );
    }

    #[tokio::test]
    async fn a_web_server_written_as_networks_is_asked_at_this_machines_addresses_in_them() {
        let of = |network: &str| {
            let text = CONFIG
                .replace("http://0.0.0.0:8080", network)
                .replace("      - http://192.168.1.2:8081\n", "")
                .replace("http://[::]:9090", "http://198.51.100.0/24:9090");
            config::load(&text, &Sources::none()).unwrap()
        };
        // On every system that has a loopback, it reaches this machine.
        let loopback = crate::listen::machine()
            .iter()
            .any(|local| local.ip == IpAddr::from([127, 0, 0, 1]));
        if loopback {
            assert_eq!(
                urls(&of("http://127.0.0.0/8:8080")),
                ["http://127.0.0.1:8080/status.json"]
            );
        }
        let error = fetch(&of("http://192.0.2.0/24:8080")).await.unwrap_err();
        assert!(
            error.contains("are networks that hold none of this machine's addresses"),
            "{error}"
        );
    }

    #[test]
    fn the_networks_are_read_back_with_who_told_of_each() {
        let status = serde_json::json!({
            "hosts": [],
            "networks": [
                {"network": "2001:db8:b::/64", "told": [
                    {"how": "reported", "by": "backup", "interface": "lan", "advertised": true, "mac": "00:11:22:33:44:01"},
                ]},
                {"network": "2001:db8:d::/64", "told": [
                    {"how": "advertised", "on": "eth0", "from": "fe80::1", "mac": "00:11:22:33:44:01", "preferred_in_seconds": 0, "valid_in_seconds": 60},
                    {"how": "own", "on": "eth0", "mac": null},
                ]},
                {"network": "2001:db8:c::/64", "told": [
                    {"how": "reported", "by": "backup", "interface": "tunnel", "advertised": false, "mac": null},
                ]},
            ],
        });
        let (snapshot, _) = read(&status, &config()).unwrap();
        let of: Vec<String> = snapshot
            .networks_of("backup")
            .iter()
            .map(ToString::to_string)
            .collect();
        // What it reads and advertises, and what is heard from a MAC it read, but not the tunnel's.
        assert_eq!(of, ["2001:db8:b::/64", "2001:db8:d::/64"]);
        assert!(snapshot.networks_of("other").is_empty());
    }

    #[test]
    fn how_an_address_was_seen_is_read_back_as_it_was_said() {
        let config = config();
        for origin in [
            Origin::Protocol {
                protocol: Protocol::Ndp,
                way: Way::Answered,
                on: Interface::new("eth0"),
            },
            Origin::Protocol {
                protocol: Protocol::Mdns,
                way: Way::Announced,
                on: Interface::new("br-lan"),
            },
            Origin::Reported {
                by: Reporter::plugin("router", "mikrotik"),
                from: Listing::Leases,
                on: Some(Interface::new("bridge")),
            },
            Origin::Reported {
                by: Reporter::kernel(),
                from: Listing::Neighbors,
                on: None,
            },
            Origin::Own {
                on: Interface::new("eth0"),
            },
        ] {
            assert_eq!(
                super::origin(&origin.to_string(), &config),
                Some(origin.clone())
            );
        }
        assert_eq!(super::origin("smoke:signals on hill", &config), None);
    }

    fn status() -> Value {
        serde_json::json!({
            "hosts": [
                {
                    "mac": "00:11:22:33:44:55",
                    "names": [{"name": "macmini", "sources": ["mdns_reverse"]}],
                    "addresses": [
                        {"address": "2001:db8::55", "own": false, "temporary": false, "seen": ["ndp:answered on eth0"]},
                        {"address": "192.168.1.55", "own": false, "temporary": false, "seen": ["reported by router from leases"]},
                        {"address": "fd00::55", "own": false, "temporary": false, "seen": ["ndp:answered on eth0"]},
                        {"address": "fe80::55", "own": false, "temporary": false, "seen": ["ndp:answered on eth0"]},
                    ],
                    "services": [],
                },
                {
                    "mac": "00:11:22:33:44:66",
                    "names": [],
                    "addresses": [
                        {"address": "2001:db8::66", "own": false, "temporary": false, "seen": ["arp:answered on eth0"]},
                    ],
                    "services": [],
                },
            ],
            "sources": {},
        })
    }

    #[test]
    fn each_filter_says_what_it_takes_and_why_it_leaves_the_rest() {
        let config = config();
        let (snapshot, given) = read(&status(), &config).unwrap();
        let said = explain(&config, &snapshot, &given, "macmini").unwrap();
        assert_eq!(
            said,
            "\
00:11:22:33:44:55 macmini: 4 addresses
    task nas:
        filter 1:
            192.168.1.55  leaves: it is not global: type global
            2001:db8::55  takes  → nas.lan
            fd00::55      leaves: it is not global: type global
            fe80::55      leaves: it is link_local, which type doesn't ask for
        filter 2:
            192.168.1.55  takes  → nas.lan
            2001:db8::55  leaves: it was never seen reported by mikrotik from leases: seen
            fd00::55      leaves: it was never seen reported by mikrotik from leases: seen
            fe80::55      leaves: it is link_local, which type doesn't ask for
    task everyone:
        filter 1:
            192.168.1.55  leaves: it is not ula: type ula
            2001:db8::55  leaves: it is not ula: type ula
            fd00::55      takes  → macmini.lan
            fe80::55      leaves: it is link_local, which type doesn't ask for
"
        );
        // The same host, by its MAC, an address, or the name a task gives it.
        for query in ["00:11:22:33:44:55", "fd00::55", "nas.lan", "MacMini.local"] {
            assert_eq!(
                explain(&config, &snapshot, &given, query).unwrap(),
                said,
                "{query}"
            );
        }
        assert!(
            explain(&config, &snapshot, &given, "printer")
                .unwrap_err()
                .starts_with("none of the 2 hosts the running ipv6ddns knows is printer")
        );
    }

    /// A service is read back with its TXT record, which a filter asks of and a name is made of.
    #[test]
    fn a_service_is_read_back_with_its_txt_record() {
        let config = config::load(
            &CONFIG.replace(
                "  everyone:\n",
                "  printers:\n    hosts:\n      - service:\n          type: _ipp._tcp\n          txt:\n            note: \"Office*\"\n    names:\n      lan:\n        - \"{txt:note}\"\n  everyone:\n",
            ),
            &Sources::none(),
        )
        .unwrap();
        let mut status = status();
        status["hosts"][1]["services"] = serde_json::json!([{
            "type": "_ipp._tcp",
            "instance": "Printer",
            "port": 631,
            "host": "printer.local",
            "txt": {"note": "Office 2", "duplex": null},
            "on": ["eth0"],
        }]);
        let (snapshot, given) = read(&status, &config).unwrap();
        let said = explain(&config, &snapshot, &given, "2001:db8::66").unwrap();
        assert!(
            said.contains("2001:db8::66  takes  → office-2.lan"),
            "{said}"
        );
    }

    #[tokio::test]
    async fn a_running_instance_that_doesn_t_answer_or_no_web_server_is_an_error() {
        let none = config::load(
            "zones:\n  lan:\n    provider: technitium\n    url: http://192.168.1.2:5380\n    token: t\n    zone: lan\n",
            &Sources::none(),
        )
        .unwrap();
        assert!(fetch(&none).await.unwrap_err().contains("no web server"));
        // A port nothing listens on: refused at once.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let closed = config::load(
            &format!("listeners:\n  web:\n    listen:\n      - http://127.0.0.1:{port}\nweb:\n  listeners:\n    - web\n"),
            &Sources::none(),
        )
        .unwrap();
        let error = run(&closed, "macmini").await.unwrap_err();
        assert!(
            error.starts_with("can't get the hosts from the running ipv6ddns: http://127.0.0.1:"),
            "{error}"
        );
    }
}
