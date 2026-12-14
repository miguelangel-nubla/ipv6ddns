//! `/metrics`, for Prometheus: every value is read from the state when it is asked for, so
//! nothing is counted apart, and the text is written here, as the format is a line a value.

use std::fmt::Write as _;
use std::time::{SystemTime, UNIX_EPOCH};

use tokio::time::Instant;

use crate::app::State;

/// A value of a label, as the format takes it.
fn escaped(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
}

fn labels(pairs: &[(&str, &str)]) -> String {
    let all: Vec<String> = pairs
        .iter()
        .map(|(name, value)| format!("{name}=\"{}\"", escaped(value)))
        .collect();
    format!("{{{}}}", all.join(","))
}

/// The metrics of the state as it is now.
pub fn metrics(state: &State) -> String {
    let mut out = String::new();
    let (now, wall) = (
        Instant::now(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs()),
    );
    // The second of the wall's clock that a moment of this program's was.
    let at = |moment: Instant| wall.saturating_sub(now.saturating_duration_since(moment).as_secs());
    let metric =
        |out: &mut String, name: &str, kind: &str, help: &str, values: Vec<(String, String)>| {
            let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
            for (of, value) in values {
                let _ = writeln!(out, "{name}{of} {value}");
            }
        };

    // Each name of a zone at a provider.
    let mut names = Vec::new();
    for (zone, (provider, status)) in &state.zones {
        for name in &status.borrow().names {
            names.push((
                labels(&[
                    ("provider", provider),
                    ("zone", zone),
                    ("hostname", name.name.as_str()),
                ]),
                (zone.clone(), *provider),
                name.clone(),
            ));
        }
    }
    metric(
        &mut out,
        "ipv6ddns_hostname_addresses",
        "gauge",
        "The addresses a host name has.",
        names
            .iter()
            .map(|(of, _, name)| (of.clone(), name.wanted.len().to_string()))
            .collect(),
    );
    let mut by_result = Vec::new();
    for (_, (zone, provider), name) in &names {
        let of = |result: &str| {
            labels(&[
                ("provider", provider),
                ("zone", zone),
                ("hostname", name.name.as_str()),
                ("result", result),
            ])
        };
        // The reconciler counts an update each time, and a failure at most once of each.
        by_result.push((of("success"), (name.updates - name.failures).to_string()));
        by_result.push((of("failure"), name.failures.to_string()));
    }
    metric(
        &mut out,
        "ipv6ddns_hostname_updates_total",
        "counter",
        "The updates of a host name's records, by result.",
        by_result,
    );
    metric(
        &mut out,
        "ipv6ddns_hostname_last_update_failed",
        "gauge",
        "1 when the last update of a host name failed.",
        names
            .iter()
            .map(|(of, _, name)| (of.clone(), u8::from(name.error.is_some()).to_string()))
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_hostname_last_success_timestamp_seconds",
        "gauge",
        "When a host name's records were last updated.",
        names
            .iter()
            .filter_map(|(of, _, name)| Some((of.clone(), at(name.updated?).to_string())))
            .collect(),
    );

    let sources: Vec<(String, sources::Status)> = state
        .sources
        .iter()
        .map(|(name, (_, status))| (name.clone(), status.borrow().clone()))
        .collect();
    metric(
        &mut out,
        "ipv6ddns_source_addresses",
        "gauge",
        "The addresses a source gives.",
        sources
            .iter()
            .map(|(name, status)| {
                (
                    labels(&[("source", name)]),
                    status.addresses.len().to_string(),
                )
            })
            .collect(),
    );
    let mut runs = Vec::new();
    for (name, status) in &sources {
        runs.push((
            labels(&[("source", name), ("result", "success")]),
            // A source counts a failure only of what it asked, and push sources only ask.
            (status.asked - status.failed).to_string(),
        ));
        runs.push((
            labels(&[("source", name), ("result", "failure")]),
            status.failed.to_string(),
        ));
    }
    metric(
        &mut out,
        "ipv6ddns_source_runs_total",
        "counter",
        "The runs of a source, by result.",
        runs,
    );
    metric(
        &mut out,
        "ipv6ddns_source_last_success_timestamp_seconds",
        "gauge",
        "When a source last ran without an error.",
        sources
            .iter()
            .filter_map(|(name, status)| {
                Some((
                    labels(&[("source", name)]),
                    status.last_success?.to_string(),
                ))
            })
            .collect(),
    );

    let resolvers: Vec<(String, serde_json::Value, usize)> = state
        .resolvers
        .iter()
        .map(|(name, runtime)| (name.clone(), runtime.status(), runtime.sockets()))
        .collect();
    metric(
        &mut out,
        "ipv6ddns_resolver_serving",
        "gauge",
        "1 while a resolver has a socket open.",
        resolvers
            .iter()
            .map(|(name, _, sockets)| {
                (
                    labels(&[("resolver", name)]),
                    u8::from(*sockets > 0).to_string(),
                )
            })
            .collect(),
    );
    let mut queries = Vec::new();
    let mut zone_names = Vec::new();
    let mut zone_records = Vec::new();
    let mut updates = Vec::new();
    let mut upstream = Vec::new();
    let mut forward = Vec::new();
    for (name, status, _) in &resolvers {
        for (kind, count) in status["queries"].as_object().into_iter().flatten() {
            queries.push((
                labels(&[("resolver", name), ("kind", kind)]),
                count.to_string(),
            ));
        }
        for zone in status["zones"].as_array().into_iter().flatten() {
            let of = labels(&[
                ("resolver", name),
                ("zone", zone["zone"].as_str().unwrap_or_default()),
            ]);
            zone_names.push((of.clone(), zone["names"].to_string()));
            zone_records.push((of, zone["records"].to_string()));
        }
        for (key, of) in status["keys"].as_object().into_iter().flatten() {
            for result in ["applied", "refused"] {
                updates.push((
                    labels(&[("resolver", name), ("key", key), ("result", result)]),
                    of[result].to_string(),
                ));
            }
        }
        for server in status["upstream"].as_array().into_iter().flatten() {
            upstream.push((
                labels(&[
                    ("resolver", name),
                    ("upstream", server["server"].as_str().unwrap_or_default()),
                ]),
                server["failures"].to_string(),
            ));
        }
        for domain in status["forward"].as_array().into_iter().flatten() {
            for server in domain["upstream"].as_array().into_iter().flatten() {
                forward.push((
                    labels(&[
                        ("resolver", name),
                        ("domain", domain["domain"].as_str().unwrap_or_default()),
                        ("upstream", server["server"].as_str().unwrap_or_default()),
                    ]),
                    server["failures"].to_string(),
                ));
            }
        }
    }
    metric(
        &mut out,
        "ipv6ddns_resolver_queries_total",
        "counter",
        "The queries a resolver answered, by kind: local, nodata, forwarded, cached, blocked, refused, servfail.",
        queries,
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_cache_entries",
        "gauge",
        "The answers of the upstream servers a resolver keeps, in its cache.",
        resolvers
            .iter()
            .map(|(name, status, _)| {
                (
                    labels(&[("resolver", name)]),
                    status["cache_entries"].to_string(),
                )
            })
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_cache_prefetches_total",
        "counter",
        "The cached answers a resolver asked upstream again, in the last tenth of their TTL, while it answered from the cache.",
        resolvers
            .iter()
            .map(|(name, status, _)| {
                (
                    labels(&[("resolver", name)]),
                    status["cache_prefetches"].to_string(),
                )
            })
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_cache_stale_answers_total",
        "counter",
        "The answers a resolver told stale, after their TTL ended, by reason: failure, timeout, at_once.",
        resolvers
            .iter()
            .flat_map(|(name, status, _)| {
                status["cache_stale_answers"]
                    .as_object()
                    .into_iter()
                    .flatten()
                    .map(|(reason, count)| {
                        (
                            labels(&[("resolver", name), ("reason", reason)]),
                            count.to_string(),
                        )
                    })
                    .collect::<Vec<_>>()
            })
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_zone_names",
        "gauge",
        "The names of a resolver's zone that its tasks have addresses for.",
        zone_names,
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_zone_records",
        "gauge",
        "The records written in a resolver's zone, in the configuration.",
        zone_records,
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_updates_total",
        "counter",
        "The dynamic updates a key of a resolver sent, by result: applied, refused.",
        updates,
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_upstream_failures_total",
        "counter",
        "The queries an upstream server of a resolver didn't answer in time.",
        upstream,
    );
    metric(
        &mut out,
        "ipv6ddns_resolver_forward_failures_total",
        "counter",
        "The queries a server of a domain a resolver forwards didn't answer in time.",
        forward,
    );

    let lists: Vec<(String, crate::blocklists::Loaded)> = state
        .blocklists
        .iter()
        .map(|(name, loaded)| (labels(&[("blocklist", name)]), loaded.borrow().clone()))
        .collect();
    metric(
        &mut out,
        "ipv6ddns_blocklist_names",
        "gauge",
        "The names a blocklist has now: 0 before its first download, without a copy.",
        lists
            .iter()
            .map(|(of, loaded)| (of.clone(), loaded.list.len().to_string()))
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_blocklist_last_success_timestamp_seconds",
        "gauge",
        "When a blocklist was last downloaded, or found unchanged.",
        lists
            .iter()
            .filter_map(|(of, loaded)| Some((of.clone(), loaded.last_success?.to_string())))
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_blocklist_last_refresh_failed",
        "gauge",
        "1 when the last download of a blocklist failed.",
        lists
            .iter()
            .map(|(of, loaded)| {
                (
                    of.clone(),
                    u8::from(loaded.last_error.is_some()).to_string(),
                )
            })
            .collect(),
    );

    metric(
        &mut out,
        "ipv6ddns_certificate_expiry_timestamp_seconds",
        "gauge",
        "When a certificate ends.",
        state
            .certificates
            .iter()
            .filter_map(|certificate| {
                Some((
                    labels(&[("certificate", &certificate.name)]),
                    certificate.shown()?.not_after.to_string(),
                ))
            })
            .collect(),
    );

    let got: Vec<(String, crate::certs::Getting)> = state
        .certificates
        .iter()
        .filter(|certificate| certificate.is_got())
        .map(|certificate| {
            (
                labels(&[("certificate", &certificate.name)]),
                certificate
                    .getting
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clone(),
            )
        })
        .collect();
    metric(
        &mut out,
        "ipv6ddns_certificate_last_renewal_failed",
        "gauge",
        "1 when the last attempt to get a certificate failed.",
        got.iter()
            .map(|(of, getting)| (of.clone(), u8::from(getting.error.is_some()).to_string()))
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_certificate_next_attempt_timestamp_seconds",
        "gauge",
        "When a certificate is asked for next, after an attempt that failed.",
        got.iter()
            .filter_map(|(of, getting)| Some((of.clone(), getting.next_attempt?.to_string())))
            .collect(),
    );
    // The program itself, where the system tells: both should stay level over days.
    #[cfg(target_os = "linux")]
    {
        let memory = resident();
        metric(
            &mut out,
            "process_resident_memory_bytes",
            "gauge",
            "The memory the program has in use.",
            memory
                .map(|bytes| (String::new(), bytes.to_string()))
                .into_iter()
                .collect(),
        );
        let files = std::fs::read_dir("/proc/self/fd").ok().map(Iterator::count);
        metric(
            &mut out,
            "process_open_fds",
            "gauge",
            "The files and sockets the program has open.",
            files
                .map(|open| (String::new(), open.to_string()))
                .into_iter()
                .collect(),
        );
    }
    let snapshot = state.hosts.now();
    metric(
        &mut out,
        "ipv6ddns_discovered_hosts",
        "gauge",
        "The hosts the discovery has.",
        vec![(String::new(), snapshot.hosts.len().to_string())],
    );
    let addresses: usize = snapshot
        .hosts
        .values()
        .map(|host| host.addresses.len())
        .sum();
    metric(
        &mut out,
        "ipv6ddns_discovered_addresses",
        "gauge",
        "The addresses of the hosts the discovery has.",
        vec![(String::new(), addresses.to_string())],
    );
    // What the discovery sent and received, by interface and protocol: a DNS server is reached
    // by no interface of its own.
    let traffic = state.traffic.report();
    let of = |on: &Option<String>, protocol: discovery::Protocol| {
        labels(&[
            ("interface", on.as_deref().unwrap_or("")),
            ("protocol", protocol.name()),
        ])
    };
    metric(
        &mut out,
        "ipv6ddns_discovery_packets_sent_total",
        "counter",
        "The packets the discovery sent, by interface and protocol.",
        traffic
            .each
            .iter()
            .map(|(on, protocol, counts)| (of(on, *protocol), counts.sent.to_string()))
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_discovery_packets_received_total",
        "counter",
        "The packets the discovery received, by interface and protocol.",
        traffic
            .each
            .iter()
            .map(|(on, protocol, counts)| (of(on, *protocol), counts.received.to_string()))
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_discovery_busiest_second_packets",
        "gauge",
        "The most packets the discovery sent in one second since it started, of all protocols.",
        vec![(String::new(), traffic.all.busiest_second.to_string())],
    );
    // The guard's alarms that go on, of each kind, and its alarms sent to each target.
    let guarded = std::sync::Arc::clone(&state.guarded.borrow());
    metric(
        &mut out,
        "ipv6ddns_guard_alarms",
        "gauge",
        "The guard's alarms that go on, by kind: none of a guard that doesn't run.",
        if guarded.enabled {
            discovery::guard::Kind::ALL
                .iter()
                .map(|kind| {
                    let active = guarded
                        .alarms
                        .iter()
                        .filter(|alarm| alarm.kind == *kind && alarm.active)
                        .count();
                    (labels(&[("kind", kind.name())]), active.to_string())
                })
                .collect()
        } else {
            Vec::new()
        },
    );
    let deliveries = state.deliveries.now();
    metric(
        &mut out,
        "ipv6ddns_alerts_sent_total",
        "counter",
        "The alarms sent, by target, as it is written without what is secret.",
        deliveries
            .iter()
            .map(|of| (labels(&[("to", &of.told)]), of.sent.to_string()))
            .collect(),
    );
    metric(
        &mut out,
        "ipv6ddns_alerts_failed_total",
        "counter",
        "The alarms given up after their tries, by target.",
        deliveries
            .iter()
            .map(|of| (labels(&[("to", &of.told)]), of.failed.to_string()))
            .collect(),
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_label_is_written_as_the_format_takes_it() {
        assert_eq!(
            labels(&[("source", "wan"), ("result", "a \"b\" \\ c\nd")]),
            "{source=\"wan\",result=\"a \\\"b\\\" \\\\ c\\nd\"}"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_name_without_an_address_yet_has_0_of_them() {
        use std::sync::Arc;
        let mut state = State::empty();
        let name = crate::reconcile::NameStatus {
            name: "www.example.com".parse().unwrap(),
            tasks: vec!["web".into()],
            wanted: Vec::new(),
            error: None,
            updated: None,
            updates: 0,
            failures: 0,
            due: None,
            waits: None,
            writing: false,
        };
        let zone = crate::zone::ZoneStatus {
            zone: Some("example.com".parse().unwrap()),
            error: None,
            names: vec![name],
        };
        state.zones.insert(
            "public".into(),
            ("cloudflare", tokio::sync::watch::channel(Arc::new(zone)).1),
        );
        let text = metrics(&state);
        let line = text
            .lines()
            .find(|line| line.starts_with("ipv6ddns_hostname_addresses{"))
            .unwrap_or_else(|| panic!("{text}"));
        assert!(
            line.contains("hostname=\"www.example.com\"") && line.ends_with("} 0"),
            "{line}"
        );
    }

    #[tokio::test]
    async fn every_metric_has_its_help_and_its_type_and_each_value_is_a_line() {
        let text = metrics(&State::empty());
        assert!(text.contains("# HELP ipv6ddns_hostname_addresses The addresses a host name has.\n# TYPE ipv6ddns_hostname_addresses gauge\n"));
        assert!(text.contains("ipv6ddns_discovered_hosts 0\n"));
        assert!(text.contains("ipv6ddns_discovery_busiest_second_packets 0\n"));
        let (helps, types) = (
            text.matches("# HELP ").count(),
            text.matches("# TYPE ").count(),
        );
        let own = if cfg!(target_os = "linux") { 2 } else { 0 };
        assert_eq!((helps, types), (31 + own, 31 + own));
        for line in text.lines().filter(|line| !line.starts_with('#')) {
            assert!(
                line.rsplit_once(' ')
                    .is_some_and(|(_, value)| value.parse::<f64>().is_ok()),
                "{line}"
            );
        }
    }

    #[tokio::test]
    async fn the_values_are_those_of_the_sources_the_names_and_the_certificates() {
        use std::sync::Arc;
        use tokio::sync::watch;
        let mut state = State::empty();
        let source = sources::Status {
            addresses: [
                "203.0.113.5".parse().unwrap(),
                "2001:db8::5".parse().unwrap(),
            ]
            .into(),
            ..sources::Status::default()
        };
        state
            .sources
            .insert("wan".into(), ("http", watch::channel(source).1));
        let name = crate::reconcile::NameStatus {
            name: "nas.lan.example.com".parse().unwrap(),
            tasks: vec!["lan".into()],
            wanted: vec![
                "2001:db8::1".parse().unwrap(),
                "192.168.1.9".parse().unwrap(),
            ],
            error: None,
            updated: None,
            updates: 3,
            failures: 1,
            due: None,
            waits: None,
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
        let mut files = crate::certs::testing::write(
            &crate::certs::testing::folder("metrics"),
            "fullchain",
            &["dns.example.com"],
        );
        files.acme = Some(
            serde_json::from_value(serde_json::json!({
                "names": ["dns"],
                "zone": "public",
            }))
            .unwrap(),
        );
        let certificate = crate::certs::Cert::new("dns", &files).unwrap();
        {
            let mut getting = certificate.getting.lock().unwrap();
            getting.error = Some("the authority answered 429".into());
            getting.next_attempt = Some(1_800_000_000);
        }
        let not_after = certificate.shown().unwrap().not_after;
        state.certificates = vec![certificate];

        let text = metrics(&state);
        for line in [
            "ipv6ddns_source_addresses{source=\"wan\"} 2\n".to_string(),
            "ipv6ddns_hostname_addresses{provider=\"technitium\",zone=\"lan\",hostname=\"nas.lan.example.com\"} 2\n".to_string(),
            format!("ipv6ddns_certificate_expiry_timestamp_seconds{{certificate=\"dns\"}} {not_after}\n"),
            "ipv6ddns_certificate_last_renewal_failed{certificate=\"dns\"} 1\n".to_string(),
            "ipv6ddns_certificate_next_attempt_timestamp_seconds{certificate=\"dns\"} 1800000000\n".to_string(),
        ] {
            assert!(text.contains(&line), "{line}in\n{text}");
        }
    }
}

/// The memory the program has resident, in bytes: `VmRSS` of /proc/self/status, in kB
/// whatever the kernel's page size (16 KiB on a Raspberry Pi 5, 64 KiB on some ppc64le).
#[cfg(target_os = "linux")]
pub fn resident() -> Option<u64> {
    vm_rss(&std::fs::read_to_string("/proc/self/status").ok()?)
}

#[cfg(any(target_os = "linux", test))]
fn vm_rss(status: &str) -> Option<u64> {
    let line = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))?;
    let kb = line.split_whitespace().next()?.parse::<u64>().ok()?;
    Some(kb * 1024)
}

#[cfg(test)]
mod resident_tests {
    #[test]
    fn the_resident_memory_is_read_in_kb_whatever_the_page_size() {
        let status = "Name:\tipv6ddns\nVmHWM:\t   9000 kB\nVmRSS:\t   4096 kB\nThreads:\t3\n";
        assert_eq!(super::vm_rss(status), Some(4096 * 1024));
        assert_eq!(super::vm_rss("Name:\tx\n"), None);
    }
}
