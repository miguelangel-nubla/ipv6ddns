//! A MikroTik router, over its API: its IPv6 neighbors, its ARP table, its DHCP server's leases,
//! and with `own_addresses` its own addresses.

use std::time::{Duration, Instant};

use routers::routeros::{Connection, RouterOs, Row};
use routers::tls;
use serde::Deserialize;
use tokio::time::timeout;
use tracing::warn;
use values::Secret;

use crate::own::{Listed, OwnAddresses, assign};
use crate::parse::linux::link_local;
use crate::{Error, Lease, Neighbor, Report, Source, address, host_and_port, mac};

/// How to reach a MikroTik router.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The router's host name or address, with an optional port. The API port is 8728, or 8729 with
    /// TLS.
    pub address: String,
    /// A user that may use the API; a group with only the `read` and `api` policies is enough.
    pub username: String,
    /// The user's password.
    pub password: Secret,
    /// Whether to use the API over TLS (the router's `api-ssl` service).
    #[serde(default)]
    pub tls: bool,
    /// The SHA-256 fingerprint of the router's certificate; any other certificate is refused.
    /// Without it, the certificate must be one the system trusts.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// Also read the router's own addresses, from `/ip/address` and `/ipv6/address`, with `enabled:
    /// true`. Each is placed at its interface's MAC.
    #[serde(default)]
    pub own_addresses: Option<OwnAddresses>,
}

impl Settings {
    /// What the types can't express: reported at its key.
    pub fn check(&self) -> Result<(), String> {
        if let Some(own) = &self.own_addresses {
            own.check()?;
        }
        if let Some(fingerprint) = &self.tls_fingerprint {
            tls::fingerprint(fingerprint).map_err(|error| format!("tls_fingerprint: {error}"))?;
            if !self.tls {
                return Err("tls_fingerprint: it checks a certificate, but tls is off: write tls: true too, or the password is sent unencrypted".into());
            }
        }
        if self.address.trim().is_empty() || self.username.trim().is_empty() {
            return Err("address: it and username can't be empty".into());
        }
        Ok(())
    }

    fn client(&self) -> RouterOs {
        let (host, address) = host_and_port(&self.address, if self.tls { 8729 } else { 8728 });
        let pinned = self
            .tls_fingerprint
            .as_deref()
            .and_then(|fingerprint| tls::fingerprint(fingerprint).ok());
        RouterOs {
            address,
            host,
            username: self.username.clone(),
            password: self.password.clone(),
            tls: self.tls.then_some(pinned),
        }
    }
}

/// The neighbors in the rows of `/ipv6/neighbor/print` or `/ip/arp/print`: those the router
/// confirmed recently. It keeps a departed host's row as stale for a long time; reported at every
/// reading, it would never expire here. It also lists the groups it is in, which aren't hosts.
pub fn neighbors(rows: &[Row]) -> Vec<Neighbor> {
    rows.iter()
        .filter_map(|row| {
            let status = row.get("status").map(String::as_str).unwrap_or_default();
            if ["stale", "failed", "incomplete"].contains(&status) {
                return None;
            }
            Some(Neighbor {
                mac: mac(row.get("mac-address")?)?,
                ip: address(row.get("address")?)?,
            })
        })
        .collect()
}

/// The leases in the rows of `/ip/dhcp-server/lease/print`: those a host holds now.
pub fn leases(rows: &[Row]) -> Vec<Lease> {
    rows.iter()
        .filter(|row| row.get("status").is_some_and(|status| status == "bound"))
        .filter_map(|row| {
            let either = |first: &str, second: &str| row.get(first).or_else(|| row.get(second));
            let mac = mac(either("active-mac-address", "mac-address")?)?;
            Some(Lease {
                mac: Some(mac),
                ip: either("active-address", "address").and_then(|ip| address(ip)),
                name: row
                    .get("host-name")
                    .filter(|name| !name.is_empty())
                    .cloned(),
            })
        })
        .collect()
}

/// The router's own addresses, from the rows of `/interface/print`, `/ip/address/print` and
/// `/ipv6/address/print`: each at its interface's MAC, which WireGuard and PPPoE interfaces don't
/// have. Left out: what the router marks `invalid`, such as a VRRP address on a backup, or
/// `disabled`, a loopback's, and link-local addresses, which every link has alike. Each has its
/// network's length, and an IPv6 one whether the router advertises it.
pub fn own(interfaces: &[Row], addresses: &[Row]) -> Vec<Listed> {
    let interface = |name: &str| {
        interfaces
            .iter()
            .find(|row| row.get("name").is_some_and(|n| n == name))
    };
    addresses
        .iter()
        .filter(|row| {
            ["invalid", "disabled"]
                .iter()
                .all(|flag| row.get(*flag).is_none_or(|value| value != "true"))
        })
        .filter_map(|row| {
            let name = row.get("interface")?;
            let of = interface(name);
            if of.is_some_and(|of| of.get("type").is_some_and(|kind| kind == "loopback")) {
                return None;
            }
            let (text, length) = match row.get("address")?.split_once('/') {
                Some((text, length)) => (text, length.parse::<u8>().ok()),
                None => (row.get("address")?.as_str(), None),
            };
            let ip = address(text)?;
            if link_local(ip) {
                return None;
            }
            Some(Listed {
                prefix_len: length,
                // For an IPv6 address only: whether the router advertises its network.
                advertised: row.get("advertise").map(|value| value == "true"),
                interface: name.clone(),
                mac: of
                    .and_then(|of| of.get("mac-address"))
                    .and_then(|text| mac(text))
                    .filter(|m| !m.is_zero()),
                ip,
            })
        })
        .collect()
}

/// What is read from a router: its neighbors of each family, and its DHCP server's leases.
const TABLES: [&str; 3] = [
    "/ipv6/neighbor/print",
    "/ip/arp/print",
    "/ip/dhcp-server/lease/print",
];

/// What is also read with `own_addresses`.
const OWN: [&str; 3] = [
    "/interface/print",
    "/ip/address/print",
    "/ipv6/address/print",
];

/// How long a connection waits for the next reading before it is closed instead of used again. A
/// firewall between here and the router forgets a connection that is quiet for long, and readings
/// that far apart log in seldom anyway.
const KEEP: Duration = Duration::from_secs(300);
/// How long a kept connection may take to answer a reading before a new one is opened instead: a
/// router that went away without closing it never answers.
const KEPT_ANSWER: Duration = Duration::from_secs(10);

/// A MikroTik router, read over its API.
pub struct Mikrotik {
    client: RouterOs,
    /// The `own_addresses` settings, when it is on.
    own: Option<OwnAddresses>,
    /// The tables the router refused at the last reading, already reported.
    refused: std::collections::BTreeSet<&'static str>,
    /// The last reading's connection and when it ended, for the next reading. RouterOS writes a
    /// user's last login time to its flash at every login, so a reading a minute wears the flash
    /// with two sectors each (measured on RouterOS 7.24); a command on an open connection writes
    /// none.
    kept: Option<(Connection, Instant)>,
    /// [`KEEP`] and [`KEPT_ANSWER`], which a test shortens.
    keep: Duration,
    kept_answer: Duration,
}

impl Mikrotik {
    pub fn new(settings: &Settings) -> Self {
        Self {
            client: settings.client(),
            own: settings.own_addresses.clone().filter(|own| own.enabled),
            refused: std::collections::BTreeSet::new(),
            kept: None,
            keep: KEEP,
            kept_answer: KEPT_ANSWER,
        }
    }
}

/// What a router answered to a reading's commands.
struct Asked {
    /// Each of [`TABLES`].
    tables: Vec<(&'static str, Result<Vec<Row>, String>)>,
    /// The three of [`OWN`], or the note of the one that failed: `None` when they weren't asked.
    own: Option<Result<Vec<Vec<Row>>, String>>,
}

/// Asks a reading's commands, and with `own` those of the router's own addresses unless every
/// table failed.
async fn ask(connection: &mut Connection, own: bool) -> Asked {
    let mut tables = Vec::new();
    for command in TABLES {
        tables.push((command, connection.ask(&[command]).await));
    }
    let mut asked = Asked { tables, own: None };
    if !own || asked.tables.iter().all(|(_, rows)| rows.is_err()) {
        return asked;
    }
    let mut rows = Vec::new();
    for command in OWN {
        match connection.ask(&[command]).await {
            Ok(table) => rows.push(table),
            Err(error) => {
                asked.own = Some(Err(format!(
                    "own_addresses: {command} couldn't be read, so the router's own addresses aren't reported: {error}"
                )));
                return asked;
            }
        }
    }
    asked.own = Some(Ok(rows));
    asked
}

#[async_trait::async_trait]
impl Source for Mikrotik {
    async fn read(&mut self) -> Result<Report, Error> {
        let own = self.own.is_some();
        // The kept connection is taken out while it is used, so a reading that is abandoned
        // halfway, as at the plugin's deadline, closes it. What it answered counts only when it is
        // still usable after: if it broke at any command, as after the router restarted, the whole
        // reading is asked again on a new one, which a reading allows since it changes nothing.
        if let Some((mut connection, used)) = self.kept.take()
            && used.elapsed() < self.keep
            && let Ok(asked) = timeout(self.kept_answer, ask(&mut connection, own)).await
            && connection.usable()
        {
            self.kept = Some((connection, Instant::now()));
            return self.report(asked);
        }
        let mut connection = self.client.connect().await.map_err(Error)?;
        let asked = ask(&mut connection, own).await;
        if connection.usable() {
            self.kept = Some((connection, Instant::now()));
        }
        self.report(asked)
    }
}

impl Mikrotik {
    /// The report of what the router answered.
    fn report(&mut self, asked: Asked) -> Result<Report, Error> {
        // A table the router refuses, such as IPv6 neighbors when its package is off, counts as
        // empty, and the others are still read: the reading fails only when all three fail, as a
        // broken connection fails each. Each refusal is reported once while it lasts.
        let Asked {
            tables: mut asked,
            own,
        } = asked;
        if asked.iter().all(|(_, rows)| rows.is_err()) {
            self.refused.clear();
            let (_, error) = asked.swap_remove(0);
            return Err(Error(error.err().unwrap_or_default()));
        }
        let tables: Vec<Vec<Row>> = asked
            .into_iter()
            .map(|(command, rows)| match rows {
                Ok(rows) => {
                    self.refused.remove(command);
                    rows
                }
                Err(error) => {
                    if self.refused.insert(command) {
                        warn!("{error}: it is treated as empty");
                    }
                    Vec::new()
                }
            })
            .collect();
        let mut neighbors = self::neighbors(&tables[0]);
        neighbors.extend(self::neighbors(&tables[1]));
        let mut report = Report {
            neighbors,
            leases: leases(&tables[2]),
            ..Report::default()
        };
        if let Some(settings) = &self.own {
            // A refused table of these is shown in the status: the router's user may lack access to
            // it.
            let own = match own {
                Some(Ok(rows)) => rows,
                Some(Err(note)) => {
                    report.notes.push(note);
                    Vec::new()
                }
                None => Vec::new(),
            };
            if let [interfaces, ip, ipv6] = own.as_slice() {
                let mut listed = self::own(interfaces, ip);
                listed.extend(self::own(interfaces, ipv6));
                let assigned = assign(listed, settings);
                report.own = Some(assigned.addresses);
                report.networks = Some(assigned.networks);
                report.notes.extend(assigned.notes);
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(fields: &[(&str, &str)]) -> Row {
        fields
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn an_own_address_tells_the_length_of_its_network_and_whether_it_is_advertised() {
        let interfaces = [row(&[
            ("name", "bridge"),
            ("type", "bridge"),
            ("mac-address", "00:11:22:33:44:01"),
        ])];
        let addresses = [
            row(&[
                ("address", "2001:db8:1::1/64"),
                ("interface", "bridge"),
                ("advertise", "true"),
            ]),
            row(&[
                ("address", "2001:db8:2::1/64"),
                ("interface", "bridge"),
                ("advertise", "false"),
            ]),
            row(&[("address", "192.168.88.1/24"), ("interface", "bridge")]),
            row(&[("address", "fe80::1/64"), ("interface", "bridge")]),
            row(&[
                ("address", "2001:db8:3::1/64"),
                ("interface", "bridge"),
                ("invalid", "true"),
            ]),
        ];
        let told: Vec<String> = own(&interfaces, &addresses)
            .iter()
            .map(|l| format!("{} {:?} {:?}", l.ip, l.prefix_len, l.advertised))
            .collect();
        assert_eq!(
            told,
            [
                "2001:db8:1::1 Some(64) Some(true)",
                "2001:db8:2::1 Some(64) Some(false)",
                "192.168.88.1 Some(24) None",
            ]
        );
    }

    #[test]
    fn the_neighbors_confirmed_lately_are_read() {
        let rows = [
            row(&[
                ("address", "fe80::2%bridge"),
                ("mac-address", "00:11:22:33:44:02"),
                ("status", "delay"),
            ]),
            row(&[
                ("address", "192.168.88.9"),
                ("mac-address", "00:11:22:33:44:09"),
            ]),
            row(&[
                ("address", "2001:db8::3"),
                ("mac-address", "00:11:22:33:44:03"),
                ("status", "stale"),
            ]),
            row(&[("address", "2001:db8::4"), ("status", "failed")]),
            row(&[
                ("address", "ff02::1"),
                ("mac-address", "33:33:00:00:00:01"),
                ("status", "noarp"),
            ]),
        ];
        let told: Vec<String> = neighbors(&rows)
            .into_iter()
            .map(|n| format!("{} {}", n.ip, n.mac))
            .collect();
        assert_eq!(
            told,
            [
                "fe80::2 00:11:22:33:44:02",
                "192.168.88.9 00:11:22:33:44:09"
            ]
        );
    }

    #[test]
    fn the_leases_held_now_are_read() {
        let rows = [
            row(&[
                ("status", "bound"),
                ("mac-address", "00:11:22:33:44:09"),
                ("address", "192.168.88.9"),
                ("active-address", "192.168.88.19"),
                ("host-name", "laptop"),
            ]),
            row(&[
                ("status", "waiting"),
                ("mac-address", "00:11:22:33:44:0a"),
                ("address", "192.168.88.10"),
                ("host-name", "gone"),
            ]),
            row(&[
                ("status", "bound"),
                ("active-mac-address", "00:11:22:33:44:0b"),
                ("address", "192.168.88.11"),
            ]),
        ];
        let told: Vec<String> = leases(&rows)
            .into_iter()
            .map(|l| format!("{:?} {:?} {:?}", l.mac.map(|m| m.to_string()), l.ip, l.name))
            .collect();
        assert_eq!(
            told,
            [
                r#"Some("00:11:22:33:44:09") Some(192.168.88.19) Some("laptop")"#,
                r#"Some("00:11:22:33:44:0b") Some(192.168.88.11) None"#,
            ]
        );
    }

    #[test]
    fn a_fingerprint_needs_tls_and_tls_changes_the_port() {
        let mut settings = Settings {
            address: "192.168.88.1".into(),
            username: "api".into(),
            password: Secret::new("x"),
            tls: false,
            tls_fingerprint: Some("ab".repeat(32)),
            own_addresses: None,
        };
        assert!(
            settings
                .check()
                .unwrap_err()
                .starts_with("tls_fingerprint: it checks a certificate")
        );
        assert_eq!(settings.client().address, "192.168.88.1:8728");
        settings.tls = true;
        assert!(settings.check().is_ok());
        let client = settings.client();
        assert_eq!(
            (client.address.as_str(), client.host.as_str()),
            ("192.168.88.1:8729", "192.168.88.1")
        );
        assert_eq!(client.tls, Some(Some([0xab; 32])));
        settings.tls_fingerprint = Some("nonsense".into());
        assert!(
            settings
                .check()
                .unwrap_err()
                .starts_with("tls_fingerprint: \"nonsense\" is not")
        );
    }

    /// A router that logs anyone in and has one ARP neighbor. It counts its logins. On its first
    /// connection it does what `then` says once it has answered the first reading's three tables.
    async fn counting(then: &'static str) -> (String, std::sync::Arc<std::sync::Mutex<usize>>) {
        use routers::routeros::{read_sentence, sentence};
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap().to_string();
        let logins = std::sync::Arc::new(std::sync::Mutex::new(0));
        let counted = std::sync::Arc::clone(&logins);
        tokio::spawn(async move {
            let mut first = true;
            let mut silent = Vec::new();
            while let Ok((mut stream, _)) = listener.accept().await {
                let then = if std::mem::take(&mut first) { then } else { "" };
                let mut answered = 0;
                while let Ok(words) = read_sentence(&mut stream).await {
                    if answered == 4 && then == "silent" {
                        break;
                    }
                    let mut answer = Vec::new();
                    match words[0].as_str() {
                        "/login" => *counted.lock().unwrap() += 1,
                        "/ip/arp/print" => answer.extend(sentence(&[
                            "!re",
                            "=address=192.168.88.9",
                            "=mac-address=00:11:22:33:44:09",
                        ])),
                        _ => {}
                    }
                    answer.extend(sentence(&["!done"]));
                    stream.write_all(&answer).await.unwrap();
                    answered += 1;
                    if answered == 4 && then == "close" {
                        break;
                    }
                }
                if then == "silent" {
                    silent.push(stream);
                }
            }
        });
        (at, logins)
    }

    fn of(address: String) -> Mikrotik {
        Mikrotik::new(&Settings {
            address,
            username: "api".into(),
            password: Secret::new("x"),
            tls: false,
            tls_fingerprint: None,
            own_addresses: None,
        })
    }

    #[tokio::test]
    async fn it_logs_in_once_for_readings_close_together() {
        let (at, logins) = counting("").await;
        let mut router = of(at);
        for _ in 0..3 {
            assert_eq!(router.read().await.unwrap().neighbors.len(), 1);
        }
        assert_eq!(*logins.lock().unwrap(), 1);

        // Readings further apart than a connection is kept each log in.
        router.keep = Duration::ZERO;
        assert_eq!(router.read().await.unwrap().neighbors.len(), 1);
        assert_eq!(*logins.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn a_kept_connection_that_closed_or_went_silent_is_read_again_on_a_new_one() {
        for then in ["close", "silent"] {
            let (at, logins) = counting(then).await;
            let mut router = of(at);
            router.kept_answer = Duration::from_millis(300);
            assert_eq!(router.read().await.unwrap().neighbors.len(), 1);
            let started = Instant::now();
            // The same reading, and no failure: the router is there.
            assert_eq!(router.read().await.unwrap().neighbors.len(), 1, "{then}");
            assert!(started.elapsed() < Duration::from_secs(5), "{then}");
            assert_eq!(*logins.lock().unwrap(), 2, "{then}");
            // The new connection is kept in turn.
            assert_eq!(router.read().await.unwrap().neighbors.len(), 1, "{then}");
            assert_eq!(*logins.lock().unwrap(), 2, "{then}");
        }
    }

    #[tokio::test]
    async fn a_router_is_read_whole_and_a_table_it_refuses_is_none() {
        for refused in ["", "/ipv6/neighbor/print", "all"] {
            use routers::routeros::{read_sentence, sentence};
            use tokio::io::AsyncWriteExt;

            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let at = listener.local_addr().unwrap().to_string();
            tokio::spawn(async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                while let Ok(words) = read_sentence(&mut stream).await {
                    let mut answer: Vec<u8> = Vec::new();
                    if refused == "all" && words[0] != "/login" || refused == words[0] {
                        answer.extend(sentence(&["!trap", "=message=no such command prefix"]));
                        answer.extend(sentence(&["!done"]));
                        stream.write_all(&answer).await.unwrap();
                        continue;
                    }
                    let rows: &[&[&str]] = match words[0].as_str() {
                        "/ipv6/neighbor/print" => &[&[
                            "!re",
                            "=address=2001:db8::9",
                            "=mac-address=00:11:22:33:44:09",
                            "=status=reachable",
                        ]],
                        "/ip/arp/print" => &[&[
                            "!re",
                            "=address=192.168.88.9",
                            "=mac-address=00:11:22:33:44:09",
                        ]],
                        "/ip/dhcp-server/lease/print" => &[&[
                            "!re",
                            "=status=bound",
                            "=address=192.168.88.9",
                            "=mac-address=00:11:22:33:44:09",
                            "=host-name=laptop",
                        ]],
                        _ => &[],
                    };
                    answer.extend(rows.iter().flat_map(|row| sentence(row)));
                    answer.extend(sentence(&["!done"]));
                    stream.write_all(&answer).await.unwrap();
                }
            });
            let settings = Settings {
                address: at,
                username: "api".into(),
                password: Secret::new("x"),
                tls: false,
                tls_fingerprint: None,
                own_addresses: None,
            };
            let mut router = Mikrotik::new(&settings);
            let read = router.read().await;
            // A refusal is an answer: the connection is kept all the same.
            assert!(router.kept.is_some(), "{refused}");
            match refused {
                "all" => assert!(read.unwrap_err().0.contains("no such command prefix"),),
                _ => {
                    let report = read.unwrap();
                    let told = if refused.is_empty() { 2 } else { 1 };
                    assert_eq!(report.neighbors.len(), told);
                    assert_eq!(report.leases[0].name.as_deref(), Some("laptop"));
                }
            }
        }
    }
}
