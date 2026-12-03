//! A MikroTik router, by its API: its IPv6 neighbors, its ARP table, and the leases of its
//! DHCP server.

use routers::routeros::{RouterOs, Row};
use routers::tls;
use serde::Deserialize;
use tracing::warn;
use values::Secret;

use crate::{Error, Lease, Neighbor, Report, Source, address, host_and_port, mac};

/// How a MikroTik router is reached.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The router: a name or an address, with a port or without. The API's port is 8728, or
    /// 8729 with TLS.
    pub address: String,
    /// A user that may read and use the API: one of a group with the policies `read` and
    /// `api` alone is enough.
    pub username: String,
    /// The user's password.
    pub password: Secret,
    /// Whether the API is spoken over TLS: the service `api-ssl` of the router.
    #[serde(default)]
    pub tls: bool,
    /// The SHA-256 fingerprint of the router's certificate: no other is spoken with. Without
    /// it the certificate must be one the system trusts.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

impl Settings {
    /// What the types can't say: said at its key.
    pub fn check(&self) -> Result<(), String> {
        if let Some(fingerprint) = &self.tls_fingerprint {
            tls::fingerprint(fingerprint).map_err(|error| format!("tls_fingerprint: {error}"))?;
            if !self.tls {
                return Err("tls_fingerprint: it is of a certificate, and tls is not on: write tls: true too, or the password is sent as it is".into());
            }
        }
        if self.address.trim().is_empty() || self.username.trim().is_empty() {
            return Err("address: it and username must not be empty".into());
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

/// The neighbors of the rows of `/ipv6/neighbor/print` or `/ip/arp/print`: those the router
/// confirmed lately. It keeps for long the row of a host that left, as stale: told at every
/// reading, it would never expire here. It lists the groups it is in too, which are no hosts.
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

/// The leases of the rows of `/ip/dhcp-server/lease/print`: those a host holds now.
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

/// What is read of a router: its neighbors of each family, and the leases of its DHCP server.
const TABLES: [&str; 3] = [
    "/ipv6/neighbor/print",
    "/ip/arp/print",
    "/ip/dhcp-server/lease/print",
];

/// A MikroTik router, read by its API.
pub struct Mikrotik {
    client: RouterOs,
    /// The tables the router refused at the last reading, said already.
    refused: std::collections::BTreeSet<&'static str>,
}

impl Mikrotik {
    pub fn new(settings: &Settings) -> Self {
        Self {
            client: settings.client(),
            refused: std::collections::BTreeSet::new(),
        }
    }
}

#[async_trait::async_trait]
impl Source for Mikrotik {
    async fn read(&mut self) -> Result<Report, Error> {
        let mut connection = self.client.connect().await.map_err(Error)?;
        // A table the router refuses, as the neighbors of IPv6 where its package is off, is
        // none, and the others are read still: the reading fails when all three fail, as a
        // connection that broke fails each. Each is said once while it lasts.
        let mut asked = Vec::new();
        for command in TABLES {
            asked.push((command, connection.ask(&[command]).await));
        }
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
                        warn!("{error}: it is read as empty");
                    }
                    Vec::new()
                }
            })
            .collect();
        let mut neighbors = self::neighbors(&tables[0]);
        neighbors.extend(self::neighbors(&tables[1]));
        Ok(Report {
            neighbors,
            leases: leases(&tables[2]),
        })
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
        };
        assert!(
            settings
                .check()
                .unwrap_err()
                .starts_with("tls_fingerprint: it is of a certificate")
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
            };
            let read = Mikrotik::new(&settings).read().await;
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
