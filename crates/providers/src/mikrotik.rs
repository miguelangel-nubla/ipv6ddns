//! A MikroTik router, by its API: the names are the static records of its DNS, which have
//! no zone.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;

use async_trait::async_trait;
use routers::routeros::{RouterOs, Row};
use routers::{host_and_port, tls};
use serde::Deserialize;
use tokio::time::timeout;
use values::{Fqdn, Secret, Span};

use crate::records::verify_on;
use crate::{Error, Provider, Values, parse_address, record_type};

const DEFAULT_TTL: u64 = 300;
/// How long an update may take, with the connection and the login: a router that says
/// nothing is not waited for.
const TIMEOUT: Duration = Duration::from_secs(30);

/// A MikroTik router, through its API. The names are static records of its DNS, which have no zone.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The router's name or address, with an optional port. The API's port is 8728, or 8729 with
    /// TLS.
    pub address: String,
    /// A user in a group with the `read`, `write` and `api` policies.
    pub username: String,
    /// The user's password.
    pub password: Secret,
    /// Whether to use the API over TLS: the router's `api-ssl` service.
    #[serde(default)]
    pub tls: bool,
    /// The SHA-256 fingerprint of the router's certificate: only that certificate is accepted.
    /// Without it, the system must trust the certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
    /// The domain the names are in, such as `lan`. RouterOS has no zones: this only completes names
    /// written without a domain.
    pub zone: Fqdn,
    /// The TTL of the records. Default: five minutes.
    #[serde(default)]
    pub ttl: Option<Span>,
}

pub struct Mikrotik {
    client: RouterOs,
    zone: Fqdn,
    ttl: u64,
}

/// A time as RouterOS writes one: `5m`, `1w2d3h4m5s`, `00:05:00` or `1d00:05:00`, in seconds.
/// None, of what is none of those.
fn seconds(text: &str) -> Option<u64> {
    let text = text.trim();
    if let Some((days, clock)) = text.split_once('d').filter(|(_, rest)| rest.contains(':')) {
        return Some(days.parse::<u64>().ok()? * 86400 + seconds(clock)?);
    }
    if text.contains(':') {
        let parts: Vec<u64> = text
            .split(':')
            .map(|part| part.parse().ok())
            .collect::<Option<_>>()?;
        let [hours, minutes, secs] = parts.as_slice() else {
            return None;
        };
        return Some(hours * 3600 + minutes * 60 + secs);
    }
    let (mut total, mut number, mut any) = (0u64, String::new(), false);
    let mut letters = text.chars().peekable();
    while let Some(c) = letters.next() {
        if c.is_ascii_digit() {
            number.push(c);
            continue;
        }
        let unit = match c {
            'w' => 604_800,
            'd' => 86400,
            'h' => 3600,
            // Milliseconds are less than what a TTL counts.
            'm' if letters.peek() == Some(&'s') => {
                letters.next();
                0
            }
            'm' => 60,
            's' => 1,
            _ => return None,
        };
        total += number.parse::<u64>().ok()? * unit;
        number.clear();
        any = true;
    }
    (any && number.is_empty()).then_some(total)
}

/// The address records of a name's rows, each with its address. Without a type it is an A
/// record, which RouterOS leaves unsaid. One of another type is whoever made it's.
fn addresses(rows: &[Row]) -> Vec<(IpAddr, &Row)> {
    rows.iter()
        .filter(|row| ["A", "AAAA"].contains(&row.get("type").map_or("A", String::as_str)))
        .filter_map(|row| Some((parse_address(row.get("address")?)?, row)))
        .collect()
}

/// Whether a row is turned off.
fn off(row: &Row) -> bool {
    row.get("disabled").is_some_and(|d| d == "true")
}

/// A time as RouterOS takes one, of whole seconds.
fn written(seconds: u64) -> String {
    format!(
        "{}h{}m{}s",
        seconds / 3600,
        seconds % 3600 / 60,
        seconds % 60
    )
}

impl Mikrotik {
    pub fn new(settings: Settings) -> Result<Self, String> {
        let pinned = match &settings.tls_fingerprint {
            Some(fingerprint) => {
                let pinned = tls::fingerprint(fingerprint)
                    .map_err(|error| format!("tls_fingerprint: {error}"))?;
                if !settings.tls {
                    return Err("tls_fingerprint: it is of a certificate, and tls is not on: write tls: true too, or the password is sent as it is".into());
                }
                Some(pinned)
            }
            None => None,
        };
        if settings.address.trim().is_empty() || settings.username.trim().is_empty() {
            return Err("address: it and username must not be empty".into());
        }
        let (host, address) =
            host_and_port(&settings.address, if settings.tls { 8729 } else { 8728 });
        Ok(Self {
            client: RouterOs {
                address,
                host,
                username: settings.username,
                password: settings.password,
                tls: settings.tls.then_some(pinned),
            },
            zone: settings.zone,
            ttl: settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs()),
        })
    }

    async fn reconcile(
        &self,
        name: &Fqdn,
        wanted: &std::collections::BTreeSet<IpAddr>,
    ) -> Result<(), Error> {
        let mut router = self.client.connect().await.map_err(Error::new)?;
        // Each word of the API has its length before it: a name can't end one, nor start another.
        let rows = router
            .ask(&["/ip/dns/static/print", &format!("?name={name}")])
            .await
            .map_err(|e| {
                Error::new(e).while_doing(format_args!("reading the records of {name}"))
            })?;
        // The address records of the name, by the address.
        let mut has: BTreeMap<IpAddr, Vec<&Row>> = BTreeMap::new();
        for (ip, row) in addresses(&rows) {
            has.entry(ip).or_default().push(row);
        }
        let ttl = written(self.ttl);
        let mut changed = false;
        for ip in wanted.iter().filter(|ip| !has.contains_key(ip)) {
            changed = true;
            let words = [
                "/ip/dns/static/add".to_string(),
                format!("=name={name}"),
                format!("=address={ip}"),
                format!("=type={}", record_type(*ip)),
                format!("=ttl={ttl}"),
            ];
            let words: Vec<&str> = words.iter().map(String::as_str).collect();
            router.ask(&words).await.map_err(|e| {
                Error::new(e).while_doing(format_args!("making the record {ip} of {name}"))
            })?;
        }
        for (ip, rows) in &has {
            // One that is turned off is left as it is, and its address is not written again.
            if rows.iter().any(|row| off(row)) {
                continue;
            }
            let keep = usize::from(wanted.contains(ip));
            for row in &rows[keep..] {
                let Some(id) = row.get(".id") else { continue };
                changed = true;
                router
                    .ask(&["/ip/dns/static/remove", &format!("=.id={id}")])
                    .await
                    .map_err(|e| {
                        Error::new(e)
                            .while_doing(format_args!("deleting the record {ip} of {name}"))
                    })?;
            }
            // A TTL that can't be read is written as it should be.
            if let Some(kept) = rows.first().filter(|_| keep == 1)
                && kept.get("ttl").and_then(|ttl| seconds(ttl)) != Some(self.ttl)
                && let Some(id) = kept.get(".id")
            {
                router
                    .ask(&[
                        "/ip/dns/static/set",
                        &format!("=.id={id}"),
                        &format!("=ttl={ttl}"),
                    ])
                    .await
                    .map_err(|e| {
                        Error::new(e).while_doing(format_args!(
                            "setting the TTL of the record {ip} of {name}"
                        ))
                    })?;
            }
        }
        if !changed {
            return Ok(());
        }
        // Read back: the router lists what it wrote at once.
        let after = router
            .ask(&["/ip/dns/static/print", &format!("?name={name}")])
            .await
            .map_err(|e| {
                Error::new(e).while_doing(format_args!(
                    "reading the records of {name} after the update"
                ))
            })?;
        let has: Vec<(IpAddr, bool)> = addresses(&after)
            .into_iter()
            .map(|(ip, row)| (ip, !off(row)))
            .collect();
        verify_on(name, wanted, &has)
    }
}

#[async_trait]
impl Provider for Mikrotik {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("the TXT records of RouterOS are not written"));
        };
        match timeout(TIMEOUT, self.reconcile(name, wanted)).await {
            Ok(result) => result,
            Err(_) => Err(Error::new(format!(
                "{} did not finish within {} seconds",
                self.client.address,
                TIMEOUT.as_secs()
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use routers::routeros::{read_sentence, sentence};
    use serde_json::json;
    use tokio::io::AsyncWriteExt;

    use super::*;

    /// The records: the identifier, the name, the type, the address, the TTL, whether it is off.
    type Records = Arc<Mutex<Vec<(String, String, String, String, String, bool)>>>;

    /// A router that takes the password, keeps the records, and answers as RouterOS does.
    async fn router(records: &Records) -> String {
        router_counting(records, &Arc::default()).await
    }

    /// The router, counting in `writes` each command that adds, removes or sets a record.
    async fn router_counting(records: &Records, writes: &Arc<Mutex<usize>>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap().to_string();
        let records = Arc::clone(records);
        let writes = Arc::clone(writes);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let records = Arc::clone(&records);
                let writes = Arc::clone(&writes);
                tokio::spawn(async move {
                    while let Ok(words) = read_sentence(&mut stream).await {
                        if [
                            "/ip/dns/static/add",
                            "/ip/dns/static/remove",
                            "/ip/dns/static/set",
                        ]
                        .contains(&words[0].as_str())
                        {
                            *writes.lock().unwrap() += 1;
                        }
                        let field = |key: &str| {
                            words
                                .iter()
                                .find_map(|w| w.strip_prefix(&format!("={key}=")))
                                .unwrap_or_default()
                                .to_string()
                        };
                        let mut answer = Vec::new();
                        match words[0].as_str() {
                            "/login" if field("password") != "secret" => {
                                answer.extend(sentence(&[
                                    "!trap",
                                    "=message=invalid user name or password (6)",
                                ]))
                            }
                            "/login" => {}
                            "/ip/dns/static/print" => {
                                let name = words[1].strip_prefix("?name=").unwrap().to_string();
                                for r in records.lock().unwrap().iter().filter(|r| r.1 == name) {
                                    let mut row = vec![
                                        "!re".to_string(),
                                        format!("=.id={}", r.0),
                                        format!("=name={}", r.1),
                                        format!("=ttl={}", r.4),
                                        format!("=disabled={}", r.5),
                                    ];
                                    // The type of an A record is left unsaid.
                                    if r.2 != "A" {
                                        row.push(format!("=type={}", r.2));
                                    }
                                    row.push(if r.2 == "TXT" {
                                        format!("=text={}", r.3)
                                    } else {
                                        format!("=address={}", r.3)
                                    });
                                    answer.extend(sentence(
                                        &row.iter().map(String::as_str).collect::<Vec<_>>(),
                                    ));
                                }
                            }
                            "/ip/dns/static/add" => {
                                let mut records = records.lock().unwrap();
                                let id = format!("*{}", records.len() + 10);
                                records.push((
                                    id,
                                    field("name"),
                                    field("type"),
                                    field("address"),
                                    field("ttl"),
                                    false,
                                ));
                            }
                            "/ip/dns/static/remove" => {
                                records.lock().unwrap().retain(|r| r.0 != field(".id"))
                            }
                            "/ip/dns/static/set" => {
                                for r in records
                                    .lock()
                                    .unwrap()
                                    .iter_mut()
                                    .filter(|r| r.0 == field(".id"))
                                {
                                    r.4 = field("ttl");
                                }
                            }
                            _ => answer.extend(sentence(&["!trap", "=message=no such command"])),
                        }
                        answer.extend(sentence(&["!done"]));
                        if stream.write_all(&answer).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        at
    }

    fn provider(address: &str, password: &str) -> Mikrotik {
        let settings: Settings = serde_json::from_value(
            json!({"address": address, "username": "api", "password": password, "zone": "lan"}),
        )
        .unwrap();
        Mikrotik::new(settings).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(records: &Records) -> Vec<String> {
        let mut all: Vec<String> = records
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{} {} {} {}{}",
                    r.1,
                    r.2,
                    r.3,
                    r.4,
                    if r.5 { " off" } else { "" }
                )
            })
            .collect();
        all.sort();
        all
    }

    #[test]
    fn a_time_is_read_as_routeros_writes_it() {
        for (text, wanted) in [
            ("5m", 300),
            ("1w2d3h4m5s", 788_645),
            ("00:05:00", 300),
            ("1d00:05:00", 86700),
            ("30s", 30),
            ("5m0s", 300),
            ("0h5m0s", 300),
            ("500ms", 0),
        ] {
            assert_eq!(seconds(text), Some(wanted), "{text}");
        }
        for text in ["", "5", "soon", "5x", "1:2"] {
            assert_eq!(seconds(text), None, "{text}");
        }
        assert_eq!(written(300), "0h5m0s");
        assert_eq!(seconds(&written(90061)), Some(90061));
    }

    #[tokio::test]
    async fn it_makes_the_records_of_a_name_exactly_its_addresses() {
        let records: Records = Arc::default();
        {
            let mut has = records.lock().unwrap();
            let mut put = |id: &str, name: &str, kind: &str, value: &str, ttl: &str, off: bool| {
                has.push((
                    id.into(),
                    name.into(),
                    kind.into(),
                    value.into(),
                    ttl.into(),
                    off,
                ))
            };
            put("*1", "other.lan", "AAAA", "2001:db8::f", "5m", false);
            put("*2", "nas.lan", "TXT", "keep", "5m", false);
            put("*3", "nas.lan", "AAAA", "2001:db8::5", "5m", true);
            put("*4", "nas.lan", "AAAA", "2001:db8::1", "1m", false);
            put("*5", "nas.lan", "AAAA", "2001:0db8::1", "5m", false);
            put("*6", "nas.lan", "A", "192.168.1.8", "00:05:00", false);
        }
        let at = router(&records).await;
        let mikrotik = provider(&at, "secret");
        let name: Fqdn = "nas.lan".parse().unwrap();
        mikrotik
            .set(
                &name,
                &addresses(&["2001:db8::1", "2001:db8::5", "192.168.1.9"]),
            )
            .await
            .unwrap();
        assert_eq!(
            stored(&records),
            [
                "nas.lan A 192.168.1.9 0h5m0s",
                "nas.lan AAAA 2001:db8::1 0h5m0s",
                "nas.lan AAAA 2001:db8::5 5m off",
                "nas.lan TXT keep 5m",
                "other.lan AAAA 2001:db8::f 5m"
            ]
        );
        mikrotik.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(stored(&records).len(), 3);
    }

    #[tokio::test]
    async fn once_right_an_update_writes_nothing() {
        let records: Records = Arc::default();
        let writes = Arc::default();
        let at = router_counting(&records, &writes).await;
        let settings: Settings = serde_json::from_value(
            json!({"address": at, "username": "api", "password": "secret", "zone": "lan", "ttl": "26h"}),
        )
        .unwrap();
        let mikrotik = Mikrotik::new(settings).unwrap();
        let name: Fqdn = "nas.lan".parse().unwrap();
        let wanted = addresses(&["2001:db8::1", "192.168.1.9"]);
        mikrotik.set(&name, &wanted).await.unwrap();
        // RouterOS prints the TTL it keeps with days.
        for r in records.lock().unwrap().iter_mut() {
            r.4 = "1d2h".into();
        }
        *writes.lock().unwrap() = 0;
        mikrotik.set(&name, &wanted).await.unwrap();
        assert_eq!(*writes.lock().unwrap(), 0);
    }

    #[tokio::test]
    async fn what_is_wrong_says_what_to_write() {
        let records: Records = Arc::default();
        let at = router(&records).await;
        let name: Fqdn = "nas.lan".parse().unwrap();
        let error = provider(&at, "guess")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!("{at} refused the login of api: invalid user name or password (6)")
        );
        let settings = |more: serde_json::Value| -> Result<Mikrotik, String> {
            let mut all = json!({"address": "192.168.88.1", "username": "api", "password": "x", "zone": "lan"});
            all.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            Mikrotik::new(serde_json::from_value(all).unwrap())
        };
        assert!(
            settings(json!({"tls_fingerprint": "ab".repeat(32)}))
                .err()
                .unwrap()
                .starts_with("tls_fingerprint: it is of a certificate")
        );
        assert_eq!(
            settings(json!({"tls": true})).unwrap().client.address,
            "192.168.88.1:8729"
        );
    }
}
