//! Technitium DNS Server, through its HTTP API.

use std::collections::BTreeMap;
use std::net::IpAddr;

use async_trait::async_trait;
use serde::Deserialize;
use values::{Fqdn, Secret, Span};

use crate::http::{Http, send};
use crate::records::verify;
use crate::{Error, Provider, Values, parse_address, record_type};

/// Technitium DNS Server, through its HTTP API.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The URL of the server's web console, such as `http://192.168.1.2:5380`.
    pub url: String,
    /// An API token of the server: *Administration*, *Sessions*, *Create Token*.
    pub token: Secret,
    /// The zone the names are in, such as `lan.example.com`. It must exist already: ipv6ddns
    /// creates no zone.
    pub zone: Fqdn,
    /// The TTL of the records. Default: new records get the server's default TTL, and existing
    /// records keep theirs.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it,
    /// the system must trust the certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct Technitium {
    settings: Settings,
    base: reqwest::Url,
    http: Http,
}

#[derive(Deserialize)]
struct Envelope {
    status: String,
    #[serde(default, rename = "errorMessage")]
    error_message: Option<String>,
    #[serde(default)]
    response: Response,
}

#[derive(Default, Deserialize)]
struct Response {
    #[serde(default)]
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    ttl: u64,
    #[serde(default)]
    disabled: bool,
    #[serde(default, rename = "rData")]
    data: serde_json::Value,
}

struct Current {
    ttl: u64,
    disabled: bool,
}

impl Technitium {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let wrong = |why: &str| {
            format!(
                "url: {:?} is {why}: write where the server's web console is, as http://192.168.1.2:5380",
                settings.url
            )
        };
        let mut base = reqwest::Url::parse(&settings.url).map_err(|_| wrong("not a URL"))?;
        if !matches!(base.scheme(), "http" | "https") || base.host_str().is_none() {
            return Err(wrong("not an http or https URL"));
        }
        if !base.path().ends_with('/') {
            base.set_path(&format!("{}/", base.path()));
        }
        let http = http.of_a_server(&settings.url, settings.tls_fingerprint.as_deref())?;
        Ok(Self {
            settings,
            base,
            http,
        })
    }

    /// Calls the API's `action` on the records of `name`, with these extra parameters.
    async fn call(
        &self,
        action: &str,
        name: &Fqdn,
        parameters: &[(&str, String)],
    ) -> Result<Response, Error> {
        let url = self
            .base
            .join(&format!("api/zones/records/{action}"))
            .map_err(|error| Error::new(error.to_string()))?;
        let request = self
            .http
            .client()
            .get(url)
            .query(&[
                ("token", self.settings.token.expose()),
                ("domain", name.as_str()),
                ("zone", self.settings.zone.as_str()),
            ])
            .query(parameters);
        let answer = send(request).await?;
        let envelope: Envelope = answer.json("Technitium's API")?;
        if envelope.status != "ok" {
            return Err(Error::new(
                match envelope.error_message.filter(|m| !m.is_empty()) {
                    Some(message) => {
                        format!("the server answered {:?}: {message}", envelope.status)
                    }
                    None => format!(
                        "the server answered {:?}, HTTP {}",
                        envelope.status, answer.status
                    ),
                },
            ));
        }
        Ok(envelope.response)
    }

    /// The name's address records, each with its address.
    async fn addresses(&self, name: &Fqdn) -> Result<Vec<(IpAddr, Current)>, Error> {
        let listed = self.call("get", name, &[]).await?;
        Ok(listed
            .records
            .into_iter()
            .filter(|record| record.kind == "A" || record.kind == "AAAA")
            .filter_map(|record| {
                let address = record.data.get("ipAddress")?.as_str()?;
                Some((
                    parse_address(address)?,
                    Current {
                        ttl: record.ttl,
                        disabled: record.disabled,
                    },
                ))
            })
            .collect())
    }
}

#[async_trait]
impl Provider for Technitium {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("ipv6ddns writes no TXT records at Technitium"));
        };
        let ttl = self.settings.ttl.map(|span| span.0.as_secs());

        let current: BTreeMap<IpAddr, Current> = self
            .addresses(name)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the records of {name}")))?
            .into_iter()
            .collect();
        let mut changed = false;

        // Missing records first, so the name is never without an address.
        for address in wanted
            .iter()
            .filter(|address| !current.contains_key(address))
        {
            let mut parameters = vec![
                ("type", record_type(*address).to_string()),
                ("ipAddress", address.to_string()),
                ("overwrite", "false".to_string()),
            ];
            if let Some(ttl) = ttl {
                parameters.push(("ttl", ttl.to_string()));
            }
            changed = true;
            self.call("add", name, &parameters)
                .await
                .map_err(|e| e.while_doing(format_args!("adding {address} to {name}")))?;
        }
        for (address, record) in &current {
            if !wanted.contains(address) {
                let parameters = [
                    ("type", record_type(*address).to_string()),
                    ("ipAddress", address.to_string()),
                ];
                changed = true;
                self.call("delete", name, &parameters)
                    .await
                    .map_err(|e| e.while_doing(format_args!("removing {address} from {name}")))?;
            } else if record.disabled || ttl.is_some_and(|ttl| ttl != record.ttl) {
                // A disabled record isn't served. It's wanted, so it gets enabled.
                let parameters = [
                    ("type", record_type(*address).to_string()),
                    ("ipAddress", address.to_string()),
                    ("newIpAddress", address.to_string()),
                    ("ttl", ttl.unwrap_or(record.ttl).to_string()),
                    ("disable", "false".to_string()),
                ];
                changed |= record.disabled;
                self.call("update", name, &parameters)
                    .await
                    .map_err(|e| e.while_doing(format_args!("updating {address} of {name}")))?;
            }
        }
        if !changed {
            return Ok(());
        }
        // Read back: the server lists what it wrote right away. A disabled record isn't served, so
        // it isn't counted.
        let after = self.addresses(name).await.map_err(|e| {
            e.while_doing(format_args!(
                "reading the records of {name} after the update"
            ))
        })?;
        let served: Vec<(&str, String)> = after
            .iter()
            .filter(|(_, record)| !record.disabled)
            .map(|(ip, _)| (record_type(*ip), ip.to_string()))
            .collect();
        verify(
            name,
            values,
            served.iter().map(|(kind, ip)| (*kind, ip.as_str())),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Clone, Debug, PartialEq)]
    struct Stored {
        ttl: u64,
        disabled: bool,
    }

    /// A Technitium server with one zone, which fails the calls it is told to fail.
    #[derive(Default)]
    struct Server {
        records: BTreeMap<(String, String), Stored>,
        calls: Vec<String>,
        fail: Option<&'static str>,
    }

    const TOKEN: &str = "s3cret-token";

    fn serve(server: &Arc<Mutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            let mut server = server.lock().unwrap();
            let action = request
                .path
                .rsplit('/')
                .next()
                .unwrap_or_default()
                .to_string();
            let get = |key: &str| request.query.get(key).cloned().unwrap_or_default();
            if get("token") != TOKEN {
                return Reply::json(
                    200,
                    json!({"status": "invalid-token", "errorMessage": "Invalid token or session expired."}),
                );
            }
            server.calls.push(
                format!("{action} {} {}", get("domain"), get("ipAddress"))
                    .trim()
                    .to_string(),
            );
            if server.fail == Some(action.as_str()) {
                return Reply::json(
                    200,
                    json!({"status": "error", "errorMessage": "No such zone was found: lan"}),
                );
            }
            let key = (get("domain"), get("ipAddress"));
            match action.as_str() {
                "get" => {
                    let records: Vec<_> = server
                        .records
                        .iter()
                        .filter(|((domain, _), _)| *domain == get("domain"))
                        .map(|((_, ip), r)| json!({"type": if ip.contains(':') { "AAAA" } else { "A" }, "ttl": r.ttl, "disabled": r.disabled, "rData": {"ipAddress": ip}}))
                        .chain([json!({"type": "TXT", "ttl": 60, "rData": {"text": "kept"}})])
                        .collect();
                    Reply::json(
                        200,
                        json!({"status": "ok", "response": {"records": records}}),
                    )
                }
                "add" => {
                    assert_eq!(get("overwrite"), "false");
                    let ttl = get("ttl").parse().unwrap_or(3600);
                    server.records.insert(
                        key,
                        Stored {
                            ttl,
                            disabled: false,
                        },
                    );
                    Reply::json(200, json!({"status": "ok"}))
                }
                "update" => {
                    assert_eq!(get("newIpAddress"), get("ipAddress"));
                    server.records.insert(
                        key,
                        Stored {
                            ttl: get("ttl").parse().unwrap(),
                            disabled: get("disable") == "true",
                        },
                    );
                    Reply::json(200, json!({"status": "ok"}))
                }
                "delete" => {
                    server.records.remove(&key);
                    Reply::json(200, json!({"status": "ok"}))
                }
                _ => Reply::json(404, json!({})),
            }
        })
    }

    fn provider(fake: &Fake, ttl: Option<&str>) -> Technitium {
        let mut settings = json!({"url": fake.url(), "token": TOKEN, "zone": "lan"});
        if let Some(ttl) = ttl {
            settings["ttl"] = json!(ttl);
        }
        Technitium::new(
            serde_json::from_value(settings).unwrap(),
            Http::new().unwrap(),
        )
        .unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(
            list.iter()
                .map(|a| a.parse().unwrap())
                .collect::<BTreeSet<IpAddr>>(),
        )
    }

    fn name() -> Fqdn {
        "nas.lan".parse().unwrap()
    }

    fn stored(server: &Arc<Mutex<Server>>) -> Vec<String> {
        server
            .lock()
            .unwrap()
            .records
            .iter()
            .map(|((domain, ip), r)| {
                format!(
                    "{domain} {ip} {}{}",
                    r.ttl,
                    if r.disabled { " disabled" } else { "" }
                )
            })
            .collect()
    }

    #[tokio::test]
    async fn it_makes_the_records_exactly_the_addresses() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let technitium = provider(&fake, Some("5m"));
        technitium
            .set(&name(), &addresses(&["2001:db8::1", "192.168.1.5"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            ["nas.lan 192.168.1.5 300", "nas.lan 2001:db8::1 300"]
        );

        // The prefix changed: the new address is added before the old one is removed.
        server.lock().unwrap().calls.clear();
        technitium
            .set(&name(), &addresses(&["2001:db8:1::1", "192.168.1.5"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            ["nas.lan 192.168.1.5 300", "nas.lan 2001:db8:1::1 300"]
        );
        assert_eq!(
            server.lock().unwrap().calls,
            [
                "get nas.lan",
                "add nas.lan 2001:db8:1::1",
                "delete nas.lan 2001:db8::1",
                "get nas.lan"
            ],
            "and what it wrote is read back"
        );

        // The same update again changes nothing, and an empty set removes all records.
        server.lock().unwrap().calls.clear();
        technitium
            .set(&name(), &addresses(&["2001:db8:1::1", "192.168.1.5"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls, ["get nas.lan"]);
        technitium.set(&name(), &addresses(&[])).await.unwrap();
        assert!(stored(&server).is_empty());
    }

    #[tokio::test]
    async fn it_puts_right_a_record_disabled_or_of_another_ttl() {
        let server = Arc::new(Mutex::new(Server::default()));
        server.lock().unwrap().records.insert(
            ("nas.lan".into(), "2001:db8::1".into()),
            Stored {
                ttl: 60,
                disabled: false,
            },
        );
        server.lock().unwrap().records.insert(
            ("nas.lan".into(), "2001:db8::2".into()),
            Stored {
                ttl: 300,
                disabled: true,
            },
        );
        // A disabled record for an address the name no longer has.
        server.lock().unwrap().records.insert(
            ("nas.lan".into(), "2001:db8::3".into()),
            Stored {
                ttl: 300,
                disabled: true,
            },
        );
        // Another name's record, which this update leaves alone.
        server.lock().unwrap().records.insert(
            ("other.lan".into(), "2001:db8::9".into()),
            Stored {
                ttl: 60,
                disabled: false,
            },
        );
        let fake = serve(&server);
        provider(&fake, Some("300"))
            .set(&name(), &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            [
                "nas.lan 2001:db8::1 300",
                "nas.lan 2001:db8::2 300",
                "other.lan 2001:db8::9 60"
            ]
        );

        // Without a TTL in the settings, a record keeps its TTL, and a disabled one is still
        // enabled.
        server.lock().unwrap().records.insert(
            ("nas.lan".into(), "2001:db8::1".into()),
            Stored {
                ttl: 77,
                disabled: true,
            },
        );
        provider(&fake, None)
            .set(&name(), &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(stored(&server)[0], "nas.lan 2001:db8::1 77");
    }

    #[tokio::test]
    async fn an_update_that_failed_halfway_is_finished_by_the_next() {
        let server = Arc::new(Mutex::new(Server::default()));
        server.lock().unwrap().records.insert(
            ("nas.lan".into(), "2001:db8::1".into()),
            Stored {
                ttl: 300,
                disabled: false,
            },
        );
        let fake = serve(&server);
        let technitium = provider(&fake, Some("5m"));
        server.lock().unwrap().fail = Some("delete");
        let error = technitium
            .set(&name(), &addresses(&["2001:db8::2"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "removing 2001:db8::1 from nas.lan: the server answered \"error\": No such zone was found: lan"
        );
        assert_eq!(stored(&server).len(), 2, "added, and not removed yet");

        server.lock().unwrap().fail = None;
        technitium
            .set(&name(), &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(stored(&server), ["nas.lan 2001:db8::2 300"]);
    }

    #[tokio::test]
    async fn its_errors_never_have_the_token() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let settings = json!({"url": fake.url(), "token": "wrong-and-secret", "zone": "lan"});
        let technitium = Technitium::new(
            serde_json::from_value(settings).unwrap(),
            Http::new().unwrap(),
        )
        .unwrap();
        let refused = technitium
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            refused,
            "reading the records of nas.lan: the server answered \"invalid-token\": Invalid token or session expired."
        );

        // A server that isn't there: the request's error, whose URL contains the token.
        // A port that was just closed: nothing listens there, and nothing is closing.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", closed.local_addr().unwrap());
        drop(closed);
        let settings = json!({"url": url, "token": "wrong-and-secret", "zone": "lan"});
        let technitium = Technitium::new(
            serde_json::from_value(settings).unwrap(),
            Http::new().unwrap(),
        )
        .unwrap();
        let unreachable = technitium
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            unreachable.starts_with("reading the records of nas.lan: the server can't be reached"),
            "{unreachable}"
        );
        assert!(
            !unreachable.contains("secret") && !unreachable.contains("token="),
            "{unreachable}"
        );
    }

    #[tokio::test]
    async fn what_is_not_the_api_is_said_so() {
        let fake = Fake::start(|_| Reply::text(502, "<html>Bad Gateway</html>"));
        let error = provider(&fake, None)
            .set(&name(), &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("reading the records of nas.lan: HTTP 502 Bad Gateway: not an answer from Technitium's API"), "{error}");
        // Refused without a message: the API's answer is still reported.
        let refused = Fake::start(|_| Reply::json(200, json!({"status": "error"})));
        let error = provider(&refused, None)
            .set(&name(), &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("reading the records of nas.lan: the server answered \"error\""),
            "{error}"
        );
        assert!(
            provider(&fake, None)
                .set(&name(), &Values::Text(BTreeSet::new()))
                .await
                .is_err()
        );
    }

    #[test]
    fn its_settings_say_what_is_wrong() {
        let http = Http::new().unwrap();
        let build = |url: &str| {
            Technitium::new(
                serde_json::from_value(json!({"url": url, "token": "t", "zone": "lan"})).unwrap(),
                http.clone(),
            )
            .map(|_| ())
        };
        assert!(build("http://192.168.1.2:5380").is_ok());
        assert!(build("https://dns.example.com/technitium").is_ok());
        for url in ["192.168.1.2:5380", "ftp://192.168.1.2", "http://"] {
            let error = build(url).unwrap_err();
            assert!(
                error.starts_with("url: ") && error.ends_with("as http://192.168.1.2:5380"),
                "{error}"
            );
        }
        let pinned = |url: &str, fingerprint: &str| {
            Technitium::new(
                serde_json::from_value(
                    json!({"url": url, "token": "t", "zone": "lan", "tls_fingerprint": fingerprint}),
                )
                .unwrap(),
                http.clone(),
            )
            .map(|_| ())
        };
        let fingerprint = "AB:".repeat(31) + "AB";
        assert!(pinned("https://192.168.1.2:53443", &fingerprint).is_ok());
        let error = pinned("http://192.168.1.2:5380", &fingerprint).unwrap_err();
        assert!(error.contains("the URL isn't https"), "{error}");
        let error = pinned("https://192.168.1.2:53443", "xx").unwrap_err();
        assert!(error.starts_with("tls_fingerprint: "), "{error}");
        let unknown = serde_json::from_value::<Settings>(
            json!({"url": "http://a", "token": "t", "zone": "lan", "adress": "x"}),
        )
        .unwrap_err();
        assert!(
            unknown.to_string().contains("unknown field `adress`"),
            "{unknown}"
        );
    }
}
