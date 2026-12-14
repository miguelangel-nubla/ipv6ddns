//! Gandi LiveDNS, through its API (version 5), with a personal access token.

use std::collections::BTreeSet;

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{canonical, check, kinds, quoted, relative, unquoted};
use crate::{Error, Provider, Values};

const API: &str = "https://api.gandi.net/v5";
const DEFAULT_TTL: u64 = 10800;
/// The lowest TTL Gandi accepts, used for a challenge's TXT records.
const LEAST_TTL: u64 = 300;

/// Gandi LiveDNS, through its API (version 5), with a personal access token.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// A personal access token that can manage the domain's technical configuration.
    pub token: Secret,
    /// The domain the names are in, such as `example.com`. It must use Gandi LiveDNS.
    pub zone: Fqdn,
    /// The TTL of the records, at least five minutes. Default: three hours.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// Where the API is: another than Gandi's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct Gandi {
    settings: Settings,
    ttl: u64,
    http: Http,
}

#[derive(Deserialize)]
struct Rrset {
    #[serde(default)]
    rrset_ttl: u64,
    #[serde(default)]
    rrset_values: Vec<String>,
}

impl Gandi {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let ttl = settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs());
        if ttl < LEAST_TTL {
            return Err(format!(
                "ttl: {ttl}s is a TTL Gandi doesn't accept: write at least five minutes, such as ttl: 5m"
            ));
        }
        Ok(Self {
            settings,
            ttl,
            http,
        })
    }

    /// Queries the API for the records of one name and type. `None` when there are no such records.
    async fn call(
        &self,
        method: Method,
        sub: &str,
        kind: &str,
        body: Option<Value>,
    ) -> Result<Option<Answer>, Error> {
        let api = self.settings.api.as_deref().unwrap_or(API);
        let url = format!(
            "{api}/livedns/domains/{}/records/{sub}/{kind}",
            self.settings.zone
        );
        let reads = method == Method::GET;
        let mut request = self
            .http
            .client()
            .request(method, url)
            .bearer_auth(self.settings.token.expose());
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = send(request).await?;
        if answer.status.is_success() {
            return Ok(Some(answer));
        }
        let (said, cause) = (answer.field(&["message"]), answer.field(&["cause"]));
        // A missing domain is reported in different words than missing records.
        if reads && answer.status.as_u16() == 404 && !said.to_ascii_lowercase().contains("domain") {
            return Ok(None);
        }
        let said = if cause.is_empty() || cause == said {
            said
        } else {
            format!("{cause}: {said}")
        };
        let hint = match answer.status.as_u16() {
            401 | 403 => {
                ". The token was refused: it needs permission to manage the domain's technical configuration"
            }
            404 => ". The domain is not on Gandi's LiveDNS, or not in the token's account",
            _ => "",
        };
        Err(answer.refused(&format!("{said}{hint}")))
    }

    /// The records of one name and type, or `None` if it has none.
    async fn rrset(&self, sub: &str, kind: &str) -> Result<Option<Rrset>, Error> {
        match self.call(Method::GET, sub, kind, None).await? {
            Some(answer) => Ok(Some(answer.json("Gandi's API")?)),
            None => Ok(None),
        }
    }
}

#[async_trait]
impl Provider for Gandi {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let sub = relative(name, &self.settings.zone, "@")?;
        let ttl = match values {
            Values::Addresses(_) => self.ttl,
            Values::Text(_) => LEAST_TTL,
        };
        for (kind, wanted) in kinds(values) {
            let current = self
                .rrset(&sub, kind)
                .await
                .map_err(|e| e.while_doing(format_args!("reading the {kind} records of {name}")))?;
            let mut has = BTreeSet::new();
            for value in current.iter().flat_map(|set| &set.rrset_values) {
                has.insert(canonical(kind, value).ok_or_else(|| {
                    Error::new(format!("{name} has a {kind} record whose value, {value:?}, isn't valid for its type"))
                })?);
            }
            let writing =
                |e: Error| e.while_doing(format_args!("writing the {kind} records of {name}"));
            let changes = if wanted.is_empty() {
                current.is_some()
            } else {
                has != wanted || current.is_none_or(|set| set.rrset_ttl != ttl)
            };
            if !changes {
                continue;
            }
            if wanted.is_empty() {
                self.call(Method::DELETE, &sub, kind, None)
                    .await
                    .map_err(writing)?;
            } else {
                let values: Vec<String> = wanted
                    .iter()
                    .map(|value| {
                        if kind == "TXT" {
                            quoted(value)
                        } else {
                            value.clone()
                        }
                    })
                    .collect();
                let set = json!({"rrset_ttl": ttl, "rrset_values": values});
                self.call(Method::PUT, &sub, kind, Some(set))
                    .await
                    .map_err(writing)?;
            }
            // Read back: Gandi's API lists what it wrote right away.
            let after = self.rrset(&sub, kind).await.map_err(|e| {
                e.while_doing(format_args!(
                    "reading the {kind} records of {name} after the update"
                ))
            })?;
            let values = after.iter().flat_map(|set| &set.rrset_values);
            check(name, kind, values.map(String::as_str), &wanted)?;
        }
        Ok(())
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        let sub = relative(name, &self.settings.zone, "@")?;
        let current = self
            .rrset(&sub, "TXT")
            .await
            .map_err(|e| e.while_doing(format_args!("reading the TXT records of {name}")))?;
        Ok(Some(
            current
                .iter()
                .flat_map(|set| &set.rrset_values)
                .map(|value| unquoted(value))
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Default)]
    struct Server {
        sets: BTreeMap<(String, String), (u64, Vec<String>)>,
        calls: Vec<String>,
    }

    fn serve(server: &Arc<Mutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            if request.headers.get("authorization").map(String::as_str) != Some("Bearer pat") {
                return Reply::json(
                    401,
                    json!({"cause": "Unauthorized", "message": "Bad authentication attempt because of a wrong API Key."}),
                );
            }
            let Some(rest) = request
                .path
                .strip_prefix("/livedns/domains/example.com/records/")
            else {
                return Reply::json(
                    404,
                    json!({"cause": "Not Found", "message": "Unknown domain"}),
                );
            };
            let (sub, kind) = rest.split_once('/').unwrap();
            let key = (sub.to_string(), kind.to_string());
            let mut server = server.lock().unwrap();
            match request.method.as_str() {
                "GET" => match server.sets.get(&key) {
                    Some((ttl, values)) => {
                        Reply::json(200, json!({"rrset_ttl": ttl, "rrset_values": values}))
                    }
                    None => Reply::json(
                        404,
                        json!({"cause": "Not Found", "message": "Can't find the DNS record"}),
                    ),
                },
                "PUT" => {
                    let body = request.json();
                    let values: Vec<String> = body["rrset_values"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v.as_str().unwrap().to_string())
                        .collect();
                    server.calls.push(format!("PUT {sub} {kind}"));
                    server
                        .sets
                        .insert(key, (body["rrset_ttl"].as_u64().unwrap(), values));
                    Reply::json(201, json!({"message": "DNS Record Created"}))
                }
                "DELETE" => {
                    server.calls.push(format!("DELETE {sub} {kind}"));
                    server.sets.remove(&key);
                    Reply::text(204, "")
                }
                _ => Reply::json(405, json!({"message": "no"})),
            }
        })
    }

    fn provider(fake: &Fake, token: &str, zone: &str) -> Gandi {
        let mut settings: Settings =
            serde_json::from_value(json!({"token": token, "zone": zone, "ttl": "5m"})).unwrap();
        settings.api = Some(fake.url());
        Gandi::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn it_replaces_the_records_of_each_type_that_differs() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let gandi = provider(&fake, "pat", "example.com");
        let name: Fqdn = "nas.example.com".parse().unwrap();
        gandi
            .set(&name, &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls, ["PUT nas AAAA"]);
        assert_eq!(
            server.lock().unwrap().sets[&("nas".into(), "AAAA".into())],
            (
                300,
                vec!["2001:db8::1".to_string(), "2001:db8::2".to_string()]
            )
        );

        // The same, then a different TTL on the server, which gets fixed.
        gandi
            .set(&name, &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls.len(), 1);
        server
            .lock()
            .unwrap()
            .sets
            .get_mut(&("nas".into(), "AAAA".into()))
            .unwrap()
            .0 = 10800;
        gandi
            .set(&name, &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls.len(), 2);

        // The zone apex, with a text, and then an empty set.
        let zone: Fqdn = "example.com".parse().unwrap();
        gandi
            .set(&zone, &Values::Text(["token".to_string()].into()))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().sets[&("@".into(), "TXT".into())],
            (300, vec!["\"token\"".to_string()])
        );
        assert_eq!(
            gandi.texts(&zone).await.unwrap(),
            Some(["token".to_string()].into())
        );
        gandi
            .set(&zone, &Values::Text(["token".to_string()].into()))
            .await
            .unwrap();
        gandi.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(
            server.lock().unwrap().calls[2..],
            ["PUT @ TXT", "DELETE nas AAAA"]
        );
    }

    #[tokio::test]
    async fn a_domain_that_is_not_there_is_told_from_records_that_are_not() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let other: Fqdn = "nas.example.org".parse().unwrap();
        let error = provider(&fake, "pat", "example.org")
            .set(&other, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "reading the A records of nas.example.org: HTTP 404: Not Found: Unknown domain. The domain is not on Gandi's LiveDNS, or not in the token's account"
        );
        let name: Fqdn = "nas.example.com".parse().unwrap();
        let error = provider(&fake, "leaked-token", "example.com")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("HTTP 401")
                && error.contains("The token was refused")
                && !error.contains("leaked-token"),
            "{error}"
        );
    }

    #[test]
    fn a_ttl_under_gandis_least_is_refused_at_the_start() {
        let settings: Settings =
            serde_json::from_value(json!({"token": "pat", "zone": "example.com", "ttl": "1m"}))
                .unwrap();
        let error = Gandi::new(settings, Http::new().unwrap()).err().unwrap();
        assert_eq!(
            error,
            "ttl: 60s is a TTL Gandi doesn't accept: write at least five minutes, such as ttl: 5m"
        );
    }
}
