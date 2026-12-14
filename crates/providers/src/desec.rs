//! deSEC, through its API (version 1), with a token.

use std::collections::BTreeSet;

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tracing::warn;
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{canonical, kinds, quoted, relative, unquoted, verify};
use crate::{Error, Provider, Values};

const API: &str = "https://desec.io/api/v1";
/// The TTL of a challenge's TXT records, which are read once and removed, if the domain allows a
/// TTL that short.
const TEXT_TTL: u64 = 60;

/// deSEC, through its API (version 1), with a token.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// A token of the account that can write the domain's records.
    pub token: Secret,
    /// The domain the names are in, such as `example.dedyn.io`.
    pub zone: Fqdn,
    /// The TTL of the records. A shorter TTL than the domain's minimum is raised to it. Default:
    /// the domain's minimum, an hour unless deSEC lowered it for the account.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// Where the API is: another than deSEC's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct Desec {
    settings: Settings,
    http: Http,
    /// The domain's minimum TTL when `ttl` was last found to be below it, so the warning is logged
    /// once.
    warned: Mutex<Option<u64>>,
}

#[derive(Deserialize)]
struct Rrset {
    #[serde(default)]
    subname: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    ttl: u64,
    #[serde(default)]
    records: Vec<String>,
}

impl Desec {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        Ok(Self {
            settings,
            http,
            warned: Mutex::new(None),
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Answer, Error> {
        let api = self.settings.api.as_deref().unwrap_or(API);
        let url = format!("{api}/domains/{}{path}", self.settings.zone);
        let mut request = self
            .http
            .client()
            .request(method, url)
            .header(
                "Authorization",
                format!("Token {}", self.settings.token.expose()),
            )
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = send(request).await?;
        if answer.status.is_success() {
            return Ok(answer);
        }
        let mut said = answer.field(&["detail"]);
        if said.is_empty() {
            // Errors in a record come back as JSON of another shape.
            said = String::from_utf8_lossy(&answer.body).into_owned();
        }
        let hint = match answer.status.as_u16() {
            401 | 403 => ". The token is refused",
            404 => ". The domain is not one of the token's account",
            _ => "",
        };
        Err(answer.refused(&format!("{said}{hint}")))
    }

    /// The domain's minimum TTL, fetched on each update since deSEC may lower it.
    async fn least_ttl(&self) -> Result<u64, Error> {
        let zone = &self.settings.zone;
        let domain: Value = self
            .call(Method::GET, "/", &[], None)
            .await
            .map_err(|e| e.while_doing(format_args!("asking for the domain {zone}")))?
            .json("deSEC's API")?;
        let least = domain["minimum_ttl"].as_u64().unwrap_or(3600).max(1);
        if let Some(wanted) = self.settings.ttl.map(|span| span.0.as_secs())
            && wanted < least
            && self.warned.lock().await.replace(least) != Some(least)
        {
            warn!(
                "the zone {zone} at deSEC takes no TTL under {least} seconds: its records get that, and not the {wanted} seconds of ttl"
            );
        }
        Ok(least)
    }

    /// The name's record sets, of every type.
    async fn rrsets(&self, sub: &str) -> Result<Vec<Rrset>, Error> {
        self.call(
            Method::GET,
            "/rrsets/",
            &[("subname", sub.to_string())],
            None,
        )
        .await?
        .json("deSEC's API")
    }
}

#[async_trait]
impl Provider for Desec {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let sub = relative(name, &self.settings.zone, "")?;
        let least = self.least_ttl().await?;
        let ttl = match values {
            Values::Addresses(_) => self
                .settings
                .ttl
                .map_or(least, |span| span.0.as_secs())
                .max(least),
            Values::Text(_) => TEXT_TTL.max(least),
        };
        let has = self
            .rrsets(&sub)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the records of {name}")))?;
        // Every type that differs goes in one request: deSEC applies all of it, or none.
        let mut changes = Vec::new();
        for (kind, wanted) in kinds(values) {
            let current = has
                .iter()
                .find(|set| set.kind == kind && set.subname == sub);
            let mut values = BTreeSet::new();
            for value in current.into_iter().flat_map(|set| &set.records) {
                values.insert(canonical(kind, value).ok_or_else(|| {
                    Error::new(format!("{name} has a record of the type {kind} that is {value:?}, which is not of its type"))
                })?);
            }
            let same_ttl = wanted.is_empty() || current.is_some_and(|set| set.ttl == ttl);
            if values == wanted && same_ttl {
                continue;
            }
            let records: Vec<String> = wanted
                .iter()
                .map(|value| {
                    if kind == "TXT" {
                        quoted(value)
                    } else {
                        value.clone()
                    }
                })
                .collect();
            changes.push(json!({"subname": sub, "type": kind, "ttl": ttl, "records": records}));
        }
        if changes.is_empty() {
            return Ok(());
        }
        self.call(Method::PATCH, "/rrsets/", &[], Some(Value::Array(changes)))
            .await
            .map_err(|e| e.while_doing(format_args!("writing the records of {name}")))?;
        // Read back: deSEC's API lists what it wrote right away.
        let after = self.rrsets(&sub).await.map_err(|e| {
            e.while_doing(format_args!(
                "reading the records of {name} after the update"
            ))
        })?;
        let after = after.iter().filter(|set| set.subname == sub);
        verify(
            name,
            values,
            after.flat_map(|set| {
                set.records
                    .iter()
                    .map(|value| (set.kind.as_str(), value.as_str()))
            }),
        )
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        let sub = relative(name, &self.settings.zone, "")?;
        let has = self
            .rrsets(&sub)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the TXT records of {name}")))?;
        Ok(Some(
            has.iter()
                .filter(|set| set.kind == "TXT" && set.subname == sub)
                .flat_map(|set| &set.records)
                .map(|value| unquoted(value))
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex as StdMutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Default)]
    struct Server {
        /// The records of each name and type, with their TTL.
        sets: BTreeMap<(String, String), (u64, Vec<String>)>,
        writes: usize,
        slow_down: bool,
    }

    fn serve(server: &Arc<StdMutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            if request.headers.get("authorization").map(String::as_str) != Some("Token good") {
                return Reply::json(401, json!({"detail": "Invalid token."}));
            }
            let mut server = server.lock().unwrap();
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/domains/example.dedyn.io/") => Reply::json(
                    200,
                    json!({"name": "example.dedyn.io", "minimum_ttl": 3600}),
                ),
                ("GET", "/domains/example.dedyn.io/rrsets/") => {
                    let sets: Vec<Value> = server
                        .sets
                        .iter()
                        // Like an API that returns more than the name asked for.
                        .map(|((sub, kind), (ttl, records))| json!({"subname": sub, "type": kind, "ttl": ttl, "records": records}))
                        .collect();
                    Reply::json(200, json!(sets))
                }
                ("PATCH", "/domains/example.dedyn.io/rrsets/") if server.slow_down => {
                    Reply::json(429, json!({"detail": "Request was throttled."}))
                        .header("Retry-After", "7")
                }
                ("PATCH", "/domains/example.dedyn.io/rrsets/") => {
                    server.writes += 1;
                    for set in request.json().as_array().unwrap() {
                        let key = (
                            set["subname"].as_str().unwrap().to_string(),
                            set["type"].as_str().unwrap().to_string(),
                        );
                        let records: Vec<String> = set["records"]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|r| r.as_str().unwrap().to_string())
                            .collect();
                        if records.is_empty() {
                            server.sets.remove(&key);
                        } else {
                            server
                                .sets
                                .insert(key, (set["ttl"].as_u64().unwrap(), records));
                        }
                    }
                    Reply::json(200, json!([]))
                }
                _ => Reply::json(404, json!({"detail": "Not found."})),
            }
        })
    }

    fn provider(fake: &Fake, token: &str, ttl: Option<&str>) -> Desec {
        let mut settings: Settings =
            serde_json::from_value(json!({"token": token, "zone": "example.dedyn.io", "ttl": ttl}))
                .unwrap();
        settings.api = Some(fake.url());
        Desec::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(server: &Arc<StdMutex<Server>>) -> Vec<String> {
        server
            .lock()
            .unwrap()
            .sets
            .iter()
            .map(|((sub, kind), (ttl, records))| format!("{sub:?} {kind} {ttl} {records:?}"))
            .collect()
    }

    #[tokio::test]
    async fn it_writes_what_differs_in_one_request() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let fake = serve(&server);
        // A TTL below the domain's minimum is raised to it.
        let desec = provider(&fake, "good", Some("5m"));
        let name: Fqdn = "nas.example.dedyn.io".parse().unwrap();
        server.lock().unwrap().sets.insert(
            ("other".into(), "AAAA".into()),
            (3600, vec!["2001:db8::f".into()]),
        );
        desec
            .set(&name, &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            [
                r#""nas" A 3600 ["203.0.113.5"]"#,
                r#""nas" AAAA 3600 ["2001:db8::1"]"#,
                r#""other" AAAA 3600 ["2001:db8::f"]"#
            ]
        );
        assert_eq!(server.lock().unwrap().writes, 1);

        // Nothing to do writes nothing, and removing all IPv4 addresses removes only those records.
        desec
            .set(&name, &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().writes, 1);
        desec
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(stored(&server).len(), 2);

        // The zone apex, with a quoted text.
        let zone: Fqdn = "example.dedyn.io".parse().unwrap();
        desec
            .set(&zone, &Values::Text(["to\"ken".to_string()].into()))
            .await
            .unwrap();
        assert_eq!(stored(&server)[0], r#""" TXT 3600 ["\"to\\\"ken\""]"#);
        desec
            .set(&zone, &Values::Text(["to\"ken".to_string()].into()))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().writes,
            3,
            "the same text is not written again"
        );
        assert_eq!(
            desec.texts(&zone).await.unwrap(),
            Some(["to\"ken".to_string()].into())
        );
    }

    #[tokio::test]
    async fn what_it_refuses_says_why_and_how_long_to_wait() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let fake = serve(&server);
        let name: Fqdn = "nas.example.dedyn.io".parse().unwrap();
        let error = provider(&fake, "bad", None)
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "asking for the domain example.dedyn.io: HTTP 401: Invalid token.. The token is refused"
        );
        server.lock().unwrap().slow_down = true;
        let error = provider(&fake, "good", None)
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err();
        assert_eq!(error.retry_after, Some(std::time::Duration::from_secs(7)));
        assert!(
            error
                .to_string()
                .starts_with("writing the records of nas.example.dedyn.io: HTTP 429")
        );
        assert!(
            stored(&server).is_empty(),
            "a refused write changes nothing"
        );

        // A domain not in the token's account.
        let mut settings: Settings =
            serde_json::from_value(json!({"token": "good", "zone": "another.dedyn.io"})).unwrap();
        settings.api = Some(fake.url());
        let other: Fqdn = "nas.another.dedyn.io".parse().unwrap();
        let error = Desec::new(settings, Http::new().unwrap())
            .unwrap()
            .set(&other, &addresses(&[]))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "asking for the domain another.dedyn.io: HTTP 404: Not found.. The domain is not one of the token's account"
        );
    }
}
