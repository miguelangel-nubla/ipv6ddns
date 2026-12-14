//! DigitalOcean, through its API (version 2), with a personal access token.

use std::collections::BTreeSet;

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{Kept, PerRecord, apply, relative};
use crate::{Error, Provider, Values};

const API: &str = "https://api.digitalocean.com/v2";
const DEFAULT_TTL: u64 = 3600;
/// The lowest TTL DigitalOcean accepts.
const LEAST_TTL: u64 = 30;
/// The TTL of a challenge's TXT records, which are read once and removed.
const TEXT_TTL: u64 = 60;
/// Records per page of a list: the most DigitalOcean returns.
const PAGE: u32 = 200;

/// DigitalOcean, through its API (version 2), with a personal access token.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// A personal access token with write access: *API*, *Tokens*, with the scope of the domains.
    pub token: Secret,
    /// The domain the names are in, such as `example.com`.
    pub zone: Fqdn,
    /// The TTL of the records, at least 30 seconds. Default: an hour.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// Where the API is: another than DigitalOcean's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct DigitalOcean {
    settings: Settings,
    ttl: u64,
    http: Http,
}

impl DigitalOcean {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let ttl = settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs());
        if ttl < LEAST_TTL {
            return Err(format!(
                "ttl: {ttl}s is a TTL DigitalOcean refuses: write {LEAST_TTL} seconds at the least, as ttl: 5m"
            ));
        }
        Ok(Self {
            settings,
            ttl,
            http,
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
            .bearer_auth(self.settings.token.expose())
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = send(request).await?;
        if answer.status.is_success() {
            return Ok(answer);
        }
        let said = answer.field(&["message"]);
        let hint = match answer.status.as_u16() {
            401 | 403 => {
                ". The token is refused: it must be one that can write the domain's records"
            }
            404 => ". The domain is not one of the token's account",
            _ => "",
        };
        Err(answer.refused(&format!("{said}{hint}")))
    }
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    domain_records: Vec<Record>,
    #[serde(default)]
    links: Value,
}

#[derive(Deserialize)]
struct Record {
    id: u64,
    #[serde(default)]
    data: String,
    #[serde(default)]
    ttl: u64,
}

#[async_trait]
impl PerRecord for DigitalOcean {
    type Id = u64;

    async fn list(&self, name: &Fqdn, kind: &str) -> Result<Vec<Kept<u64>>, Error> {
        let mut kept = Vec::new();
        for page in 1.. {
            let query = [
                ("name", name.to_string()),
                ("type", kind.to_string()),
                ("per_page", PAGE.to_string()),
                ("page", page.to_string()),
            ];
            let listed: Page = self
                .call(Method::GET, "/records", &query, None)
                .await?
                .json("DigitalOcean's API")?;
            let last = listed.domain_records.is_empty() || listed.links["pages"]["next"].is_null();
            kept.extend(listed.domain_records.into_iter().map(|record| Kept {
                id: record.id,
                value: record.data,
                ttl: Some(record.ttl),
            }));
            if last {
                break;
            }
        }
        Ok(kept)
    }

    async fn create(&self, name: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<(), Error> {
        let record = json!({
            "type": kind,
            "name": relative(name, &self.settings.zone, "@")?,
            "data": value,
            "ttl": ttl,
        });
        self.call(Method::POST, "/records", &[], Some(record))
            .await?;
        Ok(())
    }

    async fn delete(&self, id: &u64) -> Result<(), Error> {
        self.call(Method::DELETE, &format!("/records/{id}"), &[], None)
            .await?;
        Ok(())
    }

    async fn retime(&self, _: &Fqdn, _: &str, record: &Kept<u64>, ttl: u64) -> Result<(), Error> {
        let path = format!("/records/{}", record.id);
        self.call(Method::PATCH, &path, &[], Some(json!({"ttl": ttl})))
            .await?;
        Ok(())
    }
}

#[async_trait]
impl Provider for DigitalOcean {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        relative(name, &self.settings.zone, "@")?;
        let ttl = match values {
            Values::Addresses(_) => self.ttl,
            Values::Text(_) => TEXT_TTL.max(LEAST_TTL),
        };
        apply(self, name, values, ttl).await.map(|_| ())
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        relative(name, &self.settings.zone, "@")?;
        crate::records::texts(self, name).await.map(Some)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    const TOKEN: &str = "dop_v1_secret";

    /// A domain's records as DigitalOcean keeps them, and the requests made to it.
    #[derive(Default)]
    struct Server {
        next: u64,
        records: Vec<(u64, String, String, String, u64)>,
        calls: Vec<String>,
    }

    fn serve(server: &Arc<Mutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            if request.headers.get("authorization").map(String::as_str)
                != Some("Bearer dop_v1_secret")
            {
                return Reply::json(
                    401,
                    json!({"id": "Unauthorized", "message": "Unable to authenticate you"}),
                );
            }
            let mut server = server.lock().unwrap();
            let Some(rest) = request.path.strip_prefix("/domains/example.com/records") else {
                return Reply::json(
                    404,
                    json!({"message": "The resource you requested could not be found."}),
                );
            };
            let id: Option<u64> = rest.trim_start_matches('/').parse().ok();
            match (request.method.as_str(), id) {
                ("GET", None) => {
                    let (name, kind) = (&request.query["name"], &request.query["type"]);
                    let page: usize = request.query["page"].parse().unwrap();
                    let all: Vec<_> = server
                        .records
                        .iter()
                        .filter(|r| {
                            let full = if r.2 == "@" { "example.com".to_string() } else { format!("{}.example.com", r.2) };
                            full == *name && r.1 == *kind
                        })
                        .map(|r| json!({"id": r.0, "type": r.1, "name": r.2, "data": r.3, "ttl": r.4}))
                        .collect();
                    // Two per page, so a longer list has several pages.
                    let records: Vec<_> =
                        all.iter().skip((page - 1) * 2).take(2).cloned().collect();
                    let more = all.len() > page * 2;
                    let links = if more {
                        json!({"pages": {"next": "x"}})
                    } else {
                        json!({})
                    };
                    Reply::json(200, json!({"domain_records": records, "links": links}))
                }
                ("POST", None) => {
                    let body = request.json();
                    server.next += 1;
                    let id = server.next;
                    let text = |key: &str| body[key].as_str().unwrap().to_string();
                    server.calls.push(format!("POST {}", text("data")));
                    server.records.push((
                        id,
                        text("type"),
                        text("name"),
                        text("data"),
                        body["ttl"].as_u64().unwrap(),
                    ));
                    Reply::json(201, json!({"domain_record": {"id": id}}))
                }
                ("DELETE", Some(id)) => {
                    let value = server
                        .records
                        .iter()
                        .find(|r| r.0 == id)
                        .map(|r| r.3.clone())
                        .unwrap_or_default();
                    server.calls.push(format!("DELETE {value}"));
                    server.records.retain(|r| r.0 != id);
                    Reply::text(204, "")
                }
                ("PATCH", Some(id)) => {
                    let ttl = request.json()["ttl"].as_u64().unwrap();
                    server.calls.push(format!("PATCH {id} {ttl}"));
                    for record in server.records.iter_mut().filter(|r| r.0 == id) {
                        record.4 = ttl;
                    }
                    Reply::json(200, json!({}))
                }
                _ => Reply::json(405, json!({"message": "no"})),
            }
        })
    }

    fn provider(fake: &Fake, token: &str) -> DigitalOcean {
        let mut settings: Settings =
            serde_json::from_value(json!({"token": token, "zone": "example.com", "ttl": "5m"}))
                .unwrap();
        settings.api = Some(fake.url());
        DigitalOcean::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn name() -> Fqdn {
        "nas.example.com".parse().unwrap()
    }

    fn stored(server: &Arc<Mutex<Server>>) -> Vec<String> {
        let mut all: Vec<String> = server
            .lock()
            .unwrap()
            .records
            .iter()
            .map(|r| format!("{} {} {} {}", r.2, r.1, r.3, r.4))
            .collect();
        all.sort();
        all
    }

    #[tokio::test]
    async fn it_makes_the_records_exactly_the_addresses() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let ocean = provider(&fake, TOKEN);
        ocean
            .set(&name(), &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            ["nas A 203.0.113.5 300", "nas AAAA 2001:db8::1 300"]
        );

        // The prefix changed: the new address is added before the old one is removed.
        server.lock().unwrap().calls.clear();
        ocean
            .set(&name(), &addresses(&["2001:db8:1::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().calls,
            ["POST 2001:db8:1::1", "DELETE 2001:db8::1"]
        );

        // Nothing to do sends nothing but the read.
        server.lock().unwrap().calls.clear();
        ocean
            .set(&name(), &addresses(&["2001:db8:1::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert!(server.lock().unwrap().calls.is_empty());

        // The zone apex is written as DigitalOcean names it, and an empty set removes all records.
        ocean
            .set(
                &"example.com".parse().unwrap(),
                &addresses(&["2001:db8::2"]),
            )
            .await
            .unwrap();
        ocean.set(&name(), &addresses(&[])).await.unwrap();
        assert_eq!(stored(&server), ["@ AAAA 2001:db8::2 300"]);
    }

    #[tokio::test]
    async fn it_reads_every_page_and_puts_the_ttl_right() {
        let server = Arc::new(Mutex::new(Server::default()));
        {
            let mut server = server.lock().unwrap();
            for n in 1..=5u64 {
                server.records.push((
                    n,
                    "AAAA".into(),
                    "nas".into(),
                    format!("2001:db8::{n}"),
                    300,
                ));
            }
            server
                .records
                .push((6, "AAAA".into(), "nas".into(), "2001:0db8::1".into(), 300));
            server
                .records
                .push((7, "AAAA".into(), "www".into(), "2001:db8::99".into(), 300));
            server.records[0].4 = 60;
            server.next = 7;
        }
        let fake = serve(&server);
        provider(&fake, TOKEN)
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            ["nas AAAA 2001:db8::1 300", "www AAAA 2001:db8::99 300"]
        );
    }

    #[tokio::test]
    async fn it_writes_the_text_of_a_challenge() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let ocean = provider(&fake, TOKEN);
        assert!(ocean.writes_text());
        let challenge: Fqdn = "_acme-challenge.nas.example.com".parse().unwrap();
        ocean
            .set(&challenge, &Values::Text(["token-1".to_string()].into()))
            .await
            .unwrap();
        assert_eq!(stored(&server), ["_acme-challenge.nas TXT token-1 60"]);
        assert_eq!(
            ocean.texts(&challenge).await.unwrap(),
            Some(["token-1".to_string()].into())
        );
        ocean
            .set(&challenge, &Values::Text(Default::default()))
            .await
            .unwrap();
        assert!(stored(&server).is_empty());
    }

    #[tokio::test]
    async fn what_it_refuses_is_said_without_the_token() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let error = provider(&fake, "wrong-token")
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "reading the A records of nas.example.com: HTTP 401: Unable to authenticate you. The token is refused: it must be one that can write the domain's records"
        );
        assert!(!error.contains("wrong-token"));
        let other = provider(&fake, TOKEN)
            .set(&"nas.other.org".parse().unwrap(), &addresses(&[]))
            .await
            .unwrap_err();
        assert_eq!(
            other.to_string(),
            "nas.other.org is not of the zone example.com"
        );
        // A domain not in the token's account.
        let mut settings: Settings =
            serde_json::from_value(json!({"token": TOKEN, "zone": "other.org"})).unwrap();
        settings.api = Some(fake.url());
        let error = DigitalOcean::new(settings, Http::new().unwrap())
            .unwrap()
            .set(&"nas.other.org".parse().unwrap(), &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.ends_with("HTTP 404: The resource you requested could not be found.. The domain is not one of the token's account"),
            "{error}"
        );
        let settings: Settings =
            serde_json::from_value(json!({"token": "t", "zone": "example.com", "ttl": "10s"}))
                .unwrap();
        let refused = DigitalOcean::new(settings, Http::new().unwrap())
            .err()
            .unwrap();
        assert!(
            refused.starts_with("ttl: 10s is a TTL DigitalOcean refuses"),
            "{refused}"
        );
    }
}
