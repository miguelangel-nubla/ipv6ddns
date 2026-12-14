//! Porkbun, through its API (version 3), with the account's two keys in each request.

use std::collections::BTreeSet;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{Kept, PerRecord, apply, relative};
use crate::{Error, Provider, Values};

const API: &str = "https://api.porkbun.com/api/json/v3";
/// The lowest TTL Porkbun accepts, which is also its default.
const LEAST_TTL: u64 = 600;

/// Porkbun, through its API (version 3), with the account's two keys in each request.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The account's API key, such as `pk1_...`.
    pub api_key: Secret,
    /// The secret key that came with it, such as `sk1_...`.
    pub secret_api_key: Secret,
    /// The domain the names are in, such as `example.com`. Turn on *API Access* for it, in *Domain
    /// Management*.
    pub zone: Fqdn,
    /// The TTL of the records, at least ten minutes. Default: ten minutes.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// Where the API is: another than Porkbun's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct Porkbun {
    settings: Settings,
    ttl: u64,
    http: Http,
}

impl Porkbun {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let ttl = settings.ttl.map_or(LEAST_TTL, |span| span.0.as_secs());
        if ttl < LEAST_TTL {
            return Err(format!(
                "ttl: {ttl}s is a TTL Porkbun doesn't accept: write at least ten minutes, such as ttl: 10m"
            ));
        }
        Ok(Self {
            settings,
            ttl,
            http,
        })
    }

    /// Calls the API: every request is a POST with the keys in its body.
    async fn call(&self, path: &str, mut fields: Value) -> Result<Answer, Error> {
        let api = self.settings.api.as_deref().unwrap_or(API);
        fields["apikey"] = json!(self.settings.api_key.expose());
        fields["secretapikey"] = json!(self.settings.secret_api_key.expose());
        let answer = send(
            self.http
                .client()
                .post(format!("{api}{path}"))
                .json(&fields),
        )
        .await?;
        let body: Value = answer.json("Porkbun's API")?;
        if answer.status.is_success() && body["status"] == "SUCCESS" {
            return Ok(answer);
        }
        let said = body["message"].as_str().unwrap_or_default();
        let lower = said.to_ascii_lowercase();
        let zone = &self.settings.zone;
        let hint = if lower.contains("api key") {
            ". The keys were refused".to_string()
        } else if lower.contains("opted in") || lower.contains("api access") {
            format!(". Turn on API Access for {zone}, in Domain Management")
        } else {
            String::new()
        };
        let mut error = answer.refused(&format!("{said}{hint}"));
        // Porkbun also uses this status for rate limiting.
        if answer.status.as_u16() == 503 && error.retry_after.is_none() {
            error.retry_after = Some(std::time::Duration::from_secs(1));
        }
        Err(error)
    }

    fn record(&self, name: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<Value, Error> {
        Ok(json!({
            "name": relative(name, &self.settings.zone, "")?,
            "type": kind,
            "content": value,
            "ttl": ttl.to_string(),
        }))
    }
}

#[derive(Deserialize)]
struct Listed {
    #[serde(default)]
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    id: Value,
    #[serde(default)]
    name: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    ttl: Value,
}

#[async_trait]
impl PerRecord for Porkbun {
    type Id = String;

    async fn list(&self, name: &Fqdn, kind: &str) -> Result<Vec<Kept<String>>, Error> {
        let zone = &self.settings.zone;
        let sub = relative(name, zone, "")?;
        let path = if sub.is_empty() {
            format!("/dns/retrieveByNameType/{zone}/{kind}")
        } else {
            format!("/dns/retrieveByNameType/{zone}/{kind}/{sub}")
        };
        let listed: Listed = self.call(&path, json!({})).await?.json("Porkbun's API")?;
        let text = |value: &Value| match value {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        };
        Ok(listed
            .records
            .into_iter()
            // The name comes back in full, and only this name's records match.
            .filter(|record| {
                record
                    .name
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(name.as_str())
            })
            .map(|record| Kept {
                id: text(&record.id),
                value: record.content,
                ttl: text(&record.ttl).parse().ok(),
            })
            .collect())
    }

    async fn create(&self, name: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<(), Error> {
        let path = format!("/dns/create/{}", self.settings.zone);
        self.call(&path, self.record(name, kind, value, ttl)?)
            .await?;
        Ok(())
    }

    async fn delete(&self, _: &Fqdn, id: &String) -> Result<(), Error> {
        let path = format!("/dns/delete/{}/{id}", self.settings.zone);
        self.call(&path, json!({})).await?;
        Ok(())
    }

    async fn retime(
        &self,
        name: &Fqdn,
        kind: &str,
        record: &Kept<String>,
        ttl: u64,
    ) -> Result<(), Error> {
        let path = format!("/dns/edit/{}/{}", self.settings.zone, record.id);
        self.call(&path, self.record(name, kind, &record.value, ttl)?)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl Provider for Porkbun {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        relative(name, &self.settings.zone, "")?;
        let ttl = match values {
            Values::Addresses(_) => self.ttl,
            Values::Text(_) => LEAST_TTL,
        };
        apply(self, name, values, ttl).await.map(|_| ())
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        relative(name, &self.settings.zone, "")?;
        crate::records::texts(self, name).await.map(Some)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Default)]
    struct Server {
        next: u64,
        /// The ID, type, full name, content and TTL.
        records: Vec<(u64, String, String, String, String)>,
        calls: Vec<String>,
    }

    fn serve(server: &Arc<Mutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            let body = request.json();
            if request.method != "POST" {
                return Reply::text(405, "<html>no</html>");
            }
            if body["apikey"] != "pk1_key" || body["secretapikey"] != "sk1_secret" {
                return Reply::json(
                    400,
                    json!({"status": "ERROR", "message": "Invalid API key. (002)"}),
                );
            }
            let mut server = server.lock().unwrap();
            let parts: Vec<&str> = request
                .path
                .trim_start_matches("/dns/")
                .split('/')
                .collect();
            let full = |sub: &str| {
                if sub.is_empty() {
                    "example.com".to_string()
                } else {
                    format!("{sub}.example.com")
                }
            };
            match parts.as_slice() {
                ["retrieveByNameType", "example.com", kind, rest @ ..] => {
                    let name = full(rest.first().copied().unwrap_or_default());
                    // Like an API that returns names under the one asked would.
                    let records: Vec<Value> = server
                        .records
                        .iter()
                        .filter(|r| r.1 == *kind && r.2.ends_with(&name))
                        .map(|r| json!({"id": r.0.to_string(), "name": r.2, "type": r.1, "content": r.3, "ttl": r.4}))
                        .collect();
                    Reply::json(200, json!({"status": "SUCCESS", "records": records}))
                }
                ["create", "example.com"] => {
                    server.next += 1;
                    let id = server.next;
                    let text = |key: &str| body[key].as_str().unwrap().to_string();
                    server.calls.push(format!("create {}", text("content")));
                    server.records.push((
                        id,
                        text("type"),
                        full(&text("name")),
                        text("content"),
                        text("ttl"),
                    ));
                    Reply::json(200, json!({"status": "SUCCESS", "id": id}))
                }
                ["delete", "example.com", id] => {
                    server.calls.push(format!("delete {id}"));
                    server.records.retain(|r| r.0.to_string() != *id);
                    Reply::json(200, json!({"status": "SUCCESS"}))
                }
                ["edit", "example.com", id] => {
                    let ttl = body["ttl"].as_str().unwrap().to_string();
                    server.calls.push(format!("edit {id} {ttl}"));
                    for record in server.records.iter_mut().filter(|r| r.0.to_string() == *id) {
                        record.4 = ttl.clone();
                    }
                    Reply::json(200, json!({"status": "SUCCESS"}))
                }
                _ => Reply::json(
                    400,
                    json!({"status": "ERROR", "message": "Domain is not opted in to API access."}),
                ),
            }
        })
    }

    fn provider(fake: &Fake, key: &str, zone: &str) -> Porkbun {
        let mut settings: Settings = serde_json::from_value(
            json!({"api_key": key, "secret_api_key": "sk1_secret", "zone": zone}),
        )
        .unwrap();
        settings.api = Some(fake.url());
        Porkbun::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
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
        let porkbun = provider(&fake, "pk1_key", "example.com");
        let name: Fqdn = "nas.example.com".parse().unwrap();
        // A record of a name under this one, and one of this name with its own TTL.
        server.lock().unwrap().records.push((
            90,
            "AAAA".into(),
            "a.nas.example.com".into(),
            "2001:db8::99".into(),
            "600".into(),
        ));
        server.lock().unwrap().records.push((
            91,
            "AAAA".into(),
            "nas.example.com".into(),
            "2001:db8::1".into(),
            "900".into(),
        ));
        porkbun
            .set(&name, &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            [
                "a.nas.example.com AAAA 2001:db8::99 600",
                "nas.example.com A 203.0.113.5 600",
                "nas.example.com AAAA 2001:db8::1 600"
            ]
        );
        assert_eq!(
            server.lock().unwrap().calls,
            ["create 203.0.113.5", "edit 91 600"]
        );

        // Once correct, the same addresses cause no write.
        server.lock().unwrap().calls.clear();
        porkbun
            .set(&name, &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert!(server.lock().unwrap().calls.is_empty());

        // The zone apex, a text, and then an empty set.
        let zone: Fqdn = "example.com".parse().unwrap();
        porkbun
            .set(&zone, &Values::Text(["token".to_string()].into()))
            .await
            .unwrap();
        assert!(stored(&server).contains(&"example.com TXT token 600".to_string()));
        assert_eq!(
            porkbun.texts(&zone).await.unwrap(),
            Some(["token".to_string()].into())
        );
        porkbun
            .set(&zone, &Values::Text(Default::default()))
            .await
            .unwrap();
        porkbun.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(stored(&server), ["a.nas.example.com AAAA 2001:db8::99 600"]);
    }

    #[tokio::test]
    async fn what_it_refuses_says_what_to_do() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let name: Fqdn = "nas.example.com".parse().unwrap();
        let error = provider(&fake, "pk1_other", "example.com")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "reading the A records of nas.example.com: HTTP 400: Invalid API key. (002). The keys were refused"
        );
        let other: Fqdn = "nas.example.org".parse().unwrap();
        let error = provider(&fake, "pk1_key", "example.org")
            .set(&other, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.ends_with("Turn on API Access for example.org, in Domain Management"),
            "{error}"
        );
        let low: Settings = serde_json::from_value(
            json!({"api_key": "k", "secret_api_key": "s", "zone": "example.com", "ttl": "5m"}),
        )
        .unwrap();
        assert!(
            Porkbun::new(low, Http::new().unwrap())
                .err()
                .unwrap()
                .starts_with("ttl: 300s is a TTL Porkbun doesn't accept")
        );
    }
}
