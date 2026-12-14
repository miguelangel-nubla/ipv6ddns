//! Cloudflare, through its API (version 4), with an API token.

use std::collections::BTreeSet;
use std::net::IpAddr;

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use values::{Fqdn, Secret, Span};

use crate::http::{Http, send};
use crate::records::{quoted, unquoted, verify};
use crate::{Error, Provider, Values, parse_address, record_type};

const API: &str = "https://api.cloudflare.com/client/v4";
/// The TTL Cloudflare treats as automatic.
const AUTOMATIC: u64 = 1;
/// The TTL of a challenge's TXT records, which are read once and removed: the lowest allowed.
const TEXT_TTL: u64 = 60;
/// Records per page of a list: the most Cloudflare returns.
const PAGE: u32 = 100;

/// Cloudflare, through its API (version 4), with an API token.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// An API token that can edit the zone's DNS: *My Profile*, *API Tokens*, template *Edit zone
    /// DNS*.
    pub token: Secret,
    /// The zone the names are in, such as `example.com`.
    pub zone: Fqdn,
    /// The TTL of the records, at least a minute. Default: Cloudflare's automatic TTL.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// Whether the records go through Cloudflare's proxy, which hides the addresses and passes only
    /// HTTP. Off by default.
    #[serde(default)]
    pub proxied: bool,
    /// Where the API is: another than Cloudflare's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct Cloudflare {
    settings: Settings,
    ttl: u64,
    http: Http,
}

#[derive(Deserialize)]
struct Envelope {
    #[serde(default)]
    success: bool,
    #[serde(default)]
    errors: Vec<ApiError>,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    result_info: Option<ResultInfo>,
}

#[derive(Deserialize)]
struct ApiError {
    #[serde(default)]
    code: i64,
    #[serde(default)]
    message: String,
}

#[derive(Deserialize)]
struct ResultInfo {
    #[serde(default)]
    total_pages: u32,
}

#[derive(Deserialize)]
struct Record {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    content: String,
    #[serde(default)]
    ttl: u64,
    #[serde(default)]
    proxied: Option<bool>,
}

impl Cloudflare {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let ttl = match settings.ttl.map(|span| span.0.as_secs()) {
            None => AUTOMATIC,
            Some(seconds) if seconds >= 60 => seconds,
            Some(seconds) => {
                return Err(format!(
                    "ttl: {seconds}s is a TTL Cloudflare doesn't accept: write at least a minute, such as ttl: 5m, or leave it out for Cloudflare's automatic TTL"
                ));
            }
        };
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
    ) -> Result<Envelope, Error> {
        let url = format!("{}{path}", self.settings.api.as_deref().unwrap_or(API));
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
        let envelope: Envelope = answer.json("Cloudflare's API")?;
        if !envelope.success {
            let said: Vec<String> = envelope
                .errors
                .iter()
                .map(|e| format!("{} (code {})", e.message, e.code))
                .collect();
            let message = if said.is_empty() {
                format!("Cloudflare refused it, HTTP {}", answer.status)
            } else {
                format!("Cloudflare refused it: {}", said.join("; "))
            };
            // A 429 without Retry-After gives no hint, so the update is retried after the zone's
            // own wait, not immediately.
            return Err(Error {
                retry_after: answer.retry_after,
                ..Error::new(message)
            });
        }
        Ok(envelope)
    }

    /// The zone's ID, fetched on each update, since a zone that is deleted and recreated gets a new
    /// one.
    async fn zone_id(&self) -> Result<String, Error> {
        let zone = &self.settings.zone;
        let envelope = self
            .call(Method::GET, "/zones", &[("name", zone.to_string())], None)
            .await
            .map_err(|e| e.while_doing(format_args!("asking for the zone {zone}")))?;
        let ids: Vec<&str> = envelope
            .result
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|z| z.get("id")?.as_str())
            .collect();
        let [id] = ids.as_slice() else {
            return Err(Error::new(format!(
                "the token sees {} zones named {zone}, not one: check the zone's name, and that the token belongs to the account that has the zone and can read it",
                ids.len()
            )));
        };
        Ok((*id).to_string())
    }

    /// Every record of the name, of the requested types, across all pages of the list.
    async fn records(
        &self,
        zone_id: &str,
        name: &Fqdn,
        kinds: &[&str],
    ) -> Result<Vec<Record>, Error> {
        let mut records = Vec::new();
        let mut page = 1;
        loop {
            let query = [
                ("name", name.to_string()),
                ("per_page", PAGE.to_string()),
                ("page", page.to_string()),
            ];
            let envelope = self
                .call(
                    Method::GET,
                    &format!("/zones/{zone_id}/dns_records"),
                    &query,
                    None,
                )
                .await?;
            let listed: Vec<Record> = serde_json::from_value(envelope.result)
                .map_err(|error| Error::new(format!("not a list of records: {error}")))?;
            records.extend(
                listed
                    .into_iter()
                    .filter(|r| kinds.contains(&r.kind.as_str())),
            );
            if envelope
                .result_info
                .is_none_or(|info| page >= info.total_pages)
            {
                return Ok(records);
            }
            page += 1;
        }
    }

    async fn delete(&self, zone_id: &str, record: &Record) -> Result<(), Error> {
        self.call(
            Method::DELETE,
            &format!("/zones/{zone_id}/dns_records/{}", record.id),
            &[],
            None,
        )
        .await
        .map(|_| ())
    }

    async fn set_addresses(
        &self,
        zone_id: &str,
        name: &Fqdn,
        wanted: &BTreeSet<IpAddr>,
    ) -> Result<(), Error> {
        let current = self
            .records(zone_id, name, &["A", "AAAA"])
            .await
            .map_err(|e| e.while_doing(format_args!("reading the records of {name}")))?;
        let has: BTreeSet<IpAddr> = current
            .iter()
            .filter_map(|r| parse_address(&r.content))
            .collect();

        // Missing records first, so the name is never without an address.
        for address in wanted.difference(&has) {
            let body = json!({"type": record_type(*address), "name": name.as_str(), "content": address.to_string(), "ttl": self.record_ttl(), "proxied": self.settings.proxied});
            self.call(
                Method::POST,
                &format!("/zones/{zone_id}/dns_records"),
                &[],
                Some(body),
            )
            .await
            .map_err(|e| e.while_doing(format_args!("adding {address} to {name}")))?;
        }
        let mut kept = BTreeSet::new();
        for record in &current {
            // Non-address records, and duplicates of an address, are removed like unwanted ones.
            let address = parse_address(&record.content);
            if !address.is_some_and(|a| wanted.contains(&a) && kept.insert(a)) {
                self.delete(zone_id, record).await.map_err(|e| {
                    e.while_doing(format_args!("removing {} from {name}", record.content))
                })?;
                continue;
            }
            if record.ttl != self.record_ttl() || record.proxied != Some(self.settings.proxied) {
                let body = json!({"ttl": self.record_ttl(), "proxied": self.settings.proxied});
                self.call(
                    Method::PATCH,
                    &format!("/zones/{zone_id}/dns_records/{}", record.id),
                    &[],
                    Some(body),
                )
                .await
                .map_err(|e| {
                    e.while_doing(format_args!("updating {} of {name}", record.content))
                })?;
            }
        }
        Ok(())
    }

    /// The TTL a record gets at Cloudflare: always automatic when proxied, whatever is asked.
    fn record_ttl(&self) -> u64 {
        if self.settings.proxied {
            AUTOMATIC
        } else {
            self.ttl
        }
    }

    async fn set_text(
        &self,
        zone_id: &str,
        name: &Fqdn,
        wanted: &BTreeSet<String>,
    ) -> Result<(), Error> {
        let current = self
            .records(zone_id, name, &["TXT"])
            .await
            .map_err(|e| e.while_doing(format_args!("reading the TXT records of {name}")))?;
        let mut has = BTreeSet::new();
        for record in &current {
            // Cloudflare returns a TXT record's text with or without quotes, and in quotes with
            // the quotes and backslashes inside escaped.
            let text = unquoted(&record.content);
            if wanted.contains(&text) && has.insert(text) {
                continue;
            }
            self.delete(zone_id, record)
                .await
                .map_err(|e| e.while_doing(format_args!("removing a TXT record of {name}")))?;
        }
        for text in wanted.difference(&has) {
            let body = json!({"type": "TXT", "name": name.as_str(), "content": quoted(text), "ttl": TEXT_TTL});
            self.call(
                Method::POST,
                &format!("/zones/{zone_id}/dns_records"),
                &[],
                Some(body),
            )
            .await
            .map_err(|e| e.while_doing(format_args!("adding a TXT record to {name}")))?;
        }
        Ok(())
    }
}

#[async_trait]
impl Provider for Cloudflare {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let zone_id = self.zone_id().await?;
        match values {
            Values::Addresses(wanted) => self.set_addresses(&zone_id, name, wanted).await?,
            Values::Text(wanted) => self.set_text(&zone_id, name, wanted).await?,
        }
        // Read back, so that a change Cloudflare accepted but didn't apply is an error. Its API
        // lists what it wrote right away.
        let after = self
            .records(&zone_id, name, &["A", "AAAA", "TXT"])
            .await
            .map_err(|e| {
                e.while_doing(format_args!(
                    "reading the records of {name} after the update"
                ))
            })?;
        verify(
            name,
            values,
            after.iter().map(|r| (r.kind.as_str(), r.content.as_str())),
        )
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        let zone_id = self.zone_id().await?;
        let records = self
            .records(&zone_id, name, &["TXT"])
            .await
            .map_err(|e| e.while_doing(format_args!("reading the TXT records of {name}")))?;
        Ok(Some(records.iter().map(|r| unquoted(&r.content)).collect()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Clone, Debug)]
    struct Stored {
        id: String,
        kind: String,
        name: String,
        content: String,
        ttl: u64,
        proxied: bool,
    }

    /// Cloudflare's API with one zone, returning two records per page of a list.
    #[derive(Default)]
    struct Server {
        records: Vec<Stored>,
        next: u32,
        calls: Vec<String>,
        fail: Option<&'static str>,
        /// Whether it reports a new record as created without creating it.
        ignores: bool,
        zone_lookups: u32,
    }

    const TOKEN: &str = "cf-s3cret";

    fn refused(status: u16, code: i64, message: &str) -> Reply {
        Reply::json(
            status,
            json!({"success": false, "errors": [{"code": code, "message": message}], "result": null}),
        )
    }

    fn ok(result: Value) -> Reply {
        Reply::json(
            200,
            json!({"success": true, "errors": [], "result": result}),
        )
    }

    fn serve(server: &Arc<Mutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            let mut server = server.lock().unwrap();
            if request.headers.get("authorization").map(String::as_str) != Some("Bearer cf-s3cret")
            {
                return refused(403, 9109, "Invalid access token");
            }
            let parts: Vec<&str> = request.path.trim_start_matches('/').split('/').collect();
            let call = format!(
                "{} {}",
                request.method,
                parts.last().copied().unwrap_or_default()
            );
            if server.fail == Some(request.method.as_str()) {
                return refused(429, 10000, "Rate limited").header("retry-after", "30");
            }
            match (request.method.as_str(), parts.as_slice()) {
                ("GET", ["zones"]) => {
                    server.zone_lookups += 1;
                    let named =
                        request.query.get("name").map(String::as_str) == Some("example.com");
                    ok(if named {
                        json!([{"id": "zone1"}])
                    } else {
                        json!([])
                    })
                }
                ("GET", ["zones", "zone1", "dns_records"]) => {
                    let name = request.query.get("name").cloned().unwrap_or_default();
                    let page: usize = request
                        .query
                        .get("page")
                        .and_then(|p| p.parse().ok())
                        .unwrap_or(1);
                    let all: Vec<&Stored> =
                        server.records.iter().filter(|r| r.name == name).collect();
                    let listed: Vec<Value> = all
                        .iter()
                        .skip((page - 1) * 2)
                        .take(2)
                        .map(|r| json!({"id": r.id, "type": r.kind, "name": r.name, "content": r.content, "ttl": r.ttl, "proxied": r.proxied}))
                        .collect();
                    Reply::json(
                        200,
                        json!({"success": true, "errors": [], "result": listed, "result_info": {"total_pages": all.len().div_ceil(2)}}),
                    )
                }
                ("POST", ["zones", "zone1", "dns_records"]) if server.ignores => ok(json!({})),
                ("POST", ["zones", "zone1", "dns_records"]) => {
                    let body = request.json();
                    server.next += 1;
                    let stored = Stored {
                        id: format!("r{}", server.next),
                        kind: body["type"].as_str().unwrap().into(),
                        name: body["name"].as_str().unwrap().into(),
                        content: body["content"].as_str().unwrap().into(),
                        ttl: body["ttl"].as_u64().unwrap(),
                        proxied: body["proxied"].as_bool().unwrap_or(false),
                    };
                    server.calls.push(format!("POST {}", stored.content));
                    server.records.push(stored);
                    ok(json!({}))
                }
                ("DELETE", ["zones", "zone1", "dns_records", id]) => {
                    let content = server
                        .records
                        .iter()
                        .find(|r| r.id == *id)
                        .map(|r| r.content.clone())
                        .unwrap_or_default();
                    server.calls.push(format!("DELETE {content}"));
                    server.records.retain(|r| r.id != *id);
                    ok(json!({"id": id}))
                }
                ("PATCH", ["zones", "zone1", "dns_records", id]) => {
                    let body = request.json();
                    let id = (*id).to_string();
                    let record = server.records.iter_mut().find(|r| r.id == id).unwrap();
                    record.ttl = body["ttl"].as_u64().unwrap();
                    record.proxied = body["proxied"].as_bool().unwrap();
                    let content = record.content.clone();
                    server.calls.push(format!("PATCH {content}"));
                    ok(json!({}))
                }
                _ => {
                    server.calls.push(call);
                    refused(404, 7003, "No route for that URI")
                }
            }
        })
    }

    fn provider(fake: &Fake, settings: Value) -> Cloudflare {
        let mut settings: Settings = serde_json::from_value(settings).unwrap();
        settings.api = Some(fake.url());
        Cloudflare::new(settings, Http::new().unwrap()).unwrap()
    }

    fn settings() -> Value {
        json!({"token": TOKEN, "zone": "example.com", "ttl": "5m"})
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
            .map(|r| {
                format!(
                    "{} {} {} {}{}",
                    r.name,
                    r.kind,
                    r.content,
                    r.ttl,
                    if r.proxied { " proxied" } else { "" }
                )
            })
            .collect();
        all.sort();
        all
    }

    fn put(server: &Arc<Mutex<Server>>, kind: &str, name: &str, content: &str, ttl: u64) {
        let mut server = server.lock().unwrap();
        server.next += 1;
        let id = format!("r{}", server.next);
        server.records.push(Stored {
            id,
            kind: kind.into(),
            name: name.into(),
            content: content.into(),
            ttl,
            proxied: false,
        });
    }

    #[tokio::test]
    async fn it_makes_the_records_exactly_the_addresses() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let cloudflare = provider(&fake, settings());
        cloudflare
            .set(&name(), &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            [
                "nas.example.com A 203.0.113.5 300",
                "nas.example.com AAAA 2001:db8::1 300"
            ]
        );

        // The prefix changed: the new address is added before the old one is removed.
        server.lock().unwrap().calls.clear();
        cloudflare
            .set(&name(), &addresses(&["2001:db8:1::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().calls,
            ["POST 2001:db8:1::1", "DELETE 2001:db8::1"]
        );
        assert_eq!(
            server.lock().unwrap().zone_lookups,
            2,
            "the zone is asked for at each update"
        );

        server.lock().unwrap().calls.clear();
        cloudflare
            .set(&name(), &addresses(&["2001:db8:1::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert!(
            server.lock().unwrap().calls.is_empty(),
            "the same again changes nothing"
        );
        cloudflare.set(&name(), &addresses(&[])).await.unwrap();
        assert!(stored(&server).is_empty());
    }

    #[tokio::test]
    async fn it_reads_every_page_and_leaves_the_other_names_and_types() {
        let server = Arc::new(Mutex::new(Server::default()));
        for i in 1..=5 {
            put(
                &server,
                "AAAA",
                "nas.example.com",
                &format!("2001:db8::{i}"),
                300,
            );
        }
        // The same address twice, written differently, a record of another type, and another name.
        put(
            &server,
            "AAAA",
            "nas.example.com",
            "2001:0db8:0:0:0:0:0:1",
            300,
        );
        put(&server, "MX", "nas.example.com", "mail.example.com", 300);
        put(&server, "AAAA", "www.example.com", "2001:db8::99", 300);
        let fake = serve(&server);
        provider(&fake, settings())
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            [
                "nas.example.com AAAA 2001:db8::1 300",
                "nas.example.com MX mail.example.com 300",
                "www.example.com AAAA 2001:db8::99 300"
            ]
        );
    }

    #[tokio::test]
    async fn it_puts_right_the_ttl_and_the_proxy_of_a_record() {
        let server = Arc::new(Mutex::new(Server::default()));
        put(&server, "AAAA", "nas.example.com", "2001:db8::1", 120);
        let fake = serve(&server);
        provider(&fake, settings())
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(stored(&server), ["nas.example.com AAAA 2001:db8::1 300"]);

        // When proxied, the TTL is Cloudflare's automatic one, whatever the settings ask.
        let mut proxied = settings();
        proxied["proxied"] = json!(true);
        provider(&fake, proxied)
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            ["nas.example.com AAAA 2001:db8::1 1 proxied"]
        );

        // Without a TTL in the settings, it's the automatic one too.
        provider(&fake, json!({"token": TOKEN, "zone": "example.com"}))
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(stored(&server), ["nas.example.com AAAA 2001:db8::1 1"]);
    }

    #[tokio::test]
    async fn an_update_that_failed_halfway_is_finished_by_the_next() {
        let server = Arc::new(Mutex::new(Server::default()));
        put(&server, "AAAA", "nas.example.com", "2001:db8::1", 300);
        let fake = serve(&server);
        let cloudflare = provider(&fake, settings());
        cloudflare.zone_id().await.unwrap();
        server.lock().unwrap().fail = Some("DELETE");
        let error = cloudflare
            .set(&name(), &addresses(&["2001:db8::2"]))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "removing 2001:db8::1 from nas.example.com: Cloudflare refused it: Rate limited (code 10000)"
        );
        assert_eq!(
            error.retry_after,
            Some(std::time::Duration::from_secs(30)),
            "it says how long Cloudflare asked to wait"
        );
        assert_eq!(stored(&server).len(), 2);

        server.lock().unwrap().fail = None;
        cloudflare
            .set(&name(), &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(stored(&server), ["nas.example.com AAAA 2001:db8::2 300"]);
    }

    #[tokio::test]
    async fn a_record_cloudflare_says_it_made_and_did_not_is_an_error() {
        let server = Arc::new(Mutex::new(Server::default()));
        put(&server, "AAAA", "nas.example.com", "2001:db8::1", 300);
        server.lock().unwrap().ignores = true;
        let fake = serve(&server);
        let cloudflare = provider(&fake, settings());
        let error = cloudflare
            .set(&name(), &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "after the update, the provider has 2001:db8::1 for nas.example.com AAAA, not 2001:db8::1, 2001:db8::2"
        );

        server.lock().unwrap().ignores = false;
        cloudflare
            .set(&name(), &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn it_writes_the_txt_records_of_a_challenge() {
        let server = Arc::new(Mutex::new(Server::default()));
        put(
            &server,
            "TXT",
            "_acme-challenge.nas.example.com",
            "\"old\"",
            60,
        );
        put(
            &server,
            "TXT",
            "_acme-challenge.nas.example.com",
            "kept",
            60,
        );
        put(
            &server,
            "AAAA",
            "_acme-challenge.nas.example.com",
            "2001:db8::1",
            300,
        );
        let fake = serve(&server);
        let cloudflare = provider(&fake, settings());
        assert!(cloudflare.writes_text());
        let challenge: Fqdn = "_acme-challenge.nas.example.com".parse().unwrap();
        let wanted = Values::Text(["kept".to_string(), "new".to_string()].into());
        cloudflare.set(&challenge, &wanted).await.unwrap();
        assert_eq!(
            cloudflare.texts(&challenge).await.unwrap(),
            Some(["kept".to_string(), "new".to_string()].into())
        );
        assert_eq!(
            stored(&server),
            [
                "_acme-challenge.nas.example.com AAAA 2001:db8::1 300",
                "_acme-challenge.nas.example.com TXT \"new\" 60",
                "_acme-challenge.nas.example.com TXT kept 60"
            ]
        );
        cloudflare
            .set(&challenge, &Values::Text(BTreeSet::new()))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            ["_acme-challenge.nas.example.com AAAA 2001:db8::1 300"]
        );
    }

    #[tokio::test]
    async fn a_text_with_quotes_is_written_escaped_and_read_as_the_same() {
        let server = Arc::new(Mutex::new(Server::default()));
        let challenge = "_acme-challenge.nas.example.com";
        put(&server, "TXT", challenge, r#""say \"hi\"""#, 60);
        let fake = serve(&server);
        let cloudflare = provider(&fake, settings());
        let challenge: Fqdn = challenge.parse().unwrap();
        let wanted = |texts: &[&str]| Values::Text(texts.iter().map(ToString::to_string).collect());
        cloudflare
            .set(&challenge, &wanted(&[r#"say "hi""#]))
            .await
            .unwrap();
        assert!(
            server.lock().unwrap().calls.is_empty(),
            "the text it has is the one wanted"
        );
        cloudflare
            .set(&challenge, &wanted(&[r#"say "hi""#, r"a \ b"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls, [r#"POST "a \\ b""#]);
    }

    #[tokio::test]
    async fn a_zone_the_token_does_not_see_is_said_so() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let other = provider(&fake, json!({"token": TOKEN, "zone": "example.org"}));
        let error = other
            .set(
                &"nas.example.org".parse().unwrap(),
                &addresses(&["2001:db8::1"]),
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with(
                "the token sees 0 zones named example.org, not one: check the zone's name"
            ),
            "{error}"
        );

        let wrong = provider(&fake, json!({"token": "another", "zone": "example.com"}));
        let error = wrong
            .set(&name(), &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "asking for the zone example.com: Cloudflare refused it: Invalid access token (code 9109)"
        );
    }

    #[test]
    fn its_settings_say_what_is_wrong() {
        let build = |ttl: &str| {
            Cloudflare::new(
                serde_json::from_value(json!({"token": "t", "zone": "example.com", "ttl": ttl}))
                    .unwrap(),
                Http::new().unwrap(),
            )
            .map(|_| ())
        };
        assert!(build("1m").is_ok());
        let error = build("30s").unwrap_err();
        assert_eq!(
            error,
            "ttl: 30s is a TTL Cloudflare doesn't accept: write at least a minute, such as ttl: 5m, or leave it out for Cloudflare's automatic TTL"
        );
        assert!(build("0").is_err());
    }
}
