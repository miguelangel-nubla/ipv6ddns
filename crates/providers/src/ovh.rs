//! OVH, through its API. Each request is signed with the keys of an application and of its user.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use sha1::{Digest, Sha1};
use tokio::sync::Mutex;
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{Kept, PerRecord, apply, relative};
use crate::{Error, Provider, Values};

const DEFAULT_TTL: u64 = 3600;
/// The lowest TTL OVH accepts.
const LEAST_TTL: u64 = 60;
/// The TTL of a challenge's TXT records, which are read once and removed.
const TEXT_TTL: u64 = 60;

/// OVH, through its API. Each request is signed with the keys of an application and of its user.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Which OVH: `ovh-eu`, `ovh-ca`, `ovh-us`, or the URL of an API. Default: `ovh-eu`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// The key of the application created for ipv6ddns.
    pub application_key: String,
    /// The application's secret.
    pub application_secret: Secret,
    /// The key that lets the application act for the account. It must allow GET, POST, PUT and
    /// DELETE on `/domain/zone/<zone>/*`.
    pub consumer_key: Secret,
    /// The zone the names are in, such as `example.com`.
    pub zone: Fqdn,
    /// The TTL of the records, at least a minute. Default: an hour.
    #[serde(default)]
    pub ttl: Option<Span>,
}

pub struct Ovh {
    settings: Settings,
    api: String,
    ttl: u64,
    http: Http,
    /// How far OVH's clock is from this machine's, in seconds. Fetched once, and again after a
    /// refused request, since this machine's clock may have been corrected since.
    clock: Mutex<Option<i64>>,
    /// Whether the zone has changes OVH hasn't been told to publish yet. It survives a failed
    /// update, so the next one publishes what that one changed.
    unpublished: AtomicBool,
}

/// The API URL for an endpoint's name, or the URL itself.
fn api_of(endpoint: Option<&str>) -> Result<String, String> {
    Ok(match endpoint.unwrap_or("ovh-eu") {
        "ovh-eu" => "https://eu.api.ovh.com/1.0".to_string(),
        "ovh-ca" => "https://ca.api.ovh.com/1.0".to_string(),
        "ovh-us" => "https://api.us.ovhcloud.com/1.0".to_string(),
        url if url.starts_with("https://") || url.starts_with("http://127.0.0.1") => {
            url.trim_end_matches('/').to_string()
        }
        other => {
            return Err(format!(
                "endpoint: {other:?} is no endpoint of OVH: write ovh-eu, ovh-ca or ovh-us, or the URL of an API, as https://eu.api.ovh.com/1.0"
            ));
        }
    })
}

/// A request's signature, as OVH verifies it.
fn signature(
    secret: &str,
    consumer: &str,
    method: &str,
    url: &str,
    body: &str,
    time: i64,
) -> String {
    let signed = format!("{secret}+{consumer}+{method}+{url}+{body}+{time}");
    let digest = Sha1::digest(signed.as_bytes());
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("$1${hex}")
}

impl Ovh {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let ttl = settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs());
        if ttl < LEAST_TTL {
            return Err(format!(
                "ttl: {ttl}s is a TTL OVH doesn't accept: write at least a minute, such as ttl: 5m"
            ));
        }
        Ok(Self {
            api: api_of(settings.endpoint.as_deref())?,
            settings,
            ttl,
            http,
            clock: Mutex::new(None),
            unpublished: AtomicBool::new(false),
        })
    }

    /// The current time by OVH's clock: a request signed with another time is refused.
    async fn time(&self) -> Result<i64, Error> {
        let ours = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |since| since.as_secs() as i64);
        let mut clock = self.clock.lock().await;
        if let Some(ahead) = *clock {
            return Ok(ours + ahead);
        }
        let answer = send(self.http.client().get(format!("{}/auth/time", self.api))).await?;
        let theirs: i64 = std::str::from_utf8(&answer.body)
            .ok()
            .and_then(|text| text.trim().parse().ok())
            .ok_or_else(|| answer.refused("not a time from OVH's API: check the endpoint"))?;
        *clock = Some(theirs - ours);
        Ok(theirs)
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Answer, Error> {
        let zone = &self.settings.zone;
        // The URL is signed exactly as sent: with a query only when there is one.
        let base = format!("{}/domain/zone/{zone}{path}", self.api);
        let url = if query.is_empty() {
            reqwest::Url::parse(&base)
        } else {
            reqwest::Url::parse_with_params(&base, query)
        }
        .map_err(|error| Error::new(format!("the endpoint is not a valid URL: {error}")))?;
        let body = body.map(|body| body.to_string()).unwrap_or_default();
        let time = self.time().await?;
        let signed = signature(
            self.settings.application_secret.expose(),
            self.settings.consumer_key.expose(),
            method.as_str(),
            url.as_str(),
            &body,
            time,
        );
        let mut request = self
            .http
            .client()
            .request(method, url)
            .header("X-Ovh-Application", &self.settings.application_key)
            .header("X-Ovh-Consumer", self.settings.consumer_key.expose())
            .header("X-Ovh-Timestamp", time.to_string())
            .header("X-Ovh-Signature", signed);
        if !body.is_empty() {
            request = request
                .header("Content-Type", "application/json")
                .body(body);
        }
        let answer = send(request).await?;
        if answer.status.is_success() {
            return Ok(answer);
        }
        if matches!(answer.status.as_u16(), 400 | 401 | 403) {
            *self.clock.lock().await = None;
        }
        let said = answer.field(&["message"]);
        let hint = match answer.status.as_u16() {
            401 | 403 => format!(
                ". The keys were refused: the consumer key must allow GET, POST, PUT and DELETE on /domain/zone/{zone}/*"
            ),
            404 => ". The zone isn't in the account, or the endpoint is the wrong one".to_string(),
            _ => String::new(),
        };
        Err(answer.refused(&format!("{said}{hint}")))
    }

    /// Tells OVH to publish the zone's changes. The flag is cleared before the refresh is
    /// requested: another update that makes a change meanwhile sets it again and publishes its own
    /// change.
    async fn publish(&self) -> Result<(), Error> {
        self.unpublished.store(false, Ordering::SeqCst);
        self.call(Method::POST, "/refresh", &[], None)
            .await
            .map_err(|e| {
                self.unpublished.store(true, Ordering::SeqCst);
                e.while_doing(format_args!("publishing the zone {}", self.settings.zone))
            })?;
        Ok(())
    }
}

#[derive(Deserialize)]
struct Record {
    id: u64,
    #[serde(default, rename = "subDomain", deserialize_with = "or_default")]
    sub_domain: String,
    #[serde(default, deserialize_with = "or_default")]
    target: String,
    #[serde(default, deserialize_with = "or_default")]
    ttl: u64,
}

/// A null field, as OVH's API may send, read as a missing one.
fn or_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Option::unwrap_or_default)
}

#[async_trait]
impl PerRecord for Ovh {
    type Id = u64;

    async fn list(&self, name: &Fqdn, kind: &str) -> Result<Vec<Kept<u64>>, Error> {
        let sub = relative(name, &self.settings.zone, "")?;
        let query = [("fieldType", kind.to_string()), ("subDomain", sub.clone())];
        let ids: Vec<u64> = self
            .call(Method::GET, "/record", &query, None)
            .await?
            .json("OVH's API")?;
        let mut kept = Vec::new();
        for id in ids {
            let record: Record = self
                .call(Method::GET, &format!("/record/{id}"), &[], None)
                .await?
                .json("OVH's API")?;
            // The zone apex is the empty name, which an API may treat as every name.
            if record.sub_domain.eq_ignore_ascii_case(&sub) {
                kept.push(Kept {
                    id: record.id,
                    value: record.target,
                    ttl: Some(record.ttl),
                });
            }
        }
        Ok(kept)
    }

    async fn create(&self, name: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<(), Error> {
        let record = json!({
            "fieldType": kind,
            "subDomain": relative(name, &self.settings.zone, "")?,
            "target": value,
            "ttl": ttl,
        });
        self.unpublished.store(true, Ordering::SeqCst);
        self.call(Method::POST, "/record", &[], Some(record))
            .await?;
        Ok(())
    }

    async fn delete(&self, _: &Fqdn, id: &u64) -> Result<(), Error> {
        self.unpublished.store(true, Ordering::SeqCst);
        self.call(Method::DELETE, &format!("/record/{id}"), &[], None)
            .await?;
        Ok(())
    }

    async fn retime(
        &self,
        name: &Fqdn,
        _: &str,
        record: &Kept<u64>,
        ttl: u64,
    ) -> Result<(), Error> {
        let change = json!({
            "subDomain": relative(name, &self.settings.zone, "")?,
            "target": record.value,
            "ttl": ttl,
        });
        self.unpublished.store(true, Ordering::SeqCst);
        self.call(
            Method::PUT,
            &format!("/record/{}", record.id),
            &[],
            Some(change),
        )
        .await?;
        Ok(())
    }
}

#[async_trait]
impl Provider for Ovh {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        relative(name, &self.settings.zone, "")?;
        let ttl = match values {
            Values::Addresses(_) => self.ttl,
            Values::Text(_) => TEXT_TTL,
        };
        let applied = apply(self, name, values, ttl).await;
        // Changes are published even when the update failed after making them.
        if self.unpublished.load(Ordering::SeqCst) {
            let published = self.publish().await;
            applied?;
            return published;
        }
        applied.map(|_| ())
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
    use std::sync::{Arc, Mutex as StdMutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Default)]
    struct Server {
        next: u64,
        records: Vec<(u64, String, String, String, u64)>,
        calls: Vec<String>,
        refuse_refresh: bool,
        null_ttls: bool,
    }

    const TIME: i64 = 1_700_000_000;

    fn serve(server: &Arc<StdMutex<Server>>, url: Arc<StdMutex<String>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            if request.path == "/auth/time" {
                return Reply::text(200, &TIME.to_string());
            }
            // The request is signed the way OVH would verify it.
            let mut full = format!("{}{}", url.lock().unwrap(), request.path);
            if !request.query.is_empty() {
                let query: Vec<String> = ["fieldType", "subDomain"]
                    .iter()
                    .filter_map(|key| {
                        request
                            .query
                            .get(*key)
                            .map(|value| format!("{key}={value}"))
                    })
                    .collect();
                full = format!("{full}?{}", query.join("&"));
            }
            let body = String::from_utf8_lossy(&request.body).into_owned();
            let header = |name: &str| request.headers.get(name).cloned().unwrap_or_default();
            // The client adds the seconds gone by since it asked the time, so a slow run may
            // stamp a request a little after TIME: OVH accepts that too.
            let time: i64 = header("x-ovh-timestamp").parse().unwrap_or(0);
            let expected = signature(
                "app-secret",
                "consumer",
                &request.method,
                &full,
                &body,
                time,
            );
            if header("x-ovh-signature") != expected
                || header("x-ovh-application") != "app-key"
                || !(TIME..TIME + 60).contains(&time)
            {
                return Reply::json(403, json!({"message": "Invalid signature"}));
            }
            let mut server = server.lock().unwrap();
            let rest = request
                .path
                .strip_prefix("/domain/zone/example.com")
                .unwrap_or("?");
            let id: Option<u64> = rest.strip_prefix("/record/").and_then(|id| id.parse().ok());
            match (request.method.as_str(), rest, id) {
                ("GET", "/record", _) => {
                    let (kind, sub) = (&request.query["fieldType"], &request.query["subDomain"]);
                    // Like an API that treats the empty name as every name.
                    let ids: Vec<u64> = server
                        .records
                        .iter()
                        .filter(|r| r.1 == *kind && (sub.is_empty() || r.2 == *sub))
                        .map(|r| r.0)
                        .collect();
                    Reply::json(200, json!(ids))
                }
                ("GET", _, Some(id)) => {
                    let record = server.records.iter().find(|r| r.0 == id).unwrap();
                    let ttl = if server.null_ttls {
                        Value::Null
                    } else {
                        json!(record.4)
                    };
                    Reply::json(
                        200,
                        json!({"id": record.0, "fieldType": record.1, "subDomain": record.2, "target": record.3, "ttl": ttl}),
                    )
                }
                ("POST", "/record", _) => {
                    let body = request.json();
                    server.next += 1;
                    let id = server.next;
                    let text = |key: &str| body[key].as_str().unwrap().to_string();
                    server.calls.push(format!("POST {}", text("target")));
                    server.records.push((
                        id,
                        text("fieldType"),
                        text("subDomain"),
                        text("target"),
                        body["ttl"].as_u64().unwrap(),
                    ));
                    Reply::json(200, json!({"id": id}))
                }
                ("DELETE", _, Some(id)) => {
                    server.calls.push(format!("DELETE {id}"));
                    server.records.retain(|r| r.0 != id);
                    Reply::json(200, Value::Null)
                }
                ("PUT", _, Some(id)) => {
                    let ttl = request.json()["ttl"].as_u64().unwrap();
                    server.calls.push(format!("PUT {id} {ttl}"));
                    for record in server.records.iter_mut().filter(|r| r.0 == id) {
                        record.4 = ttl;
                    }
                    Reply::json(200, Value::Null)
                }
                ("POST", "/refresh", _) if server.refuse_refresh => {
                    Reply::json(500, json!({"message": "Internal error"}))
                }
                ("POST", "/refresh", _) => {
                    server.calls.push("REFRESH".into());
                    Reply::json(200, Value::Null)
                }
                _ => Reply::json(404, json!({"message": "This service does not exist"})),
            }
        })
    }

    fn provider(server: &Arc<StdMutex<Server>>) -> (Ovh, Fake) {
        let url = Arc::new(StdMutex::new(String::new()));
        let fake = serve(server, Arc::clone(&url));
        *url.lock().unwrap() = fake.url();
        let settings: Settings = serde_json::from_value(json!({
            "endpoint": fake.url(), "application_key": "app-key", "application_secret": "app-secret",
            "consumer_key": "consumer", "zone": "example.com", "ttl": "5m",
        }))
        .unwrap();
        (Ovh::new(settings, Http::new().unwrap()).unwrap(), fake)
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn name() -> Fqdn {
        "nas.example.com".parse().unwrap()
    }

    fn stored(server: &Arc<StdMutex<Server>>) -> Vec<String> {
        let mut all: Vec<String> = server
            .lock()
            .unwrap()
            .records
            .iter()
            .map(|r| format!("{:?} {} {} {}", r.2, r.1, r.3, r.4))
            .collect();
        all.sort();
        all
    }

    #[tokio::test]
    async fn a_ttl_that_is_null_is_read_as_none() {
        let server = Arc::new(StdMutex::new(Server {
            next: 1,
            records: vec![(1, "AAAA".into(), "nas".into(), "2001:db8::1".into(), 0)],
            null_ttls: true,
            ..Server::default()
        }));
        let (ovh, _fake) = provider(&server);
        ovh.set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert!(
            server
                .lock()
                .unwrap()
                .calls
                .contains(&"PUT 1 300".to_string())
        );
    }

    #[tokio::test]
    async fn a_clock_set_right_since_is_asked_again_after_a_refusal() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let (ovh, _fake) = provider(&server);
        // As if this machine's clock had been stepped after OVH's time was fetched.
        *ovh.clock.lock().await = Some(
            TIME - 86_400
                - SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_secs() as i64,
        );
        assert!(
            ovh.set(&name(), &addresses(&["2001:db8::1"]))
                .await
                .is_err()
        );
        ovh.set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(stored(&server), [r#""nas" AAAA 2001:db8::1 300"#]);
    }

    #[test]
    fn a_request_is_signed_as_ovh_documents_it() {
        // The example from OVH's own documentation of the signature.
        assert_eq!(
            signature(
                "EXEgWIz07P0HYwtQDs7cNIqCiQaWSuHF",
                "MtSwSrPpNjqfVSmJhLbPyr2i45lSwPU1",
                "GET",
                "https://eu.api.ovh.com/1.0/domains/",
                "",
                1_366_560_945
            ),
            "$1$d3705e8afb27a0d2970a322b96550abfc67bb798"
        );
        assert_eq!(api_of(None).unwrap(), "https://eu.api.ovh.com/1.0");
        assert_eq!(
            api_of(Some("ovh-ca")).unwrap(),
            "https://ca.api.ovh.com/1.0"
        );
        assert_eq!(
            api_of(Some("ovh-us")).unwrap(),
            "https://api.us.ovhcloud.com/1.0"
        );
        assert_eq!(
            api_of(Some("https://api.example.net/1.0/")).unwrap(),
            "https://api.example.net/1.0"
        );
        assert!(api_of(Some("nowhere")).is_err());
    }

    #[test]
    fn a_ttl_under_a_minute_is_refused_at_the_start() {
        let settings: Settings = serde_json::from_value(json!({
            "application_key": "k", "application_secret": "s", "consumer_key": "c",
            "zone": "example.com", "ttl": "30s",
        }))
        .unwrap();
        let error = Ovh::new(settings, Http::new().unwrap()).err().unwrap();
        assert!(
            error.starts_with("ttl: 30s is a TTL OVH doesn't accept"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn it_makes_the_records_exactly_the_addresses_and_publishes_them() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let (ovh, _fake) = provider(&server);
        ovh.set(&name(), &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            [
                r#""nas" A 203.0.113.5 300"#,
                r#""nas" AAAA 2001:db8::1 300"#
            ]
        );
        assert_eq!(
            server.lock().unwrap().calls.last().map(String::as_str),
            Some("REFRESH")
        );

        // Nothing to do publishes nothing.
        server.lock().unwrap().calls.clear();
        ovh.set(&name(), &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        assert!(server.lock().unwrap().calls.is_empty());

        // The zone apex is the empty name, and its records aren't every name's.
        let zone: Fqdn = "example.com".parse().unwrap();
        ovh.set(&zone, &addresses(&["2001:db8::2"])).await.unwrap();
        ovh.set(&zone, &addresses(&[])).await.unwrap();
        assert_eq!(
            stored(&server),
            [
                r#""nas" A 203.0.113.5 300"#,
                r#""nas" AAAA 2001:db8::1 300"#
            ]
        );
    }

    #[tokio::test]
    async fn what_was_not_published_is_by_the_next_update() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let (ovh, _fake) = provider(&server);
        server.lock().unwrap().refuse_refresh = true;
        let error = ovh
            .set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "publishing the zone example.com: HTTP 500: Internal error"
        );
        // The records are already as wanted: the next update has nothing to change, and still
        // publishes.
        server.lock().unwrap().refuse_refresh = false;
        server.lock().unwrap().calls.clear();
        ovh.set(&name(), &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls, ["REFRESH"]);
    }

    #[tokio::test]
    async fn it_writes_a_text_and_says_what_keys_are_refused() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let (ovh, fake) = provider(&server);
        let challenge: Fqdn = "_acme-challenge.example.com".parse().unwrap();
        ovh.set(&challenge, &Values::Text(["token".to_string()].into()))
            .await
            .unwrap();
        assert_eq!(stored(&server), [r#""_acme-challenge" TXT token 60"#]);
        assert_eq!(
            ovh.texts(&challenge).await.unwrap(),
            Some(["token".to_string()].into())
        );

        let settings: Settings = serde_json::from_value(json!({
            "endpoint": fake.url(), "application_key": "app-key", "application_secret": "other-secret",
            "consumer_key": "consumer", "zone": "example.com",
        }))
        .unwrap();
        let error = Ovh::new(settings, Http::new().unwrap())
            .unwrap()
            .set(&name(), &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("HTTP 403: Invalid signature. The keys were refused"),
            "{error}"
        );
        assert!(!error.contains("other-secret"));

        // A zone not in the account.
        let settings: Settings = serde_json::from_value(json!({
            "endpoint": fake.url(), "application_key": "app-key", "application_secret": "app-secret",
            "consumer_key": "consumer", "zone": "other.org",
        }))
        .unwrap();
        let error = Ovh::new(settings, Http::new().unwrap())
            .unwrap()
            .set(&"nas.other.org".parse().unwrap(), &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.ends_with(
                "HTTP 404: This service does not exist. The zone isn't in the account, or the endpoint is the wrong one"
            ),
            "{error}"
        );
    }
}
