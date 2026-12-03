//! pfSense, by the REST API package for it, version 2: the names are the host overrides of
//! its DNS resolver, each a name with all its addresses, and the resolver is told to take
//! them in after each change.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use values::{Fqdn, Secret};

use crate::http::{Answer, Http, send_listing};
use crate::records::verify;
use crate::{Error, Provider, Values, parse_address, record_type};

/// One update at a time, at any pfSense: an override is told by its place in the list, which
/// moves when one before it is deleted.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// pfSense, by the REST API package for it, version 2: the names are the host overrides of its DNS
/// resolver, each a name with all its addresses, and the resolver is told to take them in after
/// each change.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// Where its web interface is, as `https://192.168.1.1`.
    pub url: String,
    /// An API key of the REST API package, of a user that can change the DNS resolver.
    pub key: Secret,
    /// The zone the names are of, as `lan`.
    pub zone: Fqdn,
    /// The SHA-256 fingerprint of its certificate: no other is spoken with. Without it the
    /// certificate must be one the system trusts.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct Pfsense {
    settings: Settings,
    url: String,
    http: Http,
    /// Whether an override changed and the resolver was not told yet: it stays so past an
    /// update that fails, so that the next one tells it.
    unapplied: AtomicBool,
}

/// A host override, as the API lists it.
#[derive(Deserialize)]
struct Override {
    id: Value,
    #[serde(default)]
    host: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    ip: Vec<String>,
}

impl Pfsense {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let http = http.of_a_server(&settings.url, settings.tls_fingerprint.as_deref())?;
        Ok(Self {
            url: settings.url.trim().trim_end_matches('/').to_string(),
            settings,
            http,
            unapplied: AtomicBool::new(false),
        })
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Answer, Error> {
        let url = format!("{}/api/v2/services/dns_resolver/{path}", self.url);
        let mut request = self
            .http
            .client()
            .request(method, url)
            .header("X-API-Key", self.settings.key.expose())
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = send_listing(request).await?;
        let json: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        let done = ["ok", "success"].contains(&json["status"].as_str().unwrap_or_default())
            || json["code"] == 200;
        if answer.status.as_u16() == 200 && done {
            return Ok(answer);
        }
        let said = match answer.status.as_u16() {
            401 | 403 => "pfSense refuses the key: check it, and that its user may change the DNS resolver".to_string(),
            _ if json.is_null() => "not an answer of pfSense's REST API: check the URL, and that the package is installed".to_string(),
            _ => json["message"].as_str().unwrap_or_default().to_string(),
        };
        Err(answer.refused(&said))
    }

    /// Tells the resolver to take in the overrides as they are.
    async fn apply(&self) -> Result<(), Error> {
        self.call(Method::POST, "apply", &[], Some(json!({})))
            .await
            .map_err(|e| e.while_doing("telling the DNS resolver to take in its overrides"))?;
        self.unapplied.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// The overrides, of every name. They are asked without `limit`, as the whole list: that
    /// the REST API then gives every one, and no page of them, is not seen of a real one with
    /// very many.
    async fn overrides(&self) -> Result<Vec<Override>, Error> {
        let listed: Value = self
            .call(Method::GET, "host_overrides", &[], None)
            .await?
            .json("pfSense's API")?;
        serde_json::from_value(listed["data"].clone())
            .map_err(|error| Error::new(format!("not a list of overrides: {error}")))
    }

    async fn reconcile(&self, name: &Fqdn, wanted: &BTreeSet<IpAddr>) -> Result<(), Error> {
        if name.is_wildcard() {
            return Err(Error::new(format!(
                "{name} is a wildcard, which an override of pfSense can't be"
            )));
        }
        let (host, domain) = name.as_str().split_once('.').ok_or_else(|| {
            Error::new(format!("{name} has one part alone, and an override of pfSense is a host and a domain: write a name with both, as nas.lan"))
        })?;
        let all = self
            .overrides()
            .await
            .map_err(|e| e.while_doing(format_args!("reading the overrides of {name}")))?;
        let of_name = |o: &&Override| {
            o.host.eq_ignore_ascii_case(host) && o.domain.eq_ignore_ascii_case(domain)
        };
        let current = all.iter().find(of_name);
        let has: BTreeSet<IpAddr> = current
            .iter()
            .flat_map(|o| &o.ip)
            .filter_map(|ip| parse_address(ip))
            .collect();
        if has == *wanted && (current.is_some() || wanted.is_empty()) {
            return Ok(());
        }
        let ips: Vec<String> = wanted.iter().map(IpAddr::to_string).collect();
        let mut record =
            json!({"host": host, "domain": domain, "ip": ips, "descr": "Managed by ipv6ddns"});
        let writing = |e: Error| e.while_doing(format_args!("writing the override of {name}"));
        self.unapplied.store(true, Ordering::Relaxed);
        match current {
            None => self
                .call(Method::POST, "host_override", &[], Some(record))
                .await
                .map_err(writing)?,
            Some(current) if wanted.is_empty() => {
                let id = match &current.id {
                    Value::String(id) => id.clone(),
                    other => other.to_string(),
                };
                self.call(Method::DELETE, "host_override", &[("id", id)], None)
                    .await
                    .map_err(writing)?
            }
            Some(current) => {
                record["id"] = current.id.clone();
                self.call(Method::PATCH, "host_override", &[], Some(record))
                    .await
                    .map_err(writing)?
            }
        };
        // Read back: the API lists what it saved at once, before the resolver takes it in.
        let after = self.overrides().await.map_err(|e| {
            e.while_doing(format_args!(
                "reading the overrides of {name} after the update"
            ))
        })?;
        let found: Vec<(&str, &str)> = after
            .iter()
            .find(of_name)
            .iter()
            .flat_map(|o| &o.ip)
            .map(|ip| {
                let kind = parse_address(ip).map_or("A", record_type);
                (kind, ip.as_str())
            })
            .collect();
        verify(name, &Values::Addresses(wanted.clone()), found)
    }
}

#[async_trait]
impl Provider for Pfsense {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("the overrides of pfSense have no TXT records"));
        };
        let _one = ONE_AT_A_TIME.lock().await;
        let changed = self.reconcile(name, wanted).await;
        // What changed is taken in also when the update failed after it.
        if self.unapplied.load(Ordering::Relaxed) {
            let applied = self.apply().await;
            changed?;
            return applied;
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as StdMutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Default)]
    struct Server {
        /// Each override: the host, the domain and the addresses. Its place is its identifier.
        overrides: Vec<(String, String, Vec<String>)>,
        calls: Vec<String>,
        /// How many applies to fail yet.
        fail_apply: u32,
    }

    fn serve(server: &Arc<StdMutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            if request.headers.get("x-api-key").map(String::as_str) != Some("rest-key") {
                return Reply::json(
                    401,
                    json!({"code": 401, "status": "unauthorized", "message": "Authentication failed"}),
                );
            }
            let mut server = server.lock().unwrap();
            let body = request.json();
            let of = |body: &Value| {
                let ips = body["ip"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|ip| ip.as_str().unwrap().to_string())
                    .collect();
                (
                    body["host"].as_str().unwrap().to_string(),
                    body["domain"].as_str().unwrap().to_string(),
                    ips,
                )
            };
            let ok =
                |data: Value| Reply::json(200, json!({"code": 200, "status": "ok", "data": data}));
            match (
                request.method.as_str(),
                request
                    .path
                    .trim_start_matches("/api/v2/services/dns_resolver/"),
            ) {
                ("GET", "host_overrides") => {
                    let data: Vec<Value> = server
                        .overrides
                        .iter()
                        .enumerate()
                        .map(|(id, o)| json!({"id": id, "host": o.0, "domain": o.1, "ip": o.2}))
                        .collect();
                    ok(json!(data))
                }
                ("POST", "host_override") => {
                    server.calls.push("POST".into());
                    server.overrides.push(of(&body));
                    ok(json!({}))
                }
                ("PATCH", "host_override") => {
                    let id = body["id"].as_u64().unwrap() as usize;
                    server.calls.push(format!("PATCH {id}"));
                    server.overrides[id] = of(&body);
                    ok(json!({}))
                }
                ("DELETE", "host_override") => {
                    let id: usize = request.query["id"].parse().unwrap();
                    server.calls.push(format!("DELETE {id}"));
                    server.overrides.remove(id);
                    ok(json!({}))
                }
                ("POST", "apply") => {
                    server.calls.push("apply".into());
                    if server.fail_apply > 0 {
                        server.fail_apply -= 1;
                        return Reply::json(
                            500,
                            json!({"code": 500, "status": "server error", "message": "Unbound failed to restart"}),
                        );
                    }
                    ok(json!({}))
                }
                _ => Reply::text(404, "<html>"),
            }
        })
    }

    fn provider(url: &str, key: &str) -> Pfsense {
        let settings: Settings =
            serde_json::from_value(json!({"url": url, "key": key, "zone": "lan"})).unwrap();
        Pfsense::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn it_replaces_the_addresses_of_the_names_override() {
        let server = Arc::new(StdMutex::new(Server::default()));
        server.lock().unwrap().overrides.push((
            "other".into(),
            "lan".into(),
            vec!["2001:db8::f".into()],
        ));
        let fake = serve(&server);
        let pfsense = provider(&fake.url(), "rest-key");
        let name: Fqdn = "nas.lan".parse().unwrap();
        pfsense
            .set(&name, &addresses(&["2001:db8::1", "192.168.1.9"]))
            .await
            .unwrap();
        pfsense
            .set(&name, &addresses(&["192.168.1.9", "2001:db8::1"]))
            .await
            .unwrap();
        pfsense
            .set(&name, &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().overrides[1],
            (
                "nas".to_string(),
                "lan".to_string(),
                vec!["2001:db8::2".to_string()]
            )
        );
        pfsense.set(&name, &addresses(&[])).await.unwrap();
        pfsense.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(
            server.lock().unwrap().calls,
            ["POST", "apply", "PATCH 1", "apply", "DELETE 1", "apply"]
        );
        assert_eq!(
            server.lock().unwrap().overrides.len(),
            1,
            "the other name's is as it was"
        );
    }

    #[tokio::test]
    async fn an_override_in_another_case_is_the_names() {
        let server = Arc::new(StdMutex::new(Server::default()));
        server.lock().unwrap().overrides.push((
            "NAS".into(),
            "LAN".into(),
            vec!["2001:db8::1".into()],
        ));
        let fake = serve(&server);
        let name: Fqdn = "nas.lan".parse().unwrap();
        provider(&fake.url(), "rest-key")
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert!(server.lock().unwrap().calls.is_empty());
        assert_eq!(server.lock().unwrap().overrides.len(), 1);
    }

    #[tokio::test]
    async fn what_failed_to_be_applied_is_applied_by_the_next_update() {
        let server = Arc::new(StdMutex::new(Server::default()));
        server.lock().unwrap().fail_apply = 1;
        let fake = serve(&server);
        let pfsense = provider(&fake.url(), "rest-key");
        let name: Fqdn = "nas.lan".parse().unwrap();
        let error = pfsense
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("Unbound failed to restart"), "{error}");
        // Nothing to change, and it applies all the same; then it applies nothing.
        pfsense
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        pfsense
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls, ["POST", "apply", "apply"]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn two_providers_of_one_pfsense_delete_one_at_a_time() {
        // Two credentials of one pfSense: the identifier of an override is its place, which a
        // delete by the other changes.
        let server = Arc::new(StdMutex::new(Server::default()));
        for host in ["a", "b", "c", "d"] {
            server.lock().unwrap().overrides.push((
                host.into(),
                "lan".into(),
                vec!["2001:db8::1".into()],
            ));
        }
        let fake = serve(&server);
        let (one, two) = (
            provider(&fake.url(), "rest-key"),
            provider(&fake.url(), "rest-key"),
        );
        let (a, c): (Fqdn, Fqdn) = ("a.lan".parse().unwrap(), "c.lan".parse().unwrap());
        let none = addresses(&[]);
        let (first, second) = tokio::join!(one.set(&a, &none), two.set(&c, &none));
        first.unwrap();
        second.unwrap();
        let left: Vec<String> = server
            .lock()
            .unwrap()
            .overrides
            .iter()
            .map(|o| o.0.clone())
            .collect();
        assert_eq!(left, ["b", "d"]);
    }

    #[tokio::test]
    async fn what_is_wrong_says_what_to_write() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let fake = serve(&server);
        let name: Fqdn = "nas.lan".parse().unwrap();
        let error = provider(&fake.url(), "guess")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("pfSense refuses the key") && !error.contains("guess"),
            "{error}"
        );
        let pfsense = provider(&fake.url(), "rest-key");
        let star: Fqdn = "*.nas.lan".parse().unwrap();
        assert!(
            pfsense
                .set(&star, &addresses(&["2001:db8::1"]))
                .await
                .unwrap_err()
                .to_string()
                .contains("is a wildcard")
        );
        let elsewhere = provider(&format!("{}/x", fake.url()), "rest-key")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            elsewhere.contains("not an answer of pfSense's REST API"),
            "{elsewhere}"
        );
    }
}
