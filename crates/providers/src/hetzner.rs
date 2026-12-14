//! Hetzner, through the DNS part of its Cloud API, with a project token.

use std::collections::BTreeSet;
use std::time::Duration;

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::time::sleep;
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{canonical, check, kinds, quoted, relative, unquoted};
use crate::{Error, Provider, Values};

const API: &str = "https://api.hetzner.cloud/v1";
/// The TTL of a challenge's TXT records, which are read once and removed.
const TEXT_TTL: u64 = 60;
/// How many times to check whether a change is done, a second apart.
const WAITS: u32 = 60;

/// Hetzner, through the DNS part of its Cloud API, with a project token.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// A read-write token of the project that has the zone.
    pub token: Secret,
    /// The zone the names are in, such as `example.com`.
    pub zone: Fqdn,
    /// The TTL of the records. Default: new records get the zone's TTL, and existing records keep
    /// theirs.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// Where the API is: another than Hetzner's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct Hetzner {
    settings: Settings,
    http: Http,
    /// How long to wait between checks on a change: a second, except in tests.
    pause: Duration,
}

#[derive(Deserialize)]
struct Rrset {
    #[serde(default)]
    name: String,
    #[serde(default)]
    ttl: Option<u64>,
    #[serde(default)]
    records: Vec<Record>,
}

#[derive(Deserialize)]
struct Record {
    #[serde(default)]
    value: String,
}

impl Hetzner {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        Ok(Self {
            settings,
            http,
            pause: Duration::from_secs(1),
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
        let mut request = self
            .http
            .client()
            .request(method, format!("{api}{path}"))
            .bearer_auth(self.settings.token.expose())
            .query(query);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let answer = send(request).await?;
        if answer.status.is_success() {
            return Ok(answer);
        }
        let (code, said) = (
            answer.field(&["error", "code"]),
            answer.field(&["error", "message"]),
        );
        let hint = match answer.status.as_u16() {
            401 | 403 => {
                ". The token was refused: it must belong to the project that has the zone, with read and write access"
            }
            _ => "",
        };
        Err(answer.refused(&format!("{code}: {said}{hint}")))
    }

    /// The zone's ID, fetched on each update, since a zone that is deleted and recreated gets a new
    /// one.
    async fn zone_id(&self) -> Result<String, Error> {
        let zone = &self.settings.zone;
        let listed: Value = self
            .call(Method::GET, "/zones", &[("name", zone.to_string())], None)
            .await
            .map_err(|e| e.while_doing(format_args!("asking for the zone {zone}")))?
            .json("Hetzner's API")?;
        let id = listed["zones"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|z| z["name"].as_str().is_some_and(|name| name.trim_end_matches('.').eq_ignore_ascii_case(zone.as_str())))
            .map(|z| match &z["id"] {
                Value::String(id) => id.clone(),
                other => other.to_string(),
            })
            .ok_or_else(|| {
                Error::new(format!("the token's project has no zone {zone}: create it in Hetzner's console, under DNS, or use a token of the project that has it"))
            })?;
        Ok(id)
    }

    /// The name's record set of that type, if it has one.
    async fn rrset(&self, zone: &str, sub: &str, kind: &str) -> Result<Option<Rrset>, Error> {
        let query = [("name", sub.to_string()), ("type", kind.to_string())];
        let listed: Value = self
            .call(Method::GET, &format!("/zones/{zone}/rrsets"), &query, None)
            .await?
            .json("Hetzner's API")?;
        let sets: Vec<Rrset> = serde_json::from_value(listed["rrsets"].clone()).unwrap_or_default();
        // Names are case-insensitive, as in DNS.
        Ok(sets
            .into_iter()
            .find(|set| set.name.eq_ignore_ascii_case(sub)))
    }

    /// Requests a change and waits until Hetzner reports it done: each change is an action that
    /// runs after its request is answered.
    async fn change(&self, method: Method, path: &str, body: Option<Value>) -> Result<(), Error> {
        let answer: Value = self
            .call(method, path, &[], body)
            .await?
            .json("Hetzner's API")?;
        let mut action = answer["action"].clone();
        for _ in 0..WAITS {
            match action["status"].as_str() {
                Some("running") => {}
                Some("error") => {
                    let said = |key: &str| {
                        action["error"][key]
                            .as_str()
                            .unwrap_or_default()
                            .to_string()
                    };
                    return Err(Error::new(format!(
                        "the change failed: {}: {}",
                        said("code"),
                        said("message")
                    )));
                }
                // Done, or a change that isn't an action.
                _ => return Ok(()),
            }
            sleep(self.pause).await;
            let asked: Value = self
                .call(
                    Method::GET,
                    &format!("/actions/{}", action["id"]),
                    &[],
                    None,
                )
                .await?
                .json("Hetzner's API")?;
            action = asked["action"].clone();
        }
        Err(Error::new(format!(
            "the change isn't done after {WAITS} seconds"
        )))
    }
}

#[async_trait]
impl Provider for Hetzner {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let sub = relative(name, &self.settings.zone, "@")?;
        let zone = self.zone_id().await?;
        let ttl = match values {
            Values::Addresses(_) => self.settings.ttl.map(|span| span.0.as_secs()),
            Values::Text(_) => Some(TEXT_TTL),
        };
        for (kind, wanted) in kinds(values) {
            let current = self
                .rrset(&zone, &sub, kind)
                .await
                .map_err(|e| e.while_doing(format_args!("reading the {kind} records of {name}")))?;
            let mut has = BTreeSet::new();
            for record in current.iter().flat_map(|set| &set.records) {
                has.insert(canonical(kind, &record.value).ok_or_else(|| {
                    Error::new(format!(
                        "{name} has a {kind} record whose value, {:?}, isn't valid for its type",
                        record.value
                    ))
                })?);
            }
            let records: Vec<Value> = wanted
                .iter()
                .map(|value| json!({"value": if kind == "TXT" { quoted(value) } else { value.clone() }}))
                .collect();
            let set = format!("/zones/{zone}/rrsets/{sub}/{kind}");
            let writing =
                |e: Error| e.while_doing(format_args!("writing the {kind} records of {name}"));
            let mut changed = true;
            match &current {
                None if wanted.is_empty() => changed = false,
                None => {
                    let new = json!({"name": sub, "type": kind, "ttl": ttl, "records": records});
                    self.change(Method::POST, &format!("/zones/{zone}/rrsets"), Some(new))
                        .await
                        .map_err(writing)?;
                }
                Some(_) if wanted.is_empty() => {
                    self.change(Method::DELETE, &set, None)
                        .await
                        .map_err(writing)?;
                }
                Some(current) => {
                    changed = has != wanted;
                    if changed {
                        let records = json!({"records": records});
                        self.change(
                            Method::POST,
                            &format!("{set}/actions/set_records"),
                            Some(records),
                        )
                        .await
                        .map_err(writing)?;
                    }
                    // A TTL-only change isn't read back: the values were just read and stay the
                    // same. The action is waited on until it succeeds or fails.
                    if ttl.is_some() && current.ttl != ttl {
                        let ttl = json!({"ttl": ttl});
                        self.change(
                            Method::POST,
                            &format!("{set}/actions/change_ttl"),
                            Some(ttl),
                        )
                        .await
                        .map_err(writing)?;
                    }
                }
            }
            // The changes are read back once Hetzner reports them done.
            if changed {
                let after = self.rrset(&zone, &sub, kind).await.map_err(|e| {
                    e.while_doing(format_args!(
                        "reading the {kind} records of {name} after the update"
                    ))
                })?;
                let values = after.iter().flat_map(|set| &set.records);
                check(name, kind, values.map(|r| r.value.as_str()), &wanted)?;
            }
        }
        Ok(())
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        let sub = relative(name, &self.settings.zone, "@")?;
        let zone = self.zone_id().await?;
        let current = self
            .rrset(&zone, &sub, "TXT")
            .await
            .map_err(|e| e.while_doing(format_args!("reading the TXT records of {name}")))?;
        Ok(Some(
            current
                .iter()
                .flat_map(|set| &set.records)
                .map(|record| unquoted(&record.value))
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
        sets: BTreeMap<(String, String), (Option<u64>, Vec<String>)>,
        calls: Vec<String>,
        /// How many more times each action is reported as running.
        running: u32,
        asked: u32,
        fails: bool,
    }

    fn serve(server: &Arc<StdMutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            if request.headers.get("authorization").map(String::as_str)
                != Some("Bearer project-token")
            {
                return Reply::json(
                    401,
                    json!({"error": {"code": "unauthorized", "message": "unable to authenticate"}}),
                );
            }
            let mut server = server.lock().unwrap();
            let action = |server: &Server| {
                let status = if server.running > 0 {
                    "running"
                } else {
                    "success"
                };
                Reply::json(201, json!({"action": {"id": 7, "status": status}}))
            };
            let values = |body: &Value| -> Vec<String> {
                body["records"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|r| r["value"].as_str().unwrap().to_string())
                    .collect()
            };
            let parts: Vec<&str> = request.path.trim_start_matches('/').split('/').collect();
            match (request.method.as_str(), parts.as_slice()) {
                ("GET", ["zones"]) => {
                    let zones = if request.query["name"] == "example.com" {
                        json!([{"id": 42, "name": "example.com"}])
                    } else {
                        json!([])
                    };
                    Reply::json(200, json!({"zones": zones}))
                }
                ("GET", ["actions", "7"]) => {
                    server.asked += 1;
                    server.running = server.running.saturating_sub(1);
                    if server.fails {
                        return Reply::json(
                            200,
                            json!({"action": {"id": 7, "status": "error", "error": {"code": "invalid_input", "message": "record refused"}}}),
                        );
                    }
                    let status = if server.running > 0 {
                        "running"
                    } else {
                        "success"
                    };
                    Reply::json(200, json!({"action": {"id": 7, "status": status}}))
                }
                ("GET", ["zones", "42", "rrsets"]) => {
                    let key = (request.query["name"].clone(), request.query["type"].clone());
                    let sets: Vec<Value> = server
                        .sets
                        .get(&key)
                        .map(|(ttl, values)| json!({"name": key.0, "type": key.1, "ttl": ttl, "records": values.iter().map(|v| json!({"value": v})).collect::<Vec<_>>()}))
                        .into_iter()
                        .collect();
                    Reply::json(200, json!({"rrsets": sets}))
                }
                ("POST", ["zones", "42", "rrsets"]) => {
                    let body = request.json();
                    let key = (
                        body["name"].as_str().unwrap().to_string(),
                        body["type"].as_str().unwrap().to_string(),
                    );
                    server.calls.push(format!("create {} {}", key.0, key.1));
                    server
                        .sets
                        .insert(key, (body["ttl"].as_u64(), values(&body)));
                    action(&server)
                }
                ("POST", ["zones", "42", "rrsets", sub, kind, "actions", what]) => {
                    let key = ((*sub).to_string(), (*kind).to_string());
                    let body = request.json();
                    server.calls.push(format!("{what} {sub} {kind}"));
                    let set = server.sets.get_mut(&key).unwrap();
                    match *what {
                        "set_records" => set.1 = values(&body),
                        _ => set.0 = body["ttl"].as_u64(),
                    }
                    action(&server)
                }
                ("DELETE", ["zones", "42", "rrsets", sub, kind]) => {
                    server.calls.push(format!("delete {sub} {kind}"));
                    server
                        .sets
                        .remove(&((*sub).to_string(), (*kind).to_string()));
                    action(&server)
                }
                _ => Reply::json(
                    404,
                    json!({"error": {"code": "not_found", "message": "no such thing"}}),
                ),
            }
        })
    }

    fn provider(fake: &Fake, token: &str, zone: &str, ttl: Option<&str>) -> Hetzner {
        let mut settings: Settings =
            serde_json::from_value(json!({"token": token, "zone": zone, "ttl": ttl})).unwrap();
        settings.api = Some(fake.url());
        let mut hetzner = Hetzner::new(settings, Http::new().unwrap()).unwrap();
        hetzner.pause = Duration::from_millis(1);
        hetzner
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn it_makes_the_records_of_each_type_and_waits_for_each_change() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let fake = serve(&server);
        let hetzner = provider(&fake, "project-token", "example.com", Some("5m"));
        let name: Fqdn = "nas.example.com".parse().unwrap();
        server.lock().unwrap().running = 3;
        hetzner
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls, ["create nas AAAA"]);
        assert_eq!(server.lock().unwrap().asked, 3, "asked until it is done");

        // Another address, then a different TTL on the server.
        hetzner
            .set(&name, &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        server
            .lock()
            .unwrap()
            .sets
            .get_mut(&("nas".into(), "AAAA".into()))
            .unwrap()
            .0 = Some(60);
        hetzner
            .set(&name, &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        hetzner
            .set(&name, &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().calls[1..],
            ["set_records nas AAAA", "change_ttl nas AAAA"]
        );

        // The zone apex with a text, and then an empty set.
        let zone: Fqdn = "example.com".parse().unwrap();
        hetzner
            .set(&zone, &Values::Text(["token".to_string()].into()))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().sets[&("@".into(), "TXT".into())],
            (Some(60), vec!["\"token\"".to_string()])
        );
        assert_eq!(
            hetzner.texts(&zone).await.unwrap(),
            Some(["token".to_string()].into())
        );
        hetzner.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(
            server.lock().unwrap().calls.last().map(String::as_str),
            Some("delete nas AAAA")
        );
    }

    #[tokio::test]
    async fn without_a_ttl_the_zones_own_is_left() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let fake = serve(&server);
        let hetzner = provider(&fake, "project-token", "example.com", None);
        let name: Fqdn = "nas.example.com".parse().unwrap();
        hetzner
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().sets[&("nas".into(), "AAAA".into())].0,
            None
        );
        server
            .lock()
            .unwrap()
            .sets
            .get_mut(&("nas".into(), "AAAA".into()))
            .unwrap()
            .0 = Some(60);
        hetzner
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().calls.len(),
            1,
            "a TTL that is there is not changed"
        );
    }

    #[tokio::test]
    async fn what_fails_is_said() {
        let server = Arc::new(StdMutex::new(Server::default()));
        let fake = serve(&server);
        let name: Fqdn = "nas.example.com".parse().unwrap();
        let error = provider(&fake, "other", "example.com", None)
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("asking for the zone example.com: HTTP 401: unauthorized: unable to authenticate. The token was refused"), "{error}");
        let other: Fqdn = "nas.example.org".parse().unwrap();
        let error = provider(&fake, "project-token", "example.org", None)
            .set(&other, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with(
                "the token's project has no zone example.org: create it in Hetzner's console"
            ),
            "{error}"
        );
        server.lock().unwrap().running = 1;
        server.lock().unwrap().fails = true;
        let error = provider(&fake, "project-token", "example.com", None)
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "writing the AAAA records of nas.example.com: the change failed: invalid_input: record refused"
        );
    }
}
