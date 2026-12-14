//! Gravity, by its API: the records of a zone it hosts.

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{Kept, PerRecord, apply, new_id, relative};
use crate::{Error, Provider, Values};

const DEFAULT_TTL: u64 = 300;

/// Gravity, through its API: the records of a zone it hosts.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The URL of Gravity, such as `http://192.168.1.2:8008`.
    pub url: String,
    /// An API token.
    pub token: Secret,
    /// The zone the names are in, such as `home.lan`. Give it only the etcd handler: with the
    /// memory handler first, Gravity answers one record of each type.
    pub zone: Fqdn,
    /// The TTL of the records. Default: five minutes.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it,
    /// the system must trust the certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct Gravity {
    settings: Settings,
    url: String,
    ttl: u64,
    http: Http,
}

#[derive(Deserialize)]
struct Record {
    #[serde(default)]
    uid: String,
    #[serde(default)]
    hostname: String,
    #[serde(default, rename = "type")]
    kind: String,
    #[serde(default)]
    data: String,
    /// Absent from a Gravity older than the one that has a TTL for each record.
    #[serde(default)]
    ttl: Option<u64>,
}

impl Gravity {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let http = http.of_a_server(&settings.url, settings.tls_fingerprint.as_deref())?;
        Ok(Self {
            url: settings.url.trim().trim_end_matches('/').to_string(),
            ttl: settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs()),
            settings,
            http,
        })
    }

    /// The name as Gravity keeps it: in lower case, without its zone, which is `@` itself. It
    /// lists by the name exactly as it is asked, so one asked in other letters finds nothing.
    fn host(&self, name: &Fqdn) -> Result<String, Error> {
        relative(name, &self.settings.zone, "@").map(|host| host.to_ascii_lowercase())
    }

    async fn call(
        &self,
        method: Method,
        name: &Fqdn,
        more: &[(&str, String)],
        body: Option<Value>,
    ) -> Result<Answer, Error> {
        let query = [
            ("zone", self.settings.zone.with_dot()),
            ("hostname", self.host(name)?),
        ];
        let mut request = self
            .http
            .client()
            .request(method, format!("{}/api/v1/dns/zones/records", self.url))
            .bearer_auth(self.settings.token.expose())
            .query(&query)
            .query(more);
        if let Some(body) = body {
            request = request.json(&body);
        }
        // `send` reads at most `LONGEST` of the answer, so a server can't make it grow without
        // end.
        let answer = send(request).await?;
        if answer.status.is_success() {
            return Ok(answer);
        }
        let said = answer.field(&["error"]);
        let hint = match answer.status.as_u16() {
            401 | 403 => ". The token is refused",
            _ => "",
        };
        Err(answer.refused(&format!("{said}{hint}")))
    }
}

#[async_trait]
impl PerRecord for Gravity {
    /// The type of a record and its identifier: both are asked to delete it.
    type Id = (String, String);

    async fn list(&self, name: &Fqdn, kind: &str) -> Result<Vec<Kept<Self::Id>>, Error> {
        let host = self.host(name)?;
        let listed: Value = self
            .call(Method::GET, name, &[], None)
            .await?
            .json("Gravity's API")?;
        let records: Vec<Record> =
            serde_json::from_value(listed["records"].clone()).unwrap_or_default();
        Ok(records
            .into_iter()
            // A list may have other names, as the whole zone's when the name is empty.
            .filter(|record| record.kind == kind && record.hostname.eq_ignore_ascii_case(&host))
            .map(|record| Kept {
                id: (record.kind, record.uid),
                value: record.data,
                ttl: record.ttl,
            })
            .collect())
    }

    async fn create(&self, name: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<(), Error> {
        let record = json!({"type": kind, "data": value, "ttl": ttl});
        self.call(Method::POST, name, &[("uid", new_id())], Some(record))
            .await?;
        Ok(())
    }

    async fn delete(&self, _: &Self::Id) -> Result<(), Error> {
        // A record is deleted by its name too, which this has not: see `set`.
        Err(Error::new("a record of Gravity is deleted with its name"))
    }

    async fn retime(
        &self,
        name: &Fqdn,
        kind: &str,
        record: &Kept<Self::Id>,
        ttl: u64,
    ) -> Result<(), Error> {
        // Written again with its own identifier, which replaces it.
        let same = json!({"type": kind, "data": record.value, "ttl": ttl});
        self.call(
            Method::POST,
            name,
            &[("uid", record.id.1.clone())],
            Some(same),
        )
        .await?;
        Ok(())
    }
}

/// Gravity with the name its records are deleted by.
struct Named<'a> {
    gravity: &'a Gravity,
    name: &'a Fqdn,
}

#[async_trait]
impl PerRecord for Named<'_> {
    type Id = (String, String);

    async fn list(&self, name: &Fqdn, kind: &str) -> Result<Vec<Kept<Self::Id>>, Error> {
        self.gravity.list(name, kind).await
    }

    async fn create(&self, name: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<(), Error> {
        self.gravity.create(name, kind, value, ttl).await
    }

    async fn delete(&self, (kind, uid): &Self::Id) -> Result<(), Error> {
        let which = [("type", kind.clone()), ("uid", uid.clone())];
        self.gravity
            .call(Method::DELETE, self.name, &which, None)
            .await?;
        Ok(())
    }

    async fn retime(
        &self,
        name: &Fqdn,
        kind: &str,
        record: &Kept<Self::Id>,
        ttl: u64,
    ) -> Result<(), Error> {
        self.gravity.retime(name, kind, record, ttl).await
    }
}

#[async_trait]
impl Provider for Gravity {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        if matches!(values, Values::Text(_)) {
            return Err(Error::new("the TXT records of Gravity are not written yet"));
        }
        self.host(name)?;
        let named = Named {
            gravity: self,
            name,
        };
        apply(&named, name, values, self.ttl).await.map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    /// The records: the name, the identifier, the type, the data and the TTL.
    type Records = Arc<Mutex<Vec<(String, String, String, String, u64)>>>;

    fn serve(records: &Records, with_ttl: bool) -> Fake {
        serve_with(records, with_ttl, false, &Arc::default())
    }

    /// The server, which lists the whole zone whatever the name asked when `whole_zone`, and
    /// counts in `writes` each record it writes or deletes.
    fn serve_with(
        records: &Records,
        with_ttl: bool,
        whole_zone: bool,
        writes: &Arc<Mutex<usize>>,
    ) -> Fake {
        let records = Arc::clone(records);
        let writes = Arc::clone(writes);
        Fake::start(move |request: Request| {
            if request.headers.get("authorization").map(String::as_str) != Some("Bearer token") {
                return Reply::json(401, json!({"error": "unauthenticated"}));
            }
            if request.path != "/api/v1/dns/zones/records"
                || request.query.get("zone").map(String::as_str) != Some("home.lan.")
            {
                return Reply::json(404, json!({"error": "no such zone"}));
            }
            let get = |key: &str| request.query.get(key).cloned().unwrap_or_default();
            let host = get("hostname");
            let mut records = records.lock().unwrap();
            if request.method != "GET" {
                *writes.lock().unwrap() += 1;
            }
            match request.method.as_str() {
                "GET" => {
                    // By the name exactly as it is asked, as Gravity does.
                    let list: Vec<Value> = records
                        .iter()
                        .filter(|r| whole_zone || r.0 == host)
                        .map(|r| {
                            let mut record =
                                json!({"uid": r.1, "hostname": r.0, "type": r.2, "data": r.3});
                            if with_ttl {
                                record["ttl"] = json!(r.4);
                            }
                            record
                        })
                        .collect();
                    Reply::json(200, json!({"records": list}))
                }
                "POST" => {
                    let body = request.json();
                    let (uid, kind) = (get("uid"), body["type"].as_str().unwrap().to_string());
                    records.retain(|r| !(r.0 == host && r.1 == uid && r.2 == kind));
                    records.push((
                        host,
                        uid,
                        kind,
                        body["data"].as_str().unwrap().to_string(),
                        body["ttl"].as_u64().unwrap(),
                    ));
                    Reply::text(204, "")
                }
                "DELETE" => {
                    let (uid, kind) = (get("uid"), get("type"));
                    records.retain(|r| !(r.0 == host && r.1 == uid && r.2 == kind));
                    Reply::text(204, "")
                }
                _ => Reply::json(405, json!({"error": "no"})),
            }
        })
    }

    fn provider(url: &str, token: &str) -> Gravity {
        let settings: Settings =
            serde_json::from_value(json!({"url": url, "token": token, "zone": "home.lan"}))
                .unwrap();
        Gravity::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(records: &Records) -> Vec<String> {
        let mut all: Vec<String> = records
            .lock()
            .unwrap()
            .iter()
            .map(|r| format!("{} {} {} {}", r.0, r.2, r.3, r.4))
            .collect();
        all.sort();
        all
    }

    #[tokio::test]
    async fn it_makes_the_records_exactly_the_addresses() {
        let records: Records = Arc::default();
        {
            let mut has = records.lock().unwrap();
            has.push((
                "other".into(),
                "fixture".into(),
                "AAAA".into(),
                "2001:db8::f".into(),
                300,
            ));
            has.push((
                "nas".into(),
                "fixture".into(),
                "TXT".into(),
                "keep".into(),
                300,
            ));
            has.push((
                "nas".into(),
                "old".into(),
                "AAAA".into(),
                "2001:db8::1".into(),
                60,
            ));
            has.push((
                "nas".into(),
                "duplicate".into(),
                "AAAA".into(),
                "2001:0db8::1".into(),
                300,
            ));
            has.push((
                "nas".into(),
                "gone".into(),
                "AAAA".into(),
                "2001:db8::9".into(),
                300,
            ));
        }
        let writes = Arc::default();
        let fake = serve_with(&records, true, false, &writes);
        let gravity = provider(&fake.url(), "token");
        // The name in other letters is the same name, kept in small ones.
        let name: Fqdn = "NAS.home.lan".parse().unwrap();
        let wanted = addresses(&["2001:db8::1", "192.168.1.9"]);
        gravity.set(&name, &wanted).await.unwrap();
        assert_eq!(
            stored(&records),
            [
                "nas A 192.168.1.9 300",
                "nas AAAA 2001:db8::1 300",
                "nas TXT keep 300",
                "other AAAA 2001:db8::f 300"
            ]
        );
        assert!(
            records
                .lock()
                .unwrap()
                .iter()
                .any(|r| r.1 == "old" && r.4 == 300),
            "its TTL is put right with its own identifier"
        );

        // Once right, the same addresses are no write.
        *writes.lock().unwrap() = 0;
        gravity.set(&name, &wanted).await.unwrap();
        assert_eq!(*writes.lock().unwrap(), 0);

        // The zone itself, and none.
        let zone: Fqdn = "home.lan".parse().unwrap();
        gravity
            .set(&zone, &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        gravity.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(
            stored(&records),
            [
                "@ AAAA 2001:db8::2 300",
                "nas TXT keep 300",
                "other AAAA 2001:db8::f 300"
            ]
        );
    }

    #[tokio::test]
    async fn a_gravity_that_tells_no_ttl_is_not_asked_to_change_it() {
        let records: Records = Arc::default();
        records.lock().unwrap().push((
            "nas".into(),
            "old".into(),
            "AAAA".into(),
            "2001:db8::1".into(),
            60,
        ));
        let fake = serve(&records, false);
        let name: Fqdn = "nas.home.lan".parse().unwrap();
        provider(&fake.url(), "token")
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(stored(&records), ["nas AAAA 2001:db8::1 60"]);
        let error = provider(&fake.url(), "other")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "reading the A records of nas.home.lan: HTTP 401: unauthenticated. The token is refused"
        );
    }

    #[tokio::test]
    async fn the_records_of_other_names_are_not_the_names() {
        // A Gravity that lists the whole zone, whatever the name asked.
        let records: Records = Arc::default();
        {
            let mut has = records.lock().unwrap();
            has.push((
                "other".into(),
                "o".into(),
                "AAAA".into(),
                "2001:db8::1".into(),
                300,
            ));
            has.push((
                "nas2".into(),
                "n".into(),
                "AAAA".into(),
                "2001:db8::9".into(),
                300,
            ));
        }
        let writes = Arc::default();
        let fake = serve_with(&records, true, true, &writes);
        let gravity = provider(&fake.url(), "token");
        let name: Fqdn = "nas.home.lan".parse().unwrap();
        gravity
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&records),
            [
                "nas AAAA 2001:db8::1 300",
                "nas2 AAAA 2001:db8::9 300",
                "other AAAA 2001:db8::1 300"
            ]
        );
        gravity.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(
            stored(&records),
            ["nas2 AAAA 2001:db8::9 300", "other AAAA 2001:db8::1 300"]
        );
    }
}
