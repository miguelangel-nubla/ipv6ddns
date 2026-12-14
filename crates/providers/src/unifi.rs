//! A UniFi gateway, by the API of its Network application: the names are its DNS records,
//! which have no zone.

use std::collections::BTreeMap;
use std::net::IpAddr;

use async_trait::async_trait;
use reqwest::Method;
use routers::unifi::{Access, Client};
use serde::Deserialize;
use serde_json::json;
use tokio::sync::Mutex;
use values::{Fqdn, Secret, Span};

use crate::records::verify_on;
use crate::{Error, Provider, Values, parse_address, record_type};

/// The longest TTL a record of UniFi's takes.
const LONGEST_TTL: u64 = 86400;

/// A UniFi gateway, through the API of its Network application. The names are its DNS records,
/// which have no zone.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The controller's URL, such as `https://192.168.1.1` or `https://unifi.lan:8443`.
    pub url: String,
    /// An API key of a UniFi OS console, instead of `username` and `password`.
    #[serde(default)]
    pub api_key: Option<Secret>,
    /// A local user, without two-factor login.
    #[serde(default)]
    pub username: Option<String>,
    /// The user's password.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The site, as the API names it. Default: `default`.
    #[serde(default)]
    pub site: Option<String>,
    /// The domain the names are in, such as `lan`. UniFi has no zones: this only completes names
    /// written without a domain.
    pub zone: Fqdn,
    /// The TTL of the records, a day at most. Default: the gateway's own.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// The SHA-256 fingerprint of the controller's certificate: only that certificate is accepted.
    /// Without it, the system must trust the certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct Unifi {
    zone: Fqdn,
    ttl: u64,
    /// One request at a time: the session is the client's.
    client: Mutex<Client>,
}

/// A DNS record, as UniFi lists it.
#[derive(Deserialize)]
struct Record {
    #[serde(rename = "_id")]
    id: String,
    #[serde(default = "enabled")]
    enabled: bool,
    #[serde(default)]
    key: String,
    #[serde(default)]
    record_type: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    ttl: u64,
}

fn enabled() -> bool {
    true
}

/// The address records of the name, each with its address. One of another type, as an alias,
/// is whoever made it's.
async fn records(client: &mut Client, name: &Fqdn) -> Result<Vec<(IpAddr, Record)>, Error> {
    let listed = client
        .call(Method::GET, "/static-dns", None)
        .await
        .map_err(Error::new)?;
    let all: Vec<Record> = serde_json::from_slice(&listed)
        .map_err(|error| Error::new(format!("{} answered what is not the list of its DNS records: {error}. A UniFi Network older than 8.2.93 has none", client.base())))?;
    Ok(all
        .into_iter()
        .filter(|record| {
            record
                .key
                .trim_end_matches('.')
                .eq_ignore_ascii_case(name.as_str())
                && ["A", "AAAA"].contains(&record.record_type.as_str())
        })
        .filter_map(|record| Some((parse_address(&record.value)?, record)))
        .collect())
}

impl Unifi {
    pub fn new(settings: Settings) -> Result<Self, String> {
        let access = Access {
            url: settings.url.clone(),
            api_key: settings.api_key.clone(),
            username: settings.username.clone(),
            password: settings.password.clone(),
            site: settings.site.clone(),
            tls_fingerprint: settings.tls_fingerprint.clone(),
        };
        access.check()?;
        let ttl = settings.ttl.map_or(0, |span| span.0.as_secs());
        if ttl > LONGEST_TTL {
            return Err(format!(
                "ttl: {ttl}s is a TTL UniFi refuses: write a day at the most, as ttl: 5m"
            ));
        }
        Ok(Self {
            zone: settings.zone,
            ttl,
            client: Mutex::new(Client::new(&access)?),
        })
    }
}

#[async_trait]
impl Provider for Unifi {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("the TXT records of UniFi are not written"));
        };
        let mut client = self.client.lock().await;
        let all = records(&mut client, name)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the records of {name}")))?;
        // The address records of the name, by the address.
        let mut has: BTreeMap<IpAddr, Vec<&Record>> = BTreeMap::new();
        for (ip, record) in &all {
            has.entry(*ip).or_default().push(record);
        }
        let body = |ip: &IpAddr| json!({"enabled": true, "key": name.as_str(), "record_type": record_type(*ip), "value": ip.to_string(), "ttl": self.ttl});
        // The missing are made first, and the others deleted after, so that the name is at
        // no moment without an address, and an update that fails halfway leaves the old ones.
        let missing: Vec<IpAddr> = wanted
            .iter()
            .filter(|ip| !has.contains_key(ip))
            .copied()
            .collect();
        let mut changed = !missing.is_empty();
        for ip in &missing {
            client
                .call(Method::POST, "/static-dns", Some(&body(ip)))
                .await
                .map_err(|e| {
                    Error::new(e).while_doing(format_args!("making the record {ip} of {name}"))
                })?;
        }
        let mut again = Vec::new();
        for (ip, records) in &has {
            // One that is turned off is left as it is, and its address is not written again.
            if records.iter().any(|record| !record.enabled) {
                continue;
            }
            if let ([record], true) = (records.as_slice(), wanted.contains(ip))
                && record.record_type == record_type(*ip)
            {
                if record.ttl != self.ttl {
                    client
                        .call(
                            Method::PUT,
                            &format!("/static-dns/{}", record.id),
                            Some(&body(ip)),
                        )
                        .await
                        .map_err(|e| {
                            Error::new(e).while_doing(format_args!(
                                "setting the TTL of the record {ip} of {name}"
                            ))
                        })?;
                }
                continue;
            }
            // Twice, or of the wrong type, or not wanted: all of it goes, and it is written
            // again once when it is wanted.
            changed = true;
            for record in records {
                client
                    .call(Method::DELETE, &format!("/static-dns/{}", record.id), None)
                    .await
                    .map_err(|e| {
                        Error::new(e)
                            .while_doing(format_args!("deleting the record {ip} of {name}"))
                    })?;
            }
            if wanted.contains(ip) {
                again.push(*ip);
            }
        }
        for ip in again {
            client
                .call(Method::POST, "/static-dns", Some(&body(&ip)))
                .await
                .map_err(|e| {
                    Error::new(e).while_doing(format_args!("making the record {ip} of {name}"))
                })?;
        }
        if !changed {
            return Ok(());
        }
        // Read back: the gateway lists what it wrote at once.
        let after = records(&mut client, name).await.map_err(|e| {
            e.while_doing(format_args!(
                "reading the records of {name} after the update"
            ))
        })?;
        let has: Vec<(IpAddr, bool)> = after
            .iter()
            .map(|(ip, record)| (*ip, record.enabled))
            .collect();
        verify_on(name, wanted, &has)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as StdMutex};

    use serde_json::Value;

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    /// The records: the identifier, whether it is on, the name, the type, the value, the TTL.
    type Records = Arc<StdMutex<Vec<(String, bool, String, String, String, u64)>>>;

    fn serve(records: &Records) -> Fake {
        serve_counting(records, &Arc::default())
    }

    /// The console, counting in `writes` each record it makes, changes or deletes.
    fn serve_counting(records: &Records, writes: &Arc<StdMutex<usize>>) -> Fake {
        let records = Arc::clone(records);
        let writes = Arc::clone(writes);
        Fake::start(move |request: Request| {
            if request.headers.get("x-api-key").map(String::as_str) != Some("console-key") {
                return Reply::json(401, json!({"message": "Unauthorized"}));
            }
            let Some(rest) = request
                .path
                .strip_prefix("/proxy/network/v2/api/site/default/static-dns")
            else {
                return Reply::json(404, json!({"message": "Not Found"}));
            };
            let id = rest.trim_start_matches('/').to_string();
            if request.method != "GET" {
                *writes.lock().unwrap() += 1;
            }
            let mut records = records.lock().unwrap();
            let body = request.json();
            let of = |body: &Value, id: String| {
                (
                    id,
                    true,
                    body["key"].as_str().unwrap().to_string(),
                    body["record_type"].as_str().unwrap().to_string(),
                    body["value"].as_str().unwrap().to_string(),
                    body["ttl"].as_u64().unwrap(),
                )
            };
            match request.method.as_str() {
                "GET" => {
                    let list: Vec<Value> = records.iter().map(|r| json!({"_id": r.0, "enabled": r.1, "key": r.2, "record_type": r.3, "value": r.4, "ttl": r.5})).collect();
                    Reply::json(200, json!(list))
                }
                // An address it fails to take, as a console that is busy.
                "POST" if body["value"] == "2001:db8::bad" => {
                    Reply::json(500, json!({"message": "busy"}))
                }
                "POST" => {
                    let id = format!("new{}", records.len());
                    records.push(of(&body, id));
                    Reply::json(200, json!({}))
                }
                "PUT" => {
                    records.retain(|r| r.0 != id);
                    records.push(of(&body, id));
                    Reply::json(200, json!({}))
                }
                "DELETE" => {
                    records.retain(|r| r.0 != id);
                    Reply::json(200, json!({}))
                }
                _ => Reply::json(405, json!({"message": "no"})),
            }
        })
    }

    fn provider(url: &str, key: &str) -> Unifi {
        let settings: Settings =
            serde_json::from_value(json!({"url": url, "api_key": key, "zone": "lan", "ttl": "5m"}))
                .unwrap();
        Unifi::new(settings).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(records: &Records) -> Vec<String> {
        let mut all: Vec<String> = records
            .lock()
            .unwrap()
            .iter()
            .map(|r| {
                format!(
                    "{} {} {} {}{}",
                    r.2,
                    r.3,
                    r.4,
                    r.5,
                    if r.1 { "" } else { " off" }
                )
            })
            .collect();
        all.sort();
        all
    }

    #[tokio::test]
    async fn a_new_address_is_made_before_the_old_one_goes() {
        let records: Records = Arc::default();
        records.lock().unwrap().push((
            "a".into(),
            true,
            "nas.lan".into(),
            "AAAA".into(),
            "2001:db8::1".into(),
            300,
        ));
        let fake = serve(&records);
        let unifi = provider(&fake.url(), "console-key");
        let name: Fqdn = "nas.lan".parse().unwrap();
        assert!(
            unifi
                .set(&name, &addresses(&["2001:db8::bad"]))
                .await
                .is_err()
        );
        assert_eq!(stored(&records), ["nas.lan AAAA 2001:db8::1 300"]);
    }

    #[tokio::test]
    async fn it_makes_the_records_of_a_name_exactly_its_addresses() {
        let records: Records = Arc::default();
        {
            let mut has = records.lock().unwrap();
            let mut put = |id: &str, on: bool, key: &str, kind: &str, value: &str, ttl: u64| {
                has.push((id.into(), on, key.into(), kind.into(), value.into(), ttl))
            };
            put("a", true, "other.lan", "AAAA", "2001:db8::f", 300);
            put("b", true, "nas.lan", "CNAME", "elsewhere.lan", 300);
            put("c", false, "nas.lan", "AAAA", "2001:db8::5", 300);
            put("d", true, "nas.lan", "AAAA", "2001:db8::1", 60);
            put("e", true, "nas.lan", "AAAA", "2001:db8::2", 300);
            put("f", true, "nas.lan", "AAAA", "2001:0db8::2", 300);
            put("g", true, "nas.lan", "AAAA", "2001:db8::9", 300);
            // The name in other letters, written with its final dot, is the name.
            put("h", true, "NAS.lan.", "AAAA", "2001:db8::1", 300);
            // One turned off, of an address the name doesn't have.
            put("i", false, "nas.lan", "AAAA", "2001:db8::6", 60);
        }
        let writes = Arc::default();
        let fake = serve_counting(&records, &writes);
        let unifi = provider(&fake.url(), "console-key");
        let name: Fqdn = "nas.lan".parse().unwrap();
        let wanted = addresses(&["2001:db8::1", "2001:db8::2", "2001:db8::5", "192.168.1.9"]);
        unifi.set(&name, &wanted).await.unwrap();
        assert_eq!(
            stored(&records),
            [
                "nas.lan A 192.168.1.9 300",
                "nas.lan AAAA 2001:db8::1 300",
                "nas.lan AAAA 2001:db8::2 300",
                "nas.lan AAAA 2001:db8::5 300 off",
                "nas.lan AAAA 2001:db8::6 60 off",
                "nas.lan CNAME elsewhere.lan 300",
                "other.lan AAAA 2001:db8::f 300"
            ]
        );

        // Once right, the same addresses are no write.
        *writes.lock().unwrap() = 0;
        unifi.set(&name, &wanted).await.unwrap();
        assert_eq!(*writes.lock().unwrap(), 0);

        unifi.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(
            stored(&records),
            [
                "nas.lan AAAA 2001:db8::5 300 off",
                "nas.lan AAAA 2001:db8::6 60 off",
                "nas.lan CNAME elsewhere.lan 300",
                "other.lan AAAA 2001:db8::f 300"
            ]
        );
    }

    #[tokio::test]
    async fn what_is_wrong_says_what_to_write() {
        let records: Records = Arc::default();
        let fake = serve(&records);
        let name: Fqdn = "nas.lan".parse().unwrap();
        let error = provider(&fake.url(), "other-key")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "reading the records of nas.lan: {}: it refused the key or the login. It said: Unauthorized",
                fake.url()
            )
        );
        let settings = |more: Value| -> Result<Unifi, String> {
            let mut all = json!({"url": "https://192.168.1.1", "zone": "lan"});
            all.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            Unifi::new(serde_json::from_value(all).unwrap())
        };
        assert!(
            settings(json!({}))
                .err()
                .unwrap()
                .starts_with("api_key: it is missing")
        );
        assert!(
            settings(json!({"api_key": "k", "ttl": "2d"}))
                .err()
                .unwrap()
                .starts_with("ttl: 172800s is a TTL UniFi refuses")
        );
    }
}
