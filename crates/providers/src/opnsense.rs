//! OPNsense, by the API of its Unbound: the names are host overrides, and Unbound is told to
//! take them in after each change.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send_listing};
use crate::records::verify_on;
use crate::{Error, Provider, Values, parse_address, record_type};

const DEFAULT_TTL: u64 = 300;

/// OPNsense, through its Unbound API. The names are host overrides, and Unbound reloads them after
/// each change.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The URL of its web interface, such as `https://192.168.1.1`.
    pub url: String,
    /// The key of an API key, of a user that can change Unbound's overrides.
    pub key: String,
    /// The secret that came with the key.
    pub secret: Secret,
    /// The zone the names are in, such as `lan`.
    pub zone: Fqdn,
    /// The TTL of the records. Default: five minutes.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it,
    /// the system must trust the certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct Opnsense {
    settings: Settings,
    url: String,
    ttl: u64,
    http: Http,
    /// Whether an override changed and Unbound was not told yet. It stays so past an update
    /// that fails, so that the next one tells it: OPNsense doesn't say what it has not taken in.
    unapplied: AtomicBool,
}

/// A host override, as OPNsense lists it.
#[derive(Deserialize)]
struct Row {
    uuid: String,
    #[serde(default)]
    enabled: String,
    #[serde(default)]
    hostname: String,
    #[serde(default)]
    domain: String,
    #[serde(default)]
    rr: String,
    #[serde(default)]
    server: String,
    /// Empty, of a version that doesn't tell it.
    #[serde(default)]
    ttl: String,
}

/// The name as an override has it: its first part, and the rest.
fn split(name: &Fqdn) -> Result<(&str, &str), Error> {
    name.as_str().split_once('.').ok_or_else(|| {
        Error::new(format!("{name} has one part alone, and an override of OPNsense is a host and a domain: write a name with both, as nas.lan"))
    })
}

impl Opnsense {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let http = http.of_a_server(&settings.url, settings.tls_fingerprint.as_deref())?;
        Ok(Self {
            url: settings.url.trim().trim_end_matches('/').to_string(),
            ttl: settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs()),
            settings,
            http,
            unapplied: AtomicBool::new(false),
        })
    }

    async fn call(&self, path: &str, body: Option<Value>) -> Result<Answer, Error> {
        let url = format!("{}/api/unbound/{path}", self.url);
        let request = match &body {
            Some(body) => self.http.client().post(url).json(body),
            None => self.http.client().get(url),
        };
        let request = request.basic_auth(&self.settings.key, Some(self.settings.secret.expose()));
        let answer = send_listing(request).await?;
        let json: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        let result = json["result"].as_str().unwrap_or_default();
        let done =
            body.is_none() || ["saved", "deleted"].contains(&result) || json["status"] == "ok";
        if answer.status.as_u16() == 200 && done && !json.is_null() {
            return Ok(answer);
        }
        let said = match answer.status.as_u16() {
            401 | 403 => "OPNsense refuses the key: check key and secret, and that their user may change Unbound's overrides".to_string(),
            _ if json.is_null() => "not an answer of OPNsense's API: check the URL".to_string(),
            _ => json.to_string(),
        };
        Err(answer.refused(&said))
    }

    /// Tells Unbound to take in the overrides as they are.
    async fn apply(&self) -> Result<(), Error> {
        self.call("service/reconfigure", Some(json!({})))
            .await
            .map_err(|e| e.while_doing("telling Unbound to take in its overrides"))?;
        self.unapplied.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// The address overrides of the name, each with its address. They are asked without
    /// `rowCount`, as the whole list: that OPNsense then gives every one, and no page of
    /// them, is not seen of a real one with very many.
    async fn overrides(&self, host: &str, domain: &str) -> Result<Vec<(IpAddr, Row)>, Error> {
        let listed: Value = self
            .call("settings/searchHostOverride", None)
            .await?
            .json("OPNsense's API")?;
        let rows: Vec<Row> = serde_json::from_value(listed["rows"].clone())
            .map_err(|error| Error::new(format!("not a list of overrides: {error}")))?;
        Ok(rows
            .into_iter()
            .filter(|row| {
                // The type is `AAAA`, or `AAAA (IPv6 address)` of an older version.
                let kind = row
                    .rr
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_ascii_uppercase();
                row.hostname.eq_ignore_ascii_case(host)
                    && row.domain.eq_ignore_ascii_case(domain)
                    && ["A", "AAAA"].contains(&kind.as_str())
            })
            .filter_map(|row| Some((parse_address(&row.server)?, row)))
            .collect())
    }

    async fn reconcile(
        &self,
        name: &Fqdn,
        wanted: &std::collections::BTreeSet<IpAddr>,
    ) -> Result<(), Error> {
        let (host, domain) = split(name)?;
        let rows = self
            .overrides(host, domain)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the overrides of {name}")))?;
        // The address overrides of the name, by the address.
        let mut has: BTreeMap<IpAddr, Vec<&Row>> = BTreeMap::new();
        for (ip, row) in &rows {
            has.entry(*ip).or_default().push(row);
        }
        let mut changed = false;
        let body = |ip: &IpAddr| {
            json!({"host": {
                "enabled": "1", "hostname": host, "domain": domain, "rr": record_type(*ip),
                "server": ip.to_string(), "ttl": self.ttl.to_string(), "description": "Managed by ipv6ddns",
            }})
        };
        let change = |path: String, body: Value, what: &'static str, ip: IpAddr| async move {
            self.unapplied.store(true, Ordering::Relaxed);
            self.call(&path, Some(body))
                .await
                .map_err(|e| e.while_doing(format_args!("{what} the override {ip} of {name}")))
        };
        for ip in wanted.iter().filter(|ip| !has.contains_key(ip)) {
            changed = true;
            change("settings/addHostOverride".into(), body(ip), "making", *ip).await?;
        }
        for (ip, rows) in &has {
            // One that is turned off is left as it is, and its address is not written again.
            if rows.iter().any(|row| row.enabled == "0") {
                continue;
            }
            let keep = usize::from(wanted.contains(ip));
            for row in &rows[keep..] {
                changed = true;
                change(
                    format!("settings/delHostOverride/{}", row.uuid),
                    json!({}),
                    "deleting",
                    *ip,
                )
                .await?;
            }
            if let Some(kept) = rows.first().filter(|_| keep == 1)
                && !kept.ttl.is_empty()
                && kept.ttl != self.ttl.to_string()
            {
                // Not a change to read back, as the addresses stay; `change` still marks it
                // unapplied, so that Unbound is told.
                change(
                    format!("settings/setHostOverride/{}", kept.uuid),
                    body(ip),
                    "setting the TTL of",
                    *ip,
                )
                .await?;
            }
        }
        if !changed {
            return Ok(());
        }
        // Read back: the API lists what it saved at once, before Unbound takes it in.
        let after = self.overrides(host, domain).await.map_err(|e| {
            e.while_doing(format_args!(
                "reading the overrides of {name} after the update"
            ))
        })?;
        let has: Vec<(IpAddr, bool)> = after
            .iter()
            .map(|(ip, row)| (*ip, row.enabled != "0"))
            .collect();
        verify_on(name, wanted, &has)
    }
}

#[async_trait]
impl Provider for Opnsense {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("the overrides of OPNsense have no TXT records"));
        };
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
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Default)]
    struct Server {
        /// The identifier, whether it is on, the host, the domain, the type, the address, the TTL.
        rows: Vec<(String, String, String, String, String, String, String)>,
        calls: Vec<String>,
        refuse_reconfigure: bool,
    }

    fn serve(server: &Arc<Mutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            // "key:secret", as HTTP's basic authentication writes it.
            if request.headers.get("authorization").map(String::as_str)
                != Some("Basic a2V5OnNlY3JldA==")
            {
                return Reply::json(
                    401,
                    json!({"status": 401, "message": "Authentication Failed"}),
                );
            }
            let mut server = server.lock().unwrap();
            let path = request.path.trim_start_matches("/api/unbound/").to_string();
            let host = &request.json()["host"];
            let text = |key: &str| host[key].as_str().unwrap_or_default().to_string();
            match path.split('/').collect::<Vec<_>>().as_slice() {
                ["settings", "searchHostOverride"] => {
                    let rows: Vec<Value> = server.rows.iter().map(|r| json!({"uuid": r.0, "enabled": r.1, "hostname": r.2, "domain": r.3, "rr": r.4, "server": r.5, "ttl": r.6})).collect();
                    Reply::json(200, json!({"rows": rows}))
                }
                ["settings", "addHostOverride"] => {
                    let id = format!("new{}", server.rows.len());
                    server.calls.push(format!("add {}", text("server")));
                    server.rows.push((
                        id,
                        "1".into(),
                        text("hostname"),
                        text("domain"),
                        text("rr"),
                        text("server"),
                        text("ttl"),
                    ));
                    Reply::json(200, json!({"result": "saved"}))
                }
                ["settings", "setHostOverride", id] => {
                    server.calls.push(format!("set {id}"));
                    for row in server.rows.iter_mut().filter(|r| r.0 == *id) {
                        row.6 = text("ttl");
                    }
                    Reply::json(200, json!({"result": "saved"}))
                }
                ["settings", "delHostOverride", id] => {
                    server.calls.push(format!("del {id}"));
                    server.rows.retain(|r| r.0 != *id);
                    Reply::json(200, json!({"result": "deleted"}))
                }
                ["service", "reconfigure"] if server.refuse_reconfigure => {
                    Reply::json(200, json!({"status": "failed"}))
                }
                ["service", "reconfigure"] => {
                    server.calls.push("reconfigure".into());
                    Reply::json(200, json!({"status": "ok"}))
                }
                _ => Reply::text(404, "<html>"),
            }
        })
    }

    fn provider(url: &str, secret: &str) -> Opnsense {
        let settings: Settings = serde_json::from_value(
            json!({"url": url, "key": "key", "secret": secret, "zone": "lan"}),
        )
        .unwrap();
        Opnsense::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(server: &Arc<Mutex<Server>>) -> Vec<String> {
        let mut all: Vec<String> = server
            .lock()
            .unwrap()
            .rows
            .iter()
            .map(|r| {
                format!(
                    "{}.{} {} {} {}{}",
                    r.2,
                    r.3,
                    r.4,
                    r.5,
                    r.6,
                    if r.1 == "0" { " off" } else { "" }
                )
            })
            .collect();
        all.sort();
        all
    }

    #[tokio::test]
    async fn it_makes_the_overrides_exactly_the_addresses_and_tells_unbound() {
        let server = Arc::new(Mutex::new(Server::default()));
        {
            let mut has = server.lock().unwrap();
            let mut put = |id: &str, on: &str, host: &str, rr: &str, ip: &str, ttl: &str| {
                has.rows.push((
                    id.into(),
                    on.into(),
                    host.into(),
                    "lan".into(),
                    rr.into(),
                    ip.into(),
                    ttl.into(),
                ))
            };
            put("a", "1", "other", "AAAA", "2001:db8::f", "300");
            put("b", "1", "nas", "MX", "mail.lan", "300");
            put("c", "0", "nas", "AAAA", "2001:db8::5", "300");
            put("d", "1", "nas", "AAAA (IPv6 address)", "2001:db8::1", "60");
            put("e", "1", "NAS", "AAAA", "2001:0db8::1", "300");
            put("f", "1", "nas", "AAAA", "2001:db8::9", "300");
        }
        let fake = serve(&server);
        let opnsense = provider(&fake.url(), "secret");
        let name: Fqdn = "nas.lan".parse().unwrap();
        opnsense
            .set(
                &name,
                &addresses(&["2001:db8::1", "2001:db8::5", "192.168.1.9"]),
            )
            .await
            .unwrap();
        assert_eq!(
            stored(&server),
            [
                "nas.lan A 192.168.1.9 300",
                "nas.lan AAAA (IPv6 address) 2001:db8::1 300",
                "nas.lan AAAA 2001:db8::5 300 off",
                "nas.lan MX mail.lan 300",
                "other.lan AAAA 2001:db8::f 300"
            ]
        );
        assert_eq!(
            server.lock().unwrap().calls,
            ["add 192.168.1.9", "del e", "set d", "del f", "reconfigure"]
        );

        // Nothing to do tells Unbound nothing.
        server.lock().unwrap().calls.clear();
        opnsense
            .set(
                &name,
                &addresses(&["2001:db8::1", "2001:db8::5", "192.168.1.9"]),
            )
            .await
            .unwrap();
        assert!(server.lock().unwrap().calls.is_empty());
    }

    #[tokio::test]
    async fn what_unbound_was_not_told_it_is_told_by_the_next_update() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let opnsense = provider(&fake.url(), "secret");
        let name: Fqdn = "nas.lan".parse().unwrap();
        server.lock().unwrap().refuse_reconfigure = true;
        let error = opnsense
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with("telling Unbound to take in its overrides: HTTP 200"),
            "{error}"
        );
        server.lock().unwrap().refuse_reconfigure = false;
        server.lock().unwrap().calls.clear();
        opnsense
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().calls, ["reconfigure"]);

        let error = provider(&fake.url(), "guess")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("OPNsense refuses the key") && !error.contains("guess"),
            "{error}"
        );
        let apex: Fqdn = "lan".parse().unwrap();
        assert!(
            opnsense
                .set(&apex, &addresses(&[]))
                .await
                .unwrap_err()
                .to_string()
                .starts_with("lan has one part alone")
        );
    }
}
