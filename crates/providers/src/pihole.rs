//! Pi-hole, through its API (version 6). The names are its local DNS records, which have no zone
//! and no TTL.

use std::net::IpAddr;

use async_trait::async_trait;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use values::{Fqdn, Secret};

use crate::http::{Answer, Http, send, send_listing};
use crate::records::verify;
use crate::{Error, Provider, Values, parse_address, record_type};

/// Pi-hole, through its API (version 6). The names are its local DNS records, which have no zone
/// and no TTL.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The URL of its web interface, such as `http://192.168.1.2`.
    pub url: String,
    /// The web interface's password, or an application password, which is the only one accepted
    /// when two-factor login is on. Not needed when it asks for no login.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The domain the names are in, such as `lan`. Pi-hole has no zones: this only completes names
    /// written without a domain.
    pub zone: Fqdn,
    /// The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it,
    /// the system must trust the certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct PiHole {
    settings: Settings,
    url: String,
    http: Http,
    /// The session Pi-hole issued, kept between updates: it has only a few to give, and each lasts
    /// half an hour after its last request.
    session: Mutex<Option<String>>,
}

impl PiHole {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let http = http.of_a_server(&settings.url, settings.tls_fingerprint.as_deref())?;
        Ok(Self {
            url: settings.url.trim().trim_end_matches('/').to_string(),
            settings,
            http,
            session: Mutex::new(None),
        })
    }

    /// The URL of the record list, or of one entry in it, encoded as a path segment.
    fn hosts(&self, entry: Option<&str>) -> Result<reqwest::Url, Error> {
        let mut url = reqwest::Url::parse(&format!("{}/api/config/dns/hosts", self.url))
            .map_err(|error| Error::new(format!("the URL is no URL: {error}")))?;
        if let Some(entry) = entry
            && let Ok(mut path) = url.path_segments_mut()
        {
            path.push(entry);
        }
        Ok(url)
    }

    async fn once(
        &self,
        method: &Method,
        url: &reqwest::Url,
        session: Option<&str>,
    ) -> Result<Answer, Error> {
        let mut request = self.http.client().request(method.clone(), url.clone());
        if let Some(session) = session {
            request = request.header("X-FTL-SID", session);
        }
        send_listing(request).await
    }

    /// Logs in and returns the session.
    async fn login(&self) -> Result<String, Error> {
        let password = self
            .settings
            .password
            .as_ref()
            .map(Secret::expose)
            .unwrap_or_default();
        let request = self
            .http
            .client()
            .post(format!("{}/api/auth", self.url))
            .json(&json!({"password": password}));
        let answer = send(request).await?;
        let body: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        let session = &body["session"];
        match session["sid"].as_str() {
            Some(sid) if answer.status.is_success() && session["valid"] == true => Ok(sid.to_string()),
            _ => Err(answer.refused(&format!(
                "Pi-hole refuses the password. With two-factor login on, write an application password. It said: {}",
                self.said(&answer)
            ))),
        }
    }

    /// The error Pi-hole reports in an API answer.
    fn said(&self, answer: &Answer) -> String {
        let (message, hint) = (
            answer.field(&["error", "message"]),
            answer.field(&["error", "hint"]),
        );
        match (message.is_empty(), hint.is_empty()) {
            (true, _) => "not an answer of the API of Pi-hole 6: check the URL, and that it is not an older Pi-hole".to_string(),
            (false, true) => message,
            (false, false) => format!("{message}: {hint}"),
        }
    }

    /// Calls the API with the current session. If Pi-hole no longer accepts it, logs in again,
    /// once.
    async fn call(&self, method: Method, url: &reqwest::Url) -> Result<Answer, Error> {
        let mut session = self.session.lock().await;
        let mut answer = self.once(&method, url, session.as_deref()).await?;
        if answer.status.as_u16() == 401 {
            let new = self.login().await?;
            answer = self.once(&method, url, Some(&new)).await?;
            *session = Some(new);
            if answer.status.as_u16() == 401 {
                *session = None;
                return Err(answer.refused("Pi-hole refuses the session it just gave"));
            }
        }
        // An entry that isn't there is as good as deleted.
        let gone = method == Method::DELETE && answer.status.as_u16() == 404;
        if answer.status.is_success() || gone {
            return Ok(answer);
        }
        Err(answer.refused(&self.said(&answer)))
    }

    /// The list entries that map an address to this name alone, with the address. A line with more
    /// names belongs to whoever wrote it.
    async fn entries(&self, name: &Fqdn) -> Result<Vec<(String, IpAddr)>, Error> {
        let listed: Value = self
            .call(Method::GET, &self.hosts(None)?)
            .await?
            .json("Pi-hole's API")?;
        let entries = listed["config"]["dns"]["hosts"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str);
        Ok(entries
            .filter_map(|entry| {
                let fields: Vec<&str> = entry.split_whitespace().collect();
                let [address, host] = fields.as_slice() else {
                    return None;
                };
                let ip = parse_address(address)?;
                host.trim_end_matches('.')
                    .eq_ignore_ascii_case(name.as_str())
                    .then(|| (entry.to_string(), ip))
            })
            .collect())
    }
}

#[async_trait]
impl Provider for PiHole {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("Pi-hole's API writes no TXT records"));
        };
        let entries = self
            .entries(name)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the records of {name}")))?;
        // The first entry of a wanted address stays; other spellings of the same address are
        // removed.
        let mut kept = Vec::new();
        let mut gone = Vec::new();
        for (entry, ip) in &entries {
            if wanted.contains(ip) && !kept.contains(ip) {
                kept.push(*ip);
            } else {
                gone.push((entry, ip));
            }
        }
        // Missing ones are created first and the others deleted after, so the name is never without
        // an address, and an update that fails halfway leaves the old ones.
        let mut changed = !gone.is_empty();
        for ip in wanted.iter().filter(|ip| !kept.contains(ip)) {
            changed = true;
            self.call(Method::PUT, &self.hosts(Some(&format!("{ip} {name}")))?)
                .await
                .map_err(|e| e.while_doing(format_args!("making the record {ip} of {name}")))?;
        }
        for (entry, ip) in gone {
            self.call(Method::DELETE, &self.hosts(Some(entry))?)
                .await
                .map_err(|e| e.while_doing(format_args!("deleting the record {ip} of {name}")))?;
        }
        if !changed {
            return Ok(());
        }
        // Read back: Pi-hole's API lists what it wrote right away.
        let after = self.entries(name).await.map_err(|e| {
            e.while_doing(format_args!(
                "reading the records of {name} after the update"
            ))
        })?;
        let after: Vec<(&str, String)> = after
            .iter()
            .map(|(_, ip)| (record_type(*ip), ip.to_string()))
            .collect();
        verify(
            name,
            values,
            after.iter().map(|(kind, ip)| (*kind, ip.as_str())),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex as StdMutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    #[derive(Default)]
    struct Server {
        hosts: Vec<String>,
        logins: u32,
        /// The entries it was asked to add or delete.
        writes: u32,
        /// The session it accepts; any other is refused.
        session: String,
    }

    fn serve(server: &Arc<StdMutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            let mut server = server.lock().unwrap();
            if request.path == "/api/auth" {
                if request.json()["password"] != "secret" {
                    return Reply::json(
                        401,
                        json!({"session": {"valid": false, "sid": null}, "error": {"key": "unauthorized", "message": "Unauthorized", "hint": null}}),
                    );
                }
                server.logins += 1;
                server.session = format!("sid-{}", server.logins);
                return Reply::json(
                    200,
                    json!({"session": {"valid": true, "sid": server.session}}),
                );
            }
            if server.session.is_empty()
                || request.headers.get("x-ftl-sid") != Some(&server.session)
            {
                return Reply::json(
                    401,
                    json!({"error": {"key": "unauthorized", "message": "Unauthorized", "hint": null}}),
                );
            }
            let Some(rest) = request.path.strip_prefix("/api/config/dns/hosts") else {
                return Reply::text(404, "<html>404</html>");
            };
            // The entry is in the path, with its space encoded as in a path.
            let entry = rest.trim_start_matches('/').replace("%20", " ");
            if ["PUT", "DELETE"].contains(&request.method.as_str()) {
                server.writes += 1;
            }
            match request.method.as_str() {
                "GET" => Reply::json(200, json!({"config": {"dns": {"hosts": server.hosts}}})),
                // An address it fails to accept, like a busy server.
                "PUT" if entry.starts_with("2001:db8::bad ") => Reply::json(
                    500,
                    json!({"error": {"key": "busy", "message": "busy", "hint": null}}),
                ),
                "PUT" => {
                    server.hosts.push(entry);
                    Reply::json(201, json!({}))
                }
                "DELETE" if server.hosts.contains(&entry) => {
                    server.hosts.retain(|host| *host != entry);
                    Reply::text(204, "")
                }
                "DELETE" => Reply::json(
                    404,
                    json!({"error": {"key": "not_found", "message": "Item not found", "hint": null}}),
                ),
                _ => Reply::json(
                    400,
                    json!({"error": {"key": "bad_request", "message": "no", "hint": "none"}}),
                ),
            }
        })
    }

    fn provider(url: &str, password: &str) -> PiHole {
        let settings: Settings =
            serde_json::from_value(json!({"url": url, "password": password, "zone": "lan"}))
                .unwrap();
        PiHole::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn a_new_address_is_made_before_the_old_one_goes() {
        let server = Arc::new(StdMutex::new(Server::default()));
        server.lock().unwrap().hosts = vec!["2001:db8::1 nas.lan".into()];
        let fake = serve(&server);
        let pihole = provider(&fake.url(), "secret");
        let name: Fqdn = "nas.lan".parse().unwrap();
        assert!(
            pihole
                .set(&name, &addresses(&["2001:db8::bad"]))
                .await
                .is_err()
        );
        assert_eq!(server.lock().unwrap().hosts, ["2001:db8::1 nas.lan"]);
    }

    #[tokio::test]
    async fn it_makes_the_records_of_a_name_exactly_its_addresses() {
        let server = Arc::new(StdMutex::new(Server::default()));
        server.lock().unwrap().hosts = vec![
            "2001:db8::f other.lan".into(),
            "2001:db8::7 nas.lan www.lan".into(),
            "2001:db8::1 nas.lan".into(),
            "2001:0db8::1 nas.lan".into(),
            "2001:db8::9 NAS.lan".into(),
        ];
        let fake = serve(&server);
        let pihole = provider(&fake.url(), "secret");
        let name: Fqdn = "nas.lan".parse().unwrap();
        pihole
            .set(&name, &addresses(&["2001:db8::1", "192.168.1.9"]))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().hosts,
            [
                "2001:db8::f other.lan",
                "2001:db8::7 nas.lan www.lan",
                "2001:db8::1 nas.lan",
                "192.168.1.9 nas.lan"
            ]
        );

        // The session is kept, and renewed when Pi-hole forgets it. Once correct, the same
        // addresses cause no write.
        server.lock().unwrap().writes = 0;
        pihole
            .set(&name, &addresses(&["2001:db8::1", "192.168.1.9"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().logins, 1);
        assert_eq!(server.lock().unwrap().writes, 0);
        server.lock().unwrap().session = "another".into();
        pihole.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(server.lock().unwrap().logins, 2);
        assert_eq!(server.lock().unwrap().hosts.len(), 2);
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
        assert!(error.starts_with("reading the records of nas.lan: HTTP 401: Pi-hole refuses the password. With two-factor login on, write an application password"), "{error}");
        assert!(!error.contains("guess"));
        // An API at another path on the server belongs to something else.
        let elsewhere = provider(&format!("{}/elsewhere", fake.url()), "secret")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            elsewhere.contains("HTTP 401")
                || elsewhere.contains("not an answer of the API of Pi-hole 6"),
            "{elsewhere}"
        );
        // A server without Pi-hole 6's API, such as an older Pi-hole, answers 404.
        let older = Fake::start(|_| Reply::text(404, "<html>404</html>"));
        let error = provider(&older.url(), "secret")
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "reading the records of nas.lan: HTTP 404: not an answer of the API of Pi-hole 6: check the URL, and that it is not an older Pi-hole"
        );
    }
}
