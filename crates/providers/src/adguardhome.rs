//! AdGuard Home, by the API of its web interface: the names are DNS rewrites, which have no
//! zone and no TTL.

use std::collections::BTreeMap;
use std::net::IpAddr;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use values::{Fqdn, Secret};

use crate::http::{Answer, Http, send_listing};
use crate::records::verify_on;
use crate::{Error, Provider, Values, parse_address};

/// AdGuard Home, through the API of its web interface. The names are DNS rewrites, which have no
/// zone and no TTL.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The URL of its web interface, such as `http://192.168.1.2:3000`.
    pub url: String,
    /// The web interface's user. Not needed when it asks for no login.
    #[serde(default)]
    pub username: Option<String>,
    /// The user's password.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The domain the names are in, such as `lan`. AdGuard Home has no zones: this only completes
    /// names written without a domain.
    pub zone: Fqdn,
    /// The SHA-256 fingerprint of its certificate: only that certificate is accepted. Without it,
    /// the system must trust the certificate.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

pub struct AdGuardHome {
    settings: Settings,
    url: String,
    http: Http,
}

/// A rewrite, as AdGuard Home lists it.
#[derive(Deserialize)]
struct Rewrite {
    #[serde(default)]
    domain: String,
    #[serde(default)]
    answer: String,
    /// Absent before the version that has it, where every rewrite is on.
    #[serde(default)]
    enabled: Option<bool>,
}

impl AdGuardHome {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let http = http.of_a_server(&settings.url, settings.tls_fingerprint.as_deref())?;
        Ok(Self {
            url: settings.url.trim().trim_end_matches('/').to_string(),
            settings,
            http,
        })
    }

    async fn call(&self, path: &str, body: Option<Value>) -> Result<Answer, Error> {
        let url = format!("{}/control/rewrite/{path}", self.url);
        let mut request = match &body {
            Some(body) => self.http.client().post(url).json(body),
            None => self.http.client().get(url),
        };
        let user = self.settings.username.as_deref();
        let password = self.settings.password.as_ref().map(Secret::expose);
        if user.is_some() || password.is_some() {
            request = request.basic_auth(user.unwrap_or_default(), password);
        }
        let answer = send_listing(request).await?;
        let text = String::from_utf8_lossy(&answer.body);
        if answer.status.as_u16() == 200 && !text.trim_start().starts_with('<') {
            return Ok(answer);
        }
        let said = match answer.status.as_u16() {
            401 | 403 if user.is_none() && password.is_none() => "AdGuard Home asks for a user: write username and password".to_string(),
            401 | 403 => "AdGuard Home refuses the user: check username and password. After several refusals it takes nothing from this address for 15 minutes".to_string(),
            _ if text.trim().is_empty() || text.trim_start().starts_with('<') => "not an answer of AdGuard Home's API: check that the URL is that of its web interface".to_string(),
            _ => text.trim().to_string(),
        };
        Err(answer.refused(&said))
    }

    /// The rewrites of the name to an address, with the address. One to another name, or to
    /// nothing, is whoever made it's.
    async fn rewrites(&self, name: &Fqdn) -> Result<Vec<(Rewrite, IpAddr)>, Error> {
        let all: Vec<Rewrite> = self.call("list", None).await?.json("AdGuard Home's API")?;
        Ok(all
            .into_iter()
            .filter(|rewrite| {
                rewrite
                    .domain
                    .trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(name.as_str())
            })
            .filter_map(|rewrite| {
                let ip = parse_address(&rewrite.answer)?;
                Some((rewrite, ip))
            })
            .collect())
    }
}

#[async_trait]
impl Provider for AdGuardHome {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("AdGuard Home has no TXT records"));
        };
        let all = self
            .rewrites(name)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the rewrites of {name}")))?;
        // The rewrites of the name, by the address, each as it is written.
        let mut has: BTreeMap<IpAddr, Vec<&Rewrite>> = BTreeMap::new();
        for (rewrite, ip) in &all {
            has.entry(*ip).or_default().push(rewrite);
        }
        let change = |what: &'static str, domain: &str, answer: &str| {
            let body = json!({"domain": domain, "answer": answer});
            async move {
                self.call(what, Some(body)).await.map_err(|e| {
                    let doing = if what == "add" { "making" } else { "deleting" };
                    e.while_doing(format_args!("{doing} the rewrite of {name}"))
                })
            }
        };
        // The missing are made first, and the others deleted after, so that the name is at
        // no moment without an address, and an update that fails halfway leaves the old ones.
        let missing: Vec<IpAddr> = wanted
            .iter()
            .filter(|ip| !has.contains_key(ip))
            .copied()
            .collect();
        let mut changed = !missing.is_empty();
        for ip in &missing {
            change("add", name.as_str(), &ip.to_string()).await?;
        }
        let mut again = Vec::new();
        for (ip, rewrites) in &has {
            // One that is turned off is left as it is, and its address is not written again.
            if rewrites
                .iter()
                .any(|rewrite| rewrite.enabled == Some(false))
            {
                continue;
            }
            if wanted.contains(ip) && rewrites.len() == 1 {
                continue;
            }
            // A delete takes every rewrite of a name and an answer as written: each way the
            // address is written goes, and it is written again once when it is wanted.
            let mut written: Vec<(&str, &str)> = rewrites
                .iter()
                .map(|r| (r.domain.as_str(), r.answer.as_str()))
                .collect();
            written.sort_unstable();
            written.dedup();
            changed = true;
            for (domain, answer) in written {
                change("delete", domain, answer).await?;
            }
            if wanted.contains(ip) {
                again.push(*ip);
            }
        }
        for ip in again {
            change("add", name.as_str(), &ip.to_string()).await?;
        }
        if !changed {
            return Ok(());
        }
        // Read back: the rewrites are listed as they are at once.
        let after = self.rewrites(name).await.map_err(|e| {
            e.while_doing(format_args!(
                "reading the rewrites of {name} after the update"
            ))
        })?;
        let has: Vec<(IpAddr, bool)> = after
            .iter()
            .map(|(rewrite, ip)| (*ip, rewrite.enabled != Some(false)))
            .collect();
        verify_on(name, wanted, &has)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    type Rewrites = Arc<Mutex<Vec<(String, String, Option<bool>)>>>;

    fn serve(rewrites: &Rewrites) -> Fake {
        serve_counting(rewrites, &Arc::default())
    }

    /// The server, counting in `writes` each rewrite it adds or deletes.
    fn serve_counting(rewrites: &Rewrites, writes: &Arc<Mutex<usize>>) -> Fake {
        let rewrites = Arc::clone(rewrites);
        let writes = Arc::clone(writes);
        Fake::start(move |request: Request| {
            // "admin:secret", as HTTP's basic authentication writes it.
            if request.headers.get("authorization").map(String::as_str)
                != Some("Basic YWRtaW46c2VjcmV0")
            {
                return Reply::text(401, "");
            }
            let mut rewrites = rewrites.lock().unwrap();
            let body = request.json();
            let pair = || {
                (
                    body["domain"].as_str().unwrap().to_string(),
                    body["answer"].as_str().unwrap().to_string(),
                )
            };
            match request.path.as_str() {
                "/control/rewrite/list" => {
                    let list: Vec<Value> = rewrites
                        .iter()
                        .map(|(domain, answer, enabled)| match enabled {
                            Some(enabled) => {
                                json!({"domain": domain, "answer": answer, "enabled": enabled})
                            }
                            None => json!({"domain": domain, "answer": answer}),
                        })
                        .collect();
                    Reply::json(200, json!(list))
                }
                "/control/rewrite/add" => {
                    *writes.lock().unwrap() += 1;
                    let (domain, answer) = pair();
                    // An address it fails to take, as a server that is busy.
                    if answer == "2001:db8::bad" {
                        return Reply::text(500, "busy");
                    }
                    rewrites.push((domain, answer, Some(true)));
                    Reply::text(200, "OK")
                }
                "/control/rewrite/delete" => {
                    *writes.lock().unwrap() += 1;
                    let (domain, answer) = pair();
                    rewrites.retain(|r| !(r.0 == domain && r.1 == answer));
                    Reply::text(200, "OK")
                }
                _ => Reply::text(404, "<html>404</html>"),
            }
        })
    }

    fn provider(url: &str, password: Option<&str>) -> AdGuardHome {
        let settings: Settings = serde_json::from_value(json!({"url": url, "username": password.map(|_| "admin"), "password": password, "zone": "lan"})).unwrap();
        AdGuardHome::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(rewrites: &Rewrites) -> Vec<String> {
        let mut all: Vec<String> = rewrites
            .lock()
            .unwrap()
            .iter()
            .map(|r| format!("{} {}", r.0, r.1))
            .collect();
        all.sort();
        all
    }

    #[tokio::test]
    async fn a_new_address_is_made_before_the_old_one_goes() {
        let rewrites: Rewrites = Arc::default();
        rewrites
            .lock()
            .unwrap()
            .push(("nas.lan".into(), "2001:db8::1".into(), None));
        let fake = serve(&rewrites);
        let adguard = provider(&fake.url(), Some("secret"));
        let name: Fqdn = "nas.lan".parse().unwrap();
        assert!(
            adguard
                .set(&name, &addresses(&["2001:db8::bad"]))
                .await
                .is_err()
        );
        assert_eq!(stored(&rewrites), ["nas.lan 2001:db8::1"]);
    }

    #[tokio::test]
    async fn it_makes_the_rewrites_of_a_name_exactly_its_addresses() {
        let rewrites: Rewrites = Arc::default();
        {
            let mut has = rewrites.lock().unwrap();
            // Another name, a wildcard over the name, the name to another name, one turned
            // off, one address twice in two ways, and one that is not wanted.
            has.push(("other.lan".into(), "2001:db8::f".into(), None));
            has.push(("*.lan".into(), "2001:db8::9".into(), None));
            has.push(("nas.lan".into(), "elsewhere.lan".into(), None));
            has.push(("nas.lan".into(), "2001:db8::5".into(), Some(false)));
            has.push(("NAS.lan".into(), "2001:db8::1".into(), None));
            has.push(("nas.lan".into(), "2001:0db8::1".into(), None));
            has.push(("nas.lan".into(), "2001:db8::9".into(), None));
        }
        let writes = Arc::default();
        let fake = serve_counting(&rewrites, &writes);
        let adguard = provider(&fake.url(), Some("secret"));
        let name: Fqdn = "nas.lan".parse().unwrap();
        let wanted = addresses(&["2001:db8::1", "2001:db8::5", "192.168.1.9"]);
        adguard.set(&name, &wanted).await.unwrap();
        assert_eq!(
            stored(&rewrites),
            [
                "*.lan 2001:db8::9",
                "nas.lan 192.168.1.9",
                "nas.lan 2001:db8::1",
                "nas.lan 2001:db8::5",
                "nas.lan elsewhere.lan",
                "other.lan 2001:db8::f"
            ]
        );
        assert_eq!(
            rewrites
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.2 == Some(false))
                .count(),
            1,
            "the one turned off is as it was"
        );

        // Once right, the same addresses are no write.
        *writes.lock().unwrap() = 0;
        adguard.set(&name, &wanted).await.unwrap();
        assert_eq!(*writes.lock().unwrap(), 0);

        adguard.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(
            stored(&rewrites),
            [
                "*.lan 2001:db8::9",
                "nas.lan 2001:db8::5",
                "nas.lan elsewhere.lan",
                "other.lan 2001:db8::f"
            ]
        );
        assert!(!adguard.writes_text());
    }

    #[tokio::test]
    async fn what_is_wrong_says_what_to_write() {
        let rewrites: Rewrites = Arc::default();
        let fake = serve(&rewrites);
        let name: Fqdn = "nas.lan".parse().unwrap();
        let error = provider(&fake.url(), None)
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "reading the rewrites of nas.lan: HTTP 401: AdGuard Home asks for a user: write username and password"
        );
        let error = provider(&fake.url(), Some("guess"))
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("refuses the user") && !error.contains("guess"),
            "{error}"
        );
        let error = provider(&format!("{}/elsewhere", fake.url()), Some("secret"))
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("not an answer of AdGuard Home's API"),
            "{error}"
        );
        // After several refusals it takes nothing from this address for a while, and says so
        // in text.
        let blocked = Fake::start(|_| Reply::text(429, "auth: blocked for 14m55s"));
        let error = provider(&blocked.url(), Some("secret"))
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "reading the rewrites of nas.lan: HTTP 429: auth: blocked for 14m55s"
        );
        assert!(error.retry_after.is_some());

        let settings = |url: &str, fingerprint: Option<&str>| -> Settings {
            serde_json::from_value(
                json!({"url": url, "zone": "lan", "tls_fingerprint": fingerprint}),
            )
            .unwrap()
        };
        let make = |settings| {
            AdGuardHome::new(settings, Http::new().unwrap())
                .err()
                .unwrap_or_default()
        };
        assert!(make(settings("192.168.1.2:3000", None)).starts_with("url: "));
        assert!(
            make(settings("http://192.168.1.2", Some(&"ab".repeat(32))))
                .starts_with("tls_fingerprint: it is of a certificate")
        );
        assert!(
            make(settings("https://192.168.1.2", Some("xx")))
                .starts_with("tls_fingerprint: \"xx\" is not")
        );
        assert_eq!(
            make(settings("https://192.168.1.2", Some(&"ab".repeat(32)))),
            ""
        );
    }
}
