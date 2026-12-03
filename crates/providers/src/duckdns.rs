//! Duck DNS, by its update URL: one IPv4 address and one IPv6 address for each name, with no
//! zone of one's own and no TTL.

use std::net::IpAddr;

use async_trait::async_trait;
use serde::Deserialize;
use values::{Fqdn, Secret};

use crate::http::{Http, send};
use crate::{Error, Provider, Values, parse_address};

const API: &str = "https://www.duckdns.org/update";
const ZONE: &str = "duckdns.org";

/// Duck DNS, by its update URL: one IPv4 address and one IPv6 address for each name, with no zone
/// of one's own and no TTL. It has no way to read a name's records: the addresses are checked
/// against the answer of the update, and the TXT record is not read back.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The token of the account, as its page shows it.
    pub token: Secret,
    /// Where the API is: another than Duck DNS's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct DuckDns {
    settings: Settings,
    zone: Fqdn,
    http: Http,
}

/// What Duck DNS has of a name after an update, as its answer tells.
#[derive(Debug, PartialEq, Eq)]
struct Has {
    v4: Option<IpAddr>,
    v6: Option<IpAddr>,
}

impl DuckDns {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let zone = ZONE
            .parse()
            .map_err(|_| "the zone of Duck DNS is no name".to_string())?;
        Ok(Self {
            settings,
            zone,
            http,
        })
    }

    /// The subdomain of the account that a name is, or is under: Duck DNS has one level of
    /// names, and answers the same for every name under one of them.
    fn subdomain(&self, name: &Fqdn) -> Result<String, Error> {
        name.relative_to(&self.zone)
            .and_then(|relative| relative.rsplit('.').next())
            .filter(|label| !label.is_empty())
            .map(str::to_string)
            .ok_or_else(|| {
                Error::new(format!(
                    "{name} is not a name of Duck DNS: write one as nas.duckdns.org"
                ))
            })
    }

    /// Asks for an update, and returns what Duck DNS has after it. The token is in the URL,
    /// which no error has.
    async fn update(&self, subdomain: &str, more: &[(&str, String)]) -> Result<Has, Error> {
        let api = self.settings.api.as_deref().unwrap_or(API);
        let query = [
            ("domains", subdomain.to_string()),
            ("token", self.settings.token.expose().to_string()),
            ("verbose", "true".to_string()),
        ];
        let answer = send(self.http.client().get(api).query(&query).query(more)).await?;
        let text = String::from_utf8_lossy(&answer.body).into_owned();
        let mut lines = text.lines().map(str::trim);
        if !answer.status.is_success() || lines.next() != Some("OK") {
            let said = text.replace(self.settings.token.expose(), "<token>");
            return Err(answer.refused(&format!("Duck DNS refused the update: check the token, and that {subdomain} is a subdomain of its account. It said: {said}")));
        }
        let mut address = || lines.next().and_then(parse_address);
        Ok(Has {
            v4: address(),
            v6: address(),
        })
    }
}

#[async_trait]
impl Provider for DuckDns {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.zone.clone())
    }

    /// Duck DNS has no way to read a name's records but the answer of an update: the addresses
    /// are checked against that answer, and a TXT record is not read back.
    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let subdomain = self.subdomain(name)?;
        let writing = |e: Error| e.while_doing(format_args!("writing the records of {name}"));
        let addresses = match values {
            Values::Text(texts) => {
                let more = match texts.iter().collect::<Vec<_>>().as_slice() {
                    [] => vec![
                        ("txt", "removed".to_string()),
                        ("clear", "true".to_string()),
                    ],
                    [text] => vec![("txt", (*text).clone())],
                    _ => {
                        return Err(Error::new(format!(
                            "{name} is to have {} TXT records, and Duck DNS keeps one: only one challenge at a time can be answered there",
                            texts.len()
                        )));
                    }
                };
                self.update(&subdomain, &more).await.map_err(writing)?;
                return Ok(());
            }
            Values::Addresses(addresses) => addresses,
        };
        // The first of each family: Duck DNS keeps no more.
        let v4 = addresses.iter().find(|ip| ip.is_ipv4()).copied();
        let v6 = addresses.iter().find(|ip| ip.is_ipv6()).copied();
        // Without `txt`, Duck DNS takes a clear for an update of the addresses, and clears them
        // alone: a challenge's TXT stays.
        let clear = [("clear", "true".to_string())];
        if v4.is_none() && v6.is_none() {
            self.update(&subdomain, &clear).await.map_err(writing)?;
            return Ok(());
        }
        let wanted: Vec<(&str, String)> = [("ip", v4), ("ipv6", v6)]
            .into_iter()
            .filter_map(|(key, ip)| Some((key, ip?.to_string())))
            .collect();
        let has = self.update(&subdomain, &wanted).await.map_err(writing)?;
        // A family left out keeps what it had, and without any IPv4 address Duck DNS takes
        // the one the request came from: both are cleared, and what is wanted set again.
        if has.v4 != v4 || has.v6 != v6 {
            self.update(&subdomain, &clear).await.map_err(writing)?;
            let has = self.update(&subdomain, &wanted).await.map_err(writing)?;
            if (v4.is_some() && has.v4 != v4) || (v6.is_some() && has.v6 != v6) {
                return Err(Error::new(format!(
                    "{name} is not what Duck DNS was told: it has {has:?}"
                )));
            }
        }
        Ok(())
    }

    fn writes_text(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    const TOKEN: &str = "a7c4d0ad-114e-40ef-ba1d-d217904a50f2";

    #[derive(Default)]
    struct Server {
        v4: String,
        v6: String,
        txt: String,
        calls: Vec<String>,
    }

    fn serve(server: &Arc<Mutex<Server>>) -> Fake {
        let server = Arc::clone(server);
        Fake::start(move |request: Request| {
            let get = |key: &str| request.query.get(key).cloned().unwrap_or_default();
            if get("token") != TOKEN || get("domains") != "nas" {
                return Reply::text(200, "KO");
            }
            let mut server = server.lock().unwrap();
            let mut call: Vec<String> = ["ip", "ipv6", "txt", "clear"]
                .iter()
                .filter(|key| request.query.contains_key(**key))
                .map(|key| format!("{key}={}", get(key)))
                .collect();
            if call.is_empty() {
                call.push("nothing".into());
            }
            server.calls.push(call.join(" "));
            if get("clear") == "true" {
                server.v4.clear();
                server.v6.clear();
                server.txt.clear();
            } else if request.query.contains_key("txt") {
                server.txt = get("txt");
            } else {
                // As Duck DNS: an address not given stays, and with none the IPv4 one is
                // that of whoever asks.
                if !get("ip").is_empty() {
                    server.v4 = get("ip");
                } else if get("ipv6").is_empty() || server.v4.is_empty() {
                    server.v4 = "198.51.100.77".into();
                }
                if !get("ipv6").is_empty() {
                    server.v6 = get("ipv6");
                }
            }
            Reply::text(200, &format!("OK\n{}\n{}\nUPDATED", server.v4, server.v6))
        })
    }

    fn provider(fake: &Fake, token: &str) -> DuckDns {
        let mut settings: Settings = serde_json::from_value(json!({"token": token})).unwrap();
        settings.api = Some(fake.url());
        DuckDns::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn a_name_has_one_address_of_each_family_and_no_other() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let duck = provider(&fake, TOKEN);
        let name: Fqdn = "nas.duckdns.org".parse().unwrap();
        assert_eq!(duck.zone().await.unwrap().as_str(), "duckdns.org");
        duck.set(
            &name,
            &addresses(&["2001:db8::1", "2001:db8::2", "203.0.113.5"]),
        )
        .await
        .unwrap();
        let (v4, v6) = {
            let server = server.lock().unwrap();
            (server.v4.clone(), server.v6.clone())
        };
        assert_eq!(
            (v4.as_str(), v6.as_str()),
            ("203.0.113.5", "2001:db8::1"),
            "the first of each"
        );

        // The IPv4 address goes: what Duck DNS kept of it is cleared.
        server.lock().unwrap().calls.clear();
        duck.set(&name, &addresses(&["2001:db8::1"])).await.unwrap();
        assert_eq!(
            server.lock().unwrap().calls,
            ["ipv6=2001:db8::1", "clear=true", "ipv6=2001:db8::1"]
        );
        // What the fake puts in place of no IPv4 address is Duck DNS's doing, which the
        // provider can't undo: it is not an error.
        duck.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(server.lock().unwrap().v6, "");
    }

    #[tokio::test]
    async fn an_ipv4_address_alone_clears_the_ipv6_one_and_once_right_is_one_request() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let duck = provider(&fake, TOKEN);
        let name: Fqdn = "nas.duckdns.org".parse().unwrap();
        duck.set(&name, &addresses(&["2001:db8::1", "203.0.113.5"]))
            .await
            .unwrap();
        duck.set(&name, &addresses(&["203.0.113.5"])).await.unwrap();
        {
            let server = server.lock().unwrap();
            assert_eq!(
                (server.v4.as_str(), server.v6.as_str()),
                ("203.0.113.5", "")
            );
        }
        server.lock().unwrap().calls.clear();
        duck.set(&name, &addresses(&["203.0.113.5"])).await.unwrap();
        assert_eq!(
            server.lock().unwrap().calls.len(),
            1,
            "once right, one request"
        );
        duck.set(&name, &addresses(&["2001:db8::2"])).await.unwrap();
        // An empty address is the requester's to Duck DNS: none is sent.
        for call in &server.lock().unwrap().calls {
            assert!(
                !call.split(' ').any(|part| part == "ip=" || part == "ipv6="),
                "{call}"
            );
        }
    }

    #[tokio::test]
    async fn a_challenge_is_answered_one_at_a_time_under_the_subdomain() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let duck = provider(&fake, TOKEN);
        let challenge: Fqdn = "_acme-challenge.nas.duckdns.org".parse().unwrap();
        duck.set(&challenge, &Values::Text(["token-1".to_string()].into()))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().txt, "token-1");
        duck.set(&challenge, &Values::Text(Default::default()))
            .await
            .unwrap();
        assert_eq!(
            server.lock().unwrap().calls.last().map(String::as_str),
            Some("txt=removed clear=true")
        );
        let two = Values::Text(["a".to_string(), "b".to_string()].into());
        assert!(
            duck.set(&challenge, &two)
                .await
                .unwrap_err()
                .to_string()
                .contains("Duck DNS keeps one")
        );
    }

    #[tokio::test]
    async fn what_it_refuses_never_has_the_token() {
        let server = Arc::new(Mutex::new(Server::default()));
        let fake = serve(&server);
        let name: Fqdn = "nas.duckdns.org".parse().unwrap();
        let error = provider(&fake, "another-token")
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.starts_with(
                "writing the records of nas.duckdns.org: HTTP 200: Duck DNS refused the update"
            ),
            "{error}"
        );
        assert!(!error.contains("another-token"), "{error}");
        let elsewhere: Fqdn = "nas.example.com".parse().unwrap();
        assert!(
            provider(&fake, TOKEN)
                .set(&elsewhere, &addresses(&[]))
                .await
                .unwrap_err()
                .to_string()
                .starts_with("nas.example.com is not a name of Duck DNS")
        );

        // Unreachable: the error has neither the token nor the URL, which has it.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let at = closed.local_addr().unwrap().to_string();
        drop(closed);
        let mut settings: Settings = serde_json::from_value(json!({"token": TOKEN})).unwrap();
        settings.api = Some(format!("http://{at}"));
        let error = DuckDns::new(settings, Http::new().unwrap())
            .unwrap()
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("can't be reached"), "{error}");
        assert!(
            !error.contains(TOKEN) && !error.contains(&at) && !error.contains("token="),
            "{error}"
        );
    }
}
