//! A UniFi controller, over its Network application's API: the clients connected now, with their
//! addresses and names. It is a UniFi OS console, such as a Dream Machine, or the Network
//! application on your own server.

use reqwest::Method;
use routers::unifi::{Access, Client};
use serde::Deserialize;
use serde_json::Value;
use values::Secret;

use crate::{Error, Lease, Neighbor, Report, Source, address, mac};

/// How to reach a UniFi controller.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The controller's URL, such as `https://192.168.1.1` or `https://unifi.lan:8443`.
    pub url: String,
    /// An API key of a UniFi OS console, instead of `username` and `password`.
    #[serde(default)]
    pub api_key: Option<Secret>,
    /// A local user without two-factor login.
    #[serde(default)]
    pub username: Option<String>,
    /// The user's password.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The site, as the API names it. Default: `default`.
    #[serde(default)]
    pub site: Option<String>,
    /// The SHA-256 fingerprint of the controller's certificate; any other certificate is refused.
    /// Without it, the certificate must be one the system trusts.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

impl Settings {
    fn access(&self) -> Access {
        Access {
            url: self.url.clone(),
            api_key: self.api_key.clone(),
            username: self.username.clone(),
            password: self.password.clone(),
            site: self.site.clone(),
            tls_fingerprint: self.tls_fingerprint.clone(),
        }
    }

    /// What the types can't express: reported at its key.
    pub fn check(&self) -> Result<(), String> {
        self.access().check()
    }
}

/// The clients in the `clients/active` answer: each a MAC, with its current addresses and the names
/// it reported and was given.
pub fn clients(answer: &Value) -> Report {
    let mut report = Report::default();
    for client in answer.as_array().into_iter().flatten() {
        let Some(mac) = client["mac"].as_str().and_then(mac) else {
            continue;
        };
        let v6 = client["ipv6_address"].as_array().into_iter().flatten();
        for ip in std::iter::once(&client["ip"]).chain(v6) {
            if let Some(ip) = ip.as_str().and_then(address) {
                report.neighbors.push(Neighbor { mac, ip });
            }
        }
        // The client's host name, and the alias given it in UniFi, which is free text.
        let hostname = client["hostname"].as_str().map(str::to_string);
        let alias = client["name"].as_str().map(discovery::HostName::free_text);
        for name in [hostname, alias].into_iter().flatten() {
            if !name.trim().is_empty() {
                report.leases.push(Lease {
                    mac: Some(mac),
                    ip: None,
                    name: Some(name),
                });
            }
        }
    }
    report
}

/// A UniFi controller, read over its API.
pub struct Unifi {
    client: Client,
}

impl Unifi {
    pub fn new(settings: &Settings) -> Result<Self, String> {
        Ok(Self {
            client: Client::new(&settings.access())?,
        })
    }
}

#[async_trait::async_trait]
impl Source for Unifi {
    async fn read(&mut self) -> Result<Report, Error> {
        let body = self
            .client
            .call(
                Method::GET,
                "/clients/active?includeUnifiDevices=true",
                None,
            )
            .await
            .map_err(Error)?;
        let json: Value = serde_json::from_slice(&body).map_err(|error| {
            Error(format!(
                "{}'s answer is not a list of clients: {error}",
                self.client.base()
            ))
        })?;
        // An object is an error, or a console's or proxy's envelope, sent with 200: it is not a
        // router with no clients, which would look like one that works.
        if !json.is_array() {
            let said = routers::unifi::said(&body);
            let said = if said.is_empty() {
                String::new()
            } else {
                format!(": {said}")
            };
            return Err(Error(format!(
                "{}'s answer is not a list of clients{said}",
                self.client.base()
            )));
        }
        Ok(clients(&json))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn settings() -> Settings {
        Settings {
            url: "https://192.168.1.1".into(),
            api_key: Some(Secret::new("key")),
            username: None,
            password: None,
            site: None,
            tls_fingerprint: None,
        }
    }

    #[test]
    fn an_alias_keeps_what_follows_its_dots() {
        let answer = json!([
            {"mac": "00:11:22:33:44:09", "ip": "192.168.1.10", "hostname": "tv.lan", "name": "Mr. Smith's TV"},
        ]);
        let names: Vec<_> = clients(&answer)
            .leases
            .iter()
            .filter_map(|l| discovery::HostName::clean(l.name.as_deref()?))
            .map(|name| name.to_string())
            .collect();
        assert_eq!(names, ["tv", "mr-smiths-tv"]);
    }

    #[test]
    fn the_clients_connected_now_are_read() {
        let answer = json!([
            {"mac": "00:11:22:33:44:09", "ip": "192.168.1.10", "ipv6_address": ["2001:db8::10", "fe80::10"], "hostname": "Laptop", "name": "Living Room TV"},
            {"mac": "00:11:22:33:44:0a", "ip": "", "name": ""},
            {"mac": "33:33:00:00:00:01", "ip": "192.168.1.11"},
            {"ip": "192.168.1.12"},
        ]);
        let report = clients(&answer);
        let neighbors: Vec<String> = report
            .neighbors
            .iter()
            .map(|n| format!("{} {}", n.ip, n.mac))
            .collect();
        assert_eq!(
            neighbors,
            [
                "192.168.1.10 00:11:22:33:44:09",
                "2001:db8::10 00:11:22:33:44:09",
                "fe80::10 00:11:22:33:44:09"
            ]
        );
        let names: Vec<_> = report
            .leases
            .iter()
            .filter_map(|l| l.name.as_deref())
            .collect();
        assert_eq!(names, ["Laptop", "Living Room TV"]);
        assert_eq!(clients(&json!({"error": "x"})), Report::default());
    }

    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;

    /// A request: its method and path, its body, and the headers that identify the caller.
    #[derive(Clone, Debug)]
    struct Asked {
        line: String,
        body: String,
        cookie: String,
        csrf: String,
        key: String,
    }

    type Answers =
        Arc<dyn Fn(&Asked) -> (u16, Vec<(&'static str, &'static str)>, String) + Send + Sync>;

    /// A controller that answers each request as `answers` says, and records what it was asked.
    async fn controller(answers: Answers) -> (String, Arc<Mutex<Vec<Asked>>>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = format!("http://{}", listener.local_addr().unwrap());
        let asked: Arc<Mutex<Vec<Asked>>> = Arc::default();
        let log = Arc::clone(&asked);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (answers, log) = (Arc::clone(&answers), Arc::clone(&log));
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| {
                        let (answers, log) = (Arc::clone(&answers), Arc::clone(&log));
                        async move {
                            let header = |name: &str| {
                                request
                                    .headers()
                                    .get(name)
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or_default()
                                    .to_string()
                            };
                            let mut asked = Asked {
                                line: format!("{} {}", request.method(), request.uri()),
                                body: String::new(),
                                cookie: header("cookie"),
                                csrf: header("x-csrf-token"),
                                key: header("x-api-key"),
                            };
                            let body = request.into_body().collect().await.unwrap().to_bytes();
                            asked.body = String::from_utf8_lossy(&body).into_owned();
                            let (status, headers, body) = answers(&asked);
                            log.lock().unwrap().push(asked);
                            let mut response = Response::builder().status(status);
                            for (name, value) in headers {
                                response = response.header(name, value);
                            }
                            Ok::<_, Infallible>(
                                response.body(Full::new(Bytes::from(body))).unwrap(),
                            )
                        }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (at, asked)
    }

    const CLIENTS: &str =
        r#"[{"mac":"00:11:22:33:44:09","ip":"192.168.1.10","hostname":"laptop"}]"#;

    fn user(address: &str) -> Settings {
        Settings {
            url: address.into(),
            api_key: None,
            username: Some("admin".into()),
            password: Some(Secret::new("pass-word")),
            ..settings()
        }
    }

    #[tokio::test]
    async fn a_key_is_sent_to_the_console_with_each_request() {
        let (at, asked) = controller(Arc::new(|asked| match asked.key.as_str() {
            "key" => (200, vec![], CLIENTS.into()),
            _ => (401, vec![], r#"{"message":"Unauthorized"}"#.into()),
        }))
        .await;
        let mut unifi = Unifi::new(&Settings {
            url: at.clone(),
            site: Some("my site".into()),
            ..settings()
        })
        .unwrap();
        assert_eq!(unifi.read().await.unwrap().neighbors.len(), 1);
        assert_eq!(
            asked.lock().unwrap()[0].line,
            "GET /proxy/network/v2/api/site/my%20site/clients/active?includeUnifiDevices=true"
        );
        let mut wrong = Unifi::new(&Settings {
            url: at.clone(),
            api_key: Some(Secret::new("other")),
            ..settings()
        })
        .unwrap();
        assert_eq!(
            wrong.read().await.unwrap_err().to_string(),
            format!("{at}: it refused the key or the login. It said: Unauthorized")
        );
    }

    #[tokio::test]
    async fn a_user_logs_in_once_and_again_when_the_session_ran_out() {
        let logins = Arc::new(Mutex::new(0));
        let count = Arc::clone(&logins);
        let (at, asked) = controller(Arc::new(move |asked| {
            if asked.line == "POST /api/auth/login" {
                let mut logins = count.lock().unwrap();
                *logins += 1;
                let cookie = if *logins == 1 {
                    "TOKEN=first; Path=/; HttpOnly"
                } else {
                    "TOKEN=second; Path=/"
                };
                return (
                    200,
                    vec![("Set-Cookie", cookie), ("X-Csrf-Token", "csrf-1")],
                    "{}".into(),
                );
            }
            // The first session expired by the second reading.
            let reads = asked.line.starts_with("GET /proxy/network/");
            match (reads, asked.cookie.as_str(), *count.lock().unwrap()) {
                // The console renews the CSRF token in its answer.
                (true, "TOKEN=first", 1) | (true, "TOKEN=second", _) => (
                    200,
                    vec![("X-Updated-Csrf-Token", "csrf-2")],
                    CLIENTS.into(),
                ),
                _ => (401, vec![], "{}".into()),
            }
        }))
        .await;
        let mut unifi = Unifi::new(&user(&at)).unwrap();
        assert!(unifi.read().await.is_ok());
        assert!(unifi.read().await.is_ok(), "the session is kept");
        assert_eq!(*logins.lock().unwrap(), 1);
        {
            let asked = asked.lock().unwrap();
            assert_eq!(
                asked[0].body,
                r#"{"username":"admin","password":"pass-word"}"#
            );
            assert_eq!(
                (asked[1].cookie.as_str(), asked[1].csrf.as_str()),
                ("TOKEN=first", "csrf-1")
            );
            assert_eq!(asked[2].csrf, "csrf-2", "the renewed token is the one sent");
        }
        // The console forgets the session: the next reading logs in again, once.
        *logins.lock().unwrap() = 5;
        assert!(unifi.read().await.is_ok());
        assert_eq!(*logins.lock().unwrap(), 6);
    }

    #[tokio::test]
    async fn the_application_of_a_server_of_ones_own_is_told_by_its_answer() {
        let (at, asked) = controller(Arc::new(|asked| match asked.line.as_str() {
            "POST /api/auth/login" => (
                404,
                vec![],
                r#"{"meta":{"rc":"error","msg":"api.err.NoSiteContext"},"data":[]}"#.into(),
            ),
            "POST /api/login" if asked.body.contains("pass-word") => (
                200,
                vec![("Set-Cookie", "unifises=abc; Path=/; Secure")],
                r#"{"meta":{"rc":"ok"}}"#.into(),
            ),
            "POST /api/login" => (
                400,
                vec![],
                r#"{"meta":{"rc":"error","msg":"api.err.Invalid"}}"#.into(),
            ),
            "GET /v2/api/site/default/clients/active?includeUnifiDevices=true"
                if asked.cookie == "unifises=abc" =>
            {
                (200, vec![], CLIENTS.into())
            }
            _ => (404, vec![], "{}".into()),
        }))
        .await;
        let mut unifi = Unifi::new(&user(&at)).unwrap();
        assert_eq!(unifi.read().await.unwrap().leases.len(), 1);
        assert_eq!(asked.lock().unwrap().len(), 3);

        let wrong = Settings {
            password: Some(Secret::new("other")),
            ..user(&at)
        };
        let error = Unifi::new(&wrong)
            .unwrap()
            .read()
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "{at} refused the login for admin: a user with two-factor login can't be used. It said: api.err.Invalid"
            )
        );
    }

    #[tokio::test]
    async fn an_answer_that_is_no_list_is_an_error_and_not_a_router_with_no_clients() {
        let (at, _) = controller(Arc::new(|_| {
            (
                200,
                vec![],
                r#"{"meta":{"rc":"error","msg":"api.err.Invalid"}}"#.into(),
            )
        }))
        .await;
        let error = Unifi::new(&Settings {
            url: at.clone(),
            ..settings()
        })
        .unwrap()
        .read()
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(
            error,
            format!("{at}'s answer is not a list of clients: api.err.Invalid")
        );
    }

    #[tokio::test]
    async fn a_site_that_is_not_there_says_what_to_check() {
        let (at, _) = controller(Arc::new(|_| (404, vec![], "{}".into()))).await;
        let error = Unifi::new(&Settings {
            url: at.clone(),
            ..settings()
        })
        .unwrap()
        .read()
        .await
        .unwrap_err()
        .to_string();
        assert_eq!(
            error,
            format!(
                "{at}: it has no site \"default\", or not the page asked for: check site and url. API keys work only on a UniFi OS console"
            )
        );
    }
}
