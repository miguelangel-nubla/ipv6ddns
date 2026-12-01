//! A UniFi controller, by the API of its Network application: the clients that are connected
//! now, with their addresses and their names. It is a UniFi OS console, as a Dream Machine,
//! or the Network application on a server of one's own.

use std::time::Duration;

use reqwest::header::{COOKIE, HeaderMap, SET_COOKIE};
use reqwest::{Client, Method, StatusCode};
use routers::tls;
use serde::Deserialize;
use serde_json::{Value, json};
use values::Secret;

use crate::{Error, Lease, Neighbor, Report, Source, address, mac};

/// The longest answer read: a site of thousands of clients is less.
const LONGEST: usize = 16 << 20;

/// How a UniFi controller is reached.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The controller's URL, as `https://192.168.1.1` or `https://unifi.lan:8443`.
    pub address: String,
    /// An API key of a UniFi OS console: in place of `username` and `password`.
    #[serde(default)]
    pub api_key: Option<Secret>,
    /// A local user, without two-factor login.
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<Secret>,
    /// The site, as the API names it: `default`, without it.
    #[serde(default)]
    pub site: Option<String>,
    /// The SHA-256 fingerprint of the controller's certificate: no other is spoken with.
    /// Without it the certificate must be one the system trusts.
    #[serde(default)]
    pub tls_fingerprint: Option<String>,
}

impl Settings {
    /// What the types can't say: said at its key.
    pub fn check(&self) -> Result<(), String> {
        let url = reqwest::Url::parse(self.address.trim()).ok();
        if !url.is_some_and(|url| ["http", "https"].contains(&url.scheme()) && url.has_host()) {
            return Err(format!(
                "address: {:?} is not the URL of a controller: write it as https://192.168.1.1",
                self.address
            ));
        }
        match (&self.api_key, &self.username, &self.password) {
            (Some(_), None, None) | (None, Some(_), Some(_)) => {}
            (Some(_), _, _) => {
                return Err("api_key: it is there with username or password: write the key alone, or the two of a user".into());
            }
            (None, None, None) => {
                return Err("api_key: it is missing, and so are username and password: write the key, or the two of a user".into());
            }
            (None, Some(_), None) => return Err("password: it is missing".into()),
            (None, None, Some(_)) => return Err("username: it is missing".into()),
        }
        if let Some(fingerprint) = &self.tls_fingerprint {
            tls::fingerprint(fingerprint).map_err(|error| format!("tls_fingerprint: {error}"))?;
        }
        Ok(())
    }
}

/// The clients of the answer of `clients/active`: each a MAC, with the addresses it has now
/// and the names it told and was given.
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
        for name in [&client["hostname"], &client["name"]] {
            if let Some(name) = name.as_str().filter(|name| !name.trim().is_empty()) {
                report.leases.push(Lease {
                    mac: Some(mac),
                    ip: None,
                    name: Some(name.to_string()),
                });
            }
        }
    }
    report
}

/// What a controller says is wrong, of the answer's body: cut short, as it is a server's text.
fn said(body: &[u8]) -> String {
    let json: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let text = [
        &json["message"],
        &json["error"]["message"],
        &json["meta"]["msg"],
    ]
    .into_iter()
    .find_map(Value::as_str)
    .unwrap_or_default();
    text.chars().take(200).collect()
}

/// A session of a user: what the login gave, sent back with each request.
#[derive(Default)]
struct Session {
    cookies: String,
    csrf: Option<String>,
    /// Where the Network application's API is under the controller's URL: under
    /// `/proxy/network` on a UniFi OS console, and at the root on a server of one's own.
    prefix: &'static str,
}

/// A UniFi controller, read by its API.
pub struct Unifi {
    settings: Settings,
    base: String,
    client: Client,
    /// Kept from one reading to the next: a console lets a user log in only so often.
    session: Option<Session>,
}

const UNIFI_OS: &str = "/proxy/network";

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Unifi {
    pub fn new(settings: &Settings) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("ipv6ddns/", env!("CARGO_PKG_VERSION")));
        if let Some(fingerprint) = &settings.tls_fingerprint {
            let config = tls::client(Some(tls::fingerprint(fingerprint)?))?;
            builder = builder.tls_backend_preconfigured((*config).clone());
        }
        let client = builder
            .build()
            .map_err(|error| format!("the HTTP client can't be made: {error}"))?;
        Ok(Self {
            settings: settings.clone(),
            base: settings.address.trim().trim_end_matches('/').to_string(),
            client,
            session: None,
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Answer, String> {
        let mut request = self.client.request(method, format!("{}{path}", self.base));
        if let Some(key) = &self.settings.api_key {
            request = request.header("X-API-KEY", key.expose());
        }
        if let Some(session) = &self.session {
            request = request.header(COOKIE, &session.cookies);
            if let Some(csrf) = &session.csrf {
                request = request.header("X-Csrf-Token", csrf);
            }
        }
        if let Some(body) = body {
            request = request.json(&body);
        }
        let failed = |error: reqwest::Error| {
            let error = error.without_url();
            let mut why = error.to_string();
            let mut source = std::error::Error::source(&error);
            while let Some(inner) = source {
                why = inner.to_string();
                source = inner.source();
            }
            format!("{} can't be asked: {why}", self.base)
        };
        let mut response = request.send().await.map_err(failed)?;
        let (status, headers) = (response.status(), response.headers().clone());
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if body.len() + chunk.len() > LONGEST {
                return Err(format!(
                    "{} answered more than {} MiB",
                    self.base,
                    LONGEST >> 20
                ));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Answer {
            status,
            headers,
            body,
        })
    }

    /// Logs the user in: at a UniFi OS console first, and at a Network application of a
    /// server of one's own when the answer is that application's.
    async fn login(&mut self) -> Result<(), String> {
        let (Some(username), Some(password)) = (&self.settings.username, &self.settings.password)
        else {
            return Ok(());
        };
        let credentials = json!({"username": username, "password": password.expose()});
        self.session = None;
        let mut prefix = UNIFI_OS;
        let mut answer = self
            .send(Method::POST, "/api/auth/login", Some(credentials.clone()))
            .await?;
        let own_server = serde_json::from_slice::<Value>(&answer.body)
            .is_ok_and(|json| json["meta"].is_object());
        if answer.status != StatusCode::OK && own_server {
            prefix = "";
            answer = self
                .send(Method::POST, "/api/login", Some(credentials))
                .await?;
        }
        if answer.status != StatusCode::OK {
            let refused = [400, 401, 403].contains(&answer.status.as_u16());
            return Err(if refused {
                format!(
                    "{} refused the login of {username}: a user with two-factor login can't be used. It said: {}",
                    self.base,
                    said(&answer.body)
                )
            } else {
                format!(
                    "{} answered the login with HTTP {}: {}",
                    self.base,
                    answer.status.as_u16(),
                    said(&answer.body)
                )
            });
        }
        let cookies: Vec<&str> = answer
            .headers
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok()?.split(';').next())
            .collect();
        self.session = Some(Session {
            cookies: cookies.join("; "),
            csrf: csrf(&answer.headers),
            prefix,
        });
        Ok(())
    }
}

fn csrf(headers: &HeaderMap) -> Option<String> {
    ["X-Updated-Csrf-Token", "X-Csrf-Token"]
        .into_iter()
        .find_map(|name| headers.get(name)?.to_str().ok().map(str::to_string))
}

#[async_trait::async_trait]
impl Source for Unifi {
    async fn read(&mut self) -> Result<Report, Error> {
        let site = self.settings.site.as_deref().unwrap_or("default");
        let site: String = reqwest::Url::parse("http://x/")
            .ok()
            .and_then(|mut url| {
                url.path_segments_mut().ok()?.push(site);
                Some(url.path().trim_start_matches('/').to_string())
            })
            .unwrap_or_default();
        // A session that ran out is refused: the user logs in again, once.
        for attempt in 0..2 {
            if self.settings.api_key.is_none() && self.session.is_none() {
                self.login().await.map_err(Error)?;
            }
            let prefix = self
                .session
                .as_ref()
                .map_or(UNIFI_OS, |session| session.prefix);
            let path =
                format!("{prefix}/v2/api/site/{site}/clients/active?includeUnifiDevices=true");
            let answer = self.send(Method::GET, &path, None).await.map_err(Error)?;
            if let (Some(session), Some(token)) = (&mut self.session, csrf(&answer.headers)) {
                session.csrf = Some(token);
            }
            let why = match answer.status.as_u16() {
                200 => {
                    let json: Value = serde_json::from_slice(&answer.body).map_err(|error| {
                        Error(format!(
                            "{} answered what is not the list of its clients: {error}",
                            self.base
                        ))
                    })?;
                    return Ok(clients(&json));
                }
                401 if self.settings.api_key.is_none() && attempt == 0 => {
                    self.session = None;
                    continue;
                }
                401 => "it refused the key or the login".to_string(),
                404 => format!(
                    "it has no site {site:?} there: check site and address. An API key is of a UniFi OS console alone"
                ),
                429 => "it is asked too often: it is tried again later".to_string(),
                status => format!("HTTP {status}"),
            };
            let detail = said(&answer.body);
            let detail = if detail.is_empty() {
                String::new()
            } else {
                format!(". It said: {detail}")
            };
            return Err(Error(format!("{}: {why}{detail}", self.base)));
        }
        Err(Error(format!(
            "{} refused the login it just gave",
            self.base
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings() -> Settings {
        Settings {
            address: "https://192.168.1.1".into(),
            api_key: Some(Secret::new("key")),
            username: None,
            password: None,
            site: None,
            tls_fingerprint: None,
        }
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

    #[test]
    fn a_key_or_a_user_and_never_both() {
        assert!(settings().check().is_ok());
        let user = Settings {
            api_key: None,
            username: Some("admin".into()),
            password: Some(Secret::new("x")),
            ..settings()
        };
        assert!(user.check().is_ok());
        for (wrong, key) in [
            (
                Settings {
                    username: Some("admin".into()),
                    ..settings()
                },
                "api_key: ",
            ),
            (
                Settings {
                    api_key: None,
                    ..settings()
                },
                "api_key: ",
            ),
            (
                Settings {
                    password: None,
                    ..user.clone()
                },
                "password: ",
            ),
            (
                Settings {
                    username: None,
                    ..user.clone()
                },
                "username: ",
            ),
            (
                Settings {
                    address: "192.168.1.1".into(),
                    ..settings()
                },
                "address: ",
            ),
            (
                Settings {
                    tls_fingerprint: Some("xx".into()),
                    ..settings()
                },
                "tls_fingerprint: ",
            ),
        ] {
            let error = wrong.check().unwrap_err();
            assert!(error.starts_with(key), "{error}");
        }
    }

    #[test]
    fn what_a_controller_says_is_cut_short() {
        assert_eq!(said(br#"{"message":"no"}"#), "no");
        assert_eq!(said(br#"{"error":{"message":"denied"}}"#), "denied");
        assert_eq!(
            said(br#"{"meta":{"msg":"api.err.Invalid"}}"#),
            "api.err.Invalid"
        );
        assert_eq!(said(b"<html>"), "");
        let long = format!(r#"{{"message":"{}"}}"#, "x".repeat(500));
        assert_eq!(said(long.as_bytes()).len(), 200);
    }

    use std::convert::Infallible;
    use std::sync::{Arc, Mutex};

    use http_body_util::{BodyExt, Full};
    use hyper::body::{Bytes, Incoming};
    use hyper::service::service_fn;
    use hyper::{Request, Response};
    use hyper_util::rt::TokioIo;

    /// What a request is: its method and path, its body, and the headers that say who asks.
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

    /// A controller that answers each request as `answers` says, and keeps what it was asked.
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
            address: address.into(),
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
            address: at.clone(),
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
            address: at.clone(),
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
            // The first session is one that ran out by the second reading.
            let reads = asked.line.starts_with("GET /proxy/network/");
            match (reads, asked.cookie.as_str(), *count.lock().unwrap()) {
                (true, "TOKEN=first", 1) | (true, "TOKEN=second", _) => {
                    (200, vec![], CLIENTS.into())
                }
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
                "{at} refused the login of admin: a user with two-factor login can't be used. It said: api.err.Invalid"
            )
        );
    }

    #[tokio::test]
    async fn a_site_that_is_not_there_says_what_to_check() {
        let (at, _) = controller(Arc::new(|_| (404, vec![], "{}".into()))).await;
        let error = Unifi::new(&Settings {
            address: at.clone(),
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
                "{at}: it has no site \"default\" there: check site and address. An API key is of a UniFi OS console alone"
            )
        );
    }
}
