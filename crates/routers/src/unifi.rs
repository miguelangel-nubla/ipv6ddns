//! A UniFi controller, through its Network application's API: a UniFi OS console, such as a Dream
//! Machine, or a self-hosted Network application. Logs in with an API key, or as a user whose
//! session is kept, because a console rate-limits logins.

use std::time::Duration;

use reqwest::header::{COOKIE, HeaderMap, SET_COOKIE};
use reqwest::{Client as Http, Method, StatusCode};
use serde_json::{Value, json};
use values::Secret;

use crate::tls;

/// The longest answer read; a site with thousands of clients is smaller.
const LONGEST: usize = 16 << 20;
/// Where the Network application's API is, under a console's URL.
const UNIFI_OS: &str = "/proxy/network";

/// How to reach a controller, and as whom.
#[derive(Clone, Debug)]
pub struct Access {
    /// The controller's URL, such as `https://192.168.1.1` or `https://unifi.lan:8443`.
    pub url: String,
    /// An API key of a UniFi OS console, instead of `username` and `password`.
    pub api_key: Option<Secret>,
    /// A local user without two-factor login.
    pub username: Option<String>,
    pub password: Option<Secret>,
    /// The site, as the API names it. Default: `default`.
    pub site: Option<String>,
    /// The SHA-256 fingerprint of the controller's certificate: only that certificate is accepted.
    pub tls_fingerprint: Option<String>,
}

impl Access {
    /// Rules the types can't express, reported at the offending key.
    pub fn check(&self) -> Result<(), String> {
        let url = reqwest::Url::parse(self.url.trim()).ok();
        if !url.is_some_and(|url| ["http", "https"].contains(&url.scheme()) && url.has_host()) {
            return Err(format!(
                "url: {:?} is not a controller's URL: write it like https://192.168.1.1",
                self.url
            ));
        }
        match (&self.api_key, &self.username, &self.password) {
            (Some(_), None, None) | (None, Some(_), Some(_)) => {}
            (Some(_), _, _) => {
                return Err("api_key: it is set together with username or password: write either the key, or a username and password".into());
            }
            (None, None, None) => {
                return Err("api_key: it is missing, and so are username and password: write either the key, or a username and password".into());
            }
            (None, Some(_), None) => return Err("password: it is missing".into()),
            (None, None, Some(_)) => return Err("username: it is missing".into()),
        }
        if let Some(fingerprint) = &self.tls_fingerprint {
            tls::fingerprint(fingerprint).map_err(|error| format!("tls_fingerprint: {error}"))?;
            if !self.url.trim().to_ascii_lowercase().starts_with("https:") {
                return Err("tls_fingerprint: it checks a certificate, but the URL isn't https: use https, or the key or password is sent unencrypted".into());
            }
        }
        Ok(())
    }
}

/// The controller's error from the answer's body, cut short since it's a server's text.
pub fn said(body: &[u8]) -> String {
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

/// A user's session: what the login returned, sent back with each request.
struct Session {
    cookies: String,
    csrf: Option<String>,
    /// Where the API is under the URL: `/proxy/network` on a console, and the root on a self-hosted
    /// application.
    prefix: &'static str,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

/// A connected controller.
pub struct Client {
    access: Access,
    base: String,
    http: Http,
    session: Option<Session>,
}

impl Client {
    pub fn new(access: &Access) -> Result<Self, String> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut builder = Http::builder()
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("ipv6ddns/", env!("CARGO_PKG_VERSION")));
        // Without a fingerprint, use the system's trusted certificates, read as every HTTP client
        // reads them. A system without any is logged, and only the requests fail.
        builder = match &access.tls_fingerprint {
            Some(fingerprint) => {
                let config = tls::client(Some(tls::fingerprint(fingerprint)?))?;
                builder.tls_backend_preconfigured((*config).clone())
            }
            None => builder.tls_backend_preconfigured(tls::for_http()),
        };
        let http = builder
            .build()
            .map_err(|error| format!("the HTTP client can't be created: {error}"))?;
        Ok(Self {
            access: access.clone(),
            base: access.url.trim().trim_end_matches('/').to_string(),
            http,
            session: None,
        })
    }

    /// The controller's URL, as errors name it.
    pub fn base(&self) -> &str {
        &self.base
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Answer, String> {
        let mut request = self.http.request(method, format!("{}{path}", self.base));
        if let Some(key) = &self.access.api_key {
            request = request.header("X-API-KEY", key.expose());
        }
        if let Some(session) = &self.session {
            request = request.header(COOKIE, &session.cookies);
            if let Some(csrf) = &session.csrf {
                request = request.header("X-Csrf-Token", csrf);
            }
        }
        if let Some(body) = body {
            request = request.json(body);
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

    /// Logs the user in: at a UniFi OS console first, then at a self-hosted Network application if
    /// the answer comes from one.
    async fn login(&mut self) -> Result<(), String> {
        let (Some(username), Some(password)) = (&self.access.username, &self.access.password)
        else {
            return Ok(());
        };
        let credentials = json!({"username": username, "password": password.expose()});
        self.session = None;
        let mut prefix = UNIFI_OS;
        let mut answer = self
            .send(Method::POST, "/api/auth/login", Some(&credentials))
            .await?;
        let own_server = serde_json::from_slice::<Value>(&answer.body)
            .is_ok_and(|json| json["meta"].is_object());
        if answer.status != StatusCode::OK && own_server {
            prefix = "";
            answer = self
                .send(Method::POST, "/api/login", Some(&credentials))
                .await?;
        }
        if answer.status != StatusCode::OK {
            let refused = [400, 401, 403].contains(&answer.status.as_u16());
            return Err(if refused {
                format!(
                    "{} refused the login for {username}: a user with two-factor login can't be used. It said: {}",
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

    /// Calls the site's API, where `path` follows the site in the URL, such as `/clients/active`.
    /// Returns the body of a successful answer, and the reason for any other. An expired session is
    /// refused, and the user logs in again once.
    pub async fn call(
        &mut self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Vec<u8>, String> {
        let site = self.access.site.as_deref().unwrap_or("default");
        // The site is one percent-encoded segment, so a `/` or `?` in it stays in it.
        let site: String = reqwest::Url::parse("http://x/")
            .ok()
            .and_then(|mut url| {
                url.path_segments_mut().ok()?.push(site);
                Some(url.path().trim_start_matches('/').to_string())
            })
            .unwrap_or_default();
        for attempt in 0..2 {
            if self.access.api_key.is_none() && self.session.is_none() {
                self.login().await?;
            }
            let prefix = self
                .session
                .as_ref()
                .map_or(UNIFI_OS, |session| session.prefix);
            let full = format!("{prefix}/v2/api/site/{site}{path}");
            let answer = self.send(method.clone(), &full, body).await?;
            if let (Some(session), Some(token)) = (&mut self.session, csrf(&answer.headers)) {
                session.csrf = Some(token);
            }
            let why = match answer.status.as_u16() {
                200 | 201 | 204 => return Ok(answer.body),
                401 if self.access.api_key.is_none() && attempt == 0 => {
                    self.session = None;
                    continue;
                }
                401 => "it refused the key or the login".to_string(),
                404 => format!(
                    "it has no site {site:?}, or not the page asked for: check site and url. API keys work only on a UniFi OS console"
                ),
                429 => "too many requests: it is tried again later".to_string(),
                status => format!("HTTP {status}"),
            };
            let detail = said(&answer.body);
            let detail = if detail.is_empty() {
                String::new()
            } else {
                format!(". It said: {detail}")
            };
            return Err(format!("{}: {why}{detail}", self.base));
        }
        Err(format!("{} refused the session it just granted", self.base))
    }
}

fn csrf(headers: &HeaderMap) -> Option<String> {
    ["X-Updated-Csrf-Token", "X-Csrf-Token"]
        .into_iter()
        .find_map(|name| headers.get(name)?.to_str().ok().map(str::to_string))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn access() -> Access {
        Access {
            url: "https://192.168.1.1".into(),
            api_key: Some(Secret::new("key")),
            username: None,
            password: None,
            site: None,
            tls_fingerprint: None,
        }
    }

    #[test]
    fn a_key_or_a_user_and_never_both() {
        assert!(access().check().is_ok());
        let user = Access {
            api_key: None,
            username: Some("admin".into()),
            password: Some(Secret::new("x")),
            ..access()
        };
        assert!(user.check().is_ok());
        for (wrong, key) in [
            (
                Access {
                    username: Some("admin".into()),
                    ..access()
                },
                "api_key: ",
            ),
            (
                Access {
                    api_key: None,
                    ..access()
                },
                "api_key: ",
            ),
            (
                Access {
                    password: None,
                    ..user.clone()
                },
                "password: ",
            ),
            (
                Access {
                    username: None,
                    ..user.clone()
                },
                "username: ",
            ),
            (
                Access {
                    url: "192.168.1.1".into(),
                    ..access()
                },
                "url: ",
            ),
            (
                Access {
                    tls_fingerprint: Some("xx".into()),
                    ..access()
                },
                "tls_fingerprint: ",
            ),
            (
                Access {
                    url: "http://192.168.1.1".into(),
                    tls_fingerprint: Some("ab".repeat(32)),
                    ..access()
                },
                "tls_fingerprint: it checks a certificate, but the URL isn't https",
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
}
