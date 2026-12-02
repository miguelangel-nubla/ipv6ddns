//! How the providers speak HTTP: one client, with what every request of theirs has.

use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;

use crate::Error;

/// How long a request waits for its answer.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The longest answer read: what a provider says of one name is far less.
const LONGEST: usize = 1 << 20;

/// The HTTP client of the providers.
///
/// - Every request has a timeout.
/// - It follows no redirect: an API that sends one is not the API the settings name.
/// - It uses no proxy of the environment: a provider is often a router of the LAN, which a
///   proxy for the web can't reach.
/// - Its errors never have the URL: a provider's token is often in it.
#[derive(Clone)]
pub struct Http(Client);

impl Http {
    pub fn new() -> Result<Self, String> {
        // TLS is rustls with ring, said once for the process: whoever said it first, it is said.
        let _ = rustls::crypto::ring::default_provider().install_default();
        Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("ipv6ddns/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured(routers::tls::for_http())
            .build()
            .map(Self)
            .map_err(|error| format!("the HTTP client can't be made: {error}"))
    }

    /// The client for a server of one's own, at `url`: this one, or one that takes only the
    /// certificate of that fingerprint. What is wrong is said at the setting's key.
    pub(crate) fn of_a_server(&self, url: &str, fingerprint: Option<&str>) -> Result<Self, String> {
        let parsed = reqwest::Url::parse(url.trim()).ok();
        let Some(parsed) =
            parsed.filter(|u| ["http", "https"].contains(&u.scheme()) && u.has_host())
        else {
            return Err(format!(
                "url: {url:?} is not the URL of a server: write it as http://192.168.1.2:3000 or https://dns.lan"
            ));
        };
        let Some(fingerprint) = fingerprint else {
            return Ok(self.clone());
        };
        let pinned = routers::tls::fingerprint(fingerprint)
            .map_err(|error| format!("tls_fingerprint: {error}"))?;
        if parsed.scheme() != "https" {
            return Err("tls_fingerprint: it is of a certificate, and the URL is not https: write the URL with https, or the password is sent as it is".to_string());
        }
        let config = routers::tls::client(Some(pinned))?;
        Client::builder()
            .timeout(TIMEOUT)
            .connect_timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(concat!("ipv6ddns/", env!("CARGO_PKG_VERSION")))
            .tls_backend_preconfigured((*config).clone())
            .build()
            .map(Self)
            .map_err(|error| format!("the HTTP client can't be made: {error}"))
    }

    pub(crate) fn client(&self) -> &Client {
        &self.0
    }
}

/// An answer: its status, what the server asked to wait, and its body.
pub(crate) struct Answer {
    pub status: StatusCode,
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The body as JSON of that shape, or why it isn't: said with the status, as an error page
    /// in place of the API's answer is told by it.
    pub fn json<T: DeserializeOwned>(&self, api: &str) -> Result<T, Error> {
        serde_json::from_slice(&self.body).map_err(|error| {
            Error::new(format!(
                "HTTP {}: not an answer of {api}: {error}",
                self.status
            ))
        })
    }
}

impl Answer {
    /// The error of an answer that refuses: its status, and what the server said of it, cut
    /// short. One that asks to slow down says how long to leave it alone, or a second.
    pub fn refused(&self, said: &str) -> Error {
        let said: String = said.trim().chars().take(300).collect();
        let message = if said.is_empty() {
            format!("HTTP {}", self.status.as_u16())
        } else {
            format!("HTTP {}: {said}", self.status.as_u16())
        };
        let slow = self.status == StatusCode::TOO_MANY_REQUESTS;
        Error {
            retry_after: self.retry_after.or(slow.then_some(Duration::from_secs(1))),
            ..Error::new(message)
        }
    }

    /// The text of a field of the body, when it is JSON with that field.
    pub fn field(&self, path: &[&str]) -> String {
        let mut value: serde_json::Value = serde_json::from_slice(&self.body).unwrap_or_default();
        for key in path {
            value = value.get(key).cloned().unwrap_or_default();
        }
        value.as_str().unwrap_or_default().to_string()
    }
}

/// Sends the request and reads its answer, whatever its status.
pub(crate) async fn send(request: RequestBuilder) -> Result<Answer, Error> {
    let response = request.send().await.map_err(describe)?;
    let status = response.status();
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|seconds| seconds.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let body = read(response)
        .await
        .map_err(|error| error.while_doing(format_args!("HTTP {status}: reading the answer")))?;
    Ok(Answer {
        status,
        retry_after,
        body,
    })
}

async fn read(mut response: Response) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        if body.len() + chunk.len() > LONGEST {
            return Err(Error::new(format!(
                "the answer is longer than {} KiB",
                LONGEST / 1024
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A request's failure in plain words, without its URL.
fn describe(error: reqwest::Error) -> Error {
    let error = error.without_url();
    let what = if error.is_timeout() {
        "no answer in time".to_string()
    } else if error.is_connect() {
        format!("the server can't be reached: {}", root(&error))
    } else {
        root(&error)
    };
    Error::new(what)
}

/// The first cause of an error, which says what went wrong: the ones above it say where.
fn root(error: &dyn std::error::Error) -> String {
    let mut cause = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}
