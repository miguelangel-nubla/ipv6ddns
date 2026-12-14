//! How the providers speak HTTP: one client, with what every request needs.

use std::time::Duration;

use reqwest::{Client, RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;

use crate::Error;

/// How long a request waits for its answer.
const TIMEOUT: Duration = Duration::from_secs(30);
/// The longest answer read; what a provider returns for one name is far less.
const LONGEST: usize = 1 << 20;
/// The longest answer read from a LAN server whose API lists every name at once, such as one
/// override per address: a few thousand hosts exceed [`LONGEST`].
const LONGEST_LISTING: usize = 16 << 20;

/// The providers' HTTP client.
///
/// - Every request has a timeout.
/// - It follows no redirects: an API that redirects is not the API the settings name.
/// - It ignores proxies set in the environment: a provider is often a LAN router, which a web proxy
///   can't reach.
/// - Its errors never include the URL, which often contains a provider's token.
#[derive(Clone)]
pub struct Http(Client);

impl Http {
    pub fn new() -> Result<Self, String> {
        // TLS is rustls with ring, set once per process: whoever sets it first wins.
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

    /// The client for a self-hosted server at `url`: this one, or one that accepts only the
    /// certificate with that fingerprint. Errors are reported at the setting's key.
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

    pub fn client(&self) -> &Client {
        &self.0
    }
}

/// An answer: its status, how long the server asked to wait, and its body.
pub(crate) struct Answer {
    pub status: StatusCode,
    pub retry_after: Option<Duration>,
    pub body: Vec<u8>,
}

impl Answer {
    /// The body parsed as JSON of that shape, or why it isn't, with the status: that's how an error
    /// page returned instead of the API's answer shows up.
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
    /// The error for a refusal: its status and what the server said, cut short. A request to slow
    /// down says how long to back off, or a second if unspecified.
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

    /// The text of a field of the body, if it is JSON with that field.
    pub fn field(&self, path: &[&str]) -> String {
        let mut value: serde_json::Value = serde_json::from_slice(&self.body).unwrap_or_default();
        for key in path {
            value = value.get(key).cloned().unwrap_or_default();
        }
        value.as_str().unwrap_or_default().to_string()
    }
}

/// Sends the request and reads the answer, whatever its status.
pub(crate) async fn send(request: RequestBuilder) -> Result<Answer, Error> {
    send_up_to(request, LONGEST).await
}

/// Like [`send`], for an API that answers with the server's full list of names, up to
/// [`LONGEST_LISTING`].
pub(crate) async fn send_listing(request: RequestBuilder) -> Result<Answer, Error> {
    send_up_to(request, LONGEST_LISTING).await
}

async fn send_up_to(request: RequestBuilder, longest: usize) -> Result<Answer, Error> {
    let response = request.send().await.map_err(describe)?;
    let status = response.status();
    let retry_after = response
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|seconds| seconds.trim().parse::<u64>().ok())
        .map(Duration::from_secs);
    let body = read(response, longest)
        .await
        .map_err(|error| error.while_doing(format_args!("HTTP {status}: reading the answer")))?;
    Ok(Answer {
        status,
        retry_after,
        body,
    })
}

async fn read(mut response: Response, longest: usize) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(describe)? {
        if body.len() + chunk.len() > longest {
            return Err(Error::new(format!(
                "the answer is longer than {} KiB",
                longest / 1024
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

/// A request failure in plain words, without its URL.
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

/// The innermost cause of an error, which says what went wrong; the outer ones say where.
fn root(error: &dyn std::error::Error) -> String {
    let mut cause = error;
    while let Some(next) = cause.source() {
        cause = next;
    }
    cause.to_string()
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;
    use std::sync::Arc;

    use http_body_util::Full;
    use hyper::body::Bytes;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};

    use super::*;
    use crate::testing::{Fake, Reply};

    /// A server that speaks HTTPS with a self-signed certificate for a name other than its address.
    /// Returns its URL and its certificate.
    async fn https_server() -> (String, Vec<u8>) {
        let made = rcgen::generate_simple_self_signed(vec!["router.invalid".to_string()]).unwrap();
        let certificate = made.cert.der().to_vec();
        let key = PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(certificate.clone())], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let service = service_fn(|_| async {
                        Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from("ok"))))
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        (url, certificate)
    }

    #[tokio::test]
    async fn a_pinned_certificate_is_taken_whatever_its_name_and_no_other() {
        let (url, certificate) = https_server().await;
        let ask = |fingerprint: Option<String>| {
            let url = url.clone();
            async move {
                let http = Http::new()
                    .unwrap()
                    .of_a_server(&url, fingerprint.as_deref())
                    .unwrap();
                send(http.client().get(&url)).await
            }
        };
        // As openssl prints it: upper case, with colons.
        let theirs: Vec<String> = routers::tls::of(&certificate)
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect();
        let answer = ask(Some(theirs.join(":"))).await.unwrap();
        assert_eq!(
            (answer.status.as_u16(), answer.body.as_slice()),
            (200, &b"ok"[..])
        );
        assert!(
            ask(Some("ab".repeat(32))).await.is_err(),
            "another fingerprint"
        );
        assert!(
            ask(None).await.is_err(),
            "a certificate the system doesn't trust"
        );
    }

    #[tokio::test]
    async fn an_answer_is_read_up_to_a_mebibyte_and_a_listing_up_to_16() {
        let long = "x".repeat(LONGEST + 1);
        for status in [200, 502] {
            let long = long.clone();
            let fake = Fake::start(move |_| Reply::text(status, &long));
            let error = send(Http::new().unwrap().client().get(fake.url()))
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(
                error.ends_with("reading the answer: the answer is longer than 1024 KiB"),
                "{error}"
            );
        }
        // A server's full list of names is read up to 16 MiB.
        let listing = "x".repeat(LONGEST + 1);
        let fake = Fake::start(move |_| Reply::text(200, &listing));
        let answer = send_listing(Http::new().unwrap().client().get(fake.url()))
            .await
            .unwrap();
        assert_eq!(answer.body.len(), LONGEST + 1);
        let fake = Fake::start(|_| Reply::text(200, &"x".repeat(LONGEST_LISTING + 1)));
        let error = send_listing(Http::new().unwrap().client().get(fake.url()))
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(
            error.ends_with("the answer is longer than 16384 KiB"),
            "{error}"
        );
        // A server's error text is cut short, to keep the log small.
        let fake = Fake::start(|_| Reply::text(500, &"y".repeat(1000)));
        let answer = send(Http::new().unwrap().client().get(fake.url()))
            .await
            .unwrap();
        let said = answer
            .refused(&String::from_utf8_lossy(&answer.body))
            .to_string();
        assert_eq!(said, format!("HTTP 500: {}", "y".repeat(300)));
    }
}
