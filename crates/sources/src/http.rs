//! The address of whoever asks, as a service of the web tells it: asked over each family, so
//! that the answer is the network's public address of that family.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use reqwest::Client;
use tokio::time::{Instant, timeout};

use crate::{Outcome, Source, of_family, share};

/// Three services, each of another company.
const V4: &[&str] = &[
    "https://api.ipify.org",
    "https://ipv4.icanhazip.com",
    "https://v4.ident.me",
];
const V6: &[&str] = &[
    "https://api6.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://v6.ident.me",
];
/// The longest answer read: an address is far less.
const LONGEST: usize = 256;

pub struct Http {
    /// Each family asked about, with the client that speaks over it alone and the URLs asked,
    /// each beside the form an error shows of it.
    families: Vec<(u8, Client, Vec<Url>)>,
}

/// A URL asked, and the form an error shows of it.
type Url = (String, String);

/// A URL as an error names it: its scheme, host and port alone, as a user, a password, a path
/// or a query may hold a token, and an error is shown on the report to whoever reads it.
fn shown(url: &str) -> String {
    match reqwest::Url::parse(url) {
        Ok(parsed) => {
            let host = parsed.host_str().unwrap_or_default();
            match parsed.port() {
                Some(port) => format!("{}://{host}:{port}", parsed.scheme()),
                None => format!("{}://{host}", parsed.scheme()),
            }
        }
        Err(_) => "a URL that is none".to_string(),
    }
}

impl Http {
    pub fn new(settings: &crate::Http) -> Result<Self, String> {
        // TLS is rustls with ring, said once for the process: whoever said it first, it is said.
        let _ = rustls::crypto::ring::default_provider().install_default();
        let mut families = Vec::new();
        for family in &settings.family {
            let (local, defaults): (IpAddr, _) = if *family == 6 {
                (Ipv6Addr::UNSPECIFIED.into(), V6)
            } else {
                (Ipv4Addr::UNSPECIFIED.into(), V4)
            };
            // From an address of the family, so that the connection is of it. A proxy of the
            // environment is used: the address is then the one the proxy goes out from. A
            // service that moved is followed, ten times at most, over the same family.
            let client = Client::builder()
                .local_address(local)
                .redirect(reqwest::redirect::Policy::limited(10))
                .tls_backend_preconfigured(routers::tls::for_http())
                .user_agent(concat!("ipv6ddns/", env!("CARGO_PKG_VERSION")))
                .build()
                .map_err(|error| format!("the HTTP client can't be made: {error}"))?;
            let urls = if settings.urls.is_empty() {
                defaults.iter().map(ToString::to_string).collect()
            } else {
                settings.urls.clone()
            };
            let urls = urls
                .into_iter()
                .map(|url| {
                    let named = shown(&url);
                    (url, named)
                })
                .collect();
            families.push((*family, client, urls));
        }
        Ok(Self { families })
    }
}

/// What a service answers: the address alone, as text.
async fn ask(client: &Client, url: &str, v6: bool) -> Result<IpAddr, String> {
    // An error of reqwest names the URL, which is said already, and may have a token.
    let plain = |error: reqwest::Error| {
        let error = error.without_url();
        // Down to the cause, which says the most: no route, a name that is not there.
        let mut said = error.to_string();
        let mut cause = std::error::Error::source(&error);
        while let Some(inner) = cause {
            said = format!("{said}: {inner}");
            cause = inner.source();
        }
        said
    };
    let mut response = client
        .get(url)
        .header("accept", "text/plain")
        .send()
        .await
        .map_err(plain)?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("it answered HTTP {}", response.status().as_u16()));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(plain)? {
        body.extend_from_slice(&chunk);
        if body.len() > LONGEST {
            return Err(format!(
                "it answered more than {LONGEST} bytes, which is no address"
            ));
        }
    }
    let text = String::from_utf8_lossy(&body);
    let text = text.trim();
    let family = if v6 { 6 } else { 4 };
    match text.parse::<IpAddr>() {
        Err(_) => Err(format!("it answered {text:?}, which is no address")),
        Ok(ip) => of_family(text, v6)
            .ok_or_else(|| format!("it answered {ip}, which is no IPv{family} address")),
    }
}

#[async_trait::async_trait]
impl Source for Http {
    async fn ask(&mut self, within: Duration) -> Outcome {
        let end = Instant::now() + within;
        let mut outcome = Outcome::default();
        let mut errors = Vec::new();
        let count = self.families.len();
        for (i, (family, client, urls)) in self.families.iter().enumerate() {
            // Saturating: once the time is spent, what is left is none, and a try of none fails
            // at once rather than the clock going below zero.
            let family_end =
                Instant::now() + share(end.saturating_duration_since(Instant::now()), count - i);
            let mut failed = Vec::new();
            let mut found = None;
            for (j, (url, named)) in urls.iter().enumerate() {
                let part = share(
                    family_end.saturating_duration_since(Instant::now()),
                    urls.len() - j,
                );
                match timeout(part, ask(client, url, *family == 6)).await {
                    Ok(Ok(ip)) => {
                        found = Some(ip);
                        break;
                    }
                    Ok(Err(error)) => failed.push(format!("{named}: {error}")),
                    Err(_) => failed.push(format!(
                        "{named}: no answer within {} seconds",
                        part.as_secs().max(1)
                    )),
                }
            }
            match found {
                Some(ip) => {
                    outcome.addresses.insert(ip);
                }
                None => errors.push(format!(
                    "no service told the IPv{family} address: {}",
                    failed.join("; ")
                )),
            }
        }
        if !errors.is_empty() {
            outcome.error = Some(errors.join(". And "));
        }
        outcome
    }
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// A service that answers each request with the next of these, as `status body`.
    async fn serve(answers: &'static [(u16, &'static str)]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            for (status, body) in answers.iter().cycle() {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request).await;
                let answer = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        url
    }

    fn source(urls: Vec<String>) -> Http {
        let settings: crate::Http =
            serde_json::from_value(serde_json::json!({"urls": urls})).unwrap();
        Http::new(&settings).unwrap()
    }

    #[tokio::test]
    async fn the_services_are_asked_in_turn_until_one_tells_an_address() {
        let down = serve(&[(503, "busy")]).await;
        let wrong = serve(&[(200, "<html>hello</html>")]).await;
        let other = serve(&[(200, "2001:db8::1\n")]).await;
        let good = serve(&[(200, " 203.0.113.5\n")]).await;
        let outcome = source(vec![down.clone(), wrong.clone(), other.clone(), good])
            .ask(Duration::from_secs(20))
            .await;
        assert_eq!(outcome.addresses, ["203.0.113.5".parse().unwrap()].into());
        assert_eq!(outcome.error, None);

        let outcome = source(vec![
            down.clone(),
            wrong.clone(),
            other.clone(),
            "http://127.0.0.1:1".into(),
        ])
        .ask(Duration::from_secs(20))
        .await;
        assert!(outcome.addresses.is_empty());
        let error = outcome.error.unwrap();
        assert!(
            error.starts_with(&format!(
                "no service told the IPv4 address: {down}: it answered HTTP 503; {wrong}: it answered \"<html>hello</html>\", which is no address; {other}: it answered 2001:db8::1, which is no IPv4 address; http://127.0.0.1:1: "
            )),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_error_names_a_url_by_its_scheme_host_and_port_alone() {
        let outcome = source(vec![
            "http://us3r:p4ssword@127.0.0.1:1/ip/t0kenpath?token=urlt0ken".into(),
        ])
        .ask(Duration::from_secs(5))
        .await;
        let error = outcome.error.unwrap();
        assert!(
            error.starts_with("no service told the IPv4 address: http://127.0.0.1:1: "),
            "{error}"
        );
        for secret in ["us3r", "p4ssword", "t0kenpath", "urlt0ken"] {
            assert!(!error.contains(secret), "{error}");
        }
    }

    #[tokio::test]
    async fn a_service_that_moved_is_followed() {
        let good = serve(&[(200, "203.0.113.5")]).await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let moved = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 2048];
                let _ = stream.read(&mut request).await;
                let answer = format!(
                    "HTTP/1.1 301 Moved\r\nlocation: {good}/ip\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        let outcome = source(vec![moved]).ask(Duration::from_secs(20)).await;
        assert_eq!(outcome.error, None);
        assert_eq!(outcome.addresses, ["203.0.113.5".parse().unwrap()].into());
    }

    #[tokio::test]
    async fn one_that_hangs_leaves_the_next_its_turn() {
        let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hangs = format!("http://{}", silent.local_addr().unwrap());
        let good = serve(&[(200, "203.0.113.5")]).await;
        let start = std::time::Instant::now();
        let outcome = source(vec![hangs, good]).ask(Duration::from_secs(2)).await;
        assert_eq!(outcome.addresses.len(), 1, "{:?}", outcome.error);
        assert!(
            start.elapsed() < Duration::from_millis(1800),
            "{:?}",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn ipv6_is_asked_over_ipv6_and_the_family_that_answers_is_kept() {
        let only_v4 = serve(&[(200, "203.0.113.5")]).await;
        let settings: crate::Http =
            serde_json::from_value(serde_json::json!({"urls": [only_v4], "family": [4, 6]}))
                .unwrap();
        let outcome = Http::new(&settings)
            .unwrap()
            .ask(Duration::from_secs(10))
            .await;
        assert_eq!(outcome.addresses, ["203.0.113.5".parse().unwrap()].into());
        let error = outcome.error.unwrap();
        assert!(
            error.starts_with("no service told the IPv6 address: "),
            "{error}"
        );
    }

    #[tokio::test]
    async fn an_answer_longer_than_an_address_is_an_error_that_does_not_show_it() {
        // What the service answers lives as long as it does.
        let answer = |body: String| -> &'static [(u16, &'static str)] {
            Box::leak(Box::new([(200, &*Box::leak(body.into_boxed_str()))]))
        };
        let long = serve(answer(format!("203.0.113.5{}", "secret".repeat(50)))).await;
        let outcome = source(vec![long]).ask(Duration::from_secs(10)).await;
        let error = outcome.error.unwrap();
        assert!(error.contains("more than 256 bytes"), "{error}");
        assert!(!error.contains("secret"), "{error}");

        let padded = format!("{:<256}", " 203.0.113.5");
        assert_eq!(padded.len(), LONGEST);
        let padded = serve(answer(padded)).await;
        let outcome = source(vec![padded]).ask(Duration::from_secs(10)).await;
        assert_eq!(outcome.error, None);
        assert_eq!(outcome.addresses, ["203.0.113.5".parse().unwrap()].into());
    }
}
