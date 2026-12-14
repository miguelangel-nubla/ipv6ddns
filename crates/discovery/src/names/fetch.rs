//! A document fetched from a device over HTTP: small, quick, and from that device only.

use std::net::{Ipv6Addr, SocketAddrV6};
use std::time::Duration;

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper::{Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::TcpStream;
use tokio::time::timeout;

use super::upnp::Fetch;

/// How long a document may take, from connecting to its last byte.
const TIMEOUT: Duration = Duration::from_secs(3);
/// The largest document read: a device description is a few thousand bytes.
const LONGEST: usize = 256 * 1024;
/// How many documents are fetched at once: one more is not fetched at all.
pub const AT_ONCE: usize = 4;

/// Fetches the document from the device and returns it: none when it doesn't answer in time,
/// answers with anything other than the document, or sends more than a description can be.
///
/// The connection goes to the address the device answered the search from, whatever the URL says,
/// and no redirect is followed.
pub async fn document(fetch: &Fetch) -> Option<String> {
    timeout(TIMEOUT, ask(fetch)).await.ok().flatten()
}

async fn ask(fetch: &Fetch) -> Option<String> {
    let scope = if is_of_a_link(fetch.from) {
        fetch.index
    } else {
        0
    };
    let to = SocketAddrV6::new(fetch.from, fetch.target.port, 0, scope);
    let stream = TcpStream::connect(to).await.ok()?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .ok()?;
    // The connection ends with the answer: its driver is dropped along with this.
    let driven = tokio::spawn(connection);
    let (method, body, kind) = match &fetch.post {
        Some(message) => (Method::POST, message.clone(), "application/soap+xml"),
        None => (Method::GET, String::new(), ""),
    };
    let mut request = Request::builder()
        .method(method)
        .uri(fetch.target.path.as_str())
        .header("Host", format!("[{}]:{}", fetch.from, fetch.target.port))
        .header("User-Agent", "ipv6ddns")
        .header("Connection", "close");
    if !kind.is_empty() {
        request = request.header("Content-Type", kind);
    }
    let request = request.body(Full::new(Bytes::from(body))).ok()?;
    let answer = sender.send_request(request).await;
    let document = match answer {
        Ok(answer) if answer.status() == StatusCode::OK => {
            Limited::new(answer.into_body(), LONGEST)
                .collect()
                .await
                .ok()
                .map(|body| String::from_utf8_lossy(&body.to_bytes()).into_owned())
        }
        _ => None,
    };
    driven.abort();
    document
}

fn is_of_a_link(ip: Ipv6Addr) -> bool {
    ip.is_unicast_link_local()
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use hyper::Response;
    use hyper::body::Incoming;
    use hyper::service::service_fn;
    use tokio::net::TcpListener;

    use super::*;
    use crate::model::{Interface, Protocol};
    use crate::names::upnp::Target;

    /// A device that answers each request as `answers` says for its method, path and body.
    async fn device(answers: fn(&str, &str, &str) -> (u16, Vec<u8>)) -> u16 {
        let listener = TcpListener::bind("[::1]:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let service = service_fn(move |request: Request<Incoming>| async move {
                        let (method, path) =
                            (request.method().to_string(), request.uri().to_string());
                        let body = request.into_body().collect().await.unwrap().to_bytes();
                        let (status, body) =
                            answers(&method, &path, &String::from_utf8_lossy(&body));
                        let response = Response::builder()
                            .status(status)
                            .body(Full::new(Bytes::from(body)));
                        Ok::<_, Infallible>(response.unwrap())
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(TokioIo::new(stream), service)
                        .await;
                });
            }
        });
        port
    }

    fn fetch(port: u16, path: &str, post: Option<&str>) -> Fetch {
        Fetch {
            protocol: Protocol::Ssdp,
            on: Interface::new("lo"),
            index: 1,
            from: Ipv6Addr::LOCALHOST,
            target: Target {
                port,
                path: path.to_string(),
            },
            post: post.map(str::to_string),
        }
    }

    #[tokio::test]
    async fn a_document_is_asked_for_and_read() {
        let port = device(|method, path, body| match (method, path) {
            ("GET", "/desc.xml?a=1") => (200, b"<root/>".to_vec()),
            ("POST", "/abc") => (200, format!("got {body}").into_bytes()),
            ("GET", "/moved") => (302, Vec::new()),
            ("GET", "/huge") => (200, vec![b'x'; LONGEST + 1]),
            _ => (404, b"no".to_vec()),
        })
        .await;
        assert_eq!(
            document(&fetch(port, "/desc.xml?a=1", None))
                .await
                .as_deref(),
            Some("<root/>")
        );
        assert_eq!(
            document(&fetch(port, "/abc", Some("<get/>")))
                .await
                .as_deref(),
            Some("got <get/>")
        );
        assert_eq!(document(&fetch(port, "/nothing", None)).await, None);
        assert_eq!(
            document(&fetch(port, "/moved", None)).await,
            None,
            "no redirection is followed"
        );
        assert_eq!(
            document(&fetch(port, "/huge", None)).await,
            None,
            "more than a description is"
        );
        assert_eq!(
            document(&fetch(1, "/desc.xml", None)).await,
            None,
            "nobody listens"
        );
    }
}
