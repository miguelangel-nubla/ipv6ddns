//! The encrypted entries for the clients: DNS over TLS, and HTTPS, with DNS over HTTPS at
//! `/dns-query` and the web server at every other path.
//!
//! The entries of several listeners can share one address and port: a client is given the
//! listener of the name it asks in its TLS handshake.

use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use config::Scheme;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_rustls::LazyConfigAcceptor;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::app::State;
use crate::certs::{Cert, is_for};
use crate::dns::{Allow, Runtime, allows};

/// The path of DNS over HTTPS.
pub const PATH: &str = "/dns-query";
/// How long a handshake may take, and how many connections are open at once.
const HANDSHAKE: Duration = Duration::from_secs(10);
const CONNECTIONS: usize = 512;

/// A listener at a shared address and port: its certificate, and its servers.
#[derive(Clone)]
pub struct Member {
    pub listener: String,
    /// The name its clients ask, which tells it from the others there.
    pub server_name: Option<String>,
    pub certificate: Arc<Cert>,
    pub resolver: Option<Arc<Runtime>>,
    /// The clients its resolver answers there.
    pub dns_allow: Allow,
    /// Whether the web server answers there, and its clients: everyone, of none written.
    pub web: bool,
    pub web_allow: Option<Allow>,
}

/// The listener of the name a client asks, among those of one address and port:
///
/// 1. the one whose `server_name` is that name;
/// 2. else the first whose certificate is for that name;
/// 3. else, of a client that asks no name, or a name of none, the first.
pub fn choose(members: &[Member], asked: Option<&str>) -> usize {
    let Some(asked) = asked.map(|name| name.trim_end_matches('.').to_ascii_lowercase()) else {
        return 0;
    };
    let named = members.iter().position(|member| {
        member
            .server_name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&asked))
    });
    named
        .or_else(|| {
            members.iter().position(|member| {
                member
                    .certificate
                    .names()
                    .iter()
                    .any(|name| is_for(name, &asked))
            })
        })
        .unwrap_or(0)
}

/// Shows one certificate, whatever is asked: the listener was chosen already.
#[derive(Debug)]
struct One(Arc<CertifiedKey>);

impl ResolvesServerCert for One {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The certificate of the listener of the name asked, for a transport that has no moment to
/// choose in before its handshake: QUIC.
struct ByName(Arc<Vec<Member>>);

impl std::fmt::Debug for ByName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the certificates of {} listeners", self.0.len())
    }
}

impl ResolvesServerCert for ByName {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let member = self.0.get(choose(&self.0, hello.server_name()))?;
        Some(Arc::clone(&member.certificate.shown()?.key))
    }
}

impl std::fmt::Debug for Cert {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "certificate {}", self.name)
    }
}

/// How TLS is spoken to the clients of an entry, with the certificate as it is now.
pub fn tls_config(
    key: Arc<CertifiedKey>,
    scheme: Scheme,
) -> Result<Arc<rustls::ServerConfig>, rustls::Error> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(One(key)));
    config.alpn_protocols = match scheme {
        Scheme::Https => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        Scheme::Quic => vec![b"doq".to_vec()],
        _ => vec![b"dot".to_vec()],
    };
    Ok(Arc::new(config))
}

fn plain(status: StatusCode, text: &str) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(format!("{text}\n"))));
    *response.status_mut() = status;
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
}

/// A query over HTTPS, of RFC 8484: by GET, in `dns` of the URL, or by POST, as the body.
async fn over_https(
    request: Request<Incoming>,
    runtime: &Runtime,
    allowed: bool,
) -> Response<Full<Bytes>> {
    const MESSAGE: &str = "application/dns-message";
    let query = if request.method() == Method::GET {
        let encoded = url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
            .find(|(key, _)| key == "dns")
            .map(|(_, value)| value.into_owned());
        let Some(encoded) = encoded else {
            return plain(
                StatusCode::BAD_REQUEST,
                "a query by GET is in dns= of the URL, in base64url",
            );
        };
        match base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(encoded.trim_end_matches('='))
        {
            Ok(bytes) => bytes,
            Err(_) => return plain(StatusCode::BAD_REQUEST, "dns= is not base64url"),
        }
    } else if request.method() == Method::POST {
        let kind = request
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !kind.eq_ignore_ascii_case(MESSAGE) {
            return plain(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "a query by POST is of the type application/dns-message",
            );
        }
        match Limited::new(request.into_body(), 65535).collect().await {
            Ok(body) => body.to_bytes().to_vec(),
            Err(_) => {
                return plain(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "a query is 65535 bytes at the most",
                );
            }
        }
    } else {
        return plain(
            StatusCode::METHOD_NOT_ALLOWED,
            "a query is by GET or by POST",
        );
    };
    match runtime.answer(&query, allowed, false).await {
        Some(reply) => {
            let mut response = Response::new(Full::new(Bytes::from(reply)));
            response.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static(MESSAGE),
            );
            response
        }
        None => plain(StatusCode::BAD_REQUEST, "what was sent is no DNS message"),
    }
}

/// Serves the encrypted connections of a socket, of DNS over TLS or of HTTPS, until `stop`.
pub async fn serve(
    listener: TcpListener,
    scheme: Scheme,
    members: Vec<Member>,
    state: State,
    stop: CancellationToken,
) {
    let members = Arc::new(members);
    let open = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let (stream, from) = tokio::select! {
            () = stop.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    debug!(%error, "an encrypted connection was not accepted");
                    continue;
                }
            },
        };
        let Ok(permit) = Arc::clone(&open).try_acquire_owned() else {
            continue;
        };
        let (members, state, stop) = (Arc::clone(&members), state.clone(), stop.clone());
        let at = stream.local_addr().ok().map(|at| at.ip());
        tokio::spawn(async move {
            let _permit = permit;
            let served = async {
                // The name the client asks is read before a certificate is shown: it tells
                // whose.
                let hello = timeout(
                    HANDSHAKE,
                    LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
                )
                .await
                .ok()?
                .ok()?;
                let member = members[choose(&members, hello.client_hello().server_name())].clone();
                let config =
                    // A certificate that is not got yet is shown to no one: the connection ends.
                    tls_config(Arc::clone(&member.certificate.shown()?.key), scheme).ok()?;
                let stream = timeout(HANDSHAKE, hello.into_stream(config))
                    .await
                    .ok()?
                    .ok()?;
                let ip: IpAddr = from.ip();
                if scheme == Scheme::Tls {
                    let runtime = member.resolver.clone()?;
                    // An update, or a signed query, is taken over TLS as over plain DNS.
                    let who = at.map(|at| crate::dns::Asked {
                        client: ip,
                        at,
                        signable: true,
                    });
                    crate::dns::connection(stream, allows(&member.dns_allow, ip), runtime, who)
                        .await;
                    return Some(());
                }
                let service = service_fn(move |request: Request<Incoming>| {
                    let (member, state) = (member.clone(), state.clone());
                    async move {
                        // A request is the listener's of the name of the handshake, whatever
                        // its Host says: the certificate the client checked was that one's.
                        let response = match (&member.resolver, request.uri().path() == PATH) {
                            (Some(runtime), true) => {
                                over_https(request, runtime, allows(&member.dns_allow, ip)).await
                            }
                            _ if member.web => {
                                let refused = member
                                    .web_allow
                                    .as_ref()
                                    .is_some_and(|allow| !allows(allow, ip));
                                crate::web::respond(request, &state, ip, refused).await
                            }
                            _ => plain(StatusCode::NOT_FOUND, "there is /dns-query"),
                        };
                        Ok::<_, Infallible>(response)
                    }
                });
                let builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                let _ = builder
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
                Some(())
            };
            tokio::select! {
                () = stop.cancelled() => {}
                _ = served => {}
            }
        });
    }
}

/// Answers the queries of a connection of DNS over QUIC, of RFC 9250: each on a stream of its
/// own, with its length before it.
async fn over_quic(connection: quinn::Connection, runtime: Arc<Runtime>, allowed: bool) {
    while let Ok((mut send, mut receive)) = connection.accept_bi().await {
        let runtime = Arc::clone(&runtime);
        tokio::spawn(async move {
            let Ok(framed) = receive.read_to_end(65537).await else {
                return;
            };
            let Some((length, query)) = framed.split_first_chunk::<2>() else {
                return;
            };
            if usize::from(u16::from_be_bytes(*length)) != query.len() {
                return;
            }
            let Some(reply) = runtime.answer(query, allowed, false).await else {
                return;
            };
            let Ok(length) = u16::try_from(reply.len()) else {
                return;
            };
            let mut framed = length.to_be_bytes().to_vec();
            framed.extend_from_slice(&reply);
            if send.write_all(&framed).await.is_ok() {
                let _ = send.finish();
            }
        });
    }
}

/// Serves DNS over QUIC on a UDP socket, until `stop`. The certificate a client is shown, and
/// the resolver it is given, are those of the listener of the name it asks.
pub async fn serve_quic(
    socket: std::net::UdpSocket,
    members: Vec<Member>,
    stop: CancellationToken,
) -> Result<(), String> {
    let members = Arc::new(members);
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|error| error.to_string())?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(ByName(Arc::clone(&members))));
    tls.alpn_protocols = vec![b"doq".to_vec()];
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)
        .map_err(|error| error.to_string())?;
    let config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|error| error.to_string())?;
    loop {
        let incoming = tokio::select! {
            () = stop.cancelled() => break,
            incoming = endpoint.accept() => match incoming {
                Some(incoming) => incoming,
                None => break,
            },
        };
        let (members, stop) = (Arc::clone(&members), stop.clone());
        tokio::spawn(async move {
            let Ok(Ok(connection)) = timeout(HANDSHAKE, incoming).await else {
                return;
            };
            // The name of the handshake tells the listener, as it told the certificate.
            let asked = connection
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|data| data.server_name);
            let member = &members[choose(&members, asked.as_deref())];
            let Some(runtime) = member.resolver.clone() else {
                return;
            };
            let allowed = allows(&member.dns_allow, connection.remote_address().ip());
            tokio::select! {
                () = stop.cancelled() => connection.close(0u32.into(), b""),
                () = over_quic(connection.clone(), runtime, allowed) => {}
            }
        });
    }
    endpoint.close(0u32.into(), b"");
    Ok(())
}

#[cfg(test)]
mod tests {
    use hickory_proto::rr::RecordType;
    use resolver::Message;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;
    use crate::certs::testing::{folder, write};
    use crate::forward::testing::question;

    /// A resolver that has one record: `who.test. TXT <name>`.
    fn resolver(name: &str) -> Arc<Runtime> {
        let text = format!(
            "listeners:\n  l:\n    listen: dns://127.0.0.1\nresolvers:\n  {name}:\n    listeners: [l]\n    upstream: 127.0.0.1:1\n    records:\n      - who.test. TXT {name}\n"
        );
        let config = config::load(&text, &config::Sources::none()).unwrap();
        Runtime::new(name, &config.resolvers[name])
    }

    fn member(
        folder: &std::path::Path,
        listener: &str,
        names: &[&str],
        server_name: Option<&str>,
    ) -> Member {
        Member {
            listener: listener.to_string(),
            server_name: server_name.map(str::to_string),
            certificate: Cert::new(listener, &write(folder, listener, names)).unwrap(),
            resolver: Some(resolver(listener)),
            dns_allow: Arc::new(vec!["127.0.0.0/8".parse().unwrap()]),
            web: false,
            web_allow: None,
        }
    }

    /// A client that believes the certificates of those members.
    fn client(members: &[Member], alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        for member in members {
            roots
                .add(member.certificate.shown().unwrap().key.cert[0].clone())
                .unwrap();
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
        Arc::new(config)
    }

    /// Asks `who.test` over TLS, as the client of that name: who answered.
    async fn who(
        at: std::net::SocketAddr,
        config: &Arc<rustls::ClientConfig>,
        name: &str,
    ) -> Result<String, String> {
        let stream = tokio::net::TcpStream::connect(at).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(Arc::clone(config))
            .connect(name, stream)
            .await
            .map_err(|error| error.to_string())?;
        let bytes = question("who.test.", RecordType::TXT).to_vec().unwrap();
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        stream.write_all(&framed).await.unwrap();
        let mut length = [0u8; 2];
        stream
            .read_exact(&mut length)
            .await
            .map_err(|error| error.to_string())?;
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut reply).await.unwrap();
        let reply = Message::from_vec(&reply).unwrap();
        Ok(reply.answers.first().map_or_else(
            || format!("{:?}", reply.metadata.response_code),
            |record| record.data.to_string(),
        ))
    }

    #[tokio::test]
    async fn the_listeners_of_one_port_are_told_apart_by_the_name_a_client_asks() {
        let folder = folder("shared");
        let members = vec![
            member(&folder, "lan", &["dns.lan.example.com"], None),
            member(
                &folder,
                "kids",
                &["dns.local.example.com", "*.dns.local.example.com"],
                Some("kids.dns.local.example.com"),
            ),
            member(
                &folder,
                "guests",
                &["*.dns.local.example.com"],
                Some("guests.dns.local.example.com"),
            ),
        ];
        assert_eq!(choose(&members, None), 0);
        assert_eq!(choose(&members, Some("dns.lan.example.com")), 0);
        assert_eq!(choose(&members, Some("KIDS.dns.local.example.com.")), 1);
        assert_eq!(
            choose(&members, Some("guests.dns.local.example.com")),
            2,
            "by its name, though the certificate before is for it too"
        );
        assert_eq!(
            choose(&members, Some("other.dns.local.example.com")),
            1,
            "the first whose certificate is for it"
        );
        assert_eq!(choose(&members, Some("nothing.example.org")), 0);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve(
            listener,
            Scheme::Tls,
            members.clone(),
            crate::app::State::empty(),
            stop.clone(),
        ));
        let config = client(&members, &[b"dot"]);
        assert_eq!(
            who(at, &config, "dns.lan.example.com").await.unwrap(),
            "lan"
        );
        assert_eq!(
            who(at, &config, "kids.dns.local.example.com")
                .await
                .unwrap(),
            "kids"
        );
        assert_eq!(
            who(at, &config, "guests.dns.local.example.com")
                .await
                .unwrap(),
            "guests"
        );
        // A name of no listener is shown the first's certificate, which is not for it.
        assert!(who(at, &config, "nothing.example.org").await.is_err());
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn dns_over_https_is_at_its_path_by_get_and_by_post() {
        let folder = folder("https");
        let mut lan = member(&folder, "lan", &["dns.lan.example.com"], None);
        lan.dns_allow = Arc::new(vec!["127.0.0.0/8".parse().unwrap()]);
        let members = vec![lan];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve(
            listener,
            Scheme::Https,
            members.clone(),
            crate::app::State::empty(),
            stop.clone(),
        ));

        let _ = rustls::crypto::ring::default_provider().install_default();
        let pem = std::fs::read(folder.join("lan.pem")).unwrap();
        let http = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&pem).unwrap()])
            .resolve("dns.lan.example.com", at)
            .no_proxy()
            .build()
            .unwrap();
        let url = format!("https://dns.lan.example.com:{}{PATH}", at.port());
        let bytes = question("who.test.", RecordType::TXT).to_vec().unwrap();
        let read = |body: Bytes| {
            Message::from_vec(&body).unwrap().answers[0]
                .data
                .to_string()
        };

        let posted = http
            .post(&url)
            .header("content-type", "application/dns-message")
            .body(bytes.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(
            (posted.status().as_u16(), posted.version()),
            (200, reqwest::Version::HTTP_2)
        );
        assert_eq!(posted.headers()["content-type"], "application/dns-message");
        assert_eq!(read(posted.bytes().await.unwrap()), "lan");
        let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
        let got = http
            .get(format!("{url}?dns={encoded}"))
            .send()
            .await
            .unwrap();
        assert_eq!(read(got.bytes().await.unwrap()), "lan");

        assert_eq!(
            http.post(&url)
                .body(bytes)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            415
        );
        assert_eq!(http.get(&url).send().await.unwrap().status().as_u16(), 400);
        assert_eq!(
            http.get(format!("{url}?dns=AAAA"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            400,
            "what is no message"
        );
        assert_eq!(http.put(&url).send().await.unwrap().status().as_u16(), 405);
        // Another path is the web server's, which this listener has none of.
        assert_eq!(
            http.get(url.replace(PATH, "/status.json"))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16(),
            404
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn dns_over_quic_gives_each_client_the_listener_of_the_name_it_asks() {
        let folder = folder("quic");
        let members = vec![
            member(&folder, "lan", &["dns.lan.example.com"], None),
            member(
                &folder,
                "kids",
                &["*.dns.local.example.com"],
                Some("kids.dns.local.example.com"),
            ),
        ];
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let at = socket.local_addr().unwrap();
        let stop = CancellationToken::new();
        let served = tokio::spawn(serve_quic(socket, members.clone(), stop.clone()));

        let tls = client(&members, &[b"doq"]);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from((*tls).clone()).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        for (name, who) in [
            ("dns.lan.example.com", "lan"),
            ("kids.dns.local.example.com", "kids"),
        ] {
            let connection = endpoint.connect(at, name).unwrap().await.unwrap();
            // Two queries, each on its stream.
            for _ in 0..2 {
                let (mut send, mut receive) = connection.open_bi().await.unwrap();
                let mut query = question("who.test.", RecordType::TXT);
                query.metadata.id = 0;
                let bytes = query.to_vec().unwrap();
                let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&bytes);
                send.write_all(&framed).await.unwrap();
                send.finish().unwrap();
                let reply = receive.read_to_end(65537).await.unwrap();
                let reply = Message::from_vec(&reply[2..]).unwrap();
                assert_eq!(reply.answers[0].data.to_string(), who);
            }
        }
        stop.cancel();
        served.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&folder);
    }
}
