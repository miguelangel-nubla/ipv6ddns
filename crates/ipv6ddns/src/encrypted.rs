//! The encrypted entries for clients: DNS over TLS, and HTTPS, with DNS over HTTPS at `/dns-query`
//! and the web server at every other path.
//!
//! Entries of several listeners can share one address and port: a client gets the listener for the
//! name it asks for in its TLS handshake.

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
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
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
/// How long a handshake may take, and how many connections may be open at once.
const HANDSHAKE: Duration = Duration::from_secs(10);
const CONNECTIONS: usize = 512;
/// How long a DNS over QUIC stream has to deliver its query: a connection kept alive by pings never
/// holds a stream forever.
const QUERY_WAIT: Duration = Duration::from_secs(10);
/// How long an HTTPS client has to send a request's headers, and a POST's body, and how often an
/// HTTP/2 client is pinged: a stalled or vanished client never holds a slot forever.
const READ_WAIT: Duration = Duration::from_secs(30);

/// A listener on a shared address and port: its certificate and its servers.
#[derive(Clone)]
pub struct Member {
    pub listener: String,
    /// The name its clients ask for, which distinguishes it from the others there.
    pub server_name: Option<String>,
    pub certificate: Arc<Cert>,
    pub resolver: Option<Arc<Runtime>>,
    /// The clients its resolver answers there.
    pub dns_allow: Allow,
    /// Whether the web server answers there, and its clients: everyone, when none are written.
    pub web: bool,
    pub web_allow: Option<Allow>,
}

/// The listener for the name a client asks for, among those on one address and port:
///
/// 1. the one whose `server_name` is that name;
/// 2. else the first whose certificate covers that name;
/// 3. else, for a client that asks for no name or an unknown one, the first.
///
/// It is always an index into `members`: a socket always has members, since its first listener has
/// a certificate or the start is refused.
pub fn choose(members: &[Member], asked: Option<&str>) -> usize {
    let listeners: Vec<Named> = members
        .iter()
        .map(|member| Named {
            server_name: member.server_name.clone(),
            certificate: member.certificate.names(),
        })
        .collect();
    pick(&listeners, asked)
}

/// For a listener on a shared address and port, what distinguishes it from the others there.
#[derive(Clone, Debug, Default)]
pub struct Named {
    pub server_name: Option<String>,
    /// The names its certificate covers.
    pub certificate: Vec<String>,
}

/// [`choose`], using only the names.
pub fn pick(listeners: &[Named], asked: Option<&str>) -> usize {
    let Some(asked) = asked.map(|name| name.trim_end_matches('.').to_ascii_lowercase()) else {
        return 0;
    };
    let named = listeners.iter().position(|listener| {
        listener
            .server_name
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case(&asked))
    });
    named
        .or_else(|| {
            listeners
                .iter()
                .position(|listener| listener.certificate.iter().any(|name| is_for(name, &asked)))
        })
        .unwrap_or(0)
}

/// The names a client asks for to reach the listener `at` among those on one address and port, as
/// [`pick`] chooses: its `server_name`, or else the names on its certificate that no earlier
/// listener takes; each with whether its certificate covers it. A wildcard stands for the names
/// under it.
pub fn reaching(listeners: &[Named], at: usize) -> Vec<(String, bool)> {
    let Some(listener) = listeners.get(at) else {
        return Vec::new();
    };
    let asked: Vec<String> = match &listener.server_name {
        Some(name) => vec![name.to_ascii_lowercase()],
        None => listener.certificate.clone(),
    };
    asked
        .into_iter()
        .filter(|name| {
            // A wildcard is tried as a name under it.
            let tried = match name.strip_prefix("*.") {
                Some(above) => format!("any.{above}"),
                None => name.clone(),
            };
            pick(listeners, Some(&tried)) == at
        })
        .map(|name| {
            let covered = listener.certificate.iter().any(|of| is_for(of, &name));
            (name, covered)
        })
        .collect()
}

/// Shows one certificate, whatever is asked for: the listener was already chosen.
#[derive(Debug)]
struct One(Arc<CertifiedKey>);

impl ResolvesServerCert for One {
    fn resolve(&self, _: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(Arc::clone(&self.0))
    }
}

/// The certificate of the listener for the requested name, for a transport with no moment to choose
/// before its handshake: QUIC.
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

/// The TLS setup for an entry's clients, with the current certificate.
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

/// A query over HTTPS, per RFC 8484: by GET, in the URL's `dns` parameter, or by POST, as the body.
async fn over_https(
    request: Request<Incoming>,
    runtime: &Runtime,
    allowed: bool,
    who: Option<crate::dns::Asked>,
) -> Response<Full<Bytes>> {
    const MESSAGE: &str = "application/dns-message";
    let query = if request.method() == Method::GET {
        let encoded = url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
            .find(|(key, _)| key == "dns")
            .map(|(_, value)| value.into_owned());
        let Some(encoded) = encoded else {
            return plain(
                StatusCode::BAD_REQUEST,
                "a GET query goes in the URL's dns= parameter, in base64url",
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
                "a POST query must have the type application/dns-message",
            );
        }
        // A body is at most one message; a longer one is answered 413.
        match timeout(
            READ_WAIT,
            Limited::new(request.into_body(), 65535).collect(),
        )
        .await
        {
            Ok(Ok(body)) => body.to_bytes().to_vec(),
            Err(_) => {
                return plain(
                    StatusCode::REQUEST_TIMEOUT,
                    "the query's body didn't arrive in time",
                );
            }
            Ok(Err(_)) => {
                return plain(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "a query is at most 65535 bytes",
                );
            }
        }
    } else {
        return plain(
            StatusCode::METHOD_NOT_ALLOWED,
            "a query must be a GET or a POST",
        );
    };
    match runtime.answer_to(&query, allowed, false, who).await {
        Some(reply) => {
            let mut response = Response::new(Full::new(Bytes::from(reply)));
            response.headers_mut().insert(
                hyper::header::CONTENT_TYPE,
                hyper::header::HeaderValue::from_static(MESSAGE),
            );
            response
        }
        None => plain(StatusCode::BAD_REQUEST, "the request isn't a DNS message"),
    }
}

/// Serves a socket's encrypted connections, DNS over TLS or HTTPS, until `stop`.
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
                    debug!(%error, "accepting an encrypted connection failed");
                    if !crate::dns::after_failed_accept(&stop).await {
                        return;
                    }
                    continue;
                }
            },
        };
        let Ok(permit) = Arc::clone(&open).try_acquire_owned() else {
            continue;
        };
        // The socket's token: when its address goes, its connections end with it.
        let (members, state, stop) = (Arc::clone(&members), state.clone(), stop.clone());
        let at = stream.local_addr().ok().map(|at| at.ip());
        tokio::spawn(async move {
            let _permit = permit;
            let served = async {
                // The name the client asks for is read before a certificate is shown: it decides
                // which one.
                let hello = timeout(
                    HANDSHAKE,
                    LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
                )
                .await
                .ok()?
                .ok()?;
                let member = members[choose(&members, hello.client_hello().server_name())].clone();
                let config =
                    // A certificate not obtained yet is shown to no one: the connection ends.
                    tls_config(Arc::clone(&member.certificate.shown()?.key), scheme).ok()?;
                let stream = timeout(HANDSHAKE, hello.into_stream(config))
                    .await
                    .ok()?
                    .ok()?;
                let ip: IpAddr = from.ip();
                if scheme == Scheme::Tls {
                    let runtime = member.resolver.clone()?;
                    // An update, or a signed query, is accepted over TLS as over plain DNS. A
                    // client silent after its handshake is dropped by `connection`'s IDLE.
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
                        // A request belongs to the listener named in the handshake, whatever its
                        // Host header says: the client checked that listener's certificate.
                        let response = match (&member.resolver, request.uri().path() == PATH) {
                            (Some(runtime), true) => {
                                // Who asks, and where: a client asking for the designated resolvers
                                // gets them, not what upstream has. Signatures are checked only
                                // over plain DNS and TLS.
                                let who = at.map(|at| crate::dns::Asked {
                                    client: ip,
                                    at,
                                    signable: false,
                                });
                                let allowed = allows(&member.dns_allow, ip);
                                over_https(request, runtime, allowed, who).await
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
                let mut builder =
                    hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                builder
                    .http1()
                    .timer(TokioTimer::new())
                    .header_read_timeout(READ_WAIT);
                builder
                    .http2()
                    .timer(TokioTimer::new())
                    .keep_alive_interval(READ_WAIT)
                    .keep_alive_timeout(READ_WAIT);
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

/// Answers the queries of a DNS over QUIC connection, per RFC 9250: each on its own stream,
/// prefixed with its length.
async fn over_quic(
    connection: quinn::Connection,
    runtime: Arc<Runtime>,
    allowed: bool,
    who: Option<crate::dns::Asked>,
) {
    while let Ok((mut send, mut receive)) = connection.accept_bi().await {
        let runtime = Arc::clone(&runtime);
        let connection = connection.clone();
        tokio::spawn(async move {
            // A stream holds at most one message and its length. quinn's defaults limit a
            // connection to 100 concurrent streams, and close one idle for 30 seconds.
            let Ok(Ok(framed)) = timeout(QUERY_WAIT, receive.read_to_end(65537)).await else {
                return;
            };
            let Some((length, query)) = framed.split_first_chunk::<2>() else {
                return;
            };
            if usize::from(u16::from_be_bytes(*length)) != query.len() {
                return;
            }
            // RFC 9250 4.2.1: a query's id is 0, and one that isn't ends its connection with
            // DOQ_PROTOCOL_ERROR.
            if query.get(..2).is_some_and(|id| id != [0, 0]) {
                connection.close(quinn::VarInt::from_u32(2), b"");
                return;
            }
            let Some(reply) = runtime.answer_to(query, allowed, false, who).await else {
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

/// Serves DNS over QUIC on a UDP socket until `stop`. The certificate a client is shown, and the
/// resolver it gets, are those of the listener for the name it asks for.
pub async fn serve_quic(
    socket: std::net::UdpSocket,
    members: Vec<Member>,
    stop: CancellationToken,
) -> Result<(), String> {
    let members = Arc::new(members);
    let open = Arc::new(Semaphore::new(CONNECTIONS));
    // The socket is bound to one of the machine's addresses: the one its clients connect to.
    let at = socket.local_addr().ok().map(|at| at.ip());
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
        // As over TCP: past the connection limit, a new one is refused.
        let Ok(permit) = Arc::clone(&open).try_acquire_owned() else {
            incoming.refuse();
            continue;
        };
        let (members, stop) = (Arc::clone(&members), stop.clone());
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(connection)) = timeout(HANDSHAKE, incoming).await else {
                return;
            };
            // The handshake's name selects the listener, as it selected the certificate.
            let asked = connection
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|data| data.server_name);
            let member = &members[choose(&members, asked.as_deref())];
            let Some(runtime) = member.resolver.clone() else {
                return;
            };
            let client = connection.remote_address().ip();
            let allowed = allows(&member.dns_allow, client);
            let who = at.map(|at| crate::dns::Asked {
                client,
                at,
                signable: false,
            });
            tokio::select! {
                () = stop.cancelled() => connection.close(0u32.into(), b""),
                () = over_quic(connection.clone(), runtime, allowed, who) => {}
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
            dns_allow: Arc::new(vec!["127.0.0.0/8".parse().unwrap()].into()),
            web: false,
            web_allow: None,
        }
    }

    /// A client that trusts those members' certificates.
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

    /// Queries `who.test` over TLS, as a client asking for that name: returns who answered.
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
        // A name no listener has gets the first listener's certificate, which doesn't cover it.
        assert!(who(at, &config, "nothing.example.org").await.is_err());
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn dns_over_https_is_at_its_path_by_get_and_by_post() {
        let folder = folder("https");
        let mut lan = member(&folder, "lan", &["dns.lan.example.com"], None);
        lan.dns_allow = Arc::new(vec!["127.0.0.0/8".parse().unwrap()].into());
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
        // Any other path belongs to the web server, which this listener lacks.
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
            // Two queries, each on its own stream.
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

    /// A resolver with those records, which asks that upstream server.
    fn resolver_of(name: &str, records: &[String], upstream: &str) -> Arc<Runtime> {
        let mut text = format!(
            "listeners:\n  l:\n    listen: dns://127.0.0.1\nresolvers:\n  {name}:\n    listeners: [l]\n    upstream: {upstream}\n    records:\n      - who.test. TXT {name}\n"
        );
        for record in records {
            text.push_str(&format!("      - '{record}'\n"));
        }
        let config = config::load(&text, &config::Sources::none()).unwrap();
        Runtime::new(name, &config.resolvers[name])
    }

    /// Serves those members on a socket per scheme: TLS, HTTPS and QUIC, in that order.
    async fn serve_all(members: &[Member], stop: &CancellationToken) -> [std::net::SocketAddr; 3] {
        let mut at = Vec::new();
        for scheme in [Scheme::Tls, Scheme::Https] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            at.push(listener.local_addr().unwrap());
            tokio::spawn(serve(
                listener,
                scheme,
                members.to_vec(),
                crate::app::State::empty(),
                stop.clone(),
            ));
        }
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        at.push(socket.local_addr().unwrap());
        tokio::spawn(serve_quic(socket, members.to_vec(), stop.clone()));
        [at[0], at[1], at[2]]
    }

    /// One message over TLS, as a client asking for that name: the reply, or why there is none.
    async fn over_tls(
        at: std::net::SocketAddr,
        config: &Arc<rustls::ClientConfig>,
        name: &str,
        bytes: &[u8],
    ) -> Result<Vec<u8>, String> {
        let stream = tokio::net::TcpStream::connect(at)
            .await
            .map_err(|error| error.to_string())?;
        let name = rustls::pki_types::ServerName::try_from(name.to_string()).unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(Arc::clone(config))
            .connect(name, stream)
            .await
            .map_err(|error| error.to_string())?;
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(bytes);
        stream
            .write_all(&framed)
            .await
            .map_err(|error| error.to_string())?;
        let mut length = [0u8; 2];
        stream
            .read_exact(&mut length)
            .await
            .map_err(|error| error.to_string())?;
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream
            .read_exact(&mut reply)
            .await
            .map_err(|error| error.to_string())?;
        Ok(reply)
    }

    /// A QUIC client that trusts those certificates.
    fn quic_client(tls: &Arc<rustls::ClientConfig>) -> quinn::Endpoint {
        let mut tls = (**tls).clone();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(tls).unwrap();
        let mut endpoint = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(crypto)));
        endpoint
    }

    /// One message on its own stream, with id zero: the reply, without its length.
    async fn over_quic_stream(connection: &quinn::Connection, query: &Message) -> Vec<u8> {
        let mut query = query.clone();
        query.metadata.id = 0;
        let bytes = query.to_vec().unwrap();
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        send.write_all(&framed).await.unwrap();
        send.finish().unwrap();
        let reply = receive.read_to_end(1 << 17).await.unwrap();
        assert_eq!(
            usize::from(u16::from_be_bytes([reply[0], reply[1]])),
            reply.len() - 2
        );
        reply[2..].to_vec()
    }

    /// An HTTPS client that trusts that listener's certificate, at that name.
    fn https_client(
        folder: &std::path::Path,
        listener: &str,
        name: &str,
        at: std::net::SocketAddr,
        http1: bool,
    ) -> reqwest::Client {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let pem = std::fs::read(folder.join(format!("{listener}.pem"))).unwrap();
        let mut builder = reqwest::Client::builder()
            .tls_certs_only([reqwest::Certificate::from_pem(&pem).unwrap()])
            .resolve(name, at)
            .no_proxy();
        if http1 {
            builder = builder.http1_only();
        }
        builder.build().unwrap()
    }

    /// What a reply says: its first answer, or else its code.
    fn said(reply: &[u8]) -> String {
        let reply = Message::from_vec(reply).unwrap();
        reply.answers.first().map_or_else(
            || format!("{:?}", reply.metadata.response_code),
            |record| record.data.to_string(),
        )
    }

    /// A POST query over HTTPS: its body.
    async fn posted(http: &reqwest::Client, url: &str, bytes: Vec<u8>) -> Bytes {
        let response = http
            .post(url)
            .header("content-type", "application/dns-message")
            .body(bytes)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 200);
        response.bytes().await.unwrap()
    }

    /// Sends that over HTTPS with HTTP/1.1, then stops sending: returns what the server answers
    /// before it closes the connection, which it must do on its own.
    async fn stalled_over_https(sent: &[u8]) -> String {
        let folder = folder(&format!("stalled-{}", sent.len()));
        let name = "dns.lan.example.com";
        let members = vec![member(&folder, "lan", &[name], None)];
        let stop = CancellationToken::new();
        let [_, https, _] = serve_all(&members, &stop).await;
        let stream = tokio::net::TcpStream::connect(https).await.unwrap();
        let mut stream = tokio_rustls::TlsConnector::from(client(&members, &[b"http/1.1"]))
            .connect(
                rustls::pki_types::ServerName::try_from(name).unwrap(),
                stream,
            )
            .await
            .unwrap();
        stream.write_all(sent).await.unwrap();
        // The handshake ran on the real clock; what follows runs on the server's time only.
        tokio::time::pause();
        let answer = crate::web::read_on_a_paused_clock(&mut stream, Duration::from_secs(300))
            .await
            .expect("a stalled client is let go");
        tokio::time::resume();
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn a_client_of_https_that_stalls_is_let_go() {
        // Headers that never end, and a POST body that never ends.
        stalled_over_https(b"GET /dns-query HTTP/1.1\r\nHost: x\r\n").await;
        let answer = stalled_over_https(
            b"POST /dns-query HTTP/1.1\r\nHost: x\r\nContent-Type: application/dns-message\r\nContent-Length: 100\r\n\r\nab",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    }

    #[tokio::test]
    async fn dns_over_quic_has_so_many_connections_at_once_at_the_most() {
        let folder = folder("quic-many");
        let name = "dns.lan.example.com";
        let members = vec![member(&folder, "lan", &[name], None)];
        let stop = CancellationToken::new();
        let [_, _, quic] = serve_all(&members, &stop).await;
        let endpoint = quic_client(&client(&members, &[b"doq"]));
        let mut open = Vec::new();
        for _ in 0..CONNECTIONS {
            open.push(endpoint.connect(quic, name).unwrap().await.unwrap());
        }
        let past = timeout(
            Duration::from_secs(5),
            endpoint.connect(quic, name).unwrap(),
        )
        .await;
        assert!(matches!(past, Ok(Err(_))), "one past them is refused");
        // One that ends frees its slot.
        open.pop().unwrap().close(0u32.into(), b"");
        let mut again = None;
        for _ in 0..50 {
            if let Ok(connection) = endpoint.connect(quic, name).unwrap().await {
                again = Some(connection);
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(again.is_some(), "a place came free");
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn designated_resolvers_are_told_over_https_and_quic_and_not_asked_upstream() {
        let folder = folder("ddr");
        // An upstream server that reports whether it was queried.
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let name = "dns.lan.example.com";
        let mut lan = member(&folder, "lan", &[name], None);
        let runtime = resolver_of("lan", &[], &upstream.local_addr().unwrap().to_string());
        lan.resolver = Some(Arc::clone(&runtime));
        let members = vec![lan];
        let stop = CancellationToken::new();
        let [_, https, quic] = serve_all(&members, &stop).await;
        runtime.set_encrypted(vec![crate::dns::Encrypted {
            entry: "lan".to_string(),
            protocol: resolver::ddr::Protocol::Https,
            at: https,
            every: false,
            allow: Arc::new(vec!["127.0.0.0/8".parse().unwrap()].into()),
            certificate: Arc::clone(&members[0].certificate),
            server_name: None,
        }]);
        let config = client(&members, &[b"doq"]);
        let connection = quic_client(&config)
            .connect(quic, name)
            .unwrap()
            .await
            .unwrap();
        let http = https_client(&folder, "lan", name, https, false);
        let url = format!("https://{name}:{}{PATH}", https.port());
        let mut query = question("_dns.resolver.arpa.", RecordType::SVCB);
        query.metadata.id = 0;
        let told = format!("1 {name}. alpn=h2, port={}", https.port());
        let over_https = said(&posted(&http, &url, query.to_vec().unwrap()).await);
        assert!(over_https.starts_with(&told), "HTTPS: {over_https}");
        let over_quic = said(&over_quic_stream(&connection, &query).await);
        assert!(over_quic.starts_with(&told), "QUIC: {over_quic}");
        let mut buffer = [0u8; 512];
        assert!(
            timeout(Duration::from_millis(300), upstream.recv_from(&mut buffer))
                .await
                .is_err(),
            "nothing went upstream"
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn a_client_outside_the_allow_is_refused_over_tls_https_and_quic_and_nothing_goes_upstream()
     {
        let folder = folder("refused");
        // An upstream server that reports whether it was queried.
        let upstream = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let name = "dns.lan.example.com";
        let mut lan = member(&folder, "lan", &[name], None);
        lan.resolver = Some(resolver_of(
            "lan",
            &[],
            &upstream.local_addr().unwrap().to_string(),
        ));
        lan.dns_allow = Arc::new(vec!["10.0.0.0/8".parse().unwrap()].into());
        let members = vec![lan];
        let stop = CancellationToken::new();
        let [tls, https, quic] = serve_all(&members, &stop).await;
        let config = client(&members, &[b"dot"]);
        let connection = quic_client(&config)
            .connect(quic, name)
            .unwrap()
            .await
            .unwrap();
        let http = https_client(&folder, "lan", name, https, false);
        let url = format!("https://{name}:{}{PATH}", https.port());
        for asked in ["who.test.", "www.example.org."] {
            let query = question(asked, RecordType::TXT);
            let bytes = query.to_vec().unwrap();
            let reply = over_tls(tls, &config, name, &bytes).await.unwrap();
            assert_eq!(said(&reply), "Refused", "TLS, {asked}");
            assert_eq!(
                said(&posted(&http, &url, bytes).await),
                "Refused",
                "HTTPS, {asked}"
            );
            assert_eq!(
                said(&over_quic_stream(&connection, &query).await),
                "Refused",
                "QUIC, {asked}"
            );
        }
        let mut buffer = [0u8; 512];
        assert!(
            timeout(Duration::from_millis(300), upstream.recv_from(&mut buffer))
                .await
                .is_err(),
            "nothing went upstream"
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn the_listeners_of_one_https_port_are_told_apart_by_name_each_with_its_own_allow() {
        let folder = folder("https-shared");
        let mut kids = member(
            &folder,
            "kids",
            &["*.dns.local.example.com"],
            Some("kids.dns.local.example.com"),
        );
        kids.dns_allow = Arc::new(vec!["10.0.0.0/8".parse().unwrap()].into());
        let members = vec![member(&folder, "lan", &["dns.lan.example.com"], None), kids];
        let stop = CancellationToken::new();
        let [tls, https, quic] = serve_all(&members, &stop).await;
        let config = client(&members, &[b"dot"]);
        let query = question("who.test.", RecordType::TXT);
        for (listener, name, told) in [
            ("lan", "dns.lan.example.com", "lan"),
            ("kids", "kids.dns.local.example.com", "Refused"),
        ] {
            let http = https_client(&folder, listener, name, https, false);
            let url = format!("https://{name}:{}{PATH}", https.port());
            assert_eq!(
                said(&posted(&http, &url, query.to_vec().unwrap()).await),
                told,
                "HTTPS, {name}"
            );
            assert_eq!(who(tls, &config, name).await.unwrap(), told, "TLS, {name}");
            let connection = quic_client(&config)
                .connect(quic, name)
                .unwrap()
                .await
                .unwrap();
            assert_eq!(
                said(&over_quic_stream(&connection, &query).await),
                told,
                "QUIC, {name}"
            );
        }
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn an_https_entry_of_the_web_server_too_is_dns_at_its_path_and_the_web_elsewhere() {
        let folder = folder("https-web");
        let name = "dns.lan.example.com";
        let mut lan = member(&folder, "lan", &[name], None);
        lan.web = true;
        let mut refusing = lan.clone();
        refusing.web_allow = Some(Arc::new(vec!["10.0.0.0/8".parse().unwrap()].into()));
        for (members, web_status) in [(vec![lan], 200), (vec![refusing], 403)] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let at = listener.local_addr().unwrap();
            let stop = CancellationToken::new();
            tokio::spawn(serve(
                listener,
                Scheme::Https,
                members,
                crate::app::State::empty(),
                stop.clone(),
            ));
            let http = https_client(&folder, "lan", name, at, false);
            let url = format!("https://{name}:{}", at.port());
            let bytes = question("who.test.", RecordType::TXT).to_vec().unwrap();
            assert_eq!(
                said(&posted(&http, &format!("{url}{PATH}"), bytes).await),
                "lan",
                "DNS, whatever the web server's allow"
            );
            let page = http.get(format!("{url}/status.json")).send().await.unwrap();
            assert_eq!(page.status().as_u16(), web_status);
            if web_status == 200 {
                assert!(
                    page.headers()["content-type"]
                        .to_str()
                        .unwrap()
                        .starts_with("application/json")
                );
            }
            stop.cancel();
        }
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn dns_over_https_bounds_a_body_reads_padding_and_refuses_what_is_no_base64url() {
        let folder = folder("https-messages");
        let name = "dns.lan.example.com";
        let members = vec![member(&folder, "lan", &[name], None)];
        let stop = CancellationToken::new();
        let [_, https, _] = serve_all(&members, &stop).await;
        let http = https_client(&folder, "lan", name, https, false);
        let url = format!("https://{name}:{}{PATH}", https.port());
        let post = |body: Vec<u8>| {
            let request = http
                .post(&url)
                .header("content-type", "application/dns-message")
                .body(body);
            async move { request.send().await.unwrap().status().as_u16() }
        };
        assert_eq!(post(vec![0; 65536]).await, 413, "a body too large");
        let mut response = question("who.test.", RecordType::TXT);
        response.metadata.message_type = hickory_proto::op::MessageType::Response;
        assert_eq!(
            post(response.to_vec().unwrap()).await,
            400,
            "a response is no query"
        );

        let mut query = question("who.test.", RecordType::TXT);
        query.metadata.id = 0;
        let encoded = base64::engine::general_purpose::URL_SAFE.encode(query.to_vec().unwrap());
        assert!(encoded.ends_with('='), "{encoded}");
        let got = http
            .get(format!("{url}?dns={encoded}"))
            .send()
            .await
            .unwrap();
        assert_eq!(got.status().as_u16(), 200, "with its padding");
        assert_eq!(said(&got.bytes().await.unwrap()), "lan");
        let refused = http.get(format!("{url}?dns=!!")).send().await.unwrap();
        assert_eq!(refused.status().as_u16(), 400);
        assert_eq!(
            refused.text().await.unwrap(),
            "dns= is not base64url\n",
            "and not what is no message"
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn a_large_answer_comes_whole_over_https_of_either_version_tls_and_quic() {
        let folder = folder("large");
        let name = "dns.lan.example.com";
        let records: Vec<String> = (0..40)
            .map(|i| format!("big.example.com. TXT \"{i:03} {}\"", "x".repeat(200)))
            .collect();
        // And a forwarded one, which the upstream truncates over UDP and sends whole over TCP.
        let upstream = crate::forward::testing::serve(
            "203.0.113.9",
            60,
            hickory_proto::op::ResponseCode::NoError,
        )
        .await;
        let mut lan = member(&folder, "lan", &[name], None);
        lan.resolver = Some(resolver_of("lan", &records, &upstream.to_string()));
        let members = vec![lan];
        let stop = CancellationToken::new();
        let [tls, https, quic] = serve_all(&members, &stop).await;
        let config = client(&members, &[b"dot"]);
        let connection = quic_client(&config)
            .connect(quic, name)
            .unwrap()
            .await
            .unwrap();
        let url = format!("https://{name}:{}{PATH}", https.port());
        for (asked, count) in [("big.example.com.", 40), ("big.example.org.", 60)] {
            let mut query = question(asked, RecordType::TXT);
            query.set_edns(hickory_proto::op::Edns::new());
            query.metadata.id = 0;
            let bytes = query.to_vec().unwrap();
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&bytes);
            for (http1, version) in [
                (false, reqwest::Version::HTTP_2),
                (true, reqwest::Version::HTTP_11),
            ] {
                let http = https_client(&folder, "lan", name, https, http1);
                for request in [
                    http.get(format!("{url}?dns={encoded}")),
                    http.post(&url)
                        .header("content-type", "application/dns-message")
                        .body(bytes.clone()),
                ] {
                    let response = request.send().await.unwrap();
                    let what = format!("{asked} {version:?}");
                    assert_eq!(
                        (response.status().as_u16(), response.version()),
                        (200, version),
                        "{what}"
                    );
                    let length = response.content_length();
                    let body = response.bytes().await.unwrap();
                    assert!(body.len() > 4096, "{what}: {}", body.len());
                    assert_eq!(length, Some(body.len() as u64), "{what}");
                    assert_eq!(
                        Message::from_vec(&body).unwrap().answers.len(),
                        count,
                        "{what}"
                    );
                }
            }
            let reply = over_tls(tls, &config, name, &bytes).await.unwrap();
            assert_eq!(
                Message::from_vec(&reply).unwrap().answers.len(),
                count,
                "TLS"
            );
            let reply = Message::from_vec(&over_quic_stream(&connection, &query).await).unwrap();
            assert_eq!(reply.answers.len(), count, "QUIC");
        }
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn a_quic_stream_cut_short_is_not_answered_and_its_connection_answers_on() {
        let folder = folder("quic-short");
        let name = "dns.lan.example.com";
        let members = vec![member(&folder, "lan", &[name], None)];
        let stop = CancellationToken::new();
        let [_, _, quic] = serve_all(&members, &stop).await;
        let connection = quic_client(&client(&members, &[]))
            .connect(quic, name)
            .unwrap()
            .await
            .unwrap();
        let bytes = question("who.test.", RecordType::TXT).to_vec().unwrap();
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        // A length larger than what is sent.
        let mut framed = ((bytes.len() + 10) as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        send.write_all(&framed).await.unwrap();
        send.finish().unwrap();
        let read = timeout(Duration::from_secs(5), receive.read_to_end(65537))
            .await
            .expect("the stream ends");
        assert!(
            read.as_ref().map_or(true, Vec::is_empty),
            "nothing is answered: {read:?}"
        );
        let reply = over_quic_stream(&connection, &question("who.test.", RecordType::TXT)).await;
        assert_eq!(said(&reply), "lan");
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn a_quic_query_whose_id_is_not_0_is_not_answered_and_ends_its_connection() {
        let folder = folder("quic-id");
        let name = "dns.lan.example.com";
        let members = vec![member(&folder, "lan", &[name], None)];
        let stop = CancellationToken::new();
        let [_, _, quic] = serve_all(&members, &stop).await;
        let connection = quic_client(&client(&members, &[]))
            .connect(quic, name)
            .unwrap()
            .await
            .unwrap();
        let mut query = question("who.test.", RecordType::TXT);
        query.metadata.id = 7;
        let bytes = query.to_vec().unwrap();
        let (mut send, mut receive) = connection.open_bi().await.unwrap();
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(&bytes);
        send.write_all(&framed).await.unwrap();
        send.finish().unwrap();
        let read = timeout(Duration::from_secs(5), receive.read_to_end(65537))
            .await
            .expect("the stream ends");
        assert!(read.is_err(), "nothing is answered: {read:?}");
        let closed = timeout(Duration::from_secs(5), connection.closed())
            .await
            .expect("the connection is closed");
        assert!(
            matches!(&closed, quinn::ConnectionError::ApplicationClosed(close) if close.error_code == quinn::VarInt::from_u32(2)),
            "with DOQ_PROTOCOL_ERROR: {closed:?}"
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn an_answer_past_65535_bytes_is_sent_truncated_over_tls_https_and_quic() {
        let folder = folder("huge");
        let name = "dns.lan.example.com";
        let records: Vec<String> = (0..330)
            .map(|i| format!("huge.example.com. TXT \"{i:03} {}\"", "x".repeat(200)))
            .collect();
        let mut lan = member(&folder, "lan", &[name], None);
        lan.resolver = Some(resolver_of("lan", &records, "127.0.0.1:1"));
        let members = vec![lan];
        let stop = CancellationToken::new();
        let [tls, https, quic] = serve_all(&members, &stop).await;
        let config = client(&members, &[b"dot"]);
        let query = question("huge.example.com.", RecordType::TXT);
        let bytes = query.to_vec().unwrap();
        let reply = over_tls(tls, &config, name, &bytes)
            .await
            .expect("an answer over TLS");
        assert!(
            Message::from_vec(&reply).unwrap().metadata.truncation,
            "TLS"
        );
        let connection = quic_client(&config)
            .connect(quic, name)
            .unwrap()
            .await
            .unwrap();
        let reply = Message::from_vec(&over_quic_stream(&connection, &query).await).unwrap();
        assert!(reply.metadata.truncation, "QUIC");
        let http = https_client(&folder, "lan", name, https, false);
        let url = format!("https://{name}:{}{PATH}", https.port());
        let body = posted(&http, &url, bytes).await;
        assert!(body.len() <= 65535, "{}", body.len());
        assert!(
            Message::from_vec(&body).unwrap().metadata.truncation,
            "HTTPS"
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    /// A TLS client that trusts the certificates in those files.
    fn believing(files: &[&config::Certificate]) -> Arc<rustls::ClientConfig> {
        use rustls::pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for files in files {
            for der in rustls::pki_types::CertificateDer::pem_file_iter(&files.certificate).unwrap()
            {
                roots.add(der.unwrap()).unwrap();
            }
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"dot".to_vec()];
        Arc::new(config)
    }

    #[tokio::test]
    async fn a_renewed_certificate_is_shown_to_the_next_client_and_one_not_got_yet_to_no_one() {
        let folder = folder("reload");
        let mut lan = member(&folder, "lan", &["old.example.com"], None);
        let files = write(&folder, "lan", &["old.example.com"]);
        lan.certificate = Cert::new("lan", &files).unwrap();
        // One written by something else, such as ACME, not there yet.
        let pending = config::Certificate {
            certificate: folder.join("pending.pem"),
            key: folder.join("pending.key"),
            acme: Some(config::dns::Acme {
                names: vec!["pending.example.com".into()],
                zone: "example.com".into(),
                email: None,
                directory: "https://acme.example/directory".into(),
                root: None,
            }),
        };
        let mut later = member(&folder, "later", &["unused.example.com"], None);
        later.certificate = Cert::new("later", &pending).unwrap();
        assert!(later.certificate.shown().is_none());

        let stop = CancellationToken::new();
        let [tls, _, quic] = serve_all(std::slice::from_ref(&lan), &stop).await;
        let [later_tls, _, later_quic] = serve_all(std::slice::from_ref(&later), &stop).await;
        let bytes = question("who.test.", RecordType::TXT).to_vec().unwrap();

        let new = write(&folder.join("new"), "lan", &["new.example.com"]);
        let config = believing(&[&files, &new]);
        assert!(
            over_tls(tls, &config, "old.example.com", &bytes)
                .await
                .is_ok()
        );
        assert!(
            over_tls(tls, &config, "new.example.com", &bytes)
                .await
                .is_err()
        );
        // The renewal writes its files: the next client gets the new certificate, without a
        // restart.
        let config = believing(&[&new]);
        std::fs::copy(&new.key, &files.key).unwrap();
        std::fs::copy(&new.certificate, &files.certificate).unwrap();
        for file in [&files.key, &files.certificate] {
            std::fs::File::options()
                .write(true)
                .open(file)
                .unwrap()
                .set_modified(std::time::SystemTime::now() + Duration::from_secs(5))
                .unwrap();
        }
        lan.certificate.renew();
        assert_eq!(
            said(
                &over_tls(tls, &config, "new.example.com", &bytes)
                    .await
                    .unwrap()
            ),
            "lan"
        );
        let endpoint = quic_client(&config);
        let connection = endpoint
            .connect(quic, "new.example.com")
            .unwrap()
            .await
            .expect("QUIC shows the new one too");
        assert_eq!(
            said(&over_quic_stream(&connection, &question("who.test.", RecordType::TXT)).await),
            "lan"
        );

        // One not obtained yet ends its connections, then serves once its files are written.
        let got = write(&folder.join("got"), "pending", &["pending.example.com"]);
        let config = believing(&[&got]);
        assert!(
            over_tls(later_tls, &config, "pending.example.com", &bytes)
                .await
                .is_err()
        );
        let endpoint = quic_client(&config);
        assert!(
            endpoint
                .connect(later_quic, "pending.example.com")
                .unwrap()
                .await
                .is_err()
        );
        std::fs::copy(&got.key, &pending.key).unwrap();
        std::fs::copy(&got.certificate, &pending.certificate).unwrap();
        later.certificate.renew();
        let reply = over_tls(later_tls, &config, "pending.example.com", &bytes)
            .await
            .expect("served once the files are written");
        assert_eq!(said(&reply), "later");
        let connection = endpoint
            .connect(later_quic, "pending.example.com")
            .unwrap()
            .await
            .expect("over QUIC too");
        assert_eq!(
            said(&over_quic_stream(&connection, &question("who.test.", RecordType::TXT)).await),
            "later"
        );
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn after_a_stop_the_sockets_no_longer_accept_and_quic_closes_its_connections() {
        let folder = folder("stop");
        let name = "dns.lan.example.com";
        let members = vec![member(&folder, "lan", &[name], None)];
        let stop = CancellationToken::new();
        let [tls, https, quic] = serve_all(&members, &stop).await;
        let connection = quic_client(&client(&members, &[]))
            .connect(quic, name)
            .unwrap()
            .await
            .unwrap();
        assert_eq!(
            said(&over_quic_stream(&connection, &question("who.test.", RecordType::TXT)).await),
            "lan"
        );
        // A TLS connection open at the stop.
        let mut open = tokio::net::TcpStream::connect(tls).await.unwrap();

        stop.cancel();
        timeout(Duration::from_secs(5), connection.closed())
            .await
            .expect("the QUIC connection is closed for its client");
        let mut buffer = [0u8; 1];
        assert_eq!(
            timeout(Duration::from_secs(5), open.read(&mut buffer))
                .await
                .expect("the connection open at the stop ends")
                .unwrap_or(0),
            0
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        for at in [tls, https] {
            assert!(
                tokio::net::TcpStream::connect(at).await.is_err(),
                "{at} accepts no more"
            );
        }
        let mut free = None;
        for _ in 0..50 {
            free = std::net::UdpSocket::bind(quic).ok();
            if free.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(free.is_some(), "the UDP socket of QUIC is free again");
        let _ = std::fs::remove_dir_all(&folder);
    }
}

#[cfg(test)]
mod reaching_tests {
    use super::*;

    fn named(server_name: Option<&str>, certificate: &[&str]) -> Named {
        Named {
            server_name: server_name.map(str::to_string),
            certificate: certificate.iter().map(|name| name.to_string()).collect(),
        }
    }

    #[test]
    fn the_names_that_reach_a_listener_are_those_the_choice_gives_it() {
        let wildcard = ["dns.local.example", "*.dns.local.example"];
        // Two listeners with one certificate, distinguished by their server_name.
        let shared = [
            named(Some("dns.local.example"), &wildcard),
            named(Some("kids.dns.local.example"), &wildcard),
        ];
        assert_eq!(
            reaching(&shared, 0),
            [("dns.local.example".to_string(), true)]
        );
        assert_eq!(
            reaching(&shared, 1),
            [("kids.dns.local.example".to_string(), true)]
        );
        // Without server_name: the names on each one's certificate that no earlier listener takes.
        let own = [
            named(None, &["a.example", "both.example"]),
            named(None, &["b.example", "both.example", "*.b.example"]),
        ];
        assert_eq!(
            reaching(&own, 0),
            [
                ("a.example".to_string(), true),
                ("both.example".to_string(), true)
            ]
        );
        assert_eq!(
            reaching(&own, 1),
            [
                ("b.example".to_string(), true),
                ("*.b.example".to_string(), true)
            ]
        );
        // A server_name its certificate doesn't cover.
        let wrong = [named(Some("other.example"), &["a.example"])];
        assert_eq!(reaching(&wrong, 0), [("other.example".to_string(), false)]);
        // Each name shown selects its listener, through the server's own choice.
        for listeners in [&shared[..], &own[..], &wrong[..]] {
            for at in 0..listeners.len() {
                for (name, _) in reaching(listeners, at) {
                    let asked = name.replace('*', "any");
                    assert_eq!(pick(listeners, Some(&asked)), at, "{name}");
                }
            }
            assert_eq!(pick(listeners, None), 0, "no name is the first's");
        }
    }
}
