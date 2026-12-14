//! Querying the upstream servers: each in turn, with two seconds each, until one answers. A server
//! is queried over plain DNS, TLS or HTTPS, as written.

use std::net::{IpAddr, SocketAddr};
// A 64-bit counter where the processor has no 64-bit atomics, such as ARMv5.
use portable_atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use config::{Transport, Upstream, UpstreamHost};
use resolver::Message;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::{Instant, timeout};
use tracing::{debug, warn};

/// How long each server has to answer.
const EACH: Duration = Duration::from_secs(2);
/// The shortest and longest time the addresses found for a host name are kept.
const KEPT_LEAST: Duration = Duration::from_secs(60);
const KEPT_MOST: Duration = Duration::from_secs(3600);
/// How long until the bootstrap servers are asked again about a name they didn't resolve.
const ASK_AGAIN: Duration = Duration::from_secs(10);

/// The addresses found for a server given by host name.
#[derive(Default)]
struct Found {
    addresses: Vec<IpAddr>,
    /// When they are looked up again.
    until: Option<Instant>,
    /// Whether the last lookup failed: a failure is warned about once, until a lookup succeeds
    /// again.
    failing: bool,
    /// Whether a query is looking them up now: the others carry on with what was found.
    looking: bool,
}

/// Lets the next query do the lookup when the one doing it finishes or is cancelled.
struct Looking<'a>(&'a Mutex<Found>);

impl Drop for Looking<'_> {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .looking = false;
    }
}

/// How long a connection kept open to a server may wait for the next query.
const KEPT_OPEN: Duration = Duration::from_secs(30);
/// The block size an encrypted query is padded to, as RFC 8467 recommends, so its size reveals less
/// about the name.
const PADDED_TO: usize = 128;

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

struct Server {
    upstream: Upstream,
    found: Mutex<Found>,
    failures: AtomicU64,
    /// Idle TLS connections waiting for a next query, each with when it was last used: each carries
    /// one query at a time.
    idle: Mutex<Vec<(TlsStream, Instant)>>,
    /// The HTTPS client, built for the addresses it connects to.
    https: Mutex<Option<(Vec<SocketAddr>, reqwest::Client)>>,
}

/// The upstream servers of a resolver.
pub struct Forwarder {
    servers: Vec<Server>,
    bootstrap: Vec<SocketAddr>,
    /// How encrypted servers are verified: against the system's trusted certificates, for the host
    /// as written.
    tls: Option<Arc<rustls::ClientConfig>>,
}

/// A query as sent to an encrypted server: padded, when it has EDNS to carry the padding.
fn padded(question: &Message) -> Result<Vec<u8>, String> {
    use hickory_proto::rr::rdata::opt::EdnsOption;
    let plain = question.to_vec().map_err(|error| error.to_string())?;
    if question.edns.is_none() {
        return Ok(plain);
    }
    // The option itself takes four bytes.
    let padding = (PADDED_TO - (plain.len() + 4) % PADDED_TO) % PADDED_TO;
    let mut padded = question.clone();
    if let Some(edns) = &mut padded.edns {
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, vec![0; padding]));
    }
    padded.to_vec().map_err(|error| error.to_string())
}

/// One query and its answer over a connection, each prefixed with its length.
async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    stream: &mut S,
    bytes: &[u8],
) -> std::io::Result<Vec<u8>> {
    let length = u16::try_from(bytes.len())
        .map_err(|_| std::io::Error::other("the question is too long"))?;
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(bytes);
    stream.write_all(&framed).await?;
    let mut length = [0u8; 2];
    stream.read_exact(&mut length).await?;
    let mut whole = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut whole).await?;
    Ok(whole)
}

/// An unguessable number, for a query's id.
fn new_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish() as u16
}

/// Whether an answer belongs to this query: by its id, name and type.
fn answers(answer: &Message, question: &Message) -> bool {
    use hickory_proto::op::MessageType;
    answer.metadata.id == question.metadata.id
        && answer.metadata.message_type == MessageType::Response
        && match (answer.queries.first(), question.queries.first()) {
            (Some(theirs), Some(ours)) => {
                theirs.name() == ours.name() && theirs.query_type() == ours.query_type()
            }
            // A failure may come without the question section.
            (None, _) => answer.answers.is_empty(),
            _ => false,
        }
}

/// Queries one server at one address: over UDP, then again over TCP if the answer doesn't fit.
async fn ask_at(server: SocketAddr, question: &Message) -> Result<Message, String> {
    let bytes = question.to_vec().map_err(|error| error.to_string())?;
    let local: SocketAddr = if server.is_ipv6() {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    // A dedicated socket on a system-chosen port, connected, so answers from other addresses are
    // not read.
    let socket = UdpSocket::bind(local)
        .await
        .map_err(|error| error.to_string())?;
    socket
        .connect(server)
        .await
        .map_err(|error| error.to_string())?;
    socket
        .send(&bytes)
        .await
        .map_err(|error| error.to_string())?;
    let mut buffer = vec![0u8; 4096];
    let answer = loop {
        let length = socket
            .recv(&mut buffer)
            .await
            .map_err(|error| error.to_string())?;
        // Anything that isn't an answer to this query is ignored, and the wait goes on.
        match Message::from_vec(&buffer[..length]) {
            Ok(answer) if answers(&answer, question) => break answer,
            _ => {}
        }
    };
    if !answer.metadata.truncation {
        return Ok(answer);
    }
    let mut stream = TcpStream::connect(server)
        .await
        .map_err(|error| format!("over TCP: {error}"))?;
    let length = u16::try_from(bytes.len()).map_err(|_| "the question is too long".to_string())?;
    let mut framed = length.to_be_bytes().to_vec();
    framed.extend_from_slice(&bytes);
    stream
        .write_all(&framed)
        .await
        .map_err(|error| format!("over TCP: {error}"))?;
    let mut length = [0u8; 2];
    stream
        .read_exact(&mut length)
        .await
        .map_err(|error| format!("over TCP: {error}"))?;
    let mut whole = vec![0u8; usize::from(u16::from_be_bytes(length))];
    stream
        .read_exact(&mut whole)
        .await
        .map_err(|error| format!("over TCP: {error}"))?;
    match Message::from_vec(&whole) {
        Ok(answer) if answers(&answer, question) => Ok(answer),
        Ok(_) => Err("over TCP: it answered a different question".into()),
        Err(error) => Err(format!("over TCP: its answer isn't a DNS message: {error}")),
    }
}

/// Queries a server within its time limit. An answer with an extended code, such as for an unknown
/// EDNS version, is about this resolver's own query, not the client's, so it counts as no answer.
pub(crate) async fn ask(server: SocketAddr, question: &Message) -> Result<Message, String> {
    match timeout(EACH, ask_at(server, question)).await {
        Ok(Ok(answer)) if u16::from(answer.metadata.response_code) > 15 => {
            Err(format!("it answered {}", answer.metadata.response_code))
        }
        Ok(result) => result,
        Err(_) => Err(format!("no answer within {} seconds", EACH.as_secs())),
    }
}

impl Forwarder {
    pub fn new(upstream: &[Upstream], bootstrap: &[SocketAddr]) -> Self {
        Self {
            servers: upstream
                .iter()
                .map(|upstream| Server {
                    upstream: upstream.clone(),
                    found: Mutex::default(),
                    failures: AtomicU64::new(0),
                    idle: Mutex::default(),
                    https: Mutex::default(),
                })
                .collect(),
            bootstrap: bootstrap.to_vec(),
            tls: Some(routers::tls::trusted()),
        }
    }

    /// The same, with a different way to verify encrypted servers: for tests, whose servers have
    /// certificates nobody else trusts.
    pub fn checked_by(mut self, tls: Arc<rustls::ClientConfig>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// The name a server's certificate must cover: the host as written.
    fn name_of(server: &Server) -> Result<rustls::pki_types::ServerName<'static>, String> {
        match &server.upstream.host {
            UpstreamHost::Address(ip) => Ok(rustls::pki_types::ServerName::IpAddress((*ip).into())),
            UpstreamHost::Name(name) => rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|error| error.to_string()),
        }
    }

    /// Queries a server over TLS, on a kept connection or a new one. If the server closed a kept
    /// one meanwhile, the query fails on it, and is sent again on a new connection.
    async fn over_tls(
        &self,
        server: &Server,
        address: SocketAddr,
        question: &Message,
    ) -> Result<Message, String> {
        let bytes = padded(question)?;
        let read = |whole: Vec<u8>| match Message::from_vec(&whole) {
            Ok(answer) if answers(&answer, question) => Ok(answer),
            Ok(_) => Err("it answered a different question".to_string()),
            Err(error) => Err(format!("its answer isn't a DNS message: {error}")),
        };
        // At most as many connections are kept as there were concurrent queries at the peak, and
        // those older than KEPT_OPEN are dropped at the server's next query.
        let kept = {
            let mut idle = server.idle.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            idle.retain(|(_, used)| now.duration_since(*used) < KEPT_OPEN);
            idle.pop()
        };
        // A kept connection that went silent, such as behind a firewall that forgot it, gets its
        // own time limit, and the new one gets its own.
        if let Some((mut stream, _)) = kept
            && let Ok(Ok(whole)) = timeout(EACH, exchange(&mut stream, &bytes)).await
        {
            // Kept again only if what it read was this query's answer: one out of step would give
            // every later query the previous one's answer.
            let answer = read(whole)?;
            server
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((stream, Instant::now()));
            return Ok(answer);
        }
        let mut config = (**self
            .tls
            .as_ref()
            .ok_or("can't set up TLS: can't read the system's trusted certificates")?)
        .clone();
        config.alpn_protocols = vec![b"dot".to_vec()];
        let name = Self::name_of(server)?;
        let new = async {
            let tcp = TcpStream::connect(address)
                .await
                .map_err(|error| error.to_string())?;
            let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .map_err(|error| {
                    format!("its certificate isn't trusted, or TLS failed: {error}")
                })?;
            let whole = exchange(&mut stream, &bytes)
                .await
                .map_err(|error| error.to_string())?;
            Ok::<_, String>((stream, whole))
        };
        let (stream, whole) = timeout(EACH, new)
            .await
            .map_err(|_| format!("no answer within {} seconds", EACH.as_secs()))??;
        let answer = read(whole)?;
        server
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((stream, Instant::now()));
        Ok(answer)
    }

    /// Queries a server over HTTPS, per RFC 8484: a POST of the message, only to the addresses
    /// found, with no proxy and no redirects.
    async fn over_https(
        &self,
        server: &Server,
        addresses: &[SocketAddr],
        path: &str,
        question: &Message,
    ) -> Result<Message, String> {
        let host = match &server.upstream.host {
            UpstreamHost::Address(IpAddr::V6(ip)) => format!("[{ip}]"),
            UpstreamHost::Address(ip) => ip.to_string(),
            UpstreamHost::Name(name) => name.clone(),
        };
        let client = {
            let mut made = server.https.lock().unwrap_or_else(PoisonError::into_inner);
            match &*made {
                Some((of, client)) if of == addresses => client.clone(),
                _ => {
                    let tls = self
                        .tls
                        .as_ref()
                        .ok_or("can't set up TLS: can't read the system's trusted certificates")?;
                    // HTTP/2 where the server supports it; some support only that.
                    let mut over_http = (**tls).clone();
                    over_http.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
                    let mut builder = reqwest::Client::builder()
                        .no_proxy()
                        .redirect(reqwest::redirect::Policy::none())
                        .pool_idle_timeout(KEPT_OPEN)
                        .tls_backend_preconfigured(over_http);
                    if let UpstreamHost::Name(name) = &server.upstream.host {
                        builder = builder.resolve_to_addrs(name, addresses);
                    }
                    let client = builder
                        .build()
                        .map_err(|error| format!("can't create the HTTPS client: {error}"))?;
                    *made = Some((addresses.to_vec(), client.clone()));
                    client
                }
            }
        };
        // A query's id over HTTPS is zero, so the same query is the same bytes.
        let mut zero = question.clone();
        zero.metadata.id = 0;
        let url = format!("https://{host}:{}{path}", server.upstream.port);
        let plain = |error: reqwest::Error| {
            let error = error.without_url();
            let mut said = error.to_string();
            let mut cause = std::error::Error::source(&error);
            while let Some(inner) = cause {
                said = format!("{said}: {inner}");
                cause = inner.source();
            }
            said
        };
        let mut response = client
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(padded(&zero)?)
            .send()
            .await
            .map_err(plain)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(format!("it answered HTTP {}", response.status().as_u16()));
        }
        // A message is at most 65535 bytes: a longer body is not read truncated.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(plain)? {
            body.extend_from_slice(&chunk);
            if body.len() > usize::from(u16::MAX) {
                return Err("it answered with more than one message".to_string());
            }
        }
        // Over HTTPS the id is 0, but the answer must still match the query's name and type, as on
        // the other transports.
        match Message::from_vec(&body) {
            Ok(answer) if answers(&answer, &zero) => Ok(answer),
            Ok(_) => Err("it answered a different question".to_string()),
            Err(error) => Err(format!("its answer isn't a DNS message: {error}")),
        }
    }

    /// Queries a server at one of its addresses, over its written transport, within its time limit.
    /// An answer with an extended code is about this resolver's own query, so it counts as no
    /// answer.
    async fn ask_server(
        &self,
        server: &Server,
        address: SocketAddr,
        all: &[SocketAddr],
        question: &Message,
    ) -> Result<Message, String> {
        let asked = async {
            match &server.upstream.transport {
                Transport::Plain => ask_at(address, question).await,
                Transport::Tls => self.over_tls(server, address, question).await,
                Transport::Https(path) => self.over_https(server, all, path, question).await,
            }
        };
        // Over TLS, a kept connection and a new one each get their own time limit.
        let within = match server.upstream.transport {
            Transport::Tls => EACH * 2,
            _ => EACH,
        };
        match timeout(within, asked).await {
            Ok(Ok(answer)) if u16::from(answer.metadata.response_code) > 15 => {
                Err(format!("it answered {}", answer.metadata.response_code))
            }
            Ok(result) => result,
            Err(_) => Err(format!("no answer within {} seconds", within.as_secs())),
        }
    }

    /// A host name's addresses, from the bootstrap servers: IPv4 and IPv6, with how long the
    /// answers say to keep them.
    async fn look_up(&self, host: &str) -> (Vec<IpAddr>, Duration) {
        use hickory_proto::op::{MessageType, OpCode, Query, ResponseCode};
        use hickory_proto::rr::{Name, RData, RecordType};
        let mut addresses = Vec::new();
        let mut shortest: Option<u32> = None;
        let Ok(name) = Name::from_ascii(format!("{}.", host.trim_end_matches('.'))) else {
            return (addresses, ASK_AGAIN);
        };
        for kind in [RecordType::A, RecordType::AAAA] {
            let mut question = Message::new(new_id(), MessageType::Query, OpCode::Query);
            question.metadata.recursion_desired = true;
            question.add_query(Query::query(name.clone(), kind));
            for server in &self.bootstrap {
                match ask(*server, &question).await {
                    Ok(answer) if answer.metadata.response_code == ResponseCode::NoError => {
                        for record in &answer.answers {
                            let ip = match &record.data {
                                RData::A(a) => IpAddr::V4(a.0),
                                RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                                _ => continue,
                            };
                            addresses.push(ip);
                            shortest = Some(shortest.map_or(record.ttl, |ttl| ttl.min(record.ttl)));
                        }
                        break;
                    }
                    Ok(answer) => {
                        debug!(%server, host, "a bootstrap server answered {}", answer.metadata.response_code)
                    }
                    Err(error) => {
                        debug!(%server, host, "a bootstrap server didn't return the addresses: {error}")
                    }
                }
            }
        }
        if addresses.is_empty() {
            return (addresses, ASK_AGAIN);
        }
        let kept =
            Duration::from_secs(u64::from(shortest.unwrap_or(0))).clamp(KEPT_LEAST, KEPT_MOST);
        (addresses, kept)
    }

    /// Where a server is now: the written address, or those found for its host name.
    async fn addresses(&self, server: &Server) -> Vec<SocketAddr> {
        let host = match &server.upstream.host {
            UpstreamHost::Address(ip) => return vec![SocketAddr::new(*ip, server.upstream.port)],
            UpstreamHost::Name(host) => host,
        };
        let due = {
            let mut found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
            // One query does the lookup at a time. Meanwhile the others carry on with what was
            // found, and wait for it only when nothing has been found yet.
            let due = found.until.is_none_or(|until| until <= Instant::now())
                && (!found.looking || found.addresses.is_empty());
            if due {
                found.looking = true;
            }
            due
        };
        // `until` is set only once the lookup returns: a lookup cancelled with its query leaves the
        // addresses due, and the next query looks them up.
        if due {
            let _looking = Looking(&server.found);
            let (addresses, kept) = self.look_up(host).await;
            let mut found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
            if addresses.is_empty() {
                if !found.failing {
                    found.failing = true;
                    warn!(upstream = %server.upstream.written, "the bootstrap servers didn't return the addresses of {host}: asking again every {} seconds, using the previous addresses meanwhile", ASK_AGAIN.as_secs());
                }
            } else {
                found.addresses = addresses;
                found.failing = false;
            }
            // From the end of the lookup, so one longer than ASK_AGAIN isn't repeated at once.
            found.until = Some(Instant::now() + kept);
        }
        let found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
        found
            .addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, server.upstream.port))
            .collect()
    }

    /// Queries the servers in order, and returns the first answer, whatever its code. None when no
    /// server answers.
    pub async fn ask(&self, question: &Message) -> Option<Message> {
        let mut question = question.clone();
        for server in &self.servers {
            // A server whose addresses were never found is skipped, like one that is down.
            let all = self.addresses(server).await;
            // A failure counts per query that no address of the server answered, not per address.
            let mut tried = false;
            for address in &all {
                tried = true;
                let address = *address;
                question.metadata.id = new_id();
                match self.ask_server(server, address, &all, &question).await {
                    Ok(answer) => return Some(answer),
                    Err(error) => {
                        debug!(upstream = %server.upstream.written, %address, "an upstream server didn't answer: {error}");
                    }
                }
                // Over HTTPS the client tries every address itself, so one attempt covers them all.
                if matches!(server.upstream.transport, Transport::Https(_)) {
                    break;
                }
            }
            if tried {
                server.failures.fetch_add(1, Ordering::Relaxed);
            }
        }
        None
    }

    /// Each server as displayed, with how many queries it didn't answer, and the addresses found
    /// for one given by host name.
    pub fn status(&self) -> Vec<(String, u64, Vec<IpAddr>)> {
        let upstream: Vec<Upstream> = self.servers.iter().map(|s| s.upstream.clone()).collect();
        self.servers
            .iter()
            .zip(config::dns::shown(&upstream))
            .map(|(server, shown)| {
                let found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
                (
                    shown,
                    server.failures.load(Ordering::Relaxed),
                    found.addresses.clone(),
                )
            })
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use hickory_proto::op::{MessageType, OpCode, ResponseCode};
    use hickory_proto::rr::rdata::{A, TXT};
    use hickory_proto::rr::{RData, Record, RecordType};
    use tokio::net::TcpListener;

    use super::*;

    /// A UDP socket and a TCP socket on the same port. The system picks a port free for UDP, which
    /// another test may hold for TCP; then another is requested.
    pub async fn udp_and_tcp() -> (UdpSocket, TcpListener, SocketAddr) {
        for _ in 0..100 {
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let at = udp.local_addr().unwrap();
            match TcpListener::bind(at).await {
                Ok(tcp) => return (udp, tcp, at),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => panic!("{at}: {error}"),
            }
        }
        panic!("no port is free for both UDP and TCP");
    }

    /// A server that answers every A query with that address, and a TXT query with a text of each
    /// of those lengths: truncated over UDP when they don't fit in 512 bytes, and whole over TCP.
    /// `code` is the response code it uses.
    pub async fn serve(address: &'static str, texts: usize, code: ResponseCode) -> SocketAddr {
        let (udp, tcp, at) = udp_and_tcp().await;
        let answer = move |bytes: &[u8], limit: Option<usize>| -> Vec<u8> {
            let question = Message::from_vec(bytes).unwrap();
            let asked = question.queries[0].clone();
            let mut answer =
                Message::new(question.metadata.id, MessageType::Response, OpCode::Query);
            answer.metadata.response_code = code;
            answer.add_query(asked.clone());
            // A code above 15 has its high bits in EDNS.
            if u16::from(code) > 15 {
                answer.set_edns(hickory_proto::op::Edns::new());
            }
            if code == ResponseCode::NoError {
                match asked.query_type() {
                    RecordType::A => {
                        answer.add_answer(Record::from_rdata(
                            asked.name().clone(),
                            300,
                            RData::A(A(address.parse().unwrap())),
                        ));
                    }
                    RecordType::TXT => {
                        for i in 0..texts {
                            let text =
                                TXT::try_new([format!("{i:0>100}").into_bytes()].into_iter())
                                    .unwrap();
                            answer.add_answer(Record::from_rdata(
                                asked.name().clone(),
                                300,
                                RData::TXT(text),
                            ));
                        }
                    }
                    _ => {}
                }
            }
            resolver::wire(&answer, limit)
        };
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((length, from)) = udp.recv_from(&mut buffer).await {
                let _ = udp
                    .send_to(&answer(&buffer[..length], Some(512)), from)
                    .await;
            }
        });
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let mut length = [0u8; 2];
                if stream.read_exact(&mut length).await.is_err() {
                    continue;
                }
                let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(length))];
                if stream.read_exact(&mut bytes).await.is_err() {
                    continue;
                }
                let reply = answer(&bytes, None);
                let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                framed.extend_from_slice(&reply);
                let _ = stream.write_all(&framed).await;
            }
        });
        at
    }

    pub fn upstream(at: SocketAddr) -> Upstream {
        Upstream {
            host: UpstreamHost::Address(at.ip()),
            port: at.port(),
            transport: config::Transport::Plain,
            written: at.to_string(),
        }
    }

    pub fn question(name: &str, kind: RecordType) -> Message {
        use hickory_proto::op::Query;
        use hickory_proto::rr::Name;
        let mut question = Message::new(1, MessageType::Query, OpCode::Query);
        question.metadata.recursion_desired = true;
        question.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        question
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::RecordType;

    use super::testing::{question, serve, upstream};
    use super::*;

    #[tokio::test]
    async fn the_servers_are_asked_in_order_and_the_first_answer_is_the_answer() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = serve("203.0.113.1", 0, ResponseCode::NXDomain).await;
        let second = serve("203.0.113.2", 0, ResponseCode::NoError).await;
        let forwarder = Forwarder::new(
            &[
                upstream(silent.local_addr().unwrap()),
                upstream(first),
                upstream(second),
            ],
            &[],
        );
        let start = std::time::Instant::now();
        let answer = forwarder
            .ask(&question("www.example.org.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(
            answer.metadata.response_code,
            ResponseCode::NXDomain,
            "whatever its code"
        );
        assert!(
            start.elapsed() >= Duration::from_secs(2) && start.elapsed() < Duration::from_secs(4),
            "{:?}",
            start.elapsed()
        );
        let failures: Vec<u64> = forwarder
            .status()
            .iter()
            .map(|(_, failures, _)| *failures)
            .collect();
        assert_eq!(failures, [1, 0, 0]);

        // A code about the resolver's own query is no answer: the next server is asked.
        let versioned = serve("203.0.113.1", 0, ResponseCode::BADVERS).await;
        let forwarder = Forwarder::new(&[upstream(versioned), upstream(second)], &[]);
        let answer = forwarder
            .ask(&question("www.example.org.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(answer.answers.len(), 1);
        let none = Forwarder::new(&[upstream(versioned)], &[]);
        assert!(
            none.ask(&question("www.example.org.", RecordType::A))
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn an_answer_that_does_not_fit_udp_is_asked_again_over_tcp() {
        let server = serve("203.0.113.1", 20, ResponseCode::NoError).await;
        let forwarder = Forwarder::new(&[upstream(server)], &[]);
        let answer = forwarder
            .ask(&question("big.example.org.", RecordType::TXT))
            .await
            .unwrap();
        assert!(!answer.metadata.truncation);
        assert_eq!(answer.answers.len(), 20);
    }

    #[tokio::test]
    async fn a_server_given_by_name_is_looked_up_by_the_bootstrap_servers_alone() {
        // The bootstrap server says where the upstream is: on this machine.
        let bootstrap = serve("127.0.0.1", 0, ResponseCode::NoError).await;
        let server = serve("203.0.113.7", 0, ResponseCode::NoError).await;
        let by_name = Upstream {
            host: UpstreamHost::Name("dns.example.net".into()),
            port: server.port(),
            transport: config::Transport::Plain,
            written: "dns.example.net".into(),
        };
        let forwarder = Forwarder::new(std::slice::from_ref(&by_name), &[bootstrap]);
        let answer = forwarder
            .ask(&question("www.example.org.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(answer.answers[0].data.to_string(), "203.0.113.7");
        assert_eq!(
            forwarder.status()[0].2,
            ["127.0.0.1".parse::<IpAddr>().unwrap()]
        );

        // One whose addresses aren't found is skipped.
        let nowhere = serve("127.0.0.1", 0, ResponseCode::ServFail).await;
        let forwarder = Forwarder::new(&[by_name, upstream(server)], &[nowhere]);
        assert!(
            forwarder
                .ask(&question("www.example.org.", RecordType::A))
                .await
                .is_some()
        );
        assert!(forwarder.status()[0].2.is_empty());
    }

    /// A resolver served over TLS and HTTPS, with a certificate for those names, which answers
    /// `who.test. TXT upstream`. Returns where it is, and how a client can trust it.
    async fn encrypted(
        of: &str,
        names: &[&str],
    ) -> (
        SocketAddr,
        SocketAddr,
        Arc<rustls::ClientConfig>,
        tokio_util::sync::CancellationToken,
    ) {
        use crate::certs::testing::{folder, write};
        let text = "listeners:\n  l:\n    listen: dns://127.0.0.1\nresolvers:\n  r:\n    listeners: [l]\n    upstream: 127.0.0.1:1\n    records:\n      - who.test. TXT upstream\n";
        let config = config::load(text, &config::Sources::none()).unwrap();
        let folder = folder(of);
        let certificate = crate::certs::Cert::new("up", &write(&folder, "up", names)).unwrap();
        let member = crate::encrypted::Member {
            listener: "up".into(),
            server_name: None,
            certificate: Arc::clone(&certificate),
            resolver: Some(crate::dns::Runtime::new("r", &config.resolvers["r"])),
            dns_allow: Arc::new(vec!["127.0.0.0/8".parse().unwrap()].into()),
            web: false,
            web_allow: None,
        };
        let stop = tokio_util::sync::CancellationToken::new();
        let mut at = Vec::new();
        for scheme in [config::Scheme::Tls, config::Scheme::Https] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            at.push(listener.local_addr().unwrap());
            tokio::spawn(crate::encrypted::serve(
                listener,
                scheme,
                vec![member.clone()],
                crate::app::State::empty(),
                stop.clone(),
            ));
        }
        let mut roots = rustls::RootCertStore::empty();
        roots
            .add(certificate.shown().unwrap().key.cert[0].clone())
            .unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let believed = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let _ = std::fs::remove_dir_all(&folder);
        (at[0], at[1], Arc::new(believed), stop)
    }

    fn written(text: &str, host: UpstreamHost, port: u16, transport: Transport) -> Upstream {
        Upstream {
            host,
            port,
            transport,
            written: text.to_string(),
        }
    }

    #[tokio::test]
    async fn a_server_is_asked_over_tls_on_a_connection_that_is_kept() {
        let (tls, _, believed, stop) = encrypted("up-tls", &["127.0.0.1", "dns.example.net"]).await;
        let by_address = written(
            "tls://127.0.0.1",
            UpstreamHost::Address(tls.ip()),
            tls.port(),
            Transport::Tls,
        );
        let forwarder = Forwarder::new(&[by_address], &[]).checked_by(Arc::clone(&believed));
        for _ in 0..3 {
            let answer = forwarder
                .ask(&question("who.test.", RecordType::TXT))
                .await
                .unwrap();
            assert_eq!(answer.answers[0].data.to_string(), "upstream");
        }
        assert_eq!(
            forwarder.servers[0].idle.lock().unwrap().len(),
            1,
            "one connection, used again"
        );

        // The server closes it meanwhile: the query is sent again on a new connection.
        stop.cancel();
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (again, _, believed, _stop) = encrypted("up-tls-again", &["127.0.0.1"]).await;
        let moved = Forwarder::new(
            &[written(
                "tls://127.0.0.1",
                UpstreamHost::Address(again.ip()),
                again.port(),
                Transport::Tls,
            )],
            &[],
        )
        .checked_by(believed);
        moved.servers[0]
            .idle
            .lock()
            .unwrap()
            .extend(forwarder.servers[0].idle.lock().unwrap().drain(..));
        assert!(
            moved
                .ask(&question("who.test.", RecordType::TXT))
                .await
                .is_some()
        );
        assert_eq!(moved.status()[0].1, 0, "no failure is counted");
    }

    #[tokio::test]
    async fn a_certificate_that_is_not_for_the_host_as_written_is_not_believed() {
        let (tls, https, believed, _stop) = encrypted("up-name", &["dns.example.net"]).await;
        // By its address, which the certificate doesn't cover.
        let by_address = written(
            "tls://127.0.0.1",
            UpstreamHost::Address(tls.ip()),
            tls.port(),
            Transport::Tls,
        );
        let forwarder = Forwarder::new(&[by_address], &[]).checked_by(Arc::clone(&believed));
        assert!(
            forwarder
                .ask(&question("who.test.", RecordType::TXT))
                .await
                .is_none()
        );
        assert_eq!(forwarder.status()[0].1, 1);

        // By its name, whose address the bootstrap server gives: over TLS and HTTPS.
        let bootstrap = serve("127.0.0.1", 0, ResponseCode::NoError).await;
        let name = UpstreamHost::Name("dns.example.net".into());
        for server in [
            written(
                "tls://dns.example.net",
                name.clone(),
                tls.port(),
                Transport::Tls,
            ),
            written(
                "https://dns.example.net/dns-query",
                name.clone(),
                https.port(),
                Transport::Https("/dns-query".into()),
            ),
        ] {
            let forwarder = Forwarder::new(std::slice::from_ref(&server), &[bootstrap])
                .checked_by(Arc::clone(&believed));
            let answer = forwarder
                .ask(&question("who.test.", RecordType::TXT))
                .await
                .unwrap_or_else(|| panic!("{} did not answer", server.written));
            assert_eq!(
                answer.answers[0].data.to_string(),
                "upstream",
                "{}",
                server.written
            );
            assert!(
                forwarder
                    .ask(&question("who.test.", RecordType::TXT))
                    .await
                    .is_some(),
                "and again"
            );
        }
        // It doesn't answer at another path.
        let wrong = written(
            "https://dns.example.net/other",
            name,
            https.port(),
            Transport::Https("/other".into()),
        );
        let forwarder = Forwarder::new(&[wrong], &[bootstrap]).checked_by(believed);
        assert!(
            forwarder
                .ask(&question("who.test.", RecordType::TXT))
                .await
                .is_none()
        );
    }

    #[test]
    fn an_encrypted_question_is_padded_when_it_has_edns() {
        let plain = question("www.example.org.", RecordType::A);
        assert_eq!(
            padded(&plain).unwrap(),
            plain.to_vec().unwrap(),
            "without EDNS there is nowhere to pad"
        );
        for name in [
            "a.example.",
            "www.example.org.",
            "a-much-longer-name-than-the-others.subdomain.example.org.",
        ] {
            let mut with = question(name, RecordType::AAAA);
            with.set_edns(hickory_proto::op::Edns::new());
            let bytes = padded(&with).unwrap();
            assert_eq!(bytes.len() % 128, 0, "{name}: {}", bytes.len());
            assert!(Message::from_vec(&bytes).is_ok());
        }
    }

    #[tokio::test]
    async fn a_server_that_echoes_the_question_or_answers_another_is_no_answer() {
        use hickory_proto::op::MessageType;
        // It echoes the query back unchanged, then sends an answer with another id, then one for
        // another question: none of them is the answer.
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = echo.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((length, from)) = echo.recv_from(&mut buffer).await {
                let _ = echo.send_to(&buffer[..length], from).await;
                let asked = Message::from_vec(&buffer[..length]).unwrap();
                let mut other = asked.clone();
                other.metadata.message_type = MessageType::Response;
                other.metadata.id = asked.metadata.id.wrapping_add(1);
                let _ = echo.send_to(&other.to_vec().unwrap(), from).await;
                let mut elsewhere = question("bank.example.", RecordType::A);
                elsewhere.metadata.id = asked.metadata.id;
                elsewhere.metadata.message_type = MessageType::Response;
                let _ = echo.send_to(&elsewhere.to_vec().unwrap(), from).await;
            }
        });
        let good = serve("203.0.113.2", 0, ResponseCode::NoError).await;
        let forwarder = Forwarder::new(&[upstream(at), upstream(good)], &[]);
        let answer = forwarder
            .ask(&question("www.example.org.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(answer.answers[0].data.to_string(), "203.0.113.2");
        assert_eq!(forwarder.status()[0].1, 1, "a failure of the echo");
        let alone = Forwarder::new(&[upstream(at)], &[]);
        assert!(
            alone
                .ask(&question("www.example.org.", RecordType::A))
                .await
                .is_none()
        );
    }

    /// A bootstrap server that counts the queries of each type, and answers A with 127.0.0.1 and
    /// that TTL, or fails while `failing` is set.
    async fn counted(
        ttl: u32,
    ) -> (
        SocketAddr,
        Arc<[AtomicU64; 2]>,
        Arc<std::sync::atomic::AtomicBool>,
    ) {
        use hickory_proto::op::MessageType;
        use hickory_proto::rr::rdata::A;
        use hickory_proto::rr::{RData, Record};
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = socket.local_addr().unwrap();
        let counts = Arc::new([AtomicU64::new(0), AtomicU64::new(0)]);
        let failing = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (counted, fails) = (counts.clone(), failing.clone());
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let asked = Message::from_vec(&buffer[..length]).unwrap();
                let query = asked.queries[0].clone();
                let mut answer = asked.clone();
                answer.metadata.message_type = MessageType::Response;
                if fails.load(Ordering::Relaxed) {
                    answer.metadata.response_code = ResponseCode::ServFail;
                } else if query.query_type() == RecordType::A {
                    counted[0].fetch_add(1, Ordering::Relaxed);
                    answer.add_answer(Record::from_rdata(
                        query.name().clone(),
                        ttl,
                        RData::A(A("127.0.0.1".parse().unwrap())),
                    ));
                } else {
                    counted[1].fetch_add(1, Ordering::Relaxed);
                }
                let _ = socket.send_to(&answer.to_vec().unwrap(), from).await;
            }
        });
        (at, counts, failing)
    }

    #[tokio::test]
    async fn the_addresses_of_a_server_by_name_are_kept_and_what_was_found_outlives_a_failure() {
        let server = serve("203.0.113.7", 0, ResponseCode::NoError).await;
        let (bootstrap, counts, failing) = counted(5).await;
        // A server that is down is skipped for the next.
        let down = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let by_name = Upstream {
            host: UpstreamHost::Name("dns.example.net".into()),
            port: server.port(),
            transport: config::Transport::Plain,
            written: "dns.example.net".into(),
        };
        let forwarder = Forwarder::new(
            std::slice::from_ref(&by_name),
            &[down.local_addr().unwrap(), bootstrap],
        );
        for _ in 0..3 {
            assert!(
                forwarder
                    .ask(&question("www.example.org.", RecordType::A))
                    .await
                    .is_some()
            );
        }
        let asked = |counts: &[AtomicU64; 2]| {
            [
                counts[0].load(Ordering::Relaxed),
                counts[1].load(Ordering::Relaxed),
            ]
        };
        assert_eq!(asked(&counts), [1, 1], "once for the three");
        let until = || {
            let found = forwarder.servers[0].found.lock().unwrap();
            found
                .until
                .unwrap()
                .saturating_duration_since(Instant::now())
        };
        assert!(
            until() > KEPT_LEAST - Duration::from_secs(10) && until() <= KEPT_LEAST,
            "a TTL of 5 is kept a minute: {:?}",
            until()
        );

        // After that, the bootstrap servers fail: what was found is still used, and looked up again
        // a little later.
        failing.store(true, Ordering::Relaxed);
        forwarder.servers[0].found.lock().unwrap().until = Some(Instant::now());
        let answer = forwarder
            .ask(&question("www.example.org.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(answer.answers[0].data.to_string(), "203.0.113.7");
        assert_eq!(
            forwarder.status()[0].2,
            ["127.0.0.1".parse::<IpAddr>().unwrap()]
        );
        assert!(
            until() <= ASK_AGAIN && until() > Duration::ZERO,
            "{:?}",
            until()
        );
    }

    #[tokio::test]
    async fn a_bootstrap_that_goes_on_failing_is_warned_of_once_until_it_tells_again() {
        #[derive(Clone, Default)]
        struct Buffer(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        // The test runtime has one thread, so the forwarder's logs are emitted on it.
        let _logging = tracing::subscriber::set_default(subscriber);
        let warnings = || {
            String::from_utf8(buffer.0.lock().unwrap().clone())
                .unwrap()
                .matches("didn't return the addresses of dns.example.net")
                .count()
        };

        let server = serve("203.0.113.7", 0, ResponseCode::NoError).await;
        let (bootstrap, _, failing) = counted(5).await;
        let by_name = Upstream {
            host: UpstreamHost::Name("dns.example.net".into()),
            port: server.port(),
            transport: config::Transport::Plain,
            written: "dns.example.net".into(),
        };
        let forwarder = Forwarder::new(std::slice::from_ref(&by_name), &[bootstrap]);
        let ask_when_due = || async {
            forwarder.servers[0].found.lock().unwrap().until = Some(Instant::now());
            forwarder
                .ask(&question("www.example.org.", RecordType::A))
                .await
        };
        assert!(ask_when_due().await.is_some());
        failing.store(true, Ordering::Relaxed);
        for _ in 0..3 {
            assert!(ask_when_due().await.is_some(), "what was found is used");
        }
        assert_eq!(warnings(), 1, "once for the three failures");
        failing.store(false, Ordering::Relaxed);
        ask_when_due().await;
        failing.store(true, Ordering::Relaxed);
        ask_when_due().await;
        assert_eq!(warnings(), 2, "again once it failed after telling");
    }

    #[tokio::test]
    async fn a_look_up_longer_than_the_wait_to_ask_again_is_not_made_again_at_once() {
        // Three silent bootstrap servers: a lookup takes 2 x 3 x EACH, longer than ASK_AGAIN.
        let mut silent = Vec::new();
        for _ in 0..3 {
            silent.push(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        }
        let bootstrap: Vec<_> = silent.iter().map(|s| s.local_addr().unwrap()).collect();
        let by_name = Upstream {
            host: UpstreamHost::Name("dns.example.net".into()),
            port: 53,
            transport: config::Transport::Plain,
            written: "dns.example.net".into(),
        };
        let forwarder = Forwarder::new(&[by_name], &bootstrap);
        tokio::time::pause();
        forwarder.servers[0].found.lock().unwrap().addresses = vec!["192.0.2.7".parse().unwrap()];
        let found = forwarder.addresses(&forwarder.servers[0]).await;
        assert_eq!(found.len(), 1, "what was found before is used");
        let until = forwarder.servers[0].found.lock().unwrap().until.unwrap();
        assert!(
            until >= Instant::now() + ASK_AGAIN,
            "the wait to ask again begins when the look-up ends"
        );
    }

    #[tokio::test]
    async fn while_a_server_name_is_looked_up_again_other_questions_use_what_was_found() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let by_name = Upstream {
            host: UpstreamHost::Name("dns.example.net".into()),
            port: 53,
            transport: config::Transport::Plain,
            written: "dns.example.net".into(),
        };
        let forwarder = Arc::new(Forwarder::new(&[by_name], &[silent.local_addr().unwrap()]));
        tokio::time::pause();
        forwarder.servers[0].found.lock().unwrap().addresses = vec!["192.0.2.7".parse().unwrap()];
        let looking = forwarder.clone();
        let first = tokio::spawn(async move { looking.addresses(&looking.servers[0]).await.len() });
        tokio::task::yield_now().await;
        let start = Instant::now();
        assert_eq!(forwarder.addresses(&forwarder.servers[0]).await.len(), 1);
        assert_eq!(start.elapsed(), Duration::ZERO, "the second did not wait");
        assert_eq!(first.await.unwrap(), 1);
    }

    #[tokio::test]
    async fn the_status_does_not_wait_for_a_server_name_being_looked_up() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let by_name = Upstream {
            host: UpstreamHost::Name("dns.example.net".into()),
            port: 53,
            transport: config::Transport::Plain,
            written: "dns.example.net".into(),
        };
        let forwarder = Arc::new(Forwarder::new(&[by_name], &[silent.local_addr().unwrap()]));
        let asking = forwarder.clone();
        let asked = tokio::spawn(async move {
            asking
                .ask(&question("www.example.org.", RecordType::A))
                .await
        });
        tokio::time::sleep(Duration::from_millis(200)).await;
        // The lookup is held by a server that never answers, for 2 x EACH: a status call that
        // waited for it would return after it, with the query finished. No time is measured, so a
        // slow machine doesn't fail it.
        let status = forwarder.status();
        assert!(status[0].2.is_empty() && !asked.is_finished());
        asked.abort();
    }

    /// The answer to a query with that code; for an A query, the address 192.0.2.1.
    fn answered(question: &Message, code: ResponseCode) -> Message {
        use hickory_proto::op::{MessageType, OpCode};
        use hickory_proto::rr::{RData, Record, rdata::A};
        let mut answer = Message::new(question.metadata.id, MessageType::Response, OpCode::Query);
        answer.metadata.response_code = code;
        answer.add_query(question.queries[0].clone());
        if code == ResponseCode::NoError {
            answer.add_answer(Record::from_rdata(
                question.queries[0].name().clone(),
                300,
                RData::A(A("192.0.2.1".parse().unwrap())),
            ));
        }
        answer
    }

    /// A certificate for 127.0.0.1, as a server presents it, and a client that trusts it.
    fn certificate(of: &str) -> (Arc<rustls::sign::CertifiedKey>, Arc<rustls::ClientConfig>) {
        use crate::certs::testing::{folder, write};
        let folder = folder(of);
        let certificate =
            crate::certs::Cert::new("up", &write(&folder, "up", &["127.0.0.1"])).unwrap();
        let key = Arc::clone(&certificate.shown().unwrap().key);
        let _ = std::fs::remove_dir_all(&folder);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(key.cert[0].clone()).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let believed = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        (key, Arc::new(believed))
    }

    /// How many connections a server accepted, and how many queries it read.
    #[derive(Clone, Default)]
    struct Counted {
        connections: Arc<std::sync::atomic::AtomicUsize>,
        questions: Arc<std::sync::atomic::AtomicUsize>,
    }

    /// A DNS over TLS server at 127.0.0.1, which answers the query it reads on a connection when
    /// `answers(connection, question)` (each counted from 0), and is silent otherwise. Returns a
    /// client that trusts it, and its counts.
    async fn dot_server(
        of: &str,
        answers: impl Fn(usize, usize) -> bool + Send + Sync + 'static,
    ) -> (SocketAddr, Arc<rustls::ClientConfig>, Counted) {
        let (key, believed) = certificate(of);
        let config = crate::encrypted::tls_config(key, config::Scheme::Tls).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let counted = Counted::default();
        let (answers, counting) = (Arc::new(answers), counted.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let connection = counting.connections.fetch_add(1, Ordering::Relaxed);
                let (config, answers, counting) =
                    (Arc::clone(&config), Arc::clone(&answers), counting.clone());
                tokio::spawn(async move {
                    let Ok(mut stream) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await
                    else {
                        return;
                    };
                    for n in 0.. {
                        let mut length = [0u8; 2];
                        if stream.read_exact(&mut length).await.is_err() {
                            return;
                        }
                        let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(length))];
                        if stream.read_exact(&mut bytes).await.is_err() {
                            return;
                        }
                        counting.questions.fetch_add(1, Ordering::Relaxed);
                        if !answers(connection, n) {
                            continue;
                        }
                        let question = Message::from_vec(&bytes).unwrap();
                        let reply = answered(&question, ResponseCode::NoError).to_vec().unwrap();
                        let mut framed = (reply.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&reply);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (at, believed, counted)
    }

    /// An HTTP/2 DNS over HTTPS server at 127.0.0.1, where `respond` builds each response from the
    /// posted query. Returns a client that trusts it, and its counts.
    async fn doh_server(
        of: &str,
        respond: impl Fn(Message) -> hyper::Response<http_body_util::Full<hyper::body::Bytes>>
        + Send
        + Sync
        + 'static,
    ) -> (SocketAddr, Arc<rustls::ClientConfig>, Counted) {
        use http_body_util::BodyExt;
        let (key, believed) = certificate(of);
        let config = crate::encrypted::tls_config(key, config::Scheme::Https).unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        let counted = Counted::default();
        let (respond, counting) = (Arc::new(respond), counted.clone());
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                counting.connections.fetch_add(1, Ordering::Relaxed);
                let (config, respond, counting) =
                    (Arc::clone(&config), Arc::clone(&respond), counting.clone());
                tokio::spawn(async move {
                    let Ok(stream) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await
                    else {
                        return;
                    };
                    let service = hyper::service::service_fn(
                        move |request: hyper::Request<hyper::body::Incoming>| {
                            let (respond, counting) = (Arc::clone(&respond), counting.clone());
                            async move {
                                let body = request.into_body().collect().await.unwrap().to_bytes();
                                counting.questions.fetch_add(1, Ordering::Relaxed);
                                Ok::<_, std::convert::Infallible>(respond(
                                    Message::from_vec(&body).unwrap(),
                                ))
                            }
                        },
                    );
                    let _ = hyper_util::server::conn::auto::Builder::new(
                        hyper_util::rt::TokioExecutor::new(),
                    )
                    .serve_connection(hyper_util::rt::TokioIo::new(stream), service)
                    .await;
                });
            }
        });
        (at, believed, counted)
    }

    fn of_bytes(
        status: u16,
        body: Vec<u8>,
    ) -> hyper::Response<http_body_util::Full<hyper::body::Bytes>> {
        let mut response = hyper::Response::new(http_body_util::Full::new(body.into()));
        *response.status_mut() = hyper::StatusCode::from_u16(status).unwrap();
        response.headers_mut().insert(
            "content-type",
            hyper::header::HeaderValue::from_static("application/dns-message"),
        );
        response
    }

    fn at_address(at: SocketAddr, transport: Transport) -> Upstream {
        let written = match &transport {
            Transport::Https(path) => format!("https://{at}{path}"),
            _ => format!("tls://{at}"),
        };
        written_as(&written, at, transport)
    }

    fn written_as(text: &str, at: SocketAddr, transport: Transport) -> Upstream {
        written(text, UpstreamHost::Address(at.ip()), at.port(), transport)
    }

    #[tokio::test]
    async fn a_server_of_https_that_answers_an_error_or_a_redirect_failed_and_the_next_is_asked() {
        let good = serve("203.0.113.2", 0, ResponseCode::NoError).await;
        let (failing, believed, _) =
            doh_server("doh-500", |_| of_bytes(500, b"broken".to_vec())).await;
        let (moved, moved_believed, moved_counted) = doh_server("doh-302", |question| {
            let mut response = of_bytes(
                302,
                answered(&question, ResponseCode::NoError).to_vec().unwrap(),
            );
            response.headers_mut().insert(
                "location",
                hyper::header::HeaderValue::from_static("/elsewhere"),
            );
            response
        })
        .await;
        let https = || Transport::Https("/dns-query".into());
        for (server, believed) in [(failing, believed), (moved, moved_believed)] {
            let forwarder = Forwarder::new(&[at_address(server, https()), upstream(good)], &[])
                .checked_by(believed);
            let answer = forwarder
                .ask(&question("www.example.org.", RecordType::A))
                .await
                .unwrap();
            assert_eq!(answer.answers[0].data.to_string(), "203.0.113.2");
            let failures: Vec<u64> = forwarder.status().iter().map(|of| of.1).collect();
            assert_eq!(failures, [1, 0]);
        }
        assert_eq!(
            moved_counted.questions.load(Ordering::Relaxed),
            1,
            "the redirect is not followed"
        );
    }

    #[tokio::test]
    async fn a_server_of_tls_that_stays_silent_gets_its_time_and_no_more() {
        let good = serve("203.0.113.2", 0, ResponseCode::NoError).await;
        let (silent, believed, counted) = dot_server("dot-silent", |_, _| false).await;
        let forwarder = Forwarder::new(&[at_address(silent, Transport::Tls), upstream(good)], &[])
            .checked_by(believed);
        let start = std::time::Instant::now();
        let answer = forwarder
            .ask(&question("www.example.org.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(answer.answers[0].data.to_string(), "203.0.113.2");
        assert!(
            start.elapsed() >= EACH && start.elapsed() < EACH + EACH / 2,
            "{:?}",
            start.elapsed()
        );
        assert_eq!(counted.questions.load(Ordering::Relaxed), 1);
        assert_eq!(forwarder.status()[0].1, 1);
    }

    #[tokio::test]
    async fn a_certificate_of_an_authority_not_trusted_is_a_failure_and_no_question_is_sent() {
        let (tls, _, tls_counted) = dot_server("dot-untrusted", |_, _| true).await;
        let (https, _, https_counted) = doh_server("doh-untrusted", |question| {
            of_bytes(
                200,
                answered(&question, ResponseCode::NoError).to_vec().unwrap(),
            )
        })
        .await;
        // A client that trusts a different certificate.
        let (_, other) = certificate("other-authority");
        for server in [
            at_address(tls, Transport::Tls),
            at_address(https, Transport::Https("/dns-query".into())),
        ] {
            let forwarder =
                Forwarder::new(std::slice::from_ref(&server), &[]).checked_by(Arc::clone(&other));
            assert!(
                forwarder
                    .ask(&question("www.example.org.", RecordType::A))
                    .await
                    .is_none(),
                "{}",
                server.written
            );
            assert_eq!(forwarder.status()[0].1, 1, "{}", server.written);
        }
        assert_eq!(
            (
                tls_counted.questions.load(Ordering::Relaxed),
                https_counted.questions.load(Ordering::Relaxed)
            ),
            (0, 0)
        );
    }

    #[tokio::test]
    async fn a_kept_connection_of_tls_gone_silent_is_asked_again_on_a_new_one_in_time() {
        // The first connection answers its first query, and is silent afterwards.
        let (server, believed, counted) =
            dot_server("dot-kept-silent", |connection, n| connection > 0 || n == 0).await;
        let forwarder =
            Forwarder::new(&[at_address(server, Transport::Tls)], &[]).checked_by(believed);
        assert!(
            forwarder
                .ask(&question("a.example.org.", RecordType::A))
                .await
                .is_some()
        );
        let answer = forwarder
            .ask(&question("b.example.org.", RecordType::A))
            .await
            .expect("answered on a new connection, past the kept one gone silent");
        assert_eq!(answer.answers.len(), 1);
        assert_eq!(counted.connections.load(Ordering::Relaxed), 2);
        assert_eq!(forwarder.status()[0].1, 0, "no failure is counted");
    }

    #[tokio::test]
    async fn a_server_that_never_finishes_the_tls_handshake_is_given_up_in_its_time() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = listener.accept().await {
                held.push(stream);
            }
        });
        let (_, believed) = certificate("dot-handshake");
        let forwarder = Forwarder::new(&[at_address(at, Transport::Tls)], &[]).checked_by(believed);
        let start = std::time::Instant::now();
        assert!(
            forwarder
                .ask(&question("www.example.org.", RecordType::A))
                .await
                .is_none()
        );
        assert!(start.elapsed() < EACH + EACH / 2, "{:?}", start.elapsed());
        assert_eq!(forwarder.status()[0].1, 1);
    }

    #[tokio::test]
    async fn questions_over_https_share_a_connection_and_no_such_name_is_relayed() {
        let (server, believed, counted) = doh_server("doh-reuse", |question| {
            let code = if question.queries[0].name().to_string().starts_with("none.") {
                ResponseCode::NXDomain
            } else {
                ResponseCode::NoError
            };
            of_bytes(200, answered(&question, code).to_vec().unwrap())
        })
        .await;
        let forwarder = Forwarder::new(
            &[at_address(server, Transport::Https("/dns-query".into()))],
            &[],
        )
        .checked_by(believed);
        for name in ["a.example.org.", "b.example.org.", "c.example.org."] {
            let answer = forwarder.ask(&question(name, RecordType::A)).await.unwrap();
            assert_eq!(answer.answers.len(), 1, "{name}");
        }
        let answer = forwarder
            .ask(&question("none.example.org.", RecordType::A))
            .await
            .unwrap();
        assert_eq!(answer.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(
            (
                counted.connections.load(Ordering::Relaxed),
                counted.questions.load(Ordering::Relaxed)
            ),
            (1, 4)
        );
    }

    #[tokio::test]
    async fn a_body_over_https_larger_than_a_message_is_a_failure() {
        let (server, believed, _) = doh_server("doh-large", |question| {
            let mut body = answered(&question, ResponseCode::NoError).to_vec().unwrap();
            body.extend_from_slice(&[0; 65535]);
            of_bytes(200, body)
        })
        .await;
        let forwarder = Forwarder::new(
            &[at_address(server, Transport::Https("/dns-query".into()))],
            &[],
        )
        .checked_by(believed);
        assert!(
            forwarder
                .ask(&question("www.example.org.", RecordType::A))
                .await
                .is_none()
        );
        assert_eq!(forwarder.status()[0].1, 1);
    }

    #[tokio::test]
    async fn an_extended_code_upstream_is_counted_a_failure_and_its_client_told_servfail() {
        let bad = serve("203.0.113.1", 0, ResponseCode::BADCOOKIE).await;
        let good = serve("203.0.113.2", 0, ResponseCode::NoError).await;
        for edns in [false, true] {
            let mut asked = question("www.example.org.", RecordType::A);
            if edns {
                asked.set_edns(hickory_proto::op::Edns::new());
            }
            let bytes = asked.to_vec().unwrap();
            for (servers, told) in [
                (vec![bad], ResponseCode::ServFail),
                (vec![bad, good], ResponseCode::NoError),
            ] {
                let text = format!(
                    "listeners:\n  l:\n    listen: dns://127.0.0.1\nresolvers:\n  r:\n    listeners: [l]\n    upstream: [{}]\n",
                    servers
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
                let config = config::load(&text, &config::Sources::none()).unwrap();
                let runtime = crate::dns::Runtime::new("r", &config.resolvers["r"]);
                let reply = runtime.answer(&bytes, true, true).await.unwrap();
                assert_eq!(
                    Message::from_vec(&reply).unwrap().metadata.response_code,
                    told,
                    "EDNS {edns}, {} servers",
                    servers.len()
                );
                let status = runtime.status();
                assert_eq!(status["upstream"][0]["failures"], 1, "EDNS {edns}");
                if told == ResponseCode::ServFail {
                    assert_eq!(status["queries"]["servfail"], 1, "EDNS {edns}");
                }
            }
        }
    }
}
