//! Asking the upstream servers: each in its turn, with two seconds, until one answers. A
//! server is asked over plain DNS, over TLS or over HTTPS, as it is written.

use std::net::{IpAddr, SocketAddr};
// A count of 64 bits where the processor has none, as ARMv5.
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
/// How long the addresses found of a host name are kept, at the least and at the most.
const KEPT_LEAST: Duration = Duration::from_secs(60);
const KEPT_MOST: Duration = Duration::from_secs(3600);
/// How long until the bootstrap servers are asked again, of a name they did not tell.
const ASK_AGAIN: Duration = Duration::from_secs(10);

/// The addresses found of a server given by host name.
#[derive(Default)]
struct Found {
    addresses: Vec<IpAddr>,
    /// When they are asked for again.
    until: Option<Instant>,
}

/// How long a connection kept open to a server may wait for the next question.
const KEPT_OPEN: Duration = Duration::from_secs(30);
/// What an encrypted question's length is a multiple of, as RFC 8467 recommends: its size
/// says less of the name asked.
const PADDED_TO: usize = 128;

type TlsStream = tokio_rustls::client::TlsStream<TcpStream>;

struct Server {
    upstream: Upstream,
    found: Mutex<Found>,
    failures: AtomicU64,
    /// The connections over TLS that wait for a next question, each with when it was last
    /// used: one carries one question at a time.
    idle: Mutex<Vec<(TlsStream, Instant)>>,
    /// The client of HTTPS, made for the addresses it connects to.
    https: Mutex<Option<(Vec<SocketAddr>, reqwest::Client)>>,
}

/// The upstream servers of a resolver.
pub struct Forwarder {
    servers: Vec<Server>,
    bootstrap: Vec<SocketAddr>,
    /// How the encrypted servers are checked: as the system trusts certificates, for the host
    /// as it is written.
    tls: Option<Arc<rustls::ClientConfig>>,
}

/// A question as an encrypted server is sent it: with padding, when it has EDNS to carry it.
fn padded(question: &Message) -> Result<Vec<u8>, String> {
    use hickory_proto::rr::rdata::opt::EdnsOption;
    let plain = question.to_vec().map_err(|error| error.to_string())?;
    if question.edns.is_none() {
        return Ok(plain);
    }
    // The option takes four bytes of its own.
    let padding = (PADDED_TO - (plain.len() + 4) % PADDED_TO) % PADDED_TO;
    let mut padded = question.clone();
    if let Some(edns) = &mut padded.edns {
        edns.options_mut()
            .insert(EdnsOption::Unknown(12, vec![0; padding]));
    }
    padded.to_vec().map_err(|error| error.to_string())
}

/// One question and its answer over a connection, each with its length before it.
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

/// A number no one can guess, for a question's identifier.
fn new_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish() as u16
}

/// Whether an answer is to this question: of its identifier, and of its name and type.
fn answers(answer: &Message, question: &Message) -> bool {
    use hickory_proto::op::MessageType;
    answer.metadata.id == question.metadata.id
        && answer.metadata.message_type == MessageType::Response
        && match (answer.queries.first(), question.queries.first()) {
            (Some(theirs), Some(ours)) => {
                theirs.name() == ours.name() && theirs.query_type() == ours.query_type()
            }
            // A failure may come without the question.
            (None, _) => answer.answers.is_empty(),
            _ => false,
        }
}

/// Asks one server at one address: over UDP, and again over TCP when the answer doesn't fit.
async fn ask_at(server: SocketAddr, question: &Message) -> Result<Message, String> {
    let bytes = question.to_vec().map_err(|error| error.to_string())?;
    let local: SocketAddr = if server.is_ipv6() {
        (std::net::Ipv6Addr::UNSPECIFIED, 0).into()
    } else {
        (std::net::Ipv4Addr::UNSPECIFIED, 0).into()
    };
    // A socket of its own, at a port of the system's choosing, connected: an answer of
    // another address is not read.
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
        // What is no answer to this question is not read: the wait goes on.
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
        Ok(_) => Err("over TCP: it answered another question".into()),
        Err(error) => Err(format!("over TCP: what it answered is no message: {error}")),
    }
}

/// Asks a server, within its time. An answer with an extended code, as of a version of EDNS
/// it doesn't know, is about this resolver's own question and not the client's: it is none.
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

    /// The same, with another way to check the encrypted servers: for the tests, whose
    /// servers have certificates no one else trusts.
    pub fn checked_by(mut self, tls: Arc<rustls::ClientConfig>) -> Self {
        self.tls = Some(tls);
        self
    }

    /// The name a server's certificate must be for: the host as it is written.
    fn name_of(server: &Server) -> Result<rustls::pki_types::ServerName<'static>, String> {
        match &server.upstream.host {
            UpstreamHost::Address(ip) => Ok(rustls::pki_types::ServerName::IpAddress((*ip).into())),
            UpstreamHost::Name(name) => rustls::pki_types::ServerName::try_from(name.clone())
                .map_err(|error| error.to_string()),
        }
    }

    /// Asks a server over TLS: on a connection kept from before, or a new one. One the server
    /// closed meanwhile is told by the question failing on it, which is asked again on a new.
    async fn over_tls(
        &self,
        server: &Server,
        address: SocketAddr,
        question: &Message,
    ) -> Result<Message, String> {
        let bytes = padded(question)?;
        let read = |whole: Vec<u8>| match Message::from_vec(&whole) {
            Ok(answer) if answers(&answer, question) => Ok(answer),
            Ok(_) => Err("it answered another question".to_string()),
            Err(error) => Err(format!("what it answered is no message: {error}")),
        };
        let kept = {
            let mut idle = server.idle.lock().unwrap_or_else(PoisonError::into_inner);
            let now = Instant::now();
            idle.retain(|(_, used)| now.duration_since(*used) < KEPT_OPEN);
            idle.pop()
        };
        // A kept one gone silent, as past a firewall that forgot it, has its time, and the new
        // one has a time of its own.
        if let Some((mut stream, _)) = kept
            && let Ok(Ok(whole)) = timeout(EACH, exchange(&mut stream, &bytes)).await
        {
            server
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((stream, Instant::now()));
            return read(whole);
        }
        let mut config = (**self
            .tls
            .as_ref()
            .ok_or("TLS can't be set up: the certificates the system trusts can't be read")?)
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
                    format!("its certificate is not believed, or TLS failed: {error}")
                })?;
            let whole = exchange(&mut stream, &bytes)
                .await
                .map_err(|error| error.to_string())?;
            Ok::<_, String>((stream, whole))
        };
        let (stream, whole) = timeout(EACH, new)
            .await
            .map_err(|_| format!("no answer within {} seconds", EACH.as_secs()))??;
        server
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((stream, Instant::now()));
        read(whole)
    }

    /// Asks a server over HTTPS, of RFC 8484: a POST of the message, to the addresses found
    /// alone, with no proxy and no redirect.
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
                    let tls = self.tls.as_ref().ok_or(
                        "TLS can't be set up: the certificates the system trusts can't be read",
                    )?;
                    // HTTP/2 where the server has it, which some have alone.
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
                        .map_err(|error| format!("the HTTPS client can't be made: {error}"))?;
                    *made = Some((addresses.to_vec(), client.clone()));
                    client
                }
            }
        };
        // The identifier of a question over HTTPS is zero: the same question is the same bytes.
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
        // A message is 65535 bytes at the most: a body past that is not read cut short.
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(plain)? {
            body.extend_from_slice(&chunk);
            if body.len() > usize::from(u16::MAX) {
                return Err("it answered more than a message".to_string());
            }
        }
        match Message::from_vec(&body) {
            Ok(answer) if answers(&answer, &zero) => Ok(answer),
            Ok(_) => Err("it answered another question".to_string()),
            Err(error) => Err(format!("what it answered is no message: {error}")),
        }
    }

    /// Asks a server at one of its addresses, as it is written, within its time. An answer
    /// with an extended code is about this resolver's own question: it is none.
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
        // Over TLS a kept connection and a new one each have their time.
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

    /// The addresses of a host name, asked of the bootstrap servers: IPv4 and IPv6, with how
    /// long the answers say to keep them.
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
                        debug!(%server, host, "a bootstrap server did not tell the addresses: {error}")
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

    /// Where a server is, now: the address written, or those found of its host name.
    async fn addresses(&self, server: &Server) -> Vec<SocketAddr> {
        let host = match &server.upstream.host {
            UpstreamHost::Address(ip) => return vec![SocketAddr::new(*ip, server.upstream.port)],
            UpstreamHost::Name(host) => host,
        };
        let now = Instant::now();
        let due = {
            let found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
            found.until.is_none_or(|until| until <= now)
        };
        if due {
            let (addresses, kept) = self.look_up(host).await;
            let mut found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
            if addresses.is_empty() {
                if found.until.is_none() || !found.addresses.is_empty() {
                    warn!(upstream = %server.upstream.written, "the bootstrap servers did not tell the addresses of {host}: they are asked again every {} seconds, and what was found before is used meanwhile", ASK_AGAIN.as_secs());
                }
            } else {
                found.addresses = addresses;
            }
            found.until = Some(now + kept);
        }
        let found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
        found
            .addresses
            .iter()
            .map(|ip| SocketAddr::new(*ip, server.upstream.port))
            .collect()
    }

    /// Asks the servers a question, in their order: the first answer, whatever its code. None,
    /// when no server answers.
    pub async fn ask(&self, question: &Message) -> Option<Message> {
        let mut question = question.clone();
        for server in &self.servers {
            // One whose addresses were never found is passed over, as one that is down.
            let all = self.addresses(server).await;
            for address in &all {
                let address = *address;
                question.metadata.id = new_id();
                match self.ask_server(server, address, &all, &question).await {
                    Ok(answer) => return Some(answer),
                    Err(error) => {
                        server.failures.fetch_add(1, Ordering::Relaxed);
                        debug!(upstream = %server.upstream.written, %address, "an upstream server did not answer: {error}");
                    }
                }
                // Over HTTPS the client tries every address itself: once is all of them.
                if matches!(server.upstream.transport, Transport::Https(_)) {
                    break;
                }
            }
        }
        None
    }

    /// Each server as it is written, with how many questions it did not answer and the
    /// addresses found of one given by host name.
    pub fn status(&self) -> Vec<(String, u64, Vec<IpAddr>)> {
        self.servers
            .iter()
            .map(|server| {
                let found = server.found.lock().unwrap_or_else(PoisonError::into_inner);
                (
                    server.upstream.written.clone(),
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

    /// A server that answers every A question with that address, and a TXT one with a text of
    /// each of those lengths: over UDP cut short when they don't fit 512 bytes, and whole over
    /// TCP. `code` is what it answers with.
    pub async fn serve(address: &'static str, texts: usize, code: ResponseCode) -> SocketAddr {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(at).await.unwrap();
        let answer = move |bytes: &[u8], limit: Option<usize>| -> Vec<u8> {
            let question = Message::from_vec(bytes).unwrap();
            let asked = question.queries[0].clone();
            let mut answer =
                Message::new(question.metadata.id, MessageType::Response, OpCode::Query);
            answer.metadata.response_code = code;
            answer.add_query(asked.clone());
            // A code past 15 has its high bits in EDNS.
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

        // A code that is about the resolver's own question is no answer: the next is asked.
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
        // The bootstrap server tells where the upstream is: at this machine.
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

        // One whose addresses are not found is passed over.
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

    /// A resolver served over TLS and over HTTPS, with a certificate for those names, which
    /// answers `who.test. TXT upstream`: where it is, and how a client believes it.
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
            dns_allow: Arc::new(vec!["127.0.0.0/8".parse().unwrap()]),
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

        // The server closes it meanwhile: the question is asked again on a new one.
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
        // By its address, which the certificate is not for.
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

        // By its name, which the bootstrap server tells the address of: over TLS and HTTPS.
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
        // Another path is not where it answers.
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
        // It sends the question back as it came, then an answer of another id, then one of
        // another question: none is the answer.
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

    /// A bootstrap server that counts the questions of each type, and tells 127.0.0.1 for A
    /// with that TTL, or fails while `failing` is set.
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
        // One that is down is passed over for the next.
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

        // Past then, the bootstrap servers fail: what was found is still used, and asked
        // again a little later.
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
        let start = std::time::Instant::now();
        let status = forwarder.status();
        assert!(start.elapsed() < Duration::from_millis(100));
        assert!(status[0].2.is_empty() && !asked.is_finished());
        asked.abort();
    }
}
