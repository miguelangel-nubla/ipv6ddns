//! Asking the upstream servers: each in its turn, with two seconds, until one answers.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use config::{Upstream, UpstreamHost};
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

struct Server {
    upstream: Upstream,
    found: Mutex<Found>,
    failures: AtomicU64,
}

/// The upstream servers of a resolver.
pub struct Forwarder {
    servers: Vec<Server>,
    bootstrap: Vec<SocketAddr>,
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
async fn ask(server: SocketAddr, question: &Message) -> Result<Message, String> {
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
                })
                .collect(),
            bootstrap: bootstrap.to_vec(),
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
            for address in self.addresses(server).await {
                question.metadata.id = new_id();
                match ask(address, &question).await {
                    Ok(answer) => return Some(answer),
                    Err(error) => {
                        server.failures.fetch_add(1, Ordering::Relaxed);
                        debug!(upstream = %server.upstream.written, %address, "an upstream server did not answer: {error}");
                    }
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
}
