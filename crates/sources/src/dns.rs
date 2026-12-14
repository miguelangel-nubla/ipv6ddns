//! The caller's address as a public resolver reports it: asked directly over each family, so the
//! answer is the network's public address in that family.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout};

use crate::{Outcome, Source, of_family, share};

/// A resolver that answers a question with the address the question came from.
#[derive(Clone, Debug)]
pub(crate) struct Resolver {
    /// The name asked: for its A or AAAA records, or its TXT record.
    pub name: &'static str,
    pub txt: bool,
    pub v4: SocketAddr,
    pub v6: SocketAddr,
}

/// Two resolvers, each from a different company.
fn resolvers() -> Vec<Resolver> {
    let at = |address: &str| {
        address
            .parse()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 53)))
    };
    vec![
        Resolver {
            name: "myip.opendns.com.",
            txt: false,
            v4: at("208.67.222.222:53"),
            v6: at("[2620:119:35::35]:53"),
        },
        Resolver {
            name: "o-o.myaddr.l.google.com.",
            txt: true,
            v4: at("216.239.32.10:53"),
            v6: at("[2001:4860:4802:32::a]:53"),
        },
    ]
}

pub struct Dns {
    families: Vec<u8>,
    resolvers: Vec<Resolver>,
}

impl Dns {
    pub fn new(families: &[u8]) -> Self {
        Self {
            families: families.to_vec(),
            resolvers: resolvers(),
        }
    }
}

fn new_id() -> u16 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish() as u16
}

/// What the answer to a question gives: the address, or why there is none.
fn told(answer: &Message, txt: bool, v6: bool) -> Result<IpAddr, String> {
    if answer.metadata.response_code != ResponseCode::NoError {
        return Err(format!("it answered {}", answer.metadata.response_code));
    }
    let family = if v6 { 6 } else { 4 };
    let mut texts = Vec::new();
    for record in &answer.answers {
        match &record.data {
            RData::A(a) if !txt => {
                return of_family(&a.0.to_string(), v6).ok_or_else(|| {
                    format!("it answered {}, which is not an IPv{family} address", a.0)
                });
            }
            RData::AAAA(aaaa) if !txt => {
                return of_family(&aaaa.0.to_string(), v6).ok_or_else(|| {
                    format!(
                        "it answered {}, which is not an IPv{family} address",
                        aaaa.0
                    )
                });
            }
            RData::TXT(text) if txt => texts.push(
                text.txt_data
                    .iter()
                    .map(|part| String::from_utf8_lossy(part))
                    .collect::<String>(),
            ),
            _ => {}
        }
    }
    if !txt {
        return Err("it answered no address".into());
    }
    // Asked directly, the server answers with the address alone. With a client subnet next to it,
    // another resolver asked on our behalf, as when a network redirects DNS to its own: the address
    // is that resolver's.
    if texts
        .iter()
        .any(|text| text.trim().starts_with("edns0-client-subnet"))
    {
        return Err("another resolver relayed the query, so the answer is that resolver's address, not this network's. Is DNS redirected here? A source of type: http is not affected".into());
    }
    match texts
        .iter()
        .find_map(|text| text.trim().parse::<IpAddr>().ok())
    {
        Some(ip) => of_family(&ip.to_string(), v6)
            .ok_or_else(|| format!("it answered {ip}, which is not an IPv{family} address")),
        None => Err(format!(
            "it answered no address in its TXT records: {texts:?}"
        )),
    }
}

/// Asks one resolver, over its address's family.
async fn ask(resolver: &Resolver, server: SocketAddr) -> Result<IpAddr, String> {
    let v6 = server.is_ipv6();
    let local: SocketAddr = if v6 { "[::]:0" } else { "0.0.0.0:0" }
        .parse()
        .map_err(|_| "no local address".to_string())?;
    let socket = UdpSocket::bind(local)
        .await
        .map_err(|error| format!("no socket: {error}"))?;
    // Connected: an answer from another address isn't read.
    socket
        .connect(server)
        .await
        .map_err(|error| error.to_string())?;
    let id = new_id();
    let mut question = Message::new(id, MessageType::Query, OpCode::Query);
    question.metadata.recursion_desired = true;
    let name = Name::from_ascii(resolver.name).map_err(|error| error.to_string())?;
    let kind = match (resolver.txt, v6) {
        (true, _) => RecordType::TXT,
        (false, false) => RecordType::A,
        (false, true) => RecordType::AAAA,
    };
    question.add_query(Query::query(name, kind));
    let bytes = question.to_vec().map_err(|error| error.to_string())?;
    socket
        .send(&bytes)
        .await
        .map_err(|error| error.to_string())?;
    // One buffer, read into repeatedly: incoming data takes no more memory, and the wait, whatever
    // arrives, ends with the caller's timeout for the try. An answer longer than the buffer is
    // truncated, and doesn't parse.
    let mut buffer = [0u8; 1500];
    loop {
        let length = socket
            .recv(&mut buffer)
            .await
            .map_err(|error| error.to_string())?;
        // Anything that isn't an answer to this question is skipped: the wait goes on.
        let Ok(answer) = Message::from_vec(&buffer[..length]) else {
            continue;
        };
        if answer.metadata.id != id || answer.metadata.message_type != MessageType::Response {
            continue;
        }
        return told(&answer, resolver.txt, v6);
    }
}

#[async_trait::async_trait]
impl Source for Dns {
    async fn ask(&mut self, within: Duration) -> Outcome {
        let end = Instant::now() + within;
        let mut outcome = Outcome::default();
        let mut errors = Vec::new();
        let count = self.families.len();
        for (i, family) in self.families.iter().enumerate() {
            // Saturating: once the time is spent, none is left, and a try with none fails at once
            // rather than the clock going below zero.
            let family_end =
                Instant::now() + share(end.saturating_duration_since(Instant::now()), count - i);
            let mut failed = Vec::new();
            let mut found = None;
            for (j, resolver) in self.resolvers.iter().enumerate() {
                let server = if *family == 6 {
                    resolver.v6
                } else {
                    resolver.v4
                };
                let part = share(
                    family_end.saturating_duration_since(Instant::now()),
                    self.resolvers.len() - j,
                );
                let name = resolver.name.trim_end_matches('.');
                match timeout(part, ask(resolver, server)).await {
                    Ok(Ok(ip)) => {
                        found = Some(ip);
                        break;
                    }
                    Ok(Err(error)) => failed.push(format!("{name} at {server}: {error}")),
                    Err(_) => failed.push(format!(
                        "{name} at {server}: no answer within {} seconds",
                        part.as_secs().max(1)
                    )),
                }
            }
            match found {
                Some(ip) => {
                    outcome.addresses.insert(ip);
                }
                None => errors.push(format!(
                    "no resolver returned the IPv{family} address: {}",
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
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::{A, TXT};

    use super::*;

    /// A resolver that answers every question with these records, or with nothing.
    async fn serve(data: Vec<RData>, code: ResponseCode) -> SocketAddr {
        serve_at("127.0.0.1:0", data, code).await
    }

    /// The same, at that address.
    async fn serve_at(bind: &str, data: Vec<RData>, code: ResponseCode) -> SocketAddr {
        let socket = UdpSocket::bind(bind).await.unwrap();
        let at = socket.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buffer = [0u8; 1500];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let question = Message::from_vec(&buffer[..length]).unwrap();
                let mut answer =
                    Message::new(question.metadata.id, MessageType::Response, OpCode::Query);
                answer.metadata.response_code = code;
                let name = question.queries[0].name().clone();
                answer.add_query(question.queries[0].clone());
                for data in &data {
                    answer.add_answer(Record::from_rdata(name.clone(), 0, data.clone()));
                }
                // An answer to another question first, which isn't this one's.
                let mut other = answer.clone();
                other.metadata.id = question.metadata.id.wrapping_add(1);
                socket
                    .send_to(&other.to_vec().unwrap(), from)
                    .await
                    .unwrap();
                socket
                    .send_to(&answer.to_vec().unwrap(), from)
                    .await
                    .unwrap();
            }
        });
        at
    }

    fn text(value: &str) -> RData {
        RData::TXT(TXT::try_new([value.as_bytes().to_vec()].into_iter()).unwrap())
    }

    fn source(servers: &[(SocketAddr, bool)]) -> Dns {
        Dns {
            families: vec![4],
            resolvers: servers
                .iter()
                .map(|(at, txt)| Resolver {
                    name: "myip.example.",
                    txt: *txt,
                    v4: *at,
                    v6: *at,
                })
                .collect(),
        }
    }

    #[tokio::test]
    async fn the_resolvers_are_asked_in_turn_until_one_tells_an_address() {
        let refuses = serve(vec![], ResponseCode::Refused).await;
        let relayed = serve(
            vec![
                text("192.0.2.53"),
                text("edns0-client-subnet 203.0.113.0/24"),
            ],
            ResponseCode::NoError,
        )
        .await;
        let good = serve(
            vec![RData::A(A("203.0.113.5".parse().unwrap()))],
            ResponseCode::NoError,
        )
        .await;
        let outcome = source(&[(refuses, false), (relayed, true), (good, false)])
            .ask(Duration::from_secs(10))
            .await;
        assert_eq!(
            outcome.addresses,
            ["203.0.113.5".parse().unwrap()].into(),
            "{:?}",
            outcome.error
        );

        let by_text = serve(vec![text("203.0.113.6")], ResponseCode::NoError).await;
        let outcome = source(&[(by_text, true)])
            .ask(Duration::from_secs(10))
            .await;
        assert_eq!(
            outcome.addresses,
            ["203.0.113.6".parse().unwrap()].into(),
            "{:?}",
            outcome.error
        );

        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let outcome = source(&[
            (refuses, false),
            (relayed, true),
            (silent.local_addr().unwrap(), false),
        ])
        .ask(Duration::from_secs(3))
        .await;
        let error = outcome.error.unwrap();
        assert!(
            error.starts_with(&format!(
                "no resolver returned the IPv4 address: myip.example at {refuses}: it answered "
            )),
            "{error}"
        );
        assert!(
            error.contains("another resolver relayed the query")
                && error.contains("no answer within"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn of_several_texts_the_one_that_is_an_address_is_the_answer() {
        let several = serve(
            vec![text("a note of the server's"), text("203.0.113.7")],
            ResponseCode::NoError,
        )
        .await;
        let outcome = source(&[(several, true)])
            .ask(Duration::from_secs(10))
            .await;
        assert_eq!(
            outcome.addresses,
            ["203.0.113.7".parse().unwrap()].into(),
            "{:?}",
            outcome.error
        );
    }

    #[tokio::test]
    async fn ipv6_asks_the_resolvers_ipv6_address_and_takes_no_ipv4_address() {
        let v4 = serve(vec![text("2001:db8::7")], ResponseCode::NoError).await;
        let v6 = serve_at("[::1]:0", vec![text("2001:db8::7")], ResponseCode::NoError).await;
        let mut dns = source(&[(v4, true)]);
        dns.families = vec![6];
        dns.resolvers[0].v4 = "127.0.0.1:1".parse().unwrap();
        dns.resolvers[0].v6 = v6;
        let outcome = dns.ask(Duration::from_secs(10)).await;
        assert_eq!(
            outcome.addresses,
            ["2001:db8::7".parse().unwrap()].into(),
            "{:?}",
            outcome.error
        );

        let other = serve_at("[::1]:0", vec![text("203.0.113.6")], ResponseCode::NoError).await;
        dns.resolvers[0].v6 = other;
        let error = dns.ask(Duration::from_secs(10)).await.error.unwrap();
        assert!(
            error.contains("it answered 203.0.113.6, which is not an IPv6 address"),
            "{error}"
        );
    }
}
