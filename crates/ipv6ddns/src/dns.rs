//! A resolver at work: its view, its cache and its upstream servers, and how it serves plain
//! DNS over UDP and TCP.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use config::Config;
use resolver::{Address, Blocklist, Cache, Kind, Message, Route, Step, View, Zone};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::debug;
use values::Prefix;

use crate::desired::Desired;
use crate::forward::Forwarder;

/// How many queries over UDP are answered at once, and how many connections over TCP are
/// open: what is past them is not taken.
const AT_ONCE: usize = 1024;
const CONNECTIONS: usize = 256;
/// How long a connection over TCP may say nothing.
const IDLE: Duration = Duration::from_secs(10);

const KINDS: [(Kind, &str); 7] = [
    (Kind::Local, "local"),
    (Kind::NoData, "nodata"),
    (Kind::Forwarded, "forwarded"),
    (Kind::Cached, "cached"),
    (Kind::Blocked, "blocked"),
    (Kind::Refused, "refused"),
    (Kind::ServFail, "servfail"),
];

/// The clients a socket answers.
pub type Allow = Arc<Vec<Prefix>>;

pub fn allows(allow: &[Prefix], client: IpAddr) -> bool {
    let client = client.to_canonical();
    allow.iter().any(|network| network.contains(client))
}

/// A resolver at work.
pub struct Runtime {
    pub name: String,
    view: RwLock<Arc<View>>,
    cache: Mutex<Cache>,
    cache_size: usize,
    pub forwarder: Forwarder,
    /// The servers of each domain of `forward`, in the order of the configuration.
    forwards: Vec<(String, Forwarder)>,
    /// What it blocks, as the configuration says it, for the report.
    block: Option<config::dns::Block>,
    counts: [AtomicU64; 7],
}

impl Runtime {
    pub fn new(name: &str, settings: &config::Resolver) -> Arc<Self> {
        Arc::new(Self {
            name: name.to_string(),
            view: RwLock::new(Arc::new(View {
                own: settings.records.clone(),
                private_reverse: settings.private_reverse,
                ..View::default()
            })),
            cache: Mutex::new(Cache::new(settings.cache_size)),
            cache_size: settings.cache_size,
            forwarder: Forwarder::new(&settings.upstream, &settings.bootstrap),
            forwards: settings
                .forward
                .iter()
                .map(|forward| {
                    (
                        forward.domain.to_ascii().trim_end_matches('.').to_string(),
                        Forwarder::new(&forward.upstream, &settings.bootstrap),
                    )
                })
                .collect(),
            block: settings.block.clone(),
            counts: Default::default(),
        })
    }

    /// What the resolver knows from now on: a query being answered ends with what it began
    /// with.
    pub fn set_view(&self, view: View) {
        *self.view.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(view);
    }

    fn count(&self, kind: Kind) {
        if let Some(at) = KINDS.iter().position(|(of, _)| *of == kind) {
            self.counts[at].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Answers a message of a client. `limit` is whether the answer goes over UDP, which has
    /// one. None, of what is no message: nothing is answered to it.
    pub async fn answer(&self, bytes: &[u8], allowed: bool, udp: bool) -> Option<Vec<u8>> {
        let query = Message::from_vec(bytes).ok()?;
        let limit = udp.then(|| resolver::udp_limit(&query));
        let view = Arc::clone(&self.view.read().unwrap_or_else(PoisonError::into_inner));
        let reply = match view.answer(&query, allowed, std::time::Instant::now()) {
            Step::Reply(reply) => reply,
            Step::Ask(pending) => {
                let question = pending.upstream();
                let kept = self
                    .cache
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .get(&question, std::time::Instant::now());
                match kept {
                    Some(answer) => pending.complete(Some(&answer), true),
                    None => {
                        // Only the servers of a domain are asked about its names: the upstream
                        // ones don't know them.
                        let forwarder = match pending.route {
                            Route::Upstream => Some(&self.forwarder),
                            Route::Domain(at) => {
                                self.forwards.get(at).map(|(_, forwarder)| forwarder)
                            }
                        };
                        let answer = match forwarder {
                            Some(forwarder) => forwarder.ask(&question).await,
                            None => None,
                        };
                        if let Some(answer) = &answer {
                            self.cache
                                .lock()
                                .unwrap_or_else(PoisonError::into_inner)
                                .put(&question, answer, std::time::Instant::now());
                        }
                        pending.complete(answer.as_ref(), false)
                    }
                }
            }
        };
        self.count(reply.kind);
        Some(resolver::wire(&reply.message, limit))
    }

    /// How it is doing, for `/status.json`.
    pub fn status(&self) -> Value {
        let queries: serde_json::Map<String, Value> = KINDS
            .iter()
            .enumerate()
            .map(|(i, (_, name))| {
                (
                    (*name).to_string(),
                    json!(self.counts[i].load(Ordering::Relaxed)),
                )
            })
            .collect();
        let upstream: Vec<Value> = self
            .forwarder
            .status()
            .into_iter()
            .map(|(written, failures, addresses)| json!({"server": written, "failures": failures, "addresses": addresses}))
            .collect();
        let view = Arc::clone(&self.view.read().unwrap_or_else(PoisonError::into_inner));
        let now = std::time::Instant::now();
        let zones: Vec<Value> = view
            .zones
            .iter()
            .map(|zone| {
                let with_addresses = zone
                    .hosts
                    .values()
                    .filter(|addresses| {
                        addresses
                            .iter()
                            .any(|a| a.expires.is_none_or(|at| at > now))
                    })
                    .count();
                json!({
                    "zone": zone.origin.to_ascii().trim_end_matches('.'),
                    "ttl": zone.ttl,
                    "names": with_addresses,
                    "records": zone.records.values().map(Vec::len).sum::<usize>(),
                })
            })
            .collect();
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        cache.sweep(now);
        let forwards: Vec<Value> = self
            .forwards
            .iter()
            .map(|(domain, forwarder)| {
                let servers: Vec<Value> = forwarder.status().into_iter().map(|(written, failures, addresses)| json!({"server": written, "failures": failures, "addresses": addresses})).collect();
                json!({"domain": domain, "upstream": servers})
            })
            .collect();
        let block = self.block.as_ref().map(|block| {
            json!({
                "lists": block.lists,
                "allow": block.allow.iter().map(|name| name.to_ascii().trim_end_matches('.').to_string()).collect::<Vec<_>>(),
                "answer": if block.answer == resolver::BlockedAnswer::Null { "null" } else { "nxdomain" },
                "ttl": block.ttl.as_secs(),
            })
        });
        json!({
            "queries": queries,
            "upstream": upstream,
            "forward": forwards,
            "block": block,
            "zones": zones,
            "records": view.own.values().map(Vec::len).sum::<usize>(),
            "cache_entries": cache.len(),
            "cache_size": self.cache_size,
        })
    }
}

/// What a resolver knows: its zones, with the names the tasks publish there and the addresses
/// each has now. `expiry` tells when an address ends: never, of one that no host has.
pub fn view_of(
    config: &Config,
    resolver: &str,
    desired: &Desired,
    lists: &BTreeMap<String, Arc<Blocklist>>,
    expiry: &dyn Fn(IpAddr) -> Option<std::time::Instant>,
) -> View {
    let Some(settings) = config.resolvers.get(resolver) else {
        return View::default();
    };
    let mut zones = Vec::new();
    for (key, zone) in config
        .local_zones
        .iter()
        .filter(|(_, zone)| zone.resolvers.iter().any(|name| name == resolver))
    {
        let mut hosts: BTreeMap<resolver::Name, Vec<Address>> = BTreeMap::new();
        for (spelled, wanted) in desired.zones.get(key).into_iter().flatten() {
            // Two spellings of one name are one name.
            let Ok(full) = config::names::in_zone(spelled, &zone.zone) else {
                continue;
            };
            let addresses = hosts
                .entry(config::dns::name_of(&full).to_lowercase())
                .or_default();
            for ip in &wanted.addresses {
                if !addresses.iter().any(|address| address.ip == *ip) {
                    addresses.push(Address {
                        ip: *ip,
                        expires: expiry(*ip),
                    });
                }
            }
        }
        zones.push(Zone {
            origin: config::dns::name_of(&zone.zone).to_lowercase(),
            ttl: u32::try_from(zone.ttl.as_secs()).unwrap_or(60),
            hosts,
            records: zone.records.clone(),
        });
    }
    View {
        zones,
        own: settings.records.clone(),
        private_reverse: settings.private_reverse,
        forward: settings
            .forward
            .iter()
            .map(|forward| forward.domain.clone())
            .collect(),
        // A list that has no names yet, as one not downloaded, blocks nothing.
        block: settings.block.as_ref().map(|block| resolver::Block {
            lists: block
                .lists
                .iter()
                .filter_map(|name| lists.get(name).cloned())
                .collect(),
            allow: block.allow.clone(),
            answer: block.answer,
            ttl: u32::try_from(block.ttl.as_secs()).unwrap_or(60),
        }),
    }
}

/// Answers the queries of a UDP socket, until `stop`.
pub async fn serve_udp(
    socket: UdpSocket,
    runtime: Arc<Runtime>,
    allow: Allow,
    stop: CancellationToken,
) {
    let socket = Arc::new(socket);
    let at_once = Arc::new(Semaphore::new(AT_ONCE));
    let mut buffer = vec![0u8; 65535];
    loop {
        let (length, from) = tokio::select! {
            () = stop.cancelled() => return,
            received = socket.recv_from(&mut buffer) => match received {
                Ok(received) => received,
                Err(error) => {
                    debug!(%error, "a query over UDP was not read");
                    continue;
                }
            },
        };
        // Past what is answered at once, a query is not taken: its client asks again.
        let Ok(permit) = Arc::clone(&at_once).try_acquire_owned() else {
            continue;
        };
        let (socket, runtime, allow) = (
            Arc::clone(&socket),
            Arc::clone(&runtime),
            Arc::clone(&allow),
        );
        let bytes = buffer[..length].to_vec();
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(reply) = runtime
                .answer(&bytes, allows(&allow, from.ip()), true)
                .await
            {
                let _ = socket.send_to(&reply, from).await;
            }
        });
    }
}

/// Answers the queries of one connection, each with its length before it.
pub async fn connection<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut stream: S,
    allowed: bool,
    runtime: Arc<Runtime>,
) {
    loop {
        let mut length = [0u8; 2];
        match timeout(IDLE, stream.read_exact(&mut length)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let mut bytes = vec![0u8; usize::from(u16::from_be_bytes(length))];
        match timeout(IDLE, stream.read_exact(&mut bytes)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let Some(reply) = runtime.answer(&bytes, allowed, false).await else {
            return;
        };
        let Ok(length) = u16::try_from(reply.len()) else {
            return;
        };
        let mut framed = length.to_be_bytes().to_vec();
        framed.extend_from_slice(&reply);
        if timeout(IDLE, stream.write_all(&framed)).await.is_err() {
            return;
        }
    }
}

/// Answers the connections of a TCP socket, until `stop`.
pub async fn serve_tcp(
    listener: TcpListener,
    runtime: Arc<Runtime>,
    allow: Allow,
    stop: CancellationToken,
) {
    let open = Arc::new(Semaphore::new(CONNECTIONS));
    loop {
        let (stream, from) = tokio::select! {
            () = stop.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    debug!(%error, "a connection to a resolver was not accepted");
                    continue;
                }
            },
        };
        let Ok(permit) = Arc::clone(&open).try_acquire_owned() else {
            continue;
        };
        let (runtime, allow, stop) = (Arc::clone(&runtime), Arc::clone(&allow), stop.clone());
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                () = stop.cancelled() => {}
                () = connection(stream, allows(&allow, from.ip()), runtime) => {}
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::ResponseCode;
    use hickory_proto::rr::RecordType;

    use super::*;
    use crate::forward::testing::{question, serve, upstream};

    const CONFIG: &str = r#"
listeners:
  lan:
    listen:
      - dns://127.0.0.1:5300
resolvers:
  lan:
    listeners: [lan]
    upstream: [127.0.0.1:1]
    records:
      - www.example.com. CNAME nas.lan.example.com.
    forward:
      - domain: corp.example.net
        upstream: 127.0.0.1:1
    block:
      lists: [pro]
blocklists:
  pro:
    url: https://lists.example/pro.txt
zones:
  home:
    provider: resolver
    zone: lan.example.com
    records:
      - out CNAME www.example.org.
tasks:
  nas:
    hosts:
      - mac: 00:11:22:33:44:55
    names:
      home: [NAS, nas.lan.example.com., "*.nas"]
"#;

    /// A resolver of the configuration above, with that upstream server, and the name `nas`
    /// with an address.
    fn runtime(server: std::net::SocketAddr) -> Arc<Runtime> {
        let mut config = config::load(CONFIG, &config::Sources::none()).unwrap();
        config.resolvers["lan"].upstream = vec![upstream(server)];
        // The servers of the domain forwarded are others: where no one answers.
        config.resolvers["lan"].forward[0].upstream =
            vec![upstream("127.0.0.1:1".parse().unwrap())];
        let lists: BTreeMap<String, Arc<Blocklist>> = [(
            "pro".to_string(),
            Arc::new(Blocklist::parse("ads.example.org\n")),
        )]
        .into();
        let runtime = Runtime::new("lan", &config.resolvers["lan"]);
        let mut desired = Desired::default();
        let names = desired.zones.entry("home".into()).or_default();
        for spelled in ["nas", "nas.lan.example.com.", "*.nas"] {
            names
                .entry(spelled.into())
                .or_default()
                .addresses
                .insert("2001:db8::55".parse().unwrap());
        }
        runtime.set_view(view_of(&config, "lan", &desired, &lists, &|_| None));
        runtime
    }

    fn told(reply: &[u8]) -> String {
        let reply = Message::from_vec(reply).unwrap();
        let answers: Vec<String> = reply
            .answers
            .iter()
            .map(|r| format!("{} {}", r.record_type(), r.data))
            .collect();
        format!(
            "{:?} [{}]",
            reply.metadata.response_code,
            answers.join(", ")
        )
    }

    #[tokio::test]
    async fn a_query_is_answered_from_the_zone_the_cache_or_upstream() {
        let server = serve("203.0.113.9", 0, ResponseCode::NoError).await;
        let runtime = runtime(server);
        let ask = |name: &'static str, kind: RecordType| {
            let runtime = Arc::clone(&runtime);
            async move {
                told(
                    &runtime
                        .answer(&question(name, kind).to_vec().unwrap(), true, true)
                        .await
                        .unwrap(),
                )
            }
        };
        assert_eq!(
            ask("nas.lan.example.com.", RecordType::AAAA).await,
            "NoError [AAAA 2001:db8::55]",
            "two spellings are one name"
        );
        assert_eq!(
            ask("x.nas.lan.example.com.", RecordType::AAAA).await,
            "NoError [AAAA 2001:db8::55]"
        );
        assert_eq!(
            ask("www.example.com.", RecordType::AAAA).await,
            "NoError [CNAME nas.lan.example.com., AAAA 2001:db8::55]"
        );
        assert_eq!(
            ask("www.example.org.", RecordType::A).await,
            "NoError [A 203.0.113.9]"
        );
        assert_eq!(
            ask("www.example.org.", RecordType::A).await,
            "NoError [A 203.0.113.9]"
        );
        assert_eq!(
            ask("out.lan.example.com.", RecordType::A).await,
            "NoError [CNAME www.example.org., A 203.0.113.9]",
            "the target's answer is the cache's"
        );
        let status_of = |runtime: &Arc<Runtime>| runtime.status();
        let status = runtime.status();
        // A name of a list is not asked, and one of a domain forwarded is asked of its
        // servers alone: no one answers there, and the upstream is not asked in their place.
        assert_eq!(
            ask("x.ads.example.org.", RecordType::A).await,
            "NXDomain []"
        );
        assert_eq!(
            ask("pc.corp.example.net.", RecordType::A).await,
            "ServFail []"
        );
        assert_eq!(
            status_of(&runtime)["queries"],
            json!({"local": 4, "nodata": 0, "forwarded": 1, "cached": 1, "blocked": 1, "refused": 0, "servfail": 1})
        );
        assert_eq!(
            (
                status["cache_entries"].as_u64(),
                status["zones"][0]["names"].as_u64()
            ),
            (Some(1), Some(2))
        );

        let refused = runtime
            .answer(
                &question("nas.lan.example.com.", RecordType::AAAA)
                    .to_vec()
                    .unwrap(),
                false,
                true,
            )
            .await
            .unwrap();
        assert_eq!(told(&refused), "Refused []");
        assert!(runtime.answer(b"not a message", true, true).await.is_none());
    }

    #[tokio::test]
    async fn it_serves_over_udp_and_tcp_the_clients_it_answers() {
        let server = serve("203.0.113.9", 20, ResponseCode::NoError).await;
        let runtime = runtime(server);
        let stop = CancellationToken::new();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(at).await.unwrap();
        let allow: Allow = Arc::new(vec!["127.0.0.0/8".parse().unwrap()]);
        tokio::spawn(serve_udp(
            udp,
            Arc::clone(&runtime),
            Arc::clone(&allow),
            stop.clone(),
        ));
        tokio::spawn(serve_tcp(tcp, Arc::clone(&runtime), allow, stop.clone()));

        // The forwarder's own way of asking is a client's: over UDP, and over TCP for what
        // doesn't fit.
        let client = Forwarder::new(&[upstream(at)], &[]);
        let answer = client
            .ask(&question("nas.lan.example.com.", RecordType::AAAA))
            .await
            .unwrap();
        assert_eq!(answer.answers[0].data.to_string(), "2001:db8::55");
        let big = client
            .ask(&question("big.example.org.", RecordType::TXT))
            .await
            .unwrap();
        assert_eq!(big.answers.len(), 20, "cut over UDP, and whole over TCP");

        // A socket that answers no one refuses.
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_at = closed.local_addr().unwrap();
        tokio::spawn(serve_udp(
            closed,
            Arc::clone(&runtime),
            Arc::new(Vec::new()),
            stop.clone(),
        ));
        let answer = Forwarder::new(&[upstream(closed_at)], &[])
            .ask(&question("nas.lan.example.com.", RecordType::AAAA))
            .await
            .unwrap();
        assert_eq!(answer.metadata.response_code, ResponseCode::Refused);
        stop.cancel();
    }
}
