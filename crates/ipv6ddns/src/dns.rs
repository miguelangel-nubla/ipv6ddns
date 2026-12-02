//! A resolver at work: its view, its cache and its upstream servers, and how it serves plain
//! DNS over UDP and TCP.

use std::collections::BTreeMap;
use std::net::IpAddr;
// A count of 64 bits where the processor has none, as ARMv5.
use portable_atomic::AtomicU64;
use std::sync::atomic::Ordering;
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

/// Who asks, and at which of the machine's addresses.
#[derive(Clone, Copy, Debug)]
pub struct Asked {
    pub client: IpAddr,
    pub at: IpAddr,
    /// Whether it asks by a transport whose signatures are checked: plain DNS, or DNS over
    /// TLS.
    pub signable: bool,
}

/// A socket of an encrypted entry of a resolver, as it is served now: what a client that uses
/// the plain address is told it may use instead.
#[derive(Clone)]
pub struct Encrypted {
    /// The entry it is of, as its listener and how it is written: the sockets of one entry
    /// are told as one.
    pub entry: String,
    pub protocol: resolver::ddr::Protocol,
    pub at: std::net::SocketAddr,
    /// Whether the entry is of every address of the machine.
    pub every: bool,
    pub allow: Allow,
    pub certificate: Arc<crate::certs::Cert>,
    pub server_name: Option<String>,
}

/// A name a task publishes in a resolver's zone, with the addresses it has now.
pub type Published = (String, Vec<IpAddr>);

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
    /// Its encrypted entries, as they are served now.
    encrypted: RwLock<Vec<Encrypted>>,
    /// Its keys of dynamic updates, once what they write to is there.
    updates: std::sync::OnceLock<crate::updates::Updates>,
    /// How many of its sockets are open.
    sockets: std::sync::atomic::AtomicUsize,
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
            encrypted: RwLock::default(),
            updates: std::sync::OnceLock::new(),
            sockets: std::sync::atomic::AtomicUsize::new(0),
            counts: Default::default(),
        })
    }

    /// What the resolver knows from now on: a query being answered ends with what it began
    /// with.
    pub fn set_view(&self, view: View) {
        *self.view.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(view);
    }

    /// How many of its sockets are open: with none, it serves no one.
    pub fn sockets(&self) -> usize {
        self.sockets.load(Ordering::Relaxed)
    }

    pub fn set_sockets(&self, open: usize) {
        self.sockets.store(open, Ordering::Relaxed);
    }

    /// Its zones, each with the names the tasks publish there and the addresses each has now.
    pub fn zones(&self, now: std::time::Instant) -> Vec<(String, Vec<Published>)> {
        let view = Arc::clone(&self.view.read().unwrap_or_else(PoisonError::into_inner));
        view.zones
            .iter()
            .map(|zone| {
                let hosts = zone
                    .hosts
                    .iter()
                    .map(|(name, addresses)| {
                        let live = addresses
                            .iter()
                            .filter(|address| address.expires.is_none_or(|at| at > now))
                            .map(|address| address.ip)
                            .collect();
                        (name.to_ascii().trim_end_matches('.').to_string(), live)
                    })
                    .collect();
                (
                    zone.origin.to_ascii().trim_end_matches('.').to_string(),
                    hosts,
                )
            })
            .collect()
    }

    /// Its keys of dynamic updates: said once, at the start.
    pub fn set_updates(&self, updates: crate::updates::Updates) {
        let _ = self.updates.set(updates);
    }

    pub fn updates(&self) -> Option<&crate::updates::Updates> {
        self.updates.get()
    }

    /// The encrypted entries that are served from now on.
    pub fn set_encrypted(&self, entries: Vec<Encrypted>) {
        *self
            .encrypted
            .write()
            .unwrap_or_else(PoisonError::into_inner) = entries;
    }

    /// The encrypted entries a client may use: each one its `allow` admits, with the name its
    /// certificate is for, read at each answer, so that a renewal for another is told at once.
    fn designated(&self, who: Asked) -> Vec<resolver::ddr::Designated> {
        let entries = self
            .encrypted
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut told: Vec<(String, resolver::ddr::Designated)> = Vec::new();
        let link_local = |ip: &IpAddr| match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
        };
        for entry in entries
            .iter()
            .filter(|entry| allows(&entry.allow, who.client))
        {
            // One that is not got yet can't be used.
            let Some(shown) = entry.certificate.shown() else {
                continue;
            };
            // The listener's own name, or else the first of the certificate that is no
            // wildcard: one of wildcards alone is not told.
            let Some(name) = entry
                .server_name
                .clone()
                .filter(|name| shown.names.iter().any(|of| crate::certs::is_for(of, name)))
                .or_else(|| {
                    shown
                        .names
                        .iter()
                        .find(|name| !name.starts_with("*.") && name.parse::<IpAddr>().is_err())
                        .cloned()
                })
            else {
                continue;
            };
            // An address of a link would need its interface: it is never told. Of an entry
            // on every address, the one the client asked.
            let ip = entry.at.ip();
            if link_local(&ip) || (entry.every && ip != who.at.to_canonical()) {
                continue;
            }
            match told.iter_mut().find(|(of, _)| *of == entry.entry) {
                Some((_, known)) => known.addresses.push(ip),
                None => told.push((
                    entry.entry.clone(),
                    resolver::ddr::Designated {
                        name,
                        protocol: entry.protocol,
                        port: entry.at.port(),
                        addresses: vec![ip],
                    },
                )),
            }
        }
        told.into_iter().map(|(_, designated)| designated).collect()
    }

    fn count(&self, kind: Kind) {
        if let Some(at) = KINDS.iter().position(|(of, _)| *of == kind) {
            self.counts[at].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Answers a message of a client. `limit` is whether the answer goes over UDP, which has
    /// one. None, of what is no message: nothing is answered to it.
    pub async fn answer(&self, bytes: &[u8], allowed: bool, udp: bool) -> Option<Vec<u8>> {
        self.answer_to(bytes, allowed, udp, None).await
    }

    /// The same, of a client that is known: one that asks for the resolver's encrypted
    /// entries is told those it may use.
    pub async fn answer_to(
        &self,
        bytes: &[u8],
        allowed: bool,
        udp: bool,
        who: Option<Asked>,
    ) -> Option<Vec<u8>> {
        let query = Message::from_vec(bytes).ok()?;
        // A response is no query: answering it could start a loop between two servers.
        if query.metadata.message_type == hickory_proto::op::MessageType::Response {
            return None;
        }
        let limit = udp.then(|| resolver::udp_limit(&query));
        // A message signed with a key, or an update, first: before whom the resolver answers,
        // as a key has its own.
        let mut sign = None;
        if let Some(updates) = self.updates.get() {
            let signable = who.is_some_and(|who| who.signable);
            let client = who.map_or(IpAddr::from([0, 0, 0, 0]), |who| who.client);
            match updates
                .handle(bytes, &query, client, signable, allowed, limit)
                .await
            {
                crate::updates::Handled::Reply(reply) => return Some(reply),
                crate::updates::Handled::Sign(at, mac) => sign = Some((at, mac)),
                crate::updates::Handled::No => {}
            }
        }
        // A resolver without encrypted entries asks upstream about resolver.arpa, as about
        // any other name.
        let has_encrypted = !self
            .encrypted
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .is_empty();
        if let (true, true, Some(who)) = (allowed, has_encrypted, who)
            && query.metadata.op_code == hickory_proto::op::OpCode::Query
            && let Some(reply) = resolver::ddr::answer(&query, &self.designated(who))
        {
            self.count(reply.kind);
            return Some(resolver::wire(&reply.message, limit));
        }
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
        if let (Some((at, mac)), Some(updates)) = (sign, self.updates.get()) {
            return Some(updates.sign(at, &reply.message, mac, limit));
        }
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
            "keys": self.updates.get().map(crate::updates::Updates::status),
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
        // Two spellings of one name are one name. A name written in a task keeps its own
        // addresses: a template's of the same name is left out of it, as at a provider. So the
        // names written go first.
        let mut written: std::collections::BTreeSet<resolver::Name> = Default::default();
        let mut spellings: Vec<(&String, &crate::desired::Wanted)> =
            desired.zones.get(key).into_iter().flatten().collect();
        spellings.sort_by_key(|(_, wanted)| !wanted.written);
        for (spelled, wanted) in spellings {
            let Ok(full) = config::names::in_zone(spelled, &zone.zone) else {
                continue;
            };
            let name = config::dns::name_of(&full).to_lowercase();
            if wanted.written {
                written.insert(name.clone());
            } else if written.contains(&name) {
                continue;
            }
            let addresses = hosts.entry(name).or_default();
            for ip in &wanted.addresses {
                if !addresses.iter().any(|address| address.ip == *ip) {
                    addresses.push(Address {
                        ip: *ip,
                        expires: expiry(*ip),
                    });
                }
            }
        }
        // A name the zone has records of an address or a CNAME for is answered by them alone,
        // as they are written: a host that says it is called so changes nothing.
        hosts.retain(|name, _| {
            !zone.records.get(name).is_some_and(|records| {
                records.iter().any(|record| {
                    matches!(
                        record.record_type(),
                        hickory_proto::rr::RecordType::A
                            | hickory_proto::rr::RecordType::AAAA
                            | hickory_proto::rr::RecordType::CNAME
                    )
                })
            })
        });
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
    let at = socket
        .local_addr()
        .map_or(IpAddr::from([0, 0, 0, 0]), |at| at.ip());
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
            let who = Asked {
                client: from.ip(),
                at,
                signable: true,
            };
            if let Some(reply) = runtime
                .answer_to(&bytes, allows(&allow, from.ip()), true, Some(who))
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
    who: Option<Asked>,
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
        let Some(reply) = runtime.answer_to(&bytes, allowed, false, who).await else {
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
        let who = stream.local_addr().ok().map(|at| Asked {
            client: from.ip(),
            at: at.ip(),
            signable: true,
        });
        tokio::spawn(async move {
            let _permit = permit;
            tokio::select! {
                () = stop.cancelled() => {}
                () = connection(stream, allows(&allow, from.ip()), runtime, who) => {}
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

    #[test]
    fn a_record_of_the_zone_stays_as_it_is_written() {
        let config = config::load(
            &CONFIG.replace(
                "      - out CNAME www.example.org.",
                "      - out CNAME www.example.org.\n      - printer A 192.168.1.20\n      - printer TXT \"a note\"\n      - scanner TXT \"a note\"",
            ),
            &config::Sources::none(),
        )
        .unwrap();
        let mut desired = Desired::default();
        let names = desired.zones.entry("home".into()).or_default();
        // As a template makes them, of hosts that say they are called so.
        for spelled in ["printer", "scanner"] {
            names
                .entry(spelled.into())
                .or_default()
                .addresses
                .insert("2001:db8::99".parse().unwrap());
        }
        let view = view_of(&config, "lan", &desired, &BTreeMap::new(), &|_| None);
        let hosts: Vec<String> = view.zones[0]
            .hosts
            .keys()
            .map(ToString::to_string)
            .collect();
        assert_eq!(
            hosts,
            ["scanner.lan.example.com."],
            "printer has an address of its own, which a host called printer doesn't change; scanner has a TXT record alone, beside its addresses"
        );
    }

    #[test]
    fn a_name_written_keeps_its_own_addresses_in_a_resolver_zone() {
        let config = config::load(CONFIG, &config::Sources::none()).unwrap();
        let mut desired = Desired::default();
        let names = desired.zones.entry("home".into()).or_default();
        // Written in full, and a template's of the same name, spelled short.
        let written = names.entry("nas.lan.example.com.".into()).or_default();
        written.written = true;
        written.addresses.insert("2001:db8::55".parse().unwrap());
        names
            .entry("nas".into())
            .or_default()
            .addresses
            .insert("fd00::9".parse().unwrap());
        let view = view_of(&config, "lan", &desired, &BTreeMap::new(), &|_| None);
        let nas: Vec<String> = view.zones[0].hosts
            [&"nas.lan.example.com.".parse::<resolver::Name>().unwrap()]
            .iter()
            .map(|address| address.ip.to_string())
            .collect();
        assert_eq!(nas, ["2001:db8::55"]);
    }

    #[test]
    fn a_zone_is_answered_by_the_resolvers_it_lists_and_by_no_other() {
        let config = config::load(
            r#"
listeners:
  lan:
    listen:
      - dns://127.0.0.1:5300
  guest:
    listen:
      - dns://127.0.0.1:5301
  iot:
    listen:
      - dns://127.0.0.1:5302
resolvers:
  lan:
    listeners:
      - lan
    upstream: 127.0.0.1:1
  guest:
    listeners:
      - guest
    upstream: 127.0.0.1:1
  iot:
    listeners:
      - iot
    upstream: 127.0.0.1:1
zones:
  home:
    provider: resolver
    zone: lan.example.com
    resolvers:
      - lan
      - guest
"#,
            &config::Sources::none(),
        )
        .unwrap();
        let mut desired = Desired::default();
        desired
            .zones
            .entry("home".into())
            .or_default()
            .entry("nas".into())
            .or_default()
            .addresses
            .insert("2001:db8::55".parse().unwrap());
        let hosts = |resolver: &str| -> Vec<String> {
            view_of(&config, resolver, &desired, &BTreeMap::new(), &|_| None)
                .zones
                .iter()
                .flat_map(|zone| {
                    zone.hosts.iter().flat_map(|(name, addresses)| {
                        addresses
                            .iter()
                            .map(move |address| format!("{name} {}", address.ip))
                    })
                })
                .collect()
        };
        assert_eq!(hosts("lan"), ["nas.lan.example.com. 2001:db8::55"]);
        assert_eq!(
            hosts("guest"),
            hosts("lan"),
            "the same, from the same records"
        );
        assert!(hosts("iot").is_empty(), "not of the zone's resolvers");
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

    #[tokio::test]
    async fn a_stop_while_upstream_never_answers_ends_the_server_and_the_query_is_answered() {
        // An upstream server that takes the question and never answers.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(silent.local_addr().unwrap());
        let stop = CancellationToken::new();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let server = tokio::spawn(serve_udp(
            udp,
            runtime,
            Arc::new(vec!["127.0.0.0/8".parse().unwrap()]),
            stop.clone(),
        ));
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client
            .send_to(
                &question("pc.example.org.", RecordType::A).to_vec().unwrap(),
                at,
            )
            .await
            .unwrap();
        let mut asked = [0u8; 512];
        let (length, _) = silent.recv_from(&mut asked).await.unwrap();
        assert!(length > 0, "the question went upstream");
        stop.cancel();
        timeout(Duration::from_secs(1), server)
            .await
            .expect("the server ends at the stop, the query still waiting")
            .unwrap();
        let mut reply = [0u8; 512];
        let (length, _) = timeout(Duration::from_secs(10), client.recv_from(&mut reply))
            .await
            .expect("the query is answered")
            .unwrap();
        assert_eq!(told(&reply[..length]), "ServFail []");
    }

    #[tokio::test]
    async fn a_client_of_the_plain_address_is_told_the_encrypted_entries_it_may_use() {
        use crate::certs::testing::{folder, write};
        use resolver::ddr::Protocol;
        let server = serve("203.0.113.9", 0, ResponseCode::NoError).await;
        let runtime = runtime(server);
        let ask = |runtime: &Arc<Runtime>, client: &str, at: &str| {
            let (runtime, who) = (
                Arc::clone(runtime),
                Asked {
                    client: client.parse().unwrap(),
                    at: at.parse().unwrap(),
                    signable: true,
                },
            );
            async move {
                let query = question("_dns.resolver.arpa.", RecordType::SVCB)
                    .to_vec()
                    .unwrap();
                let reply = Message::from_vec(
                    &runtime
                        .answer_to(&query, true, true, Some(who))
                        .await
                        .unwrap(),
                )
                .unwrap();
                let told: Vec<String> = reply
                    .answers
                    .iter()
                    .map(|record| record.data.to_string())
                    .collect();
                format!("{:?} {}", reply.metadata.response_code, told.join(" | "))
            }
        };
        // Without encrypted entries, the name is asked upstream as any other.
        assert_eq!(
            ask(&runtime, "192.168.1.50", "192.168.1.2").await,
            "NoError "
        );
        assert_eq!(runtime.status()["queries"]["forwarded"], 1);

        let folder = folder("ddr");
        let named = crate::certs::Cert::new(
            "home",
            &write(
                &folder,
                "home",
                &["*.lan.example.com", "dns.lan.example.com", "192.168.1.2"],
            ),
        )
        .unwrap();
        let wild =
            crate::certs::Cert::new("wild", &write(&folder, "wild", &["*.kids.example.com"]))
                .unwrap();
        let lan: Allow = Arc::new(vec![
            "192.168.1.0/24".parse().unwrap(),
            "fd00::/64".parse().unwrap(),
        ]);
        let entry = |entry: &str,
                     protocol: Protocol,
                     at: &str,
                     every: bool,
                     certificate: &Arc<crate::certs::Cert>,
                     server_name: Option<&str>| Encrypted {
            entry: entry.to_string(),
            protocol,
            at: at.parse().unwrap(),
            every,
            allow: Arc::clone(&lan),
            certificate: Arc::clone(certificate),
            server_name: server_name.map(str::to_string),
        };
        runtime.set_encrypted(vec![
            entry(
                "lan tls://853",
                Protocol::Tls,
                "192.168.1.2:853",
                true,
                &named,
                None,
            ),
            entry(
                "lan tls://853",
                Protocol::Tls,
                "[fd00::2]:853",
                true,
                &named,
                None,
            ),
            entry(
                "lan tls://853",
                Protocol::Tls,
                "[fe80::2%3]:853",
                true,
                &named,
                None,
            ),
            entry(
                "lan https://192.168.1.0/24:8443",
                Protocol::Https,
                "192.168.1.2:8443",
                false,
                &named,
                Some("doh.lan.example.com"),
            ),
            entry(
                "lan https://192.168.1.0/24:8443",
                Protocol::Https,
                "192.168.1.3:8443",
                false,
                &named,
                Some("doh.lan.example.com"),
            ),
            entry(
                "kids quic://192.168.1.2",
                Protocol::Quic,
                "192.168.1.2:853",
                false,
                &wild,
                None,
            ),
        ]);
        assert_eq!(
            ask(&runtime, "192.168.1.50", "192.168.1.2").await,
            "NoError 1 dns.lan.example.com. alpn=dot, ipv4hint=192.168.1.2, | 2 doh.lan.example.com. alpn=h2, port=8443 ipv4hint=192.168.1.2,192.168.1.3, unknown7=\"/dns-query{?dns}\",",
            "of an entry on every address, the one asked; the listener's own name; and none of a certificate of wildcards alone"
        );
        assert!(
            ask(&runtime, "fd00::50", "fd00::2")
                .await
                .starts_with("NoError 1 dns.lan.example.com. alpn=dot, ipv6hint=fd00::2, | 2 doh")
        );
        // A client its entries don't answer is told none, and nothing is asked upstream.
        assert_eq!(ask(&runtime, "10.0.0.5", "192.168.1.2").await, "NoError ");
        assert_eq!(runtime.status()["queries"]["forwarded"], 1);
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[tokio::test]
    async fn an_answer_is_kept_for_its_question_alone_whatever_else_it_carries() {
        use hickory_proto::op::MessageType;
        use hickory_proto::rr::rdata::{A, AAAA};
        use hickory_proto::rr::{Name, RData, Record};
        use std::sync::Mutex;
        // Every answer carries records of other names, in every section: a bank's, and one of
        // the resolver's own zone.
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            while let Ok((length, from)) = socket.recv_from(&mut buffer).await {
                let question = Message::from_vec(&buffer[..length]).unwrap();
                let name = question.queries[0].name().clone();
                seen.lock().unwrap().push(name.to_string());
                let mut answer = question.clone();
                answer.metadata.message_type = MessageType::Response;
                let bait = |at: &str| {
                    Record::from_rdata(
                        Name::from_ascii(at).unwrap(),
                        300,
                        RData::A(A("198.51.100.66".parse().unwrap())),
                    )
                };
                answer.add_answer(Record::from_rdata(
                    name,
                    300,
                    RData::A(A("203.0.113.9".parse().unwrap())),
                ));
                answer.add_answer(bait("bank.example."));
                answer.add_authority(bait("nas.lan.example.com."));
                answer.add_additional(bait("bank.example."));
                answer.add_additional(Record::from_rdata(
                    Name::from_ascii("nas.lan.example.com.").unwrap(),
                    300,
                    RData::AAAA(AAAA("2001:db8::66".parse().unwrap())),
                ));
                let _ = socket.send_to(&answer.to_vec().unwrap(), from).await;
            }
        });
        let runtime = runtime(server);
        let ask = |name: &'static str, kind: RecordType| {
            let runtime = Arc::clone(&runtime);
            async move {
                let bytes = runtime
                    .answer(&question(name, kind).to_vec().unwrap(), true, true)
                    .await
                    .unwrap();
                let reply = Message::from_vec(&bytes).unwrap();
                reply
                    .answers
                    .iter()
                    .map(|r| format!("{} {}", r.name, r.data))
                    .collect::<Vec<_>>()
                    .join(", ")
            }
        };
        assert!(
            ask("bait.example.org.", RecordType::A)
                .await
                .starts_with("bait.example.org. 203.0.113.9")
        );
        assert!(
            ask("bank.example.", RecordType::A)
                .await
                .starts_with("bank.example. 203.0.113.9"),
            "asked for itself"
        );
        assert_eq!(
            ask("nas.lan.example.com.", RecordType::AAAA).await,
            "nas.lan.example.com. 2001:db8::55",
            "the resolver's own"
        );
        assert_eq!(
            *asked.lock().unwrap(),
            ["bait.example.org.", "bank.example."]
        );
        assert_eq!(runtime.status()["cache_entries"].as_u64(), Some(2));
    }

    #[tokio::test]
    async fn a_list_blocks_once_its_names_are_there_without_a_restart() {
        let server = serve("203.0.113.9", 0, ResponseCode::NoError).await;
        let runtime = runtime(server);
        let mut config = config::load(CONFIG, &config::Sources::none()).unwrap();
        config.resolvers["lan"].upstream = vec![upstream(server)];
        let ask = |name: &'static str| {
            let runtime = Arc::clone(&runtime);
            async move {
                Message::from_vec(
                    &runtime
                        .answer(&question(name, RecordType::A).to_vec().unwrap(), true, true)
                        .await
                        .unwrap(),
                )
                .unwrap()
            }
        };
        // Not downloaded yet: nothing is blocked.
        runtime.set_view(view_of(
            &config,
            "lan",
            &Desired::default(),
            &BTreeMap::new(),
            &|_| None,
        ));
        assert_eq!(ask("ads.example.org.").await.answers.len(), 1);
        // Its download lands, and the view is made again.
        let lists: BTreeMap<String, Arc<Blocklist>> = [(
            "pro".to_string(),
            Arc::new(Blocklist::parse("tracker.example.org\n")),
        )]
        .into();
        runtime.set_view(view_of(
            &config,
            "lan",
            &Desired::default(),
            &lists,
            &|_| None,
        ));
        let blocked = ask("tracker.example.org.").await;
        assert_eq!(blocked.metadata.response_code, ResponseCode::NXDomain);
        let ttl = u32::try_from(
            config.resolvers["lan"]
                .block
                .as_ref()
                .unwrap()
                .ttl
                .as_secs(),
        )
        .unwrap();
        assert_eq!(blocked.authorities[0].ttl, ttl, "the default TTL");
    }

    /// Serves that runtime over UDP and TCP at one address of this machine, to those clients.
    async fn served(
        runtime: &Arc<Runtime>,
        allow: &[&str],
        stop: &CancellationToken,
    ) -> std::net::SocketAddr {
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let tcp = TcpListener::bind(at).await.unwrap();
        let allow: Allow = Arc::new(allow.iter().map(|net| net.parse().unwrap()).collect());
        tokio::spawn(serve_udp(
            udp,
            Arc::clone(runtime),
            Arc::clone(&allow),
            stop.clone(),
        ));
        tokio::spawn(serve_tcp(tcp, Arc::clone(runtime), allow, stop.clone()));
        at
    }

    /// One message over a new connection of TCP: the reply, or why there is none.
    async fn over_tcp(at: std::net::SocketAddr, bytes: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut stream = tokio::net::TcpStream::connect(at).await?;
        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
        framed.extend_from_slice(bytes);
        stream.write_all(&framed).await?;
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).await?;
        let mut reply = vec![0u8; usize::from(u16::from_be_bytes(length))];
        stream.read_exact(&mut reply).await?;
        Ok(reply)
    }

    /// One message over UDP: the reply.
    async fn over_udp(at: std::net::SocketAddr, bytes: &[u8]) -> Vec<u8> {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        socket.send_to(bytes, at).await.unwrap();
        let mut reply = vec![0u8; 65535];
        let (length, _) = timeout(Duration::from_secs(5), socket.recv_from(&mut reply))
            .await
            .expect("an answer over UDP")
            .unwrap();
        reply.truncate(length);
        reply
    }

    #[tokio::test]
    async fn a_client_outside_the_allow_is_refused_over_tcp_and_nothing_goes_upstream() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(silent.local_addr().unwrap());
        let stop = CancellationToken::new();
        let at = served(&runtime, &["10.0.0.0/8"], &stop).await;
        for name in ["nas.lan.example.com.", "www.example.org."] {
            let bytes = question(name, RecordType::AAAA).to_vec().unwrap();
            assert_eq!(told(&over_tcp(at, &bytes).await.unwrap()), "Refused []");
            assert_eq!(told(&over_udp(at, &bytes).await), "Refused []");
        }
        let mut buffer = [0u8; 512];
        assert!(
            timeout(Duration::from_millis(300), silent.recv_from(&mut buffer))
                .await
                .is_err(),
            "nothing went upstream"
        );
        stop.cancel();
    }

    #[tokio::test]
    async fn many_clients_at_once_each_get_the_answer_to_their_own_question() {
        let server = serve("203.0.113.9", 0, ResponseCode::NoError).await;
        let runtime = runtime(server);
        let stop = CancellationToken::new();
        let at = served(&runtime, &["127.0.0.0/8"], &stop).await;
        let mut asked = tokio::task::JoinSet::new();
        for i in 0..100u16 {
            asked.spawn(async move {
                let name = format!("pc{i}.example.org.");
                let mut query = question(&name, RecordType::A);
                query.metadata.id = 1000 + i;
                let bytes = query.to_vec().unwrap();
                let reply = if i % 2 == 0 {
                    over_udp(at, &bytes).await
                } else {
                    over_tcp(at, &bytes).await.unwrap()
                };
                let reply = Message::from_vec(&reply).unwrap();
                assert_eq!(reply.metadata.id, 1000 + i);
                assert_eq!(reply.queries[0].name().to_string(), name);
                assert_eq!(reply.answers[0].name.to_string(), name);
            });
        }
        while let Some(done) = asked.join_next().await {
            done.unwrap();
        }
        let queries = &runtime.status()["queries"];
        assert_eq!(
            (queries["forwarded"].as_u64(), queries["cached"].as_u64()),
            (Some(100), Some(0)),
            "{queries}"
        );
        stop.cancel();
    }

    #[tokio::test]
    async fn clients_of_tcp_that_say_nothing_or_half_hold_up_no_one_and_are_let_go() {
        let server = serve("203.0.113.9", 0, ResponseCode::NoError).await;
        let runtime = runtime(server);
        let stop = CancellationToken::new();
        let at = served(&runtime, &["127.0.0.0/8"], &stop).await;
        let bytes = question("nas.lan.example.com.", RecordType::AAAA)
            .to_vec()
            .unwrap();
        let mut idle = Vec::new();
        for i in 0..40 {
            let mut stream = tokio::net::TcpStream::connect(at).await.unwrap();
            if i % 2 == 1 {
                // A length, and less than it says.
                let mut half = 100u16.to_be_bytes().to_vec();
                half.extend_from_slice(&bytes[..10]);
                stream.write_all(&half).await.unwrap();
            }
            idle.push(stream);
        }
        let start = std::time::Instant::now();
        assert_eq!(
            told(&over_udp(at, &bytes).await),
            "NoError [AAAA 2001:db8::55]"
        );
        assert_eq!(
            told(&over_tcp(at, &bytes).await.unwrap()),
            "NoError [AAAA 2001:db8::55]"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        // After the idle time, each is let go.
        for mut stream in idle {
            let mut buffer = [0u8; 1];
            let read = timeout(IDLE + Duration::from_secs(5), stream.read(&mut buffer))
                .await
                .expect("let go after the idle time");
            assert_eq!(read.unwrap_or(0), 0);
        }
        assert!(start.elapsed() >= IDLE - Duration::from_secs(1));
        stop.cancel();
    }

    #[tokio::test]
    async fn an_answer_past_65535_bytes_is_sent_truncated_over_tcp() {
        let text: String = (0..330)
            .map(|i| {
                format!(
                    "      - 'huge.example.com. TXT \"{i:03} {}\"'\n",
                    "x".repeat(200)
                )
            })
            .collect();
        let config = config::load(
            &CONFIG.replace(
                "      - www.example.com. CNAME nas.lan.example.com.\n",
                &format!("      - www.example.com. CNAME nas.lan.example.com.\n{text}"),
            ),
            &config::Sources::none(),
        )
        .unwrap();
        let runtime = Runtime::new("lan", &config.resolvers["lan"]);
        let stop = CancellationToken::new();
        let at = served(&runtime, &["127.0.0.0/8"], &stop).await;
        let bytes = question("huge.example.com.", RecordType::TXT)
            .to_vec()
            .unwrap();
        let reply = over_tcp(at, &bytes).await.expect("an answer over TCP");
        assert!(Message::from_vec(&reply).unwrap().metadata.truncation);
        stop.cancel();
    }

    #[tokio::test]
    async fn the_entry_told_is_of_the_certificate_as_it_is_now_and_none_of_one_not_got_yet() {
        use crate::certs::testing::{folder, write};
        use resolver::ddr::Protocol;
        let server = serve("203.0.113.9", 0, ResponseCode::NoError).await;
        let runtime = runtime(server);
        let folder = folder("ddr-renewal");
        let files = write(&folder, "home", &["old.lan.example.com"]);
        let renewed = crate::certs::Cert::new("home", &files).unwrap();
        let pending = crate::certs::Cert::new(
            "pending",
            &config::Certificate {
                certificate: folder.join("pending.pem"),
                key: folder.join("pending.key"),
                acme: Some(config::dns::Acme {
                    names: vec!["pending.lan.example.com".into()],
                    zone: "example.com".into(),
                    email: None,
                    directory: "https://acme.example/directory".into(),
                    root: None,
                }),
            },
        )
        .unwrap();
        let entry = |entry: &str,
                     port: u16,
                     certificate: &Arc<crate::certs::Cert>,
                     server_name: Option<&str>| Encrypted {
            entry: entry.to_string(),
            protocol: Protocol::Tls,
            at: std::net::SocketAddr::new("192.168.1.2".parse().unwrap(), port),
            every: false,
            allow: Arc::new(vec!["192.168.1.0/24".parse().unwrap()]),
            certificate: Arc::clone(certificate),
            server_name: server_name.map(str::to_string),
        };
        runtime.set_encrypted(vec![
            // A name the certificate is not for: its first name is told instead.
            entry("lan", 853, &renewed, Some("other.example.net")),
            entry("later", 854, &pending, None),
        ]);
        let ask = || {
            let runtime = Arc::clone(&runtime);
            async move {
                let query = question("_dns.resolver.arpa.", RecordType::SVCB)
                    .to_vec()
                    .unwrap();
                let who = Asked {
                    client: "192.168.1.50".parse().unwrap(),
                    at: "192.168.1.2".parse().unwrap(),
                    signable: true,
                };
                let reply = Message::from_vec(
                    &runtime
                        .answer_to(&query, true, true, Some(who))
                        .await
                        .unwrap(),
                )
                .unwrap();
                reply
                    .answers
                    .iter()
                    .map(|record| record.data.to_string())
                    .collect::<Vec<_>>()
            }
        };
        assert_eq!(
            ask().await,
            ["1 old.lan.example.com. alpn=dot, ipv4hint=192.168.1.2,"],
            "none of the one not got yet"
        );
        let new = write(&folder.join("new"), "home", &["new.lan.example.com"]);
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
        renewed.renew();
        assert_eq!(
            ask().await,
            ["1 new.lan.example.com. alpn=dot, ipv4hint=192.168.1.2,"],
            "the renewal's name, at once"
        );
        let _ = std::fs::remove_dir_all(&folder);
    }
}
