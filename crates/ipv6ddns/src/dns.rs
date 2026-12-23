//! A running resolver: its view, its cache and its upstream servers, and how it serves plain DNS
//! over UDP and TCP.

use std::collections::BTreeMap;
use std::net::IpAddr;
// A 64-bit counter where the processor has no 64-bit atomics, such as ARMv5.
use portable_atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use config::Config;
use resolver::{
    Address, Blocklist, Cache, Hit, Kind, Message, Route, StaleAnswer, Step, View, Zone,
};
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

/// How many UDP queries are answered concurrently, and how many TCP connections may be open;
/// anything beyond is not accepted.
const AT_ONCE: usize = 1024;
const CONNECTIONS: usize = 256;

/// Raises the process's open file limit to its maximum. Each socket, connection and upstream query
/// uses one, and the limits above add up, per machine address, past the 1024 that systemd and most
/// shells set. The Go runtime did this by itself.
pub fn raise_open_files() {
    #[cfg(unix)]
    {
        use nix::sys::resource::{Resource, getrlimit, setrlimit};
        let Ok((soft, hard)) = getrlimit(Resource::RLIMIT_NOFILE) else {
            return;
        };
        // macOS refuses more than its OPEN_MAX, whatever the hard limit says.
        for wanted in [hard, hard.min(10240)] {
            if wanted <= soft || setrlimit(Resource::RLIMIT_NOFILE, wanted, hard).is_ok() {
                return;
            }
        }
    }
}

/// How long a socket pauses after a connection it couldn't accept. An error such as running out of
/// file descriptors leaves the socket ready, so the next accept fails at once, and a loop without a
/// pause would spin a whole CPU for as long as it lasts.
const ACCEPT_PAUSE: std::time::Duration = std::time::Duration::from_millis(200);

/// Waits `ACCEPT_PAUSE` after a failed accept; false if `stop` comes first.
pub async fn after_failed_accept(stop: &CancellationToken) -> bool {
    tokio::select! {
        () = stop.cancelled() => false,
        () = tokio::time::sleep(ACCEPT_PAUSE) => true,
    }
}

/// How many cached answers are refreshed in the background at once. Past that, an answer isn't
/// refreshed until a later client asks for it, so a burst doesn't flood upstream.
const REFRESHES: usize = 64;
/// How long a client waits for upstream when a stale answer is available, as RFC 8767 recommends.
/// After that it gets the stale answer, and upstream's answer goes into the cache when it arrives.
const CLIENT_TIME: std::time::Duration = std::time::Duration::from_millis(1800);
/// Why a stale answer was given, as counted.
const STALE_REASONS: [&str; 3] = ["failure", "timeout", "at_once"];

/// Aborts a task when dropped.
struct Abort(tokio::task::AbortHandle);

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Stands in for the upstream servers in a test.
#[cfg(test)]
type Upstream = Arc<
    dyn Fn(Message) -> std::pin::Pin<Box<dyn std::future::Future<Output = Option<Message>> + Send>>
        + Send
        + Sync,
>;

/// Whether upstream's result is a failure: no answer, or a server that couldn't answer.
fn failed(answer: Option<&Message>) -> bool {
    answer.is_none_or(|answer| {
        matches!(
            answer.metadata.response_code,
            hickory_proto::op::ResponseCode::ServFail | hickory_proto::op::ResponseCode::Refused
        )
    })
}

/// The cache's clock: tokio's, which a test can pause and advance.
fn cache_now() -> std::time::Instant {
    tokio::time::Instant::now().into_std()
}
/// How long a TCP connection may stay silent.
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

/// The addresses each task named in an `allow` currently takes, by task name.
pub type TaskAddresses = BTreeMap<String, std::collections::BTreeSet<IpAddr>>;

/// The tasks' addresses, as they change.
pub type Admitted = tokio::sync::watch::Receiver<Arc<TaskAddresses>>;

/// The clients an `allow` admits: its networks, plus the addresses its tasks take at the moment of
/// each query. A task that takes no address now admits no one.
#[derive(Debug)]
pub struct Clients {
    networks: Vec<Prefix>,
    tasks: Vec<String>,
    admitted: Option<Admitted>,
}

impl Clients {
    /// The written entries, whose tasks' addresses `admitted` tracks.
    pub fn of(written: &config::Clients, admitted: &Admitted) -> Self {
        Self {
            networks: written.networks.clone(),
            tasks: written.tasks.clone(),
            admitted: (!written.tasks.is_empty()).then(|| admitted.clone()),
        }
    }

    /// Every client: for a server without an `allow`, limited only by its `listen`.
    pub fn everyone() -> Self {
        vec![
            Prefix::new(std::net::Ipv4Addr::UNSPECIFIED.into(), 0).expect("a prefix of no bits"),
            Prefix::new(std::net::Ipv6Addr::UNSPECIFIED.into(), 0).expect("a prefix of no bits"),
        ]
        .into()
    }
}

/// Networks only.
impl From<Vec<Prefix>> for Clients {
    fn from(networks: Vec<Prefix>) -> Self {
        Self {
            networks,
            tasks: Vec::new(),
            admitted: None,
        }
    }
}

impl FromIterator<Prefix> for Clients {
    fn from_iter<I: IntoIterator<Item = Prefix>>(networks: I) -> Self {
        networks.into_iter().collect::<Vec<_>>().into()
    }
}

/// The clients a socket answers.
pub type Allow = Arc<Clients>;

/// The written entries, as a server reads them; none means everyone.
pub fn allow_of(written: Option<&config::Clients>, admitted: &Admitted) -> Option<Allow> {
    written.map(|written| Arc::new(Clients::of(written, admitted)))
}

pub fn allows(allow: &Clients, client: IpAddr) -> bool {
    let client = client.to_canonical();
    if allow
        .networks
        .iter()
        .any(|network| network.contains(client))
    {
        return true;
    }
    let Some(admitted) = &allow.admitted else {
        return false;
    };
    let now = admitted.borrow();
    allow.tasks.iter().any(|task| {
        now.get(task)
            .is_some_and(|addresses| addresses.contains(&client))
    })
}

/// Who is asking, and at which of the machine's addresses.
#[derive(Clone, Copy, Debug)]
pub struct Asked {
    pub client: IpAddr,
    pub at: IpAddr,
    /// Whether it asks over a transport whose signatures are checked: plain DNS, or DNS over TLS.
    pub signable: bool,
}

/// A socket of one of the resolver's encrypted entries, as currently served: what a client using
/// the plain address is told it may use instead.
#[derive(Clone)]
pub struct Encrypted {
    /// The entry it belongs to, as its listener and its written form: all sockets of one entry are
    /// reported as one.
    pub entry: String,
    pub protocol: resolver::ddr::Protocol,
    pub at: std::net::SocketAddr,
    /// Whether the entry covers every address of the machine.
    pub every: bool,
    pub allow: Allow,
    pub certificate: Arc<crate::certs::Cert>,
    pub server_name: Option<String>,
}

/// The name a client of an encrypted entry is told to verify the certificate against: the
/// listener's own, if the certificate covers it, or else the certificate's first name that is
/// neither a wildcard nor an address. None for a certificate with only wildcards.
pub fn designated_name(server_name: Option<&str>, certificate: &[String]) -> Option<String> {
    server_name
        .filter(|name| certificate.iter().any(|of| crate::certs::is_for(of, name)))
        .map(str::to_string)
        .or_else(|| {
            certificate
                .iter()
                .find(|name| !name.starts_with("*.") && name.parse::<IpAddr>().is_err())
                .cloned()
        })
}

/// A name a task publishes in a resolver zone, with its current addresses.
pub type Published = (String, Vec<IpAddr>);

/// A running resolver.
pub struct Runtime {
    pub name: String,
    view: RwLock<Arc<View>>,
    cache: Mutex<Cache>,
    /// A handle to itself, for background refreshes upstream.
    me: std::sync::Weak<Runtime>,
    /// The answers being refreshed in the background.
    refreshes: Arc<Semaphore>,
    prefetches: AtomicU64,
    /// The stale answers given, by reason: indexed like `STALE_REASONS`.
    stale: [AtomicU64; 3],
    #[cfg(test)]
    upstream: std::sync::OnceLock<Upstream>,
    pub forwarder: Forwarder,
    /// The servers of each `forward` domain, in configuration order.
    forwards: Vec<(String, Forwarder)>,
    /// What it blocks, as configured, for the report.
    block: Option<config::dns::Block>,
    /// Its encrypted entries, as currently served.
    encrypted: RwLock<Vec<Encrypted>>,
    /// Its dynamic update keys, once what they write to exists.
    updates: std::sync::OnceLock<crate::updates::Updates>,
    /// How many of its sockets are open.
    sockets: std::sync::atomic::AtomicUsize,
    counts: [AtomicU64; 7],
}

impl Runtime {
    pub fn new(name: &str, settings: &config::Resolver) -> Arc<Self> {
        Arc::new_cyclic(|me| Self {
            name: name.to_string(),
            view: RwLock::new(Arc::new(View {
                own: settings.records.clone(),
                private_reverse: settings.private_reverse,
                ..View::default()
            })),
            cache: Mutex::new(Cache::with(settings.cache)),
            me: me.clone(),
            refreshes: Arc::new(Semaphore::new(REFRESHES)),
            prefetches: AtomicU64::new(0),
            stale: Default::default(),
            #[cfg(test)]
            upstream: std::sync::OnceLock::new(),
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

    /// What the resolver knows from now on; a query being answered finishes with the view it
    /// started with.
    pub fn set_view(&self, view: View) {
        *self.view.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(view);
    }

    /// How many of its sockets are open; with none, it serves no one.
    pub fn sockets(&self) -> usize {
        self.sockets.load(Ordering::Relaxed)
    }

    pub fn set_sockets(&self, open: usize) {
        self.sockets.store(open, Ordering::Relaxed);
    }

    /// Its zones, each with the names tasks publish there and their current addresses, in
    /// [`values::name_order`], as a provider zone has them.
    pub fn zones(&self, now: std::time::Instant) -> Vec<(String, Vec<Published>)> {
        let view = Arc::clone(&self.view.read().unwrap_or_else(PoisonError::into_inner));
        view.zones
            .iter()
            .map(|zone| {
                let mut hosts: Vec<Published> = zone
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
                hosts.sort_by(|a, b| values::name_order(&a.0, &b.0));
                (
                    zone.origin.to_ascii().trim_end_matches('.').to_string(),
                    hosts,
                )
            })
            .collect()
    }

    /// Its dynamic update keys: set once, at start.
    pub fn set_updates(&self, updates: crate::updates::Updates) {
        let _ = self.updates.set(updates);
    }

    pub fn updates(&self) -> Option<&crate::updates::Updates> {
        self.updates.get()
    }

    /// The encrypted entries served from now on.
    pub fn set_encrypted(&self, entries: Vec<Encrypted>) {
        *self
            .encrypted
            .write()
            .unwrap_or_else(PoisonError::into_inner) = entries;
    }

    /// The encrypted entries a client may use: each one whose `allow` admits it, with the name its
    /// certificate covers, read at each answer so a renewal for another name shows at once.
    fn designated(&self, who: Asked) -> Vec<resolver::ddr::Designated> {
        let entries = self
            .encrypted
            .read()
            .unwrap_or_else(PoisonError::into_inner);
        let mut told: Vec<(String, resolver::ddr::Designated)> = Vec::new();
        let link_local = |ip: &IpAddr| match ip {
            IpAddr::V4(v4) => v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_unicast_link_local(),
        };
        for entry in entries
            .iter()
            .filter(|entry| allows(&entry.allow, who.client))
        {
            // A certificate not obtained yet can't be used.
            let Some(shown) = entry.certificate.shown() else {
                continue;
            };
            let Some(name) = designated_name(entry.server_name.as_deref(), &shown.names) else {
                continue;
            };
            // A link-local address would need its interface, so it is never offered. For an entry
            // on every address, the one the client asked at.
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

    /// Answers a client's message. `udp` says whether the answer goes over UDP, which has a size
    /// limit. None for something that isn't a DNS message: nothing is answered.
    pub async fn answer(&self, bytes: &[u8], allowed: bool, udp: bool) -> Option<Vec<u8>> {
        self.answer_to(bytes, allowed, udp, None).await
    }

    /// The same, for a known client: one asking for the resolver's encrypted entries is told those
    /// it may use.
    pub async fn answer_to(
        &self,
        bytes: &[u8],
        allowed: bool,
        udp: bool,
        who: Option<Asked>,
    ) -> Option<Vec<u8>> {
        let query = Message::from_vec(bytes).ok()?;
        // A response is not a query: answering it could start a loop between two servers.
        if query.metadata.message_type == hickory_proto::op::MessageType::Response {
            return None;
        }
        let limit = udp.then(|| resolver::udp_limit(&query));
        // A message signed with a key, or an update, comes first, before the allowed-clients check,
        // since a key has its own.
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
        // A resolver without encrypted entries asks upstream about resolver.arpa, like any other
        // name.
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
            Step::Ask(pending) => self.ask(pending).await,
        };
        self.count(reply.kind);
        if let (Some((at, mac)), Some(updates)) = (sign, self.updates.get()) {
            return Some(updates.sign(at, &reply.message, mac, limit));
        }
        Some(resolver::wire(&reply.message, limit))
    }

    /// Asks upstream, or a forwarded domain's servers: only they are asked about the domain's
    /// names, since the upstream servers don't know them.
    async fn ask_upstream(&self, route: Route, question: &Message) -> Option<Message> {
        #[cfg(test)]
        if let Some(upstream) = self.upstream.get() {
            return upstream(question.clone()).await;
        }
        let forwarder = match route {
            Route::Upstream => Some(&self.forwarder),
            Route::Domain(at) => self.forwards.get(at).map(|(_, forwarder)| forwarder),
        };
        match forwarder {
            Some(forwarder) => forwarder.ask(question).await,
            None => None,
        }
    }

    /// Asks upstream, and caches the answer.
    async fn ask_and_keep(&self, route: Route, question: &Message) -> Option<Message> {
        let answer = self.ask_upstream(route, question).await;
        let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
        match &answer {
            Some(answer) => cache.put(question, answer, cache_now()),
            None => cache.let_go(question),
        }
        answer
    }

    /// Refreshes a cached answer in the background. With too many refreshes running, it doesn't
    /// now, and may be refreshed later. Returns whether it was refreshed.
    fn refresh(&self, route: Route, question: Message) -> bool {
        let (Some(me), Ok(permit)) = (
            self.me.upgrade(),
            self.refreshes.clone().try_acquire_owned(),
        ) else {
            self.cache
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .let_go(&question);
            return false;
        };
        tokio::spawn(async move {
            me.ask_and_keep(route, &question).await;
            drop(permit);
        });
        true
    }

    fn count_stale(&self, reason: &str) {
        if let Some(at) = STALE_REASONS.iter().position(|of| *of == reason) {
            self.stale[at].fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The reply to an upstream query: from the cache, fresh or stale, or what upstream answers.
    async fn ask(&self, pending: resolver::Pending) -> resolver::Reply {
        let question = pending.upstream();
        let route = pending.route;
        let (hit, policy) = {
            let mut cache = self.cache.lock().unwrap_or_else(PoisonError::into_inner);
            (cache.lookup(&question, cache_now()), cache.policy())
        };
        match hit {
            Some(Hit::Fresh { answer, refresh }) => {
                // Counted when it is refreshed, not when there is no slot for it.
                if refresh && self.refresh(route, question) {
                    self.prefetches.fetch_add(1, Ordering::Relaxed);
                }
                pending.complete(Some(&answer), true)
            }
            Some(Hit::Stale { answer, refresh }) if policy.answer == StaleAnswer::AtOnce => {
                if refresh {
                    self.refresh(route, question);
                }
                self.count_stale("at_once");
                pending.complete(Some(&answer), true)
            }
            Some(Hit::Stale { answer: stale, .. }) => {
                // Upstream is queried in its own task, so its answer is cached even when it arrives
                // after the client's time, using a refresh slot so that work outliving its client
                // is bounded. Without a slot, it is queried as part of the client's request, and
                // dropped with it.
                let Some(me) = self.me.upgrade() else {
                    return pending.complete(Some(&stale), true);
                };
                let asked = question.clone();
                let permit = self.refreshes.clone().try_acquire_owned().ok();
                let tied = permit.is_none();
                let mut asking = tokio::spawn(async move {
                    let answer = me.ask_and_keep(route, &asked).await;
                    drop(permit);
                    answer
                });
                let _abort = tied.then(|| Abort(asking.abort_handle()));
                tokio::select! {
                    answered = &mut asking => match answered.ok().flatten() {
                        Some(answer) if !failed(Some(&answer)) => pending.complete(Some(&answer), false),
                        _ => {
                            self.count_stale("failure");
                            pending.complete(Some(&stale), true)
                        }
                    },
                    () = tokio::time::sleep(CLIENT_TIME) => {
                        self.count_stale("timeout");
                        pending.complete(Some(&stale), true)
                    }
                }
            }
            None => {
                let answer = self.ask_and_keep(route, &question).await;
                pending.complete(answer.as_ref(), false)
            }
        }
    }

    /// Its status, for `/status.json`.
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
        let servers = |forwarder: &Forwarder| -> Vec<Value> {
            forwarder
                .status()
                .into_iter()
                .map(|(written, failures, addresses)| json!({"server": written, "failures": failures, "addresses": addresses}))
                .collect()
        };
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
        let now = cache_now();
        cache.sweep(now);
        let stale: serde_json::Map<String, Value> = STALE_REASONS
            .iter()
            .zip(&self.stale)
            .map(|(reason, count)| ((*reason).to_string(), json!(count.load(Ordering::Relaxed))))
            .collect();
        let forwards: Vec<Value> = self
            .forwards
            .iter()
            .map(|(domain, forwarder)| json!({"domain": domain, "upstream": servers(forwarder)}))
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
            "upstream": servers(&self.forwarder),
            "forward": forwards,
            "keys": self.updates.get().map(crate::updates::Updates::status),
            "block": block,
            "zones": zones,
            "records": view.own.values().map(Vec::len).sum::<usize>(),
            "cache_entries": cache.len(),
            "cache_size": cache.policy().size,
            "cache_stale_entries": cache.stale(now),
            "cache_prefetches": self.prefetches.load(Ordering::Relaxed),
            "cache_stale_answers": stale,
        })
    }
}

/// What a resolver knows: its zones, with the names tasks publish there and their current
/// addresses. `expiry` says when an address ends; never, for one no host has.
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
        // Two spellings of one name are one name. A fixed name in a task keeps its own addresses:
        // a template name of the same spelling is left out of it, as at a provider. So literal
        // names go first.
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
                let ptr = wanted.ptr.get(ip).copied();
                match addresses.iter_mut().find(|address| address.ip == *ip) {
                    // Another spelling of the name has it too: the better rank of the two.
                    Some(address) => {
                        address.ptr = match (address.ptr, ptr) {
                            (Some(a), Some(b)) => Some(a.min(b)),
                            (a, b) => a.or(b),
                        };
                    }
                    None => addresses.push(Address {
                        ip: *ip,
                        expires: expiry(*ip),
                        ptr,
                    }),
                }
            }
        }
        // A name the zone has address or CNAME records for is answered only by them, as written: a
        // host claiming that name changes nothing.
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
            reverse: match zone.ptr {
                config::dns::Ptr::First => resolver::Reverse::First,
                config::dns::Ptr::All => resolver::Reverse::All,
            },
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
        // A list with no names yet, such as one not downloaded, blocks nothing.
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

/// Answers a UDP socket's queries until `stop`.
pub async fn serve_udp(
    socket: UdpSocket,
    runtime: Arc<Runtime>,
    allow: Allow,
    stop: CancellationToken,
) {
    // A socket is bound to one machine address, never all of them (listen.rs opens one per
    // address): this is the address the client asked at, which offering the encrypted entries
    // needs.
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
                    debug!(%error, "reading a query over UDP failed");
                    continue;
                }
            },
        };
        // Past the concurrency limit, a query is dropped: its client asks again.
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

/// Answers one connection's queries, each prefixed with its length.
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

/// Answers a TCP socket's connections until `stop`.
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
                    debug!(%error, "accepting a connection to a resolver failed");
                    if !after_failed_accept(&stop).await {
                        return;
                    }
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

    #[test]
    fn an_allow_of_a_task_admits_its_addresses_as_they_are_at_each_question() {
        let written = config::Clients {
            networks: vec!["10.0.0.0/8".parse().unwrap()],
            tasks: vec!["laptop".into()],
        };
        let (tx, admitted) = tokio::sync::watch::channel(Arc::new(TaskAddresses::new()));
        let allow = Clients::of(&written, &admitted);
        let laptop: IpAddr = "192.168.1.9".parse().unwrap();
        // Before discovery finds it, the task admits no one; its networks do.
        assert!(!allows(&allow, laptop));
        assert!(allows(&allow, "10.1.2.3".parse().unwrap()));
        let with = |ips: &[&str]| {
            Arc::new(TaskAddresses::from([(
                "laptop".to_string(),
                ips.iter().map(|ip| ip.parse().unwrap()).collect(),
            )]))
        };
        tx.send_replace(with(&["192.168.1.9", "fd00::9"]));
        assert!(allows(&allow, laptop));
        assert!(allows(&allow, "fd00::9".parse().unwrap()));
        // An IPv4 client of a dual-stack socket arrives as an IPv6 address.
        assert!(allows(&allow, "::ffff:192.168.1.9".parse().unwrap()));
        assert!(!allows(&allow, "192.168.1.10".parse().unwrap()));
        // An address the task no longer takes is refused at once.
        tx.send_replace(with(&["fd00::9"]));
        assert!(!allows(&allow, laptop));
        // A task not named in this allow admits no one here.
        tx.send_replace(Arc::new(TaskAddresses::from([(
            "phone".to_string(),
            [laptop].into(),
        )])));
        assert!(!allows(&allow, laptop));
    }
    use crate::forward::testing::{question, serve, upstream};

    #[tokio::test(start_paused = true)]
    async fn a_failed_accept_waits_before_the_next_and_not_past_the_stop() {
        let stop = CancellationToken::new();
        let start = tokio::time::Instant::now();
        assert!(after_failed_accept(&stop).await);
        assert_eq!(start.elapsed(), ACCEPT_PAUSE);
        stop.cancel();
        let start = tokio::time::Instant::now();
        assert!(!after_failed_accept(&stop).await);
        assert_eq!(start.elapsed(), std::time::Duration::ZERO);
    }

    #[cfg(unix)]
    #[test]
    fn the_files_the_process_may_open_are_raised_to_the_most_it_may() {
        use nix::sys::resource::{Resource, getrlimit};
        let (_, hard) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        raise_open_files();
        let (soft, _) = getrlimit(Resource::RLIMIT_NOFILE).unwrap();
        assert!(soft == hard || soft >= 10240, "{soft} of {hard}");
    }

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

    /// A resolver for the configuration above, with that upstream server, and the name `nas` with
    /// an address.
    fn runtime(server: std::net::SocketAddr) -> Arc<Runtime> {
        runtime_with(server, resolver::Policy::default())
    }

    /// The same, with a cache using that policy.
    fn runtime_with(server: std::net::SocketAddr, policy: resolver::Policy) -> Arc<Runtime> {
        let mut config = config::load(CONFIG, &config::Sources::none()).unwrap();
        config.resolvers["lan"].cache = policy;
        config.resolvers["lan"].upstream = vec![upstream(server)];
        // The forwarded domain has different servers, where no one answers.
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
    fn a_zones_names_are_told_a_name_before_those_under_it_and_numbers_by_their_value() {
        let config = config::load(CONFIG, &config::Sources::none()).unwrap();
        let runtime = Runtime::new("lan", &config.resolvers["lan"]);
        let mut desired = Desired::default();
        let names = desired.zones.entry("home".into()).or_default();
        for spelled in ["nas-2", "10", "x.9", "nas", "9", "*"] {
            names
                .entry(spelled.into())
                .or_default()
                .addresses
                .insert("2001:db8::55".parse().unwrap());
        }
        runtime.set_view(view_of(&config, "lan", &desired, &BTreeMap::new(), &|_| {
            None
        }));
        let zones = runtime.zones(std::time::Instant::now());
        let told: Vec<&str> = zones[0].1.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            told,
            [
                "*.lan.example.com",
                "9.lan.example.com",
                "x.9.lan.example.com",
                "10.lan.example.com",
                "nas.lan.example.com",
                "nas-2.lan.example.com",
            ]
        );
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
        // As a template makes them, from hosts claiming those names.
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
        // Written in full, plus a template's name of the same spelling, written short.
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
        // A name on a list isn't queried, and one in a forwarded domain is queried only at its
        // servers: no one answers there, and upstream isn't asked instead.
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
        let (udp, tcp, at) = crate::forward::testing::udp_and_tcp().await;
        let allow: Allow = Arc::new(vec!["127.0.0.0/8".parse().unwrap()].into());
        tokio::spawn(serve_udp(
            udp,
            Arc::clone(&runtime),
            Arc::clone(&allow),
            stop.clone(),
        ));
        tokio::spawn(serve_tcp(tcp, Arc::clone(&runtime), allow, stop.clone()));

        // The forwarder queries like a client: over UDP, and over TCP for what doesn't fit.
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

        // A socket that allows no one refuses.
        let closed = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let closed_at = closed.local_addr().unwrap();
        tokio::spawn(serve_udp(
            closed,
            Arc::clone(&runtime),
            Arc::new(Vec::new().into()),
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
        // An upstream server that accepts the query and never answers.
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let runtime = runtime(silent.local_addr().unwrap());
        let stop = CancellationToken::new();
        let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = udp.local_addr().unwrap();
        let server = tokio::spawn(serve_udp(
            udp,
            runtime,
            Arc::new(vec!["127.0.0.0/8".parse().unwrap()].into()),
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
        // Without encrypted entries, the name is asked upstream like any other.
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
        let lan: Allow = Arc::new(
            vec![
                "192.168.1.0/24".parse().unwrap(),
                "fd00::/64".parse().unwrap(),
            ]
            .into(),
        );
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
        // A client none of its entries answers is offered none, and nothing is asked upstream.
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
        // Every answer carries records for other names, in every section: a bank's, and one from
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
        // Its download lands, and the view is rebuilt.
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
        let (udp, tcp, at) = crate::forward::testing::udp_and_tcp().await;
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

    /// One message over a new TCP connection: the reply, or why there is none.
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
                // A length prefix, followed by fewer bytes than it says.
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
        // After the idle time, each is dropped.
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
                    alias: None,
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
            allow: Arc::new(vec!["192.168.1.0/24".parse().unwrap()].into()),
            certificate: Arc::clone(certificate),
            server_name: server_name.map(str::to_string),
        };
        runtime.set_encrypted(vec![
            // A name the certificate doesn't cover: its first name is offered instead.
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

    /// How the test's upstream answers.
    #[derive(Clone, Copy)]
    enum Says {
        /// An address derived from the query count, with that TTL.
        Address(u32),
        Nothing,
        ServFail,
    }

    /// An upstream that answers after `delay` as `says` dictates, and counts its queries.
    struct Fake {
        asked: AtomicU64,
        says: Mutex<(Says, Duration)>,
    }

    impl Fake {
        fn set(&self, says: Says, delay: Duration) {
            *self.says.lock().unwrap() = (says, delay);
        }

        fn asked(&self) -> u64 {
            self.asked.load(Ordering::Relaxed)
        }
    }

    fn faked(policy: resolver::Policy) -> (Arc<Runtime>, Arc<Fake>) {
        use hickory_proto::op::MessageType;
        use hickory_proto::rr::rdata::A;
        let runtime = runtime_with("127.0.0.1:1".parse().unwrap(), policy);
        let fake = Arc::new(Fake {
            asked: AtomicU64::new(0),
            says: Mutex::new((Says::Address(100), Duration::from_millis(50))),
        });
        let of = Arc::clone(&fake);
        let upstream: Upstream = Arc::new(move |question: Message| {
            let fake = Arc::clone(&of);
            Box::pin(async move {
                let count = fake.asked.fetch_add(1, Ordering::Relaxed) + 1;
                let (says, delay) = *fake.says.lock().unwrap();
                tokio::time::sleep(delay).await;
                let mut answer = question.clone();
                answer.metadata.message_type = MessageType::Response;
                match says {
                    Says::Address(ttl) => {
                        answer.add_answer(resolver::Record::from_rdata(
                            question.queries[0].name().clone(),
                            ttl,
                            resolver::RData::A(A::new(203, 0, 113, count as u8)),
                        ));
                        Some(answer)
                    }
                    Says::Nothing => None,
                    Says::ServFail => {
                        answer.metadata.response_code = ResponseCode::ServFail;
                        Some(answer)
                    }
                }
            })
        });
        assert!(runtime.upstream.set(upstream).is_ok());
        (runtime, fake)
    }

    /// What a client gets for a name, and how long it waited.
    async fn asked(runtime: &Runtime, name: &str) -> (String, Option<u32>, Duration) {
        let start = tokio::time::Instant::now();
        let reply = runtime
            .answer(&question(name, RecordType::A).to_vec().unwrap(), true, true)
            .await
            .unwrap();
        let ttl = Message::from_vec(&reply)
            .unwrap()
            .answers
            .first()
            .map(|record| record.ttl);
        (told(&reply), ttl, start.elapsed())
    }

    fn policy(prefetch: bool, keep: u64, answer: StaleAnswer) -> resolver::Policy {
        resolver::Policy {
            size: 100,
            prefetch,
            keep: Duration::from_secs(keep),
            answer,
            stale_ttl: resolver::STALE_TTL,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_answer_in_its_last_tenth_is_told_at_once_and_asked_again_once_behind_it() {
        let (runtime, fake) = faked(policy(true, 0, StaleAnswer::OnFailure));
        let name = "www.example.org.";
        asked(&runtime, name).await;
        assert_eq!(fake.asked(), 1);
        tokio::time::advance(Duration::from_secs(89)).await;
        let (_, ttl, _) = asked(&runtime, name).await;
        assert_eq!(
            (ttl, fake.asked()),
            (Some(11), 1),
            "not before the last tenth"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        let (said, ttl, waited) = asked(&runtime, name).await;
        assert_eq!(
            (said.as_str(), ttl, waited),
            ("NoError [A 203.0.113.1]", Some(10), Duration::ZERO),
            "at once, from the cache"
        );
        asked(&runtime, name).await;
        asked(&runtime, name).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fake.asked(), 2, "asked again once");
        let (said, ttl, _) = asked(&runtime, name).await;
        assert_eq!((said.as_str(), ttl), ("NoError [A 203.0.113.2]", Some(100)));
        assert_eq!(runtime.status()["cache_prefetches"], 1);
        assert_eq!(runtime.status()["queries"]["cached"], 5);

        // Without prefetch, it expires and is then asked normally.
        let (runtime, fake) = faked(policy(false, 0, StaleAnswer::OnFailure));
        asked(&runtime, name).await;
        tokio::time::advance(Duration::from_secs(95)).await;
        asked(&runtime, name).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fake.asked(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_burst_of_answers_to_ask_again_asks_upstream_so_many_at_once_at_the_most() {
        let (runtime, fake) = faked(resolver::Policy {
            size: 1000,
            ..policy(true, 0, StaleAnswer::OnFailure)
        });
        let names: Vec<String> = (0..100).map(|i| format!("n{i}.example.org.")).collect();
        fake.set(Says::Address(1000), Duration::from_millis(50));
        for name in &names {
            asked(&runtime, name).await;
        }
        fake.set(Says::Address(1000), Duration::from_secs(10));
        tokio::time::advance(Duration::from_secs(905)).await;
        for name in &names {
            assert_eq!(asked(&runtime, name).await.2, Duration::ZERO);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(fake.asked(), 100 + REFRESHES as u64);
        // Those without a slot weren't refreshed, and aren't counted as refreshed.
        assert_eq!(runtime.status()["cache_prefetches"], REFRESHES as u64);
        tokio::time::sleep(Duration::from_secs(11)).await;
        // Those not refreshed then may be once the others are done.
        assert_eq!(asked(&runtime, &names[99]).await.2, Duration::ZERO);
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(fake.asked(), 100 + REFRESHES as u64 + 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_stale_answer_is_told_when_upstream_fails_and_not_before() {
        let (runtime, fake) = faked(policy(true, 86400, StaleAnswer::OnFailure));
        let name = "www.example.org.";
        fake.set(Says::Address(60), Duration::from_millis(50));
        asked(&runtime, name).await;
        tokio::time::advance(Duration::from_secs(61)).await;
        let (said, ttl, waited) = asked(&runtime, name).await;
        assert_eq!(
            (said.as_str(), ttl, waited),
            (
                "NoError [A 203.0.113.2]",
                Some(60),
                Duration::from_millis(50)
            ),
            "upstream answers: no stale answer"
        );
        for (says, reason) in [(Says::Nothing, "failure"), (Says::ServFail, "failure")] {
            tokio::time::advance(Duration::from_secs(61)).await;
            fake.set(says, Duration::from_millis(50));
            let (said, ttl, waited) = asked(&runtime, name).await;
            assert_eq!(
                (said.as_str(), ttl, waited),
                (
                    "NoError [A 203.0.113.2]",
                    Some(30),
                    Duration::from_millis(50)
                ),
                "{reason}"
            );
        }
        let status = runtime.status();
        assert_eq!(
            status["cache_stale_answers"],
            json!({"failure": 2, "timeout": 0, "at_once": 0})
        );
        assert_eq!(status["cache_stale_entries"], 1);

        // After keep, it is gone, and the failure is returned.
        let (runtime, fake) = faked(policy(true, 3600, StaleAnswer::OnFailure));
        fake.set(Says::Address(60), Duration::from_millis(50));
        asked(&runtime, name).await;
        fake.set(Says::Nothing, Duration::from_millis(50));
        tokio::time::advance(Duration::from_secs(60 + 3599)).await;
        assert_eq!(asked(&runtime, name).await.1, Some(30));
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(asked(&runtime, name).await.0, "ServFail []");
        assert_eq!(runtime.status()["cache_entries"], 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_slow_upstream_gets_a_stale_answer_told_at_1_8_seconds_and_its_own_kept() {
        let (runtime, fake) = faked(policy(true, 86400, StaleAnswer::OnFailure));
        let name = "www.example.org.";
        fake.set(Says::Address(60), Duration::from_millis(50));
        asked(&runtime, name).await;
        tokio::time::advance(Duration::from_secs(61)).await;
        fake.set(Says::Address(60), Duration::from_secs(5));
        let (said, ttl, waited) = asked(&runtime, name).await;
        assert_eq!(
            (said.as_str(), ttl, waited),
            (
                "NoError [A 203.0.113.1]",
                Some(30),
                Duration::from_millis(1800)
            )
        );
        tokio::time::sleep(Duration::from_secs(4)).await;
        let (said, ttl, waited) = asked(&runtime, name).await;
        assert_eq!(
            (said.as_str(), ttl, waited),
            ("NoError [A 203.0.113.2]", Some(60), Duration::ZERO),
            "the late answer was kept"
        );
        assert_eq!(runtime.status()["cache_stale_answers"]["timeout"], 1);
    }

    #[tokio::test(start_paused = true)]
    async fn at_once_a_stale_answer_is_told_without_waiting_and_asked_again_behind_it() {
        let (runtime, fake) = faked(policy(true, 86400, StaleAnswer::AtOnce));
        let name = "www.example.org.";
        fake.set(Says::Address(60), Duration::from_millis(50));
        asked(&runtime, name).await;
        tokio::time::advance(Duration::from_secs(3600)).await;
        let (said, ttl, waited) = asked(&runtime, name).await;
        assert_eq!(
            (said.as_str(), ttl, waited),
            ("NoError [A 203.0.113.1]", Some(30), Duration::ZERO)
        );
        asked(&runtime, name).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fake.asked(), 2, "asked again once");
        let (said, ttl, _) = asked(&runtime, name).await;
        assert_eq!((said.as_str(), ttl), ("NoError [A 203.0.113.2]", Some(60)));
        assert_eq!(runtime.status()["cache_stale_answers"]["at_once"], 2);

        // When a refresh fails, the stale answer stays, and is refreshed again later.
        tokio::time::advance(Duration::from_secs(61)).await;
        fake.set(Says::Nothing, Duration::from_millis(50));
        assert_eq!(asked(&runtime, name).await.1, Some(30));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(asked(&runtime, name).await.1, Some(30));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(fake.asked(), 4);
    }
}
