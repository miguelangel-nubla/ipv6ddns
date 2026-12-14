//! Opens every listener's sockets, and hands each to its server.
//!
//! An entry that is a network, or a port alone, means the machine's addresses there. Each gets its
//! own socket, so an answer leaves from the address that was asked. The machine's addresses are
//! reread every few seconds: a new one gets a socket, and one that goes loses it, as when the
//! provider changes the IPv6 prefix. Entries that are host names are looked up again at the same
//! time.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use config::{At, Config, Scheme};
use indexmap::IndexMap;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use values::Prefix;

use crate::app::State;
use crate::certs::Cert;
use crate::dns::{Admitted, Allow, Clients, Runtime};
use crate::encrypted::Member;

/// How often the machine's addresses are reread.
const AGAIN: Duration = Duration::from_secs(10);

/// How long looking up an entry's host name may take.
const LOOKUP: Duration = Duration::from_secs(5);

/// One of the machine's addresses, with its network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Local {
    pub ip: IpAddr,
    pub network: Prefix,
    /// Its interface index, for an address that works only on its link.
    pub scope: u32,
    /// Its interface index, for any address.
    pub index: u32,
}

/// The machine's current addresses.
#[cfg(unix)]
pub fn machine() -> Vec<Local> {
    use nix::sys::socket::SockaddrLike;
    let Ok(all) = nix::ifaddrs::getifaddrs() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for interface in all {
        let (Some(address), Some(mask)) = (interface.address, interface.netmask) else {
            continue;
        };
        let index = nix::net::if_::if_nametoindex(interface.interface_name.as_str()).unwrap_or(0);
        if let (Some(address), Some(mask)) = (address.as_sockaddr_in(), mask.as_sockaddr_in()) {
            let ip = IpAddr::V4(address.ip());
            let length = u32::from(mask.ip()).leading_ones() as u8;
            if let Some(network) = Prefix::new(ip, length) {
                found.push(Local {
                    ip,
                    network,
                    scope: 0,
                    index,
                });
            }
        } else if let (Some(address), Some(mask)) =
            (address.as_sockaddr_in6(), mask.as_sockaddr_in6())
        {
            let mut bits = address.ip().to_bits();
            let local = address.ip().segments()[0] & 0xffc0 == 0xfe80;
            let scope = if local {
                // Some systems embed the interface in the address itself: it is removed.
                bits &= !(0xffff_u128 << 96);
                match address.scope_id() {
                    0 => nix::net::if_::if_nametoindex(interface.interface_name.as_str())
                        .unwrap_or(0),
                    scope => scope,
                }
            } else {
                0
            };
            let _ = address.family();
            let ip = IpAddr::V6(bits.into());
            let length = mask.ip().to_bits().leading_ones() as u8;
            if let Some(network) = Prefix::new(ip, length) {
                found.push(Local {
                    ip,
                    network,
                    scope,
                    index,
                });
            }
        }
    }
    found
}

#[cfg(not(unix))]
pub fn machine() -> Vec<Local> {
    let Ok(all) = if_addrs::get_if_addrs() else {
        return Vec::new();
    };
    all.into_iter()
        .filter_map(|interface| {
            let index = interface.index.unwrap_or(0);
            let (ip, length) = match &interface.addr {
                if_addrs::IfAddr::V4(v4) => (IpAddr::V4(v4.ip), v4.prefixlen),
                if_addrs::IfAddr::V6(v6) => (IpAddr::V6(v6.ip), v6.prefixlen),
            };
            let local = matches!(ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80);
            Some(Local {
                ip,
                network: Prefix::new(ip, length)?,
                scope: if local { index } else { 0 },
                index,
            })
        })
        .collect()
}

/// A listener entry, with its servers.
struct Plan {
    entry: config::Entry,
    listener: String,
    /// Its listener's resolver, and the allowed clients for it: the resolver's own, or else the
    /// listener's.
    resolver: Option<Arc<Runtime>>,
    dns_allow: Option<config::Clients>,
    /// Whether the web server answers on its listener, and the allowed clients for it.
    web: bool,
    web_allow: Option<config::Clients>,
    /// Whether it belongs to Home Assistant's device, and the allowed clients for it.
    device: bool,
    device_allow: Option<config::Clients>,
    /// What its listener shows on its encrypted entries.
    certificate: Option<Arc<Cert>>,
    server_name: Option<String>,
    /// Whether its listener's encrypted DNS is announced in router advertisements, and where.
    announce: Option<config::Announce>,
    /// The addresses of a host-name entry, as last found.
    host: Vec<IpAddr>,
    /// Why its host name wasn't found at the last lookup, reported once; it keeps its previous
    /// addresses.
    lost: Option<String>,
}

impl Plan {
    /// Who owns it, for messages.
    fn told(&self) -> String {
        match (self.entry.scheme, &self.resolver) {
            (Scheme::Http, _) => "the web server".to_string(),
            (Scheme::Esphome, _) => "the device of Home Assistant".to_string(),
            (Scheme::Https, _) | (_, None) => format!("the listener {}", self.listener),
            (_, Some(runtime)) => format!("the resolver {}", runtime.name),
        }
    }

    /// Whether another belongs to the same server: the two then share one socket.
    fn same_server(&self, other: &Plan) -> bool {
        match (&self.resolver, &other.resolver) {
            _ if matches!(self.entry.scheme, Scheme::Http | Scheme::Esphome) => true,
            (Some(a), Some(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Proto {
    Udp,
    Tcp,
}

type Key = (Proto, SocketAddr);

/// A socket that should exist.
struct Want<'a> {
    scheme: Scheme,
    at: SocketAddr,
    /// Who owns it: several listeners, for a shared encrypted one.
    plans: Vec<&'a Plan>,
}

/// An open socket.
enum Open {
    Udp(UdpSocket),
    Tcp(TcpListener),
}

fn socket_address(local: &Local, port: u16) -> SocketAddr {
    match local.ip {
        IpAddr::V6(v6) if local.scope != 0 => {
            SocketAddr::V6(SocketAddrV6::new(v6, port, 0, local.scope))
        }
        ip => SocketAddr::new(ip, port),
    }
}

/// The machine's addresses an entry covers.
fn here<'m>(plan: &Plan, machine: &'m [Local]) -> Vec<&'m Local> {
    match &plan.entry.at {
        At::Every => machine.iter().collect(),
        At::Network(network) => machine
            .iter()
            .filter(|local| network.contains(local.ip))
            .collect(),
        At::Address(ip) => machine.iter().filter(|local| local.ip == *ip).collect(),
        At::Host(_) => machine
            .iter()
            .filter(|local| plan.host.contains(&local.ip))
            .collect(),
    }
}

/// The sockets the plans need, given the machine's current addresses: each address and port once.
///
/// - Two servers wanting one socket is an error, however their entries are written.
/// - Encrypted entries of one scheme from several listeners share one socket: a client gets the
///   listener for the name it asks for.
fn wants<'a>(plans: &'a [Plan], machine: &[Local]) -> Result<BTreeMap<Key, Want<'a>>, String> {
    let mut wanted: BTreeMap<Key, Want<'a>> = BTreeMap::new();
    for plan in plans {
        let here = here(plan, machine);
        let scheme = plan.entry.scheme;
        let protos: &[Proto] = match scheme {
            Scheme::Dns => &[Proto::Udp, Proto::Tcp],
            Scheme::Quic => &[Proto::Udp],
            _ => &[Proto::Tcp],
        };
        for local in here {
            let at = socket_address(local, plan.entry.port);
            for proto in protos {
                let Some(other) = wanted.get_mut(&(*proto, at)) else {
                    wanted.insert(
                        (*proto, at),
                        Want {
                            scheme,
                            at,
                            plans: vec![plan],
                        },
                    );
                    continue;
                };
                let first = other.plans[0];
                if other.scheme == scheme && scheme.encrypted() {
                    if !other
                        .plans
                        .iter()
                        .any(|known| known.listener == plan.listener)
                    {
                        other.plans.push(plan);
                    }
                } else if other.scheme != scheme || !first.same_server(plan) {
                    let why =
                        if other.scheme != scheme && other.scheme.encrypted() && scheme.encrypted()
                        {
                            "Only encrypted entries of one scheme share an address and port"
                        } else {
                            "An address and port is one server's"
                        };
                    return Err(format!(
                        "{} and {} both listen on {at}: the first as {}, the second as {}. {why}: write another port or another address for one of them",
                        first.told(),
                        plan.told(),
                        first.entry.written,
                        plan.entry.written
                    ));
                }
            }
        }
    }
    Ok(wanted)
}

/// Whether two certificate names cover a common name: they are equal, or one is a wildcard the
/// other falls under.
fn for_one_name(a: &str, b: &str) -> bool {
    a == b || crate::certs::is_for(a, b) || crate::certs::is_for(b, a)
}

/// What the listeners on one address and port need so each client gets its own listener.
fn told_apart(want: &Want<'_>) -> Result<(), String> {
    for (i, plan) in want.plans.iter().enumerate() {
        let Some(certificate) = &plan.certificate else {
            return Err(format!(
                "listeners.{}: {} is encrypted, and the listener has no certificate",
                plan.listener, plan.entry.written
            ));
        };
        let names = certificate.names();
        // The name its clients ask for must be covered by the certificate: they check it.
        if let Some(server_name) = &plan.server_name
            && !names
                .iter()
                .any(|name| crate::certs::is_for(name, server_name))
        {
            return Err(format!(
                "listeners.{}.server_name: {server_name} is no name of the certificate {}, which is for {}: its clients would refuse it. Write a name of the certificate",
                plan.listener,
                certificate.name,
                names.join(", ")
            ));
        }
        if plan.server_name.is_some() {
            continue;
        }
        // A name covered by two certificates goes to the first listener, so a later one needs a
        // name of its own.
        for before in &want.plans[..i] {
            let theirs = before
                .certificate
                .as_ref()
                .map(|certificate| certificate.names())
                .unwrap_or_default();
            if let Some(both) = names
                .iter()
                .find(|name| theirs.iter().any(|other| for_one_name(name, other)))
            {
                return Err(format!(
                    "listeners.{}.server_name: it is missing: the listener shares {} with the listener {}, and the certificates of both are for {both}, so every client that asks that name is the first's. Write the name the clients of {} ask, as server_name: kids.dns.example.com",
                    plan.listener, want.at, before.listener, plan.listener
                ));
            }
        }
    }
    Ok(())
}

/// The encrypted entries that could share a socket once the machine has an address both cover,
/// checked as they would be then.
///
/// A network may get its first address long after the start, such as a late-delegated prefix or a
/// link that comes up later. What the start refuses for a socket shared now, it also refuses for
/// one that may be shared later, so no listener's clients are given to another.
fn told_apart_wherever_they_meet(plans: &[Plan]) -> Result<(), String> {
    for (j, later) in plans.iter().enumerate() {
        if !later.entry.scheme.encrypted() {
            continue;
        }
        for first in &plans[..j] {
            if first.entry.scheme != later.entry.scheme
                || first.entry.port != later.entry.port
                || first.listener == later.listener
            {
                continue;
            }
            let Some(ip) = meeting(first, later) else {
                continue;
            };
            told_apart(&Want {
                scheme: later.entry.scheme,
                at: SocketAddr::new(ip, later.entry.port),
                plans: vec![first, later],
            })?;
        }
    }
    Ok(())
}

/// An address both entries would listen on if the machine had it; for a host name, the addresses it
/// resolves to now.
fn meeting(a: &Plan, b: &Plan) -> Option<IpAddr> {
    let addresses = |plan: &Plan| match &plan.entry.at {
        At::Address(ip) => vec![*ip],
        At::Host(_) => plan.host.clone(),
        At::Every | At::Network(_) => Vec::new(),
    };
    let has = |plan: &Plan, ip: IpAddr| match &plan.entry.at {
        At::Every => true,
        At::Network(network) => network.contains(ip),
        At::Address(_) | At::Host(_) => addresses(plan).contains(&ip),
    };
    let mut candidates = addresses(a);
    candidates.extend(addresses(b));
    for plan in [a, b] {
        if let At::Network(network) = &plan.entry.at {
            candidates.push(network.address());
        }
    }
    if candidates.is_empty() {
        // Both cover every address.
        return Some(IpAddr::from(std::net::Ipv6Addr::UNSPECIFIED));
    }
    candidates.into_iter().find(|ip| has(a, *ip) && has(b, *ip))
}

async fn open(key: &Key) -> std::io::Result<Open> {
    Ok(match key.0 {
        Proto::Udp => Open::Udp(UdpSocket::bind(key.1).await?),
        Proto::Tcp => Open::Tcp(TcpListener::bind(key.1).await?),
    })
}

/// Every listener's sockets, open but not yet served.
pub struct Bound {
    plans: Vec<Plan>,
    open: Vec<(Key, Open)>,
    /// The certificates, reread when their files change.
    pub certificates: Vec<Arc<Cert>>,
}

/// Opens every listener's sockets before anything starts: one that can't be opened stops the start,
/// with nothing started.
pub async fn bind(
    config: &Config,
    runtimes: &IndexMap<String, Arc<Runtime>>,
) -> Result<Bound, String> {
    let mut certificates: IndexMap<String, Arc<Cert>> = IndexMap::new();
    for (name, files) in &config.certificates {
        certificates.insert(
            name.clone(),
            Cert::new(name, files).map_err(|error| format!("certificates.{name}: {error}"))?,
        );
    }
    let mut plans = Vec::new();
    for (name, listener) in &config.listeners {
        let resolver = config
            .resolvers
            .iter()
            .find(|(_, resolver)| resolver.listeners.contains(name));
        let web = config
            .web
            .as_ref()
            .is_some_and(|web| web.listeners.contains(name));
        for entry in &listener.listen {
            let mut host = Vec::new();
            if let At::Host(name) = &entry.at {
                host = look_up(name.clone()).await.map_err(|error| {
                    format!(
                        "listeners: {} can't be listened on: the name {name} is not found: {error}",
                        entry.written
                    )
                })?;
            }
            plans.push(Plan {
                entry: entry.clone(),
                listener: name.clone(),
                resolver: resolver
                    .filter(|_| entry.scheme.of_resolver())
                    .and_then(|(resolver_name, _)| runtimes.get(resolver_name))
                    .cloned(),
                dns_allow: resolver
                    .and_then(|(_, settings)| settings.allow.clone())
                    .or_else(|| listener.allow.dns.clone()),
                web: web && entry.scheme.of_web(),
                web_allow: listener.allow.web.clone(),
                device_allow: listener.allow.homeassistant.clone(),
                device: entry.scheme == Scheme::Esphome
                    && config
                        .homeassistant
                        .as_ref()
                        .is_some_and(|device| device.listeners.contains(name)),
                certificate: listener
                    .tls
                    .as_ref()
                    .and_then(|name| certificates.get(name))
                    .cloned(),
                server_name: listener
                    .server_name
                    .as_ref()
                    .map(|name| name.as_str().to_string()),
                announce: listener.announce.clone(),
                host,
                lost: None,
            });
        }
    }
    let machine = machine();
    let wanted = wants(&plans, &machine)?;
    for want in wanted.values().filter(|want| want.scheme.encrypted()) {
        told_apart(want)?;
    }
    told_apart_wherever_they_meet(&plans)?;
    // A written address must be the machine's; a network or a port alone may have none yet. Checked
    // against the machine's addresses, not the sockets: a server entry that another entry of the
    // same server also listens on shares that socket.
    for plan in &plans {
        let any = !here(plan, &machine).is_empty();
        if !any && matches!(plan.entry.at, At::Address(_) | At::Host(_)) {
            return Err(format!(
                "listeners: {} can't be listened on: the machine has no such address",
                plan.entry.written
            ));
        }
        if !any {
            warn!(
                "{} has no address of the machine yet: it is listened on when one comes",
                plan.entry.written
            );
        }
    }
    let mut opened = Vec::new();
    for (key, want) in &wanted {
        let written = &want.plans[0].entry;
        match open(key).await {
            Ok(open) => opened.push((*key, open)),
            // An address not ready yet, such as an IPv6 one still in duplicate address detection:
            // it gets its socket at the next reread.
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrNotAvailable
                    && !matches!(written.at, At::Address(_)) =>
            {
                debug!(at = %want.at, "an address is not ready to be listened on yet");
            }
            Err(error) => {
                let hint = match error.kind() {
                    std::io::ErrorKind::PermissionDenied => {
                        ". A port under 1024 needs root, or the capability to take one"
                    }
                    std::io::ErrorKind::AddrInUse => {
                        ". Another program has it: on port 53 that is often the system's own resolver, or another DNS server"
                    }
                    _ => "",
                };
                return Err(format!(
                    "listeners: {} can't be listened on, at {}: {error}{hint}",
                    written.written, want.at
                ));
            }
        }
    }
    drop(wanted);
    Ok(Bound {
        plans,
        open: opened,
        certificates: certificates.into_values().collect(),
    })
}

/// A host name's addresses, each once.
async fn look_up(name: String) -> std::io::Result<Vec<IpAddr>> {
    let found = tokio::time::timeout(LOOKUP, tokio::net::lookup_host((name.as_str(), 0)))
        .await
        .map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::TimedOut, "no answer in 5 seconds")
        })??;
    let mut found: Vec<IpAddr> = found.map(|address| address.ip().to_canonical()).collect();
    found.sort();
    found.dedup();
    if found.is_empty() {
        return Err(std::io::Error::other("it has no address"));
    }
    Ok(found)
}

/// Looks up the entries' host names again, each name once: an entry gets the addresses found, and
/// one whose name isn't found keeps its previous addresses, which is reported once.
async fn look_up_again<F, Found>(plans: &mut [Plan], look_up: F)
where
    F: Fn(String) -> Found,
    Found: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    let mut found: BTreeMap<String, Result<Vec<IpAddr>, String>> = BTreeMap::new();
    for plan in plans.iter_mut() {
        let At::Host(name) = &plan.entry.at else {
            continue;
        };
        if !found.contains_key(name) {
            let result = look_up(name.clone())
                .await
                .map_err(|error| error.to_string());
            found.insert(name.clone(), result);
        }
        match &found[name] {
            Ok(addresses) => {
                if plan.lost.take().is_some() {
                    info!("{}: the name {name} is found again", plan.entry.written);
                }
                if *addresses != plan.host {
                    info!(
                        "{}: the name {name} is now {}",
                        plan.entry.written,
                        addresses
                            .iter()
                            .map(IpAddr::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    plan.host.clone_from(addresses);
                }
            }
            Err(error) => {
                if plan.lost.is_none() {
                    warn!(
                        "{}: the name {name} is not found: {error}. It keeps the addresses it had, and is looked up again every {} seconds",
                        plan.entry.written,
                        AGAIN.as_secs()
                    );
                    plan.lost = Some(error.clone());
                }
            }
        }
    }
}

/// The listeners of an encrypted socket, each with its servers.
fn members(want: &Want<'_>, admitted: &Admitted) -> Vec<Member> {
    want.plans
        .iter()
        .filter_map(|plan| {
            Some(Member {
                listener: plan.listener.clone(),
                server_name: plan.server_name.clone(),
                certificate: plan.certificate.clone()?,
                resolver: plan.resolver.clone(),
                dns_allow: dns_allow(plan, admitted),
                web: plan.web,
                web_allow: crate::dns::allow_of(plan.web_allow.as_ref(), admitted),
            })
        })
        .collect()
}

/// The clients the resolver answers on an entry. Without any written, everyone: its `listen`
/// decides where it can be reached.
fn dns_allow(plan: &Plan, admitted: &Admitted) -> Allow {
    crate::dns::allow_of(plan.dns_allow.as_ref(), admitted)
        .unwrap_or_else(|| Arc::new(Clients::everyone()))
}

/// Serves a socket until its token is cancelled.
fn serve(want: &Want<'_>, open: Open, state: &State, stop: CancellationToken) {
    let plan = want.plans[0];
    let dns_allow = dns_allow(plan, &state.admitted);
    match (want.scheme, open, &plan.resolver) {
        (Scheme::Dns, Open::Udp(socket), Some(runtime)) => {
            info!(at = %want.at, resolver = %runtime.name, "the resolver {} listens", runtime.name);
            tokio::spawn(crate::dns::serve_udp(
                socket,
                Arc::clone(runtime),
                dns_allow,
                stop,
            ));
        }
        (Scheme::Dns, Open::Tcp(listener), Some(runtime)) => {
            tokio::spawn(crate::dns::serve_tcp(
                listener,
                Arc::clone(runtime),
                dns_allow,
                stop,
            ));
        }
        (Scheme::Http, Open::Tcp(listener), _) => {
            info!(address = %want.at, "the web server listens");
            // Without allowed clients written, everyone.
            let allow = crate::dns::allow_of(plan.web_allow.as_ref(), &state.admitted);
            tokio::spawn(crate::web::serve(listener, state.clone(), allow, stop));
        }
        (Scheme::Tls | Scheme::Https, Open::Tcp(listener), _) => {
            let members = members(want, &state.admitted);
            let listeners: Vec<&str> = members
                .iter()
                .map(|member| member.listener.as_str())
                .collect();
            info!(at = %want.at, "{}://{} is listened on, for the listener {}", want.scheme.name(), want.at, listeners.join(", "));
            tokio::spawn(crate::encrypted::serve(
                listener,
                want.scheme,
                members,
                state.clone(),
                stop,
            ));
        }
        (Scheme::Esphome, Open::Tcp(listener), _) => {
            let Some(server) = state.device.clone().filter(|_| plan.device) else {
                return;
            };
            info!(at = %want.at, "the device of Home Assistant listens");
            let allow = crate::dns::allow_of(plan.device_allow.as_ref(), &state.admitted);
            tokio::spawn(crate::device::serve(listener, server, allow, stop));
        }
        (Scheme::Quic, Open::Udp(socket), _) => {
            let members = members(want, &state.admitted);
            let (at, scheme) = (want.at, want.scheme);
            info!(at = %at, "{}://{at} is listened on", scheme.name());
            tokio::spawn(async move {
                let socket = match socket.into_std() {
                    Ok(socket) => socket,
                    Err(error) => {
                        return warn!(%at, "DNS over QUIC can't be served at {at}: {error}");
                    }
                };
                if let Err(error) = crate::encrypted::serve_quic(socket, members, stop).await {
                    warn!(%at, "DNS over QUIC can't be served at {at}: {error}");
                }
            });
        }
        _ => {}
    }
}

impl Bound {
    /// Whether any socket belongs to the web server.
    pub fn has_web(&self) -> bool {
        self.plans.iter().any(|plan| plan.web)
    }

    /// Serves the sockets and follows the machine's addresses until `stop`.
    pub fn run(
        self,
        tasks: &mut JoinSet<()>,
        state: State,
        announcements: watch::Sender<Arc<Vec<discovery::Announcement>>>,
        stop: CancellationToken,
    ) {
        tasks.spawn(crate::certs::watch(self.certificates.clone(), stop.clone()));
        tasks.spawn(async move {
            let Self { mut plans, open: opened, .. } = self;
            let mut serving: BTreeMap<Key, CancellationToken> = BTreeMap::new();
            // Sockets opened at bind but not served: never more than bind opened, reused if their
            // address comes back, and closed with the task.
            let mut ready: BTreeMap<Key, Open> = opened.into_iter().collect();
            // The shared sockets not served because their listeners can't be told apart: each is
            // warned about once.
            let mut refused: BTreeMap<Key, String> = BTreeMap::new();
            loop {
                look_up_again(&mut plans, look_up).await;
                let machine = machine();
                match wants(&plans, &machine) {
                    Err(error) => warn!("{error}"),
                    Ok(wanted) => {
                        // An address that went away loses its socket.
                        serving.retain(|key, token| {
                            let stays = wanted.contains_key(key);
                            if !stays {
                                info!(at = %key.1, "an address of the machine, or of a host name, went: it is no longer listened on");
                                token.cancel();
                            }
                            stays
                        });
                        for (key, want) in &wanted {
                            if serving.contains_key(key) {
                                continue;
                            }
                            // The start checked every entry that could share, but a host name may
                            // later resolve to another entry's address.
                            if want.scheme.encrypted() && let Err(error) = told_apart(want) {
                                if refused.get(key) != Some(&error) {
                                    warn!(at = %want.at, "{} is not listened on: {error}", want.at);
                                    refused.insert(*key, error);
                                }
                                continue;
                            }
                            refused.remove(key);
                            let socket = match ready.remove(key) {
                                Some(socket) => socket,
                                None => match open(key).await {
                                    Ok(socket) => socket,
                                    Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => continue,
                                    Err(error) => {
                                        warn!(at = %want.at, "{} can't be listened on, at {}: {error}", want.plans[0].entry.written, want.at);
                                        continue;
                                    }
                                },
                            };
                            let token = stop.child_token();
                            serve(want, socket, &state, token.clone());
                            serving.insert(*key, token);
                        }
                        // The open sockets, for the report, and how many each resolver has: one
                        // with none serves no one.
                        let mut open = Vec::new();
                        for (key, want) in wanted.iter().filter(|(key, _)| serving.contains_key(key)) {
                            let named: Vec<crate::encrypted::Named> = want
                                .plans
                                .iter()
                                .map(|plan| crate::encrypted::Named {
                                    server_name: plan.server_name.clone(),
                                    certificate: plan.certificate.as_ref().map(|cert| cert.names()).unwrap_or_default(),
                                })
                                .collect();
                            for (at, plan) in want.plans.iter().enumerate() {
                                // DNS has a UDP socket and a TCP socket: listed once.
                                if want.scheme == Scheme::Dns && key.0 == Proto::Tcp {
                                    continue;
                                }
                                let encrypted = want.scheme.encrypted();
                                open.push(crate::app::Socket {
                                    listener: plan.listener.clone(),
                                    names: if encrypted { crate::encrypted::reaching(&named, at) } else { Vec::new() },
                                    default: encrypted && at == 0,
                                    resolver: plan.resolver.as_ref().map(|runtime| runtime.name.clone()),
                                    scheme: want.scheme.name(),
                                    at: key.1,
                                });
                            }
                        }
                        for runtime in state.resolvers.values() {
                            runtime.set_sockets(open.iter().filter(|socket| socket.resolver.as_deref() == Some(runtime.name.as_str())).count());
                        }
                        *state.sockets.write().unwrap_or_else(std::sync::PoisonError::into_inner) = open;
                        // What each resolver reports about its encrypted entries, as currently
                        // served.
                        for runtime in state.resolvers.values() {
                            let mut entries = Vec::new();
                            for (key, want) in wanted.iter().filter(|(key, want)| want.scheme.encrypted() && serving.contains_key(key)) {
                                for plan in want.plans.iter().filter(|plan| plan.resolver.as_ref().is_some_and(|of| Arc::ptr_eq(of, runtime))) {
                                    let Some(certificate) = plan.certificate.clone() else { continue };
                                    entries.push(crate::dns::Encrypted {
                                        entry: format!("{} {}", plan.listener, plan.entry.written),
                                        protocol: match want.scheme {
                                            Scheme::Https => resolver::ddr::Protocol::Https,
                                            Scheme::Quic => resolver::ddr::Protocol::Quic,
                                            _ => resolver::ddr::Protocol::Tls,
                                        },
                                        at: key.1,
                                        every: matches!(plan.entry.at, At::Every),
                                        allow: dns_allow(plan, &state.admitted),
                                        certificate,
                                        server_name: plan.server_name.clone(),
                                    });
                                }
                            }
                            runtime.set_encrypted(entries);
                        }
                        // What router advertisements say about the encrypted entries now served:
                        // only a change is sent, since each one is advertised again at once.
                        let told = announced(&wanted, &serving);
                        announcements.send_if_modified(|was| {
                            let changed = **was != told;
                            if changed {
                                *was = Arc::new(told);
                            }
                            changed
                        });
                    }
                }
                tokio::select! {
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(AGAIN) => {}
                }
            }
        });
    }
}

/// The standard ports of DNS over TLS, DNS over QUIC and DNS over HTTPS: a client uses these
/// without being told.
const DOT_PORT: u16 = 853;
const DOH_PORT: u16 = 443;

/// What router advertisements announce for each announcing listener, from its currently served
/// encrypted entries: its name, the protocols on the standard ports as one resolver, then each one
/// on another port as a resolver of its own.
fn announced(
    wanted: &BTreeMap<Key, Want<'_>>,
    serving: &BTreeMap<Key, CancellationToken>,
) -> Vec<discovery::Announcement> {
    // Each listener with its served plans, in configuration order.
    let mut listeners: Vec<(&Plan, Vec<(Scheme, std::net::SocketAddr)>)> = Vec::new();
    for (key, want) in wanted {
        if !want.scheme.encrypted() || !serving.contains_key(key) {
            continue;
        }
        for plan in want
            .plans
            .iter()
            .filter(|plan| plan.announce.is_some() && plan.resolver.is_some())
        {
            match listeners
                .iter_mut()
                .find(|(of, _)| of.listener == plan.listener)
            {
                Some((_, served)) => served.push((want.scheme, key.1)),
                None => listeners.push((plan, vec![(want.scheme, key.1)])),
            }
        }
    }
    listeners
        .into_iter()
        .map(|(plan, served)| {
            let announce = plan.announce.clone().unwrap_or_default();
            let mut at = Vec::new();
            for (_, address) in &served {
                let place = match address.ip() {
                    IpAddr::V6(ip) if ip.is_unspecified() => discovery::Place::Every,
                    IpAddr::V6(ip) => discovery::Place::Address(ip),
                    IpAddr::V4(_) => continue,
                };
                if !at.contains(&place) {
                    at.push(place);
                }
            }
            let shown = plan
                .certificate
                .as_ref()
                .and_then(|certificate| certificate.shown());
            let name = shown.and_then(|shown| {
                crate::dns::designated_name(plan.server_name.as_deref(), &shown.names)
            });
            let told = told(served, !announce.addresses.is_empty());
            discovery::Announcement {
                listener: plan.listener.clone(),
                interfaces: announce.interfaces,
                addresses: announce.addresses,
                at,
                instances: name.map(|name| instances(&name, &told)).unwrap_or_default(),
            }
        })
        .collect()
}

/// The entries announced for a listener's resolvers: the announced addresses are the IPv6 ones it
/// listens on, unless they are `written`, so a protocol it serves only over IPv4 isn't announced at
/// them.
fn told(
    served: Vec<(Scheme, std::net::SocketAddr)>,
    written: bool,
) -> Vec<(Scheme, std::net::SocketAddr)> {
    if written {
        return served;
    }
    served
        .into_iter()
        .filter(|(_, address)| address.is_ipv6())
        .collect()
}

/// The resolvers announced for a listener's encrypted entries: those on the standard ports as one,
/// at priority 1, and each protocol on another port as one of its own.
fn instances(name: &str, served: &[(Scheme, std::net::SocketAddr)]) -> Vec<discovery::Instance> {
    // In DNR's order: DNS over HTTPS, over TLS, over QUIC.
    let order = [Scheme::Https, Scheme::Tls, Scheme::Quic];
    let mut pairs: Vec<(Scheme, u16)> = Vec::new();
    for (scheme, at) in served {
        if !pairs.contains(&(*scheme, at.port())) {
            pairs.push((*scheme, at.port()));
        }
    }
    pairs.sort_by_key(|(scheme, port)| (order.iter().position(|of| of == scheme), *port));
    let usual = |scheme: Scheme, port: u16| {
        port == if scheme == Scheme::Https {
            DOH_PORT
        } else {
            DOT_PORT
        }
    };
    let alpn = |scheme: Scheme| match scheme {
        Scheme::Https => "h2",
        Scheme::Quic => "doq",
        _ => "dot",
    };
    let path = |schemes: &[Scheme]| {
        schemes
            .contains(&Scheme::Https)
            .then(|| "/dns-query{?dns}".to_string())
    };
    let mut instances = Vec::new();
    let at_usual: Vec<Scheme> = pairs
        .iter()
        .filter(|(scheme, port)| usual(*scheme, *port))
        .map(|(scheme, _)| *scheme)
        .collect();
    if !at_usual.is_empty() {
        instances.push(discovery::Instance {
            priority: 1,
            name: name.to_string(),
            alpn: at_usual
                .iter()
                .map(|scheme| alpn(*scheme).to_string())
                .collect(),
            port: None,
            dohpath: path(&at_usual),
        });
    }
    for (scheme, port) in pairs.iter().filter(|(scheme, port)| !usual(*scheme, *port)) {
        instances.push(discovery::Instance {
            priority: u16::try_from(instances.len() + 1).unwrap_or(u16::MAX),
            name: name.to_string(),
            alpn: vec![alpn(*scheme).to_string()],
            port: Some(*port),
            dohpath: path(&[*scheme]),
        });
    }
    instances
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_usual_ports_are_one_resolver_and_each_other_port_its_own() {
        let at = |text: &str| text.parse::<std::net::SocketAddr>().unwrap();
        let served = [
            (Scheme::Tls, at("[fd00::53]:853")),
            (Scheme::Quic, at("[fd00::53]:853")),
            (Scheme::Https, at("[fd00::53]:443")),
            (Scheme::Tls, at("192.168.1.2:853")),
            (Scheme::Https, at("[fd00::53]:8443")),
        ];
        let told: Vec<String> = instances("dns.lan.example.com", &served)
            .iter()
            .map(|i| {
                format!(
                    "{} {} {:?} {:?} {:?}",
                    i.priority, i.name, i.alpn, i.port, i.dohpath
                )
            })
            .collect();
        assert_eq!(
            told,
            [
                r#"1 dns.lan.example.com ["h2", "dot", "doq"] None Some("/dns-query{?dns}")"#,
                r#"2 dns.lan.example.com ["h2"] Some(8443) Some("/dns-query{?dns}")"#,
            ]
        );
        // DNS over TLS on IPv4 only isn't announced at the IPv6 addresses it listens on, unless the
        // announced addresses are written.
        let v4_tls = vec![
            (Scheme::Tls, at("192.168.1.2:853")),
            (Scheme::Https, at("[fd00::53]:443")),
        ];
        let alpn = |written| {
            instances("dns.lan.example.com", &super::told(v4_tls.clone(), written))[0]
                .alpn
                .clone()
        };
        assert_eq!(alpn(false), ["h2"]);
        assert_eq!(alpn(true), ["h2", "dot"]);
        let other = instances(
            "dns.lan.example.com",
            &[(Scheme::Tls, at("[fd00::53]:8853"))],
        );
        assert_eq!(
            (other[0].priority, other[0].port, other[0].dohpath.clone()),
            (1, Some(8853), None)
        );
    }

    fn local(ip: &str, length: u8, scope: u32) -> Local {
        let ip: IpAddr = ip.parse().unwrap();
        Local {
            ip,
            network: Prefix::new(ip, length).unwrap(),
            scope,
            index: scope,
        }
    }

    /// A listener plan: for that resolver, or the web server's when there is none.
    fn plan(listener: &str, written: &str, at: At, resolver: Option<&Arc<Runtime>>) -> Plan {
        let (scheme, rest) = written.split_once("://").unwrap();
        let scheme = match scheme {
            "dns" => Scheme::Dns,
            "http" => Scheme::Http,
            "tls" => Scheme::Tls,
            "https" => Scheme::Https,
            _ => Scheme::Quic,
        };
        let port = rest
            .rsplit(':')
            .next()
            .and_then(|port| port.parse().ok())
            .unwrap_or(match scheme {
                Scheme::Dns => 53,
                Scheme::Http => 8053,
                Scheme::Https => 443,
                _ => 853,
            });
        Plan {
            entry: config::Entry {
                scheme,
                at,
                port,
                written: written.to_string(),
            },
            listener: listener.to_string(),
            resolver: resolver.cloned(),
            dns_allow: None,
            web: resolver.is_none(),
            device: false,
            web_allow: None,
            device_allow: None,
            certificate: None,
            server_name: None,
            announce: None,
            host: Vec::new(),
            lost: None,
        }
    }

    fn resolver(name: &str) -> Arc<Runtime> {
        let text = "listeners:\n  l:\n    listen: dns://127.0.0.1\nresolvers:\n  r:\n    listeners: [l]\n    upstream: 127.0.0.1\n";
        let config = config::load(text, &config::Sources::none()).unwrap();
        Runtime::new(name, &config.resolvers["r"])
    }

    fn network(text: &str) -> At {
        At::Network(text.parse().unwrap())
    }

    #[test]
    fn an_entry_is_the_machines_addresses_there_each_once() {
        let machine = [
            local("192.168.1.2", 24, 0),
            local("10.0.0.2", 8, 0),
            local("fd00::2", 64, 0),
            local("fe80::2", 64, 7),
            local("127.0.0.1", 8, 0),
        ];
        let lan = resolver("lan");
        let plans = [
            plan(
                "lan",
                "dns://192.168.1.0/24",
                network("192.168.1.0/24"),
                Some(&lan),
            ),
            plan(
                "lan",
                "dns://192.168.1.2",
                At::Address("192.168.1.2".parse().unwrap()),
                Some(&lan),
            ),
            plan("web", "http://8053", At::Every, None),
        ];
        let wanted = wants(&plans, &machine).unwrap();
        let told: Vec<String> = wanted
            .iter()
            .map(|((proto, _), want)| format!("{proto:?} {}", want.at))
            .collect();
        assert_eq!(
            told,
            [
                "Udp 192.168.1.2:53",
                "Tcp 10.0.0.2:8053",
                "Tcp 127.0.0.1:8053",
                "Tcp 192.168.1.2:53",
                "Tcp 192.168.1.2:8053",
                "Tcp [fd00::2]:8053",
                "Tcp [fe80::2%7]:8053",
            ],
            "the same address and port written two ways is one socket, and DNS is of UDP and of TCP"
        );
        // The prefix changed: the addresses are different, and so are the sockets.
        let later = [local("192.168.1.2", 24, 0), local("fd00:1::2", 64, 0)];
        assert_eq!(wants(&plans, &later).unwrap().len(), 4);
    }

    #[tokio::test]
    async fn a_host_name_is_looked_up_again_and_keeps_its_addresses_while_it_is_not_found() {
        let machine = [
            local("192.168.1.2", 24, 0),
            local("fd00::2", 64, 0),
            local("fd00:1::2", 64, 0),
        ];
        let lan = resolver("lan");
        let mut plans = [plan(
            "lan",
            "dns://myhost.lan",
            At::Host("myhost.lan".into()),
            Some(&lan),
        )];
        plans[0].host = vec!["fd00::2".parse().unwrap()];
        let answer: std::sync::Mutex<Option<Vec<IpAddr>>> = std::sync::Mutex::new(None);
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let fake = |name: String| {
            assert_eq!(name, "myhost.lan");
            asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let answer = answer.lock().unwrap().clone();
            async move { answer.ok_or_else(|| std::io::Error::other("not found")) }
        };
        let at = |plans: &[Plan]| -> Vec<String> {
            wants(plans, &machine)
                .unwrap()
                .values()
                .map(|want| want.at.to_string())
                .collect()
        };
        assert_eq!(at(&plans), ["[fd00::2]:53", "[fd00::2]:53"]);

        // The prefix changed, and the name with it: the new address is listened on, and the old one
        // no longer.
        *answer.lock().unwrap() = Some(vec!["fd00:1::2".parse().unwrap()]);
        look_up_again(&mut plans, fake).await;
        assert_eq!(at(&plans), ["[fd00:1::2]:53", "[fd00:1::2]:53"]);
        assert!(plans[0].lost.is_none());

        // Not found: it keeps what it had, and that is reported once.
        *answer.lock().unwrap() = None;
        look_up_again(&mut plans, fake).await;
        assert_eq!(plans[0].lost.as_deref(), Some("not found"));
        look_up_again(&mut plans, fake).await;
        assert_eq!(at(&plans), ["[fd00:1::2]:53", "[fd00:1::2]:53"]);

        // Found again.
        *answer.lock().unwrap() = Some(vec![
            "192.168.1.2".parse().unwrap(),
            "fd00:1::2".parse().unwrap(),
        ]);
        look_up_again(&mut plans, fake).await;
        assert!(plans[0].lost.is_none());
        assert_eq!(at(&plans).len(), 4);
        assert_eq!(
            asked.load(std::sync::atomic::Ordering::Relaxed),
            4,
            "once a pass"
        );
    }

    #[tokio::test]
    async fn two_entries_of_one_host_name_look_it_up_once() {
        let lan = resolver("lan");
        let mut plans = [
            plan(
                "lan",
                "dns://myhost.lan",
                At::Host("myhost.lan".into()),
                Some(&lan),
            ),
            plan(
                "lan",
                "tls://myhost.lan",
                At::Host("myhost.lan".into()),
                Some(&lan),
            ),
            plan(
                "lan",
                "dns://192.168.1.2",
                At::Address("192.168.1.2".parse().unwrap()),
                Some(&lan),
            ),
        ];
        let asked = std::sync::atomic::AtomicUsize::new(0);
        look_up_again(&mut plans, |_| {
            asked.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            async { Ok(vec!["192.168.1.2".parse().unwrap()]) }
        })
        .await;
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(plans[1].host, plans[0].host);
        assert!(plans[2].host.is_empty());
    }

    #[test]
    fn a_resolver_without_an_allow_answers_every_client_that_reaches_it() {
        let all = Clients::everyone();
        for client in [
            "192.168.1.9",
            "203.0.113.7",
            "2001:db8::9",
            "::ffff:198.51.100.1",
        ] {
            assert!(
                crate::dns::allows(&all, client.parse().unwrap()),
                "{client}"
            );
        }
    }

    #[test]
    fn two_servers_can_not_have_one_address_and_port_however_written() {
        let machine = [local("192.168.1.2", 24, 0)];
        let (lab, lan) = (resolver("lab"), resolver("lan"));
        let plans = [
            plan(
                "a",
                "dns://192.168.1.0/24",
                network("192.168.1.0/24"),
                Some(&lab),
            ),
            plan("b", "dns://53", At::Every, Some(&lan)),
        ];
        assert_eq!(
            wants(&plans, &machine).err().unwrap(),
            "the resolver lab and the resolver lan both listen on 192.168.1.2:53: the first as dns://192.168.1.0/24, the second as dns://53. An address and port is one server's: write another port or another address for one of them"
        );
        let plans = [
            plan("a", "dns://8053", At::Every, Some(&lan)),
            plan("b", "http://8053", At::Every, None),
        ];
        assert!(
            wants(&plans, &machine)
                .err()
                .unwrap()
                .starts_with("the resolver lan and the web server both listen on 192.168.1.2:8053")
        );
        // DNS over TLS uses TCP and DNS over QUIC uses UDP: they can share a port, and plain DNS
        // can use neither's.
        let plans = [
            plan("a", "tls://853", At::Every, Some(&lan)),
            plan("a", "quic://853", At::Every, Some(&lan)),
        ];
        assert_eq!(wants(&plans, &machine).unwrap().len(), 2);
        let plans = [
            plan("a", "tls://853", At::Every, Some(&lan)),
            plan("b", "dns://853", At::Every, Some(&lab)),
        ];
        assert!(wants(&plans, &machine).is_err());
        let plans = [
            plan("a", "tls://443", At::Every, Some(&lan)),
            plan("b", "https://443", At::Every, Some(&lab)),
        ];
        assert!(
            wants(&plans, &machine)
                .err()
                .unwrap()
                .contains("Only encrypted entries of one scheme share an address and port")
        );
    }

    #[test]
    fn the_encrypted_entries_of_several_listeners_share_a_socket_when_they_are_told_apart() {
        use crate::certs::testing::{folder, write};
        let machine = [local("192.168.1.2", 24, 0)];
        let (lan, kids) = (resolver("lan"), resolver("kids"));
        let folder = folder("apart");
        let certificate =
            |name: &str, names: &[&str]| Cert::new(name, &write(&folder, name, names)).unwrap();
        let shared = |first: (&[&str], Option<&str>), second: (&[&str], Option<&str>)| {
            let mut plans = [
                plan(
                    "lan",
                    "tls://192.168.1.2",
                    network("192.168.1.0/24"),
                    Some(&lan),
                ),
                plan("kids", "tls://853", At::Every, Some(&kids)),
            ];
            plans[0].certificate = Some(certificate("lan", first.0));
            plans[0].server_name = first.1.map(str::to_string);
            plans[1].certificate = Some(certificate("kids", second.0));
            plans[1].server_name = second.1.map(str::to_string);
            let wanted = wants(&plans, &machine).unwrap();
            assert_eq!(wanted.len(), 1, "one socket");
            let want = wanted.values().next().unwrap();
            assert_eq!(want.plans.len(), 2);
            told_apart(want)
        };
        // Certificates with names of their own need nothing more.
        assert_eq!(
            shared(
                (&["dns.lan.example.com"], None),
                (&["dns.kids.example.com"], None)
            ),
            Ok(())
        );
        // Both cover a name: the later listener needs the name its clients ask for.
        let error = shared(
            (&["dns.example.com", "*.dns.example.com"], None),
            (&["kids.dns.example.com"], None),
        )
        .unwrap_err();
        assert!(error.starts_with("listeners.kids.server_name: it is missing: the listener shares 192.168.1.2:853 with the listener lan, and the certificates of both are for kids.dns.example.com"), "{error}");
        assert_eq!(
            shared(
                (&["dns.example.com", "*.dns.example.com"], None),
                (&["*.dns.example.com"], Some("kids.dns.example.com"))
            ),
            Ok(())
        );
        // A name the certificate doesn't cover would be refused by its clients.
        let error = shared(
            (&["dns.example.com"], Some("other.example.com")),
            (&["kids.example.com"], None),
        )
        .unwrap_err();
        assert!(error.starts_with("listeners.lan.server_name: other.example.com is no name of the certificate lan, which is for dns.example.com"), "{error}");
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn encrypted_entries_that_could_share_a_socket_are_told_apart_before_the_machine_has_one() {
        use crate::certs::testing::{folder, write};
        let (lan, kids) = (resolver("lan"), resolver("kids"));
        let folder = folder("apart-later");
        let certificate =
            |name: &str, names: &[&str]| Cert::new(name, &write(&folder, name, names)).unwrap();
        let mut plans = [
            plan("lan", "tls://853", At::Every, Some(&lan)),
            plan(
                "kids",
                "tls://fd00:1::/64",
                network("fd00:1::/64"),
                Some(&kids),
            ),
            plan(
                "other",
                "tls://10.9.0.1:853",
                At::Address("10.9.0.1".parse().unwrap()),
                Some(&kids),
            ),
        ];
        plans[0].certificate = Some(certificate(
            "lan",
            &["dns.example.com", "*.dns.example.com"],
        ));
        plans[1].certificate = Some(certificate("kids", &["kids.dns.example.com"]));
        plans[2].certificate = Some(certificate("other", &["kids.dns.example.com"]));
        // The machine has no address in fd00:1::/64 yet: the sockets it would share aren't needed
        // now, and the start would succeed.
        let machine = [local("192.168.1.2", 24, 0)];
        let wanted = wants(&plans[..2], &machine).unwrap();
        assert!(wanted.values().all(|want| want.plans.len() == 1));
        let error = told_apart_wherever_they_meet(&plans[..2]).unwrap_err();
        assert!(error.starts_with("listeners.kids.server_name: it is missing: the listener shares [fd00:1::]:853 with the listener lan"), "{error}");
        // Once told apart, they pass. Entries that can never overlap need nothing.
        plans[1].server_name = Some("kids.dns.example.com".to_string());
        assert_eq!(told_apart_wherever_they_meet(&plans[..2]), Ok(()));
        assert_eq!(told_apart_wherever_they_meet(&plans[1..]), Ok(()));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[cfg(unix)]
    #[test]
    fn the_machine_has_its_loopback_address_with_its_network() {
        let machine = machine();
        let loopback = machine
            .iter()
            .find(|local| local.ip == IpAddr::from([127, 0, 0, 1]))
            .expect("no loopback address");
        assert_eq!(loopback.network.to_string(), "127.0.0.0/8");
        // A link-local address has its interface index, and no zone in the address itself.
        for local in machine.iter().filter(
            |local| matches!(local.ip, IpAddr::V6(v6) if v6.segments()[0] & 0xffc0 == 0xfe80),
        ) {
            assert!(local.scope != 0, "{local:?}");
            assert!(
                matches!(local.ip, IpAddr::V6(v6) if v6.segments()[1] == 0),
                "{local:?}"
            );
        }
    }

    #[test]
    fn one_address_in_two_spellings_is_one_socket() {
        let machine = [local("::1", 128, 0), local("2001:db8::1", 64, 0)];
        let lan = resolver("lan");
        for (one, two) in [
            ("[0:0:0:0:0:0:0:1]:8053", "[::1]:8053"),
            ("2001:DB8::1", "2001:db8::1"),
        ] {
            let address = |written: &str| {
                let ip = written.trim_start_matches('[').split(']').next().unwrap();
                At::Address(ip.parse().unwrap())
            };
            let plans = [
                plan("lan", &format!("dns://{one}"), address(one), Some(&lan)),
                plan("lan", &format!("dns://{two}"), address(two), Some(&lan)),
            ];
            assert_eq!(wants(&plans, &machine).unwrap().len(), 2, "{one} {two}");
        }
    }

    #[tokio::test]
    async fn an_address_and_port_another_program_has_stops_the_start_and_frees_the_others() {
        let first = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let free = first.local_addr().unwrap().port();
        drop(first);
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let taken = held.local_addr().unwrap().port();
        // The free port is opened first: sockets are opened in port order.
        let (low, high) = (free.min(taken), free.max(taken));
        let text = format!(
            "listeners:\n  web:\n    listen:\n      - http://127.0.0.1:{low}\n      - http://127.0.0.1:{high}\nweb:\n  listeners:\n    - web\n"
        );
        let config = config::load(&text, &config::Sources::none()).unwrap();
        let error = bind(&config, &IndexMap::new()).await.err().unwrap();
        assert!(
            error.starts_with(&format!(
                "listeners: http://127.0.0.1:{taken} can't be listened on, at 127.0.0.1:{taken}"
            )),
            "{error}"
        );
        assert!(error.ends_with(". Another program has it: on port 53 that is often the system's own resolver, or another DNS server"), "{error}");
        drop(held);
        std::net::TcpListener::bind(("127.0.0.1", free))
            .expect("the socket opened before is let go");
    }

    /// A port nothing uses right now.
    fn free_port() -> u16 {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket.local_addr().unwrap().port()
    }

    #[tokio::test]
    async fn an_address_another_entry_of_the_server_listens_on_too_is_no_missing_address() {
        let port = free_port();
        let text = format!(
            "listeners:\n  web:\n    listen:\n      - http://{port}\n      - http://127.0.0.1:{port}\nweb:\n  listeners:\n    - web\n"
        );
        let config = config::load(&text, &config::Sources::none()).unwrap();
        let bound = bind(&config, &IndexMap::new()).await.unwrap();
        assert!(
            bound
                .open
                .iter()
                .any(|(key, _)| key.1 == SocketAddr::from(([127, 0, 0, 1], port))),
            "one socket for both"
        );
    }

    #[tokio::test]
    async fn an_address_the_machine_does_not_have_stops_the_start_and_a_network_without_one_does_not()
     {
        let port = free_port();
        let web = |at: &str| {
            format!(
                "listeners:\n  web:\n    listen:\n      - http://{at}:{port}\nweb:\n  listeners:\n    - web\n"
            )
        };
        let config = config::load(&web("192.0.2.77"), &config::Sources::none()).unwrap();
        let error = bind(&config, &IndexMap::new()).await.err().unwrap();
        assert_eq!(
            error,
            format!(
                "listeners: http://192.0.2.77:{port} can't be listened on: the machine has no such address"
            )
        );
        let config = config::load(&web("198.51.100.0/24"), &config::Sources::none()).unwrap();
        let bound = bind(&config, &IndexMap::new())
            .await
            .expect("a network with no address of the machine yet only warns");
        assert!(bound.open.is_empty());
    }

    #[tokio::test]
    async fn the_resolvers_own_allow_replaces_the_listeners_for_dns_and_not_for_the_web() {
        let port = free_port();
        let text = |listener: &str, resolver: &str| {
            format!(
                "listeners:\n  lan:\n    listen:\n      - dns://127.0.0.1:{port}\n{listener}resolvers:\n  lan:\n    listeners: [lan]\n    upstream: 127.0.0.1:1\n{resolver}"
            )
        };
        let listener = "    allow:\n      - 10.0.0.0/8\n";
        let resolver = "    allow:\n      - 127.0.0.0/8\n";
        for (listener, resolver, dns, web) in [
            ("", "", None, None),
            (listener, "", Some("10.0.0.0/8"), Some("10.0.0.0/8")),
            ("", resolver, Some("127.0.0.0/8"), None),
            (listener, resolver, Some("127.0.0.0/8"), Some("10.0.0.0/8")),
            // Per server: a listener no web server uses has only dns.
            (
                "    allow:\n      dns: 10.0.0.0/8\n",
                "",
                Some("10.0.0.0/8"),
                None,
            ),
        ] {
            let config = config::load(&text(listener, resolver), &config::Sources::none()).unwrap();
            let runtimes: IndexMap<String, Arc<Runtime>> =
                [("lan".to_string(), resolver_of(&config))]
                    .into_iter()
                    .collect();
            let bound = bind(&config, &runtimes).await.unwrap();
            let plan = &bound.plans[0];
            let of = |allow: &Option<config::Clients>| {
                allow.as_ref().map(|allow| {
                    allow
                        .networks
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                })
            };
            assert_eq!(
                (of(&plan.dns_allow), of(&plan.web_allow)),
                (
                    dns.map(|net: &str| vec![net.to_string()]),
                    web.map(|net: &str| vec![net.to_string()])
                ),
                "{listener:?} {resolver:?}"
            );
        }
    }

    fn resolver_of(config: &Config) -> Arc<Runtime> {
        Runtime::new("lan", &config.resolvers["lan"])
    }
}
