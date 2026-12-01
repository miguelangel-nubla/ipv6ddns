//! The part that opens the sockets of every listener, and gives each to its server.
//!
//! An entry that is a network, or a port alone, is the machine's addresses there: each has a
//! socket of its own, so that an answer leaves from the address that was asked. The machine's
//! addresses are read again every few seconds: one that comes gets its socket, and one that
//! goes loses it, as when the provider changes the IPv6 prefix.

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::sync::Arc;
use std::time::Duration;

use config::{At, Config, Scheme};
use indexmap::IndexMap;
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;
use tracing::{debug, info, warn};
use values::Prefix;

use crate::app::State;
use crate::dns::{Allow, Runtime};

/// How often the machine's addresses are read again.
const AGAIN: Duration = Duration::from_secs(10);

/// An address of the machine, with its network.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Local {
    pub ip: IpAddr,
    pub network: Prefix,
    /// The index of its interface, of an address that works on its link alone.
    pub scope: u32,
}

/// The machine's addresses now.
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
        if let (Some(address), Some(mask)) = (address.as_sockaddr_in(), mask.as_sockaddr_in()) {
            let ip = IpAddr::V4(address.ip());
            let length = u32::from(mask.ip()).leading_ones() as u8;
            if let Some(network) = Prefix::new(ip, length) {
                found.push(Local {
                    ip,
                    network,
                    scope: 0,
                });
            }
        } else if let (Some(address), Some(mask)) =
            (address.as_sockaddr_in6(), mask.as_sockaddr_in6())
        {
            let mut bits = address.ip().to_bits();
            let local = address.ip().segments()[0] & 0xffc0 == 0xfe80;
            let scope = if local {
                // Some systems write the interface in the address itself: it is taken out.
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
                found.push(Local { ip, network, scope });
            }
        }
    }
    found
}

#[cfg(not(unix))]
pub fn machine() -> Vec<Local> {
    Vec::new()
}

/// Which server an entry is of.
#[derive(Clone)]
enum Server {
    Dns(Arc<Runtime>),
    Web,
}

impl Server {
    fn told(&self) -> String {
        match self {
            Self::Dns(runtime) => format!("the resolver {}", runtime.name),
            Self::Web => "the web server".to_string(),
        }
    }
}

/// An entry of a listener, with its server.
struct Plan {
    entry: config::Entry,
    server: Server,
    /// The clients written for it: the server's own, or else the listener's.
    allow: Option<Vec<Prefix>>,
    /// The addresses of an entry that is a host name, as found at the start.
    host: Vec<IpAddr>,
}

/// A socket there should be.
struct Want<'a> {
    plan: &'a Plan,
    at: SocketAddr,
    /// The network of its address, which a resolver answers when no clients are written.
    network: Prefix,
}

type Key = (bool, SocketAddr);

/// The sockets of one address and port, open.
enum Open {
    Dns(UdpSocket, TcpListener),
    Web(TcpListener),
}

fn socket_address(local: &Local, port: u16) -> SocketAddr {
    match local.ip {
        IpAddr::V6(v6) if local.scope != 0 => {
            SocketAddr::V6(SocketAddrV6::new(v6, port, 0, local.scope))
        }
        ip => SocketAddr::new(ip, port),
    }
}

/// The sockets the plans want, of the machine as it is: each address and port once. Two
/// servers that want one are an error, however their entries are written.
fn wants<'a>(plans: &'a [Plan], machine: &[Local]) -> Result<BTreeMap<Key, Want<'a>>, String> {
    let mut wanted: BTreeMap<Key, Want<'a>> = BTreeMap::new();
    for plan in plans {
        let here: Vec<&Local> = match &plan.entry.at {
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
        };
        for local in here {
            let at = socket_address(local, plan.entry.port);
            // DNS takes the port of UDP and of TCP, and the web server that of TCP: the two
            // can't have one address and port.
            let key = (false, at);
            if let Some(other) = wanted.get(&key) {
                let same = match (&other.plan.server, &plan.server) {
                    (Server::Dns(a), Server::Dns(b)) => Arc::ptr_eq(a, b),
                    (Server::Web, Server::Web) => true,
                    _ => false,
                };
                if !same {
                    return Err(format!(
                        "{} and {} both listen on {at}: the first as {}, the second as {}. An address and port is one server's: write another port or another address for one of them",
                        other.plan.server.told(),
                        plan.server.told(),
                        other.plan.entry.written,
                        plan.entry.written
                    ));
                }
                continue;
            }
            wanted.insert(
                key,
                Want {
                    plan,
                    at,
                    network: local.network,
                },
            );
        }
    }
    Ok(wanted)
}

async fn open(want: &Want<'_>) -> std::io::Result<Open> {
    Ok(match want.plan.server {
        Server::Dns(_) => Open::Dns(
            UdpSocket::bind(want.at).await?,
            TcpListener::bind(want.at).await?,
        ),
        Server::Web => Open::Web(TcpListener::bind(want.at).await?),
    })
}

/// Every listener's sockets, open and not served yet.
pub struct Bound {
    plans: Vec<Plan>,
    open: Vec<(Key, Open)>,
}

/// Opens the sockets of every listener, before anything starts: one that can't be opened
/// stops the start, with nothing started.
pub async fn bind(
    config: &Config,
    runtimes: &IndexMap<String, Arc<Runtime>>,
) -> Result<Bound, String> {
    let mut plans = Vec::new();
    for (name, listener) in &config.listeners {
        let resolver = config
            .resolvers
            .iter()
            .find(|(_, resolver)| resolver.listeners.contains(name));
        for entry in &listener.listen {
            let (server, own) = match entry.scheme {
                Scheme::Dns => {
                    let Some((resolver_name, settings)) = resolver else {
                        continue;
                    };
                    let Some(runtime) = runtimes.get(resolver_name) else {
                        continue;
                    };
                    (Server::Dns(Arc::clone(runtime)), settings.allow.clone())
                }
                Scheme::Http => (Server::Web, None),
            };
            let mut host = Vec::new();
            if let At::Host(name) = &entry.at {
                let found = tokio::net::lookup_host((name.as_str(), entry.port)).await.map_err(|error| format!("listeners: {} can't be listened on: the name {name} is not found: {error}", entry.written))?;
                host = found.map(|address| address.ip().to_canonical()).collect();
            }
            plans.push(Plan {
                entry: entry.clone(),
                server,
                allow: own.or_else(|| listener.allow.clone()),
                host,
            });
        }
    }
    let machine = machine();
    let wanted = wants(&plans, &machine)?;
    // An address that is written must be the machine's: a network or a port alone may have
    // none yet.
    for plan in &plans {
        let any = wanted.values().any(|want| std::ptr::eq(want.plan, plan));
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
        match open(want).await {
            Ok(open) => opened.push((*key, open)),
            // An address that is not ready yet, as an IPv6 one the system still checks: it
            // gets its socket at the next reading.
            Err(error)
                if error.kind() == std::io::ErrorKind::AddrNotAvailable
                    && !matches!(want.plan.entry.at, At::Address(_)) =>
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
                    want.plan.entry.written, want.at
                ));
            }
        }
    }
    drop(wanted);
    Ok(Bound {
        plans,
        open: opened,
    })
}

/// Serves a socket, until its token is cancelled.
fn serve(want: &Want<'_>, open: Open, state: &State, stop: CancellationToken) {
    match (open, &want.plan.server) {
        (Open::Dns(udp, tcp), Server::Dns(runtime)) => {
            // Without clients written, those of the network of the address.
            let allow: Allow = Arc::new(
                want.plan
                    .allow
                    .clone()
                    .unwrap_or_else(|| vec![want.network]),
            );
            info!(at = %want.at, resolver = %runtime.name, "the resolver {} listens", runtime.name);
            tokio::spawn(crate::dns::serve_udp(
                udp,
                Arc::clone(runtime),
                Arc::clone(&allow),
                stop.clone(),
            ));
            tokio::spawn(crate::dns::serve_tcp(tcp, Arc::clone(runtime), allow, stop));
        }
        (Open::Web(listener), _) => {
            info!(address = %want.at, "the web server listens");
            // Without clients written, everyone.
            let allow = want.plan.allow.clone().map(Arc::new);
            tokio::spawn(crate::web::serve(listener, state.clone(), allow, stop));
        }
        (Open::Dns(..), Server::Web) => {}
    }
}

impl Bound {
    /// Whether any socket is the web server's.
    pub fn has_web(&self) -> bool {
        self.plans
            .iter()
            .any(|plan| matches!(plan.server, Server::Web))
    }

    /// Serves the sockets, and follows the machine's addresses, until `stop`.
    pub fn run(self, tasks: &mut JoinSet<()>, state: State, stop: CancellationToken) {
        tasks.spawn(async move {
            let Self { plans, open: opened } = self;
            let mut serving: BTreeMap<Key, CancellationToken> = BTreeMap::new();
            let mut ready: BTreeMap<Key, Open> = opened.into_iter().collect();
            loop {
                let machine = machine();
                match wants(&plans, &machine) {
                    Err(error) => warn!("{error}"),
                    Ok(wanted) => {
                        // An address that went loses its socket.
                        serving.retain(|key, token| {
                            let stays = wanted.contains_key(key);
                            if !stays {
                                info!(at = %key.1, "an address of the machine went: it is no longer listened on");
                                token.cancel();
                            }
                            stays
                        });
                        for (key, want) in &wanted {
                            if serving.contains_key(key) {
                                continue;
                            }
                            let socket = match ready.remove(key) {
                                Some(socket) => socket,
                                None => match open(want).await {
                                    Ok(socket) => socket,
                                    Err(error) if error.kind() == std::io::ErrorKind::AddrNotAvailable => continue,
                                    Err(error) => {
                                        warn!(at = %want.at, "{} can't be listened on, at {}: {error}", want.plan.entry.written, want.at);
                                        continue;
                                    }
                                },
                            };
                            let token = stop.child_token();
                            serve(want, socket, &state, token.clone());
                            serving.insert(*key, token);
                        }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn local(ip: &str, length: u8, scope: u32) -> Local {
        let ip: IpAddr = ip.parse().unwrap();
        Local {
            ip,
            network: Prefix::new(ip, length).unwrap(),
            scope,
        }
    }

    fn plan(written: &str, at: At, port: u16, server: Server) -> Plan {
        Plan {
            entry: config::Entry {
                scheme: if matches!(server, Server::Web) {
                    Scheme::Http
                } else {
                    Scheme::Dns
                },
                at,
                port,
                written: written.to_string(),
            },
            server,
            allow: None,
            host: Vec::new(),
        }
    }

    fn resolver(name: &str) -> Server {
        let text = "listeners:\n  l:\n    listen: dns://127.0.0.1\nresolvers:\n  r:\n    listeners: [l]\n    upstream: 127.0.0.1\n";
        let config = config::load(text, &config::Sources::none()).unwrap();
        Server::Dns(Runtime::new(name, &config.resolvers["r"]))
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
                "dns://192.168.1.0/24",
                At::Network("192.168.1.0/24".parse().unwrap()),
                53,
                lan.clone(),
            ),
            plan(
                "dns://192.168.1.2",
                At::Address("192.168.1.2".parse().unwrap()),
                53,
                lan.clone(),
            ),
            plan("http://8053", At::Every, 8053, Server::Web),
        ];
        let wanted = wants(&plans, &machine).unwrap();
        let told: Vec<String> = wanted
            .values()
            .map(|want| format!("{} of {}", want.at, want.network))
            .collect();
        assert_eq!(
            told,
            [
                "10.0.0.2:8053 of 10.0.0.0/8",
                "127.0.0.1:8053 of 127.0.0.0/8",
                "192.168.1.2:53 of 192.168.1.0/24",
                "192.168.1.2:8053 of 192.168.1.0/24",
                "[fd00::2]:8053 of fd00::/64",
                "[fe80::2%7]:8053 of fe80::/64",
            ],
            "the same address and port written two ways is one socket"
        );
        // The prefix changed: the addresses are others, and so are the sockets.
        let later = [local("192.168.1.2", 24, 0), local("fd00:1::2", 64, 0)];
        assert_eq!(wants(&plans, &later).unwrap().len(), 3);
    }

    #[test]
    fn two_servers_can_not_have_one_address_and_port_however_written() {
        let machine = [local("192.168.1.2", 24, 0)];
        let plans = [
            plan(
                "dns://192.168.1.0/24",
                At::Network("192.168.1.0/24".parse().unwrap()),
                53,
                resolver("lab"),
            ),
            plan("dns://53", At::Every, 53, resolver("lan")),
        ];
        assert_eq!(
            wants(&plans, &machine).err().unwrap(),
            "the resolver lab and the resolver lan both listen on 192.168.1.2:53: the first as dns://192.168.1.0/24, the second as dns://53. An address and port is one server's: write another port or another address for one of them"
        );
        let plans = [
            plan("dns://8053", At::Every, 8053, resolver("lan")),
            plan("http://8053", At::Every, 8053, Server::Web),
        ];
        assert!(
            wants(&plans, &machine)
                .err()
                .unwrap()
                .starts_with("the resolver lan and the web server both listen on 192.168.1.2:8053")
        );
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
        // One of a link has the index of its interface, and nothing of it in its address.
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
}
