//! The discovery against a real kernel: a network namespace with one host in it, at the other end
//! of a veth pair. These tests need Linux, root and iproute2: `tools/live-test.sh` runs them.
#![cfg(all(target_os = "linux", feature = "live"))]
// Test helpers may unwrap too: clippy.toml allows it only inside test functions.
#![allow(clippy::unwrap_used)]

use std::net::IpAddr;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use discovery::links::Selection;
use discovery::{Config, Discovery, Hosts, Mac, Settings, Snapshot};
use tokio::time::{Instant, timeout};
use tokio_util::sync::CancellationToken;

static NEXT: AtomicU32 = AtomicU32::new(1);

/// A link from this machine to one host at the other end, in its own namespace.
struct Lan {
    n: u32,
    namespace: String,
    ours: String,
    theirs: String,
}

fn ip(arguments: &[&str]) {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .expect("ip runs: iproute2 is installed");
    assert!(
        output.status.success(),
        "ip {}: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

impl Lan {
    fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed) + std::process::id() % 100 * 10;
        let lan = Self {
            n,
            namespace: format!("live{n}"),
            ours: format!("ours{n}"),
            theirs: format!("theirs{n}"),
        };
        ip(&["netns", "add", &lan.namespace]);
        ip(&[
            "link",
            "add",
            &lan.ours,
            "type",
            "veth",
            "peer",
            "name",
            &lan.theirs,
            "netns",
            &lan.namespace,
        ]);
        ip(&[
            "link",
            "set",
            &lan.ours,
            "address",
            &lan.our_mac().to_string(),
        ]);
        lan.peer(&[
            "link",
            "set",
            &lan.theirs,
            "address",
            &lan.their_mac().to_string(),
        ]);
        ip(&[
            "addr",
            "add",
            &format!("{}/64", lan.address(1)),
            "dev",
            &lan.ours,
            "nodad",
        ]);
        lan.peer(&[
            "addr",
            "add",
            &format!("{}/64", lan.address(2)),
            "dev",
            &lan.theirs,
            "nodad",
        ]);
        ip(&["link", "set", &lan.ours, "up"]);
        lan.peer(&["link", "set", &lan.theirs, "up"]);
        lan
    }

    /// Runs `ip` in the other host's namespace.
    fn peer(&self, arguments: &[&str]) {
        let mut all = vec!["-n", &self.namespace];
        all.extend_from_slice(arguments);
        ip(&all);
    }

    fn our_mac(&self) -> Mac {
        Mac::new([0x02, 0, 0, 0, self.n as u8, 1])
    }

    fn their_mac(&self) -> Mac {
        Mac::new([0x02, 0, 0, 0, self.n as u8, 2])
    }

    /// An address in the link's network.
    fn address(&self, host: u16) -> IpAddr {
        format!("2001:db8:{:x}::{host:x}", self.n).parse().unwrap()
    }

    fn settings(&self) -> Settings {
        Settings {
            interfaces: Selection {
                only: vec![self.ours.clone()],
                except: vec![],
            },
            ..Settings::default()
        }
    }
}

impl Drop for Lan {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.ours])
            .output();
        let _ = Command::new("ip")
            .args(["netns", "del", &self.namespace])
            .output();
    }
}

/// Waits until the hosts match `wanted`, and returns them; fails after `within`.
async fn until(
    hosts: &mut Hosts,
    within: Duration,
    what: &str,
    wanted: impl Fn(&Snapshot) -> bool,
) -> Arc<Snapshot> {
    let found = timeout(within, async {
        loop {
            let snapshot = hosts.now();
            if wanted(&snapshot) {
                return snapshot;
            }
            hosts.next().await.expect("the discovery runs");
        }
    })
    .await;
    match found {
        Ok(snapshot) => snapshot,
        Err(_) => panic!(
            "{what}: not within {within:?}. The hosts: {:#?}",
            hosts.now()
        ),
    }
}

fn has(snapshot: &Snapshot, mac: Mac, address: IpAddr) -> bool {
    snapshot
        .hosts
        .get(&mac)
        .is_some_and(|h| h.addresses.contains_key(&address))
}

fn origins(snapshot: &Snapshot, mac: Mac, address: IpAddr) -> Vec<String> {
    snapshot.hosts[&mac].addresses[&address]
        .records
        .iter()
        .map(|r| r.origin.to_string())
        .collect()
}

const SOON: Duration = Duration::from_secs(10);

#[tokio::test]
async fn it_finds_the_host_of_a_link_and_this_machines_own_addresses() {
    let lan = Lan::new();
    let stop = CancellationToken::new();
    // Asked again soon: the other host's link-local address may still be in duplicate address
    // detection at the first ping, and a host doesn't answer from an address it isn't sure of yet.
    let settings = Settings {
        rediscover: Duration::from_secs(2),
        ..lan.settings()
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();

    let snapshot = until(
        &mut discovery.hosts,
        SOON,
        "the other host, by ping and by neighbor discovery",
        |s| {
            has(s, lan.their_mac(), lan.address(2)) && {
                let origins = origins(s, lan.their_mac(), lan.address(2));
                origins.iter().any(|o| o.starts_with("ndp:answered"))
                    && origins.iter().any(|o| o.starts_with("ping:answered"))
            }
        },
    )
    .await;
    let own = &snapshot.hosts[&lan.our_mac()].addresses[&lan.address(1)];
    assert!(
        own.own && own.expires.is_none(),
        "this machine's address is its own: {own:?}"
    );
    assert!(
        snapshot
            .hosts
            .keys()
            .all(|mac| [lan.our_mac(), lan.their_mac()].contains(mac)),
        "nothing of another interface: {snapshot:#?}"
    );

    // Its link-local address too: the ping from this machine's link-local address finds it.
    until(
        &mut discovery.hosts,
        SOON,
        "the other host's link-local address",
        |s| {
            s.hosts.get(&lan.their_mac()).is_some_and(|h| {
                h.addresses
                    .keys()
                    .any(|ip| matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local()))
            })
        },
    )
    .await;

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_follows_this_machines_addresses_as_the_kernel_tells_them() {
    let lan = Lan::new();
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(lan.settings(), stop.clone()).unwrap();
    until(&mut discovery.hosts, SOON, "the first address", |s| {
        has(s, lan.our_mac(), lan.address(1))
    })
    .await;

    // One that goes through duplicate address detection first: it is the host's only once the check
    // is over.
    let added = Instant::now();
    ip(&[
        "addr",
        "add",
        &format!("{}/64", lan.address(0x10)),
        "dev",
        &lan.ours,
    ]);
    until(&mut discovery.hosts, SOON, "an address added later", |s| {
        has(s, lan.our_mac(), lan.address(0x10))
    })
    .await;
    assert!(
        added.elapsed() > Duration::from_millis(500),
        "it was tentative for a second, and not this machine's own: {:?}",
        added.elapsed()
    );

    ip(&[
        "addr",
        "del",
        &format!("{}/64", lan.address(0x10)),
        "dev",
        &lan.ours,
    ]);
    until(
        &mut discovery.hosts,
        Duration::from_secs(2),
        "the address removed, at once",
        |s| !has(s, lan.our_mac(), lan.address(0x10)),
    )
    .await;

    // Interface down: this machine has no address on it.
    ip(&["link", "set", &lan.ours, "down"]);
    until(
        &mut discovery.hosts,
        Duration::from_secs(2),
        "the interface down",
        |s| !s.hosts.contains_key(&lan.our_mac()),
    )
    .await;
    // Up again, the kernel assigns a new link-local address; it dropped the others with the link.
    ip(&["link", "set", &lan.ours, "up"]);
    until(&mut discovery.hosts, SOON, "the interface up again", |s| {
        s.hosts.get(&lan.our_mac()).is_some_and(|h| {
            h.addresses
                .values()
                .any(|a| a.own && matches!(a.ip, IpAddr::V6(v6) if v6.is_unicast_link_local()))
        })
    })
    .await;

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_finds_an_address_the_host_takes_later() {
    let lan = Lan::new();
    let stop = CancellationToken::new();
    let settings = Settings {
        rediscover: Duration::from_secs(2),
        ..lan.settings()
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    until(&mut discovery.hosts, SOON, "the other host", |s| {
        has(s, lan.their_mac(), lan.address(2))
    })
    .await;

    lan.peer(&[
        "addr",
        "add",
        &format!("{}/64", lan.address(3)),
        "dev",
        &lan.theirs,
        "nodad",
    ]);
    until(&mut discovery.hosts, SOON, "its new address", |s| {
        has(s, lan.their_mac(), lan.address(3))
    })
    .await;

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// A host's stable address that it never sends from, as with privacy addresses: a deprecated one,
/// which the kernel never picks as a source. It is found when asked for, and only then.
#[tokio::test]
async fn it_finds_a_stable_address_that_no_traffic_shows_when_asked_for_it() {
    let lan = Lan::new();
    let mut octets = match lan.address(0) {
        IpAddr::V6(v6) => v6.octets(),
        IpAddr::V4(_) => unreachable!(),
    };
    octets[8..].copy_from_slice(&lan.their_mac().eui64());
    let stable = IpAddr::V6(std::net::Ipv6Addr::from(octets));
    lan.peer(&[
        "addr",
        "add",
        &format!("{stable}/64"),
        "dev",
        &lan.theirs,
        "nodad",
        "preferred_lft",
        "0",
    ]);

    // Without asking for it: the host is found, at its other address only.
    let stop = CancellationToken::new();
    let quick = Settings {
        rediscover: Duration::from_secs(2),
        ..lan.settings()
    };
    let mut discovery = Discovery::start(quick.clone(), stop.clone()).unwrap();
    until(&mut discovery.hosts, SOON, "the other host", |s| {
        has(s, lan.their_mac(), lan.address(2))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(
        !has(&discovery.hosts.now(), lan.their_mac(), stable),
        "nothing showed the stable address: it was found all the same, so this test shows nothing"
    );
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");

    // Asked for by its MAC: found, and marked as answered.
    let stop = CancellationToken::new();
    let settings = Settings {
        solicit: vec![lan.their_mac()],
        ..quick
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    let found = until(&mut discovery.hosts, SOON, "the stable address", |s| {
        has(s, lan.their_mac(), stable)
    })
    .await;
    assert!(
        origins(&found, lan.their_mac(), stable)
            .iter()
            .any(|origin| origin.starts_with("ndp:answered")),
        "{:?}",
        origins(&found, lan.their_mac(), stable)
    );
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn a_host_stays_while_it_answers_and_expires_once_it_is_gone() {
    let lan = Lan::new();
    let stop = CancellationToken::new();
    let lifetime = Duration::from_secs(6);
    // Asked for again only by the probes before it expires.
    let settings = Settings {
        table: Config {
            ipv6: Some(lifetime),
            ipv4: None,
            names: None,
        },
        rediscover: Duration::from_secs(3600),
        ..lan.settings()
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    until(&mut discovery.hosts, SOON, "the other host", |s| {
        has(s, lan.their_mac(), lan.address(2))
    })
    .await;

    // Two lifetimes later it is still there: it answered when asked.
    tokio::time::sleep(lifetime * 2).await;
    let snapshot = discovery.hosts.now();
    assert!(
        has(&snapshot, lan.their_mac(), lan.address(2)),
        "a host that answers stays: {snapshot:#?}"
    );

    lan.peer(&["link", "set", &lan.theirs, "down"]);
    until(
        &mut discovery.hosts,
        lifetime + Duration::from_secs(3),
        "the host gone, a lifetime after it last answered",
        |s| !s.hosts.contains_key(&lan.their_mac()),
    )
    .await;

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_reports_the_kernels_neighbors() {
    let lan = Lan::new();
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(lan.settings(), stop.clone()).unwrap();
    until(&mut discovery.hosts, SOON, "the first address", |s| {
        has(s, lan.our_mac(), lan.address(1))
    })
    .await;

    // A neighbor added to the kernel's table, which answers nothing.
    let silent = Mac::new([0x02, 0, 0, 0, lan.n as u8, 0x77]);
    ip(&[
        "neigh",
        "replace",
        &lan.address(0x77).to_string(),
        "lladdr",
        &silent.to_string(),
        "dev",
        &lan.ours,
        "nud",
        "permanent",
    ]);
    let snapshot = until(&mut discovery.hosts, SOON, "the kernel's neighbor", |s| {
        has(s, silent, lan.address(0x77))
    })
    .await;
    assert_eq!(
        origins(&snapshot, silent, lan.address(0x77)),
        [format!("reported by kernel from neighbors on {}", lan.ours)]
    );

    // An IPv4 one too, although the discovery doesn't look for IPv4 hosts itself.
    assert!(!lan.settings().ipv4);
    let v4 = format!("10.78.{}.77", lan.n % 250);
    ip(&[
        "addr",
        "add",
        &format!("10.78.{}.1/24", lan.n % 250),
        "dev",
        &lan.ours,
    ]);
    let silent_v4 = Mac::new([0x02, 0, 0, 0, lan.n as u8, 0x78]);
    ip(&[
        "neigh",
        "replace",
        &v4,
        "lladdr",
        &silent_v4.to_string(),
        "dev",
        &lan.ours,
        "nud",
        "permanent",
    ]);
    let v4: IpAddr = v4.parse().unwrap();
    until(
        &mut discovery.hosts,
        SOON,
        "the kernel's IPv4 neighbor",
        |s| has(s, silent_v4, v4),
    )
    .await;

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_leaves_out_an_interface_it_is_told_not_to_run_on() {
    let lan = Lan::new();
    let other = Lan::new();
    let stop = CancellationToken::new();
    let settings = Settings {
        interfaces: Selection {
            only: vec![],
            except: vec![lan.ours.clone()],
        },
        ..Settings::default()
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    until(
        &mut discovery.hosts,
        SOON,
        "the host of the other link",
        |s| has(s, other.their_mac(), other.address(2)),
    )
    .await;
    let snapshot = discovery.hosts.now();
    assert!(
        !snapshot.hosts.contains_key(&lan.their_mac())
            && !snapshot.hosts.contains_key(&lan.our_mac()),
        "{snapshot:#?}"
    );

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_finds_a_host_over_ipv4_by_arp_and_keeps_it_while_it_answers() {
    let lan = Lan::new();
    let ours = format!("10.77.{}.1", lan.n % 250);
    let theirs: IpAddr = format!("10.77.{}.2", lan.n % 250).parse().unwrap();
    ip(&["addr", "add", &format!("{ours}/24"), "dev", &lan.ours]);
    lan.peer(&["addr", "add", &format!("{theirs}/24"), "dev", &lan.theirs]);
    let stop = CancellationToken::new();
    let lifetime = Duration::from_secs(6);
    // Asked for again only by the probes before it expires.
    let settings = Settings {
        table: Config {
            ipv6: None,
            ipv4: Some(lifetime),
            names: None,
        },
        ipv4: true,
        rediscover: Duration::from_secs(3600),
        ..lan.settings()
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    let snapshot = until(
        &mut discovery.hosts,
        SOON,
        "the other host, as it answers the question for its address",
        |s| {
            has(s, lan.their_mac(), theirs)
                && origins(s, lan.their_mac(), theirs)
                    .iter()
                    .any(|o| o.starts_with("arp:answered"))
        },
    )
    .await;
    assert!(
        snapshot
            .hosts
            .values()
            .flat_map(|h| h.addresses.keys())
            .all(IpAddr::is_ipv4),
        "no IPv6 address, which the table was told to leave out: {snapshot:#?}"
    );

    // Two lifetimes later it is still there: it answered when it alone was asked.
    tokio::time::sleep(lifetime * 2).await;
    let snapshot = discovery.hosts.now();
    assert!(
        has(&snapshot, lan.their_mac(), theirs),
        "a host that answers stays: {snapshot:#?}"
    );

    lan.peer(&["link", "set", &lan.theirs, "down"]);
    until(
        &mut discovery.hosts,
        lifetime + Duration::from_secs(3),
        "the host gone, a lifetime after it last answered",
        |s| !s.hosts.contains_key(&lan.their_mac()),
    )
    .await;

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// Runs `f` on a thread inside the other host's namespace: the sockets it opens belong to that
/// host, wherever they are used later.
fn as_the_peer<T: Send + 'static>(lan: &Lan, f: impl FnOnce() -> T + Send + 'static) -> T {
    let path = format!("/var/run/netns/{}", lan.namespace);
    std::thread::spawn(move || {
        let namespace = std::fs::File::open(path).unwrap();
        nix::sched::setns(namespace, nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
        f()
    })
    .join()
    .unwrap()
}

/// A router advertisement from the other host, for one on-link network with the given valid and
/// preferred lifetimes, and nothing else, so this machine's kernel makes no address from it and
/// adds no route.
fn router_advertisement(
    lan: &Lan,
    network: std::net::Ipv6Addr,
    valid: u32,
    preferred: u32,
) -> Vec<u8> {
    let mut packet = vec![134, 0, 0, 0, 64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    packet.extend_from_slice(&lan.their_mac().bytes());
    packet.extend_from_slice(&[3, 4, 64, 0x80]);
    packet.extend_from_slice(&valid.to_be_bytes());
    packet.extend_from_slice(&preferred.to_be_bytes());
    packet.extend_from_slice(&[0; 4]);
    packet.extend_from_slice(&network.octets());
    packet
}

#[tokio::test]
async fn it_asks_the_routers_of_a_link_and_hears_the_networks_they_advertise() {
    use discovery::sys::Icmp6Socket;
    use discovery::{Network, Teller};

    let lan = Lan::new();
    // A router listens on the all-routers group: the kernel joins it where it forwards.
    let forwards = Command::new("ip")
        .args(["netns", "exec", &lan.namespace, "sh", "-c"])
        .arg("echo 1 > /proc/sys/net/ipv6/conf/all/forwarding")
        .status()
        .unwrap();
    assert!(forwards.success());
    let (theirs, runtime) = (lan.theirs.clone(), tokio::runtime::Handle::current());
    let (router, index) = as_the_peer(&lan, move || {
        let _in = runtime.enter();
        let index = nix::net::if_::if_nametoindex(theirs.as_str()).unwrap();
        (Icmp6Socket::open().unwrap(), index)
    });
    // The other host's link-local address, made from its MAC.
    let from: std::net::Ipv6Addr = format!("fe80::ff:fe00:{:02x}02", lan.n as u8)
        .parse()
        .unwrap();
    let IpAddr::V6(network) = lan.address(0) else {
        unreachable!()
    };

    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(lan.settings(), stop.clone()).unwrap();

    // The solicitation comes once this machine's link-local address can be sent from.
    let asked = timeout(SOON, async {
        loop {
            let packet = router.receive().await.unwrap();
            if packet.data.first() == Some(&133) {
                return packet;
            }
        }
    })
    .await
    .expect("the router is asked for its advertisement");
    assert_eq!(asked.hop_limit, 255);
    assert!(asked.from.is_unicast_link_local(), "{asked:?}");
    assert_eq!(asked.data[8..10], [1, 1], "{asked:?}");
    assert_eq!(asked.data[10..16], lan.our_mac().bytes(), "{asked:?}");

    let all_nodes = "ff02::1".parse().unwrap();
    // Resent until heard: the router's own address may still be in duplicate address detection.
    let network_of = Network::new(network, 64).unwrap();
    let advertised = |s: &Snapshot| {
        s.prefixes.get(&network_of).and_then(|prefix| {
            prefix
                .told
                .iter()
                .find(|told| matches!(told.by, Teller::Advertised { .. }))
                .cloned()
        })
    };
    let heard = timeout(SOON, async {
        loop {
            let _ = router
                .send(
                    &router_advertisement(&lan, network, 3600, 3600),
                    all_nodes,
                    index,
                    from,
                )
                .await;
            if let Some(told) = advertised(&discovery.hosts.now()) {
                return told;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("the network the router advertises is heard");
    let Teller::Advertised {
        on,
        from: said_from,
        mac,
        on_link,
        autonomous,
        router: routes,
        ..
    } = &heard.by
    else {
        unreachable!()
    };
    assert_eq!(on.name(), lan.ours);
    assert_eq!(*said_from, from);
    assert_eq!(*mac, Some(lan.their_mac()));
    assert!(*on_link && !*autonomous && !*routes);
    // The router is a host on the link, at the address it advertises from; and this machine's own
    // address reports the same network.
    let snapshot = until(&mut discovery.hosts, SOON, "the router as a host", |s| {
        has(s, lan.their_mac(), IpAddr::V6(from))
    })
    .await;
    assert_eq!(snapshot.router(&heard), Some(lan.their_mac()));
    let prefix = snapshot.prefix_of(lan.address(7)).unwrap();
    assert_eq!(prefix.network, network_of);
    assert!(
        prefix
            .told
            .iter()
            .any(|told| matches!(&told.by, Teller::Own { on } if on.name() == lan.ours)),
        "{prefix:?}"
    );

    // The addresses found in the network, this machine's and the other host's: each shows whether
    // its network is on its way out.
    let on_their_way_out = |s: &Snapshot| -> Vec<bool> {
        s.hosts
            .values()
            .flat_map(|host| host.addresses.values())
            .filter(|a| matches!(a.ip, IpAddr::V6(ip) if network_of.contains(ip)))
            .map(|a| a.deprecated)
            .collect()
    };
    let now = on_their_way_out(&snapshot);
    assert!(!now.is_empty() && now.iter().all(|out| !out), "{now:?}");
    let says = |valid: u32, preferred: u32| {
        let packet = router_advertisement(&lan, network, valid, preferred);
        let router = &router;
        async move {
            router.send(&packet, all_nodes, index, from).await.unwrap();
        }
    };

    // No longer preferred: its addresses are on their way out, and the network stays.
    says(3600, 0).await;
    until(
        &mut discovery.hosts,
        SOON,
        "the addresses deprecated",
        |s| on_their_way_out(s).iter().all(|out| *out),
    )
    .await;
    // Preferred again: they no longer are.
    says(3600, 3600).await;
    until(
        &mut discovery.hosts,
        SOON,
        "the addresses preferred again",
        |s| on_their_way_out(s).iter().all(|out| !out),
    )
    .await;
    // Withdrawn, whatever it says about preference: hosts keep their addresses in it for a while,
    // so the network stays, no longer preferred, and its addresses are on their way out. This
    // machine's own address still reports it.
    says(0, 3600).await;
    let snapshot = until(&mut discovery.hosts, SOON, "the network taken back", |s| {
        let out = on_their_way_out(s);
        !out.is_empty() && out.iter().all(|out| *out)
    })
    .await;
    let told = advertised(&snapshot).expect("the router's word of the network is kept");
    let Teller::Advertised {
        preferred, valid, ..
    } = &told.by
    else {
        unreachable!()
    };
    assert!(preferred.is_some() && preferred == valid, "{told:?}");
    let left = told
        .expires
        .unwrap()
        .duration_since(tokio::time::Instant::now());
    assert!(
        left > Duration::from_secs(7000) && left <= Duration::from_secs(7200),
        "{left:?}"
    );
    assert_eq!(snapshot.prefixes[&network_of].told.len(), 2);

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// A socket of the other host on a port, which also receives what is sent to a multicast group.
fn peer_socket(lan: &Lan, port: u16, group: Option<&str>) -> tokio::net::UdpSocket {
    let theirs = lan.theirs.clone();
    let group: Option<std::net::Ipv6Addr> = group.map(|g| g.parse().unwrap());
    let socket = as_the_peer(lan, move || {
        let socket = std::net::UdpSocket::bind(("::", port)).unwrap();
        if let Some(group) = group {
            let index = nix::net::if_::if_nametoindex(theirs.as_str()).unwrap();
            socket.join_multicast_v6(&group, index).unwrap();
        }
        socket.set_nonblocking(true).unwrap();
        socket
    });
    tokio::net::UdpSocket::from_std(socket).unwrap()
}

/// A name in DNS wire format.
fn dns_name(name: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend_from_slice(label.as_bytes());
    }
    bytes.push(0);
    bytes
}

/// Answers every PTR question the socket receives with `name`, like a responder.
fn answer_with(
    socket: impl Into<Arc<tokio::net::UdpSocket>>,
    name: &'static str,
) -> tokio::task::JoinHandle<()> {
    let socket = socket.into();
    tokio::spawn(async move {
        let mut buffer = [0u8; 1500];
        loop {
            let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                return;
            };
            let question = &buffer[..length];
            // A question for one name, of PTR type: not the service enumeration one.
            if length < 17
                || question[2] & 0x80 != 0
                || !question.ends_with(&[4, b'a', b'r', b'p', b'a', 0, 0, 12, 0, 1])
            {
                continue;
            }
            let mut answer = question.to_vec();
            answer[2] = 0x84;
            answer[3] = 0;
            answer[7] = 1;
            let target = dns_name(name);
            answer.extend_from_slice(&[0xc0, 12, 0, 12, 0, 1, 0, 0, 0, 120, 0, target.len() as u8]);
            answer.extend_from_slice(&target);
            let _ = socket.send_to(&answer, from).await;
        }
    })
}

fn names_of(snapshot: &Snapshot, mac: Mac) -> Vec<String> {
    snapshot
        .hosts
        .get(&mac)
        .map(|host| {
            host.names
                .values()
                .flat_map(|name| {
                    name.said
                        .iter()
                        .map(move |said| format!("{} by {}", name.name, said.origin))
                })
                .collect()
        })
        .unwrap_or_default()
}

fn quick(lan: &Lan) -> Settings {
    Settings {
        rediscover: Duration::from_secs(2),
        ..lan.settings()
    }
}

#[tokio::test]
async fn it_asks_a_host_its_name_over_mdns() {
    let lan = Lan::new();
    let responder = answer_with(peer_socket(&lan, 5353, None), "nas.local");
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(quick(&lan), stop.clone()).unwrap();
    let wanted = format!("nas by mdns_reverse on {}", lan.ours);
    until(
        &mut discovery.hosts,
        SOON,
        "the name the host answers with",
        |s| names_of(s, lan.their_mac()).contains(&wanted),
    )
    .await;
    responder.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_asks_a_host_named_only_by_an_announced_address_record_its_own_name() {
    // A program on the host, such as a dashboard, announces a name of its own for the host's
    // address: the host is still asked the name of its address, which its responder answers.
    let lan = Lan::new();
    // One socket on the mDNS port: it announces, and later answers.
    let socket = Arc::new(peer_socket(&lan, 5353, None));
    let announcer = Arc::clone(&socket);
    let IpAddr::V6(address) = lan.address(2) else {
        unreachable!()
    };
    let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    packet.extend_from_slice(&dns_name("esphome-builder.local"));
    packet.extend_from_slice(&[0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16]);
    packet.extend_from_slice(&address.octets());
    let index = {
        let theirs = lan.theirs.clone();
        as_the_peer(&lan, move || {
            nix::net::if_::if_nametoindex(theirs.as_str()).unwrap()
        })
    };
    let group = std::net::SocketAddrV6::new("ff02::fb".parse().unwrap(), 5353, 0, index);
    let announcements = tokio::spawn(async move {
        loop {
            announcer.send_to(&packet, group).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(quick(&lan), stop.clone()).unwrap();
    let announced = format!("esphome-builder by mdns_address on {}", lan.ours);
    until(&mut discovery.hosts, SOON, "the announced name", |s| {
        names_of(s, lan.their_mac()).contains(&announced)
    })
    .await;
    // Only now does the host's responder answer.
    let responder = answer_with(socket, "macmini.local");
    let wanted = format!("macmini by mdns_reverse on {}", lan.ours);
    until(
        &mut discovery.hosts,
        SOON,
        "the name the host answers with for its address",
        |s| names_of(s, lan.their_mac()).contains(&wanted),
    )
    .await;
    announcements.abort();
    responder.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_asks_by_llmnr_a_host_that_mdns_does_not_name_and_hears_what_it_says() {
    let lan = Lan::new();
    let responder = answer_with(peer_socket(&lan, 5355, Some("ff02::1:3")), "NAS");
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(quick(&lan), stop.clone()).unwrap();
    let wanted = format!("nas by llmnr_reverse on {}", lan.ours);
    until(
        &mut discovery.hosts,
        SOON,
        "the name the host answers with",
        |s| names_of(s, lan.their_mac()).contains(&wanted),
    )
    .await;

    // It announces another name for its address to the mDNS group, unasked.
    let announcer = peer_socket(&lan, 5353, None);
    let IpAddr::V6(address) = lan.address(2) else {
        unreachable!()
    };
    let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    packet.extend_from_slice(&dns_name("tv.local"));
    packet.extend_from_slice(&[0, 28, 0x80, 1, 0, 0, 0, 120, 0, 16]);
    packet.extend_from_slice(&address.octets());
    let index = {
        let theirs = lan.theirs.clone();
        as_the_peer(&lan, move || {
            nix::net::if_::if_nametoindex(theirs.as_str()).unwrap()
        })
    };
    let group = std::net::SocketAddrV6::new("ff02::fb".parse().unwrap(), 5353, 0, index);
    let wanted = format!("tv by mdns_address on {}", lan.ours);
    let announcements = tokio::spawn(async move {
        loop {
            announcer.send_to(&packet, group).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    until(&mut discovery.hosts, SOON, "the name the host says", |s| {
        names_of(s, lan.their_mac()).contains(&wanted)
    })
    .await;
    announcements.abort();
    responder.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn a_name_said_over_mdns_lasts_the_discoverys_lifetime_and_goes_with_its_goodbye() {
    let lan = Lan::new();
    let IpAddr::V6(address) = lan.address(2) else {
        unreachable!()
    };
    // The host announces its name from its address, like a responder.
    let (announcer, index) = {
        let theirs = lan.theirs.clone();
        as_the_peer(&lan, move || {
            let index = nix::net::if_::if_nametoindex(theirs.as_str()).unwrap();
            // The scope of the group address it is sent to is the interface it leaves by.
            let socket = std::net::UdpSocket::bind((address, 5353)).unwrap();
            socket.set_nonblocking(true).unwrap();
            (socket, index)
        })
    };
    let announcer = Arc::new(tokio::net::UdpSocket::from_std(announcer).unwrap());
    let group = std::net::SocketAddrV6::new("ff02::fb".parse().unwrap(), 5353, 0, index);
    let say = |packet: Vec<u8>| {
        let announcer = Arc::clone(&announcer);
        tokio::spawn(async move {
            loop {
                announcer.send_to(&packet, group).await.unwrap();
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        })
    };
    let record = |ttl: u8| {
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        packet.extend_from_slice(&dns_name("tv.local"));
        packet.extend_from_slice(&[0, 28, 0x80, 1, 0, 0, 0, ttl, 0, 16]);
        packet.extend_from_slice(&address.octets());
        packet
    };
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(quick(&lan), stop.clone()).unwrap();
    let wanted = format!("tv by mdns_address on {}", lan.ours);
    let announcements = say(record(120));
    let snapshot = until(&mut discovery.hosts, SOON, "the name the host says", |s| {
        names_of(s, lan.their_mac()).contains(&wanted)
    })
    .await;
    announcements.abort();
    let name = snapshot.hosts[&lan.their_mac()]
        .names
        .values()
        .next()
        .unwrap();
    let lasts = name.expires - name.said[0].last_seen;
    assert!(
        lasts > Duration::from_secs(120),
        "the discovery's lifetime, not the record's two minutes: {lasts:?}"
    );

    let goodbyes = say(record(0));
    until(
        &mut discovery.hosts,
        SOON,
        "the name gone, at its goodbye",
        |s| !names_of(s, lan.their_mac()).contains(&wanted),
    )
    .await;
    goodbyes.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_asks_a_dns_server_for_the_name_of_an_address() {
    let lan = Lan::new();
    let server = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let at = server.local_addr().unwrap();
    let responder = answer_with(server, "nas.lan");
    let stop = CancellationToken::new();
    let settings = Settings {
        name_servers: vec![at],
        ..quick(&lan)
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    until(
        &mut discovery.hosts,
        SOON,
        "the name the server knows",
        |s| names_of(s, lan.their_mac()).contains(&"nas by dns_reverse".to_string()),
    )
    .await;
    responder.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_hears_the_names_hosts_tell_their_dhcp_server_and_the_link() {
    let lan = Lan::new();
    let ours = format!("10.78.{}.1", lan.n % 250);
    let theirs = format!("10.78.{}.2", lan.n % 250);
    let everyone = format!("10.78.{}.255:67", lan.n % 250);
    ip(&["addr", "add", &format!("{ours}/24"), "dev", &lan.ours]);
    lan.peer(&["addr", "add", &format!("{theirs}/24"), "dev", &lan.theirs]);
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(quick(&lan), stop.clone()).unwrap();
    until(&mut discovery.hosts, SOON, "the other host", |s| {
        has(s, lan.their_mac(), lan.address(2))
    })
    .await;
    let index = {
        let theirs = lan.theirs.clone();
        as_the_peer(&lan, move || {
            nix::net::if_::if_nametoindex(theirs.as_str()).unwrap()
        })
    };

    // Over IPv6: a solicitation to the servers' multicast group, with its name.
    let client6 = peer_socket(&lan, 546, None);
    let mut solicit = vec![1, 0xaa, 0xbb, 0xcc, 0, 39, 0, 9, 0, 7];
    solicit.extend_from_slice(b"laptop6");
    let servers = std::net::SocketAddrV6::new("ff02::1:2".parse().unwrap(), 547, 0, index);

    // Over IPv4: a broadcast request, with its name.
    let client4 = as_the_peer(&lan, move || {
        let socket = std::net::UdpSocket::bind((theirs.as_str(), 68)).unwrap();
        socket.set_broadcast(true).unwrap();
        socket.set_nonblocking(true).unwrap();
        socket
    });
    let client4 = tokio::net::UdpSocket::from_std(client4).unwrap();
    let mut request = vec![0u8; 236];
    request[..3].copy_from_slice(&[1, 1, 6]);
    request[28..34].copy_from_slice(&lan.their_mac().bytes());
    request.extend_from_slice(&[0x63, 0x82, 0x53, 0x63, 53, 1, 3, 12, 7]);
    request.extend_from_slice(b"laptop4");
    request.push(255);

    // Over LLDP: a frame to the nearest-bridge group.
    let handle = tokio::runtime::Handle::current();
    let lldp = as_the_peer(&lan, move || {
        let _runtime = handle.enter();
        discovery::sys::PacketSocket::open(0x88cc).unwrap()
    });
    let mut frame = vec![2, 7, 4];
    frame.extend_from_slice(&lan.their_mac().bytes());
    frame.extend_from_slice(&[4, 3, 5, b'p', b'1', 6, 2, 0, 120, 10, 6]);
    frame.extend_from_slice(b"switch");
    frame.extend_from_slice(&[0, 0]);
    let group = Mac::new([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);

    let telling = tokio::spawn(async move {
        loop {
            client6.send_to(&solicit, servers).await.unwrap();
            client4.send_to(&request, &everyone).await.unwrap();
            lldp.send(&frame, index, group).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let by = format!("by dhcp on {}", lan.ours);
    let wanted = [
        format!("laptop6 {by}"),
        format!("laptop4 {by}"),
        format!("switch by lldp on {}", lan.ours),
    ];
    until(&mut discovery.hosts, SOON, "the three names", |s| {
        let names = names_of(s, lan.their_mac());
        wanted.iter().all(|name| names.contains(name))
    })
    .await;
    telling.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// A device on the other host: it answers searches sent to a group's port as `answers` says, from a
/// link-local address the test gave it, and serves a description document over HTTP, at any path,
/// on a port it returns.
async fn device(
    lan: &Lan,
    port: u16,
    document: &'static str,
    answers: fn(&str, &str) -> Option<String>,
) -> tokio::task::JoinHandle<()> {
    use http_body_util::Full;
    use hyper::body::{Bytes, Incoming};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;

    let local = format!("fe80::{:x}:2", lan.n);
    lan.peer(&[
        "addr",
        "add",
        &format!("{local}/64"),
        "dev",
        &lan.theirs,
        "nodad",
    ]);
    let theirs = lan.theirs.clone();
    let from = local.clone();
    let (searches, answerer, listener) = as_the_peer(lan, move || {
        let index = nix::net::if_::if_nametoindex(theirs.as_str()).unwrap();
        let searches = std::net::UdpSocket::bind(("::", port)).unwrap();
        searches
            .join_multicast_v6(&"ff02::c".parse().unwrap(), index)
            .unwrap();
        searches.set_nonblocking(true).unwrap();
        // Its answers leave from the address its document is served at.
        let at = std::net::SocketAddrV6::new(from.parse().unwrap(), 0, 0, index);
        let answerer = std::net::UdpSocket::bind(at).unwrap();
        answerer.set_nonblocking(true).unwrap();
        let listener = std::net::TcpListener::bind(("::", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        (searches, answerer, listener)
    });
    let searches = tokio::net::UdpSocket::from_std(searches).unwrap();
    let answerer = tokio::net::UdpSocket::from_std(answerer).unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let url = format!(
        "http://[{local}]:{}/doc",
        listener.local_addr().unwrap().port()
    );
    tokio::spawn(async move {
        let mut buffer = [0u8; 4096];
        loop {
            tokio::select! {
                Ok((length, from)) = searches.recv_from(&mut buffer) => {
                    let search = String::from_utf8_lossy(&buffer[..length]).into_owned();
                    if let Some(answer) = answers(&search, &url) {
                        let _ = answerer.send_to(answer.as_bytes(), from).await;
                    }
                }
                Ok((stream, _)) = listener.accept() => {
                    tokio::spawn(async move {
                        let service = service_fn(|_: hyper::Request<Incoming>| async {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Full::new(Bytes::from(document))))
                        });
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream), service)
                            .await;
                    });
                }
            }
        }
    })
}

#[tokio::test]
async fn it_asks_a_upnp_device_for_its_name() {
    let lan = Lan::new();
    let device = device(
        &lan,
        1900,
        "<root><device><friendlyName>Living Room TV</friendlyName></device></root>",
        |search, url| {
            search.starts_with("M-SEARCH ").then(|| {
                format!("HTTP/1.1 200 OK\r\nLOCATION: {url}\r\nST: upnp:rootdevice\r\n\r\n")
            })
        },
    )
    .await;
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(quick(&lan), stop.clone()).unwrap();
    let wanted = format!("living-room-tv by ssdp on {}", lan.ours);
    until(
        &mut discovery.hosts,
        SOON,
        "the name of the device's description",
        |s| names_of(s, lan.their_mac()).contains(&wanted),
    )
    .await;
    device.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// Whether the next test's device answered a search.
static ANSWERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

#[tokio::test]
async fn it_asks_a_upnp_device_for_its_document_again_before_its_name_expires() {
    let lan = Lan::new();
    // It answers only the first search, and always serves its document.
    let device = device(
        &lan,
        1900,
        "<root><device><friendlyName>Kitchen TV</friendlyName></device></root>",
        |search, url| {
            let first = search.starts_with("M-SEARCH ") && !ANSWERED.swap(true, Ordering::Relaxed);
            first.then(|| {
                format!("HTTP/1.1 200 OK\r\nLOCATION: {url}\r\nST: upnp:rootdevice\r\n\r\n")
            })
        },
    )
    .await;
    let stop = CancellationToken::new();
    let lifetime = Duration::from_secs(6);
    let settings = Settings {
        table: Config {
            names: Some(lifetime),
            ..Config::default()
        },
        // No further search while the test runs.
        rediscover: Duration::from_secs(3600),
        ..lan.settings()
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    let wanted = format!("kitchen-tv by ssdp on {}", lan.ours);
    until(
        &mut discovery.hosts,
        SOON,
        "the name of the device's description",
        |s| names_of(s, lan.their_mac()).contains(&wanted),
    )
    .await;
    assert!(ANSWERED.load(Ordering::Relaxed));
    let first = Instant::now();
    // Three lifetimes later it still has it, recently said again.
    tokio::time::sleep(lifetime * 3).await;
    let snapshot = discovery.hosts.now();
    let name = snapshot.hosts[&lan.their_mac()]
        .names
        .values()
        .find(|name| name.name.as_str() == "kitchen-tv")
        .expect("the name stays");
    assert!(name.said[0].last_seen > first + lifetime * 2, "{name:?}");
    device.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn it_asks_a_ws_discovery_device_for_its_name() {
    let lan = Lan::new();
    let device = device(
        &lan,
        3702,
        r#"<s:Envelope xmlns:s="s" xmlns:pub="p"><s:Body><pub:Computer>NAS7/Workgroup:HOME</pub:Computer></s:Body></s:Envelope>"#,
        |search, url| {
            let id = search.split("MessageID>").nth(1)?.split('<').next()?;
            Some(format!(
                r#"<s:Envelope xmlns:s="s" xmlns:a="a" xmlns:d="d"><s:Header><a:RelatesTo>{id}</a:RelatesTo></s:Header><s:Body><d:ProbeMatches><d:ProbeMatch><a:EndpointReference><a:Address>urn:uuid:11111111-2222-3333-4444-555555555555</a:Address></a:EndpointReference><d:XAddrs>{url}</d:XAddrs></d:ProbeMatch></d:ProbeMatches></s:Body></s:Envelope>"#
            ))
        },
    )
    .await;
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(quick(&lan), stop.clone()).unwrap();
    let wanted = format!("nas7 by wsd on {}", lan.ours);
    until(
        &mut discovery.hosts,
        SOON,
        "the name of the computer",
        |s| names_of(s, lan.their_mac()).contains(&wanted),
    )
    .await;
    device.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// The packets the interface has sent so far, as counted by the kernel.
fn sent_by(interface: &str) -> u64 {
    std::fs::read_to_string(format!("/sys/class/net/{interface}/statistics/tx_packets"))
        .unwrap()
        .trim()
        .parse()
        .unwrap()
}

/// The largest number of `counts`, each a time and a running total, that came in any one second.
fn busiest_second(counts: &[(Instant, u64)]) -> u64 {
    let mut busiest = 0;
    for (i, (at, before)) in counts.iter().enumerate() {
        let within = counts[i..]
            .iter()
            .take_while(|(later, _)| later.duration_since(*at) <= Duration::from_secs(1))
            .last();
        if let Some((_, after)) = within {
            busiest = busiest.max(after - before);
        }
    }
    busiest
}

/// What the discovery sends on a network with a full /24 to sweep and a host with three hundred
/// IPv6 addresses that each send traffic: never more than its limits in any second, both as the
/// kernel counts what leaves the interface and as the discovery counts it.
#[tokio::test]
async fn it_sends_within_its_budget_on_a_busy_network() {
    let lan = Lan::new();
    let net = lan.n % 250;
    ip(&[
        "addr",
        "add",
        &format!("10.78.{net}.1/24"),
        "dev",
        &lan.ours,
    ]);
    lan.peer(&[
        "addr",
        "add",
        &format!("10.78.{net}.2/24"),
        "dev",
        &lan.theirs,
    ]);
    for host in 0x100..0x100 + 300u16 {
        lan.peer(&[
            "addr",
            "add",
            &format!("{}/64", lan.address(host)),
            "dev",
            &lan.theirs,
            "nodad",
        ]);
    }
    let stop = CancellationToken::new();
    // A sweep is spread over a tenth of `rediscover`: with 30 s, the /24 is asked in 3 s, one
    // question every 12 ms, which is within what is counted here.
    let settings = Settings {
        ipv4: true,
        rediscover: Duration::from_secs(30),
        ..lan.settings()
    };
    let mut counts = vec![(Instant::now(), sent_by(&lan.ours))];
    let discovery = Discovery::start(settings, stop.clone()).unwrap();

    // The start: the network sweep, the all-hosts ping, and the name questions.
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(6) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        counts.push((Instant::now(), sent_by(&lan.ours)));
    }
    let at_start = busiest_second(&counts);
    // A hundred ARP questions, a hundred checks, ten name questions, the few multicasts that start
    // each protocol, and what the kernel itself answers.
    assert!(
        at_start <= 250,
        "{at_start} packets in a second at the start"
    );

    // Then each of the host's addresses sends: the discovery hears three hundred addresses at once,
    // and asks about them only as fast as its limits allow.
    let theirs = lan.namespace.clone();
    let ours = lan.address(1).to_string();
    let addresses: Vec<String> = (0x100..0x100 + 300u16)
        .map(|host| lan.address(host).to_string())
        .collect();
    let speaking = std::thread::spawn(move || {
        for address in addresses {
            let _ = Command::new("ip")
                .args([
                    "netns", "exec", &theirs, "ping", "-6", "-c1", "-W1", "-I", &address, &ours,
                ])
                .output();
        }
    });
    let busy = Instant::now();
    while busy.elapsed() < Duration::from_secs(10) {
        tokio::time::sleep(Duration::from_millis(50)).await;
        counts.push((Instant::now(), sent_by(&lan.ours)));
    }
    speaking.join().unwrap();

    let traffic = discovery.traffic.report();
    eprintln!(
        "the interface: at most {at_start} packets in a second at the start, {} after; the discovery's own counts: {traffic:#?}",
        busiest_second(&counts)
    );
    assert!(
        traffic.all.busiest_second <= 220,
        "{} packets in a second, by the discovery's count",
        traffic.all.busiest_second
    );
    let sent = counts.last().unwrap().1 - counts[0].1;
    assert!(
        traffic.all.sent <= sent,
        "the discovery counts {} packets sent, and the interface sent {sent}",
        traffic.all.sent
    );
    let arp = traffic
        .each
        .iter()
        .find(|(on, protocol, _)| {
            on.as_deref() == Some(lan.ours.as_str()) && *protocol == discovery::Protocol::Arp
        })
        .map(|(_, _, counts)| counts.sent);
    assert!(
        arp.is_some_and(|arp| (253..300).contains(&arp)),
        "the sweep asks each address once: {arp:?}"
    );

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// A socket keeps its groups while its interface is down: once the link is back, joining them again
/// is not a failure, so the interface counts as heard.
#[tokio::test]
async fn a_group_joined_before_the_link_dropped_is_joined_once_it_is_back() {
    let lan = Lan::new();
    let index = nix::net::if_::if_nametoindex(lan.ours.as_str()).unwrap();
    let socket = discovery::sys::LinkUdp::open("[::]:0".parse().unwrap(), false).unwrap();
    let group: IpAddr = "ff02::1:2".parse().unwrap();
    socket.join(group, index).unwrap();
    lan.peer(&["link", "set", &lan.theirs, "down"]);
    lan.peer(&["link", "set", &lan.theirs, "up"]);
    socket
        .join(group, index)
        .expect("a group still joined is joined");
}

/// The DNR options of a router advertisement, each as its lifetime, name and addresses.
fn dnr_options(packet: &[u8]) -> Vec<(u32, String, Vec<std::net::Ipv6Addr>)> {
    let mut found = Vec::new();
    let mut at = 16;
    while at + 8 <= packet.len() {
        let length = usize::from(packet[at + 1]) * 8;
        if length == 0 || at + length > packet.len() {
            break;
        }
        let option = &packet[at..at + length];
        if option[0] == 144 {
            let lifetime = u32::from_be_bytes(option[4..8].try_into().unwrap());
            let name_length = usize::from(u16::from_be_bytes([option[8], option[9]]));
            let mut name = Vec::new();
            let mut label = 10;
            while option[label] != 0 {
                let size = usize::from(option[label]);
                name.push(
                    String::from_utf8_lossy(&option[label + 1..label + 1 + size]).into_owned(),
                );
                label += 1 + size;
            }
            let after = 10 + name_length;
            let count = usize::from(u16::from_be_bytes([option[after], option[after + 1]])) / 16;
            let addresses = (0..count)
                .map(|i| {
                    let start = after + 2 + i * 16;
                    let octets: [u8; 16] = option[start..start + 16].try_into().unwrap();
                    std::net::Ipv6Addr::from(octets)
                })
                .collect();
            found.push((lifetime, name.join("."), addresses));
        }
        at += length;
    }
    found
}

#[tokio::test]
async fn it_tells_its_resolver_in_router_advertisements_answers_a_host_that_asks_and_withdraws_it_at_its_stop()
 {
    use discovery::sys::Icmp6Socket;
    use discovery::{Announcement, Instance, Place};

    let lan = Lan::new();
    // A ULA beside the global address: it is the one announced, as it doesn't change.
    let ula: std::net::Ipv6Addr = format!("fd00:{:x}::53", lan.n).parse().unwrap();
    ip(&[
        "addr",
        "add",
        &format!("{ula}/64"),
        "dev",
        &lan.ours,
        "nodad",
    ]);
    let (theirs, runtime) = (lan.theirs.clone(), tokio::runtime::Handle::current());
    let (host, index) = as_the_peer(&lan, move || {
        let _in = runtime.enter();
        let index = nix::net::if_::if_nametoindex(theirs.as_str()).unwrap();
        (Icmp6Socket::open().unwrap(), index)
    });
    let host_from: std::net::Ipv6Addr = format!("fe80::ff:fe00:{:02x}02", lan.n as u8)
        .parse()
        .unwrap();

    let announcement = Announcement {
        listener: "lan".to_string(),
        interfaces: Vec::new(),
        addresses: Vec::new(),
        at: vec![Place::Every],
        instances: vec![Instance {
            priority: 1,
            name: "dns.lan.example.com".to_string(),
            alpn: vec!["dot".to_string()],
            port: None,
            dohpath: None,
        }],
    };
    let (_announcements, announced) = tokio::sync::watch::channel(Arc::new(vec![announcement]));
    let stop = CancellationToken::new();
    let settings = Settings {
        announcements: Some(announced),
        ..lan.settings()
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();

    let advertisement = |within: Duration| {
        let host = &host;
        async move {
            timeout(within, async {
                loop {
                    let packet = host.receive().await.unwrap();
                    if packet.data.first() == Some(&134) && !dnr_options(&packet.data).is_empty() {
                        return packet;
                    }
                }
            })
            .await
        }
    };

    // The first comes at once: from no router, from this machine's link-local address.
    let first = advertisement(SOON)
        .await
        .expect("the resolver is advertised");
    assert_eq!(first.hop_limit, 255);
    assert!(first.from.is_unicast_link_local(), "{first:?}");
    assert_eq!(
        first.data[4..16],
        [0; 12],
        "no hop limit, flag, lifetime or time: {first:?}"
    );
    assert_eq!(
        dnr_options(&first.data),
        [(600, "dns.lan.example.com".to_string(), vec![ula])]
    );
    timeout(SOON, async {
        while discovery
            .advertising
            .borrow()
            .first()
            .is_none_or(|of| of.sent == 0)
        {
            discovery.advertising.changed().await.unwrap();
        }
    })
    .await
    .expect("the status says it was sent");
    let status = discovery.advertising.borrow().clone();
    assert_eq!(status.len(), 1, "{status:?}");
    assert_eq!(status[0].interface.as_deref(), Some(lan.ours.as_str()));
    assert_eq!(status[0].problem, None);

    // A new host solicits the routers: it gets an answer within seconds, not at the next of the
    // first three advertisements, 16 seconds later.
    let solicitation = [133, 0, 0, 0, 0, 0, 0, 0];
    let all_routers = "ff02::2".parse().unwrap();
    // Its link-local address may still be in duplicate address detection: resent until it can be
    // used.
    timeout(SOON, async {
        while host
            .send(&solicitation, all_routers, index, host_from)
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("the host asks the routers");
    let answer = advertisement(Duration::from_secs(5))
        .await
        .expect("a host that asks is answered");
    assert_eq!(dnr_options(&answer.data)[0].0, 600);
    timeout(SOON, async {
        while discovery.advertising.borrow()[0].solicited == 0 {
            discovery.advertising.changed().await.unwrap();
        }
    })
    .await
    .expect("the status counts the host that asked");

    // A router on the link says its hosts use DHCPv6 (M and O): later advertisements say so too,
    // since a host takes the flags of the last advertisement it heard. The kernel's own answers to
    // the host are sent at least 3 seconds apart, so each is solicited again.
    let IpAddr::V6(network) = lan.address(0) else {
        unreachable!()
    };
    let mut managed = router_advertisement(&lan, network, 3600, 3600);
    managed[5] = 0xc0;
    let all_nodes = "ff02::1".parse().unwrap();
    let flagged = timeout(Duration::from_secs(20), async {
        loop {
            host.send(&managed, all_nodes, index, host_from)
                .await
                .unwrap();
            host.send(&solicitation, all_routers, index, host_from)
                .await
                .unwrap();
            if let Ok(answer) = advertisement(Duration::from_secs(4)).await
                && answer.data[5] == 0xc0
            {
                return answer;
            }
        }
    })
    .await
    .expect("the flags of DHCPv6 of the link's router are said");
    assert_eq!(
        flagged.data[6..8],
        [0, 0],
        "still of no default router: {flagged:?}"
    );

    // When it stops, it withdraws what it announced.
    stop.cancel();
    let last = advertisement(SOON)
        .await
        .expect("the resolver is withdrawn");
    assert_eq!(
        dnr_options(&last.data),
        [(0, "dns.lan.example.com".to_string(), vec![ula])]
    );
    assert_eq!(last.data[5], 0xc0, "with the link's flags: {last:?}");
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// The guard's ongoing alarms, by kind and subject.
fn alarms(guarded: &discovery::guard::Guarded) -> Vec<(discovery::guard::Kind, String)> {
    guarded
        .alarms
        .iter()
        .filter(|alarm| alarm.active)
        .map(|alarm| (alarm.kind, alarm.subject.clone()))
        .collect()
}

#[tokio::test]
async fn it_asks_the_dhcp_servers_and_raises_the_alarms_of_a_rogue_router_server_and_spoofer() {
    use discovery::guard::{Allowed, Guarding, Kind};
    use discovery::sys::{Icmp6Socket, PacketSocket};

    let lan = Lan::new();
    let ours = format!("10.79.{}.1", lan.n % 250);
    let theirs = format!("10.79.{}.2", lan.n % 250);
    ip(&["addr", "add", &format!("{ours}/24"), "dev", &lan.ours]);
    lan.peer(&["addr", "add", &format!("{theirs}/24"), "dev", &lan.theirs]);
    let (name, runtime) = (lan.theirs.clone(), tokio::runtime::Handle::current());
    let (ipv4, router, index) = as_the_peer(&lan, move || {
        let _in = runtime.enter();
        let index = nix::net::if_::if_nametoindex(name.as_str()).unwrap();
        (
            PacketSocket::open(0x0800).unwrap(),
            Icmp6Socket::open().unwrap(),
            index,
        )
    });
    let server6 = peer_socket(&lan, 547, Some("ff02::1:2"));
    // Only another router and another server are allowed: the other host is neither.
    let someone_else = Allowed::Mac(Mac::new([0x02, 0, 0, 0, 0xee, 0xee]));
    let stop = CancellationToken::new();
    let settings = Settings {
        ipv4: true,
        guard: Guarding {
            routers: vec![someone_else],
            dhcp_servers: vec![someone_else],
            ..Guarding::on()
        },
        ..quick(&lan)
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();

    // The servers are queried: over IPv4 with a DISCOVER whose answer is to be broadcast, over IPv6
    // with an INFORMATION-REQUEST.
    let discover = timeout(SOON, async {
        loop {
            let frame = ipv4.receive().await.unwrap();
            let Ok(ip) = etherparse::Ipv4Slice::from_slice(&frame.data) else {
                continue;
            };
            let Ok(udp) = etherparse::UdpSlice::from_slice(ip.payload().payload) else {
                continue;
            };
            if udp.destination_port() == 67 && udp.payload().get(242) == Some(&1) {
                return (frame.from, udp.payload().to_vec());
            }
        }
    })
    .await
    .expect("the DHCP servers are asked over IPv4");
    assert_eq!(discover.0, lan.our_mac());
    assert_eq!(discover.1[10], 0x80, "the answer is to be broadcast");
    let mut buffer = [0u8; 1500];
    let (length, asker) = timeout(SOON, server6.recv_from(&mut buffer))
        .await
        .expect("the DHCP servers are asked over IPv6")
        .unwrap();
    assert_eq!(buffer[0], 11, "an INFORMATION-REQUEST");
    assert!(length > 4);

    // The other host answers both, as a server nobody allowed.
    let mut offer = discover.1.clone();
    offer[0] = 2;
    offer[16..20].copy_from_slice(&[10, 79, (lan.n % 250) as u8, 50]);
    // Its message type: OFFER.
    offer[242] = 2;
    let mut packet = Vec::new();
    let their_v4: std::net::Ipv4Addr = theirs.parse().unwrap();
    etherparse::PacketBuilder::ipv4(their_v4.octets(), [255; 4], 64)
        .udp(67, 68)
        .write(&mut packet, &offer)
        .unwrap();
    let mut reply = vec![7, buffer[1], buffer[2], buffer[3]];
    reply.extend_from_slice(&buffer[4..length]);
    // A gratuitous ARP from the other host, claiming this machine's address.
    let ours_v4: std::net::Ipv4Addr = ours.parse().unwrap();
    let mut arp = vec![0, 1, 8, 0, 6, 4, 0, 2];
    arp.extend_from_slice(&lan.their_mac().bytes());
    arp.extend_from_slice(&ours_v4.octets());
    arp.extend_from_slice(&[0xff; 6]);
    arp.extend_from_slice(&ours_v4.octets());
    let (name, runtime) = (lan.theirs.clone(), tokio::runtime::Handle::current());
    let arp_socket = as_the_peer(&lan, move || {
        let _in = runtime.enter();
        let _ = name;
        PacketSocket::open(0x0806).unwrap()
    });
    let IpAddr::V6(network) = lan.address(0) else {
        unreachable!()
    };
    let all_nodes: std::net::Ipv6Addr = "ff02::1".parse().unwrap();
    let from: std::net::Ipv6Addr = format!("fe80::ff:fe00:{:02x}02", lan.n as u8)
        .parse()
        .unwrap();
    // As the address is written: without the leading zeros of the group.
    let their_link_local = from.to_string();
    let advertisement = router_advertisement(&lan, network, 3600, 3600);
    let telling = tokio::spawn(async move {
        loop {
            let _ = ipv4.send(&packet, index, Mac::new([0xff; 6])).await;
            let _ = server6.send_to(&reply, asker).await;
            let _ = arp_socket.send(&arp, index, Mac::new([0xff; 6])).await;
            let _ = router.send(&advertisement, all_nodes, index, from).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    let wanted = [
        (
            Kind::RogueRouter,
            format!("{their_link_local} on {}", lan.ours),
        ),
        (Kind::RogueDhcp, format!("{theirs} on {}", lan.ours)),
        (
            Kind::RogueDhcp,
            format!("{their_link_local} on {}", lan.ours),
        ),
        (Kind::Spoofed, ours.clone()),
    ];
    let raised = timeout(SOON, async {
        loop {
            let now = alarms(&discovery.guarded.borrow_and_update());
            if wanted.iter().all(|alarm| now.contains(alarm)) {
                return;
            }
            discovery.guarded.changed().await.unwrap();
        }
    })
    .await;
    let guarded = Arc::clone(&discovery.guarded.borrow());
    assert!(raised.is_ok(), "the alarms: {:#?}", guarded.alarms);
    let offered = guarded
        .alarms
        .iter()
        .find(|alarm| alarm.kind == Kind::RogueDhcp && alarm.subject.starts_with(&theirs))
        .unwrap();
    assert!(
        offered
            .text
            .contains(&format!("offered 10.79.{}.50", lan.n % 250)),
        "{offered:?}"
    );
    assert!(guarded.routers.iter().all(|router| !router.allowed));
    telling.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

#[tokio::test]
async fn a_dhcp_server_of_a_vlan_this_machine_is_not_of_is_no_alarm() {
    use discovery::guard::{Allowed, Guarding, Kind};
    use discovery::sys::PacketSocket;

    let lan = Lan::new();
    let ours = format!("10.81.{}.1", lan.n % 250);
    let theirs = format!("10.81.{}.2", lan.n % 250);
    ip(&["addr", "add", &format!("{ours}/24"), "dev", &lan.ours]);
    lan.peer(&["addr", "add", &format!("{theirs}/24"), "dev", &lan.theirs]);
    // The other host is also on VLAN 100, like a router on a trunk port: its frames there reach
    // this machine tagged, and no interface here is on that VLAN.
    let tagged = format!("{}.100", lan.theirs);
    lan.peer(&[
        "link",
        "add",
        "link",
        &lan.theirs,
        "name",
        &tagged,
        "type",
        "vlan",
        "id",
        "100",
    ]);
    lan.peer(&["link", "set", &tagged, "up"]);
    let (names, runtime) = (
        (lan.theirs.clone(), tagged.clone()),
        tokio::runtime::Handle::current(),
    );
    let (socket, untagged_index, tagged_index) = as_the_peer(&lan, move || {
        let _in = runtime.enter();
        (
            PacketSocket::open(0x0800).unwrap(),
            nix::net::if_::if_nametoindex(names.0.as_str()).unwrap(),
            nix::net::if_::if_nametoindex(names.1.as_str()).unwrap(),
        )
    });
    // No server is learned: one is allowed, and the other host isn't it.
    let someone_else = Allowed::Mac(Mac::new([0x02, 0, 0, 0, 0xee, 0xee]));
    let stop = CancellationToken::new();
    let settings = Settings {
        ipv4: true,
        guard: Guarding {
            dhcp_servers: vec![someone_else],
            ..Guarding::on()
        },
        ..quick(&lan)
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();

    // A broadcast OFFER from the other host: its first 236 bytes, the magic cookie, its message
    // type and its server identifier.
    let their_v4: std::net::Ipv4Addr = theirs.parse().unwrap();
    let mut offer = vec![0u8; 236];
    offer[0] = 2;
    offer[1] = 1;
    offer[2] = 6;
    offer[16..20].copy_from_slice(&[10, 81, (lan.n % 250) as u8, 50]);
    offer[28..34].copy_from_slice(&[0x02, 0, 0, 0, 0x99, 0x99]);
    offer.extend_from_slice(&[99, 130, 83, 99, 53, 1, 2, 54, 4]);
    offer.extend_from_slice(&their_v4.octets());
    offer.push(255);
    let mut packet = Vec::new();
    etherparse::PacketBuilder::ipv4(their_v4.octets(), [255; 4], 64)
        .udp(67, 68)
        .write(&mut packet, &offer)
        .unwrap();
    let raised = |discovery: &Discovery| {
        alarms(&discovery.guarded.borrow())
            .iter()
            .any(|(kind, _)| *kind == Kind::RogueDhcp)
    };

    // On VLAN 100: heard by nobody here.
    for _ in 0..8 {
        socket
            .send(&packet, tagged_index, Mac::new([0xff; 6]))
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert!(
        !raised(&discovery),
        "a server of another VLAN: {:#?}",
        discovery.guarded.borrow().alarms
    );

    // The same on the link's own network: an alarm, which proves the previous one was heard and
    // ignored.
    let alarm = timeout(SOON, async {
        loop {
            socket
                .send(&packet, untagged_index, Mac::new([0xff; 6]))
                .await
                .unwrap();
            if raised(&discovery) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    })
    .await;
    assert!(alarm.is_ok(), "the server of the link is an alarm");
    let _ = &mut discovery;
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}
