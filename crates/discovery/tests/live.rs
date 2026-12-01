//! The discovery against a real kernel: a network namespace with one host in it, at the other
//! end of a veth pair. They need Linux, root and iproute2: `tools/live-test.sh` runs them.
#![cfg(all(target_os = "linux", feature = "live"))]
// Helpers of tests, outside a test function, where clippy.toml already allows it.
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

/// A link of this machine with one host at its other end, in a namespace of its own.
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

    /// An address of the link's network.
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

/// Waits until the hosts are as `wanted` says, and returns them: it fails after `within`.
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
    // Asked again soon: the other host's link-local address may still be checked for a
    // duplicate at the first ping, and a host answers from no address it is not sure of.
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

    // Its link-local address too: the ping from this machine's own finds it.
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

    // One that is checked for a duplicate first: its own once the check is over, not before.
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

    // The interface down: this machine has no address on it.
    ip(&["link", "set", &lan.ours, "down"]);
    until(
        &mut discovery.hosts,
        Duration::from_secs(2),
        "the interface down",
        |s| !s.hosts.contains_key(&lan.our_mac()),
    )
    .await;
    // Up again, the kernel gives it a link-local address anew: the others it dropped with the link.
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

#[tokio::test]
async fn a_host_stays_while_it_answers_and_expires_once_it_is_gone() {
    let lan = Lan::new();
    let stop = CancellationToken::new();
    let lifetime = Duration::from_secs(6);
    // Asked for again only by the probes before the expiry.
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

    // Two lifetimes later it is there still: it answered when it was asked.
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

    // A neighbor the kernel is told of, which answers nothing.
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
    // Asked for again only by the probes before the expiry.
    let settings = Settings {
        table: Config {
            ipv6: None,
            ipv4: Some(lifetime),
            names: None,
        },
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

    // Two lifetimes later it is there still: it answered when it alone was asked.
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
