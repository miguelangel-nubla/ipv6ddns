//! The discovery against a real macOS kernel: a pair of fake Ethernet interfaces, with this machine
//! at one end and, at the other, a host the test emulates frame by frame through the packet filter.
//! These tests need macOS and root: `tools/live-test-macos.sh` runs them.
#![cfg(all(target_vendor = "apple", feature = "live"))]
// Test helpers may unwrap too: clippy.toml allows it only inside test functions.
#![allow(clippy::unwrap_used)]

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::time::Duration;

use discovery::links::{Link, Links, Selection};
use discovery::sys::{PacketSocket, watch_links};
use discovery::wire::arp;
use discovery::{Config, Discovery, Hosts, Mac, Settings, Snapshot};
use tokio::time::{Instant, timeout, timeout_at};
use tokio_util::sync::CancellationToken;

const ARP: u16 = 0x0806;
const IPV6: u16 = 0x86dd;
const SOON: Duration = Duration::from_secs(15);

static NEXT: AtomicU32 = AtomicU32::new(0);

fn ifconfig(arguments: &[&str]) {
    let output = Command::new("/sbin/ifconfig")
        .args(arguments)
        .output()
        .expect("ifconfig runs");
    assert!(
        output.status.success(),
        "ifconfig {}: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Two interfaces joined like a cable: this machine has addresses on `ours` and none on `theirs`,
/// so the kernel answers nothing for the host at that end.
struct Wire {
    n: u32,
    ours: String,
    theirs: String,
}

impl Wire {
    fn new() -> Self {
        let n = NEXT.fetch_add(1, Ordering::Relaxed) + std::process::id() % 100;
        let wire = Self {
            n,
            ours: format!("feth{}", 4000 + n * 2),
            theirs: format!("feth{}", 4001 + n * 2),
        };
        ifconfig(&[&wire.ours, "create"]);
        ifconfig(&[&wire.theirs, "create"]);
        ifconfig(&[&wire.ours, "peer", &wire.theirs]);
        let v4 = wire.our_v4().to_string();
        ifconfig(&[&wire.ours, "inet", &v4, "netmask", "255.255.255.0"]);
        let v6 = wire.v6(1).to_string();
        ifconfig(&[&wire.ours, "inet6", &v6, "prefixlen", "64"]);
        ifconfig(&[&wire.theirs, "up"]);
        ifconfig(&[&wire.ours, "up"]);
        wire
    }

    fn our_v4(&self) -> Ipv4Addr {
        Ipv4Addr::new(10, 79, self.n as u8, 1)
    }

    fn their_v4(&self) -> Ipv4Addr {
        Ipv4Addr::new(10, 79, self.n as u8, 2)
    }

    /// An address in the wire's network.
    fn v6(&self, host: u16) -> Ipv6Addr {
        Ipv6Addr::new(0x2001, 0xdb8, 0x79, self.n as u16, 0, 0, 0, host)
    }

    fn their_link_local(&self) -> Ipv6Addr {
        "fe80::79:2".parse().unwrap()
    }

    fn settings(&self, table: Config) -> Settings {
        Settings {
            // ARP, for the IPv4 table.
            ipv4: table.ipv4.is_some(),
            table,
            interfaces: Selection {
                only: vec![self.ours.clone()],
                except: Vec::new(),
            },
            rediscover: Duration::from_secs(2),
            ..Settings::default()
        }
    }
}

impl Drop for Wire {
    fn drop(&mut self) {
        for interface in [&self.ours, &self.theirs] {
            let _ = Command::new("/sbin/ifconfig")
                .args([interface.as_str(), "destroy"])
                .output();
        }
    }
}

/// The interface with that name, as the system reports it.
async fn link(name: &str) -> Link {
    let mut links = Links::new(Selection {
        only: vec![name.to_string()],
        except: Vec::new(),
    });
    let (tell, mut changes) = tokio::sync::mpsc::channel(256);
    let watcher = tokio::spawn(watch_links(tell));
    let until = Instant::now() + SOON;
    // What the system said about the interface, in case it never becomes usable.
    let mut said = Vec::new();
    let found = loop {
        if let Some(link) = links.usable_links().into_iter().next() {
            break link;
        }
        let Ok(change) = timeout_at(until, changes.recv()).await else {
            let shown = Command::new("/sbin/ifconfig").arg(name).output().unwrap();
            panic!(
                "the system tells no usable interface {name}. It said: {said:?}. ifconfig shows: {}",
                String::from_utf8_lossy(&shown.stdout)
            );
        };
        let change = change.expect("the system tells its interfaces");
        if matches!(&change, discovery::links::Change::Link { name: told, .. } if told == name) {
            said.push(format!("{change:?}"));
        }
        links.apply(change);
    };
    watcher.abort();
    found
}

/// The checksum of an ICMPv6 message, over its source and destination addresses.
fn checksum(from: Ipv6Addr, to: Ipv6Addr, message: &[u8]) -> u16 {
    let mut bytes = Vec::with_capacity(40 + message.len() + 1);
    bytes.extend_from_slice(&from.octets());
    bytes.extend_from_slice(&to.octets());
    bytes.extend_from_slice(&(message.len() as u32).to_be_bytes());
    bytes.extend_from_slice(&[0, 0, 0, 58]);
    bytes.extend_from_slice(message);
    if bytes.len() % 2 == 1 {
        bytes.push(0);
    }
    let mut sum: u32 = bytes
        .chunks_exact(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], pair[1]])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// An IPv6 packet carrying an ICMPv6 message, as it follows an Ethernet header.
fn icmp6(from: Ipv6Addr, to: Ipv6Addr, hop_limit: u8, mut message: Vec<u8>) -> Vec<u8> {
    message[2..4].copy_from_slice(&[0, 0]);
    let sum = checksum(from, to, &message);
    message[2..4].copy_from_slice(&sum.to_be_bytes());
    let mut packet = vec![0x60, 0, 0, 0];
    packet.extend_from_slice(&(message.len() as u16).to_be_bytes());
    packet.extend_from_slice(&[58, hop_limit]);
    packet.extend_from_slice(&from.octets());
    packet.extend_from_slice(&to.octets());
    packet.extend_from_slice(&message);
    packet
}

/// The host at the other end of the wire: it answers ARP, pings and neighbor solicitations for its
/// addresses, like a real host, while it is `there`.
struct Peer {
    link: Link,
    there: Arc<AtomicBool>,
    /// How many ARP questions it received that were sent to it alone.
    asked_alone: Arc<AtomicUsize>,
    /// What it received over IPv6, and how many times: for diagnosing a failure.
    got: Arc<std::sync::Mutex<std::collections::BTreeMap<String, usize>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Peer {
    async fn start(wire: &Wire) -> Self {
        let link = link(&wire.theirs).await;
        let arp_socket = PacketSocket::open(ARP).unwrap();
        let v6_socket = PacketSocket::open(IPV6).unwrap();
        for socket in [&arp_socket, &v6_socket] {
            let failed = socket.follow(std::slice::from_ref(&link));
            assert!(
                failed.is_empty(),
                "the packet filter on {}: {failed:?}",
                wire.theirs
            );
        }
        let there = Arc::new(AtomicBool::new(true));
        let asked_alone = Arc::new(AtomicUsize::new(0));
        let got: Arc<std::sync::Mutex<std::collections::BTreeMap<String, usize>>> = Arc::default();
        let note = Arc::clone(&got);
        let (mac, index) = (link.mac, link.index);
        let (v4, global, local) = (wire.their_v4(), wire.v6(2), wire.their_link_local());
        let (is_there, alone) = (Arc::clone(&there), Arc::clone(&asked_alone));
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    frame = arp_socket.receive() => {
                        let Ok(frame) = frame else { return };
                        let Some(asked) = arp::Message::parse(&frame.data) else { continue };
                        if !asked.request || asked.target_ip != v4 || !is_there.load(Ordering::Relaxed) {
                            continue;
                        }
                        if frame.to_us {
                            alone.fetch_add(1, Ordering::Relaxed);
                        }
                        let answer = arp::Message {
                            request: false,
                            sender_mac: mac,
                            sender_ip: v4,
                            target_mac: asked.sender_mac,
                            target_ip: asked.sender_ip,
                        };
                        let _ = arp_socket.send(&answer.bytes(), index, frame.from).await;
                    }
                    frame = v6_socket.receive() => {
                        let Ok(frame) = frame else { return };
                        if !is_there.load(Ordering::Relaxed) {
                            continue;
                        }
                        let Some((header, message)) = frame.data.split_first_chunk::<40>() else { continue };
                        if header[6] != 58 || message.len() < 8 {
                            continue;
                        }
                        let from = Ipv6Addr::from(<[u8; 16]>::try_from(&header[8..24]).unwrap());
                        let kind = |ip: Ipv6Addr| if ip.is_unspecified() { "no address" } else if ip.is_unicast_link_local() { "a link-local address" } else { "a global address" };
                        let what = match message[0] {
                            128 => format!("a ping from {}", kind(from)),
                            135 if message.len() >= 24 => {
                                let target = Ipv6Addr::from(<[u8; 16]>::try_from(&message[8..24]).unwrap());
                                let whose = if target == global || target == local { "this host's" } else { "another's" };
                                format!("a solicitation for {whose} {} from {}", kind(target), kind(from))
                            }
                            other => format!("ICMPv6 of type {other}"),
                        };
                        *note.lock().unwrap().entry(what).or_default() += 1;
                        let answer = match message[0] {
                            // A ping: answered from the address of the same kind as the one asking.
                            128 => {
                                let own = if from.is_unicast_link_local() { local } else { global };
                                let mut reply = message.to_vec();
                                reply[0] = 129;
                                icmp6(own, from, 64, reply)
                            }
                            // A solicitation for one of this host's addresses: it answers with its
                            // MAC.
                            135 if message.len() >= 24 => {
                                let target = Ipv6Addr::from(<[u8; 16]>::try_from(&message[8..24]).unwrap());
                                if (target != global && target != local) || from.is_unspecified() {
                                    continue;
                                }
                                let mut advertisement = vec![136, 0, 0, 0, 0x60, 0, 0, 0];
                                advertisement.extend_from_slice(&target.octets());
                                advertisement.extend_from_slice(&[2, 1]);
                                advertisement.extend_from_slice(&mac.bytes());
                                icmp6(target, from, 255, advertisement)
                            }
                            _ => continue,
                        };
                        let _ = v6_socket.send(&answer, index, frame.from).await;
                    }
                }
            }
        });
        Self {
            link,
            there,
            asked_alone,
            got,
            task,
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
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

/// How the host with that MAC was seen with the address: nothing if it wasn't.
fn origins(snapshot: &Snapshot, mac: Mac, address: IpAddr) -> Vec<String> {
    snapshot
        .hosts
        .get(&mac)
        .and_then(|host| host.addresses.get(&address))
        .map(|address| {
            address
                .records
                .iter()
                .map(|record| record.origin.to_string())
                .collect()
        })
        .unwrap_or_default()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_packet_filter_gives_each_frame_once() {
    let wire = Wire::new();
    let (ours, theirs) = (link(&wire.ours).await, link(&wire.theirs).await);
    let (here, there) = (
        PacketSocket::open(ARP).unwrap(),
        PacketSocket::open(ARP).unwrap(),
    );
    assert!(here.follow(std::slice::from_ref(&ours)).is_empty());
    assert!(there.follow(std::slice::from_ref(&theirs)).is_empty());

    // Two hundred distinct frames, one way and then the other.
    for (from, to, sender, index) in [
        (&there, &here, &theirs, theirs.index),
        (&here, &there, &ours, ours.index),
    ] {
        const FRAMES: u8 = 200;
        for n in 1..=FRAMES {
            let question = arp::request(sender.mac, wire.their_v4(), Ipv4Addr::new(10, 79, 200, n));
            from.send(&question, index, arp::BROADCAST).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        let mut heard: Vec<Ipv4Addr> = Vec::new();
        let end = Instant::now() + Duration::from_secs(2);
        while let Ok(Ok(frame)) = timeout_at(end, to.receive()).await {
            // The system looks for hosts of its own: only the test's frames are counted.
            if let Some(message) = arp::Message::parse(&frame.data)
                && frame.from == sender.mac
                && message.target_ip.octets()[2] == 200
            {
                assert!(!frame.to_us, "sent to every host");
                heard.push(message.target_ip);
            }
        }
        let different: HashSet<_> = heard.iter().collect();
        assert_eq!(
            (heard.len(), different.len()),
            (usize::from(FRAMES), usize::from(FRAMES)),
            "each frame sent is heard, and once"
        );
        // A socket doesn't receive what it sends: what it hears meanwhile is from the other end,
        // such as what the system says about its own addresses.
        let end = Instant::now() + Duration::from_millis(300);
        while let Ok(Ok(frame)) = timeout_at(end, from.receive()).await {
            assert_ne!(
                frame.from, sender.mac,
                "the sender hears none of its own frames"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn it_finds_a_host_over_both_families_and_keeps_it_while_it_answers() {
    // The discovery's log, shown when a test fails.
    let _ = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::DEBUG)
        .with_test_writer()
        .try_init();
    let wire = Wire::new();
    let peer = Peer::start(&wire).await;
    let mac = peer.link.mac;
    let lifetime = Duration::from_secs(6);
    let table = Config {
        ipv6: Some(lifetime),
        ipv4: Some(lifetime),
        names: None,
    };
    let stop = CancellationToken::new();
    // Asked for again only by the probes before expiry, to that host alone.
    let settings = Settings {
        rediscover: Duration::from_secs(3600),
        ..wire.settings(table)
    };
    let mut discovery = Discovery::start(settings, stop.clone()).unwrap();
    let (v4, global, local) = (
        IpAddr::V4(wire.their_v4()),
        IpAddr::V6(wire.v6(2)),
        IpAddr::V6(wire.their_link_local()),
    );

    // Each way each address was seen, at any time: a record lasts a lifetime, and neighbor
    // discovery asks the host once, so not all are present at the same moment.
    let wanted = [
        (v4, "arp:answered"),
        (global, "ping:answered"),
        (global, "ndp:answered"),
        (local, "ping:answered"),
        (local, "ndp:answered"),
    ];
    let mut found: HashSet<usize> = HashSet::new();
    let end = Instant::now() + SOON;
    let snapshot = loop {
        let snapshot = discovery.hosts.now();
        for (n, (address, how)) in wanted.iter().enumerate() {
            if origins(&snapshot, mac, *address)
                .iter()
                .any(|o| o.starts_with(how))
            {
                found.insert(n);
            }
        }
        if found.len() == wanted.len() {
            break snapshot;
        }
        if timeout_at(end, discovery.hosts.next()).await.is_err() {
            let missing: Vec<_> = wanted
                .iter()
                .enumerate()
                .filter(|(n, _)| !found.contains(n))
                .map(|(_, wanted)| wanted)
                .collect();
            panic!(
                "the host was not seen in every way within {SOON:?}: not by {missing:?}. The host got: {:?}",
                peer.got.lock().unwrap()
            );
        }
    };
    let our_mac = link(&wire.ours).await.mac;
    assert!(
        snapshot
            .hosts
            .keys()
            .all(|found| [mac, our_mac].contains(found)),
        "nothing of another interface: {snapshot:#?}"
    );
    let own = &snapshot.hosts[&our_mac].addresses;
    assert!(
        own[&IpAddr::V4(wire.our_v4())].own && own[&IpAddr::V6(wire.v6(1))].own,
        "this machine's addresses are its own: {own:#?}"
    );

    // Two lifetimes later it is still there: it answered when it alone was asked.
    tokio::time::sleep(lifetime * 2).await;
    let snapshot = discovery.hosts.now();
    assert!(
        !origins(&snapshot, mac, v4).is_empty() && !origins(&snapshot, mac, global).is_empty(),
        "a host that answers stays: {snapshot:#?}"
    );
    assert!(
        peer.asked_alone.load(Ordering::Relaxed) > 0,
        "before an address expires, its host alone is asked for it"
    );

    peer.there.store(false, Ordering::Relaxed);
    until(
        &mut discovery.hosts,
        lifetime + Duration::from_secs(4),
        "the host gone, a lifetime after it last answered",
        |s| !s.hosts.contains_key(&mac),
    )
    .await;

    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}

/// The names of the host with that MAC, each with what said it.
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

#[tokio::test(flavor = "multi_thread")]
async fn it_hears_the_names_a_host_tells_its_dhcp_server_and_the_link() {
    use etherparse::PacketBuilder;

    let wire = Wire::new();
    let peer = Peer::start(&wire).await;
    let (mac, index) = (peer.link.mac, peer.link.index);
    let hour = Duration::from_secs(3600);
    let table = Config {
        ipv6: Some(hour),
        ipv4: Some(hour),
        names: Some(hour),
    };
    let stop = CancellationToken::new();
    let mut discovery = Discovery::start(wire.settings(table), stop.clone()).unwrap();
    let local = IpAddr::V6(wire.their_link_local());
    until(
        &mut discovery.hosts,
        SOON,
        "the host's link-local address",
        |s| !origins(s, mac, local).is_empty(),
    )
    .await;

    // Over IPv4: a broadcast request, with its name.
    let mut request = vec![0u8; 236];
    request[..3].copy_from_slice(&[1, 1, 6]);
    request[28..34].copy_from_slice(&mac.bytes());
    request.extend_from_slice(&[0x63, 0x82, 0x53, 0x63, 53, 1, 3, 12, 7]);
    request.extend_from_slice(b"laptop4");
    request.push(255);
    let mut over_v4 = Vec::new();
    PacketBuilder::ipv4([0, 0, 0, 0], [255, 255, 255, 255], 64)
        .udp(68, 67)
        .write(&mut over_v4, &request)
        .unwrap();

    // Over IPv6: a solicitation to the servers' multicast group, with its name.
    let mut solicit = vec![1, 0xaa, 0xbb, 0xcc, 0, 39, 0, 9, 0, 7];
    solicit.extend_from_slice(b"laptop6");
    let servers: Ipv6Addr = "ff02::1:2".parse().unwrap();
    let mut over_v6 = Vec::new();
    PacketBuilder::ipv6(wire.their_link_local().octets(), servers.octets(), 1)
        .udp(546, 547)
        .write(&mut over_v6, &solicit)
        .unwrap();

    // Over LLDP: a frame to the nearest-bridge group.
    let mut announcement = vec![2, 7, 4];
    announcement.extend_from_slice(&mac.bytes());
    announcement.extend_from_slice(&[4, 3, 5, b'p', b'1', 6, 2, 0, 120, 10, 6]);
    announcement.extend_from_slice(b"switch");
    announcement.extend_from_slice(&[0, 0]);

    let sockets = [0x0800u16, IPV6, 0x88cc].map(|protocol| {
        let socket = PacketSocket::open(protocol).unwrap();
        assert!(socket.follow(std::slice::from_ref(&peer.link)).is_empty());
        socket
    });
    let telling = tokio::spawn(async move {
        let everyone = arp::BROADCAST;
        let dhcp_servers = Mac::new([0x33, 0x33, 0x00, 0x01, 0x00, 0x02]);
        let nearest_bridge = Mac::new([0x01, 0x80, 0xc2, 0x00, 0x00, 0x0e]);
        loop {
            sockets[0].send(&over_v4, index, everyone).await.unwrap();
            sockets[1]
                .send(&over_v6, index, dhcp_servers)
                .await
                .unwrap();
            sockets[2]
                .send(&announcement, index, nearest_bridge)
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });

    let by = format!("by dhcp on {}", wire.ours);
    let wanted = [
        format!("laptop4 {by}"),
        format!("laptop6 {by}"),
        format!("switch by lldp on {}", wire.ours),
    ];
    let end = Instant::now() + SOON;
    loop {
        let names = names_of(&discovery.hosts.now(), mac);
        if wanted.iter().all(|name| names.contains(name)) {
            break;
        }
        if timeout_at(end, discovery.hosts.next()).await.is_err() {
            panic!(
                "the names were not all heard within {SOON:?}: wanted {wanted:?}, heard {names:?}"
            );
        }
    }
    telling.abort();
    stop.cancel();
    timeout(SOON, discovery.stopped()).await.expect("it stops");
}
