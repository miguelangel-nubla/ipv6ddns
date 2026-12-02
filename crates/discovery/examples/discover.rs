//! Runs the discovery for a few seconds, without IPv4 and then with it, and prints how many
//! addresses it found each time and how: a check by hand on a system the live tests don't run
//! on. On macOS it first tries each step of ARP through the packet filter, and counts what
//! comes back. It prints no address and no name.
//!
//!   cargo run -p discovery --example discover -- en0 [seconds]

use std::collections::BTreeMap;
use std::time::Duration;

use discovery::links::Selection;
use discovery::{Config, Discovery, Settings};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() {
    let mut arguments = std::env::args().skip(1);
    let Some(interface) = arguments.next() else {
        eprintln!("which interface? As: discover en0");
        return;
    };
    let seconds = arguments.next().and_then(|s| s.parse().ok()).unwrap_or(12);
    #[cfg(target_vendor = "apple")]
    packet_filter(&interface).await;
    for ipv4 in [false, true] {
        println!(
            "the discovery for {seconds} seconds, {} IPv4:",
            if ipv4 { "with" } else { "without" }
        );
        discover(&interface, seconds, ipv4).await;
    }
}

async fn discover(interface: &str, seconds: u64, ipv4: bool) {
    let hour = Duration::from_secs(3600);
    let settings = Settings {
        table: Config {
            ipv6: Some(hour),
            ipv4: Some(hour),
            names: Some(hour),
        },
        ipv4,
        interfaces: Selection {
            only: vec![interface.to_string()],
            except: Vec::new(),
        },
        ..Settings::default()
    };
    let stop = CancellationToken::new();
    let discovery = match Discovery::start(settings, stop.clone()) {
        Ok(discovery) => discovery,
        Err(error) => {
            eprintln!("{error}");
            return;
        }
    };
    tokio::time::sleep(Duration::from_secs(seconds)).await;
    let snapshot = discovery.hosts.now();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let (mut v4, mut v6, mut both, mut named, mut with_v6) = (0, 0, 0, 0, 0);
    for host in snapshot.hosts.values() {
        let has_v4 = host.addresses.keys().any(|ip| ip.is_ipv4());
        let has_v6 = host.addresses.keys().any(|ip| ip.is_ipv6());
        both += usize::from(has_v4 && has_v6);
        with_v6 += usize::from(has_v6);
        named += usize::from(!host.names.is_empty());
        for address in host.addresses.values() {
            if address.ip.is_ipv4() {
                v4 += 1;
            } else {
                v6 += 1;
            }
            let family = if address.ip.is_ipv4() { "IPv4" } else { "IPv6" };
            for record in &address.records {
                // How it was seen, without the interface.
                let origin = record.origin.to_string();
                let how = origin.split(" on ").next().unwrap_or_default();
                *seen.entry(format!("{family} {how}")).or_default() += 1;
            }
        }
    }
    println!(
        "  {} hosts, {with_v6} of them with IPv6: {v4} IPv4 addresses, {v6} IPv6 addresses, {both} hosts with both, {named} with a name",
        snapshot.hosts.len()
    );
    for (how, count) in seen {
        println!("  {count:4}  {how}");
    }
    stop.cancel();
    discovery.stopped().await;
}

/// Tries each step of ARP through the packet filter, and says how each went, and what the
/// frames that came back were.
#[cfg(target_vendor = "apple")]
async fn packet_filter(interface: &str) {
    use std::collections::HashMap;

    use discovery::links::Links;
    use discovery::sys::{PacketSocket, watch_links};
    use discovery::wire::arp;

    let socket = match PacketSocket::open(0x0806) {
        Ok(socket) => socket,
        Err(error) => return println!("packet filter: it can't be opened: {error}"),
    };
    println!("packet filter: opened");
    // The interface, as the system tells it within a second.
    let mut links = Links::new(Selection {
        only: vec![interface.to_string()],
        except: Vec::new(),
    });
    let (tell, mut changes) = tokio::sync::mpsc::channel(256);
    let watcher = tokio::spawn(watch_links(tell));
    let until = tokio::time::Instant::now() + Duration::from_secs(1);
    while let Ok(Some(change)) = tokio::time::timeout_at(until, changes.recv()).await {
        links.apply(change);
    }
    watcher.abort();
    let usable = links.usable_links();
    let Some(link) = usable.first() else {
        return println!("packet filter: the system tells no usable interface {interface}");
    };
    let networks: Vec<_> = discovery::arp::networks(link).collect();
    println!(
        "packet filter: {interface} has {} IPv4 networks",
        networks.len()
    );
    for (on, error) in socket.follow(&usable) {
        println!("packet filter: it can't be attached to {on}: {error}");
    }

    // What the link says by itself, before anything is asked.
    let mut quiet = 0;
    let until = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(Ok(_)) = tokio::time::timeout_at(until, socket.receive()).await {
        quiet += 1;
    }
    println!("packet filter: {quiet} frames in 3 seconds with nothing asked");

    // The frames are read while the questions are sent, as the discovery does.
    let (mut sent, mut refused) = (0, None);
    let mut targets = networks
        .iter()
        .flat_map(|(own, len)| {
            discovery::arp::sweep(*own, *len)
                .take(300)
                .map(|t| (*own, t))
        })
        .collect::<Vec<_>>()
        .into_iter();
    let mut pace = tokio::time::interval(Duration::from_millis(2));
    let mut end = None;
    // Each frame, by who sent it and what it is, with how many times it came.
    let mut frames: HashMap<(discovery::Mac, Vec<u8>), usize> = HashMap::new();
    let mut kinds: BTreeMap<&str, usize> = BTreeMap::new();
    let mut total = 0;
    loop {
        tokio::select! {
            _ = pace.tick(), if end.is_none() => match targets.next() {
                Some((own, target)) => {
                    let packet = arp::request(link.mac, own, target);
                    match socket.send(&packet, link.index, arp::BROADCAST).await {
                        Ok(()) => sent += 1,
                        Err(error) => refused = Some(error.to_string()),
                    }
                }
                None => end = Some(tokio::time::Instant::now() + Duration::from_secs(3)),
            },
            frame = socket.receive() => {
                let Ok(frame) = frame else { break };
                total += 1;
                let kind = match arp::Message::parse(&frame.data) {
                    None => "not ARP",
                    Some(m) if m.sender_ip == m.target_ip => "said to everyone, of its own address",
                    Some(m) if m.request && networks.iter().any(|(own, _)| *own == m.target_ip) => "questions for this machine",
                    Some(m) if m.request => "questions for another host",
                    Some(_) if frame.to_us => "answers to this machine",
                    Some(_) => "answers to another, or to everyone",
                };
                *kinds.entry(kind).or_default() += 1;
                *frames.entry((frame.from, frame.data[..frame.data.len().min(28)].to_vec())).or_default() += 1;
            }
            () = async { match end { Some(at) => tokio::time::sleep_until(at).await, None => std::future::pending().await } } => break,
        }
    }
    println!("packet filter: {sent} questions sent, the last error: {refused:?}");
    let senders: std::collections::HashSet<_> = frames.keys().map(|(from, _)| *from).collect();
    let mut by_sender: HashMap<discovery::Mac, usize> = HashMap::new();
    for ((from, _), count) in &frames {
        *by_sender.entry(*from).or_default() += count;
    }
    let mut counts: Vec<usize> = by_sender.values().copied().collect();
    counts.sort_unstable_by(|a, b| b.cmp(a));
    println!(
        "packet filter: {total} frames while asking and 3 seconds after: {} different ones, from {} senders",
        frames.len(),
        senders.len()
    );
    println!(
        "packet filter: the most that came of one same frame: {}; the frames of the five busiest senders: {:?}",
        frames.values().max().copied().unwrap_or(0),
        &counts[..counts.len().min(5)]
    );
    for (kind, count) in kinds {
        println!("  {count:5}  {kind}");
    }
}
