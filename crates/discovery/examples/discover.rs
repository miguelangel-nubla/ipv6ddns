//! Runs the discovery for a few seconds, with IPv4, and prints how many addresses it found
//! and how: a check by hand on a system the live tests don't run on.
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
    let hour = Duration::from_secs(3600);
    let settings = Settings {
        table: Config {
            ipv6: Some(hour),
            ipv4: Some(hour),
            names: Some(hour),
        },
        interfaces: Selection {
            only: vec![interface],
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
    let (mut v4, mut v6, mut both, mut named) = (0, 0, 0, 0);
    for host in snapshot.hosts.values() {
        let has_v4 = host.addresses.keys().any(|ip| ip.is_ipv4());
        let has_v6 = host.addresses.keys().any(|ip| ip.is_ipv6());
        both += usize::from(has_v4 && has_v6);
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
        "{} hosts: {v4} IPv4 addresses, {v6} IPv6 addresses, {both} hosts with both, {named} with a name",
        snapshot.hosts.len()
    );
    for (how, count) in seen {
        println!("  {count:4}  {how}");
    }
    stop.cancel();
    discovery.stopped().await;
}

/// Tries each step of ARP through the packet filter, and says how each went.
#[cfg(target_vendor = "apple")]
async fn packet_filter(interface: &str) {
    use discovery::links::{Links, Selection};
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
    let (mut sent, mut refused) = (0, None);
    for (own, prefix_len) in &networks {
        for target in discovery::arp::sweep(*own, *prefix_len).take(300) {
            let packet = arp::request(link.mac, *own, target);
            match socket.send(&packet, link.index, arp::BROADCAST).await {
                Ok(()) => sent += 1,
                Err(error) => refused = Some(error.to_string()),
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    }
    println!("packet filter: {sent} questions sent, the last error: {refused:?}");
    let (mut frames, mut read, mut answers) = (0, 0, 0);
    let until = tokio::time::Instant::now() + Duration::from_secs(3);
    while let Ok(frame) = tokio::time::timeout_at(until, socket.receive()).await {
        let Ok(frame) = frame else { break };
        frames += 1;
        read += usize::from(arp::Message::parse(&frame.data).is_some());
        answers += usize::from(discovery::arp::interpret(&frame.data, frame.from, link).is_some());
    }
    println!(
        "packet filter: {frames} frames heard in 3 seconds, {read} of them ARP, {answers} that show a host"
    );
}
