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
