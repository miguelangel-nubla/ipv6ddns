//! Solicitation: the stable IPv6 address of a host, the one made of its MAC, asked for by
//! name in each network of each link. A host that sends from its privacy addresses alone never
//! shows its stable one, and no router lists it: asked for it, it answers.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv6Addr};

use crate::links::Link;
use crate::mac::Mac;
use crate::model::Interface;

/// How often the addresses are asked for.
pub const EVERY: std::time::Duration = std::time::Duration::from_secs(60);

/// Each address to ask for: the MAC's stable address in each /64 that a link has an address
/// of, other than of the link alone, with the interface to ask on. The link's own addresses
/// are not asked for.
pub fn targets(links: &[Link], macs: &[Mac]) -> Vec<(Mac, Ipv6Addr, Interface)> {
    let mut targets = Vec::new();
    for link in links {
        let networks: BTreeSet<[u8; 8]> = link
            .addresses
            .iter()
            .filter_map(|(ip, _)| match ip {
                IpAddr::V6(v6) if !v6.is_unicast_link_local() && !v6.is_multicast() => {
                    let octets = v6.octets();
                    let mut network = [0u8; 8];
                    network.copy_from_slice(&octets[..8]);
                    Some(network)
                }
                _ => None,
            })
            .collect();
        for network in &networks {
            for mac in macs {
                let mut octets = [0u8; 16];
                octets[..8].copy_from_slice(network);
                octets[8..].copy_from_slice(&mac.eui64());
                let target = Ipv6Addr::from(octets);
                if link
                    .addresses
                    .iter()
                    .all(|(ip, _)| *ip != IpAddr::V6(target))
                {
                    targets.push((*mac, target, link.interface.clone()));
                }
            }
        }
    }
    targets
}

#[cfg(any(target_os = "linux", target_vendor = "apple"))]
pub(crate) mod running {
    use std::collections::HashSet;
    use std::sync::Arc;

    use tokio::sync::{mpsc, watch};
    use tokio::time::{MissedTickBehavior, interval};
    use tokio_util::sync::CancellationToken;

    use super::{EVERY, targets};
    use crate::links::Link;
    use crate::mac::Mac;
    use crate::model::Request;

    /// Asks for the addresses every minute, all of them, and when the links change, those
    /// alone that the change made: of a new link, a new /64, until `stop`. The questions go
    /// to `pacer`, which spaces them with those of the table.
    pub(crate) async fn run(
        macs: Vec<Mac>,
        mut links: watch::Receiver<Arc<Vec<Link>>>,
        pacer: mpsc::Sender<Request>,
        stop: CancellationToken,
    ) {
        let mut again = interval(EVERY);
        again.set_missed_tick_behavior(MissedTickBehavior::Delay);
        // The addresses asked for of the links as they were last.
        let mut asked: HashSet<(Mac, std::net::Ipv6Addr, crate::model::Interface)> = HashSet::new();
        loop {
            let all = tokio::select! {
                () = stop.cancelled() => return,
                _ = again.tick() => true,
                changed = links.changed() => if changed.is_err() { return } else { false },
            };
            let current = Arc::clone(&links.borrow_and_update());
            let now: HashSet<_> = targets(&current, &macs).into_iter().collect();
            for (_, ip, on) in now.iter().filter(|target| all || !asked.contains(*target)) {
                // To the group the address listens to, as for any address whose MAC is not
                // known: sent to the address itself, the kernel would have to find its MAC
                // first, and may lose the question meanwhile. One that has no room now is
                // asked for at the next minute.
                let _ = pacer.try_send(Request::Resolve {
                    ip: (*ip).into(),
                    on: on.clone(),
                });
            }
            asked = now;
        }
    }

    #[cfg(test)]
    mod tests {
        use std::time::Duration;

        use super::*;
        use crate::model::Interface;

        fn link(addresses: &[&str]) -> Arc<Vec<Link>> {
            Arc::new(vec![Link {
                index: 1,
                temporary: Vec::new(),
                interface: Interface::new("eth0"),
                mac: Mac::new([2, 0, 0, 0, 0, 1]),
                addresses: addresses.iter().map(|a| (a.parse().unwrap(), 64)).collect(),
            }])
        }

        fn drain(rx: &mut mpsc::Receiver<Request>) -> Vec<String> {
            let mut asked = Vec::new();
            while let Ok(Request::Resolve { ip, .. } | Request::Probe { ip, .. }) = rx.try_recv() {
                asked.push(ip.to_string());
            }
            asked.sort();
            asked
        }

        #[tokio::test(start_paused = true)]
        async fn a_change_of_the_links_asks_only_for_what_it_made_new() {
            let nas = Mac::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
            let (links_tx, links_rx) = watch::channel(link(&["2001:db8:1::1"]));
            let (tx, mut rx) = mpsc::channel(256);
            let stop = CancellationToken::new();
            let task = tokio::spawn(run(vec![nas], links_rx, tx, stop.clone()));
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(drain(&mut rx), ["2001:db8:1:0:211:22ff:fe33:4455"]);

            // A new address of the same /64, as a privacy address: nothing new to ask.
            links_tx.send_replace(link(&["2001:db8:1::1", "2001:db8:1::abcd"]));
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(drain(&mut rx).is_empty());

            // A new /64: its address alone.
            links_tx.send_replace(link(&["2001:db8:1::1", "2001:db8:2::1"]));
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert_eq!(drain(&mut rx), ["2001:db8:2:0:211:22ff:fe33:4455"]);

            // The minute asks for all.
            tokio::time::sleep(super::EVERY).await;
            assert_eq!(
                drain(&mut rx),
                [
                    "2001:db8:1:0:211:22ff:fe33:4455",
                    "2001:db8:2:0:211:22ff:fe33:4455"
                ]
            );
            stop.cancel();
            task.await.unwrap();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn link(name: &str, addresses: &[&str]) -> Link {
        Link {
            index: 1,
            temporary: Vec::new(),
            interface: Interface::new(name),
            mac: Mac::new([2, 0, 0, 0, 0, 1]),
            addresses: addresses.iter().map(|a| (a.parse().unwrap(), 64)).collect(),
        }
    }

    #[test]
    fn a_mac_is_asked_for_in_each_network_of_each_link() {
        let nas = Mac::new([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let links = [
            link(
                "eth0",
                &[
                    "fe80::1",
                    "2001:db8:1:2::1",
                    "2001:db8:1:2::99",
                    "fd00::1",
                    "192.168.1.2",
                ],
            ),
            link("eth1", &["fe80::2"]),
        ];
        let asked: Vec<String> = targets(&links, &[nas])
            .iter()
            .map(|(_, ip, on)| format!("{ip} on {on}"))
            .collect();
        assert_eq!(
            asked,
            [
                "2001:db8:1:2:211:22ff:fe33:4455 on eth0",
                "fd00::211:22ff:fe33:4455 on eth0"
            ],
            "once for each /64, of no link-local network, and on no link with no other"
        );
    }

    #[test]
    fn this_machines_own_address_is_not_asked_for() {
        let own = Mac::new([0x02, 0, 0, 0, 0, 0x01]);
        let links = [link("eth0", &["2001:db8::1", "2001:db8::ff:fe00:1"])];
        assert!(targets(&links, &[own]).is_empty());
    }
}
