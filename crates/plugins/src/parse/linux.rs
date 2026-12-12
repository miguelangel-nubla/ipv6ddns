//! A Linux router, as OpenWrt or NixOS: its neighbors by `ip neigh`, the leases of dnsmasq,
//! odhcpd and Kea, and its own addresses by `ip -o link` and `ip -o addr`.

use std::collections::BTreeMap;

use super::leases;
use crate::own::Listed;
use crate::{Neighbor, Report, address, mac};

const LEASES: &str = "--- ipv6ddns leases ---";
const HOSTS: &str = "--- ipv6ddns hosts ---";
const KEA: &str = "--- ipv6ddns kea ---";
const LINKS: &str = "--- ipv6ddns links ---";
const ADDRESSES: &str = "--- ipv6ddns addresses ---";

/// What is run on the router, a line a command: also the forced command of the login that the
/// NixOS module `nixosModules.router` makes. A file that is not there is no error: the last
/// command ends well whatever the others did. dnsmasq's leases are where OpenWrt, Debian and
/// NixOS keep them. Kea's are its memfile, as NixOS names it and as Debian does, read as Kea
/// itself loads them after its lease file cleanup, the oldest first (see `freebsd`). The parts
/// stay in this order: a reader of before Kea took the part of Kea's as odhcpd's hosts, where
/// no line of it is one, and a reader of before the own addresses takes theirs as Kea's leases,
/// where none is one either.
pub const COMMAND: &str = include_str!("linux.sh");

/// Reads what [`COMMAND`] printed.
pub fn read(output: &str) -> Report {
    let (neighbors, rest) = output.split_once(LEASES).unwrap_or((output, ""));
    let (dnsmasq, rest) = rest.split_once(HOSTS).unwrap_or((rest, ""));
    let (hosts, rest) = rest.split_once(KEA).unwrap_or((rest, ""));
    let (kea, _) = rest.split_once(LINKS).unwrap_or((rest, ""));
    let mut leases = leases::dnsmasq(dnsmasq);
    leases.extend(leases::odhcpd(hosts));
    leases.extend(leases::kea(kea));
    Report {
        neighbors: self::neighbors(neighbors),
        leases,
        ..Report::default()
    }
}

/// The router's own addresses, of what [`COMMAND`] printed: none of a router whose command is
/// of before them, as the forced command of an older NixOS module.
pub fn own(output: &str) -> Option<Vec<Listed>> {
    let (_, rest) = output.split_once(LINKS)?;
    let (links, addresses) = rest.split_once(ADDRESSES)?;
    Some(own_addresses(links, addresses))
}

/// The addresses of `ip -o addr`, at the MACs of `ip -o link`: `2: lan0    inet6 ADDRESS/64
/// scope global ...`, and `2: lan0: <...> ...\    link/ether MAC brd ...`. An interface that
/// is no Ethernet, as WireGuard's `link/none` and PPP's `link/ppp`, has no MAC. Left out: the
/// loopback's, the link-local ones, which each link has the same of, and those the kernel
/// doesn't use yet or gave up, `tentative` and `dadfailed`.
pub fn own_addresses(links: &str, addresses: &str) -> Vec<Listed> {
    let name = |field: &str| {
        field
            .trim_end_matches(':')
            .split('@')
            .next()
            .map(str::to_string)
    };
    let mut macs: BTreeMap<String, Option<discovery::Mac>> = BTreeMap::new();
    let mut loopbacks = Vec::new();
    for line in links.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(interface) = fields.get(1).and_then(|field| name(field)) else {
            continue;
        };
        let Some(at) = fields.iter().position(|field| field.starts_with("link/")) else {
            continue;
        };
        match fields[at] {
            "link/loopback" => loopbacks.push(interface),
            "link/ether" => {
                let mac = fields
                    .get(at + 1)
                    .and_then(|text| mac(text))
                    .filter(|m| !m.is_zero());
                macs.insert(interface, mac);
            }
            _ => {
                macs.insert(interface, None);
            }
        }
    }
    let mut found = Vec::new();
    for line in addresses.lines() {
        // What follows the backslash is the lifetimes, of another line without -o.
        let line = line.split('\\').next().unwrap_or_default();
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (Some(interface), Some(family), Some(text)) = (
            fields.get(1).and_then(|field| name(field)),
            fields.get(2),
            fields.get(3),
        ) else {
            continue;
        };
        if !["inet", "inet6"].contains(family)
            || loopbacks.contains(&interface)
            || fields[4..]
                .iter()
                .any(|flag| ["tentative", "dadfailed"].contains(flag))
        {
            continue;
        }
        let (text, length) = match text.split_once('/') {
            Some((text, length)) => (text, length.parse::<u8>().ok()),
            None => (*text, None),
        };
        let Some(ip) = address(text) else {
            continue;
        };
        if link_local(ip) {
            continue;
        }
        found.push(Listed {
            mac: macs.get(&interface).copied().flatten(),
            interface,
            ip,
            prefix_len: length,
            advertised: None,
        });
    }
    found
}

/// Whether the address is of its link alone, which every link has its own of.
pub fn link_local(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => ip.is_link_local(),
        std::net::IpAddr::V6(ip) => ip.is_unicast_link_local(),
    }
}

/// The neighbors the kernel confirmed lately, of `ip neigh`: `address dev eth0 lladdr MAC
/// STATE`. A router keeps for long the entry of a host that left, as STALE: told at every
/// reading, it would never expire here.
pub fn neighbors(text: &str) -> Vec<Neighbor> {
    let mut found: Vec<Neighbor> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = fields.iter().position(|field| *field == "lladdr") else {
            continue;
        };
        let (Some(ip), Some(mac)) = (
            fields.first().and_then(|ip| address(ip)),
            fields.get(at + 1).and_then(|hardware| mac(hardware)),
        ) else {
            continue;
        };
        // The state is not always the last word: `proto` may follow it.
        let confirmed = fields[at + 2..]
            .iter()
            .any(|field| ["REACHABLE", "DELAY", "PROBE", "PERMANENT"].contains(field));
        if !confirmed {
            continue;
        }
        // An address listed twice is at the MAC of its last line.
        found.retain(|neighbor| neighbor.ip != ip);
        found.push(Neighbor { mac, ip });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_neighbors_confirmed_lately_are_read() {
        let text = "\
fe80::21a:2bff:fe3c:4d5e dev eth0 lladdr 00:1a:2b:3c:4d:5e router REACHABLE proto zebra
192.168.1.9 dev br-lan lladdr 00:1a:2b:3c:4d:5f DELAY
192.168.1.10 dev br-lan lladdr 00:1a:2b:3c:4d:60 STALE
192.168.1.11 dev br-lan FAILED
192.168.1.12 dev br-lan lladdr 00:1a:2b:3c:4d:61 PERMANENT
192.168.1.9 dev eth1 lladdr 00:1a:2b:3c:4d:62 REACHABLE
ff02::1 dev eth0 lladdr 33:33:00:00:00:01 NOARP
ip: command not found
";
        let told: Vec<String> = neighbors(text)
            .into_iter()
            .map(|n| format!("{} {}", n.ip, n.mac))
            .collect();
        assert_eq!(
            told,
            [
                "fe80::21a:2bff:fe3c:4d5e 00:1a:2b:3c:4d:5e",
                "192.168.1.12 00:1a:2b:3c:4d:61",
                "192.168.1.9 00:1a:2b:3c:4d:62",
            ]
        );
    }

    #[test]
    fn the_output_is_read_by_its_parts() {
        let output = "\
192.168.1.9 dev br-lan lladdr 00:1a:2b:3c:4d:5f REACHABLE
--- ipv6ddns leases ---
1700003600 00:1a:2b:3c:4d:5f 192.168.1.9 laptop *
--- ipv6ddns hosts ---
fd00::9 laptop.lan
--- ipv6ddns kea ---
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state
192.168.1.20,00:11:22:33:44:77,,86400,1800000000,1,0,0,tv,0
";
        let report = read(output);
        assert_eq!(report.neighbors.len(), 1);
        let names: Vec<_> = report
            .leases
            .iter()
            .filter_map(|l| l.name.as_deref())
            .collect();
        assert_eq!(names, ["laptop", "laptop.lan", "tv"]);
        assert_eq!(read("").neighbors.len(), 0);
    }

    #[test]
    fn the_command_prints_its_parts_in_order() {
        let at = |mark| COMMAND.find(mark).unwrap();
        assert!(at(LEASES) < at(HOSTS) && at(HOSTS) < at(KEA));
        assert!(at(KEA) < at(LINKS) && at(LINKS) < at(ADDRESSES));
        assert!(COMMAND.trim_end().ends_with("true"));
    }

    // As NixOS's iproute2 prints them, on a router with VLANs, VRRP, WireGuard and PPPoE.
    const LINKS_TEXT: &str = r"1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN mode DEFAULT group default qlen 1000\    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00
5: wg-clients: <POINTOPOINT,NOARP,UP,LOWER_UP> mtu 1420 qdisc noqueue state UNKNOWN mode DEFAULT group 2 qlen 1000\    link/none 
7: lan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc mq state UP mode DEFAULT group 2 qlen 1000\    link/ether 88:e9:a4:6e:dd:c9 brd ff:ff:ff:ff:ff:ff
10: mgmtnet@lan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group 32 qlen 1000\    link/ether 88:e9:a4:6e:dd:c9 brd ff:ff:ff:ff:ff:ff
35: vrrp-dns6@lan0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc noqueue state UP mode DEFAULT group 2 qlen 1000\    link/ether 00:00:5e:00:02:02 brd ff:ff:ff:ff:ff:ff
66: ppp-wan: <POINTOPOINT,MULTICAST,NOARP,UP,LOWER_UP> mtu 1500 qdisc noqueue state UNKNOWN mode DEFAULT group 1 qlen 3\    link/ppp 
";
    const ADDRESSES_TEXT: &str = r"1: lo    inet 127.0.0.1/8 scope host lo\       valid_lft forever preferred_lft forever
1: lo    inet6 ::1/128 scope host noprefixroute \       valid_lft forever preferred_lft forever
5: wg-clients    inet6 fd51:2124:d80d:9::1/64 scope global \       valid_lft forever preferred_lft forever
7: lan0    inet 10.2.3.9/24 brd 10.2.3.255 scope global lan0\       valid_lft forever preferred_lft forever
7: lan0    inet6 2a0c:5a80:260f:5900:8ae9:a4ff:fe6e:ddc9/64 metric 256 scope global mngtmpaddr \       valid_lft forever preferred_lft forever
7: lan0    inet6 2001:db8::7/64 scope global tentative \       valid_lft forever preferred_lft forever
7: lan0    inet6 fe80::8ae9:a4ff:fe6e:ddc9/64 scope link proto kernel_ll \       valid_lft forever preferred_lft forever
10: mgmtnet    inet 10.2.100.9/24 brd 10.2.100.255 scope global mgmtnet\       valid_lft forever preferred_lft forever
35: vrrp-dns6    inet6 fd51:2124:d80d::1/128 scope global nodad deprecated proto 0x12 \       valid_lft forever preferred_lft 0sec
35: vrrp-dns6    inet6 fe80::8ae9:a4ff:fe6e:ddc9/64 scope link nodad deprecated proto 0x12 \       valid_lft forever preferred_lft 0sec
66: ppp-wan    inet 198.51.100.7 peer 198.51.100.1/32 scope global ppp-wan\       valid_lft forever preferred_lft forever
";

    #[test]
    fn the_own_addresses_are_at_their_interfaces_macs() {
        let told: Vec<String> = own_addresses(LINKS_TEXT, ADDRESSES_TEXT)
            .into_iter()
            .map(|l| {
                format!(
                    "{} {} {:?}",
                    l.interface,
                    l.ip,
                    l.mac.map(|m| m.to_string())
                )
            })
            .collect();
        assert_eq!(
            told,
            [
                "wg-clients fd51:2124:d80d:9::1 None",
                r#"lan0 10.2.3.9 Some("88:e9:a4:6e:dd:c9")"#,
                r#"lan0 2a0c:5a80:260f:5900:8ae9:a4ff:fe6e:ddc9 Some("88:e9:a4:6e:dd:c9")"#,
                r#"mgmtnet 10.2.100.9 Some("88:e9:a4:6e:dd:c9")"#,
                r#"vrrp-dns6 fd51:2124:d80d::1 Some("00:00:5e:00:02:02")"#,
                "ppp-wan 198.51.100.7 None",
            ]
        );
    }

    #[test]
    fn each_own_address_has_the_length_of_its_network() {
        let lengths: Vec<(String, Option<u8>)> = own_addresses(LINKS_TEXT, ADDRESSES_TEXT)
            .into_iter()
            .map(|l| (l.ip.to_string(), l.prefix_len))
            .collect();
        assert_eq!(lengths[0], ("fd51:2124:d80d:9::1".into(), Some(64)));
        assert_eq!(lengths[1], ("10.2.3.9".into(), Some(24)));
        assert_eq!(lengths[4], ("fd51:2124:d80d::1".into(), Some(128)));
        assert_eq!(lengths[5], ("198.51.100.7".into(), None));
    }

    #[test]
    fn the_own_addresses_are_read_after_keas_part_and_none_without_them() {
        let output = format!(
            "{LEASES}\n{HOSTS}\n{KEA}\naddress,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state\n192.168.1.20,00:11:22:33:44:77,,86400,1800000000,1,0,0,tv,0\n{LINKS}\n{LINKS_TEXT}{ADDRESSES}\n{ADDRESSES_TEXT}"
        );
        assert_eq!(read(&output).leases.len(), 1);
        assert_eq!(own(&output).unwrap().len(), 6);
        assert_eq!(own(&format!("{KEA}\n")), None, "a command of before them");
    }

    #[test]
    fn a_reader_of_before_the_own_addresses_finds_no_lease_in_them() {
        let output = format!("{LINKS}\n{LINKS_TEXT}{ADDRESSES}\n{ADDRESSES_TEXT}");
        assert!(leases::kea(&output).is_empty());
    }

    #[test]
    fn a_reader_of_before_kea_finds_no_host_in_keas_part() {
        let kea = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state
192.168.1.20,00:11:22:33:44:77,,86400,1800000000,1,0,0,tv,0
fd00::20,00:11:22:33:44:77,,86400,1800000000,1,0,0,tv,0
";
        assert!(leases::odhcpd(&format!("{KEA}\n{kea}")).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn the_command_runs_where_nothing_is() {
        let command = COMMAND.replace("ip neigh", "true");
        let output = std::process::Command::new("sh")
            .args(["-c", &command])
            .output()
            .unwrap();
        assert!(output.status.success());
        let report = read(&String::from_utf8_lossy(&output.stdout));
        assert!(report.neighbors.is_empty());
    }
}
