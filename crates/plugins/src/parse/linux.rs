//! A Linux router, as OpenWrt or NixOS: its neighbors by `ip neigh`, and the leases of dnsmasq,
//! odhcpd and Kea.

use super::leases;
use crate::{Neighbor, Report, address, mac};

const LEASES: &str = "--- ipv6ddns leases ---";
const HOSTS: &str = "--- ipv6ddns hosts ---";
const KEA: &str = "--- ipv6ddns kea ---";

/// What is run on the router, a line a command: also the forced command of the login that the
/// NixOS module `nixosModules.router` makes. A file that is not there is no error: the last
/// command ends well whatever the others did. dnsmasq's leases are where OpenWrt, Debian and
/// NixOS keep them. Kea's are its memfile, as NixOS names it and as Debian does, read as Kea
/// itself loads them after its lease file cleanup, the oldest first (see `freebsd`). The parts
/// stay in this order: a reader of before Kea took the part of Kea's as odhcpd's hosts, where
/// no line of it is one.
pub const COMMAND: &str = include_str!("linux.sh");

/// Reads what [`COMMAND`] printed.
pub fn read(output: &str) -> Report {
    let (neighbors, rest) = output.split_once(LEASES).unwrap_or((output, ""));
    let (dnsmasq, rest) = rest.split_once(HOSTS).unwrap_or((rest, ""));
    let (hosts, kea) = rest.split_once(KEA).unwrap_or((rest, ""));
    let mut leases = leases::dnsmasq(dnsmasq);
    leases.extend(leases::odhcpd(hosts));
    leases.extend(leases::kea(kea));
    Report {
        neighbors: self::neighbors(neighbors),
        leases,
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
        assert!(COMMAND.trim_end().ends_with("true"));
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
