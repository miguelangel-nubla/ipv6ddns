//! A Linux router, as OpenWrt: its neighbors by `ip neigh`, and the leases of dnsmasq and
//! odhcpd.

use super::leases;
use crate::{Neighbor, Report, address, mac};

const LEASES: &str = "--- ipv6ddns leases ---";
const HOSTS: &str = "--- ipv6ddns hosts ---";

/// What is run on the router. A file that is not there is no error: the last command ends
/// well whatever the others did.
pub const COMMAND: &str = "ip neigh; echo '--- ipv6ddns leases ---'; cat /tmp/dhcp.leases /var/lib/misc/dnsmasq.leases 2>/dev/null; echo '--- ipv6ddns hosts ---'; cat /tmp/hosts/odhcpd 2>/dev/null; true";

/// Reads what [`COMMAND`] printed.
pub fn read(output: &str) -> Report {
    let (neighbors, rest) = output.split_once(LEASES).unwrap_or((output, ""));
    let (dnsmasq, hosts) = rest.split_once(HOSTS).unwrap_or((rest, ""));
    let mut leases = leases::dnsmasq(dnsmasq);
    leases.extend(leases::odhcpd(hosts));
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
";
        let report = read(output);
        assert_eq!(report.neighbors.len(), 1);
        assert_eq!(report.leases.len(), 2);
        assert_eq!(read("").neighbors.len(), 0);
        assert!(COMMAND.contains(LEASES) && COMMAND.contains(HOSTS));
    }
}
