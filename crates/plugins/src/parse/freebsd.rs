//! A FreeBSD router, as pfSense and OPNsense: its neighbors by `ndp` and `arp`, and the
//! leases of ISC dhcpd, Kea and dnsmasq.

use super::leases;
use crate::{Neighbor, Report, address, mac};

const ARP: &str = "--- ipv6ddns arp ---";
const ISC: &str = "--- ipv6ddns isc ---";
const KEA: &str = "--- ipv6ddns kea ---";
const DNSMASQ: &str = "--- ipv6ddns dnsmasq ---";

/// What is run on the router. A file that is not there is no error: the last command ends
/// well whatever the others did.
pub const COMMAND: &str = "ndp -an; echo '--- ipv6ddns arp ---'; arp -an; echo '--- ipv6ddns isc ---'; cat /var/dhcpd/var/db/dhcpd.leases 2>/dev/null; echo '--- ipv6ddns kea ---'; cat /var/lib/kea/dhcp4.leases /var/lib/kea/dhcp6.leases /var/db/kea/kea-leases4.csv /var/db/kea/kea-leases6.csv 2>/dev/null; echo '--- ipv6ddns dnsmasq ---'; cat /var/db/dnsmasq.leases 2>/dev/null; true";

/// Reads what [`COMMAND`] printed.
pub fn read(output: &str) -> Report {
    let part = |text, mark| -> (&str, &str) { str::split_once(text, mark).unwrap_or((text, "")) };
    let (ndp, rest) = part(output, ARP);
    let (arp, rest) = part(rest, ISC);
    let (isc, rest) = part(rest, KEA);
    let (kea, dnsmasq) = part(rest, DNSMASQ);
    let mut neighbors = self::ndp(ndp);
    neighbors.extend(self::arp(arp));
    let mut leases = leases::isc(isc);
    leases.extend(leases::kea(kea));
    leases.extend(leases::dnsmasq(dnsmasq));
    Report { neighbors, leases }
}

/// The neighbors of `ndp -an`: `address MAC interface expiry state flags`. One whose state is
/// not reachable, delay or probe was not confirmed lately.
pub fn ndp(text: &str) -> Vec<Neighbor> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [ip, hardware, _interface, _expiry, state, ..] = fields.as_slice() else {
                return None;
            };
            ["R", "D", "P"].contains(state).then_some(())?;
            Some(Neighbor {
                mac: mac(hardware)?,
                ip: address(ip)?,
            })
        })
        .collect()
}

/// The neighbors of `arp -an`: `? (address) at MAC on interface expires in N seconds`.
pub fn arp(text: &str) -> Vec<Neighbor> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [_, ip, "at", hardware, ..] = fields.as_slice() else {
                return None;
            };
            if fields.contains(&"expired") {
                return None;
            }
            let ip = address(ip.strip_prefix('(')?.strip_suffix(')')?)?;
            Some(Neighbor {
                mac: mac(hardware)?,
                ip,
            })
            .filter(|neighbor| neighbor.ip.is_ipv4())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(neighbors: Vec<Neighbor>) -> Vec<String> {
        neighbors
            .into_iter()
            .map(|n| format!("{} {}", n.ip, n.mac))
            .collect()
    }

    #[test]
    fn ndp_lists_the_neighbors_confirmed_lately() {
        let text = "\
Neighbor                             Linklayer Address  Netif Expire    S Flags
2001:db8::1                          00:11:22:33:44:55    em0 permanent R
fe80::9%em0                          0:11:22:3:44:56      em0 23h59m58s R
2001:db8::7                          00:11:22:33:44:57    em0 1s        D
2001:db8::8                          00:11:22:33:44:58    em0 12h       S
2001:db8::a                          (incomplete)         em0 expired   I
";
        assert_eq!(
            told(ndp(text)),
            [
                "2001:db8::1 00:11:22:33:44:55",
                "fe80::9 00:11:22:03:44:56",
                "2001:db8::7 00:11:22:33:44:57",
            ]
        );
    }

    #[test]
    fn arp_lists_the_hosts_with_a_mac() {
        let text = "\
? (192.168.1.10) at 00:11:22:33:44:55 on em0 expires in 1199 seconds [ethernet]
? (192.168.1.11) at (incomplete) on em0 expired [ethernet]
? (192.168.1.12) at 00:11:22:33:44:57 on em0 expired [ethernet]
? (192.168.1.255) at ff:ff:ff:ff:ff:ff on em0 permanent [ethernet]
? (192.168.1.1) at 0:11:22:3:44:58 on em0 permanent [ethernet]
";
        assert_eq!(
            told(arp(text)),
            [
                "192.168.1.10 00:11:22:33:44:55",
                "192.168.1.1 00:11:22:03:44:58"
            ]
        );
    }

    #[test]
    fn the_output_is_read_by_its_parts() {
        let output = "\
2001:db8::1 00:11:22:33:44:55 em0 permanent R
--- ipv6ddns arp ---
? (192.168.1.10) at 00:11:22:33:44:55 on em0 expires in 1199 seconds [ethernet]
--- ipv6ddns isc ---
lease 192.168.1.10 {
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname \"laptop\";
}
--- ipv6ddns kea ---
address,hwaddr,hostname,state
192.168.1.20,00:11:22:33:44:77,tv,0
--- ipv6ddns dnsmasq ---
1700003600 00:1a:2b:3c:4d:5e 192.168.1.50 phone *
";
        let report = read(output);
        assert_eq!(report.neighbors.len(), 2);
        let names: Vec<_> = report
            .leases
            .iter()
            .filter_map(|l| l.name.as_deref())
            .collect();
        assert_eq!(names, ["laptop", "tv", "phone"]);
        for mark in [ARP, ISC, KEA, DNSMASQ] {
            assert!(COMMAND.contains(mark));
        }
    }
}
