//! A FreeBSD router, as pfSense and OPNsense: its neighbors by `ndp` and `arp`, and the
//! leases of ISC dhcpd, Kea and dnsmasq.

use super::leases;
use discovery::tables;

use crate::{Neighbor, Report};

const ARP: &str = "--- ipv6ddns arp ---";
const ISC: &str = "--- ipv6ddns isc ---";
const KEA: &str = "--- ipv6ddns kea ---";
const DNSMASQ: &str = "--- ipv6ddns dnsmasq ---";

/// What is run on the router. A file that is not there is no error: the last command ends
/// well whatever the others did. Kea's lease file cleanup moves its file to `.1` every hour and
/// merges what was before into `.completed` and then `.2`, so its file of now has only the
/// leases given or renewed since: its files are read as Kea itself loads them, the oldest
/// first, and the last row of an address holds.
pub const COMMAND: &str = "ndp -an; echo '--- ipv6ddns arp ---'; arp -an; echo '--- ipv6ddns isc ---'; cat /var/dhcpd/var/db/dhcpd.leases 2>/dev/null; echo '--- ipv6ddns kea ---'; cat /var/lib/kea/dhcp4.leases.2 /var/lib/kea/dhcp4.leases.completed /var/lib/kea/dhcp4.leases.1 /var/lib/kea/dhcp4.leases /var/lib/kea/dhcp6.leases.2 /var/lib/kea/dhcp6.leases.completed /var/lib/kea/dhcp6.leases.1 /var/lib/kea/dhcp6.leases /var/db/kea/kea-leases4.csv.2 /var/db/kea/kea-leases4.csv.completed /var/db/kea/kea-leases4.csv.1 /var/db/kea/kea-leases4.csv /var/db/kea/kea-leases6.csv.2 /var/db/kea/kea-leases6.csv.completed /var/db/kea/kea-leases6.csv.1 /var/db/kea/kea-leases6.csv 2>/dev/null; echo '--- ipv6ddns dnsmasq ---'; cat /var/db/dnsmasq.leases 2>/dev/null; true";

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

/// The neighbors of `ndp -an` that the router confirmed lately.
pub fn ndp(text: &str) -> Vec<Neighbor> {
    confirmed(tables::ndp(text))
}

/// The neighbors of `arp -an`.
pub fn arp(text: &str) -> Vec<Neighbor> {
    confirmed(tables::arp(text))
}

fn confirmed(entries: Vec<tables::Entry>) -> Vec<Neighbor> {
    entries
        .into_iter()
        .filter(|entry| entry.confirmed)
        .map(|entry| Neighbor {
            mac: entry.mac,
            ip: entry.ip,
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

    #[cfg(unix)]
    #[test]
    fn keas_files_are_read_oldest_first_as_kea_loads_them() {
        let folder = std::env::temp_dir().join(format!("ipv6ddns-kea-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let header = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state\n";
        let row = |ip: &str, name: &str, state: u8| {
            format!("{ip},00:11:22:33:44:55,,86400,1800000000,1,0,0,{name},{state}\n")
        };
        // Before the last cleanup: the tv's lease, and the old one of the phone's address.
        std::fs::write(
            folder.join("kea-leases4.csv.2"),
            format!(
                "{header}{}{}",
                row("192.168.1.20", "tv", 0),
                row("192.168.1.30", "old", 0)
            ),
        )
        .unwrap();
        // Since: the phone renewed, and the printer's lease went.
        std::fs::write(
            folder.join("kea-leases4.csv.1"),
            format!("{header}{}", row("192.168.1.40", "printer", 0)),
        )
        .unwrap();
        std::fs::write(
            folder.join("kea-leases4.csv"),
            format!(
                "{header}{}{}",
                row("192.168.1.30", "phone", 0),
                row("192.168.1.40", "printer", 2)
            ),
        )
        .unwrap();
        let command = COMMAND.replace("/var/db/kea", &folder.display().to_string());
        let output = std::process::Command::new("sh")
            .args(["-c", &command])
            .output()
            .unwrap();
        let _ = std::fs::remove_dir_all(&folder);
        let output = String::from_utf8_lossy(&output.stdout);
        let (_, kea) = output.split_once(KEA).unwrap();
        let (kea, _) = kea.split_once(DNSMASQ).unwrap();
        let mut names: Vec<_> = leases::kea(kea)
            .into_iter()
            .filter_map(|l| l.name)
            .collect();
        names.sort();
        assert_eq!(names, ["phone", "tv"]);
    }
}
