//! A FreeBSD router, as pfSense and OPNsense: its neighbors by `ndp` and `arp`, the leases of
//! ISC dhcpd, Kea and dnsmasq, and its own addresses by `ifconfig -a`.

use std::collections::BTreeSet;

use super::leases;
use super::linux::link_local;
use discovery::{Mac, tables};

use crate::own::Listed;
use crate::{Neighbor, Report, address, mac};

const ARP: &str = "--- ipv6ddns arp ---";
const ISC: &str = "--- ipv6ddns isc ---";
const KEA: &str = "--- ipv6ddns kea ---";
const DNSMASQ: &str = "--- ipv6ddns dnsmasq ---";
const INTERFACES: &str = "--- ipv6ddns interfaces ---";

/// What is run on the router. A file that is not there is no error: the last command ends
/// well whatever the others did. Kea's lease file cleanup moves its file to `.1` every hour and
/// merges what was before into `.completed` and then `.2`, so its file of now has only the
/// leases given or renewed since: its files are read as Kea itself loads them, the oldest
/// first, and the last row of an address holds. The interfaces come last: a reader of before
/// them takes them as dnsmasq's leases, where no line of them is one.
pub const COMMAND: &str = "ndp -an; echo '--- ipv6ddns arp ---'; arp -an; echo '--- ipv6ddns isc ---'; cat /var/dhcpd/var/db/dhcpd.leases 2>/dev/null; echo '--- ipv6ddns kea ---'; cat /var/lib/kea/dhcp4.leases.2 /var/lib/kea/dhcp4.leases.completed /var/lib/kea/dhcp4.leases.1 /var/lib/kea/dhcp4.leases /var/lib/kea/dhcp6.leases.2 /var/lib/kea/dhcp6.leases.completed /var/lib/kea/dhcp6.leases.1 /var/lib/kea/dhcp6.leases /var/db/kea/kea-leases4.csv.2 /var/db/kea/kea-leases4.csv.completed /var/db/kea/kea-leases4.csv.1 /var/db/kea/kea-leases4.csv /var/db/kea/kea-leases6.csv.2 /var/db/kea/kea-leases6.csv.completed /var/db/kea/kea-leases6.csv.1 /var/db/kea/kea-leases6.csv 2>/dev/null; echo '--- ipv6ddns dnsmasq ---'; cat /var/db/dnsmasq.leases 2>/dev/null; echo '--- ipv6ddns interfaces ---'; ifconfig -a; true";

/// Reads what [`COMMAND`] printed.
pub fn read(output: &str) -> Report {
    let part = |text, mark| -> (&str, &str) { str::split_once(text, mark).unwrap_or((text, "")) };
    let (ndp, rest) = part(output, ARP);
    let (arp, rest) = part(rest, ISC);
    let (isc, rest) = part(rest, KEA);
    let (kea, rest) = part(rest, DNSMASQ);
    let (dnsmasq, _) = part(rest, INTERFACES);
    let mut neighbors = self::ndp(ndp);
    neighbors.extend(self::arp(arp));
    let mut leases = leases::isc(isc);
    leases.extend(leases::kea(kea));
    leases.extend(leases::dnsmasq(dnsmasq));
    Report {
        neighbors,
        leases,
        ..Report::default()
    }
}

/// The router's own addresses, of what [`COMMAND`] printed: none of a router whose command is
/// of before them.
pub fn own(output: &str) -> Option<Vec<Listed>> {
    output
        .split_once(INTERFACES)
        .map(|(_, interfaces)| ifconfig(interfaces))
}

/// The addresses of `ifconfig -a`, each at its interface's `ether`. An address of CARP, with a
/// `vhid`, is at CARP's virtual MAC, `00:00:5e:00:01:` and the vhid, while the router is its
/// master: a backup has it too, and uses it not. Left out: a loopback's, the link-local ones,
/// which each link has the same of, and those the router doesn't use, `tentative`,
/// `duplicated` and `detached`.
pub fn ifconfig(text: &str) -> Vec<Listed> {
    struct Interface {
        name: String,
        loopback: bool,
        mac: Option<Mac>,
        masters: BTreeSet<u8>,
        /// Each with its CARP vhid and the length of its network, of an IPv6 one.
        addresses: Vec<(std::net::IpAddr, Option<u8>, Option<u8>)>,
    }
    let mut interfaces: Vec<Interface> = Vec::new();
    for line in text.lines() {
        if !line.starts_with([' ', '\t']) {
            // `em0: flags=8843<UP,BROADCAST,...> metric 0 mtu 1500`
            if let Some((name, rest)) = line.split_once(": ") {
                interfaces.push(Interface {
                    name: name.to_string(),
                    loopback: rest.contains("LOOPBACK"),
                    mac: None,
                    masters: BTreeSet::new(),
                    addresses: Vec::new(),
                });
            }
            continue;
        }
        let Some(interface) = interfaces.last_mut() else {
            continue;
        };
        let fields: Vec<&str> = line.split_whitespace().collect();
        let vhid = || {
            let at = fields.iter().position(|field| *field == "vhid")?;
            fields.get(at + 1)?.parse::<u8>().ok()
        };
        match fields.first().copied() {
            Some("ether") => {
                interface.mac = fields
                    .get(1)
                    .and_then(|text| mac(text))
                    .filter(|m| !m.is_zero());
            }
            Some("carp:") if fields.get(1) == Some(&"MASTER") => {
                if let Some(vhid) = vhid() {
                    interface.masters.insert(vhid);
                }
            }
            Some("inet" | "inet6") => {
                if fields
                    .iter()
                    .any(|flag| ["tentative", "duplicated", "detached"].contains(flag))
                {
                    continue;
                }
                if let Some(ip) = fields.get(1).and_then(|text| address(text))
                    && !link_local(ip)
                {
                    let at = fields.iter().position(|field| *field == "prefixlen");
                    let length = at.and_then(|at| fields.get(at + 1)?.parse::<u8>().ok());
                    interface.addresses.push((ip, vhid(), length));
                }
            }
            _ => {}
        }
    }
    let mut found = Vec::new();
    for interface in interfaces.into_iter().filter(|i| !i.loopback) {
        for (ip, vhid, prefix_len) in interface.addresses {
            let mac = match vhid {
                None => interface.mac,
                Some(vhid) if interface.masters.contains(&vhid) => {
                    Some(Mac::new([0, 0, 0x5e, 0, 1, vhid]))
                }
                Some(_) => continue,
            };
            found.push(Listed {
                interface: interface.name.clone(),
                mac,
                ip,
                prefix_len,
                advertised: None,
            });
        }
    }
    found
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

    const IFCONFIG: &str = "\
em0: flags=1008843<UP,BROADCAST,RUNNING,SIMPLEX,MULTICAST,LOWER_UP> metric 0 mtu 1500
\toptions=4e524bb<RXCSUM,TXCSUM,VLAN_MTU,VLAN_HWTAGGING>
\tether 00:0c:29:aa:bb:cc
\tinet 192.168.1.2 netmask 0xffffff00 broadcast 192.168.1.255
\tinet 192.168.1.1 netmask 0xffffff00 broadcast 192.168.1.255 vhid 1
\tinet 192.168.1.3 netmask 0xffffff00 broadcast 192.168.1.255 vhid 2
\tinet6 fe80::20c:29ff:feaa:bbcc%em0 prefixlen 64 scopeid 0x1
\tinet6 2001:db8::2 prefixlen 64
\tinet6 2001:db8::1 prefixlen 64 vhid 1
\tinet6 2001:db8::99 prefixlen 64 tentative
\tcarp: MASTER vhid 1 advbase 1 advskew 0
\tcarp: BACKUP vhid 2 advbase 1 advskew 100
\tmedia: Ethernet autoselect (1000baseT <full-duplex>)
\tstatus: active
\tnd6 options=21<PERFORMNUD,AUTO_LINKLOCAL>
lo0: flags=1008049<UP,LOOPBACK,RUNNING,MULTICAST,LOWER_UP> metric 0 mtu 16384
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
pppoe0: flags=88d1<UP,POINTOPOINT,RUNNING,NOARP,SIMPLEX,MULTICAST> metric 0 mtu 1492
\tinet 198.51.100.7 --> 198.51.100.1 netmask 0xffffffff
\tinet6 2001:db8:ff::1 prefixlen 64 detached
";

    #[test]
    fn the_own_addresses_are_at_their_interfaces_macs_and_carps_while_master() {
        let told: Vec<String> = ifconfig(IFCONFIG)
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
                r#"em0 192.168.1.2 Some("00:0c:29:aa:bb:cc")"#,
                r#"em0 192.168.1.1 Some("00:00:5e:00:01:01")"#,
                r#"em0 2001:db8::2 Some("00:0c:29:aa:bb:cc")"#,
                r#"em0 2001:db8::1 Some("00:00:5e:00:01:01")"#,
                "pppoe0 198.51.100.7 None",
            ]
        );
    }

    #[test]
    fn an_ipv6_address_of_ifconfig_has_the_length_of_its_network() {
        let lengths: Vec<Option<u8>> = ifconfig(IFCONFIG).iter().map(|l| l.prefix_len).collect();
        assert_eq!(lengths, [None, None, Some(64), Some(64), None]);
    }

    #[test]
    fn the_interfaces_come_last_and_a_reader_of_before_them_finds_no_lease() {
        let output = format!("{DNSMASQ}\n{INTERFACES}\n{IFCONFIG}");
        assert!(read(&output).leases.is_empty());
        assert_eq!(own(&output).unwrap().len(), 5);
        assert_eq!(own(DNSMASQ), None);
        assert!(leases::dnsmasq(IFCONFIG).is_empty());
        assert!(COMMAND.find(DNSMASQ) < COMMAND.find(INTERFACES));
        assert!(COMMAND.ends_with("true"));
    }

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
