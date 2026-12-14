//! The lease files of the DHCP servers a router runs: dnsmasq, odhcpd, ISC dhcpd and Kea.

use std::collections::BTreeMap;

use crate::{Lease, address, mac};

/// A name a server writes for a host that reported none.
fn name(text: &str) -> Option<String> {
    let text = text.trim().trim_end_matches('.');
    (!text.is_empty() && text != "*").then(|| text.to_string())
}

/// dnsmasq's leases: `expiry MAC address name client-id`. For a lease over IPv6, an identifier that
/// isn't a MAC is where the MAC would be.
pub fn dnsmasq(text: &str) -> Vec<Lease> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [expiry, hardware, ip, host, ..] = fields.as_slice() else {
                return None;
            };
            expiry.parse::<u64>().ok()?;
            Some(Lease {
                mac: mac(hardware),
                ip: Some(address(ip)?),
                name: name(host),
            })
        })
        .collect()
}

/// odhcpd's hosts file: `address name ...`, like a hosts file.
pub fn odhcpd(text: &str) -> Vec<Lease> {
    text.lines()
        .filter_map(|line| {
            let line = line.split('#').next()?;
            let mut fields = line.split_whitespace();
            let ip = address(fields.next()?)?;
            Some(Lease {
                mac: None,
                ip: Some(ip),
                name: Some(name(fields.next()?)?),
            })
        })
        .collect()
}

/// ISC dhcpd's leases: a journal, where the last block for an address wins, and only one whose
/// state is active is a lease.
pub fn isc(text: &str) -> Vec<Lease> {
    let mut leases: BTreeMap<std::net::IpAddr, Option<Lease>> = BTreeMap::new();
    let mut current: Option<(Lease, bool)> = None;
    for line in text.lines() {
        let line = line.trim().trim_end_matches(';');
        let fields: Vec<&str> = line.split_whitespace().collect();
        match fields.as_slice() {
            ["lease", ip, "{"] => {
                current = address(ip).map(|ip| {
                    let lease = Lease {
                        mac: None,
                        ip: Some(ip),
                        name: None,
                    };
                    (lease, false)
                });
            }
            ["}"] => {
                if let Some((lease, active)) = current.take()
                    && let Some(ip) = lease.ip
                {
                    leases.insert(ip, (active && lease.mac.is_some()).then_some(lease));
                }
            }
            _ => {}
        }
        let Some((lease, active)) = current.as_mut() else {
            continue;
        };
        match fields.as_slice() {
            ["binding", "state", state] => *active = *state == "active",
            ["hardware", "ethernet", hardware] => lease.mac = mac(hardware),
            ["client-hostname", ..] => {
                lease.name = line
                    .split_once('"')
                    .and_then(|(_, rest)| rest.rsplit_once('"'))
                    .and_then(|(host, _)| name(host));
            }
            _ => {}
        }
    }
    leases.into_values().flatten().collect()
}

/// Kea's leases: CSV, with a header naming its columns, rewritten whenever the file starts over.
/// The last row for an address wins, and state 0 is a lease, unless its valid lifetime is 0: Kea
/// deletes a lease, such as on release, by writing it again with a lifetime of 0 and its state
/// unchanged, and its own loader drops such a row. A delegated prefix (`lease_type` 2) is a
/// router's network, not an address of a host, and is left out.
pub fn kea(text: &str) -> Vec<Lease> {
    let mut leases: BTreeMap<std::net::IpAddr, Option<Lease>> = BTreeMap::new();
    let mut columns: Vec<&str> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.trim().split(',').collect();
        if fields.first() == Some(&"address") {
            columns = fields;
            continue;
        }
        let get = |column: &str| {
            columns
                .iter()
                .position(|c| *c == column)
                .and_then(|at| fields.get(at))
                .copied()
                .unwrap_or_default()
        };
        let Some(ip) = address(get("address")) else {
            continue;
        };
        if get("lease_type") == "2" {
            continue;
        }
        let lease = Lease {
            mac: mac(get("hwaddr")),
            ip: Some(ip),
            name: name(get("hostname")),
        };
        let live = get("state") == "0" && get("valid_lifetime") != "0";
        leases.insert(ip, live.then_some(lease));
    }
    leases.into_values().flatten().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(leases: Vec<Lease>) -> Vec<String> {
        leases
            .into_iter()
            .map(|l| {
                format!(
                    "{} {} {}",
                    l.mac.map_or("-".into(), |m| m.to_string()),
                    l.ip.map_or("-".into(), |ip| ip.to_string()),
                    l.name.unwrap_or("-".into())
                )
            })
            .collect()
    }

    #[test]
    fn dnsmasq_lists_both_families() {
        let text = "\
1700003600 00:1a:2b:3c:4d:5e 192.168.1.50 laptop 01:00:1a:2b:3c:4d:5e
1700003600 00:1a:2b:3c:4d:5f 192.168.1.51 * *
duid 00:01:00:01:2c:11:22:33:00:11:22:33:44:55
1700003600 123456789 fd00::1c3 phone 00:01:00:01:aa:bb
";
        assert_eq!(
            told(dnsmasq(text)),
            [
                "00:1a:2b:3c:4d:5e 192.168.1.50 laptop",
                "00:1a:2b:3c:4d:5f 192.168.1.51 -",
                "- fd00::1c3 phone",
            ]
        );
    }

    #[test]
    fn odhcpd_lists_the_names_of_addresses() {
        let text = "# auto-generated\nfd00::1c3 phone.lan phone\n\nfd00::1c4\n";
        assert_eq!(told(odhcpd(text)), ["- fd00::1c3 phone.lan"]);
    }

    #[test]
    fn the_last_block_of_an_isc_lease_is_what_holds() {
        let text = r#"
lease 192.168.1.10 {
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "old name";
}
lease 192.168.1.11 {
  binding state active;
  hardware ethernet 00:11:22:33:44:66;
}
lease 192.168.1.10 {
  binding state active;
  hardware ethernet 00:11:22:33:44:55;
  client-hostname "laptop";
}
lease 192.168.1.11 {
  binding state free;
  hardware ethernet 00:11:22:33:44:66;
}
"#;
        assert_eq!(told(isc(text)), ["00:11:22:33:44:55 192.168.1.10 laptop"]);
    }

    #[test]
    fn kea_tells_its_columns_and_its_last_row_holds() {
        let text = "\
address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id
192.168.1.20,00:11:22:33:44:77,,3600,1700000000,1,0,0,tv.lan.,0,,0
192.168.1.21,00:11:22:33:44:78,,3600,1700000000,1,0,0,gone,0,,0
192.168.1.21,00:11:22:33:44:78,,0,1700000000,1,0,0,gone,2,,0
192.168.1.22,00:11:22:33:44:79,,3600,1700000000,1,0,0,released,0,,0
192.168.1.22,00:11:22:33:44:79,,0,1700000000,1,0,0,released,0,,0
address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,hwtype,hwaddr_source,pool_id
fd00::20,00:01:00:01,3600,1700000000,1,1800,0,1,128,0,0,tv6,,0,,,,0
2001:db8:0:100::,00:01:00:01:aa,3600,1700000000,1,1800,2,1,56,0,0,cpe,00:11:22:33:44:55,0,,1,4,0
";
        assert_eq!(
            told(kea(text)),
            ["00:11:22:33:44:77 192.168.1.20 tv.lan", "- fd00::20 tv6"]
        );
    }
}
