//! What the BSDs and macOS print of their neighbor tables, by `arp -an` and `ndp -an`: read
//! here for this machine's own, and for those of a router a plugin asks.

use std::net::IpAddr;

use crate::Mac;

/// An entry of a table: an address, its MAC, and the interface it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub ip: IpAddr,
    pub mac: Mac,
    pub on: String,
    /// Whether the system confirmed it lately, as far as the table tells: one it only keeps
    /// is the MAC an address had, and no proof that its host is there.
    pub confirmed: bool,
}

/// The address a table lists, without the interface it may name after a `%`.
pub fn address(text: &str) -> Option<IpAddr> {
    let ip: IpAddr = text.split('%').next()?.parse().ok()?;
    let ip = ip.to_canonical();
    (!ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()).then_some(ip)
}

/// A MAC as a table lists it: with one digit where a byte starts with a zero, as the BSDs
/// write it. None, of the MAC of a group, which is no host's.
pub fn mac(text: &str) -> Option<Mac> {
    let mut bytes = [0u8; 6];
    let mut parts = text.split([':', '-']);
    for byte in &mut bytes {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    let mac = Mac::new(bytes);
    (parts.next().is_none() && !mac.is_multicast() && !mac.is_zero()).then_some(mac)
}

/// The entries of `ndp -an`: `address MAC interface expiry state flags`. One whose state is
/// reachable, delay or probe was confirmed lately.
pub fn ndp(text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [ip, hardware, on, _expiry, state, ..] = fields.as_slice() else {
                return None;
            };
            Some(Entry {
                ip: address(ip)?,
                mac: mac(hardware)?,
                on: on.to_string(),
                confirmed: ["R", "D", "P"].contains(state),
            })
        })
        .collect()
}

/// The entries of `arp -an`: `? (address) at MAC on interface ...`, of IPv4.
pub fn arp(text: &str) -> Vec<Entry> {
    text.lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let [_, ip, "at", hardware, "on", on, ..] = fields.as_slice() else {
                return None;
            };
            let ip = address(ip.strip_prefix('(')?.strip_suffix(')')?)?;
            Some(Entry {
                ip,
                mac: mac(hardware)?,
                on: on.to_string(),
                confirmed: !fields.contains(&"expired"),
            })
            .filter(|entry| entry.ip.is_ipv4())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(entries: Vec<Entry>) -> Vec<String> {
        entries
            .into_iter()
            .map(|e| format!("{} {} {} {}", e.ip, e.mac, e.on, e.confirmed))
            .collect()
    }

    #[test]
    fn a_mac_is_read_as_any_system_writes_it() {
        assert_eq!(
            mac("0:11:22:3:44:55").unwrap().to_string(),
            "00:11:22:03:44:55"
        );
        assert_eq!(
            mac("00-1A-2B-3C-4D-5E").unwrap().to_string(),
            "00:1a:2b:3c:4d:5e"
        );
        for text in [
            "(incomplete)",
            "33:33:00:00:00:01",
            "00:00:00:00:00:00",
            "0:1:2:3:4",
            "0:1:2:3:4:5:6",
            "001:1:2:3:4:5",
        ] {
            assert_eq!(mac(text), None, "{text}");
        }
    }

    #[test]
    fn an_address_loses_its_interface() {
        assert_eq!(address("fe80::2%bridge"), "fe80::2".parse().ok());
        assert_eq!(address("::ffff:192.168.1.9"), "192.168.1.9".parse().ok());
        for text in ["ff02::1", "0.0.0.0", "224.0.0.1", "::1", "router"] {
            assert_eq!(address(text), None, "{text}");
        }
    }

    #[test]
    fn ndp_lists_each_neighbor_with_whether_it_was_confirmed() {
        let text = "\
Neighbor                             Linklayer Address  Netif Expire    S Flags
2001:db8::1                          00:11:22:33:44:55    em0 permanent R
fe80::9%em0                          0:11:22:3:44:56      em0 23h59m58s R
2001:db8::7                          00:11:22:33:44:57    em0 1s        D
2001:db8::8                          00:11:22:33:44:58    en0 12h       S
2001:db8::a                          (incomplete)         em0 expired   I
";
        assert_eq!(
            told(ndp(text)),
            [
                "2001:db8::1 00:11:22:33:44:55 em0 true",
                "fe80::9 00:11:22:03:44:56 em0 true",
                "2001:db8::7 00:11:22:33:44:57 em0 true",
                "2001:db8::8 00:11:22:33:44:58 en0 false",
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
? (192.168.1.1) at 0:11:22:3:44:58 on en0 ifscope [ethernet]
";
        assert_eq!(
            told(arp(text)),
            [
                "192.168.1.10 00:11:22:33:44:55 em0 true",
                "192.168.1.12 00:11:22:33:44:57 em0 false",
                "192.168.1.1 00:11:22:03:44:58 en0 true",
            ]
        );
    }
}
