//! Reverse names: the name of an address, under `in-addr.arpa` and `ip6.arpa`, and the networks
//! nobody owns on the internet, whose reverse names are answered here.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

use hickory_proto::rr::Name;

/// The reverse name of an address.
pub fn name_of(ip: IpAddr) -> Name {
    let text = match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let nibbles: Vec<String> = v6
                .octets()
                .iter()
                .rev()
                .flat_map(|byte| [byte & 0xf, byte >> 4])
                .map(|nibble| format!("{nibble:x}"))
                .collect();
            format!("{}.ip6.arpa.", nibbles.join("."))
        }
    };
    Name::from_ascii(text).unwrap_or_else(|_| Name::root())
}

/// The address a reverse name stands for: `None` for a name that isn't a whole address.
pub fn address_of(name: &Name) -> Option<IpAddr> {
    let text = name.to_ascii().to_ascii_lowercase();
    if let Some(rest) = text.strip_suffix(".in-addr.arpa.") {
        let parts: Vec<&str> = rest.split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        let mut octets = [0u8; 4];
        for (i, part) in parts.iter().rev().enumerate() {
            // Only in canonical form: 01 is not an octet.
            octets[i] = part.parse().ok().filter(|n: &u8| n.to_string() == *part)?;
        }
        return Some(IpAddr::V4(Ipv4Addr::from(octets)));
    }
    let rest = text.strip_suffix(".ip6.arpa.")?;
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() != 32 {
        return None;
    }
    let mut bits: u128 = 0;
    for part in parts.iter().rev() {
        if part.len() != 1 {
            return None;
        }
        bits = bits << 4 | u128::from(u8::from_str_radix(part, 16).ok()?);
    }
    Some(IpAddr::V6(Ipv6Addr::from(bits)))
}

/// The reverse zones of the networks nobody owns on the internet (RFC 6303), plus the carriers'
/// shared one (RFC 7793). Made once: every name asked upstream is checked against them.
static PRIVATE_ZONES: LazyLock<Vec<String>> = LazyLock::new(private_zones);

fn private_zones() -> Vec<String> {
    let mut zones: Vec<String> = [
        "10",
        "168.192",
        "254.169",
        "0",
        "127",
        "2.0.192",
        "100.51.198",
        "113.0.203",
        "255.255.255.255",
    ]
    .iter()
    .map(|zone| format!("{zone}.in-addr.arpa."))
    .collect();
    zones.extend((16..32).map(|second| format!("{second}.172.in-addr.arpa.")));
    zones.extend((64..128).map(|second| format!("{second}.100.in-addr.arpa.")));
    zones.extend(
        ["d.f", "8.e.f", "9.e.f", "a.e.f", "b.e.f", "8.b.d.0.1.0.0.2"]
            .iter()
            .map(|zone| format!("{zone}.ip6.arpa.")),
    );
    // The unspecified address and the loopback.
    zones.push(name_of(IpAddr::V6(Ipv6Addr::UNSPECIFIED)).to_ascii());
    zones.push(name_of(IpAddr::V6(Ipv6Addr::LOCALHOST)).to_ascii());
    zones
}

/// The private network's reverse zone a name belongs to: `None` for any other name. The text is
/// compared, so a label with an escaped dot before a zone counts as inside it, and gets NXDOMAIN,
/// as it would upstream.
pub fn private_zone_of(name: &Name) -> Option<Name> {
    let text = name.to_ascii().to_ascii_lowercase();
    PRIVATE_ZONES
        .iter()
        .filter(|zone| {
            text.strip_suffix(zone.as_str())
                .is_some_and(|before| before.is_empty() || before.ends_with('.'))
        })
        .max_by_key(|zone| zone.len())
        .and_then(|zone| Name::from_ascii(zone).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    #[test]
    fn an_address_and_its_reverse_name_are_each_others() {
        for ip in ["192.168.1.20", "10.0.0.1", "2001:db8::1", "fd00::20", "::1"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert_eq!(address_of(&name_of(ip)), Some(ip), "{ip}");
        }
        assert_eq!(
            name_of("192.168.1.20".parse().unwrap()).to_ascii(),
            "20.1.168.192.in-addr.arpa."
        );
        assert_eq!(
            name_of("2001:db8::1".parse().unwrap()).to_ascii(),
            "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
        assert_eq!(
            address_of(&name("20.1.168.192.IN-ADDR.ARPA.")),
            "192.168.1.20".parse().ok()
        );
        for not in [
            "1.168.192.in-addr.arpa.",
            "020.1.168.192.in-addr.arpa.",
            "256.1.168.192.in-addr.arpa.",
            "a.20.1.168.192.in-addr.arpa.",
            "8.b.d.0.1.0.0.2.ip6.arpa.",
            "nas.lan.",
        ] {
            assert_eq!(address_of(&name(not)), None, "{not}");
        }
    }

    #[test]
    fn the_private_networks_have_zones_of_their_own() {
        let zone = |text: &str| private_zone_of(&name(text)).map(|zone| zone.to_ascii());
        assert_eq!(
            zone("20.1.168.192.in-addr.arpa.").as_deref(),
            Some("168.192.in-addr.arpa.")
        );
        assert_eq!(
            zone("168.192.in-addr.arpa.").as_deref(),
            Some("168.192.in-addr.arpa.")
        );
        // An escaped dot is compared as a dot: the name is inside the zone, as upstream would say.
        assert_eq!(
            zone("a\\.1.168.192.in-addr.arpa.").as_deref(),
            Some("168.192.in-addr.arpa.")
        );
        assert_eq!(
            zone("1.2.20.172.in-addr.arpa.").as_deref(),
            Some("20.172.in-addr.arpa.")
        );
        assert_eq!(
            zone("1.2.100.100.in-addr.arpa.").as_deref(),
            Some("100.100.in-addr.arpa.")
        );
        assert_eq!(
            zone(&name_of("fd00::20".parse().unwrap()).to_ascii()).as_deref(),
            Some("d.f.ip6.arpa.")
        );
        assert_eq!(
            zone(&name_of("fe80::1".parse().unwrap()).to_ascii()).as_deref(),
            Some("8.e.f.ip6.arpa.")
        );
        assert!(zone(&name_of("::1".parse().unwrap()).to_ascii()).is_some());
        for public in [
            "8.8.8.8.in-addr.arpa.",
            "1.2.32.172.in-addr.arpa.",
            "1.2.128.100.in-addr.arpa.",
            "192.in-addr.arpa.",
            "x168.192.in-addr.arpa.",
            "nas.lan.",
        ] {
            assert_eq!(zone(public), None, "{public}");
        }
        assert_eq!(
            zone(&name_of("2606:4700::1111".parse().unwrap()).to_ascii()),
            None
        );
    }
    #[test]
    fn a_name_that_is_not_the_whole_of_an_address_is_none() {
        let v6 = name_of("2001:db8::1".parse().unwrap()).to_ascii();
        let short = v6.split_once('.').unwrap().1.to_string();
        for not in [
            "in-addr.arpa.".to_string(),
            "20.1.168.192.in-addr.example.".to_string(),
            short,
            format!("0.{v6}"),
            format!("10.{}", v6.split_once('.').unwrap().1),
            format!("g.{}", v6.split_once('.').unwrap().1),
        ] {
            assert_eq!(address_of(&name(&not)), None, "{not}");
        }
        assert_eq!(
            address_of(&name(&v6.replace("b.d", "B.D"))),
            "2001:db8::1".parse().ok()
        );
    }

    #[test]
    fn every_network_of_no_one_has_its_zone() {
        let zone = |text: &str| private_zone_of(&name(text)).map(|zone| zone.to_ascii());
        for (inside, of) in [
            ("1.0.0.10.in-addr.arpa.", "10.in-addr.arpa."),
            ("1.0.0.127.in-addr.arpa.", "127.in-addr.arpa."),
            ("1.0.0.0.in-addr.arpa.", "0.in-addr.arpa."),
            ("1.0.254.169.in-addr.arpa.", "254.169.in-addr.arpa."),
            ("1.2.0.192.in-addr.arpa.", "2.0.192.in-addr.arpa."),
            ("1.100.51.198.in-addr.arpa.", "100.51.198.in-addr.arpa."),
            ("1.113.0.203.in-addr.arpa.", "113.0.203.in-addr.arpa."),
            (
                "255.255.255.255.in-addr.arpa.",
                "255.255.255.255.in-addr.arpa.",
            ),
        ] {
            assert_eq!(zone(inside).as_deref(), Some(of), "{inside}");
        }
        for (ip, of) in [
            ("fe90::1", "9.e.f.ip6.arpa."),
            ("fea0::1", "a.e.f.ip6.arpa."),
            ("feb0::1", "b.e.f.ip6.arpa."),
            ("2001:db8::1", "8.b.d.0.1.0.0.2.ip6.arpa."),
        ] {
            let reverse = name_of(ip.parse().unwrap()).to_ascii();
            assert_eq!(zone(&reverse).as_deref(), Some(of), "{ip}");
        }
        let unspecified = name_of("::".parse().unwrap()).to_ascii();
        assert_eq!(zone(&unspecified), Some(unspecified.clone()));
        // The reverse of ::1 is its zone's apex.
        let localhost = name_of("::1".parse().unwrap()).to_ascii();
        assert_eq!(zone(&localhost), Some(localhost.clone()));
    }
}
