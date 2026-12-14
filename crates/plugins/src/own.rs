//! A router's own addresses: each at its interface's MAC, as the router's neighbors see it, or at a
//! virtual MAC the configuration gives an interface that has none, such as WireGuard or PPPoE.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use discovery::Mac;
use serde::Deserialize;

use crate::{Neighbor, mac};

/// The router's own addresses, read along with its neighbors. Each appears as a host at its
/// interface's MAC, which a task selects by `mac` like any other host.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OwnAddresses {
    /// Whether to read the router's own addresses. An address the router no longer lists is removed
    /// at once.
    pub enabled: bool,
    /// A MAC for each interface that has none, such as WireGuard or PPPoE, by interface name; the
    /// interface's addresses are placed at that MAC. Use a locally administered MAC, such as
    /// `02:00:00:00:00:01`, so it matches no real device.
    #[serde(default)]
    pub virtual_macs: BTreeMap<String, String>,
}

impl OwnAddresses {
    /// What the types can't express: reported at its key, under `own_addresses`.
    pub fn check(&self) -> Result<(), String> {
        let mut seen: BTreeMap<Mac, &str> = BTreeMap::new();
        for (interface, text) in &self.virtual_macs {
            let at = format!("own_addresses.virtual_macs.{interface}");
            let Some(virtual_mac) = mac(text).filter(|m| !m.is_zero()) else {
                return Err(format!(
                    "{at}: {text:?} is not a host's MAC: write six bytes, such as 02:00:00:00:00:01"
                ));
            };
            if !virtual_mac.is_local() {
                return Err(format!(
                    "{at}: {virtual_mac} is a manufacturer's MAC, which a real device may have: write a locally administered one, with the bit 0x02 set in its first byte, such as 02:00:00:00:00:01"
                ));
            }
            if let Some(other) = seen.insert(virtual_mac, interface) {
                return Err(format!(
                    "{at}: {virtual_mac} is also the MAC of {other}: give each interface its own"
                ));
            }
        }
        if !self.enabled && !self.virtual_macs.is_empty() {
            return Err("own_addresses.enabled: it is false, so virtual_macs has no effect: write enabled: true, or leave virtual_macs out".into());
        }
        Ok(())
    }

    /// The virtual MACs, which no other plugin may give.
    pub fn macs(&self) -> Vec<Mac> {
        self.virtual_macs
            .values()
            .filter_map(|text| mac(text))
            .collect()
    }
}

/// An address the router lists: on an interface, with the interface's MAC when it has one. The
/// readers leave out what the router doesn't use: addresses marked invalid or disabled, ones still
/// in duplicate detection, and the loopback's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    pub interface: String,
    pub mac: Option<Mac>,
    pub ip: IpAddr,
    /// How many of its bits are the network's, when the router says.
    pub prefix_len: Option<u8>,
    /// Whether the router advertises its network on the link, when it says.
    pub advertised: Option<bool>,
}

/// What the router's own addresses give.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Assigned {
    /// The addresses at their MACs.
    pub addresses: Vec<Neighbor>,
    /// The IPv6 networks of the router's interfaces, each once per interface: of every interface,
    /// including one without a MAC, whose addresses are left out.
    pub networks: Vec<discovery::Listed>,
    /// What couldn't be determined: an interface with neither a MAC nor a virtual one, whose
    /// addresses are left out, or one given a virtual MAC that has its own, which is used instead.
    pub notes: Vec<String>,
}

/// The addresses at their MACs, the networks they are in, and what couldn't be determined.
pub fn assign(listed: Vec<Listed>, settings: &OwnAddresses) -> Assigned {
    let mut addresses = Vec::new();
    let mut networks: Vec<discovery::Listed> = Vec::new();
    let mut without: BTreeMap<String, Vec<IpAddr>> = BTreeMap::new();
    let mut needless: BTreeSet<String> = BTreeSet::new();
    for Listed {
        interface,
        mac,
        ip,
        prefix_len,
        advertised,
    } in listed
    {
        let given = settings
            .virtual_macs
            .get(&interface)
            .and_then(|m| crate::mac(m));
        if let Some(network) =
            prefix_len.and_then(|length| discovery::Network::of_address(ip, length))
        {
            match networks
                .iter_mut()
                .find(|n| n.network == network && *n.interface == *interface)
            {
                // Of two addresses in one network, if one is advertised, the network is.
                Some(before) => before.advertised = before.advertised.max(advertised),
                None => networks.push(discovery::Listed {
                    network,
                    interface: interface.as_str().into(),
                    mac: mac.or(given),
                    advertised,
                }),
            }
        }
        let at = match (mac, given) {
            (Some(mac), given) => {
                if given.is_some() {
                    needless.insert(format!(
                        "own_addresses.virtual_macs.{interface}: the interface has its own MAC, {mac}, which is used instead: leave it out"
                    ));
                }
                mac
            }
            (None, Some(given)) => given,
            (None, None) => {
                without.entry(interface).or_default().push(ip);
                continue;
            }
        };
        if !addresses
            .iter()
            .any(|n: &Neighbor| n.ip == ip && n.mac == at)
        {
            addresses.push(Neighbor { mac: at, ip });
        }
    }
    let mut notes: Vec<String> = needless.into_iter().collect();
    for (interface, ips) in without {
        let ips: Vec<String> = ips.iter().map(ToString::to_string).collect();
        notes.push(format!(
            "interface {interface} has no MAC, so its addresses are left out ({}): give it one in own_addresses.virtual_macs to report them",
            ips.join(", ")
        ));
    }
    Assigned {
        addresses,
        networks,
        notes,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(virtual_macs: &[(&str, &str)]) -> OwnAddresses {
        OwnAddresses {
            enabled: true,
            virtual_macs: virtual_macs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    fn listed(interface: &str, mac: Option<&str>, ip: &str) -> Listed {
        Listed {
            interface: interface.into(),
            mac: mac.and_then(crate::mac),
            ip: ip.parse().unwrap(),
            prefix_len: None,
            advertised: None,
        }
    }

    #[test]
    fn virtual_macs_are_local_unicast_and_each_its_own() {
        assert!(settings(&[("wg0", "02:00:00:00:00:01")]).check().is_ok());
        for (bad, says) in [
            ("nonsense", "is not a host's MAC"),
            ("00:11:22:33:44:55", "locally administered"),
            ("03:00:00:00:00:01", "is not a host's MAC"),
        ] {
            let error = settings(&[("wg0", bad)]).check().unwrap_err();
            assert!(
                error.starts_with("own_addresses.virtual_macs.wg0: "),
                "{error}"
            );
            assert!(error.contains(says), "{error}");
        }
        let twice = settings(&[("wg0", "02:00:00:00:00:01"), ("wg1", "02:00:00:00:00:01")]);
        assert!(
            twice
                .check()
                .unwrap_err()
                .contains("is also the MAC of wg0")
        );
        let mut off = settings(&[("wg0", "02:00:00:00:00:01")]);
        off.enabled = false;
        assert!(
            off.check()
                .unwrap_err()
                .starts_with("own_addresses.enabled: ")
        );
    }

    #[test]
    fn the_ipv6_addresses_tell_the_networks_of_their_interfaces_each_once() {
        let of = |interface: &str, mac: Option<&str>, ip: &str, length, advertised| Listed {
            prefix_len: length,
            advertised,
            ..listed(interface, mac, ip)
        };
        let lan = Some("00:11:22:33:44:55");
        let assigned = assign(
            vec![
                of("lan", lan, "2001:db8:1::1", Some(64), Some(false)),
                of("lan", lan, "2001:db8:1::2", Some(64), Some(true)),
                of("lan", lan, "192.168.1.1", Some(24), None),
                // No network: a bare address, and one whose length isn't given.
                of("lan", lan, "2001:db8:2::1", Some(128), None),
                of("lan", lan, "2001:db8:3::1", None, None),
                // An interface with no MAC: its network is reported, but not its address.
                of("wg0", None, "fd00:9::1", Some(64), None),
                of("wg1", None, "fd00:a::1", Some(64), None),
            ],
            &settings(&[("wg1", "02:00:00:00:00:01")]),
        );
        let told: Vec<String> = assigned
            .networks
            .iter()
            .map(|n| {
                format!(
                    "{} {} {:?} {:?}",
                    n.network,
                    n.interface,
                    n.mac.map(|m| m.to_string()),
                    n.advertised
                )
            })
            .collect();
        assert_eq!(
            told,
            [
                r#"2001:db8:1::/64 lan Some("00:11:22:33:44:55") Some(true)"#,
                "fd00:9::/64 wg0 None None",
                r#"fd00:a::/64 wg1 Some("02:00:00:00:00:01") None"#,
            ]
        );
    }

    #[test]
    fn each_address_is_at_its_interfaces_mac_or_its_virtual_one() {
        let Assigned {
            addresses, notes, ..
        } = assign(
            vec![
                listed("lan", Some("00:11:22:33:44:55"), "2001:db8::1"),
                listed("lan", Some("00:11:22:33:44:55"), "192.168.1.1"),
                listed("wg0", None, "fd00:9::1"),
                listed("pppoe", None, "2001:db8:ff::1"),
                listed("pppoe", None, "198.51.100.7"),
                listed("ether1", Some("00:11:22:33:44:56"), "2001:db8:1::1"),
            ],
            &settings(&[
                ("wg0", "02:00:00:00:00:01"),
                ("ether1", "02:00:00:00:00:02"),
            ]),
        );
        let told: Vec<String> = addresses
            .iter()
            .map(|n| format!("{} {}", n.ip, n.mac))
            .collect();
        assert_eq!(
            told,
            [
                "2001:db8::1 00:11:22:33:44:55",
                "192.168.1.1 00:11:22:33:44:55",
                "fd00:9::1 02:00:00:00:00:01",
                "2001:db8:1::1 00:11:22:33:44:56",
            ]
        );
        assert_eq!(
            notes,
            [
                "own_addresses.virtual_macs.ether1: the interface has its own MAC, 00:11:22:33:44:56, which is used instead: leave it out",
                "interface pppoe has no MAC, so its addresses are left out (2001:db8:ff::1, 198.51.100.7): give it one in own_addresses.virtual_macs to report them",
            ]
        );
    }
}
