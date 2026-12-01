//! A network: an address and how many of its bits are the network's.

use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A network, as `2001:db8::/32` or `192.168.1.0/24`. An address alone is the network of that
/// one address.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Prefix {
    address: IpAddr,
    length: u8,
}

/// Why a text is not a network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsePrefixError(String);

impl fmt::Display for ParsePrefixError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ParsePrefixError {}

impl Prefix {
    /// The network of `length` bits that `address` is in. None, with more bits than the
    /// address has.
    pub fn new(address: IpAddr, length: u8) -> Option<Self> {
        let address = address.to_canonical();
        let bits = match address {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        (length <= bits).then(|| Self {
            address: mask(address, length),
            length,
        })
    }

    /// The network's first address.
    pub fn address(&self) -> IpAddr {
        self.address
    }

    pub fn length(&self) -> u8 {
        self.length
    }

    /// Whether the address is in the network: one of the other family never is.
    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        address.is_ipv4() == self.address.is_ipv4() && mask(address, self.length) == self.address
    }
}

/// The address with only its first `length` bits.
fn mask(address: IpAddr, length: u8) -> IpAddr {
    match address {
        IpAddr::V4(v4) => IpAddr::V4(
            (v4.to_bits() & u32::MAX.checked_shl(32 - u32::from(length)).unwrap_or(0)).into(),
        ),
        IpAddr::V6(v6) => IpAddr::V6(
            (v6.to_bits() & u128::MAX.checked_shl(128 - u32::from(length)).unwrap_or(0)).into(),
        ),
    }
}

impl FromStr for Prefix {
    type Err = ParsePrefixError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let wrong = || {
            ParsePrefixError(format!(
                "{text:?} is not a network: write an address and the length of its prefix, as 2001:db8::/32 or 192.168.1.0/24"
            ))
        };
        let (address, length) = match text.split_once('/') {
            Some((address, length)) => (address, Some(length)),
            None => (text, None),
        };
        let address: IpAddr = address.parse().map_err(|_| wrong())?;
        let length = match length {
            Some(length) => length
                .parse()
                .ok()
                .filter(|_| length.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(wrong)?,
            None if address.is_ipv4() => 32,
            None => 128,
        };
        Self::new(address, length).ok_or_else(wrong)
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.length)
    }
}

impl fmt::Debug for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl Serialize for Prefix {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Prefix {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix(text: &str) -> Prefix {
        text.parse().unwrap()
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_network_has_the_addresses_of_its_prefix() {
        let net = prefix("2001:db8:1::/48");
        assert!(net.contains(ip("2001:db8:1:ffff::1")));
        assert!(!net.contains(ip("2001:db8:2::1")));
        assert!(!net.contains(ip("192.168.1.1")), "of the other family");
        let lan = prefix("192.168.1.77/24");
        assert_eq!(
            lan.to_string(),
            "192.168.1.0/24",
            "its bits past the prefix are not the network's"
        );
        assert!(lan.contains(ip("192.168.1.200")) && !lan.contains(ip("192.168.2.1")));
        assert!(
            lan.contains(ip("::ffff:192.168.1.9")),
            "an IPv4 address written as IPv6"
        );
    }

    #[test]
    fn every_length_from_none_to_all() {
        assert!(prefix("::/0").contains(ip("2001:db8::1")));
        assert!(prefix("0.0.0.0/0").contains(ip("8.8.8.8")));
        assert!(prefix("2001:db8::1/128").contains(ip("2001:db8::1")));
        assert!(
            !prefix("2001:db8::1").contains(ip("2001:db8::2")),
            "an address alone is itself alone"
        );
        assert_eq!(prefix("10.0.0.1").length(), 32);
    }

    #[test]
    fn what_is_no_network_is_refused_with_what_to_write() {
        for text in [
            "",
            "lan",
            "2001:db8::/129",
            "192.168.1.0/33",
            "192.168.1.0/",
            "192.168.1.0/+8",
            "192.168.1.0/2 4",
            "/24",
            "1.2.3/8",
        ] {
            let error = text.parse::<Prefix>().unwrap_err().to_string();
            assert!(
                error.contains("as 2001:db8::/32 or 192.168.1.0/24"),
                "{text:?}: {error}"
            );
        }
    }
}
