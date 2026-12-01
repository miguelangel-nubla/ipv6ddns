//! The plugins: each asks a router, every so often, for the hosts it knows, and tells the
//! discovery. A router sees the hosts of links this machine is not on.
//!
//! What a plugin reads is a [`Report`]: the neighbors of the router, which are hosts seen, and
//! its DHCP leases, which find nobody, as a lease lists an address whether its host is there
//! or not: a lease says more of an address something else found, and names its host.

pub mod mikrotik;
pub mod parse;
mod poll;
pub mod ssh;
pub mod unifi;

use std::net::IpAddr;
use std::time::Duration;

use discovery::{Claim, Event, Listing, Mac, NameOrigin, Origin, Reporter, Sighting, Whose};

pub use poll::{Status, run};

/// What a router knows of the hosts, as read once.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Report {
    pub neighbors: Vec<Neighbor>,
    pub leases: Vec<Lease>,
}

/// A host the router has as a neighbor, and confirmed lately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Neighbor {
    pub mac: Mac,
    pub ip: IpAddr,
}

/// A DHCP lease: what the server gave, and the name its host told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lease {
    /// None, of a lease over IPv6, which is of an identifier that is no MAC.
    pub mac: Option<Mac>,
    pub ip: Option<IpAddr>,
    pub name: Option<String>,
}

/// Why a router could not be read: said after the plugin's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// What reads a router.
#[async_trait::async_trait]
pub trait Source: Send {
    /// Reads the router once. The plugin gives it a time to end in.
    async fn read(&mut self) -> Result<Report, Error>;
}

/// The settings of a plugin, by its type.
#[derive(Clone, Debug)]
pub enum Settings {
    Linux(ssh::Settings),
    Freebsd(ssh::Settings),
    Mikrotik(mikrotik::Settings),
    Unifi(unifi::Settings),
}

/// The types of plugin, as `type:` takes them.
pub const TYPES: &[&str] = &["linux", "freebsd", "mikrotik", "unifi"];

impl Settings {
    /// Reads the settings of the plugin of that type: none, of a name that is no type's. The
    /// type's own settings read them, so what is wrong is said at its key.
    pub fn read<'de, D: serde::Deserializer<'de>>(
        kind: &str,
        settings: D,
    ) -> Option<Result<Self, D::Error>> {
        use serde::Deserialize;
        Some(match kind {
            "linux" => ssh::Settings::deserialize(settings).map(Self::Linux),
            "freebsd" => ssh::Settings::deserialize(settings).map(Self::Freebsd),
            "mikrotik" => mikrotik::Settings::deserialize(settings).map(Self::Mikrotik),
            "unifi" => unifi::Settings::deserialize(settings).map(Self::Unifi),
            _ => return None,
        })
    }

    /// What the settings' types can't say, as two settings that don't go together: said at
    /// its key.
    pub fn check(&self) -> Result<(), String> {
        match self {
            Self::Linux(settings) | Self::Freebsd(settings) => settings.check(),
            Self::Mikrotik(settings) => settings.check(),
            Self::Unifi(settings) => settings.check(),
        }
    }

    /// The type, as `type:` says it.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Linux(_) => "linux",
            Self::Freebsd(_) => "freebsd",
            Self::Mikrotik(_) => "mikrotik",
            Self::Unifi(_) => "unifi",
        }
    }

    /// What reads the router of these settings, for the plugin of that name. It fails when
    /// what it needs of the system can't be had, as its trusted certificates.
    pub fn source(&self, name: &str) -> Result<Box<dyn Source>, String> {
        Ok(match self {
            Self::Linux(settings) => {
                Box::new(ssh::OverSsh::new(name, ssh::System::Linux, settings))
            }
            Self::Freebsd(settings) => {
                Box::new(ssh::OverSsh::new(name, ssh::System::Freebsd, settings))
            }
            Self::Mikrotik(settings) => Box::new(mikrotik::Mikrotik::new(settings)),
            Self::Unifi(settings) => Box::new(unifi::Unifi::new(settings)?),
        })
    }
}

/// The address a router lists, without the interface of the router it may name after a `%`:
/// that is no interface of this machine.
pub fn address(text: &str) -> Option<IpAddr> {
    let ip: IpAddr = text.split('%').next()?.parse().ok()?;
    let ip = ip.to_canonical();
    (!ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback()).then_some(ip)
}

/// The host of an address, and the address with a port: `port`, when it says none. An IPv6
/// address alone has colons and no port, and is written in brackets with one.
pub fn host_and_port(address: &str, port: u16) -> (String, String) {
    let address = address.trim();
    let split = match address.rsplit_once(':') {
        Some((host, said))
            if said.parse::<u16>().is_ok() && (!host.contains(':') || host.ends_with(']')) =>
        {
            Some(host)
        }
        _ => None,
    };
    let bare = |host: &str| {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string()
    };
    match split {
        Some(host) => (bare(host), address.to_string()),
        None => {
            let host = bare(address);
            if host.contains(':') {
                (host.clone(), format!("[{host}]:{port}"))
            } else {
                (host.clone(), format!("{host}:{port}"))
            }
        }
    }
}

/// A MAC as a router lists it: with one digit where a byte starts with a zero, as the BSDs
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

/// What a report tells the table of hosts, as that reporter's.
pub fn events(report: Report, by: &Reporter) -> Vec<Event> {
    let mut events = Vec::new();
    let origin = |from| Origin::Reported {
        by: by.clone(),
        from,
        on: None,
    };
    for neighbor in report.neighbors {
        events.push(Event::Seen(Sighting {
            mac: neighbor.mac,
            ip: neighbor.ip,
            origin: origin(Listing::Neighbors),
            age: Duration::ZERO,
        }));
    }
    for lease in report.leases {
        if let (Some(mac), Some(ip)) = (lease.mac, lease.ip) {
            events.push(Event::Seen(Sighting {
                mac,
                ip,
                origin: origin(Listing::Leases),
                age: Duration::ZERO,
            }));
        }
        let whose = match (lease.mac, lease.ip) {
            (Some(mac), _) => Whose::Mac(mac),
            // The host that has the address, as the neighbors of this or another report tell.
            (None, Some(ip)) => Whose::Address(ip),
            (None, None) => continue,
        };
        if let Some(name) = lease.name {
            events.push(Event::Name(Claim {
                name,
                origin: NameOrigin::Reported {
                    by: by.clone(),
                    from: Some(Listing::Leases),
                },
                whose,
            }));
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mac_is_read_as_any_router_writes_it() {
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
    fn an_address_loses_the_routers_interface() {
        assert_eq!(address("fe80::2%bridge"), "fe80::2".parse().ok());
        assert_eq!(address("::ffff:192.168.1.9"), "192.168.1.9".parse().ok());
        for text in ["ff02::1", "0.0.0.0", "224.0.0.1", "::1", "router"] {
            assert_eq!(address(text), None, "{text}");
        }
    }

    #[test]
    fn a_report_tells_neighbors_as_seen_and_leases_as_what_they_are() {
        let by = Reporter::plugin("router", "linux");
        let report = Report {
            neighbors: vec![Neighbor {
                mac: mac("2:0:0:0:0:9").unwrap(),
                ip: address("2001:db8::9").unwrap(),
            }],
            leases: vec![
                Lease {
                    mac: mac("2:0:0:0:0:9"),
                    ip: address("192.168.1.9"),
                    name: Some("laptop".into()),
                },
                Lease {
                    mac: None,
                    ip: address("2001:db8::9"),
                    name: Some("laptop6".into()),
                },
                Lease {
                    mac: None,
                    ip: None,
                    name: Some("nobody".into()),
                },
            ],
        };
        let told: Vec<String> = events(report, &by)
            .into_iter()
            .map(|event| match event {
                Event::Seen(s) => format!("{} at {} {}", s.ip, s.mac, s.origin),
                Event::Name(c) => format!("{} {} {:?}", c.name, c.origin, c.whose),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(
            told,
            [
                "2001:db8::9 at 02:00:00:00:00:09 reported by router from neighbors",
                "192.168.1.9 at 02:00:00:00:00:09 reported by router from leases",
                "laptop reported by router from leases Mac(02:00:00:00:00:09)",
                "laptop6 reported by router from leases Address(2001:db8::9)",
            ]
        );
    }
}
