//! The plugins: each asks a router, every so often, for the hosts it knows, and tells the
//! discovery. A router sees the hosts of links this machine is not on.
//!
//! What a plugin reads is a [`Report`]: the neighbors of the router, which are hosts seen, and
//! its DHCP leases, which find nobody, as a lease lists an address whether its host is there
//! or not: a lease says more of an address something else found, and names its host. With
//! `own_addresses`, it has the router's own addresses too, each at the MAC of its interface,
//! and the IPv6 networks they are in, which are those of the router's links.

pub mod mikrotik;
pub mod own;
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
    /// The router's own addresses, at the MACs of their interfaces, all of them: none, when they
    /// were not read, without `own_addresses` or when the router refused them. Then the last
    /// ones stay for their lifetime, as neighbors do when a reading fails.
    pub own: Option<Vec<Neighbor>>,
    /// The IPv6 networks of the router's own interfaces, all of them, read with its own
    /// addresses: none, when those were not read.
    pub networks: Option<Vec<discovery::Listed>>,
    /// What the reading could not tell, as an interface whose addresses are left out: said in
    /// the plugin's status, and logged when it changes.
    pub notes: Vec<String>,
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

/// The types of plugin that read the router's own addresses, with `own_addresses`: UniFi's
/// reads a controller, not its gateway.
pub const OWN_ADDRESSES: &[&str] = &["linux", "freebsd", "mikrotik"];

impl Settings {
    /// The file of the private key its SSH login has, read once at the start.
    pub fn identity_file_mut(&mut self) -> Option<&mut values::KeyFile> {
        match self {
            Self::Linux(ssh) | Self::Freebsd(ssh) => ssh.identity_file.as_mut(),
            Self::Mikrotik(_) | Self::Unifi(_) => None,
        }
    }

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

    /// The JSON schema of the settings of the plugin of that type, as [`Settings::read`]
    /// reads them: none, of a name that is no type's.
    pub fn schema(
        kind: &str,
        generator: &mut schemars::SchemaGenerator,
    ) -> Option<schemars::Schema> {
        Some(match kind {
            "linux" | "freebsd" => generator.subschema_for::<ssh::Settings>(),
            "mikrotik" => generator.subschema_for::<mikrotik::Settings>(),
            "unifi" => generator.subschema_for::<unifi::Settings>(),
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

    /// The virtual MACs of `own_addresses`: no two plugins may give the same one, or the
    /// addresses of two routers would be one host's.
    pub fn virtual_macs(&self) -> Vec<discovery::Mac> {
        let own = match self {
            Self::Linux(settings) | Self::Freebsd(settings) => settings.own_addresses.as_ref(),
            Self::Mikrotik(settings) => settings.own_addresses.as_ref(),
            Self::Unifi(_) => None,
        };
        own.map(own::OwnAddresses::macs).unwrap_or_default()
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

pub use discovery::tables::{address, mac};

pub use routers::host_and_port;

/// What a report tells the table of hosts, as that reporter's.
pub fn events(report: Report, by: &Reporter) -> Vec<Event> {
    let mut events = Vec::new();
    let origin = |from| Origin::Reported {
        by: by.clone(),
        from,
        on: None,
    };
    if let Some(networks) = report.networks {
        events.push(Event::Networks {
            by: by.clone(),
            networks,
        });
    }
    for (listing, found) in [
        (Listing::Neighbors, report.neighbors),
        (Listing::Addresses, report.own.unwrap_or_default()),
    ] {
        for neighbor in found {
            events.push(Event::Seen(Sighting {
                mac: neighbor.mac,
                ip: neighbor.ip,
                origin: origin(listing),
                age: Duration::ZERO,
            }));
        }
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
                lifetime: None,
            }));
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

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
            own: Some(vec![Neighbor {
                mac: mac("2:0:0:0:0:1").unwrap(),
                ip: address("2001:db8::1").unwrap(),
            }]),
            networks: Some(vec![discovery::Listed {
                network: discovery::Network::new("2001:db8::".parse().unwrap(), 64).unwrap(),
                interface: "lan".into(),
                mac: mac("2:0:0:0:0:1"),
                advertised: None,
            }]),
            notes: Vec::new(),
        };
        let told: Vec<String> = events(report, &by)
            .into_iter()
            .map(|event| match event {
                Event::Seen(s) => format!("{} at {} {}", s.ip, s.mac, s.origin),
                Event::Name(c) => format!("{} {} {:?}", c.name, c.origin, c.whose),
                Event::Networks { by, networks } => {
                    format!(
                        "{:?} of {}",
                        networks.iter().map(|n| n.network).collect::<Vec<_>>(),
                        by.name
                    )
                }
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(
            told,
            [
                "[2001:db8::/64] of router",
                "2001:db8::9 at 02:00:00:00:00:09 reported by router from neighbors",
                "2001:db8::1 at 02:00:00:00:00:01 reported by router from addresses",
                "192.168.1.9 at 02:00:00:00:00:09 reported by router from leases",
                "laptop reported by router from leases Mac(02:00:00:00:00:09)",
                "laptop6 reported by router from leases Address(2001:db8::9)",
            ]
        );
    }
}
