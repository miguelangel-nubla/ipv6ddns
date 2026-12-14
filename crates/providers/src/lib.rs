//! The DNS providers ipv6ddns writes records at.
//!
//! A [`Provider`] is one zone at one provider, with the access to it. It makes a name's records
//! exactly the set it is given, from what the server has now, and returns once the server
//! answers with them, and reads them back: so an update that failed halfway is finished by the
//! next, a server that took a change and didn't make it is an error, and the caller needs to
//! remember nothing of what the server has.

pub mod adguardhome;
pub mod cloudflare;
pub mod desec;
pub mod digitalocean;
pub mod duckdns;
pub mod gandi;
pub mod gravity;
pub mod hetzner;
mod http;
pub mod mikrotik;
pub mod openwrt;
pub mod opnsense;
pub mod ovh;
pub mod pfsense;
pub mod pihole;
pub mod porkbun;
mod records;
pub mod rfc2136;
pub mod route53;
pub mod technitium;
#[cfg(test)]
mod testing;
pub mod unifi;
pub mod windows;

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use values::Fqdn;

pub use http::Http;

/// The records a name is to have, of one kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Values {
    /// Its addresses: its A and its AAAA records are exactly these. None removes them all.
    Addresses(BTreeSet<IpAddr>),
    /// Its TXT records, as the challenge of a certificate is.
    Text(BTreeSet<String>),
}

/// Why a provider did not do what it was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    message: String,
    /// How long the provider asked to be left alone, when it did.
    pub retry_after: Option<Duration>,
}

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            retry_after: None,
        }
    }

    /// The error with what was being done before it: `reading the records of nas.lan: ...`.
    #[must_use]
    pub fn while_doing(self, what: impl fmt::Display) -> Self {
        Self {
            message: format!("{what}: {}", self.message),
            retry_after: self.retry_after,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Error {}

/// One zone at one provider.
#[async_trait]
pub trait Provider: Send + Sync {
    /// The zone's name. Most know it from their settings; one that must ask its server for it
    /// asks here, and the caller waits and asks again when that fails.
    async fn zone(&self) -> Result<Fqdn, Error>;

    /// Makes the records of `name`, of the kind of `values`, exactly `values`: it adds the
    /// missing ones and removes the others. It returns once the change is applied, also when
    /// the update before it failed halfway. What it changed is read back: records other than
    /// `values` after it are an error, as of a write that failed, which says what the provider
    /// has.
    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error>;

    /// Whether [`Provider::set`] takes [`Values::Text`]: only where the provider's API has TXT
    /// records.
    fn writes_text(&self) -> bool {
        false
    }

    /// The values of the TXT records `name` has now, as [`Values::Text`] has them: so that a
    /// caller that adds or removes one value keeps the others. None, of a provider whose API
    /// can't read them.
    async fn texts(&self, _name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        Ok(None)
    }
}

/// The settings of a zone, by its provider.
#[derive(Clone, Debug)]
pub enum Settings {
    AdGuardHome(adguardhome::Settings),
    Cloudflare(cloudflare::Settings),
    Gravity(gravity::Settings),
    PiHole(pihole::Settings),
    Mikrotik(mikrotik::Settings),
    OpenWrt(openwrt::Settings),
    Opnsense(opnsense::Settings),
    Pfsense(pfsense::Settings),
    Rfc2136(rfc2136::Settings),
    Route53(route53::Settings),
    Unifi(unifi::Settings),
    Windows(windows::Settings),
    Desec(desec::Settings),
    DigitalOcean(digitalocean::Settings),
    DuckDns(duckdns::Settings),
    Gandi(gandi::Settings),
    Hetzner(hetzner::Settings),
    Ovh(ovh::Settings),
    Porkbun(porkbun::Settings),
    Technitium(technitium::Settings),
}

/// The names of the providers, as `provider:` takes them.
pub const PROVIDERS: &[&str] = &[
    "adguardhome",
    "cloudflare",
    "desec",
    "digitalocean",
    "duckdns",
    "gandi",
    "gravity",
    "hetzner",
    "mikrotik",
    "openwrt",
    "opnsense",
    "ovh",
    "pfsense",
    "pihole",
    "porkbun",
    "rfc2136",
    "route53",
    "technitium",
    "unifi",
    "windows",
];

impl Settings {
    /// The file of the private key its SSH login has, read once at the start.
    pub fn identity_file_mut(&mut self) -> Option<&mut values::KeyFile> {
        match self {
            Self::OpenWrt(openwrt) => openwrt.identity_file.as_mut(),
            Self::Windows(windows) => windows.identity_file.as_mut(),
            _ => None,
        }
    }

    /// Reads the settings of the provider of that name: none, of a name that is no provider's.
    /// The provider's own type reads them, so what is wrong is said at its key.
    pub fn read<'de, D: serde::Deserializer<'de>>(
        provider: &str,
        settings: D,
    ) -> Option<Result<Self, D::Error>> {
        Some(match provider {
            "cloudflare" => cloudflare::Settings::deserialize(settings).map(Self::Cloudflare),
            "adguardhome" => adguardhome::Settings::deserialize(settings).map(Self::AdGuardHome),
            "gravity" => gravity::Settings::deserialize(settings).map(Self::Gravity),
            "pihole" => pihole::Settings::deserialize(settings).map(Self::PiHole),
            "mikrotik" => mikrotik::Settings::deserialize(settings).map(Self::Mikrotik),
            "openwrt" => openwrt::Settings::deserialize(settings).map(Self::OpenWrt),
            "opnsense" => opnsense::Settings::deserialize(settings).map(Self::Opnsense),
            "pfsense" => pfsense::Settings::deserialize(settings).map(Self::Pfsense),
            "rfc2136" => rfc2136::Settings::deserialize(settings).map(Self::Rfc2136),
            "route53" => route53::Settings::deserialize(settings).map(Self::Route53),
            "unifi" => unifi::Settings::deserialize(settings).map(Self::Unifi),
            "windows" => windows::Settings::deserialize(settings).map(Self::Windows),
            "desec" => desec::Settings::deserialize(settings).map(Self::Desec),
            "digitalocean" => digitalocean::Settings::deserialize(settings).map(Self::DigitalOcean),
            "duckdns" => duckdns::Settings::deserialize(settings).map(Self::DuckDns),
            "gandi" => gandi::Settings::deserialize(settings).map(Self::Gandi),
            "hetzner" => hetzner::Settings::deserialize(settings).map(Self::Hetzner),
            "ovh" => ovh::Settings::deserialize(settings).map(Self::Ovh),
            "porkbun" => porkbun::Settings::deserialize(settings).map(Self::Porkbun),
            "technitium" => technitium::Settings::deserialize(settings).map(Self::Technitium),
            _ => return None,
        })
    }

    /// The JSON schema of the settings of the provider of that name, as [`Settings::read`]
    /// reads them: none, of a name that is no provider's.
    pub fn schema(
        provider: &str,
        generator: &mut schemars::SchemaGenerator,
    ) -> Option<schemars::Schema> {
        Some(match provider {
            "adguardhome" => generator.subschema_for::<adguardhome::Settings>(),
            "cloudflare" => generator.subschema_for::<cloudflare::Settings>(),
            "desec" => generator.subschema_for::<desec::Settings>(),
            "digitalocean" => generator.subschema_for::<digitalocean::Settings>(),
            "duckdns" => generator.subschema_for::<duckdns::Settings>(),
            "gandi" => generator.subschema_for::<gandi::Settings>(),
            "gravity" => generator.subschema_for::<gravity::Settings>(),
            "hetzner" => generator.subschema_for::<hetzner::Settings>(),
            "mikrotik" => generator.subschema_for::<mikrotik::Settings>(),
            "openwrt" => generator.subschema_for::<openwrt::Settings>(),
            "opnsense" => generator.subschema_for::<opnsense::Settings>(),
            "ovh" => generator.subschema_for::<ovh::Settings>(),
            "pfsense" => generator.subschema_for::<pfsense::Settings>(),
            "pihole" => generator.subschema_for::<pihole::Settings>(),
            "porkbun" => generator.subschema_for::<porkbun::Settings>(),
            "rfc2136" => generator.subschema_for::<rfc2136::Settings>(),
            "route53" => generator.subschema_for::<route53::Settings>(),
            "technitium" => generator.subschema_for::<technitium::Settings>(),
            "unifi" => generator.subschema_for::<unifi::Settings>(),
            "windows" => generator.subschema_for::<windows::Settings>(),
            _ => return None,
        })
    }

    /// The provider of these settings. It fails on what the settings' types can't say, as two
    /// settings that don't go together.
    pub fn build(&self, http: &Http) -> Result<Arc<dyn Provider>, String> {
        Ok(match self {
            Self::Cloudflare(settings) => {
                Arc::new(cloudflare::Cloudflare::new(settings.clone(), http.clone())?)
            }
            Self::Technitium(settings) => {
                Arc::new(technitium::Technitium::new(settings.clone(), http.clone())?)
            }
            Self::AdGuardHome(settings) => Arc::new(adguardhome::AdGuardHome::new(
                settings.clone(),
                http.clone(),
            )?),
            Self::Gravity(settings) => {
                Arc::new(gravity::Gravity::new(settings.clone(), http.clone())?)
            }
            Self::PiHole(settings) => {
                Arc::new(pihole::PiHole::new(settings.clone(), http.clone())?)
            }
            Self::Opnsense(settings) => {
                Arc::new(opnsense::Opnsense::new(settings.clone(), http.clone())?)
            }
            Self::Pfsense(settings) => {
                Arc::new(pfsense::Pfsense::new(settings.clone(), http.clone())?)
            }
            Self::Mikrotik(settings) => Arc::new(mikrotik::Mikrotik::new(settings.clone())?),
            Self::OpenWrt(settings) => Arc::new(openwrt::OpenWrt::new(settings.clone())?),
            Self::Rfc2136(settings) => Arc::new(rfc2136::Rfc2136::new(settings.clone())?),
            Self::Route53(settings) => {
                Arc::new(route53::Route53::new(settings.clone(), http.clone())?)
            }
            Self::Unifi(settings) => Arc::new(unifi::Unifi::new(settings.clone())?),
            Self::Windows(settings) => Arc::new(windows::Windows::new(settings.clone())?),
            Self::Desec(settings) => Arc::new(desec::Desec::new(settings.clone(), http.clone())?),
            Self::DigitalOcean(settings) => Arc::new(digitalocean::DigitalOcean::new(
                settings.clone(),
                http.clone(),
            )?),
            Self::DuckDns(settings) => {
                Arc::new(duckdns::DuckDns::new(settings.clone(), http.clone())?)
            }
            Self::Gandi(settings) => Arc::new(gandi::Gandi::new(settings.clone(), http.clone())?),
            Self::Hetzner(settings) => {
                Arc::new(hetzner::Hetzner::new(settings.clone(), http.clone())?)
            }
            Self::Ovh(settings) => Arc::new(ovh::Ovh::new(settings.clone(), http.clone())?),
            Self::Porkbun(settings) => {
                Arc::new(porkbun::Porkbun::new(settings.clone(), http.clone())?)
            }
        })
    }

    /// The zone's name, of a provider whose settings say it: one that asks its server has none
    /// until then.
    pub fn zone(&self) -> Option<&Fqdn> {
        match self {
            Self::Cloudflare(settings) => Some(&settings.zone),
            Self::Technitium(settings) => Some(&settings.zone),
            Self::AdGuardHome(settings) => Some(&settings.zone),
            Self::Gravity(settings) => Some(&settings.zone),
            Self::PiHole(settings) => Some(&settings.zone),
            Self::Mikrotik(settings) => Some(&settings.zone),
            Self::OpenWrt(settings) => Some(&settings.zone),
            Self::Opnsense(settings) => Some(&settings.zone),
            Self::Pfsense(settings) => Some(&settings.zone),
            Self::Rfc2136(settings) => Some(&settings.zone),
            Self::Unifi(settings) => Some(&settings.zone),
            Self::Windows(settings) => Some(&settings.zone),
            Self::Desec(settings) => Some(&settings.zone),
            Self::DigitalOcean(settings) => Some(&settings.zone),
            Self::Gandi(settings) => Some(&settings.zone),
            Self::Hetzner(settings) => Some(&settings.zone),
            Self::Ovh(settings) => Some(&settings.zone),
            Self::Porkbun(settings) => Some(&settings.zone),
            // Its names are all of Duck DNS's own zone, which the provider tells.
            Self::DuckDns(_) => None,
            // Its zone is told by an identifier, and its name asked of Route 53.
            Self::Route53(_) => None,
        }
    }

    /// The provider's name, as `provider:` says it.
    pub fn provider(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "cloudflare",
            Self::Technitium(_) => "technitium",
            Self::AdGuardHome(_) => "adguardhome",
            Self::Gravity(_) => "gravity",
            Self::PiHole(_) => "pihole",
            Self::Mikrotik(_) => "mikrotik",
            Self::OpenWrt(_) => "openwrt",
            Self::Opnsense(_) => "opnsense",
            Self::Pfsense(_) => "pfsense",
            Self::Rfc2136(_) => "rfc2136",
            Self::Route53(_) => "route53",
            Self::Unifi(_) => "unifi",
            Self::Windows(_) => "windows",
            Self::Desec(_) => "desec",
            Self::DigitalOcean(_) => "digitalocean",
            Self::DuckDns(_) => "duckdns",
            Self::Gandi(_) => "gandi",
            Self::Hetzner(_) => "hetzner",
            Self::Ovh(_) => "ovh",
            Self::Porkbun(_) => "porkbun",
        }
    }
}

/// The address records of a kind, as providers name them: `A` or `AAAA`.
pub(crate) fn record_type(address: IpAddr) -> &'static str {
    match address {
        IpAddr::V4(_) => "A",
        IpAddr::V6(_) => "AAAA",
    }
}

/// The address a provider wrote, in one form: an IPv4 one written as IPv6 is the IPv4 one, and
/// an IPv6 one is told from another however its zeros are written.
pub(crate) fn parse_address(text: &str) -> Option<IpAddr> {
    text.trim()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_read_in_one_form() {
        let v4: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(parse_address("::ffff:192.0.2.1"), Some(v4));
        assert_eq!(parse_address(" 192.0.2.1\n"), Some(v4));
        assert_eq!(
            parse_address("2001:0db8:0000::0001"),
            parse_address("2001:db8::1")
        );
        assert_eq!(parse_address("2001:DB8::1"), parse_address("2001:db8::1"));
        assert_eq!(parse_address("nas.lan"), None);
        assert_eq!(parse_address(""), None);
    }

    #[test]
    fn every_provider_refuses_a_key_it_does_not_know() {
        for provider in PROVIDERS {
            let settings = serde_json::json!({"tll": "5m"});
            let error = Settings::read(provider, settings)
                .unwrap_or_else(|| panic!("{provider} is read"))
                .err()
                .unwrap_or_else(|| panic!("{provider} takes tll"))
                .to_string();
            assert!(error.contains("unknown field `tll`"), "{provider}: {error}");
        }
    }
}
