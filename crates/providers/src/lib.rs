//! The DNS providers ipv6ddns writes records at.
//!
//! A [`Provider`] is one zone at one provider, with the access to it. It makes a name's records
//! exactly the set it is given, from what the server has now, and returns once the server
//! answers with them: so an update that failed halfway is finished by the next, and the caller
//! needs to remember nothing of what the server has.

pub mod cloudflare;
mod http;
pub mod technitium;
#[cfg(test)]
mod testing;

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
    /// the update before it failed halfway.
    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error>;

    /// Whether [`Provider::set`] takes [`Values::Text`]: only where the provider's API has TXT
    /// records.
    fn writes_text(&self) -> bool {
        false
    }
}

/// The settings of a zone, by its provider.
#[derive(Clone, Debug)]
pub enum Settings {
    Cloudflare(cloudflare::Settings),
    Technitium(technitium::Settings),
}

/// The names of the providers, as `provider:` takes them.
pub const PROVIDERS: &[&str] = &["cloudflare", "technitium"];

impl Settings {
    /// Reads the settings of the provider of that name: none, of a name that is no provider's.
    /// The provider's own type reads them, so what is wrong is said at its key.
    pub fn read<'de, D: serde::Deserializer<'de>>(
        provider: &str,
        settings: D,
    ) -> Option<Result<Self, D::Error>> {
        Some(match provider {
            "cloudflare" => cloudflare::Settings::deserialize(settings).map(Self::Cloudflare),
            "technitium" => technitium::Settings::deserialize(settings).map(Self::Technitium),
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
        })
    }

    /// The zone's name, of a provider whose settings say it: one that asks its server has none
    /// until then.
    pub fn zone(&self) -> Option<&Fqdn> {
        match self {
            Self::Cloudflare(settings) => Some(&settings.zone),
            Self::Technitium(settings) => Some(&settings.zone),
        }
    }

    /// The provider's name, as `provider:` says it.
    pub fn provider(&self) -> &'static str {
        match self {
            Self::Cloudflare(_) => "cloudflare",
            Self::Technitium(_) => "technitium",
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
