//! The sources: addresses that the discovery can't find on the network, as the public IPv4
//! address of a connection. Each is asked every so often, and what it answers is given to the
//! names of the tasks that name it.
//!
//! What a source last answered stays until an answer takes its place, so that a service that
//! fails for a while, however long, doesn't remove a name's records: see [`Kept`]. Nothing of a
//! source expires by time, as of a source of Home Assistant's: see [`homeassistant`]. A push
//! source alone may have a lifetime: see [`push`].

mod dns;
pub mod homeassistant;
mod http;
pub mod push;
mod remember;
mod run;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::time::Duration;

use serde::Deserialize;
use values::Span;

pub use push::Push;
pub use remember::Remembered;
pub use run::{Status, Waiting, run};

/// What asking a source gave: the addresses it told, and what went wrong, if something did.
/// Both, of one that told some and failed for others, as for one family of two.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Outcome {
    pub addresses: BTreeSet<IpAddr>,
    pub error: Option<String>,
}

impl Outcome {
    pub fn failed(error: impl Into<String>) -> Self {
        Self {
            addresses: BTreeSet::new(),
            error: Some(error.into()),
        }
    }
}

/// What is asked for addresses.
#[async_trait::async_trait]
pub trait Source: Send {
    /// Asks once, within that time.
    async fn ask(&mut self, within: Duration) -> Outcome;
}

/// The addresses a source told, until an answer takes their place: none expires by time.
///
/// - **An answer without an error** is all there is: an address it no longer has goes at once.
/// - **An answer with an error** takes the place of what it had of each family it told an
///   address of, and keeps what it had of the others: those are the families it could not
///   tell, as one of two that failed. An answer with an error and no address keeps all it had.
#[derive(Debug, Default)]
pub struct Kept {
    addresses: BTreeSet<IpAddr>,
}

impl Kept {
    /// Takes in an answer. It returns whether the addresses changed.
    pub fn take(&mut self, outcome: &Outcome) -> bool {
        let before = self.addresses.clone();
        if outcome.error.is_none() {
            self.addresses.clone_from(&outcome.addresses);
        } else {
            let told = |v6: bool| outcome.addresses.iter().any(|ip| ip.is_ipv6() == v6);
            let (v4, v6) = (told(false), told(true));
            self.addresses
                .retain(|ip| if ip.is_ipv6() { !v6 } else { !v4 });
            self.addresses.extend(&outcome.addresses);
        }
        self.addresses != before
    }

    /// The addresses it has.
    pub fn addresses(&self) -> &BTreeSet<IpAddr> {
        &self.addresses
    }
}

/// The families a source asks about.
fn default_families() -> Vec<u8> {
    vec![4]
}

/// The network's public address, as a service of the web tells it: asked over each family.
/// What it told of a family stays while it can't tell it, however long.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Http {
    /// The families asked about, each `4` or `6`: IPv4 alone, without it.
    #[serde(default = "default_families")]
    pub family: Vec<u8>,
    /// The URLs that answer with the address of whoever asks, as text, tried in turn: three
    /// public services, without it.
    #[serde(default)]
    pub urls: Vec<String>,
    /// How often it is asked. Default: 5m.
    #[serde(default)]
    pub every: Option<Span>,
    /// Whether what it told is kept in `source-<name>.json` of `state_dir`, so that a restart
    /// has it at once, before it tells it again. Off by default: the file is written when the
    /// addresses change.
    #[serde(default)]
    pub remember: bool,
}

/// The network's public address, as a public resolver tells it: asked directly, over each
/// family. What it told of a family stays while it can't tell it, however long.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Dns {
    /// The families asked about, each `4` or `6`: IPv4 alone, without it.
    #[serde(default = "default_families")]
    pub family: Vec<u8>,
    /// How often it is asked. Default: 5m.
    #[serde(default)]
    pub every: Option<Span>,
    /// Whether what it told is kept in `source-<name>.json` of `state_dir`, so that a restart
    /// has it at once, before it tells it again. Off by default: the file is written when the
    /// addresses change.
    #[serde(default)]
    pub remember: bool,
}

/// The addresses in the state of an entity of Home Assistant's, or of its attribute. They
/// stay until a new state takes their place, however long Home Assistant is away.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct HomeAssistant {
    /// The entity, as `sensor.router_wan_ip`.
    pub entity: String,
    /// Its attribute that has the addresses: its state, without it.
    #[serde(default)]
    pub attribute: Option<String>,
    /// Whether what it told is kept in `source-<name>.json` of `state_dir`, so that a restart
    /// has it at once, before it tells it again. Off by default: the file is written when the
    /// addresses change.
    #[serde(default)]
    pub remember: bool,
}

/// Addresses written here: with a task that takes them, a name of fixed addresses, at a
/// provider or in a zone of the resolver.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Static {
    /// The addresses, which never change.
    pub addresses: Vec<String>,
}

/// The settings of a source, by its type.
#[derive(Clone, Debug)]
pub enum Settings {
    Static(Static),
    Http(Http),
    Dns(Dns),
    Push(push::Settings),
    HomeAssistant(HomeAssistant),
}

/// The types of source, as `type:` takes them.
pub const TYPES: &[&str] = &["static", "http", "dns", "push", "homeassistant"];

const EVERY: Duration = Duration::from_secs(300);

impl Settings {
    /// Reads the settings of the source of that type: none, of a name that is no type's.
    pub fn read<'de, D: serde::Deserializer<'de>>(
        kind: &str,
        settings: D,
    ) -> Option<Result<Self, D::Error>> {
        Some(match kind {
            "static" => Static::deserialize(settings).map(Self::Static),
            "http" => Http::deserialize(settings).map(Self::Http),
            "dns" => Dns::deserialize(settings).map(Self::Dns),
            "push" => push::Settings::deserialize(settings).map(Self::Push),
            "homeassistant" => HomeAssistant::deserialize(settings).map(Self::HomeAssistant),
            _ => return None,
        })
    }

    /// The JSON schema of the settings of the source of that type, as [`Settings::read`]
    /// reads them: none, of a name that is no type's.
    pub fn schema(
        kind: &str,
        generator: &mut schemars::SchemaGenerator,
    ) -> Option<schemars::Schema> {
        Some(match kind {
            "static" => generator.subschema_for::<Static>(),
            "http" => generator.subschema_for::<Http>(),
            "dns" => generator.subschema_for::<Dns>(),
            "push" => generator.subschema_for::<push::Settings>(),
            "homeassistant" => generator.subschema_for::<HomeAssistant>(),
            _ => return None,
        })
    }

    /// The type, as `type:` says it.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Static(_) => "static",
            Self::Http(_) => "http",
            Self::Dns(_) => "dns",
            Self::Push(_) => "push",
            Self::HomeAssistant(_) => "homeassistant",
        }
    }

    /// How often it is asked: every five minutes, without `every`.
    pub fn every(&self) -> Duration {
        let every = match self {
            Self::Static(_) | Self::Push(_) | Self::HomeAssistant(_) => None,
            Self::Http(s) => s.every,
            Self::Dns(s) => s.every,
        };
        every.map_or(EVERY, |span| span.0)
    }

    /// Whether what it told is kept across a restart, with `remember`. A push source's always
    /// is, in a file of its own: see [`push`].
    pub fn remember(&self) -> bool {
        match self {
            Self::Http(s) => s.remember,
            Self::Dns(s) => s.remember,
            Self::HomeAssistant(s) => s.remember,
            Self::Static(_) | Self::Push(_) => false,
        }
    }

    /// What the types can't say: said at its key.
    pub fn check(&self) -> Result<(), String> {
        let families = match self {
            Self::Http(s) => Some(&s.family),
            Self::Dns(s) => Some(&s.family),
            _ => None,
        };
        if let Some(families) = families {
            if families.is_empty() {
                return Err("family: it is empty: write 4, 6 or both, each after a dash".into());
            }
            if let Some(other) = families.iter().find(|family| ![4, 6].contains(family)) {
                return Err(format!(
                    "family: {other} is no family of addresses: write 4 or 6"
                ));
            }
        }
        match self {
            Self::Static(s) if s.addresses.is_empty() => {
                return Err(
                    "addresses: it is empty: write the addresses, each after a dash".into(),
                );
            }
            Self::Static(s) => {
                if let Some(other) = s
                    .addresses
                    .iter()
                    .find(|address| address.trim().parse::<IpAddr>().is_err())
                {
                    return Err(format!(
                        "addresses: {other:?} is not an address: write it as 203.0.113.5 or 2001:db8::1"
                    ));
                }
            }
            Self::Http(s) => {
                for url in &s.urls {
                    let parsed = reqwest::Url::parse(url).ok();
                    if !parsed
                        .is_some_and(|u| ["http", "https"].contains(&u.scheme()) && u.has_host())
                    {
                        return Err(format!(
                            "urls: {url:?} is not a URL: write it as https://api.ipify.org"
                        ));
                    }
                }
            }
            _ => {}
        }
        if let Self::Push(s) = self {
            if s.password.as_ref().is_some_and(values::Secret::is_empty) {
                return Err(
                    "password: it is empty: write what the router sends as its password".into(),
                );
            }
            if s.lifetime
                .is_some_and(|span| span.0 < Duration::from_secs(60))
            {
                return Err("lifetime: less than a minute is shorter than any router sends its address again: write a minute at the least, or leave it out for the addresses to stay until the next update".into());
            }
            return Ok(());
        }
        if let Self::HomeAssistant(s) = self {
            let (domain, object) = s.entity.split_once('.').unwrap_or_default();
            let valid = |part: &str| {
                !part.is_empty()
                    && part
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
            };
            if !valid(domain) || !valid(object) {
                return Err(format!(
                    "entity: {:?} is not the id of an entity of Home Assistant's: write it as sensor.router_wan_ip",
                    s.entity
                ));
            }
            return Ok(());
        }
        if self.every() < Duration::from_secs(1) {
            return Err("every: less than a second asks without a pause: write a second at the least, as every: 5m".into());
        }
        Ok(())
    }

    /// What asks, of these settings.
    pub fn source(&self) -> Result<Box<dyn Source>, String> {
        Ok(match self {
            Self::Static(s) => Box::new(Fixed(
                s.addresses
                    .iter()
                    .filter_map(|address| address.trim().parse::<IpAddr>().ok())
                    .map(|ip| ip.to_canonical())
                    .collect(),
            )),
            Self::Http(s) => Box::new(http::Http::new(s)?),
            Self::Dns(s) => Box::new(dns::Dns::new(&s.family)),
            Self::Push(_) | Self::HomeAssistant(_) => {
                return Err("this source is not asked: it is given its addresses".into());
            }
        })
    }
}

/// Addresses written in the configuration.
struct Fixed(BTreeSet<IpAddr>);

#[async_trait::async_trait]
impl Source for Fixed {
    async fn ask(&mut self, _: Duration) -> Outcome {
        Outcome {
            addresses: self.0.clone(),
            error: None,
        }
    }
}

/// The time each of what is left to try may take, of the time left: an equal part, so that
/// one that hangs leaves the next its turn, and one that fails at once gives its time away.
pub(crate) fn share(left: Duration, tries_left: usize) -> Duration {
    left / u32::try_from(tries_left.max(1)).unwrap_or(u32::MAX)
}

/// An address a service told, of the family asked: none of what is no address, or of the other
/// family.
pub(crate) fn of_family(text: &str, v6: bool) -> Option<IpAddr> {
    let ip = text.trim().parse::<IpAddr>().ok()?.to_canonical();
    (ip.is_ipv6() == v6).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    fn told(list: &[&str], error: Option<&str>) -> Outcome {
        Outcome {
            addresses: set(list),
            error: error.map(str::to_string),
        }
    }

    #[test]
    fn an_answer_is_all_there_is_and_a_failure_keeps_what_it_could_not_tell() {
        let mut kept = Kept::default();
        assert!(kept.take(&told(&["203.0.113.5"], None)));
        assert!(
            !kept.take(&told(&["203.0.113.5"], None)),
            "the same again changes nothing"
        );
        // The address changed: the old one goes at once.
        assert!(kept.take(&told(&["203.0.113.6", "2001:db8::1"], None)));
        assert_eq!(kept.addresses(), &set(&["203.0.113.6", "2001:db8::1"]));

        // The service fails: all it told stays.
        assert!(!kept.take(&Outcome::failed("no answer")));
        assert_eq!(kept.addresses(), &set(&["203.0.113.6", "2001:db8::1"]));

        // One family answered and the other failed: the one answered takes the place of what
        // it had, and the other keeps it.
        assert!(kept.take(&told(&["2001:db8::2"], Some("no IPv4 answer"))));
        assert_eq!(kept.addresses(), &set(&["203.0.113.6", "2001:db8::2"]));
        assert!(kept.take(&told(&["203.0.113.7"], Some("no IPv6 answer"))));
        assert_eq!(kept.addresses(), &set(&["203.0.113.7", "2001:db8::2"]));
        // No address, said without an error, is no address.
        assert!(kept.take(&told(&[], None)));
        assert!(kept.addresses().is_empty());
    }

    #[test]
    fn its_settings_say_what_is_wrong() {
        let read =
            |kind: &str, json: serde_json::Value| Settings::read(kind, json).unwrap().unwrap();
        let http = read("http", serde_json::json!({}));
        assert_eq!(http.every(), Duration::from_secs(300));
        assert!(http.check().is_ok());
        for (kind, json, key) in [
            (
                "http",
                serde_json::json!({"family": [5]}),
                "family: 5 is no family",
            ),
            (
                "dns",
                serde_json::json!({"family": []}),
                "family: it is empty",
            ),
            (
                "http",
                serde_json::json!({"urls": ["ipify"]}),
                "urls: \"ipify\" is not a URL",
            ),
            (
                "static",
                serde_json::json!({"addresses": []}),
                "addresses: it is empty",
            ),
            (
                "dns",
                serde_json::json!({"every": "100ms"}),
                "every: less than a second",
            ),
        ] {
            let error = read(kind, json).check().unwrap_err();
            assert!(error.starts_with(key), "{error}");
        }
        assert!(Settings::read("ping", serde_json::json!({})).is_none());
        assert!(Settings::read("command", serde_json::json!({})).is_none());
        // A lifetime, as one was before, is refused: nothing of these expires.
        for (kind, json) in [
            ("http", serde_json::json!({"lifetime": "15m"})),
            ("dns", serde_json::json!({"lifetime": "15m"})),
        ] {
            let error = Settings::read(kind, json).unwrap().unwrap_err().to_string();
            assert!(error.contains("unknown field `lifetime`"), "{error}");
        }
        let error = read(
            "push",
            serde_json::json!({"password": "x", "lifetime": "5s"}),
        )
        .check()
        .unwrap_err();
        assert!(error.starts_with("lifetime: less than a minute"), "{error}");
        let error = read("static", serde_json::json!({"addresses": ["x"]}))
            .check()
            .unwrap_err();
        assert!(
            error.starts_with("addresses: \"x\" is not an address"),
            "{error}"
        );
        assert_eq!(share(Duration::from_secs(30), 3), Duration::from_secs(10));
        assert_eq!(
            of_family(" ::ffff:203.0.113.5\n", false),
            "203.0.113.5".parse().ok()
        );
        assert_eq!(of_family("203.0.113.5", true), None);
    }
}
