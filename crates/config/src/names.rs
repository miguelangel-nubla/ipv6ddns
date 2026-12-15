//! The names a task writes to a zone, as written in the configuration.

use std::fmt;

use discovery::{HostName, Mac};
use serde::{Deserialize, Deserializer};
use values::{Fqdn, ParseFqdnError};

/// A task's name, as written: a fixed name, or a template that makes a name for each host
/// the task takes.
///
/// - `nas`, `*.nas` and `a.b` are relative to the zone: `nas.example.com` in `example.com`.
/// - `nas.example.com`, or `nas.example.com.`, is a full name, which must be in the zone.
/// - `@` is the zone itself.
/// - `{hostname}` is each host's name, `{mac}` its MAC without colons, `{service}` and
///   `{instance}` the type and instance name of each service it offers, and `{n}` the host's
///   number among those that make the same name, from 1.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NameSpec {
    text: String,
    parts: Vec<Part>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Part {
    Text(String),
    Hostname,
    Mac,
    Number,
    Service,
    Instance,
}

/// What a template is filled in with, for one host.
#[derive(Clone, Copy, Debug)]
pub struct Fill<'a> {
    /// A name of the host, for `{hostname}`.
    pub hostname: Option<&'a str>,
    /// The label of one of its services' types, `spotify-connect`, for `{service}`.
    pub service: Option<&'a str>,
    /// That service's instance name, as a label, for `{instance}`.
    pub instance: Option<&'a str>,
    /// Its position among the hosts that make the same name, from 1, for `{n}`.
    pub number: usize,
    pub mac: Mac,
}

impl Fill<'_> {
    /// For a host alone: no name or service, number 1.
    pub fn of(mac: Mac) -> Self {
        Fill {
            hostname: None,
            service: None,
            instance: None,
            number: 1,
            mac,
        }
    }
}

const PLACEHOLDERS: &str = "write {hostname}, {service}, {instance}, {mac} or {n}";

/// Why a text is not a valid task name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameSpecError(String);

impl fmt::Display for NameSpecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl NameSpec {
    pub fn parse(text: &str) -> Result<Self, NameSpecError> {
        let mut parts = Vec::new();
        let mut rest = text;
        while let Some(open) = rest.find('{') {
            if open > 0 {
                parts.push(Part::Text(rest[..open].to_string()));
            }
            let close = rest[open..].find('}').ok_or_else(|| {
                NameSpecError(format!("{text:?} has a {{ without its }}: {PLACEHOLDERS}"))
            })?;
            parts.push(match &rest[open + 1..open + close] {
                "hostname" => Part::Hostname,
                "mac" => Part::Mac,
                "n" => Part::Number,
                "service" => Part::Service,
                "instance" => Part::Instance,
                other => {
                    return Err(NameSpecError(format!(
                        "{text:?} has {{{other}}}, which is not a placeholder: {PLACEHOLDERS}"
                    )));
                }
            });
            rest = &rest[open + close + 1..];
        }
        if !rest.is_empty() {
            parts.push(Part::Text(rest.to_string()));
        }
        let spec = Self {
            text: text.to_string(),
            parts,
        };
        if spec.parts.contains(&Part::Number) && !spec.uses_hostname() && !spec.uses_service() {
            return Err(NameSpecError(format!(
                "{text:?} has {{n}} without {{hostname}}, {{service}} or {{instance}}: {{n}} numbers the hosts that share a name, such as {{n}}.{{hostname}}"
            )));
        }
        // Check that it makes a valid name, using the shortest values. A real host name or
        // service that makes it too long is skipped later, when the names are made, and logged.
        let sample = spec.expand(Fill {
            hostname: Some("a"),
            service: Some("a"),
            instance: Some("a"),
            number: 1,
            mac: Mac::new([0; 6]),
        });
        check(&sample)
            .map_err(|error| NameSpecError(format!("{text:?} is not a name: {error}")))?;
        Ok(spec)
    }

    /// The name as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether it makes a name per host, rather than one name.
    pub fn is_template(&self) -> bool {
        self.parts.iter().any(|part| !matches!(part, Part::Text(_)))
    }

    /// Whether the names it makes use the hosts' names.
    pub fn uses_hostname(&self) -> bool {
        self.parts.contains(&Part::Hostname)
    }

    /// Whether the names it makes use the hosts' services: `{service}` or `{instance}`.
    pub fn uses_service(&self) -> bool {
        self.parts
            .iter()
            .any(|part| matches!(part, Part::Service | Part::Instance))
    }

    /// Whether it has `{service}`.
    pub fn uses_service_type(&self) -> bool {
        self.parts.contains(&Part::Service)
    }

    /// Whether it has `{instance}`.
    pub fn uses_instance(&self) -> bool {
        self.parts.contains(&Part::Instance)
    }

    /// The name it makes for a host. `{n}.{hostname}` gives `1.printer`, then `2.printer`.
    pub fn expand(&self, fill: Fill<'_>) -> String {
        let mut name = String::new();
        for part in &self.parts {
            match part {
                Part::Text(text) => name.push_str(text),
                Part::Hostname => name.push_str(fill.hostname.unwrap_or_default()),
                Part::Service => name.push_str(fill.service.unwrap_or_default()),
                Part::Instance => name.push_str(fill.instance.unwrap_or_default()),
                Part::Mac => name.extend(fill.mac.bytes().iter().map(|byte| format!("{byte:02x}"))),
                Part::Number => name.push_str(&fill.number.to_string()),
            }
        }
        name
    }
}

/// The label of a service type for `{service}`: `spotify-connect` for
/// `_spotify-connect._tcp`. None for a type that makes no label.
pub fn service_label(kind: &str) -> Option<HostName> {
    let name = kind.strip_prefix('_')?.split('.').next()?;
    HostName::clean(name)
}

/// The label of a service's instance name for `{instance}`, as a free-text host name is
/// written: `spotifyconnect-4` for `SpotifyConnect #4`.
pub fn instance_label(instance: &str) -> Option<HostName> {
    HostName::clean(&HostName::free_text(instance))
}

/// Whether a text, literal or made by a template, is a valid name in a zone.
fn check(text: &str) -> Result<(), ParseFqdnError> {
    if text == "@" {
        return Ok(());
    }
    text.parse::<Fqdn>().map(|_| ())
}

/// The full name of a text in a zone: `nas` in `example.com` is `nas.example.com`, `@` is the
/// zone, and a name ending with the zone is already full. One with a trailing dot is full, and
/// is refused if it is outside the zone.
pub fn in_zone(text: &str, zone: &Fqdn) -> Result<Fqdn, String> {
    if text == "@" {
        return Ok(zone.clone());
    }
    let full: Fqdn = text
        .parse()
        .map_err(|error: ParseFqdnError| error.to_string())?;
    if full.is_within(zone) {
        return Ok(full);
    }
    if text.ends_with('.') {
        return Err(format!(
            "{text} is not in the zone {zone}: write a name in the zone, such as nas or nas.{zone}"
        ));
    }
    zone.child(text).map_err(|error| error.to_string())
}

impl<'de> Deserialize<'de> for NameSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac() -> Mac {
        "00:11:22:aa:bb:cc".parse().unwrap()
    }

    fn zone() -> Fqdn {
        "example.com".parse().unwrap()
    }

    #[test]
    fn a_name_is_as_written_or_a_template() {
        assert!(!NameSpec::parse("nas").unwrap().is_template());
        assert!(!NameSpec::parse("*.nas").unwrap().is_template());
        assert!(!NameSpec::parse("@").unwrap().is_template());
        let template = NameSpec::parse("{hostname}-{n}.dyn").unwrap();
        assert!(template.is_template() && template.uses_hostname());
        assert!(!NameSpec::parse("dev-{mac}").unwrap().uses_hostname());
        assert!(
            NameSpec::parse("{instance}.{service}")
                .unwrap()
                .uses_service()
        );
        assert!(!NameSpec::parse("{hostname}").unwrap().uses_service());
    }

    fn fill(hostname: &str, number: usize) -> Fill<'_> {
        Fill {
            hostname: Some(hostname),
            number,
            ..Fill::of(mac())
        }
    }

    #[test]
    fn a_template_makes_a_name_for_each_host() {
        let template = NameSpec::parse("{n}.{hostname}").unwrap();
        assert_eq!(
            template.expand(fill("printer", 1)),
            "1.printer",
            "every host of a name has its number, from 1"
        );
        assert_eq!(template.expand(fill("printer", 2)), "2.printer");
        assert_eq!(
            NameSpec::parse("{hostname}{n}")
                .unwrap()
                .expand(fill("cam", 3)),
            "cam3"
        );
        assert_eq!(
            NameSpec::parse("dev-{mac}")
                .unwrap()
                .expand(Fill::of(mac())),
            "dev-001122aabbcc"
        );
        let make = |text: &str| NameSpec::parse(text).unwrap().expand(fill("printer", 1));
        assert_eq!(make("*.{hostname}"), "*.printer");
        assert_eq!(make("{hostname}.{hostname}"), "printer.printer");
        assert_eq!(make("{mac}.{hostname}.lan"), "001122aabbcc.printer.lan");
    }

    #[test]
    fn a_template_makes_a_name_for_each_service() {
        let service = service_label("_spotify-connect._tcp").unwrap();
        let instance = instance_label("SpotifyConnect #4").unwrap();
        assert_eq!(service.as_str(), "spotify-connect");
        assert_eq!(instance.as_str(), "spotifyconnect-4");
        assert_eq!(
            instance_label("Living Room.local").unwrap().as_str(),
            "living-room-local",
            "an instance name is free text: its dots are punctuation"
        );
        assert!(service_label("spotify").is_none());
        let filled = Fill {
            hostname: Some("echo"),
            service: Some(service.as_str()),
            instance: Some(instance.as_str()),
            number: 2,
            ..Fill::of(mac())
        };
        let make = |text: &str| NameSpec::parse(text).unwrap().expand(filled);
        assert_eq!(make("{service}.{hostname}"), "spotify-connect.echo");
        assert_eq!(make("{instance}"), "spotifyconnect-4");
        assert_eq!(make("{n}.{service}"), "2.spotify-connect");
    }

    #[test]
    fn what_is_no_name_is_refused_with_what_to_write() {
        for (text, wrong) in [
            ("{hostname", "without its }"),
            (
                "{host}",
                "write {hostname}, {service}, {instance}, {mac} or {n}",
            ),
            ("dev-{n}", "{n} without {hostname}, {service} or {instance}"),
            ("a b", "is not a name"),
            ("", "is not a name"),
            ("nas..lan", "is not a name"),
        ] {
            let error = NameSpec::parse(text).unwrap_err().to_string();
            assert!(error.contains(wrong), "{text:?}: {error}");
        }
        // Each of these is refused, whatever the wording.
        for text in [
            "hostname}",
            "nas}",
            "{}",
            "{Hostname}",
            "{{hostname}}",
            "{n}.{mac}",
        ] {
            assert!(NameSpec::parse(text).is_err(), "{text:?}");
        }
    }

    #[test]
    fn a_name_is_one_in_its_zone_however_it_is_spelled() {
        for text in [
            "nas",
            "NAS",
            "nas.example.com",
            "nas.example.com.",
            "Nas.Example.Com",
        ] {
            assert_eq!(
                in_zone(text, &zone()).unwrap().as_str(),
                "nas.example.com",
                "{text}"
            );
        }
        assert_eq!(in_zone("@", &zone()).unwrap(), zone());
        assert_eq!(in_zone("example.com", &zone()).unwrap(), zone());
        assert_eq!(
            in_zone("*.nas", &zone()).unwrap().as_str(),
            "*.nas.example.com"
        );
        assert_eq!(in_zone("a.b", &zone()).unwrap().as_str(), "a.b.example.com");
        // A name of another zone, without a trailing dot, is taken as a name under this one.
        assert_eq!(
            in_zone("nas.example.org", &zone()).unwrap().as_str(),
            "nas.example.org.example.com"
        );
        let error = in_zone("nas.example.org.", &zone()).unwrap_err();
        assert_eq!(
            error,
            "nas.example.org. is not in the zone example.com: write a name in the zone, such as nas or nas.example.com"
        );
    }
}
