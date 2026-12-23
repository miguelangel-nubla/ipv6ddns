//! The names a task writes to a zone, as written in the configuration.

use std::fmt;

use discovery::{Announced, Host, HostName, Mac, NameSource};
use serde::{Deserialize, Deserializer};
use values::{Fqdn, ParseFqdnError};

/// A task's name, as written: a fixed name, or a template that makes a name for each host
/// the task takes.
///
/// - `nas`, `*.nas` and `a.b` are relative to the zone: `nas.example.com` in `example.com`.
/// - `nas.example.com`, or `nas.example.com.`, is a full name, which must be in the zone.
/// - `@` is the zone itself.
/// - `{hostname}` is each host's name, `{mac}` its MAC without colons, `{service}` and
///   `{instance}` the type and instance name of each service it offers, `{txt:KEY}` the value
///   of a key of that service's TXT record, and `{n}` the host's number among those that make
///   the same name, from 1.
///
/// Written as `name` with settings, a template with `{hostname}` can choose which of a host's
/// names fill it (`sources` and `pick`), and any name can stay out of the reverse lookups of its
/// addresses (`ptr`).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NameSpec {
    text: String,
    parts: Vec<Part>,
    /// The sources whose names fill `{hostname}`, in order; none written for every source, in
    /// [`NameSource::ALL`]'s order.
    sources: Option<Vec<NameSource>>,
    pick: Pick,
    /// Whether the name may answer the reverse lookup of its addresses.
    ptr: bool,
}

/// Which of the host's names from the sources fill `{hostname}`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Pick {
    /// Every name from every source listed.
    #[default]
    All,
    /// The names from the first source listed that has any.
    First,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Part {
    Text(String),
    Hostname,
    Mac,
    Number,
    Service,
    Instance,
    /// A TXT key's value, the key in lower case.
    Txt(String),
}

/// What a template is filled in with, for one host.
#[derive(Clone, Copy, Debug)]
pub struct Fill<'a> {
    /// A name of the host, for `{hostname}`.
    pub hostname: Option<&'a str>,
    /// What one of its services gives each `{service}`, `{instance}` and `{txt:KEY}`, in the
    /// order they are written: see [`NameSpec::service_values`].
    pub service: &'a [HostName],
    /// Its position among the hosts that make the same name, from 1, for `{n}`.
    pub number: usize,
    pub mac: Mac,
}

impl Fill<'_> {
    /// For a host alone: no name or service, number 1.
    pub fn of(mac: Mac) -> Self {
        Fill {
            hostname: None,
            service: &[],
            number: 1,
            mac,
        }
    }
}

const PLACEHOLDERS: &str = "write {hostname}, {service}, {instance}, {txt:KEY}, {mac} or {n}";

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
                other if other.starts_with("txt:") => {
                    let key = &other[4..];
                    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_graphic() && b != b'=') {
                        return Err(NameSpecError(format!(
                            "{text:?} has {{{other}}}, whose key is not a TXT key: write one of the service's TXT keys, such as {{txt:fn}}"
                        )));
                    }
                    Part::Txt(key.to_ascii_lowercase())
                }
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
            sources: None,
            pick: Pick::All,
            ptr: true,
        };
        if spec.parts.contains(&Part::Number) && !spec.uses_hostname() && !spec.uses_service() {
            return Err(NameSpecError(format!(
                "{text:?} has {{n}} without {{hostname}}, {{service}}, {{instance}} or {{txt:KEY}}: {{n}} numbers the hosts that share a name, such as {{n}}.{{hostname}}"
            )));
        }
        // Check that it makes a valid name, using the shortest values. A real host name or
        // service that makes it too long is skipped later, when the names are made, and logged.
        let a = HostName::clean("a").expect("a is a name");
        let service = vec![a; spec.parts.iter().filter(|part| part.of_service()).count()];
        let sample = spec.expand(Fill {
            hostname: Some("a"),
            service: &service,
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

    /// Whether the name may answer the reverse lookup of its addresses.
    pub fn ptr(&self) -> bool {
        self.ptr
    }

    /// The sources whose names fill `{hostname}`, in the order written.
    pub fn sources(&self) -> &[NameSource] {
        self.sources.as_deref().unwrap_or(&NameSource::ALL)
    }

    pub fn pick(&self) -> Pick {
        self.pick
    }

    /// The host's names that fill `{hostname}`, each with the position in [`Self::sources`] of
    /// its first source that said it: the lower, the better the name for the reverse lookup.
    pub fn hostnames<'a>(&self, host: &'a Host) -> Vec<(&'a HostName, usize)> {
        let sources = self.sources();
        let mut names: Vec<(&HostName, usize)> = host
            .names
            .iter()
            .filter_map(|(name, said)| {
                let rank = said
                    .said
                    .iter()
                    .filter_map(|said| {
                        let source = said.origin.source();
                        sources.iter().position(|listed| *listed == source)
                    })
                    .min()?;
                Some((name, rank))
            })
            .collect();
        if self.pick == Pick::First
            && let Some(best) = names.iter().map(|(_, rank)| *rank).min()
        {
            names.retain(|(_, rank)| *rank == best);
        }
        names
    }

    /// Whether it makes a name per host, rather than one name.
    pub fn is_template(&self) -> bool {
        self.parts.iter().any(|part| !matches!(part, Part::Text(_)))
    }

    /// Whether the names it makes use the hosts' names.
    pub fn uses_hostname(&self) -> bool {
        self.parts.contains(&Part::Hostname)
    }

    /// Whether the names it makes use the hosts' services: `{service}`, `{instance}` or
    /// `{txt:KEY}`.
    pub fn uses_service(&self) -> bool {
        self.parts.iter().any(Part::of_service)
    }

    /// What a service gives the template's `{service}`, `{instance}` and `{txt:KEY}`, each as
    /// a label, in the order they are written; none when one of them has no label, such as a
    /// TXT key the service lacks or has no value for.
    pub fn service_values(&self, service: &Announced) -> Option<Vec<HostName>> {
        self.parts
            .iter()
            .filter_map(|part| match part {
                Part::Service => Some(service_label(&service.kind)),
                Part::Instance => Some(free_text_label(&service.instance)),
                Part::Txt(key) => Some(
                    service
                        .txt
                        .iter()
                        .find(|(has, _)| has == key)
                        .and_then(|(_, value)| free_text_label(value.as_deref()?)),
                ),
                _ => None,
            })
            .collect()
    }

    /// The name it makes for a host. `{n}.{hostname}` gives `1.printer`, then `2.printer`.
    pub fn expand(&self, fill: Fill<'_>) -> String {
        let mut name = String::new();
        let mut service = fill.service.iter();
        for part in &self.parts {
            match part {
                Part::Text(text) => name.push_str(text),
                Part::Hostname => name.push_str(fill.hostname.unwrap_or_default()),
                Part::Service | Part::Instance | Part::Txt(_) => {
                    name.push_str(service.next().map(HostName::as_str).unwrap_or_default());
                }
                Part::Mac => name.extend(fill.mac.bytes().iter().map(|byte| format!("{byte:02x}"))),
                Part::Number => name.push_str(&fill.number.to_string()),
            }
        }
        name
    }
}

impl Part {
    /// Whether a service fills it in.
    fn of_service(&self) -> bool {
        matches!(self, Part::Service | Part::Instance | Part::Txt(_))
    }
}

/// The label of a service type for `{service}`: `spotify-connect` for
/// `_spotify-connect._tcp`. None for a type that makes no label.
fn service_label(kind: &str) -> Option<HostName> {
    let name = kind.strip_prefix('_')?.split('.').next()?;
    HostName::clean(name)
}

/// The label of an instance name or a TXT value, as a free-text host name is written:
/// `spotifyconnect-4` for `SpotifyConnect #4`.
fn free_text_label(text: &str) -> Option<HostName> {
    HostName::clean(&HostName::free_text(text))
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

/// The full name of one of a certificate's names. As [`in_zone`], but a name with a trailing dot
/// outside the zone is kept: it is a name of another domain, whose challenge is written in the
/// zone where its `_acme-challenge` CNAME leads.
pub fn of_certificate(text: &str, zone: &Fqdn) -> Result<Fqdn, String> {
    if text != "@" && text.ends_with('.') {
        return text
            .parse()
            .map_err(|error: ParseFqdnError| error.to_string());
    }
    in_zone(text, zone)
}

impl<'de> Deserialize<'de> for NameSpec {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Written {
            name: String,
            #[serde(default)]
            sources: Option<Vec<String>>,
            #[serde(default)]
            pick: Option<String>,
            #[serde(default)]
            ptr: Option<bool>,
        }
        let value = serde_json::Value::deserialize(deserializer)?;
        if let serde_json::Value::String(text) = &value {
            return Self::parse(text).map_err(Error::custom);
        }
        if !value.is_object() {
            return Err(Error::custom(
                "not a name: write a name such as nas or \"{hostname}\", or name: with its settings sources, pick and ptr",
            ));
        }
        let written = Written::deserialize(value).map_err(Error::custom)?;
        let mut spec = Self::parse(&written.name).map_err(Error::custom)?;
        let text = &written.name;
        if (written.sources.is_some() || written.pick.is_some()) && !spec.uses_hostname() {
            return Err(Error::custom(format!(
                "{text:?} has sources or pick, which choose among a host's names for {{hostname}}, and it has no {{hostname}}: leave them out, or write {{hostname}} in the name"
            )));
        }
        if let Some(sources) = &written.sources {
            spec.sources = Some(crate::filter::name_sources(sources).map_err(Error::custom)?);
        }
        spec.pick = match written.pick.as_deref() {
            None | Some("all") => Pick::All,
            Some("first") => Pick::First,
            Some(other) => {
                return Err(Error::custom(format!(
                    "pick: {other} is not a way to pick: write first, for the names of the first source that has any, or all, for every name"
                )));
            }
        };
        spec.ptr = written.ptr.unwrap_or(true);
        Ok(spec)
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
        let service = Announced {
            kind: "_spotify-connect._tcp".into(),
            instance: "SpotifyConnect #4".into(),
            port: 4070,
            target: String::new(),
            txt: vec![
                ("fn".into(), Some("Living Room.TV".into())),
                ("flag".into(), None),
            ],
        };
        let make = |text: &str| {
            let spec = NameSpec::parse(text).unwrap();
            let values = spec.service_values(&service)?;
            Some(spec.expand(Fill {
                hostname: Some("echo"),
                service: &values,
                number: 2,
                ..Fill::of(mac())
            }))
        };
        let made = |text: &str| make(text).unwrap();
        assert_eq!(made("{service}.{hostname}"), "spotify-connect.echo");
        assert_eq!(made("{instance}"), "spotifyconnect-4");
        assert_eq!(made("{n}.{service}"), "2.spotify-connect");
        assert_eq!(
            made("{txt:FN}-{service}"),
            "living-room-tv-spotify-connect",
            "a TXT value is free text: its dots are punctuation"
        );
        assert_eq!(
            make("{txt:flag}"),
            None,
            "a key without a value gives no name"
        );
        assert_eq!(make("{txt:md}"), None, "nor does a key the service lacks");
    }

    #[test]
    fn what_is_no_name_is_refused_with_what_to_write() {
        for (text, wrong) in [
            ("{hostname", "without its }"),
            (
                "{host}",
                "write {hostname}, {service}, {instance}, {txt:KEY}, {mac} or {n}",
            ),
            (
                "dev-{n}",
                "{n} without {hostname}, {service}, {instance} or {txt:KEY}",
            ),
            ("{txt:}", "whose key is not a TXT key"),
            ("{txt:a b}", "whose key is not a TXT key"),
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
        assert_eq!(
            of_certificate("nas.example.org.", &zone())
                .unwrap()
                .as_str(),
            "nas.example.org"
        );
        assert_eq!(
            of_certificate("nas", &zone()).unwrap().as_str(),
            "nas.example.com"
        );
        assert_eq!(of_certificate("@", &zone()).unwrap(), zone());
        let error = in_zone("nas.example.org.", &zone()).unwrap_err();
        assert_eq!(
            error,
            "nas.example.org. is not in the zone example.com: write a name in the zone, such as nas or nas.example.com"
        );
    }
}
