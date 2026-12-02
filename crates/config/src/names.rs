//! The names a task writes in a zone, as the configuration spells them.

use std::fmt;

use discovery::{HostName, Mac};
use serde::{Deserialize, Deserializer};
use values::{Fqdn, ParseFqdnError};

/// A name of a task, as written: a name as it is, or a template that makes a name for each
/// host the task takes.
///
/// - `nas`, `*.nas` and `a.b` are names of the zone: `nas.example.com` in `example.com`.
/// - `nas.example.com`, or `nas.example.com.`, is that name in full, which must be of the zone.
/// - `@` is the zone itself.
/// - `{hostname}` is what each host is called, `{mac}` its MAC without the colons, and `{n}`
///   the number of a host among those of one name, from 1.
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
}

/// Why a text is not a name of a task.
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
                NameSpecError(format!(
                    "{text:?} has a {{ without its }}: write {{hostname}}, {{mac}} or {{n}}"
                ))
            })?;
            parts.push(match &rest[open + 1..open + close] {
                "hostname" => Part::Hostname,
                "mac" => Part::Mac,
                "n" => Part::Number,
                other => return Err(NameSpecError(format!("{text:?} has {{{other}}}, which is nothing a name is made of: write {{hostname}}, {{mac}} or {{n}}"))),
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
        if spec.parts.contains(&Part::Number) && !spec.parts.contains(&Part::Hostname) {
            return Err(NameSpecError(format!(
                "{text:?} has {{n}} without {{hostname}}: {{n}} tells apart the hosts of one name, as {{hostname}}-{{n}}"
            )));
        }
        // What it makes is a name: tried with the longest a host's name and a number can be.
        let sample = spec.expand(Some("a"), 1, Mac::new([0; 6]));
        check(&sample).map_err(|error| {
            if spec.parts.contains(&Part::Number) {
                NameSpecError(format!("{text:?} is not a name for the first host of a name, which has no number: write {{n}} after the name, as {{hostname}}-{{n}}, which is printer and then printer-2"))
            } else {
                NameSpecError(format!("{text:?} is not a name: {error}"))
            }
        })?;
        Ok(spec)
    }

    /// The name as written.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether it makes a name for each host, and not one name.
    pub fn is_template(&self) -> bool {
        self.parts.iter().any(|part| !matches!(part, Part::Text(_)))
    }

    /// Whether the names it makes are by what the hosts are called.
    pub fn uses_hostname(&self) -> bool {
        self.parts.contains(&Part::Hostname)
    }

    /// The name it makes for a host: called `hostname`, the `number`th of that name, of that
    /// MAC. The first of a name has no number: `{hostname}-{n}` is `printer` and then
    /// `printer-2`, with what is between the two left out with the number.
    pub fn expand(&self, hostname: Option<&str>, number: usize, mac: Mac) -> String {
        let mut name = String::new();
        let mut parts = self.parts.iter().peekable();
        while let Some(part) = parts.next() {
            match part {
                Part::Text(text) => {
                    // A separator before a number that is left out goes with it.
                    let before_number = matches!(parts.peek(), Some(Part::Number));
                    let separator =
                        before_number && number <= 1 && text.chars().all(|c| c == '-' || c == '_');
                    if !separator {
                        name.push_str(text);
                    }
                }
                Part::Hostname => name.push_str(hostname.unwrap_or_default()),
                Part::Mac => name.extend(mac.bytes().iter().map(|byte| format!("{byte:02x}"))),
                Part::Number if number > 1 => name.push_str(&number.to_string()),
                Part::Number => {}
            }
        }
        name
    }
}

/// Whether a text, of a name written as it is or made by a template, is a name of a zone.
fn check(text: &str) -> Result<(), ParseFqdnError> {
    if text == "@" {
        return Ok(());
    }
    text.parse::<Fqdn>().map(|_| ())
}

/// The name in full that a text is in a zone: `nas` of `example.com` is `nas.example.com`,
/// `@` is the zone, and a name that ends with the zone is itself. One written with a dot at its
/// end is in full, and is refused when it is not of the zone.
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
            "{text} is not of the zone {zone}: write a name of the zone, as nas or nas.{zone}"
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

/// What a host is called, for a template: its names, by name's order.
pub fn hostnames(names: impl Iterator<Item = HostName>) -> Vec<String> {
    names.map(|name| name.to_string()).collect()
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
    }

    #[test]
    fn a_template_makes_a_name_for_each_host() {
        let template = NameSpec::parse("{hostname}-{n}.dyn").unwrap();
        assert_eq!(
            template.expand(Some("printer"), 1, mac()),
            "printer.dyn",
            "the first of a name has no number"
        );
        assert_eq!(template.expand(Some("printer"), 2, mac()), "printer-2.dyn");
        assert_eq!(
            NameSpec::parse("{hostname}{n}")
                .unwrap()
                .expand(Some("cam"), 3, mac()),
            "cam3"
        );
        assert_eq!(
            NameSpec::parse("dev-{mac}").unwrap().expand(None, 1, mac()),
            "dev-001122aabbcc"
        );
    }

    #[test]
    fn what_is_no_name_is_refused_with_what_to_write() {
        for (text, wrong) in [
            ("{hostname", "without its }"),
            ("{host}", "write {hostname}, {mac} or {n}"),
            ("dev-{n}", "{n} without {hostname}"),
            (
                "{n}.{hostname}",
                "write {n} after the name, as {hostname}-{n}",
            ),
            ("a b", "is not a name"),
            ("", "is not a name"),
            ("nas..lan", "is not a name"),
        ] {
            let error = NameSpec::parse(text).unwrap_err().to_string();
            assert!(error.contains(wrong), "{text:?}: {error}");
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
        // Of another zone, without a dot at its end, it is a name under this one.
        assert_eq!(
            in_zone("nas.example.org", &zone()).unwrap().as_str(),
            "nas.example.org.example.com"
        );
        let error = in_zone("nas.example.org.", &zone()).unwrap_err();
        assert_eq!(
            error,
            "nas.example.org. is not of the zone example.com: write a name of the zone, as nas or nas.example.com"
        );
    }
}
