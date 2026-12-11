//! A DNS name in full.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A DNS name in full, as `nas.example.com`: in lower case, as DNS tells no case apart, and
/// without the dot at its end. Its first label can be `*`, of a wildcard. Names are in the order
/// of [`order`]: a name before the names under it.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Fqdn(Arc<str>);

/// Two DNS names in the order of their tree: label by label from the last, as DNSSEC's
/// canonical order (RFC 4034, 6.1), so that a name comes before the names under it, and the
/// names under one come together. Each label is in [`natural`](crate::natural) order, a
/// number by its value: `example.com`, `2.a.example.com`, `10.a.example.com`, `b.example.com`.
/// A wildcard, `*`, comes before the other names at its level. Only the same text is equal.
pub fn order(a: &str, b: &str) -> Ordering {
    let (mut x, mut y) = (a.rsplit('.'), b.rsplit('.'));
    loop {
        match (x.next(), y.next()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(p), Some(q)) => match crate::natural(p, q) {
                Ordering::Equal => {}
                order => return order,
            },
        }
    }
}

impl Ord for Fqdn {
    fn cmp(&self, other: &Self) -> Ordering {
        order(&self.0, &other.0)
    }
}

impl PartialOrd for Fqdn {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Why a text is not a DNS name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseFqdnError {
    Empty,
    EmptyLabel,
    LabelTooLong(String),
    TooLong,
    Character(char),
    Wildcard,
    Hyphen(String),
}

impl fmt::Display for ParseFqdnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("the name is empty: write a DNS name, as nas.example.com"),
            Self::EmptyLabel => f.write_str(
                "the name has an empty part, as two dots together: write it as nas.example.com",
            ),
            Self::LabelTooLong(label) => write!(
                f,
                "the part {label:?} is longer than 63 characters, the most a part of a DNS name can be"
            ),
            Self::TooLong => {
                f.write_str("the name is longer than 253 characters, the most a DNS name can be")
            }
            Self::Character(c) => write!(
                f,
                "the character {c:?} can't be in a DNS name: a name has letters, digits, hyphens and underscores, with dots between its parts"
            ),
            Self::Wildcard => {
                f.write_str("a * can only be the whole first part of a name, as *.nas.example.com")
            }
            Self::Hyphen(label) => write!(
                f,
                "the part {label:?} starts or ends with a hyphen, which no part of a DNS name can"
            ),
        }
    }
}

impl std::error::Error for ParseFqdnError {}

impl Fqdn {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The name with the dot at its end, as a DNS message or a provider's API may want it.
    pub fn with_dot(&self) -> String {
        format!("{}.", self.0)
    }

    pub fn labels(&self) -> impl DoubleEndedIterator<Item = &str> {
        self.0.split('.')
    }

    /// Whether the name is `zone` itself, or a name under it.
    pub fn is_within(&self, zone: &Fqdn) -> bool {
        self.relative_to(zone).is_some()
    }

    /// The name without the zone at its end: empty, of the zone itself. None, of a name that
    /// is not of the zone.
    pub fn relative_to(&self, zone: &Fqdn) -> Option<&str> {
        if self == zone {
            return Some("");
        }
        self.0.strip_suffix(&*zone.0)?.strip_suffix('.')
    }

    /// The name `relative` of this zone: `nas` of `example.com` is `nas.example.com`, and the
    /// empty one is the zone itself.
    pub fn child(&self, relative: &str) -> Result<Fqdn, ParseFqdnError> {
        let relative = relative.trim_end_matches('.');
        if relative.is_empty() {
            return Ok(self.clone());
        }
        format!("{relative}.{}", self.0).parse()
    }

    pub fn is_wildcard(&self) -> bool {
        self.0.starts_with("*.")
    }
}

impl FromStr for Fqdn {
    type Err = ParseFqdnError;

    /// With or without the dot at its end, in either case.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Err(ParseFqdnError::Empty);
        }
        if text.len() > 253 {
            return Err(ParseFqdnError::TooLong);
        }
        let lower = text.to_ascii_lowercase();
        for (i, label) in lower.split('.').enumerate() {
            if label.is_empty() {
                return Err(ParseFqdnError::EmptyLabel);
            }
            if label.len() > 63 {
                return Err(ParseFqdnError::LabelTooLong(label.into()));
            }
            if label == "*" {
                if i != 0 {
                    return Err(ParseFqdnError::Wildcard);
                }
                continue;
            }
            if let Some(c) = label
                .chars()
                .find(|c| !(c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '-' || *c == '_'))
            {
                return Err(if c == '*' {
                    ParseFqdnError::Wildcard
                } else {
                    ParseFqdnError::Character(c)
                });
            }
            if label.starts_with('-') || label.ends_with('-') {
                return Err(ParseFqdnError::Hyphen(label.into()));
            }
        }
        Ok(Self(lower.into()))
    }
}

impl fmt::Display for Fqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for Fqdn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

impl Serialize for Fqdn {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Fqdn {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(text: &str) -> Fqdn {
        text.parse().unwrap()
    }

    #[test]
    fn one_name_however_it_is_spelled() {
        assert_eq!(name("NAS.Example.COM."), name("nas.example.com"));
        assert_eq!(name("nas.example.com").to_string(), "nas.example.com");
        assert_eq!(name("nas.example.com").with_dot(), "nas.example.com.");
        assert!(name("*.nas.example.com").is_wildcard());
        assert_eq!(
            name("_acme-challenge.nas.lan").labels().collect::<Vec<_>>(),
            ["_acme-challenge", "nas", "lan"]
        );
    }

    #[test]
    fn what_is_no_name_is_refused_with_why() {
        let long_label = format!("{}.com", "a".repeat(64));
        let long = format!("{}com", "a.".repeat(126));
        for (text, wrong) in [
            ("", "empty"),
            (".", "empty"),
            ("a..b", "empty part"),
            (".a", "empty part"),
            ("a b.com", "' '"),
            ("caf\u{e9}.com", "'\u{e9}'"),
            ("a.*.com", "*"),
            ("a*.com", "*"),
            ("-a.com", "hyphen"),
            ("a-.com", "hyphen"),
            (long_label.as_str(), "63"),
            (long.as_str(), "253"),
        ] {
            let error = text.parse::<Fqdn>().unwrap_err().to_string();
            assert!(error.contains(wrong), "{text:?}: {error}");
        }
    }

    #[test]
    fn a_name_is_of_a_zone_or_not() {
        let zone = name("example.com");
        assert_eq!(name("nas.example.com").relative_to(&zone), Some("nas"));
        assert_eq!(name("a.b.example.com").relative_to(&zone), Some("a.b"));
        assert_eq!(name("example.com").relative_to(&zone), Some(""));
        assert_eq!(
            name("nasexample.com").relative_to(&zone),
            None,
            "not at a dot"
        );
        assert_eq!(name("example.org").relative_to(&zone), None);
        assert!(name("EXAMPLE.com").is_within(&zone));
        assert_eq!(zone.child("nas").unwrap(), name("nas.example.com"));
        assert_eq!(zone.child("*.nas").unwrap(), name("*.nas.example.com"));
        assert_eq!(zone.child("").unwrap(), zone);
        assert!(zone.child("a b").is_err());
    }

    #[test]
    fn a_name_comes_before_the_names_under_it_and_numbers_by_their_value() {
        let mut names: Vec<Fqdn> = [
            "v.home.arpa",
            "154.a.home.arpa",
            "r.home.arpa",
            "2.a.home.arpa",
            "home.arpa",
            "4.r.home.arpa",
            "57.a.home.arpa",
            "6.home.arpa",
            "4.home.arpa",
            "9.a.home.arpa",
            "ca-203.lan.example.com",
            "ca.lan.example.com",
            "*.lan.example.com",
            "lan.example.com",
            "example.net",
        ]
        .iter()
        .map(|text| name(text))
        .collect();
        names.sort();
        let names: Vec<String> = names.iter().map(ToString::to_string).collect();
        assert_eq!(
            names,
            [
                "home.arpa",
                "4.home.arpa",
                "6.home.arpa",
                "2.a.home.arpa",
                "9.a.home.arpa",
                "57.a.home.arpa",
                "154.a.home.arpa",
                "r.home.arpa",
                "4.r.home.arpa",
                "v.home.arpa",
                "lan.example.com",
                "*.lan.example.com",
                "ca.lan.example.com",
                "ca-203.lan.example.com",
                "example.net",
            ]
        );
        assert_eq!(order("a.example.com", "a.example.com"), Ordering::Equal);
    }

    #[test]
    fn it_is_read_and_written_as_text() {
        let read: Fqdn = serde_json::from_str("\"Nas.Lan.\"").unwrap();
        assert_eq!(read, name("nas.lan"));
        assert_eq!(serde_json::to_string(&read).unwrap(), "\"nas.lan\"");
        assert!(
            serde_json::from_str::<Fqdn>("\"a..b\"")
                .unwrap_err()
                .to_string()
                .contains("empty part")
        );
    }
}
