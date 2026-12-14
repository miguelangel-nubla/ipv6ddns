//! A name a device claims, turned into one DNS label.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

/// The longest DNS label.
const MAX_LENGTH: usize = 63;

/// A host's name: one DNS label, lower case, of letters, digits and hyphens. It is whatever the
/// device claims: nothing proves it, and two hosts can claim the same one.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostName(Arc<str>);

impl HostName {
    /// The name a device claims, as one label, or none when there is no usable host name in it.
    ///
    /// For a dotted name, `host.domain` or `name.local.`, it is the first label. Upper case becomes
    /// lower case. An underscore or space inside, as in the `ESP_1A2B3C` devices give their DHCP
    /// server, becomes a hyphen, and hyphens at either end are dropped.
    ///
    /// Anything else is rejected, never mapped to a name: an empty label, a label starting with an
    /// underscore (a service's), any other character such as the `*` of a lease without a name, a
    /// non-ASCII byte, a label longer than 63 characters, and an IP address instead of a name.
    pub fn clean(claimed: &str) -> Option<Self> {
        if claimed.trim_end_matches('.').parse::<IpAddr>().is_ok() {
            return None;
        }
        let label = claimed.split('.').next().unwrap_or_default();
        if label.is_empty() || label.starts_with('_') {
            return None;
        }
        let mut clean = String::with_capacity(label.len());
        for c in label.chars() {
            clean.push(match c {
                'a'..='z' | '0'..='9' | '-' => c,
                'A'..='Z' => c.to_ascii_lowercase(),
                '_' | ' ' => '-',
                _ => return None,
            });
        }
        let clean = clean.trim_matches('-');
        if clean.is_empty() || clean.len() > MAX_LENGTH {
            return None;
        }
        Some(Self(clean.into()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for HostName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&*self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::HostName;

    fn clean(s: &str) -> Option<String> {
        HostName::clean(s).map(|n| n.to_string())
    }

    #[test]
    fn takes_the_first_label_in_lower_case() {
        assert_eq!(clean("NAS").as_deref(), Some("nas"));
        assert_eq!(clean("nas.local.").as_deref(), Some("nas"));
        assert_eq!(clean("Living-Room.lan").as_deref(), Some("living-room"));
    }

    #[test]
    fn makes_underscores_and_spaces_hyphens() {
        assert_eq!(clean("ESP_1A2B3C").as_deref(), Some("esp-1a2b3c"));
        assert_eq!(clean("my phone").as_deref(), Some("my-phone"));
        assert_eq!(clean("-edge- ").as_deref(), Some("edge"));
    }

    #[test]
    fn refuses_what_is_no_host_name() {
        let long = "a".repeat(64);
        for claimed in [
            "",
            ".",
            ".local",
            "_http._tcp.local",
            "*",
            "caf\u{e9}",
            "a/b",
            "192.168.1.1",
            "fe80::1",
            "2001:db8::1.",
            "---",
            " ",
            long.as_str(),
        ] {
            assert_eq!(clean(claimed), None, "{claimed:?}");
        }
        assert!(clean(&"a".repeat(63)).is_some());
    }
}
