//! A blocklist: the names of a list that others keep, each with every name below it.

/// The names of a list, in lower case and without a dot at their end, sorted, in one buffer:
/// a list takes the length of its names, and four bytes more each.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blocklist {
    buffer: String,
    /// Where each name starts: it ends where the next starts.
    starts: Vec<u32>,
    /// The lines that are no name, no comment and nothing a list of DNS has.
    pub unreadable: usize,
}

/// The names of the machine itself, which a hosts file has and no list blocks.
const OWN: &[&str] = &[
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-localnet",
    "ip6-mcastprefix",
    "ip6-allnodes",
    "ip6-allrouters",
    "ip6-allhosts",
    "0.0.0.0",
];

/// Whether a text is a name as a list writes one: of letters, digits, hyphens and underscores,
/// with a dot between its parts, and no address. One part alone is a name, as `com`, which
/// blocks every name below it: a list may mean it.
fn is_name(text: &str) -> bool {
    text.len() <= 253
        && text.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
        && text.parse::<std::net::Ipv4Addr>().is_err()
}

/// The names of a line of a list: none, of a comment or a blank line. None at all, of a line
/// that is unreadable.
fn line(text: &str) -> Option<Vec<String>> {
    let text = text.trim();
    if text.is_empty() || text.starts_with(['#', '!', '[']) {
        return Some(Vec::new());
    }
    // What follows a # after a space is a comment.
    let text = text
        .split(" #")
        .next()
        .unwrap_or(text)
        .split("\t#")
        .next()
        .unwrap_or(text)
        .trim();
    let mut fields = text.split_whitespace();
    let first = fields.next().unwrap_or_default();
    let rest: Vec<&str> = fields.collect();
    let said: Vec<&str> = if rest.is_empty() {
        // A name alone, or a rule of a domain: ||ads.example.com^, or *.ads.example.com.
        let rule = first
            .strip_prefix("||")
            .and_then(|rest| rest.strip_suffix('^'));
        let name = rule.unwrap_or(first);
        vec![name.strip_prefix("*.").unwrap_or(name)]
    } else if first
        .split_once('%')
        .map_or(first, |(address, _zone)| address)
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        // A line of a hosts file: an address, and its names, one or more.
        rest
    } else {
        return None;
    };
    let mut names = Vec::new();
    for name in said {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if OWN.contains(&name.as_str()) {
            continue;
        }
        // One name that is none makes the whole line unreadable.
        if !is_name(&name) {
            return None;
        }
        names.push(name);
    }
    Some(names)
}

impl Blocklist {
    /// Reads a list: a text file, each line by itself. A file saved by Windows has its line
    /// ends, and a mark at its start, which are no part of the names.
    pub fn parse(text: &str) -> Self {
        let mut names: Vec<String> = Vec::new();
        let mut unreadable = 0;
        for text in text.trim_start_matches('\u{feff}').lines() {
            match line(text) {
                Some(found) => names.extend(found),
                None => unreadable += 1,
            }
        }
        names.sort_unstable();
        names.dedup();
        let mut list = Self {
            buffer: String::with_capacity(names.iter().map(String::len).sum()),
            starts: Vec::with_capacity(names.len()),
            unreadable,
        };
        for name in names {
            list.starts
                .push(u32::try_from(list.buffer.len()).unwrap_or(u32::MAX));
            list.buffer.push_str(&name);
        }
        list
    }

    /// How many names it has.
    pub fn len(&self) -> usize {
        self.starts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.starts.is_empty()
    }

    /// The memory its names take.
    pub fn bytes(&self) -> usize {
        self.buffer.len() + self.starts.len() * 4
    }

    fn at(&self, index: usize) -> &str {
        let start = self.starts[index] as usize;
        let end = self
            .starts
            .get(index + 1)
            .map_or(self.buffer.len(), |next| *next as usize);
        &self.buffer[start..end]
    }

    fn has(&self, name: &str) -> bool {
        let (mut low, mut high) = (0, self.starts.len());
        while low < high {
            let middle = (low + high) / 2;
            match self.at(middle).cmp(name) {
                std::cmp::Ordering::Equal => return true,
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
            }
        }
        false
    }

    /// Whether the list has a name, or one above it: in any letters, with a dot at its end or
    /// without.
    pub fn blocks(&self, name: &str) -> bool {
        let lower = name.trim_end_matches('.').to_ascii_lowercase();
        let mut rest = lower.as_str();
        loop {
            if self.has(rest) {
                return true;
            }
            match rest.split_once('.') {
                Some((_, above)) => rest = above,
                None => return false,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_is_read_line_by_line_in_the_forms_lists_have() {
        let list = Blocklist::parse(
            "\u{feff}# a comment\r\n! another\r\n[Adblock Plus 2.0]\r\n\r\nads.example.com\r\n0.0.0.0 Tracker.example.net # ads\n127.0.0.1 localhost\n::1 ip6-localhost\n||rule.example.org^\n*.wild.example.org\nads.example.com.\n||example.com/ads^\n||example.com^$third-party\nads.example.com#ads\nnot a name at all\n0.0.0.0\nsingle\n",
        );
        assert_eq!(list.len(), 5, "each once");
        assert_eq!(list.unreadable, 4);
        assert_eq!(
            list.bytes(),
            "ads.example.comrule.example.orgsingletracker.example.netwild.example.org".len() + 20
        );
        for blocked in [
            "single",
            "x.single",
            "ads.example.com",
            "ADS.Example.Com.",
            "x.y.ads.example.com",
            "tracker.example.net",
            "rule.example.org",
            "a.wild.example.org",
            "wild.example.org",
        ] {
            assert!(list.blocks(blocked), "{blocked}");
        }
        for not in [
            "example.com",
            "sads.example.com",
            "example.org",
            "com",
            "localhost",
            "",
        ] {
            assert!(!list.blocks(not), "{not}");
        }
        assert!(Blocklist::parse("<html><body>503</body></html>\n").is_empty());
    }

    #[test]
    fn a_line_of_a_hosts_file_gives_every_name_it_has() {
        let list = Blocklist::parse(
            "0.0.0.0 a.example.com b.example.com\tc.example.com # ads\n127.0.0.1 localhost router lan\n0.0.0.0 ok.example.com not/a/name\n",
        );
        assert_eq!(list.len(), 5);
        for blocked in [
            "a.example.com",
            "b.example.com",
            "c.example.com",
            "router",
            "x.lan",
        ] {
            assert!(list.blocks(blocked), "{blocked}");
        }
        assert!(!list.blocks("localhost"));
        assert_eq!(
            (list.unreadable, list.blocks("ok.example.com")),
            (1, false),
            "a name that is none makes its whole line unreadable"
        );
    }

    #[test]
    fn a_rule_for_something_other_than_dns_is_unreadable() {
        for rule in [
            "@@||example.com^",
            "example.com##.ad",
            "/ads/",
            "||ads.example.com^|",
            "||ads.example.com^$important",
            "address=/ads.example.com/0.0.0.0",
            "*.*.example.com",
            "*",
        ] {
            assert_eq!(line(rule), None, "{rule}");
        }
    }

    #[test]
    fn a_text_that_is_no_name_is_unreadable() {
        let long = format!("{}.example", "a".repeat(250));
        let label = format!("{}.example", "a".repeat(64));
        for not in [
            "192.0.2.1",
            "a..b",
            label.as_str(),
            long.as_str(),
            "bücher.example",
            "ads\0.example.com",
        ] {
            assert_eq!(line(not), None, "{not:?}");
        }
        for name in ["xn--bcher-kva.example", "_dmarc.example.com"] {
            assert_eq!(line(name), Some(vec![name.to_owned()]), "{name}");
        }
    }

    #[test]
    fn a_comment_gives_nothing_and_a_bang_inside_a_line_is_none() {
        for comment in [
            "#",
            "\t# a comment",
            "[Adblock Plus 2.0]",
            "0.0.0.0 0.0.0.0",
        ] {
            assert_eq!(line(comment), Some(Vec::new()), "{comment:?}");
        }
        assert_eq!(line("ads.example.com ! a comment"), None);
    }

    #[test]
    fn an_address_with_a_zone_is_a_line_of_a_hosts_file() {
        assert_eq!(line("fe80::1%lo0 localhost"), Some(Vec::new()));
        assert_eq!(
            line("fe80::1%lo0 ads.example.com"),
            Some(vec!["ads.example.com".to_owned()])
        );
    }

    #[test]
    fn a_byte_order_mark_counts_at_the_start_of_the_file_alone() {
        assert_eq!(Blocklist::parse("\u{feff}"), Blocklist::default());
        let later = Blocklist::parse("a.example\n\u{feff}b.example\n");
        assert_eq!((later.len(), later.unreadable), (1, 1));
        let comment = Blocklist::parse("\u{feff}# a comment\n");
        assert_eq!(comment, Blocklist::default());
    }

    #[test]
    fn a_line_longer_than_any_name_is_unreadable_and_the_next_is_read() {
        let list = Blocklist::parse(&format!("{}\nads.example.com\n", "a".repeat(100_000)));
        assert_eq!(list.unreadable, 1);
        assert!(list.blocks("ads.example.com"));
    }

    #[test]
    fn a_name_is_blocked_by_its_own_labels_alone() {
        let list = Blocklist::parse("ads.example.com\ncom.example\nxn--bcher-kva.example\n");
        for not in ["ads.example.com.evil", ".", "com"] {
            assert!(!list.blocks(not), "{not}");
        }
        assert!(list.blocks("shop.xn--bcher-kva.example"));
    }
}
