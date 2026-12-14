//! A blocklist: the names on a list someone else maintains, each blocking every name below it.

/// A list's names, lower case, without a trailing dot, sorted, in one buffer: a list costs the
/// length of its names plus four bytes each.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Blocklist {
    buffer: String,
    /// Where each name starts; it ends where the next starts.
    starts: Vec<u32>,
    /// The lines that are not a name, a comment, or anything a DNS list contains.
    pub unreadable: usize,
}

/// The machine's own names, which a hosts file has and no list blocks.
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

/// Whether a text is a name as lists write them: letters, digits, hyphens and underscores, with
/// dots between labels, and not an address. A single label, such as `com`, is a name and blocks
/// everything below it: a list may mean that.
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

/// The names on a line of a list, as written, minus a trailing dot: none for a comment or a blank
/// line, and `None` for a line in a form no DNS list uses. Each still has to be checked to be a
/// name; nothing is copied.
fn said(text: &str) -> Option<impl Iterator<Item = &str> + Clone> {
    let text = text.trim();
    let mut first = None;
    let mut rest = "".split_whitespace();
    if !(text.is_empty() || text.starts_with(['#', '!', '['])) {
        (first, rest) = fields(text)?;
    }
    Some(
        first
            .into_iter()
            .chain(rest)
            .map(|name| name.trim_end_matches('.'))
            .filter(|name| !OWN.iter().any(|own| own.eq_ignore_ascii_case(name))),
    )
}

/// The fields of a line that isn't a comment: a name alone, or the names after an address.
fn fields(text: &str) -> Option<(Option<&str>, std::str::SplitWhitespace<'_>)> {
    // Anything after a # that follows a space is a comment.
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
    if fields.clone().next().is_none() {
        // A name alone, or a domain rule: ||ads.example.com^, or *.ads.example.com.
        let rule = first
            .strip_prefix("||")
            .and_then(|rest| rest.strip_suffix('^'));
        let name = rule.unwrap_or(first);
        Some((Some(name.strip_prefix("*.").unwrap_or(name)), fields))
    } else if first
        .split_once('%')
        .map_or(first, |(address, _zone)| address)
        .parse::<std::net::IpAddr>()
        .is_ok()
    {
        // A hosts-file line: an address, then one or more names.
        Some((None, fields))
    } else {
        None
    }
}

/// The names on a line of a list, in lower case: none for a comment or a blank line, and `None` for
/// an unreadable line, such as one with a name that isn't a name.
#[cfg(test)]
fn line(text: &str) -> Option<Vec<String>> {
    let names = said(text)?;
    names
        .clone()
        .all(is_name)
        .then(|| names.map(str::to_ascii_lowercase).collect())
}

/// Where the name starting at an offset ends, in a buffer of newline-terminated names.
fn end(buffer: &[u8], start: usize) -> usize {
    buffer[start..]
        .iter()
        .position(|b| *b == b'\n')
        .map_or(buffer.len(), |length| start + length)
}

impl Blocklist {
    /// Reads a list: a text file, one entry per line. Windows line endings and a byte order mark
    /// are not part of the names.
    ///
    /// The names are written in lower case into one buffer, each ended by a newline, with their
    /// start offsets alongside, and only the offsets are sorted: reading a list takes about twice
    /// the length of its names, and no allocation per name.
    pub fn parse(text: &str) -> Self {
        let mut read: Vec<u8> = Vec::new();
        let mut starts: Vec<u32> = Vec::new();
        let mut unreadable = 0;
        for text in text.trim_start_matches('\u{feff}').lines() {
            let Some(names) = said(text).filter(|names| names.clone().all(is_name)) else {
                unreadable += 1;
                continue;
            };
            for name in names {
                let Ok(start) = u32::try_from(read.len()) else {
                    break;
                };
                starts.push(start);
                read.extend(name.bytes().map(|b| b.to_ascii_lowercase()));
                read.push(b'\n');
            }
        }
        let name = |start: &u32| {
            let start = *start as usize;
            &read[start..end(&read, start)]
        };
        // Two names compared up to either's newline: it sorts below every byte a name has, so a
        // name sorts before the names it is a prefix of, as it would alone.
        let compare = |a: &u32, b: &u32| {
            let (a, b) = (&read[*a as usize..], &read[*b as usize..]);
            for (a, b) in a.iter().zip(b) {
                if a != b || *a == b'\n' {
                    return a.cmp(b);
                }
            }
            std::cmp::Ordering::Equal
        };
        starts.sort_unstable_by(compare);
        starts.dedup_by(|a, b| compare(a, b).is_eq());
        // Every name once, without its newline, in the order of the offsets.
        let length = starts.iter().map(|start| name(start).len()).sum();
        let mut buffer = String::with_capacity(length);
        for start in &mut starts {
            // Each is only letters, digits, hyphens, underscores and dots, as `is_name` checked.
            let text = std::str::from_utf8(name(start)).unwrap_or_default();
            // No longer than the first buffer, whose offsets all fit: never `u32::MAX`.
            *start = u32::try_from(buffer.len()).unwrap_or(u32::MAX);
            buffer.push_str(text);
        }
        drop(read);
        starts.shrink_to_fit();
        Self {
            buffer,
            starts,
            unreadable,
        }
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

    /// Whether the list has a name, or a name above it, in any case, with or without a trailing
    /// dot. A label with an escaped dot is split there: a name no host has may be blocked as below
    /// a listed one, never the other way round.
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

    /// Every name of a list, in the order it keeps them.
    fn names(list: &Blocklist) -> Vec<&str> {
        (0..list.len()).map(|index| list.at(index)).collect()
    }

    #[test]
    fn a_name_said_again_in_other_letters_or_forms_is_kept_once() {
        let list = Blocklist::parse(
            "ads.example.com\nADS.example.COM\nads.example.com.\n0.0.0.0 Ads.Example.Com ads.example.com\n||ads.example.com^\n*.ads.example.com\n",
        );
        assert_eq!(names(&list), ["ads.example.com"]);
        assert_eq!((list.unreadable, list.bytes()), (0, 15 + 4));
    }

    #[test]
    fn the_names_are_kept_sorted_by_their_bytes_whatever_their_order_in_the_list() {
        // A name that is a prefix of another sorts before it, and a hyphen or a digit before a dot
        // or a letter, by byte value.
        let text = "b.example\na\n0.0.0.0 a.b a-b\nab\na.b.c\n_x\nA0\nB.EXAMPLE\na\n";
        let list = Blocklist::parse(text);
        let mut expected: Vec<String> = text
            .lines()
            .flat_map(|line| line.split_whitespace().filter(|name| *name != "0.0.0.0"))
            .map(str::to_ascii_lowercase)
            .collect();
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(names(&list), expected);
        assert_eq!(
            names(&list),
            ["_x", "a", "a-b", "a.b", "a.b.c", "a0", "ab", "b.example"]
        );
        for name in expected {
            assert!(list.blocks(&name), "{name}");
        }
        assert!(!list.blocks("b"));
    }

    #[test]
    fn an_unreadable_line_leaves_nothing_of_its_names_and_comments_none_at_all() {
        let list = Blocklist::parse(
            "# first.example\n0.0.0.0 kept.example bad/name gone.example\n! second.example\nafter.example # third.example\n0.0.0.0 last.example\t# fourth.example\n[third]\n",
        );
        assert_eq!(names(&list), ["after.example", "last.example"]);
        assert_eq!(list.unreadable, 1);
        for not in [
            "kept.example",
            "gone.example",
            "first.example",
            "third.example",
        ] {
            assert!(!list.blocks(not), "{not}");
        }
    }

    #[test]
    fn a_list_of_nothing_but_comments_and_its_own_names_is_empty() {
        let list = Blocklist::parse("# a\n\n127.0.0.1 localhost LocalHost.\n::1 ip6-localhost\n");
        assert_eq!(list, Blocklist::default());
        assert_eq!(list.bytes(), 0);
    }

    #[test]
    fn a_long_list_keeps_each_name_once_and_finds_every_one() {
        let mut text = String::new();
        for index in (0..5000).rev() {
            text.push_str(&format!(
                "0.0.0.0 n{index}.example N{}.Example\n",
                index / 2
            ));
        }
        let list = Blocklist::parse(&text);
        assert_eq!(list.len(), 5000);
        assert!(names(&list).windows(2).all(|pair| pair[0] < pair[1]));
        assert!((0..5000).all(|index| list.blocks(&format!("x.n{index}.example"))));
        assert!(!list.blocks("n5000.example"));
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
