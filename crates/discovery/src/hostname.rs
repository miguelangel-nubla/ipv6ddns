//! A name a device claims, turned into one DNS label.

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use icu_normalizer::DecomposingNormalizerBorrowed;
use icu_properties::CodePointMapData;
use icu_properties::props::{GeneralCategory, GeneralCategoryGroup};

/// The longest DNS label.
const MAX_LENGTH: usize = 63;

/// Names devices give when they have none.
const PLACEHOLDERS: [&str; 3] = ["localhost", "none", "null"];

/// Apostrophes, dropped rather than made hyphens: `Ana's iPhone` is `anas-iphone`, as Apple writes it.
const APOSTROPHES: [char; 4] = ['\'', '\u{2019}', '\u{2018}', '\u{2bc}'];

/// What is written and never seen, dropped: the soft hyphen, the spaces of no width, the word joiner
/// and the byte order mark.
const UNSEEN: [char; 4] = ['\u{ad}', '\u{200b}', '\u{2060}', '\u{feff}'];

/// The joiners, which Persian and the scripts of India spell with: kept in a word of their script,
/// where IDNA allows them, and dropped anywhere else.
const JOINERS: [char; 2] = ['\u{200c}', '\u{200d}'];

/// Whether it is a mark that goes on the letter before it: an accent, a Thai tone, a virama.
fn mark(c: char) -> bool {
    GeneralCategoryGroup::Mark.contains(CodePointMapData::<GeneralCategory>::new().get(c))
}

/// A host's name: one DNS label, lower case, of letters, digits and hyphens. It is whatever the
/// device claims: nothing proves it, and two hosts can claim the same one.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HostName(Arc<str>);

impl HostName {
    /// The name a device claims, as one label, or none when there is no usable host name in it.
    ///
    /// For a dotted name, `host.domain` or `name.local.`, it is the first label: see
    /// [`free_text`](Self::free_text) for a name whose dots are punctuation. Upper case becomes lower
    /// case, apostrophes are dropped, and each run of spaces, underscores or other punctuation
    /// becomes one hyphen, as in `ESP_1A2B3C` or `Sonos - Kitchen`. Latin letters lose their accents,
    /// `Salón` is `salon`, and a name with letters of another script is written in punycode,
    /// `xn--j1agri5c` for `Кухня`. A name longer than 63 characters is cut, at a hyphen if it has one
    /// near the end.
    ///
    /// Rejected: what is left empty, a label starting with an underscore (a service's), an IP
    /// address instead of a name, and the names devices give when they have none, such as
    /// `localhost` or `(none)`.
    pub fn clean(claimed: &str) -> Option<Self> {
        let claimed = claimed.trim();
        if claimed.trim_end_matches('.').parse::<IpAddr>().is_ok() {
            return None;
        }
        let label = claimed.split('.').next().unwrap_or_default();
        if label.starts_with('_') {
            return None;
        }
        let name = a_label(label)
            .or_else(|| match ascii(label) {
                Some(name) => Some(name),
                None => punycode(label),
            })
            .filter(|name| !name.is_empty() && !PLACEHOLDERS.contains(&name.as_str()))?;
        Some(Self(name.into()))
    }

    /// A name given as free text, such as an SSDP friendly name, made ready for
    /// [`clean`](Self::clean): its dots are punctuation, so `Philips hue (192.168.1.10)` keeps what
    /// follows the first one. An IP address stays as it is, for `clean` to reject.
    pub fn free_text(text: &str) -> String {
        if text.trim().parse::<IpAddr>().is_ok() {
            return text.to_string();
        }
        text.replace('.', " ")
    }

    /// The name in its own script, `кухня` for `xn--j1agri5c`; none for a name in ASCII.
    pub fn unicode(&self) -> Option<String> {
        if !self.0.starts_with("xn--") {
            return None;
        }
        let (unicode, result) = idna::domain_to_unicode(&self.0);
        result.is_ok().then_some(unicode)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A label already in punycode, `xn--j1agri5c`, kept as it is, so a clean name cleans to itself.
fn a_label(label: &str) -> Option<String> {
    let label = label.to_ascii_lowercase();
    let valid = label.starts_with("xn--")
        && label.len() <= MAX_LENGTH
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && {
            let (unicode, result) = idna::domain_to_unicode(&label);
            result.is_ok() && idna::domain_to_ascii(&unicode).is_ok_and(|again| again == label)
        };
    valid.then_some(label)
}

/// The label in ASCII, or none when it has a letter with no Latin form, such as `К` or `居`.
fn ascii(label: &str) -> Option<String> {
    let mut name = String::with_capacity(label.len());
    for c in DecomposingNormalizerBorrowed::new_nfkd()
        .normalize(label)
        .chars()
    {
        match c {
            'a'..='z' | '0'..='9' => name.push(c),
            'A'..='Z' => name.push(c.to_ascii_lowercase()),
            c if APOSTROPHES.contains(&c) || UNSEEN.contains(&c) || JOINERS.contains(&c) => {}
            // The accents a decomposed letter is followed by.
            c if mark(c) => {}
            c => match latin(c) {
                Some(letters) => name.push_str(letters),
                None if c.is_alphanumeric() => return None,
                None => name.push('-'),
            },
        }
    }
    Some(tidy(&name, MAX_LENGTH))
}

/// The Latin letters that have no decomposition, as they are written in ASCII.
fn latin(c: char) -> Option<&'static str> {
    Some(match c {
        'ß' | 'ẞ' => "ss",
        'æ' | 'Æ' => "ae",
        'œ' | 'Œ' => "oe",
        'ø' | 'Ø' => "o",
        'đ' | 'Đ' | 'ð' | 'Ð' => "d",
        'ł' | 'Ł' => "l",
        'ħ' | 'Ħ' => "h",
        'ı' => "i",
        'þ' | 'Þ' => "th",
        _ => return None,
    })
}

/// The label in punycode, its letters kept as they are, cut until it fits in a label.
fn punycode(label: &str) -> Option<String> {
    let mut text = String::with_capacity(label.len());
    for c in label.chars() {
        match c {
            c if APOSTROPHES.contains(&c) || UNSEEN.contains(&c) => {}
            // A mark or a joiner belongs to the letter before it: a word cut at it would be another
            // word, as a Thai one cut at each tone. With no letter before it, it is dropped.
            c if mark(c) || JOINERS.contains(&c) => {
                if !(text.is_empty() || text.ends_with('-')) {
                    text.push(c);
                }
            }
            c if c.is_alphanumeric() => text.extend(c.to_lowercase()),
            _ => text.push('-'),
        }
    }
    // A joiner where IDNA has no use for it, as in Latin or before a hyphen: without them.
    if text.contains(JOINERS) && idna::domain_to_ascii(&text).is_err() {
        text.retain(|c| !JOINERS.contains(&c));
    }
    // Each letter takes at least a character after `xn--`, so the text can't be longer than that.
    let mut text = tidy(&text, MAX_LENGTH - 4);
    while !text.is_empty() {
        if let Ok(name) = idna::domain_to_ascii(&text)
            && name.len() <= MAX_LENGTH
            && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Some(name);
        }
        text.pop();
        text = text.trim_end_matches('-').to_string();
    }
    None
}

/// The name with each run of hyphens made one, none at either end, and at most `most` characters:
/// cut at its last hyphen when that leaves at least half, so as not to end mid-word.
fn tidy(name: &str, most: usize) -> String {
    let mut tidy = String::with_capacity(name.len());
    for c in name.chars() {
        if c != '-' || !(tidy.is_empty() || tidy.ends_with('-')) {
            tidy.push(c);
        }
    }
    if tidy.chars().count() > most {
        tidy = tidy.chars().take(most).collect();
        if let Some(at) = tidy.rfind('-').filter(|&at| at >= tidy.len() / 2) {
            tidy.truncate(at);
        }
    }
    tidy.trim_matches('-').to_string()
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
        for claimed in [
            "",
            ".",
            ".local",
            "_http._tcp.local",
            "*",
            "192.168.1.1",
            "fe80::1",
            "2001:db8::1.",
            "---",
            " ",
            "(none)",
            "localhost",
            "localhost.localdomain",
            "NULL",
        ] {
            assert_eq!(clean(claimed), None, "{claimed:?}");
        }
    }

    #[test]
    fn makes_punctuation_hyphens_and_drops_apostrophes() {
        for (claimed, name) in [
            ("Ana's iPhone", "anas-iphone"),
            ("Ana\u{2019}s iPhone", "anas-iphone"),
            ("Sonos - Kitchen", "sonos-kitchen"),
            ("Kitchen (2)", "kitchen-2"),
            ("a/b", "a-b"),
            ("[TV] Samsung 7 Series (55)", "tv-samsung-7-series-55"),
        ] {
            assert_eq!(clean(claimed).as_deref(), Some(name), "{claimed:?}");
        }
    }

    #[test]
    fn writes_latin_letters_without_their_accents() {
        for (claimed, name) in [
            ("caf\u{e9}", "cafe"),
            ("Sal\u{f3}n TV", "salon-tv"),
            ("Gr\u{f6}\u{df}e", "grosse"),
            ("\u{d8}resund", "oresund"),
            ("\u{c6}ble", "aeble"),
            ("\u{141}\u{f3}d\u{17a}", "lodz"),
        ] {
            assert_eq!(clean(claimed).as_deref(), Some(name), "{claimed:?}");
        }
    }

    #[test]
    fn writes_other_scripts_in_punycode() {
        for (claimed, name) in [
            ("\u{41a}\u{443}\u{445}\u{43d}\u{44f}", "xn--j1agri5c"),
            (
                "\u{5c45}\u{9593}\u{306e}\u{30c6}\u{30ec}\u{30d3}",
                "xn--u9jxjmb3fu53w433d",
            ),
            (
                "Sal\u{f3}n \u{41a}\u{443}\u{445}\u{43d}\u{44f}",
                "xn--saln--2ta989cya7cu5i",
            ),
            ("xn--j1agri5c", "xn--j1agri5c"),
        ] {
            assert_eq!(clean(claimed).as_deref(), Some(name), "{claimed:?}");
        }
    }

    /// A mark stays on its letter, and a joiner in its word: a hyphen in their place cut the word.
    #[test]
    fn keeps_the_marks_and_joiners_a_script_is_written_with() {
        let shown = |s: &str| HostName::clean(s).and_then(|name| name.unicode());
        for (claimed, name) in [
            // Thai, with its tones.
            (
                "\u{e2b}\u{e49}\u{e2d}\u{e07}\u{e19}\u{e31}\u{e48}\u{e07}\u{e40}\u{e25}\u{e48}\u{e19}",
                "\u{e2b}\u{e49}\u{e2d}\u{e07}\u{e19}\u{e31}\u{e48}\u{e07}\u{e40}\u{e25}\u{e48}\u{e19}",
            ),
            // Hindi, with a virama.
            (
                "\u{92c}\u{948}\u{920}\u{915} \u{915}\u{915}\u{94d}\u{937}",
                "\u{92c}\u{948}\u{920}\u{915}-\u{915}\u{915}\u{94d}\u{937}",
            ),
            // Persian, with a joiner of no width.
            (
                "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
                "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
            ),
            // A mark or a joiner with no letter before it is dropped.
            (
                "\u{e49} \u{200d}\u{41a}\u{443}\u{445}\u{43d}\u{44f}",
                "\u{43a}\u{443}\u{445}\u{43d}\u{44f}",
            ),
        ] {
            assert_eq!(shown(claimed).as_deref(), Some(name), "{claimed:?}");
        }
        for (claimed, name) in [
            // What is never seen is no hyphen.
            ("na\u{ad}s", "nas"),
            ("na\u{200b}s\u{feff}", "nas"),
            ("na\u{200d}s", "nas"),
            // A joiner between pictures, which are punctuation.
            ("\u{1f468}\u{200d}\u{1f469} TV", "tv"),
            // A joiner IDNA has no use for, among letters of another script.
            (
                "\u{41a}\u{443}\u{200d}\u{445}\u{43d}\u{44f}",
                "xn--j1agri5c",
            ),
        ] {
            assert_eq!(clean(claimed).as_deref(), Some(name), "{claimed:?}");
        }
    }

    #[test]
    fn cuts_a_long_name_at_a_hyphen() {
        assert_eq!(clean(&"a".repeat(70)), Some("a".repeat(63)));
        let words = "word-".repeat(20);
        let cut = clean(&words).unwrap();
        assert!(cut.len() <= 63 && !cut.ends_with('-'), "{cut}");
        assert_eq!(cut, "word-".repeat(11) + "word");
        let long = "\u{41a}\u{443}\u{445}\u{43d}\u{44f}".repeat(20);
        let cut = clean(&long).unwrap();
        assert!(cut.starts_with("xn--") && cut.len() <= 63, "{cut}");
    }

    #[test]
    fn a_free_text_name_keeps_what_follows_its_dots() {
        let text = |s: &str| clean(&HostName::free_text(s));
        assert_eq!(
            text("Philips hue (192.168.1.10)").as_deref(),
            Some("philips-hue-192-168-1-10")
        );
        assert_eq!(text("Mr. Smith's TV").as_deref(), Some("mr-smiths-tv"));
        assert_eq!(text("192.168.1.10"), None);
    }

    #[test]
    fn a_clean_name_cleans_to_itself() {
        for claimed in [
            "Ana's iPhone",
            "Sal\u{f3}n \u{41a}\u{443}\u{445}\u{43d}\u{44f}",
            "\u{5c45}\u{9593}\u{306e}\u{30c6}\u{30ec}\u{30d3}",
            "Gr\u{f6}\u{df}e",
            "\u{e2b}\u{e49}\u{e2d}\u{e07}",
            "\u{645}\u{6cc}\u{200c}\u{62e}\u{648}\u{627}\u{647}\u{645}",
            &"word-".repeat(20),
            &"\u{41a}\u{443}\u{445}".repeat(30),
        ] {
            let once = clean(claimed).unwrap();
            assert_eq!(clean(&once).as_deref(), Some(once.as_str()), "{claimed:?}");
        }
    }

    #[test]
    fn a_punycode_name_is_shown_in_its_script() {
        let kitchen = HostName::clean("\u{41a}\u{443}\u{445}\u{43d}\u{44f}").unwrap();
        assert_eq!(
            kitchen.unicode().as_deref(),
            Some("\u{43a}\u{443}\u{445}\u{43d}\u{44f}")
        );
        assert_eq!(HostName::clean("nas").unwrap().unicode(), None);
    }
}
