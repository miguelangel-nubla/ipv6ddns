use super::*;

#[test]
fn a_time_and_a_date_are_said_as_a_person_reads_them() {
    let told: Vec<String> = [5, 171, 3600 * 3 + 59 * 60 + 12, 86400 * 12 + 3600 * 5]
        .iter()
        .map(|seconds| lasting(Duration::from_secs(*seconds)))
        .collect();
    assert_eq!(told, ["5s", "2m51s", "3h59m", "12d5h"]);
    assert_eq!(date(0), "1970-01-01T00:00:00Z");
    assert_eq!(date(1_796_141_428), "2026-12-01T16:10:28Z");
    assert_eq!(date(1_709_251_199), "2024-02-29T23:59:59Z", "a leap day");
    assert_eq!(date(951_782_400), "2000-02-29T00:00:00Z");
}

/// The page without the folding: its lines, with their links.
fn unfolded(page: &str) -> String {
    let mut out = String::new();
    let mut rest = page;
    while let Some(at) = rest.find("<f-s>") {
        out.push_str(&rest[..at]);
        rest = rest[at..].split_once("</f-s>").unwrap().1;
    }
    let page = out + rest;
    let (mut out, mut rest) = (String::new(), page.as_str());
    while let Some(at) = rest.find("<f-").or_else(|| rest.find("</f-")) {
        let at = rest.find("</f-").map_or(at, |close| close.min(at));
        out.push_str(&rest[..at]);
        rest = rest[at..].split_once('>').unwrap().1;
    }
    out + rest
}

/// The page without links or folding: the lines as drawn.
fn unlinked(page: &str) -> String {
    let page = unfolded(page);
    let mut out = String::new();
    let mut rest = page.as_str();
    while let Some(at) = rest.find("<a ") {
        out.push_str(&rest[..at]);
        rest = rest[at..].split_once('>').unwrap().1;
    }
    (out + rest).replace("</a>", "")
}

#[test]
fn the_page_leads_from_what_names_a_thing_to_its_place() {
    let host = |mac: &str, name: &str, ip: &str| {
        Line::empty().part(Role::Mac, mac).with(vec![
            Line::quiet("names:").with(vec![Line::empty().part(Role::Host, name)]),
            Line::quiet("addresses:").with(vec![Line::empty().part(Role::Address, ip).with(vec![
                    Line::quiet("task ").part(Role::Task, "a b").with(vec![
                        Line::empty().part(Role::Host, "nas.example.com"),
                    ]),
                    Line::quiet("in ")
                        .part(Role::Address, "2001:db8::/64")
                        .part(Role::Quiet, " of ")
                        .part(Role::Host, "router"),
                ])]),
        ])
    };
    let sections = vec![
        Line::section("DNS").with(vec![
            Line::empty()
                .part(Role::Zone, "example.com")
                .text(", answered by the resolver ")
                .part(Role::Object, "lan")
                .with(vec![
                    Line::empty().part(Role::Host, "nas.example.com").with(vec![
                        Line::empty().part(Role::Address, "2001:db8::5"),
                        Line::empty().part(Role::Address, "192.0.2.9"),
                    ]),
                ]),
        ]),
        Line::section("Resolvers").with(vec![
            Line::empty()
                .part(Role::Object, "lan")
                .with(vec![Line::empty().part(Role::Zone, "example.com")]),
        ]),
        Line::section("Listeners").with(vec![Line::empty().part(Role::Object, "lan")]),
        Line::section("Networks").with(vec![
            Line::empty()
                .part(Role::Address, "2001:db8::/64")
                .part(Role::Quiet, " of ")
                .part(Role::Host, "router"),
        ]),
        Line::section("Discovery").with(vec![
            host("00:11:22:33:44:55", "nas", "2001:db8::5"),
            host("00:11:22:33:44:01", "router", "2001:db8::1"),
            // Two hosts claim the same name: it links to neither.
            host("00:11:22:33:44:02", "twin", "2001:db8::2"),
            host("00:11:22:33:44:03", "twin", "2001:db8::3"),
        ]),
        Line::section("Tasks").with(vec![Line::empty().part(Role::Task, "a b").with(vec![
            Line::empty().part(Role::Host, "nas"),
            Line::empty().part(Role::Host, "twin"),
            Line::empty().part(Role::Mac, "00:11:22:33:44:01"),
            Line::empty().part(Role::Mac, "00:11:22:33:44:99"),
        ])]),
    ];
    let page = unfolded(&page(&sections));
    for drawn in [
        // Each thing's own anchor, once, and its mentions elsewhere link there.
        "    <a id=\"zone-example.com\"><span class=\"zone\">example.com</span></a>, answered by the resolver <a href=\"#resolver-lan\"><span class=\"object\">lan</span></a>\n",
        "        <a id=\"name-nas.example.com\"><span class=\"host\">nas.example.com</span></a>\n",
        // A name's address links to the host that has it; one no host has links nowhere.
        "            <a href=\"#address-2001:db8::5\"><span class=\"address\">2001:db8::5</span></a>\n",
        "            <span class=\"address\">192.0.2.9</span>\n",
        "    <a id=\"resolver-lan\"><span class=\"object\">lan</span></a>\n        <a href=\"#zone-example.com\"><span class=\"zone\">example.com</span></a>\n",
        // A listener and a resolver with the same name are two anchors.
        "    <a id=\"listener-lan\"><span class=\"object\">lan</span></a>\n",
        "    <a id=\"network-2001:db8::_2f64\"><span class=\"address\">2001:db8::/64</span></a><span class=\"quiet\"> of </span><a href=\"#host-00:11:22:33:44:01\"><span class=\"host\">router</span></a>\n",
        "    <a id=\"host-00:11:22:33:44:55\"><span class=\"mac\">00:11:22:33:44:55</span></a>\n",
        // A name a host claims belongs to its own anchor: it links nowhere there.
        "            <span class=\"host\">nas</span>\n",
        "            <a id=\"address-2001:db8::5\"><span class=\"address\">2001:db8::5</span></a>\n",
        "<span class=\"quiet\">task </span><a href=\"#task-a_20b\"><span class=\"task\">a b</span></a>\n",
        "                    <a href=\"#name-nas.example.com\"><span class=\"host\">nas.example.com</span></a>\n",
        "<span class=\"quiet\">in </span><a href=\"#network-2001:db8::_2f64\"><span class=\"address\">2001:db8::/64</span></a>",
        "    <a id=\"task-a_20b\"><span class=\"task\">a b</span></a>\n",
        "        <a href=\"#host-00:11:22:33:44:55\"><span class=\"host\">nas</span></a>\n",
        "        <span class=\"host\">twin</span>\n",
        "        <a href=\"#host-00:11:22:33:44:01\"><span class=\"mac\">00:11:22:33:44:01</span></a>\n",
        // A host the page has no anchor for.
        "        <span class=\"mac\">00:11:22:33:44:99</span>\n",
    ] {
        assert!(page.contains(drawn), "{drawn} in {page}");
    }
    // No anchor twice, and every link points to an existing anchor.
    let ids: Vec<&str> = page
        .split("<a id=\"")
        .skip(1)
        .map(|r| r.split('"').next().unwrap())
        .collect();
    let once: std::collections::HashSet<&str> = ids.iter().copied().collect();
    assert_eq!(ids.len(), once.len(), "{ids:?}");
    for to in page
        .split("<a href=\"#")
        .skip(1)
        .map(|r| r.split('"').next().unwrap())
    {
        assert!(once.contains(to), "{to}");
    }
}

#[test]
fn the_page_folds_what_has_lines_under_it_and_many_start_folded() {
    let host = |n: usize| {
        Line::empty()
            .part(Role::Mac, format!("00:11:22:33:44:{n:02x}"))
            .with(vec![
                Line::quiet("names:").with(vec![
                    Line::empty().part(Role::Host, format!("host{n}")),
                    Line::empty().part(Role::Host, "a<b"),
                ]),
                Line::quiet("addresses:").with(vec![
                    Line::empty()
                        .part(Role::Address, format!("2001:db8::{n}"))
                        .with(vec![Line::quiet("taken by no task")]),
                ]),
            ])
    };
    let name = |n: usize| {
        Line::empty()
            .part(Role::Host, format!("n{n}.example.com"))
            .with(vec![
                Line::empty().part(Role::Address, "192.0.2.1"),
                Line::empty().part(Role::Address, "2001:db8::1"),
                Line::quiet("a detail"),
            ])
    };
    let sections = |hosts: usize| {
        vec![
            Line::section("DNS").with(vec![
                Line::empty()
                    .part(Role::Zone, "example.com")
                    .with((0..2).map(name).collect()),
            ]),
            Line::section("Recent").with(vec![Line::quiet("a thing that happened")]),
            Line::section("Discovery")
                .text(" some hosts")
                .with((0..hosts).map(host).collect()),
        ]
    };
    let few = page(&sections(MANY));
    // A section folds, and never starts folded; a line directly under it is what the filter
    // shows or hides, and folds if it has lines under it, with its own key.
    for drawn in [
        "<f-e class=\"\" data-k=\"DNS\"><f-h><f-t></f-t><span class=\"heading\">DNS:</span>\n</f-h><f-b>",
        "<f-e class=\"u\" data-k=\"DNS/example.com\"><f-h>    <f-t></f-t><a id=\"zone-example.com\"><span class=\"zone\">example.com</span></a><f-s>  2 names</f-s>\n</f-h><f-b>",
        // A zone's name too, and folded it shows its addresses.
        "<f-e class=\"u\" data-k=\"DNS/example.com/n1.example.com\"><f-h>        <f-t></f-t><a id=\"name-n1.example.com\"><span class=\"host\">n1.example.com</span></a><f-s>  192.0.2.1, 2001:db8::1</f-s>\n</f-h><f-b>",
        // A line with nothing under it doesn't fold.
        "<f-u class=\"u\">    <span class=\"quiet\">a thing that happened</span>\n</f-u>\n</f-b></f-e><f-e class=\"\" data-k=\"Discovery\">",
        "<f-e class=\"u\" data-k=\"Discovery/00:11:22:33:44:03\"><f-h>    <f-t></f-t>",
        // A folded host shows its names and address count.
        "<f-s>  host3, a&lt;b, 1 address</f-s>\n</f-h><f-b>",
        // Deeper lines fold, and the filter leaves them to their host.
        "<f-e class=\"\" data-k=\"Discovery/00:11:22:33:44:03/names:\"><f-h>        <f-t></f-t><span class=\"quiet\">names:</span>\n</f-h><f-b>            <span class=\"host\">host3</span>\n",
    ] {
        assert!(few.contains(drawn), "{drawn} in {few}");
    }
    assert!(!few.contains("class=\"u d\""), "{few}");
    // More lines under one than the threshold: each starts folded, when the page has its
    // script.
    let many = page(&sections(MANY + 1));
    assert_eq!(
        many.matches("<f-e class=\"u d\" data-k=\"Discovery/")
            .count(),
        MANY + 1
    );
    assert!(
        many.contains("<f-e class=\"\" data-k=\"Discovery\">"),
        "{many}"
    );
    assert!(
        many.contains("<f-e class=\"u\" data-k=\"DNS/example.com\">"),
        "{many}"
    );
    // Every key once, every mark closed, and the lines match the text.
    let keys: Vec<&str> = many
        .split("data-k=\"")
        .skip(1)
        .map(|r| r.split('"').next().unwrap())
        .collect();
    let once: std::collections::HashSet<&str> = keys.iter().copied().collect();
    assert_eq!(keys.len(), once.len());
    for mark in ["f-e", "f-h", "f-b", "f-u", "f-s", "f-t"] {
        assert_eq!(
            many.matches(&format!("<{mark}")).count(),
            many.matches(&format!("</{mark}>")).count(),
            "{mark}"
        );
    }
    let lines = unlinked(&many);
    let lines = lines
        .split("<pre>")
        .nth(1)
        .unwrap()
        .split("</pre>")
        .next()
        .unwrap();
    let mut plain = String::new();
    let mut rest = lines;
    while let Some(at) = rest.find('<') {
        plain.push_str(&rest[..at]);
        rest = rest[at..].split_once('>').unwrap().1;
    }
    plain.push_str(rest);
    assert_eq!(plain.replace("&lt;", "<"), text(&sections(MANY + 1)));
    // The window scrolls the wide lines, not a box of their own: its scroll bar would be at the end
    // of the report, and the marks would stay behind.
    assert!(!many.contains("overflow"), "{many}");
    assert!(many.contains("f-t {\n  position: relative;\n}"), "{many}");
    // The folding and filtering are in the page, and redrawn lines are folded again.
    assert!(many.contains(FOLDS) && many.contains(TOGGLES) && many.contains("id=\"filter\""));
    assert!(many.contains("<script>document.documentElement.className = \"js\";</script>"));
    assert!(REFRESH.contains("window.ipv6ddnsDrawn()"));
    assert!(
        many.contains(".js f-e.d:not(.open) > f-b {\n  display: none;\n}"),
        "{many}"
    );
}

#[test]
fn the_text_and_the_page_draw_the_same_lines() {
    let sections = vec![
        Line::section("DNS").text(" 1 names").with(vec![
            Line::empty()
                .part(Role::Zone, "lan")
                .text(": lan.example.com")
                .with(vec![
                    Line::empty()
                        .part(Role::Host, "nas")
                        .text(": <ok> & more")
                        .mood(Mood::Works)
                        .with(vec![Line::empty().part(Role::Address, "2001:db8::1")]),
                    Line::empty()
                        .part(Role::Host, "gone")
                        .text(": no address ")
                        .part(Role::Quiet, "(a while)")
                        .mood(Mood::Waits),
                ]),
        ]),
        Line::new("Resolvers: 1, 0 serving").mood(Mood::Fails),
    ];
    assert_eq!(
        text(&sections),
        "DNS: 1 names\n    lan: lan.example.com\n        nas: <ok> & more\n            2001:db8::1\n        gone: no address (a while)\n\nResolvers: 1, 0 serving\n"
    );
    let page = unlinked(&page(&sections));
    for drawn in [
        "<span class=\"heading\">DNS:</span> 1 names\n",
        "    <span class=\"zone\">lan</span>: lan.example.com\n",
        // A working line is plain after its parts: the host's color says enough.
        "        <span class=\"host\">nas</span>: &lt;ok&gt; &amp; more\n",
        "            <span class=\"address\">2001:db8::1</span>\n",
        // A waiting line says so in its mood, after its parts.
        "        <span class=\"host\">gone</span><span class=\"waits\">: no address </span><span class=\"quiet\">(a while)</span>\n",
        "\n<span class=\"fails\">Resolvers: 1, 0 serving</span>",
    ] {
        assert!(page.contains(drawn), "{drawn} in {page}");
    }
    // It redraws itself with its own script, loading nothing from elsewhere.
    assert!(page.contains(REFRESH), "{page}");
    assert!(!page.contains("src="), "{page}");
    // The page with its markup removed is the text.
    let body = page
        .split("<pre>")
        .nth(1)
        .unwrap()
        .split("</pre>")
        .next()
        .unwrap();
    let mut plain = String::new();
    let mut inside = false;
    for c in body.chars() {
        match c {
            '<' => inside = true,
            '>' => inside = false,
            c if !inside => plain.push(c),
            _ => {}
        }
    }
    assert_eq!(
        plain
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
        text(&sections)
    );
}

/// A line is made of its parts: each keeps its role, the text between them has none, and an
/// empty part is not a part.
#[test]
fn a_line_is_its_parts_each_with_its_role() {
    let line = Line::new("host ")
        .part(Role::Mac, "00:11:22:33:44:55")
        .text(" named ")
        .part(Role::Host, "nas")
        .part(Role::Quiet, "")
        .text(": ")
        .then(Line::quiet("mdns on ").part(Role::Interface, "eth0"));
    assert_eq!(line.text, "host 00:11:22:33:44:55 named nas: mdns on eth0");
    assert_eq!(
        line.pieces(),
        [
            (Paint::Mood(Mood::Plain), "host "),
            (Paint::Role(Role::Mac), "00:11:22:33:44:55"),
            (Paint::Mood(Mood::Plain), " named "),
            (Paint::Role(Role::Host), "nas"),
            (Paint::Mood(Mood::Plain), ": "),
            (Paint::Role(Role::Quiet), "mdns on "),
            (Paint::Role(Role::Interface), "eth0"),
        ]
    );
    // A list, and text padded to a column.
    let line = Line::empty()
        .list(Role::Zone, ["a", "b"], ", ")
        .pad(8)
        .text("|");
    assert_eq!(line.text, "a, b    |");
    assert_eq!(
        line.pieces()[..3],
        [
            (Paint::Role(Role::Zone), "a"),
            (Paint::Mood(Mood::Plain), ", "),
            (Paint::Role(Role::Zone), "b"),
        ]
    );
}

/// Every place of the page is filled, and what the report says is never taken for one.
#[test]
fn the_page_has_its_parts_and_the_report_cannot_name_one() {
    let empty = page(&[]);
    assert!(!empty.contains("{{"), "{empty}");
    let named = page(&[Line::new("{{folds.js}} {{")]);
    assert!(named.contains("{{folds.js}} {{"), "{named}");
    assert_eq!(named.matches(FOLDS).count(), 1, "{named}");
}

/// Every class a part is drawn in has a color in the page.
#[test]
fn every_class_of_the_page_has_its_color() {
    let page = page(&[]);
    let paints = [
        Paint::Mood(Mood::Works),
        Paint::Mood(Mood::Waits),
        Paint::Mood(Mood::Fails),
        Paint::Role(Role::Heading),
        Paint::Role(Role::Zone),
        Paint::Role(Role::Task),
        Paint::Role(Role::Host),
        Paint::Role(Role::Mac),
        Paint::Role(Role::Interface),
        Paint::Role(Role::Object),
        Paint::Role(Role::Address),
        Paint::Role(Role::Quiet),
    ];
    for paint in paints {
        let class = class(paint).unwrap();
        assert!(
            page.contains(&format!(".{class} {{ color: var(--{class});")),
            "{class}"
        );
    }
}

/// Each page color is readable on its background: at least 4.5 to 1, as WCAG requires for text.
#[test]
fn every_color_can_be_read_on_its_theme() {
    fn luminance(hex: &str) -> f64 {
        let channel = |at: usize| {
            let value = f64::from(u8::from_str_radix(&hex[at..at + 2], 16).unwrap()) / 255.0;
            if value <= 0.039_28 {
                value / 12.92
            } else {
                ((value + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5)
    }
    let contrast = |a: &str, b: &str| {
        let (a, b) = (luminance(a), luminance(b));
        (a.max(b) + 0.05) / (a.min(b) + 0.05)
    };
    let (_, light_ground, dark_ground) = COLORS[0];
    for (name, light, dark) in &COLORS[1..] {
        assert!(
            contrast(light, light_ground) >= 4.5,
            "{name} in the light theme"
        );
        assert!(
            contrast(dark, dark_ground) >= 4.5,
            "{name} in the dark theme"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn what_fails_has_its_error_under_it() {
    use std::sync::Arc;
    use tokio::sync::watch;
    let mut state = State::empty();
    let name = crate::reconcile::NameStatus {
        name: "nas.lan.example.com".parse().unwrap(),
        tasks: vec!["lan".into()],
        wanted: vec!["2001:db8::1".parse().unwrap()],
        error: Some("the provider answered 403:\n  the token may not write".into()),
        updated: None,
        updates: 1,
        failures: 1,
        due: Some(Instant::now() + Duration::from_secs(60)),
        waits: Some(Why::Retry),
        writing: false,
    };
    let zone = crate::zone::ZoneStatus {
        zone: Some("lan.example.com".parse().unwrap()),
        error: None,
        names: vec![name],
    };
    state.zones.insert(
        "lan".into(),
        ("technitium", watch::channel(Arc::new(zone)).1),
    );
    let gone = crate::zone::ZoneStatus {
        zone: None,
        error: Some("no answer from 192.0.2.1".into()),
        names: Vec::new(),
    };
    state.zones.insert(
        "public".into(),
        ("cloudflare", watch::channel(Arc::new(gone)).1),
    );
    let source = sources::Status {
        addresses: ["203.0.113.5".parse().unwrap()].into(),
        asked: 3,
        failed: 1,
        error: Some("api.ipify.org: the connection timed out".into()),
        ..sources::Status::default()
    };
    state
        .sources
        .insert("wan".into(), ("http", watch::channel(source).1));
    let waiting = sources::Status {
        addresses: ["203.0.113.7".parse().unwrap()].into(),
        waiting: Some(sources::Waiting::home_assistant()),
        ..sources::Status::default()
    };
    state
        .sources
        .insert("ha".into(), ("homeassistant", watch::channel(waiting).1));
    let now = u64::try_from(seconds_now()).unwrap();
    let lapsed = sources::Status {
        asked: 9,
        last_success: Some(now - 7200),
        error: Some("nothing was sent within its lifetime, 15m".into()),
        ..sources::Status::default()
    };
    state
        .sources
        .insert("script".into(), ("push", watch::channel(lapsed).1));
    state.sources.insert(
        "router".into(),
        ("push", watch::channel(sources::Status::default()).1),
    );
    let plugin = plugins::Status {
        readings: 2,
        error: Some("ssh: the host key differs".into()),
        ..plugins::Status::default()
    };
    state
        .plugins
        .insert("router".into(), ("openwrt", watch::channel(plugin).1));
    let list = crate::blocklists::Loaded {
        last_error: Some("the server answered 404".into()),
        ..crate::blocklists::Loaded::default()
    };
    state
        .blocklists
        .insert("ads".into(), watch::channel(list).1);

    let drawn = text(&report(&state));
    for said in [
        "    lan: lan.example.com, at technitium\n        nas.lan.example.com: it failed (task lan; retry in 1m0s, after an error)\n            the provider answered 403: the token may not write\n            2001:db8::1\n",
        "    public: its name is not known yet: asking for it failed, at cloudflare\n        no answer from 192.0.2.1\n",
        "    wan (http): it failed; asked 3, failed 1; gives:\n        api.ipify.org: the connection timed out\n        203.0.113.5\n",
        "    ha (homeassistant): waiting for Home Assistant to connect, for 0s; asked 0, failed 0; gives:\n        203.0.113.7\n",
        "    script (push): it failed; no address; asked 9, failed 0, last sent 2h0m ago\n        nothing was sent within its lifetime, 15m\n",
        "    router (push): no address; asked 0, failed 0, never sent\n",
        "    router (openwrt): it failed; read 2 times\n        ssh: the host key differs\n",
        "; its last download failed\n        the server answered 404\n",
    ] {
        assert!(drawn.contains(said), "{said}\nin\n{drawn}");
    }
    assert!(!drawn.contains("the log"), "{drawn}");
    assert!(!drawn.contains("Recent:"), "none yet");
    // What fails is also first of all, under its section's title, with its error.
    let sections = report(&state);
    assert!(
        sections[0].text.starts_with("Problems: ") && sections[0].text.ends_with(" failing"),
        "{}",
        sections[0].text
    );
    assert_eq!(sections[0].mood, Mood::Fails);
    // What asks often, without the whole report, counts the same.
    let whole = Problems::of(&state, &sections[1..]);
    let quick = problems(&state);
    assert!(quick.failing > 0);
    assert_eq!(
        (quick.failing, quick.ended(), quick.warnings()),
        (whole.failing, whole.ended(), whole.warnings())
    );
    assert_eq!(
        sections[0].text,
        format!("Problems: {} failing", quick.failing)
    );
    let first = text(&sections[..1]);
    for said in [
        "    failing:\n        DNS: ",
        "            lan: lan.example.com, at technitium\n                nas.lan.example.com: it failed (task lan; retry in 1m0s, after an error)\n                    the provider answered 403: the token may not write\n",
        "        Sources:",
        "            router (openwrt): it failed; read 2 times\n                ssh: the host key differs\n",
    ] {
        assert!(first.contains(said), "{said}\nin\n{first}");
    }
    // What works or waits is not there.
    assert!(!first.contains("waiting for Home Assistant"), "{first}");
    assert!(
        !first.contains("warnings:") && !first.contains("alarms"),
        "{first}"
    );
    // The page has the same errors, in the detail color.
    let page = page(&report(&state));
    assert!(
        page.contains("<span class=\"quiet\">api.ipify.org: the connection timed out</span>"),
        "{page}"
    );
}

#[tokio::test(start_paused = true)]
async fn an_alarm_is_first_of_all_while_it_goes_on_and_for_a_day_after_it_ended() {
    use discovery::guard::{Alarm, Guarded, Kind};
    use std::sync::Arc;
    use std::time::SystemTime;
    use tokio::sync::watch;
    let alarm = |kind, subject: &str, text: &str, active| {
        Alarm::example(
            kind,
            subject,
            Some("eth0"),
            text,
            SystemTime::now(),
            1,
            active,
        )
    };
    let mut state = State::empty();
    let guarded = |alarms| {
        watch::channel(Arc::new(Guarded {
            enabled: true,
            alarms,
            ..Guarded::default()
        }))
        .1
    };
    // None: no problems section.
    state.guarded = guarded(Vec::new());
    assert!(!text(&report(&state)).contains("Problems:"));
    // One that goes on fails; one that ended is told apart, below it.
    state.guarded = guarded(vec![
        alarm(
            Kind::RogueRouter,
            "fe80::66",
            "it advertised itself as a default router",
            true,
        ),
        alarm(Kind::Conflict, "192.168.1.9", "two hosts claim it", false),
    ]);
    let sections = report(&state);
    assert_eq!(sections[0].text, "Problems: 1 failing, 1 alarm ended");
    assert_eq!(sections[0].mood, Mood::Fails);
    let first = text(&sections[..1]);
    let router = first.find("    failing:\n        Guard:\n            Rogue router advertisement: fe80::66: it advertised itself as a default router on eth0 (the last ");
    let conflict = first.find("    alarms that ended in the last day:\n        Address conflict: 192.168.1.9: two hosts claim it on eth0 (the last ");
    assert!(router.is_some() && router < conflict, "{first}");
    assert!(first.trim_end().ends_with(": ended"), "{first}");
    // The ended one alone is not a failure.
    state.guarded = guarded(vec![alarm(
        Kind::Conflict,
        "192.168.1.9",
        "two hosts claim it",
        false,
    )]);
    let sections = report(&state);
    assert_eq!(sections[0].text, "Problems: 1 alarm ended");
    assert_eq!(sections[0].mood, Mood::Waits);
    // The guard's own section still has both.
    assert!(text(&sections[1..]).contains("Guard:\n    Address conflict: 192.168.1.9"));
}

#[tokio::test(start_paused = true)]
async fn a_name_says_why_it_waits_and_the_warnings_and_events_are_shown() {
    use std::sync::Arc;
    use tokio::sync::watch;
    let mut state = State::empty();
    let now = Instant::now();
    let name = |text: &str, waits: Option<Why>, writing| crate::reconcile::NameStatus {
        name: text.parse().unwrap(),
        tasks: vec!["lan".into(), "nas".into()],
        wanted: vec!["2001:db8::1".parse().unwrap()],
        error: None,
        updated: Some(now),
        updates: 1,
        failures: 0,
        due: waits.map(|_| now + Duration::from_secs(8)),
        waits,
        writing,
    };
    let zone = crate::zone::ZoneStatus {
        zone: Some("lan.example.com".parse().unwrap()),
        error: None,
        names: vec![
            name("a.lan.example.com", None, true),
            name("b.lan.example.com", Some(Why::Change), false),
            name("c.lan.example.com", Some(Why::Asked), false),
            name("d.lan.example.com", None, false),
        ],
    };
    state.zones.insert(
        "lan".into(),
        ("technitium", watch::channel(Arc::new(zone)).1),
    );
    state.events.warn(zone_warning(
        "lan",
        &crate::reconcile::Warning::LeftOut {
            text: "a b".to_string(),
            why: "it is not a name".to_string(),
        },
    ));
    state
        .events
        .push(Mood::Works, "a.lan.example.com written in lan: 2001:db8::1");
    let sections = report(&state);
    assert_eq!(sections[0].text, "Problems: 1 warning", "first of all");
    assert_eq!(sections[0].mood, Mood::Waits);
    let drawn = text(&sections);
    for said in [
        "a.lan.example.com: (tasks lan, nas; writing now)\n",
        "b.lan.example.com: (tasks lan, nas; next update in 8s, after a change)\n",
        "c.lan.example.com: (tasks lan, nas; next update now, as asked)\n",
        "d.lan.example.com: (tasks lan, nas; last update 0s ago)\n",
        "Problems: 1 warning\n    warnings:\n        zone lan: the name \"a b\" is left out: it is not a name (since ",
        "Recent:\n    ",
        "Z a.lan.example.com written in lan: 2001:db8::1\n",
        "Z warning: zone lan: the name \"a b\" is left out: it is not a name\n",
    ] {
        assert!(drawn.contains(said), "{said}\nin\n{drawn}");
    }
    // The newest first.
    assert!(drawn.find("written in lan").unwrap() < drawn.find("Z warning:").unwrap());
    // The time is a detail and the tasks are in their own color; the warning's time is a detail
    // too.
    let page = unlinked(&page(&sections));
    assert!(
        page.contains("<span class=\"quiet\">(tasks </span><span class=\"task\">lan</span><span class=\"quiet\">, </span><span class=\"task\">nas</span><span class=\"quiet\">; writing now)</span>"),
        "{page}"
    );
    assert!(
        page.contains("<span class=\"waits\">zone </span><span class=\"zone\">lan</span><span class=\"waits\">: the name </span><span class=\"host\">\"a b\"</span><span class=\"waits\"> is left out: it is not a name</span><span class=\"quiet\"> (since "),
        "{page}");
}

#[tokio::test]
async fn the_traffic_is_a_table_under_each_interface() {
    let state = State::empty();
    let eth0 = discovery::Interface::new("eth0");
    state.traffic.sent(Some(&eth0), discovery::Protocol::Arp);
    state.traffic.sent(Some(&eth0), discovery::Protocol::Arp);
    state
        .traffic
        .received(Some(&eth0), discovery::Protocol::Arp);
    state.traffic.sent(None, discovery::Protocol::Dns);
    let drawn = text(&[traffic(&state)]);
    let words: Vec<Vec<&str>> = drawn
        .lines()
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        drawn.lines().next(),
        Some("Traffic: sent 3, received 1; 3 sent in the last minute; at most 3 in one second")
    );
    assert_eq!(words[1], ["DNS", "servers:"]);
    assert_eq!(
        words[2],
        ["sent", "received", "last", "minute", "busiest", "second"]
    );
    assert_eq!(words[3], ["dns", "1", "0", "1", "1"]);
    assert_eq!(words[4], ["eth0:"]);
    assert_eq!(words[6], ["arp", "2", "1", "2", "2"]);
    assert!(drawn.ends_with("and 10 questions for names\n"), "{drawn}");
}

const RESOLVERS: &str = r#"
listeners:
  lan:
    listen:
      - dns://192.168.1.2
  guest:
    listen:
      - dns://192.168.2.2
resolvers:
  lan:
    listeners:
      - lan
    upstream: 127.0.0.1:1
    forward:
      - domain: corp.example.net
        upstream: 127.0.0.1:2
  guest:
    listeners:
      - guest
    upstream: 127.0.0.1:1
    block:
      lists:
        - pro
      allow:
        - ok.example.org
blocklists:
  pro:
    url: https://lists.example/pro.txt
"#;

fn socket(
    listener: &str,
    resolver: Option<&str>,
    scheme: &'static str,
    at: &str,
) -> crate::app::Socket {
    crate::app::Socket {
        listener: listener.into(),
        names: Vec::new(),
        default: false,
        resolver: resolver.map(Into::into),
        scheme,
        at: at.parse().unwrap(),
    }
}

#[tokio::test]
async fn a_shared_encrypted_socket_tells_the_name_that_reaches_each_listener() {
    let state = State::empty();
    let with =
        |listener: &str, scheme: &'static str, at: &str, names: &[(&str, bool)], default: bool| {
            crate::app::Socket {
                names: names
                    .iter()
                    .map(|(name, covered)| (name.to_string(), *covered))
                    .collect(),
                default,
                ..socket(listener, None, scheme, at)
            }
        };
    *state.sockets.write().unwrap() = vec![
        with(
            "lan",
            "https",
            "10.0.0.1:443",
            &[("dns.example", true)],
            true,
        ),
        with(
            "lan",
            "tls",
            "[fd00::1]:853",
            &[("dns.example", true)],
            true,
        ),
        with("lan", "dns", "[fd00::1]:53", &[], false),
        with("lan", "tls", "10.0.0.1:853", &[("dns.example", true)], true),
        with("lan", "dns", "10.0.0.1:53", &[], false),
        with(
            "kids",
            "tls",
            "10.0.0.1:853",
            &[("kids.example", false)],
            false,
        ),
        with("kids", "dns", "10.0.0.1:5300", &[], false),
    ];
    let drawn = text(&[listeners(&state).unwrap()]);
    let lines: Vec<&str> = drawn.lines().map(str::trim_end).collect();
    assert_eq!(
        lines,
        [
            "Listeners:",
            "    lan:",
            "        dns://10.0.0.1:53",
            "        dns://[fd00::1]:53",
            "        tls://10.0.0.1:853      as:",
            "            dns.example",
            "            no name",
            "        tls://[fd00::1]:853     as:",
            "            dns.example",
            "            no name",
            "        https://10.0.0.1:443    as:",
            "            dns.example",
            "            no name",
            "    kids:",
            "        dns://10.0.0.1:5300",
            "        tls://10.0.0.1:853      as:",
            "            kids.example (not in its certificate)",
        ],
        "{drawn}"
    );
    let json = crate::web::status(&state);
    let kids = &json["listeners"].as_array().unwrap()[5];
    assert_eq!(kids["listener"], "kids");
    assert_eq!(kids["default"], false);
    assert_eq!(
        kids["names"],
        serde_json::json!([{"name": "kids.example", "certificate_covers": false}])
    );
}

#[tokio::test]
async fn a_resolver_tells_whether_it_serves_its_sockets_servers_block_and_keys() {
    let config = config::load(RESOLVERS, &config::Sources::none()).unwrap();
    let mut state = State::empty();
    for (name, settings) in &config.resolvers {
        state
            .resolvers
            .insert(name.clone(), crate::dns::Runtime::new(name, settings));
    }
    state.resolvers["lan"].set_sockets(1);
    let stop = tokio_util::sync::CancellationToken::new();
    let (reports, _, _, _) = discovery::start(discovery::Config::default(), stop.clone());
    let key = crate::updates::KeyAtWork::new(
        "kea",
        b"0123456789abcdef0123456789abcdef".to_vec(),
        None,
        vec![crate::updates::Grant::Names {
            origin: hickory_proto::rr::Name::from_ascii("lan.example.com.").unwrap(),
            reports,
            reporter: discovery::Reporter::plugin("kea", "update"),
            file: None,
        }],
    )
    .unwrap();
    state.resolvers["lan"].set_updates(crate::updates::Updates {
        keys: vec![key],
        allow: None,
    });
    *state.sockets.write().unwrap() = vec![
        socket("lan", Some("lan"), "dns", "192.168.1.2:53"),
        socket("lan", None, "https", "192.168.1.2:443"),
        socket("guest", Some("guest"), "dns", "192.168.2.2:53"),
    ];
    // The guest's socket is listed, and none is open: it serves no one.
    let drawn = text(&report(&state));
    for said in [
        "Resolvers: 2, 1 serving\n",
        "    lan: serving\n        Listening:\n            dns://192.168.1.2:53\n",
        "        Upstream:\n            127.0.0.1:1 (0 failed)\n        Forward: corp.example.net:\n            127.0.0.1:2 (0 failed)\n",
        "        Key kea: 0 updates applied, 0 refused; it may update:\n            names\n",
        "    guest: not serving: none of its addresses is listened on\n        Listening:\n            dns://192.168.2.2:53\n",
        "        Block: answered nxdomain, TTL 60s\n            lists:\n                pro\n            never blocked:\n                ok.example.org\n",
        "Listeners:\n    lan:\n        dns://192.168.1.2:53\n        https://192.168.1.2:443\n    guest:\n        dns://192.168.2.2:53\n",
    ] {
        assert!(drawn.contains(said), "{said}\nin\n{drawn}");
    }
    let page = unlinked(&page(&report(&state)));
    assert!(
        page.contains("<span class=\"fails\"> 2, 1 serving</span>"),
        "{page}"
    );
    assert!(
        page.contains("<span class=\"object\">lan</span>: <span class=\"works\">serving</span>"),
        "{page}"
    );
    stop.cancel();
}

/// A certificate with that name, valid for that many more days.
fn certificate(of: &str, days: i64) -> Arc<crate::certs::Cert> {
    let folder = crate::certs::testing::folder(of);
    let mut params = rcgen::CertificateParams::new(vec![format!("{of}.example.com")]).unwrap();
    let ymd = |seconds: i64| {
        let told = date(seconds);
        let part = |range: std::ops::Range<usize>| told[range].parse::<u32>().unwrap();
        rcgen::date_time_ymd(
            i32::try_from(part(0..4)).unwrap(),
            u8::try_from(part(5..7)).unwrap(),
            u8::try_from(part(8..10)).unwrap(),
        )
    };
    let now = seconds_now();
    params.not_before = ymd(now - 100 * 86400);
    params.not_after = ymd(now + days * 86400);
    let key = rcgen::KeyPair::generate().unwrap();
    let made = params.self_signed(&key).unwrap();
    let files = config::Certificate {
        certificate: folder.join("fullchain.pem"),
        key: folder.join("key.pem"),
        acme: None,
    };
    std::fs::write(&files.certificate, made.pem()).unwrap();
    std::fs::write(&files.key, key.serialize_pem()).unwrap();
    crate::certs::Cert::new(of, &files).unwrap()
}

use std::sync::Arc;

#[tokio::test]
async fn a_certificate_tells_its_names_its_end_and_what_failed() {
    let mut state = State::empty();
    let fine = certificate("fine", 60);
    *fine.error.lock().unwrap() = Some("no key in key.pem".into());
    let soon = certificate("soon", 7);
    soon.getting.lock().unwrap().error = Some("the authority answered 429".into());
    let ended = certificate("ended", -3);
    let mut files = crate::certs::testing::write(
        &crate::certs::testing::folder("none"),
        "fullchain",
        &["none.example.com"],
    );
    std::fs::remove_file(&files.certificate).unwrap();
    files.acme = Some(
        serde_json::from_value(serde_json::json!({
            "names": ["none"],
            "zone": "public",
        }))
        .unwrap(),
    );
    let none = crate::certs::Cert::new("none", &files).unwrap();
    {
        let mut getting = none.getting.lock().unwrap();
        getting.error = Some("no answer from the authority".into());
        getting.next_attempt = Some(u64::try_from(seconds_now()).unwrap() + 3600);
    }
    state.certificates = vec![fine, soon, ended, none];
    let drawn = text(&report(&state));
    for said in [
        "Certificates:\n    fine: until ",
        "        its files changed, and don't read: the one before is shown meanwhile\n            no key in key.pem\n",
        "    soon: until ",
        "        its renewal failed, and is tried again: the one it has is shown meanwhile\n            the authority answered 429\n",
        "    ended: ended ",
        "; for:\n        ended.example.com\n",
        "    none: none yet: getting it failed, and is tried again in 1h0m; for:\n        no answer from the authority\n        none\n",
    ] {
        assert!(drawn.contains(said), "{said}\nin\n{drawn}");
    }
    let page = page(&report(&state));
    for drawn in [
        "<span class=\"object\">fine</span>: until",
        "<span class=\"object\">soon</span><span class=\"waits\">: until",
        "<span class=\"object\">ended</span><span class=\"fails\">: ended",
        "<span class=\"object\">none</span><span class=\"fails\">: none yet",
        "<span class=\"fails\">its files changed",
    ] {
        assert!(page.contains(drawn), "{drawn} in {page}");
    }
}

#[tokio::test]
async fn the_device_tells_its_key_and_connection_the_process_its_version_and_a_list_never_got_is_red()
 {
    let (connected, home_assistant) = tokio::sync::watch::channel(false);
    let server = Arc::new(esphome::Server {
        device: esphome::Device {
            name: "ipv6ddns".into(),
            friendly_name: "ipv6ddns".into(),
            mac: "02:11:22:33:44:55".into(),
            version: "0.0.0".into(),
            devices: Vec::new(),
        },
        entities: tokio::sync::watch::channel(Arc::new(Vec::new())).1,
        wanted: Vec::new(),
        key: std::sync::RwLock::new(None),
        provisioning: true,
        told: tokio::sync::mpsc::channel(1).0,
        trusted: std::sync::atomic::AtomicUsize::new(0),
    });
    let mut state = State::empty();
    state.device = Some(Arc::clone(&server));
    state.home_assistant = Some(home_assistant);
    state.blocklists.insert(
        "ads".into(),
        tokio::sync::watch::channel(crate::blocklists::Loaded::default()).1,
    );
    let head = || text(&report(&state));
    assert!(
        head().contains("Home Assistant: ipv6ddns (02:11:22:33:44:55): it waits for Home Assistant to give it its key: add it there\n"),
        "{}",
        head()
    );
    *server.key.write().unwrap() = Some([7; 32]);
    assert!(head().contains("(02:11:22:33:44:55): Home Assistant is not connected\n"));
    connected.send(true).unwrap();
    assert!(head().contains("(02:11:22:33:44:55): Home Assistant is connected\n"));
    let drawn = head();
    assert!(
        drawn.contains(&format!("ipv6ddns {}: up ", env!("CARGO_PKG_VERSION"))),
        "{drawn}"
    );
    #[cfg(target_os = "linux")]
    assert!(
        drawn.contains(" MiB of memory, ") && drawn.contains(" files open"),
        "{drawn}"
    );
    let page = unlinked(&page(&report(&state)));
    assert!(
        page.contains("<span class=\"object\">ads</span><span class=\"fails\">: 0 names"),
        "{page}"
    );
}

/// A host with that MAC, and those names and addresses, each reported or seen a minute ago and
/// staying an hour, via mDNS on eth0.
fn host(mac: [u8; 6], names: &[&str], ips: &[&str], now: Instant) -> discovery::Host {
    let on = discovery::Interface::new("eth0");
    let (first, expires) = (
        now - Duration::from_secs(60),
        now + Duration::from_secs(3600),
    );
    discovery::Host {
        mac: discovery::Mac::new(mac),
        names: names
            .iter()
            .map(|name| {
                let name = discovery::HostName::clean(name).unwrap();
                let said = discovery::Said {
                    origin: discovery::NameOrigin::Protocol {
                        protocol: discovery::Protocol::Mdns,
                        on: Some(on.clone()),
                        reverse: false,
                    },
                    first_seen: first,
                    last_seen: now,
                    expires,
                };
                let of = discovery::Name {
                    name: name.clone(),
                    said: vec![said],
                    first_seen: first,
                    expires,
                };
                (name, of)
            })
            .collect(),
        addresses: ips
            .iter()
            .map(|ip| {
                let ip: std::net::IpAddr = ip.parse().unwrap();
                let record = discovery::Record {
                    origin: discovery::Origin::Protocol {
                        protocol: discovery::Protocol::Ndp,
                        way: discovery::Way::Answered,
                        on: on.clone(),
                    },
                    first_seen: first,
                    last_seen: now,
                    expires: Some(expires),
                };
                let address = discovery::Address {
                    ip,
                    records: vec![record],
                    expires: Some(expires),
                    own: false,
                    temporary: false,
                    deprecated: false,
                    probes: 0,
                };
                (ip, address)
            })
            .collect(),
        services: Vec::new(),
    }
}

fn service(
    instance: &str,
    kind: &str,
    target: &str,
    port: u16,
    first: Instant,
    expires: Instant,
) -> discovery::Service {
    discovery::Service {
        service: discovery::Announced {
            kind: kind.into(),
            instance: instance.into(),
            port,
            target: target.into(),
            txt: Vec::new(),
        },
        on: vec![discovery::Interface::new("eth0")],
        first_seen: first,
        last_seen: first,
        expires,
    }
}

#[test]
fn a_host_says_its_mac_then_who_made_its_card_and_not_its_name() {
    let now = Instant::now();
    for (mac, names, drawn) in [
        (
            [0x00, 0x03, 0x93, 1, 2, 3],
            &["mac-mini"][..],
            "00:03:93:01:02:03 Apple, Inc.",
        ),
        (
            [0x00, 0x03, 0x93, 1, 2, 3],
            &[][..],
            "00:03:93:01:02:03 Apple, Inc.",
        ),
        (
            [0x02, 0x03, 0x93, 1, 2, 3],
            &["phone"][..],
            "02:03:93:01:02:03 locally administered",
        ),
        (
            [0xda, 0xa1, 0x19, 1, 2, 3],
            &[][..],
            "da:a1:19:01:02:03 locally administered",
        ),
        // A block no list has: just the MAC.
        ([0xfc, 0x00, 0x00, 1, 2, 3], &[][..], "fc:00:00:01:02:03"),
    ] {
        let line = host_line(&host(mac, names, &[], now));
        assert_eq!(line.text, drawn);
        let paints: Vec<_> = line.pieces();
        let mac = mac.map(|b| format!("{b:02x}")).join(":");
        assert!(
            paints.contains(&(Paint::Role(Role::Mac), mac.as_str())),
            "{paints:?}"
        );
        assert!(names.iter().all(|name| !line.text.contains(name)));
    }
}

#[test]
fn the_services_go_under_their_instance_and_a_child_shows_only_times_that_differ() {
    let now = Instant::now();
    let mut printer = host(
        [0x2c, 0xa5, 0x9c, 0x11, 0x22, 0x33],
        &["i91bf20210111aawrf01234567"],
        &["192.168.1.64", "fe80::2ea5:9cff:fe11:2233"],
        now,
    );
    let (first, expires) = (
        now - Duration::from_secs(60),
        now + Duration::from_secs(3600),
    );
    let camera = "HIKVISION I91BF - F01234567";
    let own = "i91bf20210111aawrf01234567.local";
    printer.services = vec![
        service(camera, "_cgi._tcp", own, 80, first, expires),
        service(camera, "_http._tcp", own, 80, first, expires),
        service(camera, "_psia._tcp", "other.local", 8080, first, now),
        service("Printer", "_ipp._tcp", own, 631, first, expires),
    ];
    // A source whose times differ from its name's shows them.
    let name = printer.names.values_mut().next().unwrap();
    name.said.push(discovery::Said {
        origin: discovery::NameOrigin::Protocol {
            protocol: discovery::Protocol::Llmnr,
            on: None,
            reverse: true,
        },
        first_seen: now,
        last_seen: now,
        expires,
    });
    let drawn = text(&[host_report(
        &printer,
        &discovery::Snapshot::default(),
        now,
        None,
    )]);
    let lines: Vec<&str> = drawn.lines().map(str::trim_end).collect();
    let words = |at: usize| lines[at].split_whitespace().collect::<Vec<_>>();
    assert_eq!(
        lines[0], "2c:a5:9c:11:22:33 Hangzhou Hikvision Digital Technology Co.,Ltd.",
        "{drawn}"
    );
    assert_eq!(lines[1], "    names:");
    assert_eq!(words(2), ["i91bf20210111aawrf01234567", "1m0s", "1h0m"]);
    // The source that matches its name shows no times; the one that doesn't, does.
    assert_eq!(words(3), ["mdns_address", "on", "eth0"], "{drawn}");
    assert_eq!(words(4), ["llmnr_reverse", "0s", "1h0m"], "{drawn}");
    assert_eq!(lines[5], "    services:");
    assert_eq!(lines[6], format!("        {camera}"));
    // The types in a column, and the host's own target as just its port.
    assert!(
        lines[7].starts_with("            _cgi._tcp  :80         "),
        "{drawn}"
    );
    assert_eq!(words(7), ["_cgi._tcp", ":80", "1m0s", "1h0m"]);
    assert_eq!(lines[8], "            _http._tcp :80", "{drawn}");
    assert_eq!(words(9), ["_psia._tcp", "other.local:8080", "1m0s", "0s"]);
    assert_eq!(words(10), ["Printer"]);
    assert_eq!(words(11), ["_ipp._tcp", ":631", "1m0s", "1h0m"]);
    // Every time ends in the same column, whatever the instance.
    for at in [7, 9, 11] {
        assert_eq!(lines[at].len(), lines[2].len(), "{drawn}");
    }
    assert_eq!(lines[12], "    addresses:");
    assert_eq!(words(13)[..3], ["192.168.1.64", "1m0s", "1h0m"]);
    assert_eq!(words(14), ["ndp:answered", "on", "eth0"], "{drawn}");
    assert_eq!(
        words(15)[..4],
        ["fe80::2ea5:9cff:fe11:2233", "1m0s", "1h0m", "link_local"]
    );
    // The page puts the link-local address, with everything under it, in what its toggle hides,
    // and has the toggle.
    let page = page(&[host_report(
        &printer,
        &discovery::Snapshot::default(),
        now,
        None,
    )]);
    let hidden = page.split("<f-x class=\"link-local\">").nth(1).unwrap();
    let hidden = hidden.split("</f-x>").next().unwrap();
    assert!(hidden.contains("fe80::2ea5:9cff:fe11:2233"), "{page}");
    assert!(!hidden.contains("192.168.1.64"), "{page}");
    assert_eq!(page.matches("<f-x").count(), 1, "{page}");
    assert!(page.contains("<input type=\"checkbox\" id=\"hide-link-local\">"));
    assert!(page.contains("body:has(#hide-link-local:checked) .link-local {\n  display: none;\n}"));
    assert!(page.contains("localStorage"));
}

#[test]
fn the_hosts_go_named_from_a_to_z_then_unnamed_by_their_first_address() {
    let now = Instant::now();
    let hosts = [
        host([0, 0, 0, 0, 0, 1], &[], &["fd00::1"], now),
        host([0, 0, 0, 0, 0, 2], &["nas10"], &["192.168.1.9"], now),
        host([0, 0, 0, 0, 0, 3], &[], &["192.168.1.10", "fd00::2"], now),
        host([0, 0, 0, 0, 0, 4], &["Apple-TV"], &[], now),
        host([0, 0, 0, 0, 0, 5], &["nas2"], &[], now),
        host([0, 0, 0, 0, 0, 6], &[], &["192.168.1.9"], now),
        host([0, 0, 0, 0, 0, 7], &["zebra"], &[], now),
        host([0, 0, 0, 0, 0, 8], &["bravo"], &[], now),
    ];
    let mut order: Vec<&discovery::Host> = hosts.iter().collect();
    order.sort_by(|a, b| host_order(a, b));
    assert_eq!(
        order.iter().map(|h| h.mac.to_string()).collect::<Vec<_>>(),
        [4, 8, 5, 2, 7, 6, 3, 1].map(|n| format!("00:00:00:00:00:{n:02x}")),
    );
    assert!(natural("host2", "host10").is_lt());
    assert!(natural("Alpha", "beta").is_lt());
    assert!(natural("a01", "a1").is_ne());
}

#[tokio::test]
async fn the_discovery_lists_each_host_with_its_names_and_addresses_and_who_told() {
    let stop = tokio_util::sync::CancellationToken::new();
    let (reports, mut hosts, _requests, _task) =
        discovery::start(discovery::Config::default(), stop.clone());
    let mac = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 0x55]);
    let eth0 = discovery::Interface::new("eth0");
    for ip in ["fd00::55", "192.168.1.55"] {
        reports
            .tell(discovery::Event::Seen(discovery::Sighting::now(
                mac,
                ip.parse().unwrap(),
                discovery::Origin::Protocol {
                    protocol: discovery::Protocol::Ndp,
                    way: discovery::Way::Answered,
                    on: eth0.clone(),
                },
            )))
            .await;
    }
    reports
        .tell(discovery::Event::Service(discovery::Offer {
            on: eth0.clone(),
            from: "fd00::55".parse().unwrap(),
            service: discovery::Announced {
                kind: "_ssh._tcp".into(),
                instance: "Laptop".into(),
                port: 22,
                target: "laptop.local".into(),
                txt: vec![("v".into(), Some("1".into()))],
            },
            lifetime: None,
        }))
        .await;
    reports
        .tell(discovery::Event::Name(discovery::Claim {
            name: "laptop".into(),
            origin: discovery::NameOrigin::Protocol {
                protocol: discovery::Protocol::Mdns,
                on: Some(eth0),
                reverse: false,
            },
            whose: discovery::Whose::Mac(mac),
            lifetime: Some(Duration::from_secs(120)),
        }))
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let now = hosts.now();
            if now.hosts.get(&mac).is_some_and(|host| {
                !host.names.is_empty() && host.addresses.len() == 2 && !host.services.is_empty()
            }) {
                return;
            }
            hosts.next().await;
        }
    })
    .await
    .expect("the host is not seen");
    let mut state = State::empty();
    state.hosts = hosts;
    let drawn = text(&[discovery(&state, Instant::now())]);
    let lines: Vec<&str> = drawn.lines().collect();
    let words = |at: usize| lines[at].split_whitespace().collect::<Vec<_>>();
    assert_eq!(
        lines[..3],
        [
            "Discovery: 1 hosts, 1 named, 2 addresses",
            "    00:11:22:33:44:55 CIMSYS Inc",
            "        names:",
        ],
        "{drawn}"
    );
    assert_eq!(words(3), ["laptop", "0s", "1m59s"]);
    assert_eq!(words(4), ["mdns_address", "on", "eth0"]);
    assert_eq!(lines[5], "        services:", "{drawn}");
    assert_eq!(words(6), ["Laptop"]);
    assert_eq!(words(7), ["_ssh._tcp", ":22", "0s", "59m59s"]);
    assert_eq!(words(8), ["v=1"], "its TXT record, under it");
    assert_eq!(lines[9], "        addresses:");
    let json = crate::web::status(&state);
    assert_eq!(json["hosts"][0]["maker"], "CIMSYS Inc");
    assert_eq!(json["hosts"][0]["locally_administered"], false);
    assert_eq!(
        json["hosts"][0]["services"],
        serde_json::json!([{
            "type": "_ssh._tcp",
            "instance": "Laptop",
            "port": 22,
            "host": "laptop.local",
            "txt": {"v": "1"},
            "on": ["eth0"],
            "first_seen_seconds_ago": 0,
            "expires_in_seconds": 3599,
        }])
    );
    // Each address with its kinds after its times, as a filter's `type` names them.
    for (at, ip, kinds) in [
        (10, "192.168.1.55", &["private"][..]),
        (12, "fd00::55", &["ula", "random"][..]),
    ] {
        assert_eq!(words(at)[..3], [ip, "0s", "59m59s"]);
        let n = words(at).len();
        assert_eq!(words(at)[3..n - 2], *kinds, "{drawn}");
        // And how it was found, in a few words.
        assert_eq!(words(at)[n - 2..], ["via", "ndp"], "{drawn}");
        assert_eq!(words(at + 1), ["ndp:answered", "on", "eth0"]);
    }
    // In columns: each time ends where the one above it does.
    assert_eq!(lines[7].len(), lines[3].len(), "{drawn}");
    for at in [10, 12] {
        assert_eq!(
            lines[at].find("59m59s"),
            lines[3].find("1m59s").map(|end| end - 1),
            "{drawn}"
        );
    }
    assert_eq!(
        json["hosts"][0]["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (
                a["address"].clone(),
                a["types"].clone(),
                a["found_by"].clone(),
                a["checking"].clone()
            ))
            .collect::<Vec<_>>(),
        [
            (
                serde_json::json!("192.168.1.55"),
                serde_json::json!(["private"]),
                serde_json::json!(["ndp"]),
                serde_json::Value::Null,
            ),
            (
                serde_json::json!("fd00::55"),
                serde_json::json!(["ula", "random"]),
                serde_json::json!(["ndp"]),
                serde_json::Value::Null,
            ),
        ]
    );
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn a_router_without_a_name_is_called_by_the_plugin_that_reads_it() {
    let stop = tokio_util::sync::CancellationToken::new();
    let (reports, mut hosts, _requests, _task) =
        discovery::start(discovery::Config::default(), stop.clone());
    let router = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 1]);
    let network = |text: &str| discovery::Network::new(text.parse().unwrap(), 64).unwrap();
    let said = |of: &str| discovery::Advertised {
        network: network(of),
        on_link: true,
        autonomous: true,
        valid: Some(Duration::from_secs(86400)),
        preferred: Some(Duration::from_secs(600)),
    };
    reports
        .tell(discovery::Event::Advertised(discovery::Advertisement {
            on: discovery::Interface::new("eth0"),
            from: "fe80::1".parse().unwrap(),
            mac: Some(router),
            router: false,
            managed: false,
            prefixes: vec![said("2001:db8:1::"), said("2001:db8:2::")],
        }))
        .await;
    reports
        .tell(discovery::Event::Networks {
            by: discovery::Reporter::plugin("router-9", "linux"),
            networks: vec![discovery::Listed {
                network: network("2001:db8:1::"),
                interface: "lan0".into(),
                mac: Some(router),
                advertised: None,
            }],
        })
        .await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while hosts.now().prefixes.len() < 2
            || hosts
                .now()
                .prefixes
                .values()
                .map(|p| p.told.len())
                .sum::<usize>()
                < 3
        {
            hosts.next().await;
        }
    })
    .await
    .expect("the networks are not told");
    let mut state = State::empty();
    state.hosts = hosts;
    let drawn = text(&[networks(&state, Instant::now()).unwrap()]);
    let squeezed: Vec<String> = drawn
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(squeezed[1], "2001:db8:1::/64 of router-9", "{drawn}");
    // The plugin read nothing for the second network: its router is known by its MAC.
    assert_eq!(squeezed[4], "2001:db8:2::/64 of router-9", "{drawn}");
    assert_eq!(
        squeezed[5], "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac valid 1d0h",
        "{drawn}"
    );
    // The router withdraws the second: it is kept, and shown as being phased out.
    reports
        .tell(discovery::Event::Advertised(discovery::Advertisement {
            on: discovery::Interface::new("eth0"),
            from: "fe80::1".parse().unwrap(),
            mac: Some(router),
            router: false,
            managed: false,
            prefixes: vec![discovery::Advertised {
                valid: Some(Duration::ZERO),
                ..said("2001:db8:2::")
            }],
        }))
        .await;
    let taken_back = |snapshot: &discovery::Snapshot| {
        snapshot.prefixes[&network("2001:db8:2::")]
            .told
            .iter()
            .any(|told| {
                matches!(&told.by, discovery::Teller::Advertised { valid: Some(until), .. } if *until <= Instant::now())
            })
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        while !taken_back(&state.hosts.now()) {
            state.hosts.next().await;
        }
    })
    .await
    .expect("the network is not taken back");
    let drawn = text(&[networks(&state, Instant::now()).unwrap()]);
    assert!(
        drawn.lines().any(|line| {
            line.split_whitespace().collect::<Vec<_>>().join(" ")
                == "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac withdrawn ! no longer preferred"
        }),
        "{drawn}"
    );
    stop.cancel();
}

#[tokio::test(start_paused = true)]
async fn a_network_says_its_routers_and_an_address_the_network_it_is_in() {
    let stop = tokio_util::sync::CancellationToken::new();
    let (reports, mut hosts, _requests, _task) =
        discovery::start(discovery::Config::default(), stop.clone());
    let router = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 1]);
    let eth0 = discovery::Interface::new("eth0");
    let network = |text: &str| discovery::Network::new(text.parse().unwrap(), 64).unwrap();
    let said = |of: &str, preferred| discovery::Advertised {
        network: network(of),
        on_link: true,
        autonomous: true,
        valid: Some(Duration::from_secs(86400)),
        preferred: Some(Duration::from_secs(preferred)),
    };
    reports
        .tell(discovery::Event::Advertised(discovery::Advertisement {
            on: eth0.clone(),
            from: "fe80::1".parse().unwrap(),
            mac: Some(router),
            router: true,
            managed: false,
            prefixes: vec![said("2001:db8:1::", 600), said("2001:db8:2::", 0)],
        }))
        .await;
    reports
        .tell(discovery::Event::Name(discovery::Claim {
            name: "router-9".into(),
            origin: discovery::NameOrigin::Protocol {
                protocol: discovery::Protocol::Mdns,
                on: Some(eth0.clone()),
                reverse: false,
            },
            whose: discovery::Whose::Mac(router),
            lifetime: None,
        }))
        .await;
    reports
        .tell(discovery::Event::Networks {
            by: discovery::Reporter::plugin("other", "mikrotik"),
            networks: vec![discovery::Listed {
                network: network("2001:db8:3::"),
                interface: "guest".into(),
                mac: None,
                advertised: Some(true),
            }],
        })
        .await;
    for (ip, prefix_len) in [("2001:db8:1::5", 64), ("fd00:5::5", 64)] {
        reports
            .tell(discovery::Event::Own {
                mac: discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 5]),
                ip: ip.parse().unwrap(),
                on: eth0.clone(),
                temporary: false,
                prefix_len,
            })
            .await;
    }
    tokio::time::timeout(Duration::from_secs(5), async {
        while hosts.now().prefixes.len() < 4 || hosts.now().hosts.len() < 2 {
            hosts.next().await;
        }
    })
    .await
    .expect("the networks are not told");
    let mut state = State::empty();
    state.hosts = hosts;
    let now = Instant::now();
    let drawn = text(&[networks(&state, now).unwrap()]);
    let squeezed: Vec<String> = drawn
        .lines()
        .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        squeezed,
        [
            "Networks: 4",
            "2001:db8:1::/64 of router-9",
            "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac default router valid 1d0h",
            "own on eth0 0s this machine's",
            "2001:db8:2::/64 of router-9",
            "advertised by router-9 from fe80::1 on eth0 0s 2h0m slaac default router valid 1d0h ! no longer preferred",
            "2001:db8:3::/64 of other",
            "reported by other on its guest 0s 1h0m advertised",
            "fd00:5::/64 of this machine",
            "own on eth0 0s this machine's",
        ],
        "{drawn}"
    );
    let drawn = text(&[discovery(&state, now)]);
    assert!(
        drawn.contains("            in 2001:db8:1::/64 of router-9\n"),
        "{drawn}"
    );
    assert!(
        drawn.contains("            in fd00:5::/64 of this machine\n"),
        "{drawn}"
    );
    assert!(!drawn.contains("in fe80"), "{drawn}");
    let json = crate::web::status(&state);
    assert_eq!(json["networks"][0]["network"], "2001:db8:1::/64");
    assert_eq!(
        json["networks"][0]["told"][0],
        serde_json::json!({
            "how": "advertised",
            "on": "eth0",
            "from": "fe80::1",
            "on_link": true,
            "autonomous": true,
            "managed": false,
            "default_router": true,
            "preferred_in_seconds": 600,
            "valid_in_seconds": 86400,
            "mac": "00:11:22:33:44:01",
            "names": ["router-9"],
            "first_seen_seconds_ago": 0,
            "expires_in_seconds": 7200,
        })
    );
    assert_eq!(json["networks"][2]["told"][0]["how"], "reported");
    assert_eq!(json["networks"][3]["told"][0]["how"], "own");
    let own = json["hosts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|host| host["mac"] == "00:11:22:33:44:05")
        .unwrap();
    assert_eq!(own["addresses"][0]["network"], "2001:db8:1::/64");
    stop.cancel();
}

fn address(probes: usize, expires_in: Option<u64>, now: Instant) -> discovery::Address {
    let on = discovery::Interface::new("eth0");
    let record = |origin| discovery::Record {
        origin,
        first_seen: now,
        last_seen: now,
        expires: expires_in.map(|s| now + Duration::from_secs(s)),
    };
    discovery::Address {
        ip: "2001:db8::1".parse().unwrap(),
        records: vec![
            record(discovery::Origin::Protocol {
                protocol: discovery::Protocol::Ndp,
                way: discovery::Way::Answered,
                on: on.clone(),
            }),
            record(discovery::Origin::Protocol {
                protocol: discovery::Protocol::Mdns,
                way: discovery::Way::Announced,
                on,
            }),
        ],
        expires: expires_in.map(|s| now + Duration::from_secs(s)),
        own: false,
        temporary: false,
        deprecated: false,
        probes,
    }
}

#[test]
fn an_address_being_asked_for_or_about_to_expire_is_marked_in_the_mood_of_what_waits() {
    let now = Instant::now();
    let ip = "2001:db8::1";
    let draw = |a: &discovery::Address| {
        found_and_checking(
            Line::empty().part(Role::Address, ip),
            "  0s".to_string(),
            a,
            now,
        )
    };
    let asked = draw(&address(2, Some(600), now));
    assert_eq!(
        asked.text,
        "2001:db8::1  0s  via ndp, mdns  ! checking now, 2 of 3 asked"
    );
    assert_eq!(asked.mood, Mood::Waits);
    // The mark is in the mood's color; what precedes it is a detail.
    assert_eq!(
        asked.pieces(),
        [
            (Paint::Role(Role::Address), ip),
            (Paint::Role(Role::Quiet), "  0s  via ndp, mdns"),
            (Paint::Mood(Mood::Waits), "  ! checking now, 2 of 3 asked"),
        ]
    );
    let soon = draw(&address(0, Some(30), now));
    assert_eq!(
        soon.text,
        "2001:db8::1  0s  via ndp, mdns  ! expires in 30s"
    );
    assert_eq!(soon.mood, Mood::Waits);
    for calm in [address(0, Some(600), now), address(0, None, now)] {
        let line = draw(&calm);
        assert_eq!(line.text, "2001:db8::1  0s  via ndp, mdns");
        assert_eq!(line.mood, Mood::Plain);
    }
}
