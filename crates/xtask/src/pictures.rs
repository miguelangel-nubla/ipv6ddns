//! The pictures of the report in the documentation: a page of GitHub has no colors in text, so
//! the report is shown as a picture, for the light theme and the dark one. Each is drawn from
//! a report as the page at `/` writes it, the lines inside its `<pre>`, kept beside it as
//! `docs/images/<name>.report`: each part of a line in the color the page gives it.

use std::fmt::Write as _;

/// The pictures, each with the page that shows it and how the page names its files.
pub const PICTURES: &[(&str, &str, &str)] = &[
    ("report", "docs/installation.md", "images/"),
    ("resolvers", "docs/resolver.md", "images/"),
];

/// A theme: the border of the picture, and whether its colors are the dark ones of the page.
struct Theme {
    border: &'static str,
    dark: bool,
}

const LIGHT: Theme = Theme {
    border: "#d0d7de",
    dark: false,
};

const DARK: Theme = Theme {
    border: "#30363d",
    dark: true,
};

impl Theme {
    /// The page's color of a class, in this theme.
    fn color(&self, class: &str) -> &'static str {
        ipv6ddns::report::COLORS
            .iter()
            .find(|(name, _, _)| *name == class)
            .map_or("", |(_, light, dark)| if self.dark { dark } else { light })
    }
}

/// The width of a character and the height of a line, of a 13px monospace font.
const CHARACTER: f64 = 7.8;
const LINE: f64 = 19.0;
const MARGIN: f64 = 16.0;

/// The text of the page as it shows: its marks read.
fn unescaped(text: &str) -> String {
    text.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

/// The lines of the page without what a picture has none of: its links, from what names a
/// thing to its place, and what folds it, the marks of its own, `<f-…>`, with what a folded
/// line alone says, in `<f-s>`. The text of the page has no `<` that is not a mark's.
fn flat(report: &str) -> String {
    let mut out = String::new();
    let mut rest = report;
    while let Some(at) = rest.find("<f-s>") {
        out.push_str(&rest[..at]);
        rest = rest[at..]
            .split_once("</f-s>")
            .map_or("", |(_, after)| after);
    }
    let report = out + rest;
    let (mut out, mut rest) = (String::new(), report.as_str());
    loop {
        let next = ["<a ", "</a>", "<f-", "</f-"]
            .iter()
            .filter_map(|mark| rest.find(mark))
            .min();
        let Some(at) = next else { break };
        out.push_str(&rest[..at]);
        rest = rest[at..].split_once('>').map_or("", |(_, after)| after);
    }
    out + rest
}

/// A line of the report: its indent, and its parts, each with its class, or none.
fn lines(report: &str) -> Vec<(usize, Vec<(String, String)>)> {
    flat(report)
        .lines()
        .map(|line| {
            let indent = line.len() - line.trim_start().len();
            let mut rest = line.trim_start();
            let mut parts = Vec::new();
            while !rest.is_empty() {
                match rest.find("<span") {
                    Some(0) => {
                        let after = &rest["<span".len()..];
                        let (open, inner) = after.split_once('>').unwrap_or(("", after));
                        let class = open
                            .split_once("class=\"")
                            .and_then(|(_, value)| value.split_once('"'))
                            .map(|(class, _)| class.to_string())
                            .unwrap_or_default();
                        let (text, after) = inner.split_once("</span>").unwrap_or((inner, ""));
                        parts.push((class, unescaped(text)));
                        rest = after;
                    }
                    Some(at) => {
                        parts.push((String::new(), unescaped(&rest[..at])));
                        rest = &rest[at..];
                    }
                    None => {
                        parts.push((String::new(), unescaped(rest)));
                        rest = "";
                    }
                }
            }
            (indent, parts)
        })
        .collect()
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// The runs of a text that two spaces or more part, each with the character it starts at.
fn runs(text: &str) -> Vec<(usize, &str)> {
    let mut runs = Vec::new();
    let mut start: Option<(usize, usize)> = None;
    let mut spaces = 0;
    for (column, (byte, c)) in text.char_indices().enumerate() {
        if c == ' ' {
            spaces += 1;
            continue;
        }
        if let Some((run_column, run_byte)) = start
            && spaces >= 2
        {
            runs.push((run_column, text[run_byte..byte].trim_end()));
            start = None;
        }
        if start.is_none() {
            start = Some((column, byte));
        }
        spaces = 0;
    }
    if let Some((column, byte)) = start {
        runs.push((column, text[byte..].trim_end()));
    }
    runs
}

/// A picture of the report, in a theme.
fn svg(report: &str, theme: &Theme) -> String {
    let lines = lines(report);
    let length = |parts: &[(String, String)]| -> usize {
        parts.iter().map(|(_, text)| text.chars().count()).sum()
    };
    let widest = lines
        .iter()
        .map(|(indent, parts)| indent + length(parts))
        .max()
        .unwrap_or(0);
    let width = (widest as f64 * CHARACTER + 2.0 * MARGIN).ceil();
    let height = (lines.len() as f64 * LINE + 2.0 * MARGIN - (LINE - 13.0)).ceil();
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 {width} {height}\" width=\"{width}\" height=\"{height}\" role=\"img\" aria-label=\"The report of ipv6ddns, with its colors\">"
    );
    let _ = writeln!(
        out,
        "<rect x=\"0.5\" y=\"0.5\" width=\"{}\" height=\"{}\" rx=\"6\" fill=\"{}\" stroke=\"{}\"/>",
        width - 1.0,
        height - 1.0,
        theme.color("background"),
        theme.border
    );
    let _ = writeln!(
        out,
        "<g font-family=\"ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'DejaVu Sans Mono', monospace\" font-size=\"13\" fill=\"{}\" xml:space=\"preserve\">",
        theme.color("text")
    );
    for (i, (indent, parts)) in lines.iter().enumerate() {
        let y = MARGIN + 13.0 + i as f64 * LINE;
        // Each run of words at the column it starts at, so that the columns stay whatever the
        // font, and no renderer has to keep a run of spaces.
        let mut at = *indent;
        for (class, text) in parts {
            let color = match class.as_str() {
                "" => String::new(),
                "fails" | "heading" => {
                    format!(" fill=\"{}\" font-weight=\"600\"", theme.color(class))
                }
                _ => format!(" fill=\"{}\"", theme.color(class)),
            };
            for (column, run) in runs(text) {
                let x = MARGIN + (at + column) as f64 * CHARACTER;
                let length = run.chars().count() as f64 * CHARACTER;
                let _ = writeln!(
                    out,
                    "<text x=\"{x:.1}\" y=\"{y:.0}\" textLength=\"{length:.1}\" lengthAdjust=\"spacingAndGlyphs\"{color}>{}</text>",
                    escaped(run)
                );
            }
            at += text.chars().count();
        }
    }
    out.push_str("</g>\n</svg>\n");
    out
}

/// The light picture and the dark one of a report.
pub fn draw(report: &str) -> (String, String) {
    (svg(report, &LIGHT), svg(report, &DARK))
}

/// Each color of the drawing of how ipv6ddns works, in the light theme, and its dark one: its
/// ground, its boxes, its borders, its box of ipv6ddns, its names, its text, its headings, its
/// details, and what an address loses and gains.
const DARK_OF: &[(&str, &str)] = &[
    ("#ffffff", "#12161c"),
    ("#f6f8fa", "#1a2029"),
    ("#d0d7de", "#30363d"),
    ("#eef4ff", "#16213a"),
    ("#0f3a8a", "#9cc0ff"),
    ("#1d2530", "#dde3ea"),
    ("#0d1117", "#f1f4f8"),
    ("#5d6877", "#8c97a6"),
    ("#c0262d", "#ff7b7b"),
    ("#1d7a3e", "#5fcf83"),
];

/// The drawing of how ipv6ddns works, in the dark theme, of the light one, which is the one
/// edited: each color of its style in its dark one. A color past the style, or one without a
/// dark one, is an error, as the dark drawing would have it unchanged.
pub fn architecture_dark(light: &str) -> Result<String, String> {
    let (style, body) = light
        .split_once("</style>")
        .ok_or("architecture-light.svg has no style")?;
    if let Some(at) = body.find('#').filter(|&at| {
        body[at + 1..]
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .count()
            >= 3
    }) {
        return Err(format!(
            "architecture-light.svg has a color past its style, at {}, which the dark one wouldn't change: give it a class",
            &body[at..(at + 7).min(body.len())]
        ));
    }
    let mut out = String::new();
    let mut rest = style;
    while let Some(at) = rest.find('#') {
        out.push_str(&rest[..at]);
        let digits = rest[at + 1..]
            .chars()
            .take_while(char::is_ascii_hexdigit)
            .count();
        let color = &rest[at..at + 1 + digits];
        if digits < 3 {
            out.push_str(color);
        } else {
            let dark = DARK_OF
                .iter()
                .find(|(of, _)| of.eq_ignore_ascii_case(color))
                .ok_or_else(|| {
                    format!("architecture-light.svg has the color {color}, which has no dark one in crates/xtask/src/pictures.rs")
                })?;
            out.push_str(dark.1);
        }
        rest = &rest[at + 1 + digits..];
    }
    out.push_str(rest);
    Ok(format!("{out}</style>{body}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_report_with_the_pages_links_and_folds_draws_as_one_without() {
        let plain = "<span class=\"heading\">DNS:</span> 1 names\n    <span class=\"zone\">lan</span>, answered by <span class=\"object\">lan</span>\n        <span class=\"host\">a&lt;b</span>: <span class=\"quiet\">5s</span>\n";
        let linked = "<f-e class=\"\" data-k=\"DNS\"><f-h><f-t></f-t><span class=\"heading\">DNS:</span> 1 names\n</f-h><f-b><f-e class=\"u\" data-k=\"DNS/lan\"><f-h>    <f-t></f-t><a id=\"zone-lan\"><span class=\"zone\">lan</span></a>, answered by <a href=\"#resolver-lan\"><span class=\"object\">lan</span></a><f-s>  1 name</f-s>\n</f-h><f-b><f-x class=\"link-local\"><f-u class=\"u\">        <a id=\"name-a_3cb\"><span class=\"host\">a&lt;b</span></a>: <span class=\"quiet\">5s</span>\n</f-u></f-x></f-b></f-e></f-b></f-e>";
        assert_eq!(lines(linked), lines(plain));
        assert_eq!(
            lines(linked)[1].1,
            [
                ("zone".to_string(), "lan".to_string()),
                (String::new(), ", answered by ".to_string()),
                ("object".to_string(), "lan".to_string()),
            ]
        );
        assert_eq!(draw(linked), draw(plain));
        assert!(!draw(linked).0.contains("href") && !draw(linked).0.contains("1 name<"));
    }
}
