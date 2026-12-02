//! The pictures of the report in the documentation: a page of GitHub has no colors in text, so
//! the report is shown as a picture, for the light theme and the dark one. Each is drawn from
//! a report as the page at `/` writes it, the lines inside its `<pre>`, kept beside it as
//! `docs/images/<name>.report`: each line in the color of its mood, as the page has it.

use std::fmt::Write as _;

/// The pictures, each with the page that shows it and how the page names its files.
pub const PICTURES: &[(&str, &str, &str)] = &[
    ("report", "README.md", "docs/images/"),
    ("resolvers", "docs/resolver.md", "images/"),
];

/// A theme's colors: the background, its border, the text, and each mood's, as the report's
/// page has them.
struct Theme {
    background: &'static str,
    border: &'static str,
    text: &'static str,
    works: &'static str,
    waits: &'static str,
    fails: &'static str,
}

const LIGHT: Theme = Theme {
    background: "#ffffff",
    border: "#d0d7de",
    text: "#1f2328",
    works: "#1a7f37",
    waits: "#9a6700",
    fails: "#cf222e",
};

const DARK: Theme = Theme {
    background: "#0d1117",
    border: "#30363d",
    text: "#e6edf3",
    works: "#3fb950",
    waits: "#d29922",
    fails: "#f85149",
};

/// The width of a character and the height of a line, of a 13px monospace font.
const CHARACTER: f64 = 7.8;
const LINE: f64 = 19.0;
const MARGIN: f64 = 16.0;

/// A line of the report: its text, and its mood's class, of none.
fn lines(report: &str) -> Vec<(String, String)> {
    report
        .lines()
        .map(|line| {
            let indent = line.len() - line.trim_start().len();
            let rest = line.trim_start();
            let (class, text) = match rest.strip_prefix("<span") {
                Some(after) => {
                    let (open, inner) = after.split_once('>').unwrap_or(("", after));
                    let class = open
                        .split_once("class=\"")
                        .and_then(|(_, value)| value.split_once('"'))
                        .map(|(class, _)| class.to_string())
                        .unwrap_or_default();
                    let inner = inner.strip_suffix("</span>").unwrap_or(inner);
                    (class, inner.to_string())
                }
                None => (String::new(), rest.to_string()),
            };
            let text = text
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&");
            (format!("{}{text}", " ".repeat(indent)), class)
        })
        .collect()
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A picture of the report, in a theme.
fn svg(report: &str, theme: &Theme) -> String {
    let lines = lines(report);
    let widest = lines
        .iter()
        .map(|(text, _)| text.chars().count())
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
        theme.background,
        theme.border
    );
    let _ = writeln!(
        out,
        "<g font-family=\"ui-monospace, SFMono-Regular, 'SF Mono', Menlo, Consolas, 'DejaVu Sans Mono', monospace\" font-size=\"13\" fill=\"{}\" xml:space=\"preserve\">",
        theme.text
    );
    for (i, (text, class)) in lines.iter().enumerate() {
        let shown = text.trim_start();
        if shown.is_empty() {
            continue;
        }
        let indent = text.chars().count() - shown.chars().count();
        let x = MARGIN + indent as f64 * CHARACTER;
        let y = MARGIN + 13.0 + i as f64 * LINE;
        let length = shown.chars().count() as f64 * CHARACTER;
        let color = match class.as_str() {
            "works" => format!(" fill=\"{}\"", theme.works),
            "waits" => format!(" fill=\"{}\"", theme.waits),
            "fails" => format!(" fill=\"{}\" font-weight=\"600\"", theme.fails),
            _ => String::new(),
        };
        let _ = writeln!(
            out,
            "<text x=\"{x:.1}\" y=\"{y:.0}\" textLength=\"{length:.1}\" lengthAdjust=\"spacingAndGlyphs\"{color}>{}</text>",
            escaped(shown)
        );
    }
    out.push_str("</g>\n</svg>\n");
    out
}

/// The light picture and the dark one of a report.
pub fn draw(report: &str) -> (String, String) {
    (svg(report, &LIGHT), svg(report, &DARK))
}

/// The colors of the moods, as the report's page has them: the test holds the pictures to
/// them.
#[cfg(test)]
pub fn colors() -> [(&'static str, &'static str, &'static str); 3] {
    [
        ("works", LIGHT.works, DARK.works),
        ("waits", LIGHT.waits, DARK.waits),
        ("fails", LIGHT.fails, DARK.fails),
    ]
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
