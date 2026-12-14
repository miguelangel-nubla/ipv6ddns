//! Every example of the documentation, read as the program reads it: a configuration in YAML
//! is loaded by the loader itself, and one that is only a part of one, marked so by the line
//! `<!-- part -->` before it, is checked against the schema. An example of keys that are not
//! the program's, or that the program refuses, fails here before it reaches a reader.

use std::path::{Path, PathBuf};

use crate::root;

/// What marks an example as a part of a configuration, on the line before its fence.
const PART: &str = "<!-- part -->";
/// What marks a block of YAML that is not of ipv6ddns, as a router's or Docker Compose's.
const OTHER: &str = "<!-- not ipv6ddns -->";

/// The pages that have examples.
fn pages() -> Vec<PathBuf> {
    fn walk(folder: &Path, pages: &mut Vec<PathBuf>) {
        let mut entries: Vec<PathBuf> = std::fs::read_dir(folder)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                walk(&path, pages);
            } else if path.extension().is_some_and(|extension| extension == "md") {
                pages.push(path);
            }
        }
    }
    let mut pages = vec![root().join("README.md"), root().join("CONTRIBUTING.md")];
    walk(&root().join("docs"), &mut pages);
    walk(&root().join("homeassistant"), &mut pages);
    pages
}

/// An example: its page, its line, whether it is a part, and its text.
struct Example {
    page: String,
    line: usize,
    part: bool,
    text: String,
}

fn examples() -> Vec<Example> {
    let mut examples = Vec::new();
    for page in pages() {
        let text = std::fs::read_to_string(&page).unwrap_or_default();
        let lines: Vec<&str> = text.lines().collect();
        let name = page
            .strip_prefix(root())
            .unwrap_or(&page)
            .display()
            .to_string();
        let mut i = 0;
        while i < lines.len() {
            let fence = lines[i].trim_start();
            if fence == "```yaml" || fence == "```yml" {
                let before = (0..i)
                    .rev()
                    .map(|j| lines[j].trim())
                    .find(|line| !line.is_empty())
                    .unwrap_or_default();
                let indent = lines[i].len() - fence.len();
                let start = i + 1;
                let mut end = start;
                while end < lines.len() && lines[end].trim_start() != "```" {
                    end += 1;
                }
                if before != OTHER {
                    examples.push(Example {
                        page: name.clone(),
                        line: i + 1,
                        part: before == PART,
                        text: lines[start..end]
                            .iter()
                            .map(|line| line.get(indent..).unwrap_or(line.trim_start()))
                            .collect::<Vec<_>>()
                            .join("\n"),
                    });
                }
                i = end;
            }
            i += 1;
        }
    }
    examples
}

/// A value for each variable an example names: a key of 32 bytes in base64 where a key is
/// asked for, and a word elsewhere.
fn variable(name: &str) -> Option<String> {
    let upper = name.to_uppercase();
    Some(
        if upper.contains("KEY") || upper.contains("SECRET") || upper.contains("TSIG") {
            "dGhlIHNlY3JldCBvZiBhbiBleGFtcGxlLCAzMiBiISE=".to_string()
        } else {
            "example".to_string()
        },
    )
}

/// An example's text with each `${file:PATH}` as a variable: the files are the reader's.
fn without_files(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find("${file:") {
        out.push_str(&rest[..at]);
        let after = &rest[at..];
        match after.find('}') {
            Some(end) => {
                out.push_str("${FILE_KEY}");
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(after);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

#[test]
fn every_example_of_the_documentation_is_read() {
    let validator = jsonschema::validator_for(&config::schema::schema())
        .unwrap_or_else(|error| panic!("{error}"));
    let mut wrong = Vec::new();
    let examples = examples();
    assert!(!examples.is_empty(), "no example was found");
    for example in &examples {
        let at = format!("{}:{}", example.page, example.line);
        let text = without_files(&example.text);
        if example.part {
            match config::yaml::tree(&text) {
                Ok(tree) => {
                    for error in validator.iter_errors(&tree) {
                        wrong.push(format!("{at}: {}: {error}", error.instance_path()));
                    }
                }
                Err(error) => wrong.push(format!("{at}: not YAML: {}", error.message)),
            }
        } else {
            let sources = config::Sources {
                variable: Box::new(variable),
                folder: root(),
            };
            if let Err(problems) = config::load(&text, &sources) {
                for problem in problems {
                    // Of the system the test runs on, not of the example: an announce of the
                    // router advertisements is refused where the discovery sends none.
                    if problem
                        .to_string()
                        .contains("this system's discovery sends no router advertisements")
                    {
                        continue;
                    }
                    wrong.push(format!("{at}: {problem}"));
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} of the documentation's examples are not what ipv6ddns reads. A whole configuration is loaded, and one marked {PART} on the line before it checked against the schema; one of another program's is marked {OTHER}:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The anchor GitHub gives a heading: in lower case, without its marks but `-` and `_`, its
/// spaces as `-`. A second heading of one text has `-1` after it, a third `-2`.
fn anchors(page: &str) -> Vec<String> {
    let mut seen: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    let mut anchors = Vec::new();
    let mut fenced = false;
    for line in page.lines() {
        if line.trim_start().starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced || !line.starts_with('#') {
            continue;
        }
        let text = line.trim_start_matches('#').trim();
        let base: String = text
            .to_lowercase()
            .chars()
            .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
            .map(|c| if c == ' ' { '-' } else { c })
            .collect();
        let count = seen.entry(base.clone()).or_insert(0);
        anchors.push(if *count == 0 {
            base.clone()
        } else {
            format!("{base}-{count}")
        });
        *count += 1;
    }
    // Anchors written as HTML, as <a id="...">.
    for part in page.split("id=\"").skip(1) {
        if let Some((id, _)) = part.split_once('"') {
            anchors.push(id.to_string());
        }
    }
    anchors
}

#[test]
fn every_link_of_the_documentation_leads_somewhere() {
    let mut wrong = Vec::new();
    for page in pages() {
        let text = std::fs::read_to_string(&page).unwrap_or_default();
        let name = page
            .strip_prefix(root())
            .unwrap_or(&page)
            .display()
            .to_string();
        let mut fenced = false;
        for (i, line) in text.lines().enumerate() {
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
                continue;
            }
            if fenced {
                continue;
            }
            for part in line.split("](").skip(1) {
                let Some((target, _)) = part.split_once(')') else {
                    continue;
                };
                if target.contains("://") || target.starts_with("mailto:") {
                    continue;
                }
                let (file, anchor) = match target.split_once('#') {
                    Some((file, anchor)) => (file, Some(anchor)),
                    None => (target, None),
                };
                let at = format!("{name}:{}", i + 1);
                let linked = if file.is_empty() {
                    page.clone()
                } else {
                    page.parent().unwrap_or(&root()).join(file)
                };
                if !linked.exists() {
                    wrong.push(format!("{at}: {target}: there is no {}", linked.display()));
                    continue;
                }
                if let Some(anchor) = anchor
                    && linked
                        .extension()
                        .is_some_and(|extension| extension == "md")
                {
                    let linked_text = std::fs::read_to_string(&linked).unwrap_or_default();
                    if !anchors(&linked_text).iter().any(|known| known == anchor) {
                        wrong.push(format!(
                            "{at}: {target}: the page has no heading of that anchor"
                        ));
                    }
                }
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} links lead nowhere:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// The text of every Rust file under a directory.
#[cfg(test)]
fn sources(dir: &Path, into: &mut String) {
    for entry in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        if path.is_dir() {
            sources(&path, into);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            into.push_str(&std::fs::read_to_string(&path).unwrap_or_default());
        }
    }
}

#[test]
fn every_metric_the_documentation_names_is_in_the_code() {
    let mut code = String::new();
    sources(&root().join("crates/ipv6ddns/src"), &mut code);
    let mut wrong = Vec::new();
    for page in pages() {
        let text = std::fs::read_to_string(&page).unwrap_or_default();
        let name = page
            .strip_prefix(root())
            .unwrap_or(&page)
            .display()
            .to_string();
        for (at, _) in text.match_indices("ipv6ddns_") {
            // A Home Assistant entity id, as sensor.ipv6ddns_www_example_com_addresses, is
            // the device's name and a domain, not a metric.
            if text[..at].ends_with('.') {
                continue;
            }
            let metric: String = text[at..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if !code.contains(&metric) {
                wrong.push(format!("{name}: {metric}"));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} metrics the code has not:\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
