//! What a configuration takes from outside its file: a variable of the environment, written
//! as a dollar sign and the variable's name between braces, and a file's text, written the same
//! way with `file:` and the path. They are put in the values after the YAML is read, so what a
//! secret has in it is never read as YAML.

use std::path::PathBuf;

use serde_json::Value;

use crate::load::Problem;

/// What opens a reference to the outside.
const OPEN: &str = "${";

/// Where a configuration's references to the outside are read from.
pub struct Sources {
    #[allow(clippy::type_complexity)]
    /// The environment's variable of that name.
    pub variable: Box<dyn Fn(&str) -> Option<String>>,
    /// The folder a file's path is from, when it doesn't start at the root: the configuration's.
    pub folder: PathBuf,
}

impl Sources {
    /// The process's environment, and the files from that folder.
    pub fn of_the_process(folder: PathBuf) -> Self {
        Self {
            variable: Box::new(|name| std::env::var(name).ok()),
            folder,
        }
    }

    /// Nothing: every reference is an error.
    pub fn none() -> Self {
        Self {
            variable: Box::new(|_| None),
            folder: PathBuf::new(),
        }
    }
}

/// Puts the value of each reference in every text of the tree. Before a brace, each pair of
/// dollar signs is one, so a reference written with two is left as it is, with one.
/// Each file read, as `${file:}` names it, goes in `read`.
pub(crate) fn expand(
    value: &mut Value,
    path: &str,
    sources: &Sources,
    problems: &mut Vec<Problem>,
    read: &mut Vec<PathBuf>,
) {
    match value {
        Value::String(text) => match expand_text(text, sources, read) {
            Ok(Some(expanded)) => *text = expanded,
            Ok(None) => {}
            Err(message) => problems.push(Problem::at(path, message)),
        },
        Value::Array(items) => {
            for (i, item) in items.iter_mut().enumerate() {
                expand(item, &format!("{path}[{i}]"), sources, problems, read);
            }
        }
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let path = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                expand(item, &path, sources, problems, read);
            }
        }
        _ => {}
    }
}

fn expand_text(
    text: &str,
    sources: &Sources,
    files: &mut Vec<PathBuf>,
) -> Result<Option<String>, String> {
    if !text.contains(OPEN) {
        return Ok(None);
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find(OPEN) {
        // The run of dollar signs before the brace: each pair is one, and an odd one left
        // starts a reference.
        let brace = at + 1;
        let start = rest[..brace].trim_end_matches('$').len();
        let run = brace - start;
        out.push_str(&rest[..start]);
        out.push_str(&"$".repeat(run / 2));
        if run.is_multiple_of(2) {
            // Escaped: the brace itself.
            out.push('{');
            rest = &rest[brace + 1..];
            continue;
        }
        let close = rest[at..].find('}').ok_or_else(|| {
            format!("a {OPEN} has no }} after it: write {OPEN}NAME}} for a variable of the environment, {OPEN}file:PATH}} for a file's text, or ${OPEN} for the characters {OPEN} themselves")
        })?;
        let inside = &rest[at + OPEN.len()..at + close];
        out.push_str(&match inside.strip_prefix("file:") {
            Some(path) => read(path, sources, files)?,
            None => variable(inside, sources)?,
        });
        rest = &rest[at + close + 1..];
    }
    out.push_str(rest);
    Ok(Some(out))
}

fn variable(name: &str, sources: &Sources) -> Result<String, String> {
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!(
            "{OPEN}{name}}} is not the name of a variable: write {OPEN}NAME}}, with letters, digits and underscores"
        ));
    }
    (sources.variable)(name).ok_or_else(|| format!("the environment has no variable {name}: set it where ipv6ddns is started, or write the value here"))
}

fn read(path: &str, sources: &Sources, files: &mut Vec<PathBuf>) -> Result<String, String> {
    if path.is_empty() {
        return Err(format!(
            "{OPEN}file:}} names no file: write {OPEN}file:PATH}}"
        ));
    }
    let full = sources.folder.join(path);
    files.push(full.clone());
    let text = std::fs::read_to_string(&full)
        .map_err(|error| format!("the file {} can't be read: {error}", full.display()))?;
    // Without the line's end a file made with an editor, or with echo, has after its text.
    Ok(text.trim_end_matches(['\n', '\r']).to_string())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn sources() -> Sources {
        Sources {
            variable: Box::new(|name| (name == "TOKEN").then(|| "s3cret: [x]".to_string())),
            folder: std::env::temp_dir(),
        }
    }

    /// A reference to `inside`, as a configuration writes it.
    fn reference(inside: &str) -> String {
        format!("{OPEN}{inside}}}")
    }

    fn expanded(mut value: Value) -> (Value, Vec<String>) {
        let mut problems = Vec::new();
        expand(&mut value, "", &sources(), &mut problems, &mut Vec::new());
        (value, problems.iter().map(ToString::to_string).collect())
    }

    #[test]
    fn a_variable_is_put_in_as_text_whatever_it_has() {
        let token = reference("TOKEN");
        let (value, problems) = expanded(
            json!({"zones": {"a": {"token": token, "url": format!("http://h/?k={token}&x"), "ttl": 5}}}),
        );
        assert!(problems.is_empty());
        assert_eq!(
            value["zones"]["a"]["token"], "s3cret: [x]",
            "not read as YAML"
        );
        assert_eq!(value["zones"]["a"]["url"], "http://h/?k=s3cret: [x]&x");
    }

    #[test]
    fn an_escaped_one_is_left_as_written() {
        let token = reference("TOKEN");
        let (value, problems) = expanded(json!([
            format!("cost ${token}"),
            "a $ b",
            format!("{token}${}", reference("x"))
        ]));
        assert!(problems.is_empty());
        assert_eq!(
            value,
            json!([
                format!("cost {token}"),
                "a $ b",
                format!("s3cret: [x]{}", reference("x"))
            ])
        );
        // Before a brace, each pair of dollar signs is one, and an odd one left starts a
        // reference. Elsewhere a dollar sign is as written.
        let (value, problems) = expanded(json!([
            format!("$${token}"),
            format!("$$${token}"),
            format!("$$$${token}"),
            "pa$$word",
            "a$$$",
        ]));
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(
            value,
            json!([
                "$s3cret: [x]",
                format!("${token}"),
                "$$s3cret: [x]",
                "pa$$word",
                "a$$$"
            ])
        );
    }

    #[test]
    fn a_file_gives_its_text_without_the_end_of_its_line() {
        let name = format!("ipv6ddns-secret-{}", std::process::id());
        let file = std::env::temp_dir().join(&name);
        std::fs::write(&file, "from-a-file\n").unwrap();
        let (value, problems) = expanded(json!({"token": reference(&format!("file:{name}"))}));
        let _ = std::fs::remove_file(&file);
        assert!(problems.is_empty(), "{problems:?}");
        assert_eq!(value["token"], "from-a-file");
    }

    #[test]
    fn a_file_at_an_absolute_path_is_read_there_and_references_are_many_in_a_text() {
        let name = format!("ipv6ddns-secret-absolute-{}", std::process::id());
        let file = std::env::temp_dir().join(&name);
        std::fs::write(&file, "abs").unwrap();
        let sources = Sources {
            variable: Box::new(|name| (name == "A").then(|| "a".to_string())),
            folder: PathBuf::from("/no/such/folder"),
        };
        let mut value = json!([
            reference(&format!("file:{}", file.display())),
            format!(
                "{}-{}",
                reference("A"),
                reference(&format!("file:{}", file.display()))
            ),
            reference(""),
        ]);
        let mut problems = Vec::new();
        expand(&mut value, "", &sources, &mut problems, &mut Vec::new());
        let _ = std::fs::remove_file(&file);
        assert_eq!(value[0], "abs");
        assert_eq!(value[1], "a-abs");
        assert_eq!(problems.len(), 1, "{problems:?}");
        assert!(
            problems[0]
                .to_string()
                .contains("is not the name of a variable"),
            "{problems:?}"
        );
    }

    #[test]
    fn what_is_missing_is_said_at_its_key() {
        let list = json!(["ok", reference("file:/no/such/file"), format!("{OPEN}open")]);
        let (_, problems) = expanded(
            json!({"zones": {"a": {"token": reference("MISSING"), "list": list}}, "x": reference("bad name")}),
        );
        assert_eq!(problems.len(), 4, "{problems:?}");
        assert_eq!(
            problems[0],
            "zones.a.token: the environment has no variable MISSING: set it where ipv6ddns is started, or write the value here"
        );
        // On Windows, with the drive it is on: C:/no/such/file.
        assert!(
            problems[1].starts_with("zones.a.list[1]: the file ")
                && problems[1].contains("/no/such/file can't be read: "),
            "{}",
            problems[1]
        );
        assert!(problems[2].contains("has no } after it"), "{}", problems[2]);
        assert!(
            problems[3].contains("is not the name of a variable"),
            "{}",
            problems[3]
        );
    }
}
