//! What `cargo xtask` runs: the files made of the code.
//!
//!   cargo xtask man      writes packaging/ipv6ddns.1, of the flags and of crates/xtask/man
//!   cargo xtask schema   writes docs/reference/config.schema.json, of the configuration's types
//!   cargo xtask reference  writes docs/reference/configuration.md and providers.md, of the same

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::CommandFactory;

mod reference;

/// The repository's folder.
fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// The manual page: its name, its synopsis and its options are the flags', and the rest is
/// written in crates/xtask/man.
pub fn man() -> Result<String, String> {
    let command = ipv6ddns::flags::Flags::command().name("ipv6ddns");
    let page = clap_mangen::Man::new(command.clone())
        .title("IPV6DDNS")
        .section("1")
        .manual("User Commands")
        .source("ipv6ddns");
    let mut out: Vec<u8> = b".\\\" Made of the code by cargo xtask man: edit the flags, or crates/xtask/man, and not this page.\n".to_vec();
    let render = |out: &mut Vec<u8>, part: &dyn Fn(&mut Vec<u8>) -> std::io::Result<()>| {
        part(out).map_err(|error| error.to_string())
    };
    render(&mut out, &|out| page.render_title(out))?;
    render(&mut out, &|out| page.render_name_section(out))?;
    render(&mut out, &|out| page.render_synopsis_section(out))?;
    let read = |file: &str| {
        std::fs::read_to_string(root().join("crates/xtask/man").join(file))
            .map_err(|error| format!("crates/xtask/man/{file}: {error}"))
    };
    out.extend_from_slice(read("description.roff")?.as_bytes());
    render(&mut out, &|out| page.render_options_section(out))?;
    out.extend_from_slice(read("after.roff")?.as_bytes());
    String::from_utf8(out).map_err(|error| error.to_string())
}

/// The JSON schema of the configuration, as it is written: indented by two spaces.
pub fn schema() -> String {
    let mut text = serde_json::to_string_pretty(&config::schema::schema()).unwrap_or_default();
    text.push('\n');
    text
}

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let done = match task.as_str() {
        "man" => man().and_then(|page| {
            std::fs::write(root().join("packaging/ipv6ddns.1"), page)
                .map_err(|error| format!("packaging/ipv6ddns.1: {error}"))
        }),
        "schema" => std::fs::write(root().join("docs/reference/config.schema.json"), schema())
            .map_err(|error| format!("docs/reference/config.schema.json: {error}")),
        "reference" => std::fs::write(
            root().join("docs/reference/configuration.md"),
            reference::configuration(),
        )
        .and_then(|()| {
            std::fs::write(
                root().join("docs/reference/providers.md"),
                reference::providers(),
            )
        })
        .map_err(|error| format!("docs/reference: {error}")),
        _ => Err("the tasks are: man, schema, reference".to_string()),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("xtask {task}: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_manual_page_is_as_the_code_makes_it() {
        let committed = std::fs::read_to_string(root().join("packaging/ipv6ddns.1")).unwrap();
        assert!(
            committed == man().unwrap(),
            "packaging/ipv6ddns.1 is not what the flags make: run cargo xtask man, and commit what it writes"
        );
    }

    #[test]
    fn the_reference_is_as_the_code_makes_it() {
        for (file, made) in [
            ("configuration.md", reference::configuration()),
            ("providers.md", reference::providers()),
        ] {
            let committed =
                std::fs::read_to_string(root().join("docs/reference").join(file)).unwrap();
            assert!(
                committed == made,
                "docs/reference/{file} is not what the configuration's types make: run cargo xtask reference, and commit what it writes"
            );
        }
    }

    /// Every key says what it is: a key without a doc comment is a row of the reference with
    /// nothing in it.
    #[test]
    fn every_key_has_a_description() {
        fn walk(value: &serde_json::Value, path: &str, missing: &mut Vec<String>) {
            match value {
                serde_json::Value::Object(map) => {
                    if let Some(serde_json::Value::Object(properties)) = map.get("properties") {
                        // A kind of one key, as a permission, is described as a whole.
                        let kind = properties.len() == 1 && map.contains_key("description");
                        for (key, schema) in properties {
                            let described = schema.get("description").is_some()
                                || schema.get("const").is_some()
                                || kind;
                            if !described {
                                missing.push(format!("{path}.{key}"));
                            }
                        }
                    }
                    for (key, inner) in map {
                        walk(inner, &format!("{path}/{key}"), missing);
                    }
                }
                serde_json::Value::Array(items) => {
                    for (i, item) in items.iter().enumerate() {
                        walk(item, &format!("{path}[{i}]"), missing);
                    }
                }
                _ => {}
            }
        }
        let mut missing = Vec::new();
        walk(&config::schema::schema(), "", &mut missing);
        assert!(
            missing.is_empty(),
            "these keys have no doc comment, and so nothing in the reference: {missing:#?}"
        );
    }

    /// The configurations that ship are what the schema takes: an editor that checks a file
    /// against it doesn't mark one that is right.
    #[test]
    fn the_shipped_configurations_are_what_the_schema_takes() {
        let validator = jsonschema::validator_for(&config::schema::schema()).unwrap();
        for file in [
            "packaging/config.yaml",
            "packaging/example.config.yaml",
            "homeassistant/starter.config.yaml",
        ] {
            let text = std::fs::read_to_string(root().join(file)).unwrap();
            let tree = config::yaml::tree(&text).unwrap();
            let wrong: Vec<String> = validator
                .iter_errors(&tree)
                .map(|error| format!("{}: {error}", error.instance_path()))
                .collect();
            assert!(
                wrong.is_empty(),
                "{file} is not what the schema takes: {wrong:#?}"
            );
        }
        // And it refuses what the loader refuses: a key of no section, a key of another
        // provider, a zone without its provider.
        for wrong in [
            "nope: 1",
            "zones:\n  home:\n    provider: cloudflare\n    token: x\n    zone: example.com\n    url: http://x",
            "zones:\n  home:\n    token: x",
            "log:\n  level: loud",
            "tasks:\n  nas:\n    names:\n      home:\n        - nas\n    hosts:\n      - mac: nope",
        ] {
            let tree = config::yaml::tree(wrong).unwrap();
            assert!(!validator.is_valid(&tree), "the schema takes {wrong:?}");
        }
    }

    #[test]
    fn the_schema_is_as_the_code_makes_it() {
        let committed =
            std::fs::read_to_string(root().join("docs/reference/config.schema.json")).unwrap();
        assert!(
            committed == schema(),
            "docs/reference/config.schema.json is not what the configuration's types make: run cargo xtask schema, and commit what it writes"
        );
    }
}
