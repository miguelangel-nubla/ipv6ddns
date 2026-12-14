//! What `cargo xtask` runs: the files made of the code.
//!
//!   cargo xtask man      writes packaging/ipv6ddns.1, of the flags and of crates/xtask/man
//!   cargo xtask schema   writes docs/reference/config.schema.json, of the configuration's types
//!   cargo xtask reference  writes docs/reference/configuration.md and providers.md, of the same
//!   cargo xtask pictures   draws docs/images/<name>-light.svg and -dark.svg, of <name>.report,
//!                          and architecture-dark.svg, of architecture-light.svg
//!   cargo xtask oui <csv>...  writes crates/discovery/data/oui.bin, of the IEEE's lists of MAC
//!                          blocks: see crates/xtask/src/oui.rs

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::CommandFactory;

#[cfg(test)]
mod examples;
mod oui;
mod pictures;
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
        "pictures" => std::fs::read_to_string(root().join("docs/images/architecture-light.svg"))
            .map_err(|error| format!("docs/images/architecture-light.svg: {error}"))
            .and_then(|light| pictures::architecture_dark(&light))
            .and_then(|dark| {
                std::fs::write(root().join("docs/images/architecture-dark.svg"), dark)
                    .map_err(|error| format!("docs/images/architecture-dark.svg: {error}"))
            })
            .and_then(|()| {
                pictures::PICTURES.iter().try_for_each(|(name, _, _)| {
                    let folder = root().join("docs/images");
                    let report = std::fs::read_to_string(folder.join(format!("{name}.report")))
                        .map_err(|error| format!("docs/images/{name}.report: {error}"))?;
                    let (light, dark) = pictures::draw(&report);
                    std::fs::write(folder.join(format!("{name}-light.svg")), light)
                        .and_then(|()| {
                            std::fs::write(folder.join(format!("{name}-dark.svg")), dark)
                        })
                        .map_err(|error| format!("docs/images/{name}: {error}"))
                })
            }),
        "oui" => std::env::args()
            .skip(2)
            .map(|file| std::fs::read_to_string(&file).map_err(|error| format!("{file}: {error}")))
            .collect::<Result<Vec<_>, _>>()
            .and_then(|lists| match lists.is_empty() {
                true => Err("give the IEEE's CSV files: see crates/xtask/src/oui.rs".to_string()),
                false => oui::encode(&lists),
            })
            .and_then(|registry| {
                std::fs::write(root().join("crates/discovery/data/oui.bin"), registry)
                    .map_err(|error| format!("crates/discovery/data/oui.bin: {error}"))
            }),
        _ => Err("the tasks are: man, schema, reference, pictures, oui".to_string()),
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
        // What the loader takes, it takes too: one value in place of a list, a time as a
        // number of seconds, and a number in place of a list of them.
        for right in [
            "listeners:\n  lan:\n    listen: dns://192.168.1.2\nresolvers:\n  lan:\n    listeners:\n      - lan\n    upstream: dns.example.net\n    bootstrap: 9.9.9.9\n",
            "zones:\n  home:\n    provider: cloudflare\n    token: x\n    zone: example.com\n    debounce: 10\n    retry: 60\ntasks:\n  nas:\n    hosts:\n      - mac: 00:11:22:33:44:55\n    names:\n      home:\n        - nas\n",
            "discovery:\n  lifetime: 3600\n",
        ] {
            config::load(right, &config::Sources::none())
                .unwrap_or_else(|problems| panic!("{right}\n{problems:#?}"));
            let tree = config::yaml::tree(right).unwrap();
            let wrong: Vec<String> = validator
                .iter_errors(&tree)
                .map(|error| format!("{}: {error}", error.instance_path()))
                .collect();
            assert!(wrong.is_empty(), "the schema refuses {right:?}: {wrong:#?}");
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

    /// The pictures of the report are what their reports draw, the pages show them, and their
    /// colors are those of the report's own page.
    #[test]
    fn the_pictures_are_as_their_reports_draw_them() {
        for (name, shown_on, folder) in pictures::PICTURES {
            let report =
                std::fs::read_to_string(root().join(format!("docs/images/{name}.report"))).unwrap();
            let (light, dark) = pictures::draw(&report);
            for (suffix, made) in [("light", light), ("dark", dark)] {
                let file = format!("{name}-{suffix}.svg");
                let committed =
                    std::fs::read_to_string(root().join("docs/images").join(&file)).unwrap();
                assert!(
                    committed == made,
                    "docs/images/{file} is not what {name}.report draws: run cargo xtask pictures"
                );
                let page = std::fs::read_to_string(root().join(shown_on)).unwrap();
                assert!(
                    page.contains(&format!("\"{folder}{file}\"")),
                    "{shown_on} doesn't show {folder}{file}"
                );
            }
        }
    }

    /// The dark drawing of how ipv6ddns works is the light one in its dark colors, and the
    /// pages show both: the app's docs of its address, as Home Assistant shows them away from
    /// the repository.
    #[test]
    fn the_dark_drawing_is_the_light_one_in_its_dark_colors() {
        let folder = root().join("docs/images");
        let light = std::fs::read_to_string(folder.join("architecture-light.svg")).unwrap();
        let dark = std::fs::read_to_string(folder.join("architecture-dark.svg")).unwrap();
        assert!(
            dark == pictures::architecture_dark(&light).unwrap(),
            "architecture-dark.svg is not the light one in its dark colors: run cargo xtask pictures"
        );
        for (page, from) in [
            ("README.md", "docs/images/"),
            ("docs/how-it-works.md", "images/"),
            (
                "homeassistant/addon/DOCS.md",
                "https://raw.githubusercontent.com/miguelangel-nubla/ipv6ddns/main/docs/images/",
            ),
        ] {
            let shown = std::fs::read_to_string(root().join(page)).unwrap();
            for name in ["architecture-light.svg", "architecture-dark.svg"] {
                assert!(
                    shown.contains(&format!("\"{from}{name}\"")),
                    "{page} doesn't show {from}{name}"
                );
            }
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

    /// The add-on's starter configuration loads as it is, and the add-on around it agrees
    /// with it: the port of its page, how it starts, what its docs show.
    #[test]
    fn the_addons_starter_configuration_is_the_one_the_addon_serves() {
        let text =
            std::fs::read_to_string(root().join("homeassistant/starter.config.yaml")).unwrap();
        let config = config::load(&text, &config::Sources::none()).unwrap();
        let device = config.homeassistant.as_ref().unwrap();
        assert_eq!(device.key, None, "Home Assistant gives it its key");
        assert_eq!(ipv6ddns::device::STATE_FILE, "homeassistant.state");
        let web = config.web.as_ref().unwrap();
        let served: Vec<&str> = web
            .listeners
            .iter()
            .flat_map(|name| config.listeners[name].listen.iter())
            .map(|entry| entry.written.as_str())
            .collect();
        assert_eq!(served, ["http://172.30.32.1:8053"]);

        let manifest =
            std::fs::read_to_string(root().join("homeassistant/addon/config.yaml")).unwrap();
        let lines: Vec<&str> = manifest.lines().collect();
        assert!(lines.contains(&"ingress_port: 8053"), "{manifest}");
        for key in ["options:", "schema:"] {
            assert!(!lines.iter().any(|line| line.starts_with(key)), "{key}");
        }
        assert!(!root().join("homeassistant/addon/translations").exists());
        // The app passes the program no flag but where its configuration is, and the starting
        // one for its first start.
        let image = std::fs::read_to_string(root().join("packaging/Dockerfile")).unwrap();
        let entry = image
            .split("AS addon")
            .nth(1)
            .and_then(|stage| stage.lines().find(|line| line.starts_with("ENTRYPOINT")))
            .unwrap();
        assert_eq!(
            entry,
            r#"ENTRYPOINT ["/usr/local/bin/ipv6ddns", "--config", "/config/config.yaml", "--starter", "/usr/share/ipv6ddns/config.yaml"]"#
        );
        let docs = std::fs::read_to_string(root().join("homeassistant/addon/DOCS.md")).unwrap();
        for line in [
            "      - http://172.30.32.1:8053",
            "      - esphome://6053",
            "  key_provisioning: true",
        ] {
            assert!(text.contains(line) && docs.contains(line), "{line}");
        }
    }
}
