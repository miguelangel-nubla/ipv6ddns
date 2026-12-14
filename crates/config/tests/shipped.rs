//! Loads every configuration we ship, as the program would: the packages' one, the release
//! archives' example, and the Home Assistant app's starting configuration.

// Test helpers may unwrap too: clippy.toml allows it only inside test functions.
#![allow(clippy::unwrap_used)]

use config::{Sources, load};

fn read(file: &str) -> Result<config::Config, Vec<String>> {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(file);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    let variables = Sources {
        variable: Box::new(|name| {
            ["ROUTER_PASSWORD", "WAN_SCRIPT_TOKEN"]
                .contains(&name)
                .then(|| "password".to_string())
        }),
        folder: path.parent().unwrap().to_path_buf(),
    };
    load(&text, &variables).map_err(|problems| problems.iter().map(ToString::to_string).collect())
}

#[test]
fn the_configurations_that_ship_are_read() {
    for file in [
        "packaging/config.yaml",
        "packaging/example.config.yaml",
        "homeassistant/starter.config.yaml",
    ] {
        if let Err(problems) = read(file) {
            panic!("{file}: {problems:#?}");
        }
    }
}
