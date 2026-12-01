//! What `cargo xtask` runs: the files made of the code.
//!
//!   cargo xtask man      writes packaging/ipv6ddns.1, of the flags and of crates/xtask/man

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::CommandFactory;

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

fn main() -> ExitCode {
    let task = std::env::args().nth(1).unwrap_or_default();
    let done = match task.as_str() {
        "man" => man().and_then(|page| {
            std::fs::write(root().join("packaging/ipv6ddns.1"), page)
                .map_err(|error| format!("packaging/ipv6ddns.1: {error}"))
        }),
        _ => Err("the tasks are: man".to_string()),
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
}
