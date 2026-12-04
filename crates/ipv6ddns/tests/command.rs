//! The command as it is run: how it ends when its configuration or its sockets can't be had.
// Helpers of tests, outside a test function, where clippy.toml already allows it.
#![allow(clippy::unwrap_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

/// A folder of the test's own, empty.
fn folder(of: &str) -> PathBuf {
    let folder = std::env::temp_dir().join(format!("ipv6ddns-command-{of}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    folder
}

/// Runs the command in that folder, and kills it if it has not ended in a while.
fn run(at: &Path, args: &[&str]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_ipv6ddns"))
        .args(args)
        .current_dir(at)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let until = Instant::now() + Duration::from_secs(30);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() > until {
            child.kill().unwrap();
            panic!("ipv6ddns {args:?} did not end");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    child.wait_with_output().unwrap()
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

#[test]
fn a_configuration_that_cant_be_used_ends_with_78() {
    let at = folder("unusable");
    std::fs::write(at.join("wrong.yaml"), "nonsense: 1\n").unwrap();
    let output = run(&at, &["--config", "wrong.yaml"]);
    assert_eq!(output.status.code(), Some(78), "{}", said(&output));
    assert!(said(&output).contains("wrong.yaml: "), "{}", said(&output));
    assert!(said(&output).contains("nonsense"), "{}", said(&output));

    // A --config that is not there is taken as it is written, and can't be read.
    let output = run(&at, &["--config", "missing.yaml"]);
    assert_eq!(output.status.code(), Some(78), "{}", said(&output));
    assert!(
        said(&output).contains("missing.yaml: the configuration can't be read"),
        "{}",
        said(&output)
    );
}

#[test]
fn without_config_the_one_of_the_working_folder_is_read() {
    let at = folder("default");
    std::fs::write(at.join("config.yaml"), "log:\n  level: info\n").unwrap();
    let output = run(&at, &["--check"]);
    assert!(output.status.success(), "{}", said(&output));
    assert!(
        String::from_utf8_lossy(&output.stdout)
            .starts_with("config.yaml: the configuration is fine"),
        "{}",
        said(&output)
    );
    // With neither, both are named, and so is --config. The one of /etc is that of the
    // machine: with it there, this is not what happens.
    if Path::new("/etc/ipv6ddns/config.yaml").exists() {
        return;
    }
    let at = folder("none");
    let output = run(&at, &["--check"]);
    assert_eq!(output.status.code(), Some(78), "{}", said(&output));
    let said = said(&output);
    assert!(
        said.contains("config.yaml")
            && said.contains("/etc/ipv6ddns/config.yaml")
            && said.contains("--config"),
        "{said}"
    );
}

#[test]
fn a_web_port_another_program_has_starts_nothing() {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let at = folder("taken");
    std::fs::write(
        at.join("config.yaml"),
        format!(
            "state_dir: {}\nlisteners:\n  web:\n    listen:\n      - http://127.0.0.1:{port}\nweb:\n  listeners:\n    - web\n",
            at.display()
        ),
    )
    .unwrap();
    let output = run(&at, &[]);
    assert_eq!(output.status.code(), Some(1), "{}", said(&output));
    let said = said(&output).to_lowercase();
    // The system's words differ, the hint is the program's own.
    assert!(said.contains("another program has it"), "{said}");
    assert!(!said.contains("ipv6ddns stopped"), "{said}");
}
