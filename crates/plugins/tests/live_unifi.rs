//! The UniFi plugin against a real UniFi Network Application, which
//! `tools/live-plugins-rust.sh` starts in a container. Without the settings in the
//! environment, there is no server, and the test does nothing.
#![allow(clippy::unwrap_used)]

use plugins::Source;
use plugins::unifi::{Settings, Unifi};
use serde_json::Value;
use values::Secret;

/// The server, as JSON: `address`, `username`, `password` and `tls_fingerprint`.
const SERVER: &str = "IPV6DDNS_LIVE_UNIFI";

#[tokio::test]
async fn it_logs_in_to_a_real_controller_and_reads_its_clients() {
    let Ok(text) = std::env::var(SERVER) else {
        eprintln!(
            "{SERVER} is not set: there is no server to test against. tools/live-plugins-rust.sh starts one"
        );
        return;
    };
    let server: Value = serde_json::from_str(&text).unwrap();
    let field = |name: &str| server[name].as_str().unwrap().to_string();
    let settings = Settings {
        address: field("address"),
        api_key: None,
        username: Some(field("username")),
        password: Some(Secret::new(field("password"))),
        site: None,
        tls_fingerprint: Some(field("tls_fingerprint")),
    };
    settings.check().unwrap();

    // A controller just set up has no clients: its list is read, and is empty.
    let mut unifi = Unifi::new(&settings).unwrap();
    let report = unifi.read().await.unwrap();
    assert!(
        report.neighbors.is_empty() && report.leases.is_empty(),
        "{report:?}"
    );
    // Again, with the session of the first reading.
    unifi.read().await.unwrap();

    let no_site = Settings {
        site: Some("nowhere".into()),
        ..settings.clone()
    };
    let error = Unifi::new(&no_site)
        .unwrap()
        .read()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        !error.contains("live-"),
        "the password is in no error: {error}"
    );
    eprintln!("a site that is not there: {error}");

    let wrong = Settings {
        password: Some(Secret::new("not-the-password")),
        ..settings.clone()
    };
    let error = Unifi::new(&wrong)
        .unwrap()
        .read()
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("refused the login of admin"), "{error}");
    assert!(!error.contains("not-the-password"), "{error}");

    // Another certificate than the pinned one is not spoken with.
    let other = Settings {
        tls_fingerprint: Some("ab".repeat(32)),
        ..settings.clone()
    };
    let error = Unifi::new(&other)
        .unwrap()
        .read()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("its certificate is not the one of tls_fingerprint"),
        "{error}"
    );

    // Without a fingerprint, a certificate nobody signed is not trusted.
    let unpinned = Settings {
        tls_fingerprint: None,
        ..settings
    };
    assert!(Unifi::new(&unpinned).unwrap().read().await.is_err());
}
