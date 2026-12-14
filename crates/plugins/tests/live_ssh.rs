//! The Linux router plugin against a real SSH server, which `tools/live-plugins.sh` starts in a
//! container. Without the settings in the environment there is no server, and the tests do nothing.
#![allow(clippy::unwrap_used)]

use plugins::ssh::{OverSsh, Settings, System};
use plugins::{Report, Source};
use serde_json::Value;
use values::Secret;

/// The server, as JSON: `address`, `username`, `password`, `identity_file`, and the fingerprint of
/// each of its keys, as `ed25519`, `rsa` and `ecdsa`.
const SERVER: &str = "IPV6DDNS_LIVE_SSH";

fn server() -> Option<Value> {
    let Ok(text) = std::env::var(SERVER) else {
        eprintln!(
            "{SERVER} is not set: there is no server to test against. tools/live-plugins.sh starts one"
        );
        return None;
    };
    Some(serde_json::from_str(&text).unwrap())
}

fn settings(server: &Value) -> Settings {
    Settings {
        address: server["address"].as_str().unwrap().into(),
        username: server["username"].as_str().unwrap().into(),
        password: Some(Secret::new(server["password"].as_str().unwrap())),
        identity_file: None,
        host_key: None,
        own_addresses: None,
    }
}

async fn read(settings: &Settings) -> Result<Report, String> {
    OverSsh::new("router", System::Linux, settings)
        .read()
        .await
        .map_err(|error| error.to_string())
}

fn told(report: &Report) -> (Vec<String>, Vec<String>) {
    let neighbors = report
        .neighbors
        .iter()
        .filter(|n| n.ip.to_string().starts_with("192.0.2."))
        .map(|n| format!("{} {}", n.ip, n.mac))
        .collect();
    let leases = report
        .leases
        .iter()
        .map(|l| format!("{:?} {:?} {:?}", l.mac.map(|m| m.to_string()), l.ip, l.name))
        .collect();
    (neighbors, leases)
}

#[tokio::test]
async fn it_reads_the_neighbors_and_the_leases_of_a_router() {
    let Some(server) = server() else { return };
    let report = read(&settings(&server)).await.unwrap();
    let (neighbors, leases) = told(&report);
    assert_eq!(
        neighbors,
        ["192.0.2.9 02:00:00:00:00:09"],
        "the one the router confirmed, and not the stale one"
    );
    assert_eq!(
        leases,
        [
            r#"Some("02:00:00:00:00:09") Some(192.0.2.9) Some("laptop")"#,
            r#"Some("02:00:00:00:00:14") Some(192.0.2.20) Some("printer")"#,
        ]
    );
}

#[tokio::test]
async fn it_reads_the_routers_own_addresses_at_their_macs() {
    let Some(server) = server() else { return };
    let mut settings = settings(&server);
    assert!(
        read(&settings).await.unwrap().own.is_none(),
        "only when asked"
    );
    settings.own_addresses = Some(
        serde_json::from_value(serde_json::json!({
            "enabled": true,
            "virtual_macs": { "wg0": "02:00:00:00:00:99" },
        }))
        .unwrap(),
    );
    settings.check().unwrap();
    let report = read(&settings).await.unwrap();
    // The IPv6 networks of its interfaces come with them, including one without a MAC.
    let mut networks: Vec<String> = report
        .networks
        .clone()
        .unwrap()
        .iter()
        .map(|n| {
            format!(
                "{} {} {:?} {:?}",
                n.network, n.interface, n.mac, n.advertised
            )
        })
        .filter(|n| n.starts_with("2001:db8:") || n.starts_with("fd00:9:"))
        .collect();
    networks.sort();
    assert_eq!(
        networks,
        [
            "2001:db8:9::/64 lan0 Some(02:00:00:00:00:01) None",
            "fd00:9::/64 wg0 Some(02:00:00:00:00:99) None",
        ]
    );
    let mut own: Vec<String> = report
        .own
        .clone()
        .unwrap()
        .iter()
        // The container's own address, on Docker's network, is whatever Docker assigned.
        .filter(|n| !n.ip.to_string().starts_with("172."))
        .map(|n| format!("{} {}", n.ip, n.mac))
        .collect();
    own.sort();
    assert_eq!(
        own,
        [
            "192.0.2.1 02:00:00:00:00:01",
            "2001:db8:9::1 02:00:00:00:00:01",
            "fd00:9::1 02:00:00:00:00:99",
        ]
    );
    assert_eq!(
        report.notes,
        [
            "interface wan0 has no MAC, so its addresses are left out (198.51.100.7): give it one in own_addresses.virtual_macs to report them"
        ]
    );
}

#[tokio::test]
async fn it_speaks_with_the_host_of_any_of_its_pinned_keys_and_with_no_other() {
    let Some(server) = server() else { return };
    // A host shows its key of one kind first: the pinned one is found whichever it is.
    for kind in ["ed25519", "rsa", "ecdsa"] {
        let pinned = Settings {
            host_key: Some(server[kind].as_str().unwrap().into()),
            ..settings(&server)
        };
        let report = read(&pinned).await;
        assert!(report.is_ok(), "pinned by its {kind} key: {report:?}");
    }
    let other = Settings {
        host_key: Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into()),
        ..settings(&server)
    };
    let error = read(&other).await.unwrap_err();
    assert!(
        error.contains("doesn't have the key of host_key"),
        "{error}"
    );
    for kind in ["ed25519", "rsa", "ecdsa"] {
        assert!(
            error.contains(server[kind].as_str().unwrap()),
            "it tells the {kind} key it was shown: {error}"
        );
    }
}

#[tokio::test]
async fn it_logs_in_with_a_key_or_a_password_and_says_which_was_refused() {
    let Some(server) = server() else { return };
    let with_key = Settings {
        password: None,
        identity_file: Some(values::KeyFile::new(
            server["identity_file"].as_str().unwrap(),
        )),
        ..settings(&server)
    };
    let with_key = read(&with_key).await;
    assert!(with_key.is_ok(), "{with_key:?}");

    let wrong = Settings {
        password: Some(Secret::new("not-the-password")),
        ..settings(&server)
    };
    let error = read(&wrong).await.unwrap_err();
    assert!(error.ends_with("refused the password of root"), "{error}");
    assert!(!error.contains("not-the-password"), "{error}");

    let nobody = Settings {
        address: "127.0.0.1:1".into(),
        ..settings(&server)
    };
    let error = read(&nobody).await.unwrap_err();
    assert!(error.starts_with("127.0.0.1:1: "), "{error}");
}
