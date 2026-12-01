//! The MikroTik plugin against a real RouterOS, which `tools/live-providers-rust.sh` starts
//! under QEMU with ROUTEROS=1. Without the settings in the environment, there is no router,
//! and the test does nothing.
#![allow(clippy::unwrap_used)]

use plugins::Source;
use plugins::mikrotik::{Mikrotik, Settings};
use serde_json::{Value, json};

fn settings(variable: &str) -> Option<Value> {
    let Ok(text) = std::env::var(variable) else {
        eprintln!(
            "{variable} is not set: there is no router to test against. ROUTEROS=1 tools/live-providers-rust.sh starts one"
        );
        return None;
    };
    Some(serde_json::from_str(&text).unwrap())
}

/// The plugin's settings, of those of the provider's test: the same router, without what a
/// zone has.
fn of(provider: &Value) -> Settings {
    let mut plugin = provider.clone();
    let map = plugin.as_object_mut().unwrap();
    map.remove("zone");
    map.remove("ttl");
    serde_json::from_value(plugin).unwrap()
}

#[tokio::test]
async fn it_reads_a_real_router_with_tls_and_without() {
    for variable in ["IPV6DDNS_LIVE_MIKROTIK", "IPV6DDNS_LIVE_MIKROTIK_TLS"] {
        let Some(provider) = settings(variable) else {
            return;
        };
        let settings = of(&provider);
        settings.check().unwrap();
        // Whatever neighbors and leases it has: its three tables are read, and understood.
        let report = Mikrotik::new(&settings)
            .read()
            .await
            .unwrap_or_else(|error| panic!("{variable}: {error}"));
        eprintln!(
            "{variable}: {} neighbors, {} leases",
            report.neighbors.len(),
            report.leases.len()
        );
    }
    let Some(mut wrong) = settings("IPV6DDNS_LIVE_MIKROTIK") else {
        return;
    };
    wrong["password"] = json!("not-the-password");
    let error = Mikrotik::new(&of(&wrong))
        .read()
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("refused the login of admin"), "{error}");
    assert!(!error.contains("not-the-password"), "{error}");

    // Another certificate than the pinned one is not spoken with.
    let Some(mut other) = settings("IPV6DDNS_LIVE_MIKROTIK_TLS") else {
        return;
    };
    other["tls_fingerprint"] = json!("ab".repeat(32));
    let error = Mikrotik::new(&of(&other))
        .read()
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("its certificate is not the one of tls_fingerprint"),
        "{error}"
    );
}
