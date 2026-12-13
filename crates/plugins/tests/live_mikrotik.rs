//! The MikroTik plugin against a real RouterOS, which `tools/live-providers.sh` starts
//! under QEMU with ROUTEROS=1. Without the settings in the environment, there is no router,
//! and the test does nothing.
#![allow(clippy::unwrap_used)]

use plugins::Source;
use plugins::mikrotik::{Mikrotik, Settings};
use serde_json::{Value, json};

fn settings(variable: &str) -> Option<Value> {
    let Ok(text) = std::env::var(variable) else {
        eprintln!(
            "{variable} is not set: there is no router to test against. ROUTEROS=1 tools/live-providers.sh starts one"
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
    // Its own addresses, as tools/live-providers.sh gives it them.
    if let Some(provider) = settings("IPV6DDNS_LIVE_MIKROTIK") {
        let mut settings = of(&provider);
        assert!(
            Mikrotik::new(&settings).read().await.unwrap().own.is_none(),
            "only when asked"
        );
        settings.own_addresses = Some(
            serde_json::from_value(json!({
                "enabled": true,
                "virtual_macs": { "wg-live": "02:00:00:00:00:99" },
            }))
            .unwrap(),
        );
        settings.check().unwrap();
        let report = Mikrotik::new(&settings).read().await.unwrap();
        // The IPv6 networks of its interfaces go with them, each with whether it is advertised.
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
                "2001:db8:9::/64 lan Some(02:00:00:00:00:01) Some(true)",
                "fd00:9::/64 wg-live Some(02:00:00:00:00:99) Some(false)",
            ],
            "the one it advertises, and the one it doesn't"
        );
        let mut own: Vec<String> = report
            .own
            .clone()
            .unwrap()
            .iter()
            // Its port's own, of QEMU's network, is whatever QEMU gave.
            .filter(|n| !n.ip.to_string().starts_with("10.0.2."))
            .map(|n| format!("{} {}", n.ip, n.mac))
            .collect();
        own.sort();
        assert_eq!(
            own,
            [
                "10.9.0.1 02:00:00:00:00:99",
                "192.0.2.1 02:00:00:00:00:01",
                "2001:db8:9::1 02:00:00:00:00:01",
                "fd00:9::1 02:00:00:00:00:99",
            ],
            "not the disabled one, nor the invalid one of the bridge that is off"
        );
        assert_eq!(
            report.notes,
            [
                "interface wg-other has no MAC, so its addresses are left out (10.8.0.1): give it one in own_addresses.virtual_macs to tell them"
            ]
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
