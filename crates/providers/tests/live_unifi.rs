//! The UniFi provider against a real UniFi Network Application, which
//! `tools/live-providers-rust.sh` starts in a container with UNIFI=1. It has no gateway, and
//! so no DNS to ask: its records are read back by its API. Without the settings in the
//! environment, there is no server, and the test does nothing.
#![allow(clippy::unwrap_used)]

use providers::{Http, Settings, Values};
use reqwest::Method;
use routers::unifi::{Access, Client};
use serde_json::{Value, json};
use values::{Fqdn, Secret};

const SERVER: &str = "IPV6DDNS_LIVE_UNIFI";

/// The records the controller has, as `name TYPE value ttl`.
async fn records(client: &mut Client) -> Vec<String> {
    let body = client.call(Method::GET, "/static-dns", None).await.unwrap();
    let list: Vec<Value> = serde_json::from_slice(&body).unwrap();
    let mut all: Vec<String> = list
        .iter()
        .map(|r| {
            let text = |key: &str| r[key].as_str().unwrap_or_default().to_string();
            format!(
                "{} {} {} {}",
                text("key"),
                text("record_type"),
                text("value"),
                r["ttl"]
            )
        })
        .collect();
    all.sort();
    all
}

fn addresses(list: &[&str]) -> Values {
    Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
}

#[tokio::test]
async fn it_keeps_a_name_at_a_real_controller() {
    let Ok(text) = std::env::var(SERVER) else {
        eprintln!(
            "{SERVER} is not set: there is no server to test against. UNIFI=1 tools/live-providers-rust.sh starts one"
        );
        return;
    };
    let settings: Value = serde_json::from_str(&text).unwrap();
    let field = |name: &str| settings[name].as_str().unwrap().to_string();
    let mut client = Client::new(&Access {
        url: field("url"),
        api_key: None,
        username: Some(field("username")),
        password: Some(Secret::new(field("password"))),
        site: None,
        tls_fingerprint: Some(field("tls_fingerprint")),
    })
    .unwrap();
    let zone = field("zone");
    // What was there before, which is none of an update's: another name, and an alias.
    let other = json!({"enabled": true, "key": format!("other.{zone}"), "record_type": "AAAA", "value": "2001:db8::f", "ttl": 300});
    client
        .call(Method::POST, "/static-dns", Some(&other))
        .await
        .unwrap();
    let alias = json!({"enabled": true, "key": format!("live.{zone}"), "record_type": "CNAME", "value": format!("other.{zone}"), "ttl": 300});
    let alias_taken = client
        .call(Method::POST, "/static-dns", Some(&alias))
        .await
        .is_ok();

    let provider = Settings::read("unifi", settings.clone())
        .unwrap()
        .unwrap()
        .build(&Http::new().unwrap())
        .unwrap();
    let name: Fqdn = format!("live.{zone}").parse().unwrap();
    let kept = |records: Vec<String>, wanted: &[&str]| {
        let ours: Vec<String> = records
            .into_iter()
            .filter(|r| r.starts_with("live.") && !r.contains(" CNAME "))
            .collect();
        let wanted: Vec<String> = wanted.iter().map(|w| format!("live.{zone} {w}")).collect();
        assert_eq!(ours, wanted);
    };

    provider
        .set(&name, &addresses(&["2001:db8::1", "192.0.2.1"]))
        .await
        .unwrap();
    kept(
        records(&mut client).await,
        &["A 192.0.2.1 300", "AAAA 2001:db8::1 300"],
    );

    provider
        .set(&name, &addresses(&["2001:db8:1::1", "192.0.2.1"]))
        .await
        .unwrap();
    kept(
        records(&mut client).await,
        &["A 192.0.2.1 300", "AAAA 2001:db8:1::1 300"],
    );

    provider.set(&name, &addresses(&[])).await.unwrap();
    let left = records(&mut client).await;
    kept(left.clone(), &[]);
    assert!(
        left.contains(&format!("other.{zone} AAAA 2001:db8::f 300")),
        "{left:?}"
    );
    if alias_taken {
        assert!(
            left.iter().any(|r| r.contains(" CNAME ")),
            "the alias is left: {left:?}"
        );
    }
}
