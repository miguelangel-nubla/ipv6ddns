//! The Technitium provider against a real Technitium DNS Server, which `tools/live-providers.sh`
//! starts in a container. Without the settings in the environment, there is no server and the test
//! does nothing.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::net::IpAddr;

use providers::technitium::{Settings, Technitium};
use providers::{Http, Provider, Values};
use serde_json::Value;
use values::Fqdn;

/// The zone's settings, as JSON: `url`, `token`, `zone` and `ttl`.
const SETTINGS: &str = "IPV6DDNS_LIVE_TECHNITIUM";

struct Server {
    url: String,
    token: String,
    zone: String,
}

impl Server {
    /// Calls the server's API, as an administrator would by hand.
    async fn api(&self, action: &str, domain: &str, more: &[(&str, &str)]) -> Value {
        let url = format!("{}/api/zones/records/{action}", self.url);
        let query = [
            ("token", self.token.as_str()),
            ("zone", self.zone.as_str()),
            ("domain", domain),
        ];
        let answer: Value = reqwest::Client::new()
            .get(url)
            .query(&query)
            .query(more)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(answer["status"], "ok", "{action} {domain}: {answer}");
        answer
    }

    /// The server's records for the name, as `TYPE value ttl`, with ` disabled` after disabled
    /// ones.
    async fn records(&self, domain: &str) -> Vec<String> {
        let answer = self.api("get", domain, &[]).await;
        let mut records: Vec<String> = answer["response"]["records"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["name"] == domain)
            .map(|r| {
                let value = r["rData"]["ipAddress"]
                    .as_str()
                    .or(r["rData"]["text"].as_str())
                    .unwrap_or("?");
                format!(
                    "{} {value} {}{}",
                    r["type"].as_str().unwrap(),
                    r["ttl"],
                    if r["disabled"] == true {
                        " disabled"
                    } else {
                        ""
                    }
                )
            })
            .collect();
        records.sort();
        records
    }
}

fn addresses(list: &[&str]) -> Values {
    Values::Addresses(
        list.iter()
            .map(|a| a.parse().unwrap())
            .collect::<BTreeSet<IpAddr>>(),
    )
}

#[tokio::test]
async fn it_keeps_a_name_at_a_real_server() {
    let Ok(text) = std::env::var(SETTINGS) else {
        eprintln!(
            "{SETTINGS} is not set: there is no server to test against. tools/live-providers.sh starts one"
        );
        return;
    };
    let json: Value = serde_json::from_str(&text).unwrap();
    let server = Server {
        url: json["url"].as_str().unwrap().into(),
        token: json["token"].as_str().unwrap().into(),
        zone: json["zone"].as_str().unwrap().into(),
    };
    let settings: Settings = serde_json::from_value(json.clone()).unwrap();
    let technitium = Technitium::new(settings, Http::new().unwrap()).unwrap();
    let name: Fqdn = format!("live.{}", server.zone).parse().unwrap();
    let other = format!("extra.{}", server.zone);
    assert_eq!(technitium.zone().await.unwrap().as_str(), server.zone);

    // Records that were already there and aren't the update's: another name, and another type.
    server
        .api(
            "add",
            &other,
            &[
                ("type", "AAAA"),
                ("ipAddress", "2001:db8::f"),
                ("ttl", "300"),
            ],
        )
        .await;
    server
        .api(
            "add",
            name.as_str(),
            &[("type", "TXT"), ("text", "keep"), ("ttl", "300")],
        )
        .await;

    technitium
        .set(&name, &addresses(&["2001:db8::1", "192.0.2.1"]))
        .await
        .unwrap();
    assert_eq!(
        server.records(name.as_str()).await,
        ["A 192.0.2.1 300", "AAAA 2001:db8::1 300", "TXT keep 300"]
    );

    // The prefix changed.
    technitium
        .set(&name, &addresses(&["2001:db8:1::1", "192.0.2.1"]))
        .await
        .unwrap();
    assert_eq!(
        server.records(name.as_str()).await,
        ["A 192.0.2.1 300", "AAAA 2001:db8:1::1 300", "TXT keep 300"]
    );

    // Someone disables a record and gives another its own TTL: both are fixed.
    server
        .api(
            "update",
            name.as_str(),
            &[
                ("type", "A"),
                ("ipAddress", "192.0.2.1"),
                ("newIpAddress", "192.0.2.1"),
                ("ttl", "77"),
                ("disable", "true"),
            ],
        )
        .await;
    assert_eq!(
        server.records(name.as_str()).await[0],
        "A 192.0.2.1 77 disabled"
    );
    technitium
        .set(&name, &addresses(&["2001:db8:1::1", "192.0.2.1"]))
        .await
        .unwrap();
    assert_eq!(
        server.records(name.as_str()).await,
        ["A 192.0.2.1 300", "AAAA 2001:db8:1::1 300", "TXT keep 300"]
    );

    // The zone apex, and a wildcard.
    let zone: Fqdn = server.zone.parse().unwrap();
    technitium
        .set(&zone, &addresses(&["2001:db8::2"]))
        .await
        .unwrap();
    assert!(
        server
            .records(&server.zone)
            .await
            .contains(&"AAAA 2001:db8::2 300".to_string())
    );
    let wildcard: Fqdn = format!("*.live.{}", server.zone).parse().unwrap();
    technitium
        .set(&wildcard, &addresses(&["2001:db8::3"]))
        .await
        .unwrap();
    assert_eq!(
        server.records(wildcard.as_str()).await,
        ["AAAA 2001:db8::3 300"]
    );

    // No addresses removes the address records and leaves the rest.
    technitium.set(&name, &addresses(&[])).await.unwrap();
    assert_eq!(server.records(name.as_str()).await, ["TXT keep 300"]);
    assert_eq!(server.records(&other).await, ["AAAA 2001:db8::f 300"]);

    // A token the server refuses: the error has the server's words, without the token.
    let mut wrong = json;
    wrong["token"] = "not-the-token".into();
    let refused =
        Technitium::new(serde_json::from_value(wrong).unwrap(), Http::new().unwrap()).unwrap();
    let error = refused
        .set(&name, &addresses(&["2001:db8::1"]))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.starts_with(&format!(
            "reading the records of {name}: the server answered"
        )),
        "{error}"
    );
    assert!(!error.contains("not-the-token"), "{error}");
}
