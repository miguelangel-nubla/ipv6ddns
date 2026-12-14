//! Each provider against its real server, which `tools/live-providers.sh` starts in a container:
//! the provider writes, and the server's own DNS is queried for what it answers. A provider whose
//! settings aren't in the environment has no server, and its test does nothing.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use providers::{Http, Settings, Values};
use serde_json::Value;
use tokio::net::UdpSocket;
use tokio::time::{Instant, sleep, timeout};
use values::Fqdn;

/// A provider's settings, from `IPV6DDNS_LIVE_<NAME>`, and where its server answers DNS, from
/// `IPV6DDNS_LIVE_<NAME>_DNS`.
fn server(variable: &str) -> Option<(Value, SocketAddr)> {
    let variable = format!("IPV6DDNS_LIVE_{}", variable.to_uppercase());
    let Ok(text) = std::env::var(&variable) else {
        eprintln!(
            "{variable} is not set: there is no server to test against. tools/live-providers.sh starts one"
        );
        return None;
    };
    let dns = std::env::var(format!("{variable}_DNS"))
        .unwrap()
        .parse()
        .unwrap();
    Some((serde_json::from_str(&text).unwrap(), dns))
}

/// The addresses the server answers for a name, over both record types.
async fn answers(dns: SocketAddr, name: &Fqdn) -> BTreeSet<IpAddr> {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut found = BTreeSet::new();
    for (id, kind) in [(1, RecordType::A), (2, RecordType::AAAA)] {
        let mut query = Message::new(id, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(
            Name::from_ascii(name.with_dot()).unwrap(),
            kind,
        ));
        socket.send_to(&query.to_vec().unwrap(), dns).await.unwrap();
        let mut buffer = [0u8; 4096];
        let Ok(Ok((length, _))) =
            timeout(Duration::from_secs(2), socket.recv_from(&mut buffer)).await
        else {
            continue;
        };
        let Ok(answer) = Message::from_vec(&buffer[..length]) else {
            continue;
        };
        for record in &answer.answers {
            match &record.data {
                RData::A(a) => found.insert(IpAddr::V4(a.0)),
                RData::AAAA(aaaa) => found.insert(IpAddr::V6(aaaa.0)),
                _ => false,
            };
        }
    }
    found
}

/// Waits until the server answers exactly these addresses for the name, since a server may take a
/// moment to serve what it was sent.
async fn until_answers(dns: SocketAddr, name: &Fqdn, wanted: &[&str]) {
    let wanted: BTreeSet<IpAddr> = wanted.iter().map(|a| a.parse().unwrap()).collect();
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        let has = answers(dns, name).await;
        if has == wanted {
            return;
        }
        assert!(
            Instant::now() < end,
            "{name} answers {has:?}, and not {wanted:?}, 15 seconds after it was written"
        );
        sleep(Duration::from_millis(300)).await;
    }
}

fn addresses(list: &[&str]) -> Values {
    Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
}

/// What every provider must do: make a name's records exactly the addresses, and leave everyone
/// else's records alone.
async fn keeps_a_name(provider: &str) {
    keeps_a_name_of(provider, provider).await;
}

/// The same, for a server whose settings are in a variable not named after the provider: a second
/// way of reaching one.
async fn keeps_a_name_of(provider: &str, variable: &str) {
    let Some((settings, dns)) = server(variable) else {
        return;
    };
    let settings = Settings::read(provider, settings.clone())
        .unwrap()
        .unwrap_or_else(|error| panic!("the settings {settings}: {error}"));
    let server = settings.build(&Http::new().unwrap()).unwrap();
    let zone = server.zone().await.unwrap();
    let name = zone.child("live").unwrap();
    let other = zone.child("other").unwrap();
    // Records the setup script created, which aren't the update's.
    until_answers(dns, &other, &["2001:db8::f"]).await;

    server
        .set(&name, &addresses(&["2001:db8::1", "192.0.2.1"]))
        .await
        .unwrap();
    until_answers(dns, &name, &["2001:db8::1", "192.0.2.1"]).await;

    // The prefix changed, and there is a second address.
    server
        .set(
            &name,
            &addresses(&["2001:db8:1::1", "2001:db8:1::2", "192.0.2.1"]),
        )
        .await
        .unwrap();
    until_answers(dns, &name, &["2001:db8:1::1", "2001:db8:1::2", "192.0.2.1"]).await;

    // The same update again changes nothing, and having no IPv4 address removes only that one.
    server
        .set(
            &name,
            &addresses(&["2001:db8:1::1", "2001:db8:1::2", "192.0.2.1"]),
        )
        .await
        .unwrap();
    server
        .set(&name, &addresses(&["2001:db8:1::1"]))
        .await
        .unwrap();
    until_answers(dns, &name, &["2001:db8:1::1"]).await;

    server.set(&name, &addresses(&[])).await.unwrap();
    until_answers(dns, &name, &[]).await;
    until_answers(dns, &other, &["2001:db8::f"]).await;
}

#[tokio::test]
async fn adguardhome() {
    keeps_a_name("adguardhome").await;
}

#[tokio::test]
async fn gravity() {
    keeps_a_name("gravity").await;
}

#[tokio::test]
async fn mikrotik() {
    keeps_a_name("mikrotik").await;
}

#[tokio::test]
async fn mikrotik_over_tls() {
    keeps_a_name_of("mikrotik", "mikrotik_tls").await;
}

#[tokio::test]
async fn openwrt() {
    keeps_a_name("openwrt").await;
    // The router is the same host whichever of its keys it shows.
    let (Some((settings, _)), Ok(keys)) = (
        server("openwrt"),
        std::env::var("IPV6DDNS_LIVE_OPENWRT_HOST_KEYS"),
    ) else {
        return;
    };
    for key in keys.split_whitespace() {
        let mut pinned = settings.clone();
        pinned["host_key"] = key.into();
        let router = Settings::read("openwrt", pinned)
            .unwrap()
            .unwrap()
            .build(&Http::new().unwrap())
            .unwrap();
        let name = router.zone().await.unwrap().child("live").unwrap();
        router
            .set(&name, &addresses(&[]))
            .await
            .unwrap_or_else(|error| panic!("pinned by {key}: {error}"));
    }
    let mut other = settings;
    other["host_key"] = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into();
    let router = Settings::read("openwrt", other)
        .unwrap()
        .unwrap()
        .build(&Http::new().unwrap())
        .unwrap();
    let name = router.zone().await.unwrap().child("live").unwrap();
    let error = router
        .set(&name, &addresses(&[]))
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("doesn't have the key of host_key"),
        "{error}"
    );
}

#[tokio::test]
async fn pihole() {
    keeps_a_name("pihole").await;
}

#[tokio::test]
async fn rfc2136() {
    keeps_a_name("rfc2136").await;
}

#[tokio::test]
async fn technitium() {
    keeps_a_name("technitium").await;
}
