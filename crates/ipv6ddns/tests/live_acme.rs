//! A certificate obtained over ACME from Pebble, Let's Encrypt's test server, with BIND as the
//! zone's provider. `tools/live-acme.sh` starts both and says where they are.

#![allow(clippy::unwrap_used)]

use std::sync::Arc;
use std::time::Duration;

use ipv6ddns::certs::Cert;
use tokio_util::sync::CancellationToken;

/// The settings in the environment variable of that name; none when the script didn't set it.
fn settings(variable: &str) -> Option<serde_json::Value> {
    match std::env::var(variable) {
        Ok(text) => Some(serde_json::from_str(&text).unwrap()),
        Err(_) => {
            eprintln!(
                "{variable} is not set: there is no server to test against. tools/live-acme.sh starts them"
            );
            None
        }
    }
}

/// The TXT records of a name, as the zone's own server has them.
async fn texts(server: &str, name: &str) -> Vec<String> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query};
    use hickory_proto::rr::{Name, RData, RecordType};
    let mut question = Message::new(7, MessageType::Query, OpCode::Query);
    question.add_query(Query::query(
        Name::from_ascii(format!("{name}.")).unwrap(),
        RecordType::TXT,
    ));
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    socket
        .send_to(&question.to_vec().unwrap(), server)
        .await
        .unwrap();
    let mut buffer = [0u8; 4096];
    let length = tokio::time::timeout(Duration::from_secs(5), socket.recv(&mut buffer))
        .await
        .unwrap()
        .unwrap();
    Message::from_vec(&buffer[..length])
        .unwrap()
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::TXT(text) => Some(text.to_string()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_certificate_is_got_written_and_shown_and_its_challenges_are_removed() {
    let (Some(acme), Some(zone), Ok(dns)) = (
        settings("IPV6DDNS_LIVE_ACME"),
        settings("IPV6DDNS_LIVE_RFC2136"),
        std::env::var("IPV6DDNS_LIVE_RFC2136_DNS"),
    ) else {
        return;
    };
    let origin = zone["zone"].as_str().unwrap().to_string();
    let http = providers::Http::new().unwrap();
    let provider = providers::Settings::read("rfc2136", zone)
        .unwrap()
        .unwrap()
        .build(&http)
        .unwrap();
    let folder = std::env::temp_dir().join(format!("ipv6ddns-live-acme-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let files = config::Certificate {
        certificate: folder.join("tls/home/fullchain.pem"),
        key: folder.join("tls/home/privkey.pem"),
        acme: Some(serde_json::from_value(acme).unwrap()),
    };

    // Another writer's value at the challenge name, which must stay.
    let challenge: values::Fqdn = format!("_acme-challenge.acme.{origin}").parse().unwrap();
    let other = std::collections::BTreeSet::from(["another writer's".to_string()]);
    provider
        .set(&challenge, &providers::Values::Text(other.clone()))
        .await
        .unwrap();

    // No certificate yet: the encrypted entries would refuse connections.
    let certificate = Cert::new("home", &files).unwrap();
    assert!(certificate.shown().is_none());
    assert_eq!(
        certificate.names(),
        ["acme", "*.acme"],
        "as they are written, until it is got"
    );

    let stop = CancellationToken::new();
    let task = tokio::spawn(ipv6ddns::acme::run(
        Arc::clone(&certificate),
        files.clone(),
        Arc::clone(&provider),
        stop.clone(),
    ));
    let got = tokio::time::timeout(Duration::from_secs(120), async {
        while certificate.shown().is_none() {
            let failed = certificate.getting.lock().unwrap().error.clone();
            assert_eq!(failed, None, "it could not be got");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(got.is_ok(), "no certificate within two minutes");
    let shown = certificate.shown().unwrap();
    let mut names = shown.names.clone();
    names.sort();
    assert_eq!(
        names,
        [format!("*.acme.{origin}"), format!("acme.{origin}")]
    );
    assert!(shown.not_after > shown.not_before);

    // Its files are readable by the owner only, with the account key beside them.
    for file in [
        &files.certificate,
        &files.key,
        &folder.join("tls/home/acme-account.key"),
    ] {
        let metadata =
            std::fs::metadata(file).unwrap_or_else(|error| panic!("{}: {error}", file.display()));
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o777,
            0o600,
            "{}",
            file.display()
        );
        assert!(metadata.len() > 0);
    }
    // The challenges are removed, and the other writer's value stays.
    assert_eq!(
        texts(&dns, &format!("_acme-challenge.acme.{origin}")).await,
        ["another writer's"]
    );
    assert_eq!(
        provider.texts(&challenge).await.unwrap(),
        Some(other.clone())
    );
    // Only the account key is kept, in PEM, with the directory file beside the certificate.
    let account = std::fs::read_to_string(folder.join("tls/home/acme-account.key")).unwrap();
    assert!(
        account.starts_with("-----BEGIN PRIVATE KEY-----\n"),
        "{account}"
    );
    let directory = files.acme.as_ref().unwrap().directory.clone();
    let directory_file = folder.join("tls/home/fullchain.pem.directory");
    assert_eq!(std::fs::read_to_string(&directory_file).unwrap(), directory);

    // The next start reads it from its files and orders nothing: it isn't due.
    stop.cancel();
    task.await.unwrap();
    let again = Cert::new("home", &files).unwrap();
    assert_eq!(again.shown().unwrap().not_after, shown.not_after);
    let chain = std::fs::read_to_string(&files.certificate).unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(ipv6ddns::acme::run(
        Arc::clone(&again),
        files.clone(),
        Arc::clone(&provider),
        stop.clone(),
    ));
    tokio::time::sleep(Duration::from_secs(3)).await;
    stop.cancel();
    task.await.unwrap();
    assert_eq!(
        std::fs::read_to_string(folder.join("tls/home/acme-account.key")).unwrap(),
        account,
        "the account is the same"
    );
    assert_eq!(again.getting.lock().unwrap().error, None);
    assert_eq!(
        std::fs::read_to_string(&files.certificate).unwrap(),
        chain,
        "none was asked for"
    );

    // A certificate from another directory, such as staging, is ordered again at start, with the
    // same account key.
    std::fs::write(&directory_file, "https://staging.example/directory").unwrap();
    let staged = Cert::new("home", &files).unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(ipv6ddns::acme::run(
        Arc::clone(&staged),
        files.clone(),
        Arc::clone(&provider),
        stop.clone(),
    ));
    let replaced = tokio::time::timeout(Duration::from_secs(120), async {
        while std::fs::read_to_string(&directory_file).unwrap() != directory {
            let failed = staged.getting.lock().unwrap().error.clone();
            assert_eq!(failed, None, "it could not be got");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(replaced.is_ok(), "no certificate within two minutes");
    stop.cancel();
    task.await.unwrap();
    assert_ne!(std::fs::read_to_string(&files.certificate).unwrap(), chain);
    assert_eq!(
        std::fs::read_to_string(folder.join("tls/home/acme-account.key")).unwrap(),
        account
    );
    assert_eq!(
        provider.texts(&challenge).await.unwrap(),
        Some(other.clone())
    );
    provider
        .set(&challenge, &providers::Values::Text(Default::default()))
        .await
        .unwrap();
    let _ = std::fs::remove_dir_all(&folder);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_of_another_domain_is_got_by_a_challenge_at_the_alias_in_the_zone() {
    let (Some(acme), Some(zone), Ok(dns)) = (
        settings("IPV6DDNS_LIVE_ACME_ALIAS"),
        settings("IPV6DDNS_LIVE_RFC2136"),
        std::env::var("IPV6DDNS_LIVE_RFC2136_DNS"),
    ) else {
        return;
    };
    let origin = zone["zone"].as_str().unwrap().to_string();
    let name = acme["names"][0]
        .as_str()
        .unwrap()
        .trim_end_matches('.')
        .to_string();
    let http = providers::Http::new().unwrap();
    let provider = providers::Settings::read("rfc2136", zone)
        .unwrap()
        .unwrap()
        .build(&http)
        .unwrap();
    let folder =
        std::env::temp_dir().join(format!("ipv6ddns-live-acme-alias-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    let files = config::Certificate {
        certificate: folder.join("tls/other/fullchain.pem"),
        key: folder.join("tls/other/privkey.pem"),
        acme: Some(serde_json::from_value(acme).unwrap()),
    };
    let certificate = Cert::new("other", &files).unwrap();
    let stop = CancellationToken::new();
    let task = tokio::spawn(ipv6ddns::acme::run(
        Arc::clone(&certificate),
        files.clone(),
        Arc::clone(&provider),
        stop.clone(),
    ));
    let got = tokio::time::timeout(Duration::from_secs(120), async {
        while certificate.shown().is_none() {
            let failed = certificate.getting.lock().unwrap().error.clone();
            assert_eq!(failed, None, "it could not be got");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await;
    assert!(got.is_ok(), "no certificate within two minutes");
    assert_eq!(certificate.shown().unwrap().names, [name]);
    // The challenge was written at the alias, and is removed.
    assert!(texts(&dns, &format!("alias.{origin}")).await.is_empty());
    stop.cancel();
    task.await.unwrap();
    let _ = std::fs::remove_dir_all(&folder);
}
