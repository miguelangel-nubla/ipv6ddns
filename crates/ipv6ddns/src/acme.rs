//! A certificate got from an authority that speaks ACME, as Let's Encrypt, by the DNS
//! challenge: asked for when there is none, and again once two thirds of its life have
//! passed.
//!
//! What is got is written to the certificate's files, and read from them as any certificate
//! is: there is one way a certificate comes to be shown.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, NewAccount,
    NewOrder, OrderStatus, RetryPolicy,
};
use providers::{Provider, Values};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use values::Fqdn;

use crate::certs::Cert;

/// How long after an attempt that failed the next is made.
const AGAIN: Duration = Duration::from_secs(3600);
/// How long the zone's own servers are asked for the challenge's record before the authority
/// is told to look anyway, and how long is waited where they can't be found.
const SETTLE: Duration = Duration::from_secs(120);
const UNSEEN: Duration = Duration::from_secs(5);
/// The file of the account's key, beside the certificate.
const ACCOUNT: &str = "acme-account.key";

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Writes a file whole, or not at all, for its owner alone: beside it first, and then in its
/// place.
fn write_whole(file: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut beside = file.as_os_str().to_owned();
    beside.push(".new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut written = options.open(&beside)?;
    written.write_all(text.as_bytes())?;
    written.sync_all()?;
    std::fs::rename(&beside, file)
}

/// The account at the authority: the one of the file beside the certificate, or a new one,
/// whose key is kept there.
async fn account(settings: &config::Acme, folder: &Path) -> Result<Account, String> {
    let builder = || match &settings.root {
        Some(root) => Account::builder_with_root(root).map_err(|error| {
            format!(
                "root: {} is not read as a certificate in PEM: {error}",
                root.display()
            )
        }),
        None => Account::builder()
            .map_err(|error| format!("the certificates the system trusts can't be read: {error}")),
    };
    let file = folder.join(ACCOUNT);
    if let Ok(text) = std::fs::read_to_string(&file) {
        let credentials: AccountCredentials = serde_json::from_str(&text).map_err(|error| format!("{} is not the account's key as ipv6ddns writes it: {error}. Remove it, and a new account is made", file.display()))?;
        return builder()?
            .from_credentials(credentials)
            .await
            .map_err(|error| {
                format!(
                    "the account of {} is not taken by the authority: {error}",
                    file.display()
                )
            });
    }
    let contact: Vec<String> = settings
        .email
        .iter()
        .map(|email| format!("mailto:{email}"))
        .collect();
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    let new = NewAccount {
        contact: &contact,
        terms_of_service_agreed: true,
        only_return_existing: false,
    };
    let (account, credentials) = builder()?
        .create(&new, settings.directory.clone(), None)
        .await
        .map_err(|error| {
            format!(
                "no account could be made at {}: {error}",
                settings.directory
            )
        })?;
    let text = serde_json::to_string(&credentials).map_err(|error| error.to_string())?;
    std::fs::create_dir_all(folder).and_then(|()| write_whole(&file, &text)).map_err(|error| format!("the account's key can't be kept in {}: {error}. Is state_dir a folder ipv6ddns can write?", file.display()))?;
    Ok(account)
}

/// The servers the system asks, of its own configuration.
fn system_resolvers() -> Vec<SocketAddr> {
    let Ok(text) = std::fs::read_to_string("/etc/resolv.conf") else {
        return Vec::new();
    };
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|rest| {
            rest.split_whitespace()
                .next()?
                .split('%')
                .next()?
                .parse::<IpAddr>()
                .ok()
        })
        .map(|ip| SocketAddr::new(ip, 53))
        .collect()
}

fn question(name: &Name, kind: RecordType, recursion: bool) -> Message {
    let mut message = Message::new(1, MessageType::Query, OpCode::Query);
    message.metadata.recursion_desired = recursion;
    message.add_query(Query::query(name.clone(), kind));
    message
}

/// Asks the first of those servers that answers.
async fn ask_any(servers: &[SocketAddr], message: &Message) -> Option<Message> {
    for server in servers {
        if let Ok(answer) = crate::forward::ask(*server, message).await {
            return Some(answer);
        }
    }
    None
}

/// The zone's own name servers, found by the system's resolver.
async fn servers_of(zone: &Fqdn) -> Vec<SocketAddr> {
    let system = system_resolvers();
    let Ok(origin) = Name::from_ascii(zone.with_dot()) else {
        return Vec::new();
    };
    let Some(answer) = ask_any(&system, &question(&origin, RecordType::NS, true)).await else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for record in &answer.answers {
        let RData::NS(server) = &record.data else {
            continue;
        };
        for kind in [RecordType::A, RecordType::AAAA] {
            let Some(answer) = ask_any(&system, &question(&server.0, kind, true)).await else {
                continue;
            };
            for record in &answer.answers {
                match &record.data {
                    RData::A(a) => found.push(SocketAddr::new(IpAddr::V4(a.0), 53)),
                    RData::AAAA(aaaa) => found.push(SocketAddr::new(IpAddr::V6(aaaa.0), 53)),
                    _ => {}
                }
            }
        }
    }
    found
}

/// Waits until the zone's own servers answer the challenges' records: the authority asks
/// them, and one asked too early fails the order. Servers that don't answer are not waited
/// for, and after two minutes the authority is told anyway.
async fn settled(zone: &Fqdn, records: &BTreeMap<Fqdn, BTreeSet<String>>) {
    let servers = servers_of(zone).await;
    if servers.is_empty() {
        tokio::time::sleep(UNSEEN).await;
        return;
    }
    let start = tokio::time::Instant::now();
    while start.elapsed() < SETTLE {
        let mut seen = 0;
        let mut missing = false;
        for server in &servers {
            for (name, values) in records {
                let Ok(name) = Name::from_ascii(name.with_dot()) else {
                    continue;
                };
                let Ok(answer) =
                    crate::forward::ask(*server, &question(&name, RecordType::TXT, false)).await
                else {
                    continue;
                };
                seen += 1;
                let has: BTreeSet<String> = answer
                    .answers
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::TXT(text) => Some(
                            text.txt_data
                                .iter()
                                .map(|part| String::from_utf8_lossy(part))
                                .collect::<String>(),
                        ),
                        _ => None,
                    })
                    .collect();
                missing |= !values.is_subset(&has);
            }
        }
        if seen > 0 && !missing {
            return;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
}

/// Gets a certificate, and writes it to its files.
async fn get(
    name: &str,
    settings: &config::Acme,
    files: &config::Certificate,
    provider: &Arc<dyn Provider>,
) -> Result<(), String> {
    let folder = files.certificate.parent().unwrap_or(Path::new("."));
    let zone = provider
        .zone()
        .await
        .map_err(|error| format!("the zone {} did not tell its name: {error}", settings.zone))?;
    let mut names = Vec::new();
    for spelled in &settings.names {
        names.push(
            config::names::in_zone(spelled, &zone)
                .map_err(|error| format!("acme.names: {error}"))?,
        );
    }
    let account = account(settings, folder).await?;
    let identifiers: Vec<Identifier> = names
        .iter()
        .map(|name| Identifier::Dns(name.to_string()))
        .collect();
    let mut order = account
        .new_order(&NewOrder::new(&identifiers))
        .await
        .map_err(|error| format!("the authority did not take the order: {error}"))?;

    // What each challenge's name must have: a name and its wildcard have one name, and two
    // values.
    let mut records: BTreeMap<Fqdn, BTreeSet<String>> = BTreeMap::new();
    {
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization
                .map_err(|error| format!("the authority did not tell what it asks: {error}"))?;
            if authorization.status != AuthorizationStatus::Pending {
                continue;
            }
            let challenge = authorization
                .challenge(ChallengeType::Dns01)
                .ok_or("the authority offers no DNS challenge for a name")?;
            let of = challenge.identifier().to_string();
            let at: Fqdn = format!("_acme-challenge.{}", of.trim_start_matches("*."))
                .parse()
                .map_err(|_| format!("{of} is no name a challenge can be written for"))?;
            records
                .entry(at)
                .or_default()
                .insert(challenge.key_authorization().dns_value());
        }
    }
    let written = async {
        for (at, values) in &records {
            provider.set(at, &Values::Text(values.clone())).await.map_err(|error| format!("the challenge of {at} could not be written at the zone {}: {error}", settings.zone))?;
        }
        if !records.is_empty() {
            info!(certificate = %name, "certificate {name}: the challenges are written, and the zone's servers are asked until they answer them");
            settled(&zone, &records).await;
        }
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization.map_err(|error| format!("the authority did not tell what it asks: {error}"))?;
            if authorization.status != AuthorizationStatus::Pending {
                continue;
            }
            let mut challenge = authorization.challenge(ChallengeType::Dns01).ok_or("the authority offers no DNS challenge for a name")?;
            challenge.set_ready().await.map_err(|error| format!("the authority did not take that a challenge is ready: {error}"))?;
        }
        let status = order.poll_ready(&RetryPolicy::default()).await.map_err(|error| format!("the authority did not check the challenges: {error}"))?;
        if status != OrderStatus::Ready {
            return Err(format!("the authority did not find the challenges' records: the order is {status:?}. Does the zone {} serve what its provider is told?", settings.zone));
        }
        let key = order.finalize().await.map_err(|error| format!("the authority did not take the request: {error}"))?;
        let chain = order.poll_certificate(&RetryPolicy::default()).await.map_err(|error| format!("the authority did not give the certificate: {error}"))?;
        Ok::<_, String>((key, chain))
    }
    .await;
    // The challenges are removed, whether or not they were found.
    for at in records.keys() {
        if let Err(error) = provider.set(at, &Values::Text(BTreeSet::new())).await {
            warn!(certificate = %name, "certificate {name}: the challenge of {at} could not be removed: {error}. It does no harm, and can be removed by hand");
        }
    }
    let (key, chain) = written?;
    // The key first: a certificate without its key is shown to no one.
    std::fs::create_dir_all(folder)
        .and_then(|()| write_whole(&files.key, &key))
        .and_then(|()| write_whole(&files.certificate, &chain))
        .map_err(|error| format!("the certificate can't be written to {}: {error}. Is state_dir a folder ipv6ddns can write?", files.certificate.display()))
}

/// When a certificate is asked for again: once two thirds of its life have passed.
fn due(not_before: i64, not_after: i64) -> u64 {
    let life = (not_after - not_before).max(0);
    u64::try_from(not_before + life * 2 / 3).unwrap_or(0)
}

/// Keeps a certificate: gets it when there is none, and again when it is due, until `stop`.
pub async fn run(
    certificate: Arc<Cert>,
    files: config::Certificate,
    provider: Arc<dyn Provider>,
    stop: CancellationToken,
) {
    let Some(settings) = files.acme.clone() else {
        return;
    };
    let name = certificate.name.clone();
    loop {
        let now = seconds_now();
        let at = match (
            certificate.shown(),
            certificate
                .getting
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .next_attempt,
        ) {
            // An attempt that failed is made again when it said, whatever the certificate.
            (_, Some(next)) => next,
            (Some(shown), None) => due(shown.not_before, shown.not_after),
            (None, None) => now,
        };
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(Duration::from_secs(at.saturating_sub(now))) => {}
        }
        info!(certificate = %name, "certificate {name}: it is asked for at {}", settings.directory);
        let got = tokio::select! {
            () = stop.cancelled() => return,
            got = get(&name, &settings, &files, &provider) => got,
        };
        let mut getting = certificate
            .getting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match got {
            Ok(()) => {
                getting.error = None;
                getting.next_attempt = None;
                drop(getting);
                // Read now, and not at the next look at its files.
                certificate.renew();
                match certificate.shown() {
                    Some(shown) => {
                        info!(certificate = %name, "certificate {name}: it is got, for {}, until {}", shown.names.join(", "), crate::report::date(shown.not_after))
                    }
                    None => {
                        warn!(certificate = %name, "certificate {name}: it was got, and its files don't read")
                    }
                }
            }
            Err(error) => {
                let kept = if certificate.shown().is_some() {
                    "the one it has is shown meanwhile"
                } else {
                    "its encrypted entries refuse their connections meanwhile"
                };
                warn!(certificate = %name, "certificate {name}: it could not be got: {error}. It is tried again in an hour, and {kept}");
                getting.error = Some(error);
                getting.next_attempt = Some(seconds_now() + AGAIN.as_secs());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_certificate_is_asked_for_again_once_two_thirds_of_its_life_have_passed() {
        // One of ninety days, thirty days before its end.
        let day = 86400;
        assert_eq!(due(1_000_000, 1_000_000 + 90 * day), 1_000_000 + 60 * 86400);
        assert_eq!(
            due(0, 6 * day),
            4 * 86400,
            "one of six days, as the short-lived ones are"
        );
        assert_eq!(due(5, 5), 5);
    }
}
