//! A certificate from an ACME authority such as Let's Encrypt, over the DNS challenge. It is
//! ordered when there is none, or when the existing one doesn't cover every name in `acme.names`,
//! and again once two thirds of its lifetime have passed.
//!
//! The result is written to the certificate's files and read back from them like any certificate,
//! so there is only one way a certificate gets shown.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, Key, NewOrder,
    OrderStatus, RetryPolicy,
};
use providers::Provider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};
use values::Fqdn;

use crate::certs::Cert;

/// How long after a failed attempt the next one is made.
const AGAIN: Duration = Duration::from_secs(3600);
/// How long the zone's own servers are polled for the challenge record before the authority is told
/// to check anyway, and how long to wait when they can't be found.
const SETTLE: Duration = Duration::from_secs(120);
const UNSEEN: Duration = Duration::from_secs(5);
/// How long after the zone failed to report its name the certificate's names are compared again.
const AGAIN_NAMES: Duration = Duration::from_secs(60);
/// The account key's file, beside the certificate.
const ACCOUNT: &str = config::ACME_ACCOUNT_KEY;

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Writes a file completely or not at all, readable by its owner only: first beside it, then moved
/// into place.
pub(crate) fn write_whole(file: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    let mut beside = file.as_os_str().to_owned();
    beside.push(".new");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&beside).and_then(|mut written| {
        written.write_all(text.as_bytes())?;
        written.sync_all()
    });
    let result = written.and_then(|()| std::fs::rename(&beside, file));
    // A failure leaves nothing behind.
    if result.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    result
}

/// A private key in PEM, as `openssl` writes it.
fn pem(der: &[u8]) -> String {
    use base64::Engine;
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for line in text.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

/// The account key from its file: a PEM key, or the account as older versions of ipv6ddns wrote it,
/// with its directory, of which only the key is used. Also returns whether it was in that older
/// form.
fn read_key(text: &str) -> Result<(PrivatePkcs8KeyDer<'static>, bool), String> {
    if text.trim_start().starts_with('{') {
        let credentials: AccountCredentials =
            serde_json::from_str(text).map_err(|error| error.to_string())?;
        return Ok((credentials.private_key().clone_key(), true));
    }
    PrivatePkcs8KeyDer::from_pem_slice(text.as_bytes())
        .map(|key| (key, false))
        .map_err(|error| format!("no private key in PEM: {error}"))
}

/// The account key, from the file beside the certificate, created the first time. Only the key is
/// kept: the account is whichever one that key has at the configured directory.
fn account_key(folder: &Path) -> Result<PrivatePkcs8KeyDer<'static>, String> {
    let file = folder.join(ACCOUNT);
    let keep = |key: &PrivatePkcs8KeyDer<'_>| {
        std::fs::create_dir_all(folder).and_then(|()| write_whole(&file, &pem(key.secret_pkcs8_der()))).map_err(|error| format!("the account's key can't be kept in {}: {error}. Is state_dir a folder ipv6ddns can write?", file.display()))
    };
    match std::fs::read_to_string(&file) {
        Ok(text) => {
            let (key, older) = read_key(&text).map_err(|error| format!("{} is not the account's key as ipv6ddns writes it: {error}. Remove it, and a new account is made", file.display()))?;
            if older {
                keep(&key)?;
            }
            Ok(key)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let (_, key) = Key::generate_pkcs8()
                .map_err(|error| format!("no key could be made for the account: {error}"))?;
            keep(&key)?;
            Ok(key)
        }
        Err(error) => Err(format!("{} can't be read: {error}", file.display())),
    }
}

/// The key's account at `acme.directory`: found or created there, with the `acme.email` address, or
/// none.
async fn account(settings: &config::Acme, folder: &Path) -> Result<Account, String> {
    let builder = match &settings.root {
        Some(root) => Account::builder_with_root(root).map_err(|error| {
            format!(
                "root: {} is not read as a certificate in PEM: {error}",
                root.display()
            )
        })?,
        None => Account::builder().map_err(|error| {
            format!("the certificates the system trusts can't be read: {error}")
        })?,
    };
    let der = account_key(folder)?;
    let key = Key::from_pkcs8_der(der.clone_key()).map_err(|error| {
        format!(
            "{} is no key of an account, of ECDSA P-256: {error}. Remove it, and a new account is made",
            folder.join(ACCOUNT).display()
        )
    })?;
    let (account, _) = builder
        .create_from_key((key, PrivateKeyDer::Pkcs8(der)), settings.directory.clone())
        .await
        .map_err(|error| {
            format!(
                "the account could not be found or made at {}: {error}",
                settings.directory
            )
        })?;
    let contact: Vec<String> = settings
        .email
        .iter()
        .map(|email| format!("mailto:{email}"))
        .collect();
    let contact: Vec<&str> = contact.iter().map(String::as_str).collect();
    if let Err(error) = account.update_contacts(&contact).await {
        warn!(
            "the account at {}: its address could not be made that of acme.email: {error}. The certificate is asked for anyway",
            settings.directory
        );
    }
    Ok(account)
}

/// The file beside the certificate that records which directory it came from.
fn directory_file(files: &config::Certificate) -> PathBuf {
    let mut file = files.certificate.as_os_str().to_owned();
    file.push(".directory");
    PathBuf::from(file)
}

/// Whether the certificate there came from that directory, as the file beside it says. One without
/// that file predates it, from an unknown directory.
fn got_from(files: &config::Certificate, directory: &str) -> bool {
    std::fs::read_to_string(directory_file(files)).is_ok_and(|text| text.trim() == directory)
}

/// The servers the system queries, from its own configuration.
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

/// Queries the first of those servers that answers.
async fn ask_any(servers: &[SocketAddr], message: &Message) -> Option<Message> {
    for server in servers {
        if let Ok(answer) = crate::forward::ask(*server, message).await {
            return Some(answer);
        }
    }
    None
}

/// The zone's own name servers, found through the system resolver.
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

/// Waits until the zone's own servers answer the challenge records: the authority queries them, and
/// checking too early fails the order. Servers that don't answer aren't waited for, and after two
/// minutes the authority is told to check anyway.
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

/// The zone, and the full names from `acme.names`.
async fn names_of(
    settings: &config::Acme,
    provider: &Arc<dyn Provider>,
) -> Result<(Fqdn, Vec<Fqdn>), String> {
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
    Ok((zone, names))
}

/// The first of the names a certificate doesn't cover. A wildcard among the names must be the
/// certificate's own wildcard, not the name above it.
fn not_for<'a>(has: &[String], names: &'a [Fqdn]) -> Option<&'a Fqdn> {
    names.iter().find(|name| {
        let name = name.to_string();
        !has.iter()
            .any(|of| crate::certs::is_for(&of.to_ascii_lowercase(), &name))
    })
}

/// The file of the challenges an attempt wrote, beside the certificate. It exists while they may
/// still be in the zone, so a run stopped before removing them removes them next time.
fn challenges_file(files: &config::Certificate) -> PathBuf {
    let mut file = files.certificate.as_os_str().to_owned();
    file.push(".challenges");
    PathBuf::from(file)
}

/// Removes the challenge values from their names, and their file once all are gone; other writers'
/// values stay. One that can't be removed is logged, and stays in the file for the next attempt.
async fn remove(
    name: &str,
    file: &Path,
    records: &BTreeMap<Fqdn, BTreeSet<String>>,
    provider: &Arc<dyn Provider>,
) -> bool {
    let mut removed = true;
    for (at, values) in records {
        let none = BTreeSet::new();
        if let Err(error) =
            crate::updates::change_texts(provider.as_ref(), at, &none, &none, values).await
        {
            warn!(certificate = %name, "certificate {name}: the challenge of {at} could not be removed: {error}. It is tried again at the next attempt, and at the next start");
            removed = false;
        }
    }
    if removed
        && let Err(error) = std::fs::remove_file(file)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        warn!(certificate = %name, "certificate {name}: {} can't be removed: {error}. Is state_dir a folder ipv6ddns can write?", file.display());
    }
    removed
}

/// Removes challenges a previous attempt left in the zone, because it was stopped or couldn't
/// remove them. Nothing without their file.
async fn remove_left(
    name: &str,
    files: &config::Certificate,
    provider: &Arc<dyn Provider>,
) -> Result<(), String> {
    let file = challenges_file(files);
    let Ok(text) = std::fs::read_to_string(&file) else {
        return Ok(());
    };
    let records: BTreeMap<Fqdn, BTreeSet<String>> =
        serde_json::from_str::<BTreeMap<String, BTreeSet<String>>>(&text)
            .ok()
            .and_then(|records| {
                records
                    .into_iter()
                    .map(|(name, values)| Some((name.parse().ok()?, values)))
                    .collect()
            })
            .ok_or_else(|| {
                format!(
                    "{} is not the challenges as ipv6ddns writes them: remove it, and the TXT records of _acme-challenge of acme.names at the zone",
                    file.display()
                )
            })?;
    let told: Vec<String> = records.keys().map(ToString::to_string).collect();
    if !remove(name, &file, &records, provider).await {
        return Err(format!(
            "the challenges an attempt before left at the zone, of {}, could not be removed",
            told.join(", ")
        ));
    }
    info!(certificate = %name, "certificate {name}: the challenges an attempt before left at the zone are removed: {}", told.join(", "));
    Ok(())
}

/// Obtains a certificate and writes it to its files. If `stop` comes first, the challenges written
/// are removed before returning.
async fn get(
    name: &str,
    settings: &config::Acme,
    files: &config::Certificate,
    provider: &Arc<dyn Provider>,
    stop: &CancellationToken,
) -> Result<(), String> {
    let stopped = || "ipv6ddns stops".to_string();
    let folder = files.certificate.parent().unwrap_or(Path::new("."));
    remove_left(name, files, provider).await?;
    let (zone, names) = names_of(settings, provider).await?;
    let account = tokio::select! {
        () = stop.cancelled() => return Err(stopped()),
        account = account(settings, folder) => account?,
    };
    let identifiers: Vec<Identifier> = names
        .iter()
        .map(|name| Identifier::Dns(name.to_string()))
        .collect();
    let new_order = NewOrder::new(&identifiers);
    let mut order = tokio::select! {
        () = stop.cancelled() => return Err(stopped()),
        order = account.new_order(&new_order) => order.map_err(|error| format!("the authority did not take the order: {error}"))?,
    };

    // What each challenge name must hold: a name and its wildcard share one challenge name, with
    // two values.
    let mut records: BTreeMap<Fqdn, BTreeSet<String>> = BTreeMap::new();
    let asked = async {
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
        Ok::<_, String>(())
    };
    tokio::select! {
        () = stop.cancelled() => return Err(stopped()),
        asked = asked => asked?,
    }
    // Saved before any is written, so every ending removes them: an error after some were written,
    // a stop, or the process ending (at its next start).
    let file = challenges_file(files);
    if !records.is_empty() {
        let kept: BTreeMap<String, &BTreeSet<String>> = records
            .iter()
            .map(|(at, values)| (at.to_string(), values))
            .collect();
        let text = serde_json::to_string(&kept).map_err(|error| error.to_string())?;
        std::fs::create_dir_all(folder).and_then(|()| write_whole(&file, &text)).map_err(|error| format!("the challenges can't be kept in {}: {error}. Is state_dir a folder ipv6ddns can write?", file.display()))?;
    }
    let written = async {
        // Each value is added to what the name has: a key's client may write the same name.
        let none = BTreeSet::new();
        for (at, values) in &records {
            crate::updates::change_texts(provider.as_ref(), at, &none, values, &none)
                .await
                .map_err(|error| {
                    format!(
                        "the challenge of {at} could not be written at the zone {}: {error}",
                        settings.zone
                    )
                })?;
        }
        if !records.is_empty() {
            info!(certificate = %name, "certificate {name}: the challenges are written, and the zone's servers are asked until they answer them");
            settled(&zone, &records).await;
        }
        let mut authorizations = order.authorizations();
        while let Some(authorization) = authorizations.next().await {
            let mut authorization = authorization
                .map_err(|error| format!("the authority did not tell what it asks: {error}"))?;
            if authorization.status != AuthorizationStatus::Pending {
                continue;
            }
            let mut challenge = authorization
                .challenge(ChallengeType::Dns01)
                .ok_or("the authority offers no DNS challenge for a name")?;
            challenge.set_ready().await.map_err(|error| {
                format!("the authority did not take that a challenge is ready: {error}")
            })?;
        }
        let status = order
            .poll_ready(&RetryPolicy::default())
            .await
            .map_err(|error| format!("the authority did not check the challenges: {error}"))?;
        if status != OrderStatus::Ready {
            return Err(format!(
                "the authority did not find the challenges' records: the order is {status:?}. Does the zone {} serve what its provider is told?",
                settings.zone
            ));
        }
        let key = order
            .finalize()
            .await
            .map_err(|error| format!("the authority did not take the request: {error}"))?;
        let chain = order
            .poll_certificate(&RetryPolicy::default())
            .await
            .map_err(|error| format!("the authority did not give the certificate: {error}"))?;
        Ok::<_, String>((key, chain))
    };
    let written = tokio::select! {
        () = stop.cancelled() => Err(stopped()),
        written = written => written,
    };
    // The challenges are removed whether or not they were found, or all written.
    if !records.is_empty() {
        remove(name, &file, &records, provider).await;
    }
    let (key, chain) = written?;
    // The key first: a certificate without its key is shown to no one. Then the directory file: a
    // certificate without it is ordered again at the next start. The directory file can fail on its
    // own only if something other than a file has its name, in a folder just written.
    std::fs::create_dir_all(folder)
        .and_then(|()| write_whole(&files.key, &key))
        .and_then(|()| write_whole(&files.certificate, &chain))
        .and_then(|()| write_whole(&directory_file(files), &settings.directory))
        .map_err(|error| format!("the certificate can't be written to {}: {error}. Is state_dir a folder ipv6ddns can write?", files.certificate.display()))
}

/// When a certificate is renewed: once two thirds of its lifetime have passed.
fn due(not_before: i64, not_after: i64) -> u64 {
    let life = (not_after - not_before).max(0);
    u64::try_from(not_before + life * 2 / 3).unwrap_or(0)
}

/// When a certificate is due, given `at`, once the last attempt obtained one at `got_at`: no sooner
/// than an hour later. A fresh certificate is due at once only when the clock is ahead of the
/// authority's by more than two thirds of its lifetime, and renewing then would get another as soon
/// as one arrives, until the authority's rate limits refuse.
fn not_again_before(at: u64, got_at: Option<u64>) -> u64 {
    got_at.map_or(at, |got| at.max(got + AGAIN.as_secs()))
}

/// Keeps a certificate: obtains it when there is none, and again when due, until `stop`.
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
    // Whatever a previous run left in the zone, whether or not a renewal is due.
    if let Err(error) = remove_left(&name, &files, &provider).await {
        warn!(certificate = %name, "certificate {name}: {error}. It is tried again at the next attempt");
    }
    // Whether the existing one was compared with acme.names and acme.directory. Done once, since
    // they change only with the configuration, which a restart reads.
    let mut compared = false;
    // When the last attempt obtained one: see `not_again_before`.
    let mut got_at: Option<u64> = None;
    loop {
        let now = seconds_now();
        let next_attempt = certificate
            .getting
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .next_attempt;
        let at = match (certificate.shown(), next_attempt) {
            // A failed attempt is retried when scheduled, whatever the certificate.
            (_, Some(next)) => next,
            // One from another directory, such as staging, is not the one configured.
            (Some(_), None) if !compared && !got_from(&files, &settings.directory) => {
                compared = true;
                info!(certificate = %name, "certificate {name}: the one there was not got from {}, as acme.directory says, or from a directory not known: it is asked for again now", settings.directory);
                now
            }
            (Some(shown), None) if !compared => match names_of(&settings, &provider).await {
                Ok((_, names)) => {
                    compared = true;
                    match not_for(&shown.names, &names) {
                        Some(missing) => {
                            info!(certificate = %name, "certificate {name}: the one there is not for {missing}, of acme.names: it is asked for again now");
                            now
                        }
                        None => due(shown.not_before, shown.not_after),
                    }
                }
                Err(error) => {
                    warn!(certificate = %name, "certificate {name}: whether the one there is for every name of acme.names can't be told: {error}. It is looked at again in a minute");
                    tokio::select! {
                        () = stop.cancelled() => return,
                        () = tokio::time::sleep(AGAIN_NAMES) => {}
                    }
                    continue;
                }
            },
            (Some(shown), None) => due(shown.not_before, shown.not_after),
            (None, None) => now,
        };
        let at = not_again_before(at, got_at);
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(Duration::from_secs(at.saturating_sub(now))) => {}
        }
        info!(certificate = %name, "certificate {name}: it is asked for at {}", settings.directory);
        // A stop ends the attempt, once its challenges are removed.
        let got = get(&name, &settings, &files, &provider, &stop).await;
        if stop.is_cancelled() {
            return;
        }
        let mut getting = certificate
            .getting
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match got {
            Ok(()) => {
                getting.error = None;
                getting.next_attempt = None;
                got_at = Some(seconds_now());
                drop(getting);
                // Read now, not at the next check of its files.
                certificate.renew();
                match certificate.shown() {
                    Some(shown) => {
                        info!(certificate = %name, "certificate {name}: it is got, for {}, until {}", shown.names.join(", "), crate::report::date(shown.not_after))
                    }
                    // Doesn't happen in practice: the authority's chain and rcgen's key read back.
                    // The previous certificate is due when it was, and no sooner than an hour from
                    // now.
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
    use crate::certs::testing::{folder, write};
    use crate::updates::testing::Kept;

    #[test]
    fn a_certificate_is_for_the_names_it_has_and_a_wildcard_for_its_own() {
        let names: Vec<Fqdn> = ["dns.example.com", "*.dns.example.com"]
            .iter()
            .map(|name| name.parse().unwrap())
            .collect();
        let has = |of: &[&str]| of.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(
            not_for(&has(&["dns.example.com", "*.dns.example.com"]), &names),
            None
        );
        assert_eq!(
            not_for(
                &has(&["DNS.example.com", "*.dns.example.com", "x.example.com"]),
                &names
            ),
            None,
            "one with a name more is for them"
        );
        assert_eq!(
            not_for(&has(&["dns.example.com"]), &names).map(ToString::to_string),
            Some("*.dns.example.com".to_string())
        );
        assert_eq!(
            not_for(&has(&["*.example.com"]), &names).map(ToString::to_string),
            Some("*.dns.example.com".to_string()),
            "a wildcard above is not for one below"
        );
        let plain: Vec<Fqdn> = vec!["dns.example.com".parse().unwrap()];
        assert_eq!(
            not_for(&has(&["*.example.com"]), &plain),
            None,
            "a wildcard is for a name one label under it"
        );
        let wildcard: Vec<Fqdn> = vec!["*.example.com".parse().unwrap()];
        assert_eq!(
            not_for(&has(&["a.example.com"]), &wildcard).map(ToString::to_string),
            Some("*.example.com".to_string()),
            "a name under a wildcard is not the wildcard"
        );
    }

    /// A certificate for those names, obtained by another ACME client from an authority that isn't
    /// there, so an attempt fails at once. The file beside it says it came from that directory.
    fn of_acme(of: &str, has: &[&str], names: &[&str]) -> (Arc<Cert>, config::Certificate) {
        let mut files = write(&folder(of), "fullchain", has);
        let directory = "http://127.0.0.1:1/directory";
        files.acme = Some(
            serde_json::from_value(serde_json::json!({
                "names": names,
                "zone": "public",
                "directory": directory,
            }))
            .unwrap(),
        );
        std::fs::write(directory_file(&files), directory).unwrap();
        (Cert::new(of, &files).unwrap(), files)
    }

    #[tokio::test]
    async fn a_certificate_of_another_directory_is_asked_for_at_the_start() {
        let provider: Arc<dyn Provider> = Arc::new(Kept::default());
        let stop = CancellationToken::new();
        let (staging, files) = of_acme("acme-staging", &["dns.example.com"], &["dns"]);
        std::fs::write(
            directory_file(&files),
            "https://acme-staging-v02.api.letsencrypt.org/directory",
        )
        .unwrap();
        tokio::spawn(run(
            Arc::clone(&staging),
            files,
            Arc::clone(&provider),
            stop.clone(),
        ));
        let (unknown, files) = of_acme("acme-unknown", &["dns.example.com"], &["dns"]);
        std::fs::remove_file(directory_file(&files)).unwrap();
        tokio::spawn(run(
            Arc::clone(&unknown),
            files,
            Arc::clone(&provider),
            stop.clone(),
        ));
        assert!(attempted(&staging).await, "one of another directory");
        assert!(attempted(&unknown).await, "one of a directory not known");
        stop.cancel();
    }

    #[test]
    fn the_accounts_key_is_kept_alone_and_read_of_the_older_file_too() {
        let folder = folder("acme-account");
        let file = folder.join(ACCOUNT);
        let _ = std::fs::remove_file(&file);
        // Created the first time, in PEM, as the Go version of ipv6ddns wrote it, in a new folder.
        let made = account_key(&folder.join("not-yet")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(folder.join("not-yet").join(ACCOUNT))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        std::fs::copy(folder.join("not-yet").join(ACCOUNT), &file).unwrap();
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{text}");
        assert_eq!(account_key(&folder).unwrap(), made, "and read again");

        // The account as an older version kept it, with its directory: its key is used, and kept on
        // its own.
        use base64::Engine;
        let der = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(made.secret_pkcs8_der());
        let older = serde_json::json!({
            "id": "https://staging.example/acct/1",
            "key_pkcs8": der,
            "directory": "https://staging.example/directory",
        });
        std::fs::write(&file, older.to_string()).unwrap();
        assert_eq!(account_key(&folder).unwrap(), made);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("staging"), "{text}");
        assert!(text.starts_with("-----BEGIN PRIVATE KEY-----\n"), "{text}");

        std::fs::write(&file, "not a key").unwrap();
        let error = account_key(&folder).unwrap_err();
        assert!(
            error.contains("is not the account's key as ipv6ddns writes it"),
            "{error}"
        );
    }

    async fn attempted(certificate: &Cert) -> bool {
        tokio::time::timeout(Duration::from_secs(5), async {
            while certificate.getting.lock().unwrap().error.is_none() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn a_certificate_not_for_a_name_of_acme_names_is_asked_for_at_the_start() {
        let provider: Arc<dyn Provider> = Arc::new(Kept::default());
        let stop = CancellationToken::new();

        let (fine, files) = of_acme("acme-fine", &["dns.example.com"], &["dns"]);
        tokio::spawn(run(
            Arc::clone(&fine),
            files,
            Arc::clone(&provider),
            stop.clone(),
        ));
        let (added, files) = of_acme("acme-added", &["dns.example.com"], &["dns", "nas"]);
        tokio::spawn(run(
            Arc::clone(&added),
            files,
            Arc::clone(&provider),
            stop.clone(),
        ));

        assert!(attempted(&added).await, "a name added is asked for at once");
        assert!(
            fine.getting.lock().unwrap().error.is_none(),
            "one for its names waits until it is due"
        );
        assert!(added.shown().is_some(), "the one there is shown meanwhile");
        stop.cancel();
    }

    #[tokio::test]
    async fn the_challenges_a_run_before_left_are_removed_at_the_start() {
        let kept = Arc::new(Kept::default());
        let provider: Arc<dyn Provider> = Arc::clone(&kept) as Arc<dyn Provider>;
        let (certificate, files) = of_acme("acme-left", &["dns.example.com"], &["dns"]);
        let file = challenges_file(&files);
        let left = "_acme-challenge.dns.example.com";
        let write_left = || {
            std::fs::write(&file, serde_json::json!({ left: ["token"] }).to_string()).unwrap();
            kept.texts.lock().unwrap().insert(
                left.to_string(),
                BTreeSet::from(["token".to_string(), "a key's".to_string()]),
            );
        };

        // A failing provider keeps the file for the next attempt.
        write_left();
        *kept.fails.lock().unwrap() = true;
        assert!(
            remove_left("left", &files, &provider)
                .await
                .unwrap_err()
                .contains("could not be removed")
        );
        assert!(file.exists());
        *kept.fails.lock().unwrap() = false;

        let stop = CancellationToken::new();
        let task = tokio::spawn(run(certificate, files, provider, stop.clone()));
        tokio::time::timeout(Duration::from_secs(5), async {
            while kept.of(left) != ["a key's"] || file.exists() {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the challenge is still there");
        stop.cancel();
        task.await.unwrap();
    }

    #[tokio::test]
    async fn an_attempt_that_fails_is_kept_with_its_error_and_made_again_an_hour_later() {
        let provider: Arc<dyn Provider> = Arc::new(Kept::default());
        let stop = CancellationToken::new();
        let (certificate, files) = of_acme("acme-again", &["dns.example.com"], &["dns", "nas"]);
        let task = tokio::spawn(run(Arc::clone(&certificate), files, provider, stop.clone()));
        assert!(attempted(&certificate).await);
        let next = certificate.getting.lock().unwrap().next_attempt.unwrap();
        let hour = seconds_now() + AGAIN.as_secs();
        assert!((hour - 5..=hour).contains(&next), "{next}, not in an hour");
        stop.cancel();
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .expect("the manager ends at the stop")
            .unwrap();
    }

    /// A provider that can't report its zone's name, counting each request.
    #[derive(Default)]
    struct Nameless(std::sync::atomic::AtomicUsize);

    #[async_trait::async_trait]
    impl Provider for Nameless {
        async fn zone(&self) -> Result<Fqdn, providers::Error> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(providers::Error::new("no answer"))
        }

        async fn set(&self, _: &Fqdn, _: &providers::Values) -> Result<(), providers::Error> {
            Ok(())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_names_are_looked_at_again_a_minute_after_the_zone_did_not_tell_its_name() {
        let nameless = Arc::new(Nameless::default());
        let stop = CancellationToken::new();
        let (certificate, files) = of_acme("acme-nameless", &["dns.example.com"], &["dns"]);
        let task = tokio::spawn(run(
            Arc::clone(&certificate),
            files,
            Arc::clone(&nameless) as Arc<dyn Provider>,
            stop.clone(),
        ));
        let asked = || nameless.0.load(std::sync::atomic::Ordering::SeqCst);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(asked(), 1);
        tokio::time::sleep(AGAIN_NAMES - Duration::from_secs(2)).await;
        assert_eq!(asked(), 1, "not before a minute");
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert_eq!(asked(), 2, "again a minute later");
        assert!(
            certificate.getting.lock().unwrap().error.is_none(),
            "no attempt"
        );
        stop.cancel();
        task.await.unwrap();
    }

    #[test]
    fn a_certificate_just_got_is_not_asked_for_again_within_the_hour_whatever_the_clock() {
        let now: u64 = 10_000_000;
        // Obtained now, valid ninety days, with a clock seventy days ahead: due fifty days ago.
        let day: u64 = 86400;
        let at = due((now - 70 * day) as i64, (now + 20 * day) as i64);
        assert!(at < now);
        assert_eq!(not_again_before(at, Some(now)), now + AGAIN.as_secs());
        assert_eq!(
            not_again_before(at, None),
            at,
            "the first is asked for when due"
        );
        assert_eq!(
            not_again_before(now + 60 * day, Some(now)),
            now + 60 * day,
            "one due later is asked for when due"
        );
    }

    #[test]
    fn a_certificate_is_asked_for_again_once_two_thirds_of_its_life_have_passed() {
        // A ninety-day certificate, thirty days before it expires.
        let day = 86400;
        assert_eq!(due(1_000_000, 1_000_000 + 90 * day), 1_000_000 + 60 * 86400);
        assert_eq!(
            due(0, 6 * day),
            4 * 86400,
            "one of six days, as the short-lived ones are"
        );
        assert_eq!(due(5, 5), 5);
    }

    #[tokio::test]
    async fn a_certificate_whose_files_are_no_pair_is_asked_for_at_the_start() {
        let provider: Arc<dyn Provider> = Arc::new(Kept::default());
        let stop = CancellationToken::new();
        let other = write(&folder("acme-other-key"), "other", &["x.example.com"]);
        for of in ["acme-no-key", "acme-key-of-another", "acme-no-certificate"] {
            let (_, files) = of_acme(of, &["dns.example.com"], &["dns"]);
            match of {
                "acme-no-key" => std::fs::remove_file(&files.key).unwrap(),
                "acme-key-of-another" => {
                    std::fs::copy(&other.key, &files.key).unwrap();
                }
                _ => std::fs::remove_file(&files.certificate).unwrap(),
            }
            let certificate = Cert::new(of, &files).unwrap();
            assert!(certificate.shown().is_none(), "{of}");
            tokio::spawn(run(
                Arc::clone(&certificate),
                files,
                Arc::clone(&provider),
                stop.clone(),
            ));
            assert!(attempted(&certificate).await, "{of}");
        }
        stop.cancel();
    }

    #[test]
    fn a_file_is_written_whole_or_not_at_all() {
        let folder = folder("acme-whole");
        let file = folder.join("file");
        write_whole(&file, "one").unwrap();
        write_whole(&file, "two").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "two");

        // Over a folder: it fails, and the folder keeps its contents.
        let over = folder.join("over");
        std::fs::create_dir_all(&over).unwrap();
        std::fs::write(over.join("inside"), "kept").unwrap();
        assert!(write_whole(&over, "text").is_err());
        assert_eq!(
            std::fs::read_to_string(over.join("inside")).unwrap(),
            "kept"
        );
        let left: Vec<_> = std::fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name.to_string_lossy().ends_with(".new"))
            .collect();
        assert_eq!(left, Vec::<std::ffi::OsString>::new(), "nothing beside");
        let _ = std::fs::remove_dir_all(&folder);
    }
}
