//! Any DNS server that accepts RFC 2136 dynamic updates, signed with a TSIG key or not: BIND, Knot,
//! PowerDNS, Windows DNS, and others.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
#[cfg(test)]
use hickory_proto::rr::TSigResponseContext;
use hickory_proto::rr::rdata::tsig::{TsigAlgorithm, TsigError};
use hickory_proto::rr::rdata::{A, AAAA, TXT};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, TSigner};
use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{Instant, sleep, timeout};
use values::{Fqdn, Secret, Span};

use crate::records::{check, kinds};
use crate::{Error, Provider, Values};

const DEFAULT_TTL: u64 = 300;
/// The TTL of a challenge's TXT records, which are read once and removed.
const TEXT_TTL: u64 = 60;
/// How long one query or one update may take.
const TIMEOUT: Duration = Duration::from_secs(10);
/// How far apart this machine's and the server's clocks may be, in seconds.
const FUDGE: u16 = 300;
/// How long the server has to start serving what it accepted.
const SERVED: Duration = Duration::from_secs(5);

/// Any DNS server that takes dynamic updates (RFC 2136), signed with a TSIG key or not: BIND, Knot,
/// PowerDNS, Windows DNS and others.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The zone's primary server: a name or address, with an optional port, such as `192.168.1.2`
    /// or `ns1.example.com:5353`.
    pub server: String,
    /// The zone the names are in, such as `example.com`.
    pub zone: Fqdn,
    /// The TTL of the records. Default: five minutes.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// The name of the TSIG key that signs the updates. Without a key, the server must accept
    /// updates from this machine's address.
    #[serde(default)]
    pub tsig_key: Option<String>,
    /// The key itself, in base64, as in the server's configuration.
    #[serde(default)]
    pub tsig_secret: Option<Secret>,
    /// `hmac-sha256`, `hmac-sha384` or `hmac-sha512`. Default: `hmac-sha256`.
    #[serde(default)]
    pub tsig_algorithm: Option<String>,
}

pub struct Rfc2136 {
    settings: Settings,
    server: String,
    ttl: u64,
    signer: Option<TSigner>,
}

/// The server with its port, using DNS's when none is given.
fn with_port(server: &str) -> String {
    let server = server.trim();
    let has_port = match server.rsplit_once(':') {
        Some((host, port)) => {
            port.parse::<u16>().is_ok() && (!host.contains(':') || host.ends_with(']'))
        }
        None => false,
    };
    if has_port {
        server.to_string()
    } else if server.contains(':') && !server.starts_with('[') {
        format!("[{server}]:53")
    } else {
        format!("{server}:53")
    }
}

impl Rfc2136 {
    pub fn new(settings: Settings) -> Result<Self, String> {
        let signer = match (&settings.tsig_key, &settings.tsig_secret) {
            (None, None) => None,
            (Some(_), None) => {
                return Err(
                    "tsig_secret: it is missing, and tsig_key is set: write both, or neither"
                        .into(),
                );
            }
            (None, Some(_)) => {
                return Err(
                    "tsig_key: it is missing, and tsig_secret is set: write both, or neither"
                        .into(),
                );
            }
            (Some(key), Some(secret)) => {
                let algorithm = match settings.tsig_algorithm.as_deref().unwrap_or("hmac-sha256") {
                    "hmac-sha256" => TsigAlgorithm::HmacSha256,
                    "hmac-sha384" => TsigAlgorithm::HmacSha384,
                    "hmac-sha512" => TsigAlgorithm::HmacSha512,
                    other => {
                        return Err(format!(
                            "tsig_algorithm: {other:?} isn't one of hmac-sha256, hmac-sha384, hmac-sha512"
                        ));
                    }
                };
                let bytes = base64::engine::general_purpose::STANDARD
                    .decode(secret.expose().trim())
                    .map_err(|_| "tsig_secret: it isn't base64: write the key as it appears in the server's configuration".to_string())?;
                // A server signs its answers with the key name in lower case, whatever case it was
                // created with.
                let name = Name::from_ascii(key.trim().to_ascii_lowercase())
                    .map_err(|_| format!("tsig_key: {key:?} is not a valid key name"))?;
                Some(
                    TSigner::new(bytes, algorithm, name, FUDGE)
                        .map_err(|error| format!("tsig_algorithm: {error}"))?,
                )
            }
        };
        if settings.tsig_algorithm.is_some() && signer.is_none() {
            return Err("tsig_algorithm: it is set without a key: write tsig_key and tsig_secret, or leave it out".into());
        }
        Ok(Self {
            server: with_port(&settings.server),
            ttl: settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs()),
            settings,
            signer,
        })
    }

    /// Sends a message over TCP and returns the raw answer.
    async fn exchange(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let server = &self.server;
        let asked = async {
            let mut stream = TcpStream::connect(server.as_str()).await?;
            let length = u16::try_from(message.len()).map_err(std::io::Error::other)?;
            stream.write_all(&length.to_be_bytes()).await?;
            stream.write_all(message).await?;
            let mut answer = vec![0u8; usize::from(stream.read_u16().await?)];
            stream.read_exact(&mut answer).await?;
            Ok::<_, std::io::Error>(answer)
        };
        match timeout(TIMEOUT, asked).await {
            Ok(Ok(answer)) => Ok(answer),
            Ok(Err(error)) => Err(Error::new(format!(
                "{server} can't be reached over TCP: {error}"
            ))),
            Err(_) => Err(Error::new(format!(
                "{server} didn't answer within {} seconds",
                TIMEOUT.as_secs()
            ))),
        }
    }

    /// The server's records of one type for a name, each with its TTL. Asked of the server itself,
    /// which must not forward the query.
    async fn records(&self, name: &Name, kind: RecordType) -> Result<Vec<(String, u64)>, Error> {
        let mut query = Message::new(new_id(), MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = false;
        query.add_query(Query::query(name.clone(), kind));
        let bytes = query
            .to_vec()
            .map_err(|error| Error::new(format!("the query can't be encoded: {error}")))?;
        let answer = Message::from_vec(&self.exchange(&bytes).await?).map_err(|error| {
            Error::new(format!(
                "{}'s answer is not a DNS message: {error}",
                self.server
            ))
        })?;
        match answer.metadata.response_code {
            ResponseCode::NoError | ResponseCode::NXDomain => {}
            code => {
                return Err(Error::new(format!(
                    "{} answered the query with {code}",
                    self.server
                )));
            }
        }
        Ok(answer
            .answers
            .iter()
            .filter(|record| record.name == *name)
            .filter_map(|record| {
                let value = match &record.data {
                    RData::A(a) => a.0.to_string(),
                    RData::AAAA(aaaa) => aaaa.0.to_string(),
                    // The strings of one record form one text.
                    RData::TXT(txt) => txt
                        .txt_data
                        .iter()
                        .map(|part| String::from_utf8_lossy(part))
                        .collect(),
                    _ => return None,
                };
                Some((value, u64::from(record.ttl)))
            })
            .collect())
    }

    /// Whether the server has exactly the wanted values, with the TTL, for the name and type. With
    /// `beside_wildcard`, when none are wanted, records also answered for a sibling name are taken
    /// as a wildcard's above it, not the name's own.
    async fn has(
        &self,
        name: &Name,
        kind: RecordType,
        wanted: &BTreeSet<String>,
        ttl: u64,
        beside_wildcard: bool,
    ) -> Result<bool, Error> {
        let records = self.records(name, kind).await?;
        let values: BTreeSet<String> = records.iter().map(|(value, _)| value.clone()).collect();
        if values != *wanted || records.len() != wanted.len() {
            // Records that aren't there but are answered: those of a wildcard above the name, which
            // any sibling name gets too.
            if wanted.is_empty() && beside_wildcard {
                return self.of_a_wildcard(name, kind, records).await;
            }
            return Ok(false);
        }
        Ok(records.iter().all(|(_, has)| *has == ttl))
    }
}

impl Rfc2136 {
    /// Whether the records answered for a name come from a wildcard above it, which any sibling
    /// name is answered with too. The zone apex is under no wildcard of its own, and its sibling
    /// would be outside the zone, which a server answering only for its zones refuses. The two
    /// answers are compared in any order, since a server may shuffle a set.
    async fn of_a_wildcard(
        &self,
        name: &Name,
        kind: RecordType,
        mut records: Vec<(String, u64)>,
    ) -> Result<bool, Error> {
        let zone = Name::from_ascii(self.settings.zone.with_dot()).map_err(|error| {
            Error::new(format!(
                "{} is not a valid name: {error}",
                self.settings.zone
            ))
        })?;
        if name.is_wildcard() || name.num_labels() <= zone.num_labels() {
            return Ok(false);
        }
        let beside = Name::from_ascii(format!("ipv6ddns-{:016x}", random()))
            .and_then(|label| label.append_domain(&name.base_name()))
            .map_err(|error| Error::new(format!("no name beside {name}: {error}")))?;
        let mut other = self.records(&beside, kind).await?;
        other.sort();
        records.sort();
        Ok(other == records)
    }
}

fn random() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    std::collections::hash_map::RandomState::new()
        .build_hasher()
        .finish()
}

fn new_id() -> u16 {
    (random() >> 16) as u16
}

fn record_type(kind: &str) -> RecordType {
    match kind {
        "A" => RecordType::A,
        "AAAA" => RecordType::AAAA,
        _ => RecordType::TXT,
    }
}

#[async_trait]
impl Provider for Rfc2136 {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.settings.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let zone = &self.settings.zone;
        if !name.is_within(zone) {
            return Err(Error::new(format!("{name} is not in the zone {zone}")));
        }
        let ttl = match values {
            Values::Addresses(_) => self.ttl,
            Values::Text(_) => TEXT_TTL,
        };
        let no_name = |error| Error::new(format!("{name} can't be written as a DNS name: {error}"));
        let owner = Name::from_ascii(name.with_dot()).map_err(no_name)?;
        let kinds = kinds(values);
        // A query can't tell a name's own records from a wildcard's above it, and the name may have
        // its own records identical to the wildcard's. So whatever is answered for a type that
        // should have none is always deleted: deleting what the name doesn't have changes nothing.
        // Only the read-back treats the wildcard's records as none.
        let mut same = true;
        for (kind, wanted) in &kinds {
            same &= self
                .has(&owner, record_type(kind), wanted, ttl, false)
                .await
                .map_err(|e| e.while_doing(format_args!("reading the {kind} records of {name}")))?;
        }
        if same {
            return Ok(());
        }
        // One update: each type's records out and the wanted ones in, all or nothing.
        let mut update = Message::new(new_id(), MessageType::Query, OpCode::Update);
        update.add_query(Query::query(
            Name::from_ascii(zone.with_dot()).map_err(no_name)?,
            RecordType::SOA,
        ));
        for (kind, wanted) in &kinds {
            let mut all = Record::update0(owner.clone(), 0, record_type(kind));
            all.dns_class = DNSClass::ANY;
            update.authorities.push(all);
            for value in wanted {
                let data = match *kind {
                    "A" => value.parse().map(|ip| RData::A(A(ip))).ok(),
                    "AAAA" => value.parse().map(|ip| RData::AAAA(AAAA(ip))).ok(),
                    _ => TXT::try_new([value.clone().into_bytes()].into_iter())
                        .map(RData::TXT)
                        .ok(),
                };
                let data = data
                    .ok_or_else(|| Error::new(format!("{value} is not a valid {kind} record")))?;
                // A TTL from the settings is ten years at most, under 2^31 seconds, so it fits and
                // is within what RFC 2181 lets a server keep.
                update
                    .authorities
                    .push(Record::from_rdata(owner.clone(), ttl as u32, data));
            }
        }
        let writing = |e: Error| e.while_doing(format_args!("writing the records of {name}"));
        let mut verifier = match &self.signer {
            Some(signer) => {
                let now = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs());
                update
                    .finalize(signer, now)
                    .map_err(|error| Error::new(format!("the update can't be signed: {error}")))?
            }
            None => None,
        };
        let bytes = update
            .to_vec()
            .map_err(|error| Error::new(format!("the update can't be encoded: {error}")))?;
        let answer = self.exchange(&bytes).await.map_err(writing)?;
        let parsed = Message::from_vec(&answer).map_err(|error| {
            writing(Error::new(format!(
                "{}'s answer is not a DNS message: {error}",
                self.server
            )))
        })?;
        let signed = self.signer.is_some();
        // A refusal over the time is reported in the answer's TSIG record, which can't be signed
        // with a time the server refuses; it only names the cause, and changes nothing.
        let late = parsed
            .signature()
            .is_some_and(|tsig| tsig.data.error == Some(TsigError::BadTime));
        let refused = match parsed.metadata.response_code {
            ResponseCode::NoError => None,
            ResponseCode::NotAuth if signed && late => Some(format!("the server refused the update because of its time: this machine's clock and the server's are more than {} minutes apart. Set the clock right, as with NTP", FUDGE / 60)),
            ResponseCode::Refused if signed => Some("the server refused the update: its policy doesn't let the key change this name".to_string()),
            ResponseCode::Refused => Some("the server refused the update: it accepts none from this machine's address. Allow it, or write tsig_key and tsig_secret".to_string()),
            ResponseCode::NotAuth if signed => Some("the server doesn't accept the key, or isn't the zone's primary: check tsig_key, tsig_secret and tsig_algorithm, and that server is the primary".to_string()),
            ResponseCode::NotAuth => Some("the server is not the zone's primary: write the primary as server".to_string()),
            ResponseCode::NotZone => Some(format!("the server says {name} is not in the zone {zone}")),
            code => Some(format!("the server answered the update with {code}")),
        };
        if let Some(refused) = refused {
            return Err(writing(Error::new(refused)));
        }
        if let Some(verifier) = &mut verifier {
            verifier.verify(&answer).map_err(|_| {
                writing(Error::new("the server's answer is not signed with the key: check tsig_key, tsig_secret and tsig_algorithm"))
            })?;
        }
        // The server accepted it: it is queried until it serves it, for each record type of the
        // name, as any client would. A zone transfer would show the same, but a server may refuse
        // it.
        let end = Instant::now() + SERVED;
        loop {
            let mut served = true;
            for (kind, wanted) in &kinds {
                served &= self
                    .has(&owner, record_type(kind), wanted, ttl, true)
                    .await
                    .map_err(writing)?;
            }
            if served {
                return Ok(());
            }
            if Instant::now() >= end {
                let late = |what: String| {
                    format!(
                        "{what}, {} seconds after {} accepted it: is it the zone's primary?",
                        SERVED.as_secs(),
                        self.server
                    )
                };
                for (kind, wanted) in &kinds {
                    let has = self
                        .records(&owner, record_type(kind))
                        .await
                        .map_err(writing)?;
                    check(
                        name,
                        kind,
                        has.iter().map(|(value, _)| value.as_str()),
                        wanted,
                    )
                    .map_err(|error| Error::new(late(error.to_string())))?;
                }
                return Err(writing(Error::new(format!(
                    "{} accepted the update but doesn't serve it after {} seconds: is it the zone's primary?",
                    self.server,
                    SERVED.as_secs()
                ))));
            }
            sleep(Duration::from_millis(100)).await;
        }
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        let reading = |e: Error| e.while_doing(format_args!("reading the TXT records of {name}"));
        let owner = Name::from_ascii(name.with_dot()).map_err(|error| {
            Error::new(format!("{name} can't be written as a DNS name: {error}"))
        })?;
        let records = self
            .records(&owner, RecordType::TXT)
            .await
            .map_err(reading)?;
        // Records of a wildcard above the name, which a sibling name is answered with too, aren't
        // the name's own.
        if !records.is_empty()
            && self
                .of_a_wildcard(&owner, RecordType::TXT, records.clone())
                .await
                .map_err(reading)?
        {
            return Ok(Some(BTreeSet::new()));
        }
        Ok(Some(records.into_iter().map(|(value, _)| value).collect()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::json;
    use tokio::net::TcpListener;

    use super::*;

    type Zone = Arc<Mutex<Vec<Record>>>;

    /// A primary for `example.com` that accepts updates signed with the key, or any update when it
    /// has no key, and answers from what it accepted. An update to `ignored.example.com` is
    /// reported as accepted, and nothing is applied.
    async fn primary(zone: &Zone, signer: Option<TSigner>) -> String {
        primary_counting(zone, signer, &Arc::default()).await
    }

    /// The primary, counting each update it receives in `updates`. It refuses updates to
    /// `refused.example.com`, by policy.
    async fn primary_counting(
        zone: &Zone,
        signer: Option<TSigner>,
        updates: &Arc<Mutex<usize>>,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = listener.local_addr().unwrap().to_string();
        let zone = Arc::clone(zone);
        let updates = Arc::clone(updates);
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let (zone, signer) = (Arc::clone(&zone), signer.clone());
                let updates = Arc::clone(&updates);
                tokio::spawn(async move {
                    let Ok(length) = stream.read_u16().await else {
                        return;
                    };
                    let mut bytes = vec![0u8; usize::from(length)];
                    if stream.read_exact(&mut bytes).await.is_err() {
                        return;
                    }
                    let asked = Message::from_vec(&bytes).unwrap();
                    let mut answer = Message::new(
                        asked.metadata.id,
                        MessageType::Response,
                        asked.metadata.op_code,
                    );
                    answer.queries.clone_from(&asked.queries);
                    if asked.metadata.op_code == OpCode::Update {
                        let allowed = match &signer {
                            Some(signer) => signer.verify_message_byte(&bytes, None, true).is_ok(),
                            None => true,
                        };
                        *updates.lock().unwrap() += 1;
                        let late = asked
                            .authorities
                            .iter()
                            .any(|record| record.name.to_ascii() == "late.example.com.");
                        if late && let Some(signed) = &asked.signature {
                            // Its clock and the request's differ, answered as RFC 8945 says.
                            let mut tsig = signed.as_ref().clone();
                            tsig.data.mac.clear();
                            tsig.data.error = Some(TsigError::BadTime);
                            answer.metadata.response_code = ResponseCode::NotAuth;
                            answer.set_signature(Box::new(tsig));
                        } else if !allowed {
                            answer.metadata.response_code = ResponseCode::NotAuth;
                        } else if asked
                            .authorities
                            .iter()
                            .any(|record| record.name.to_ascii() == "refused.example.com.")
                        {
                            answer.metadata.response_code = ResponseCode::Refused;
                        } else if asked
                            .authorities
                            .iter()
                            .any(|record| !record.name.to_ascii().ends_with("example.com."))
                        {
                            answer.metadata.response_code = ResponseCode::NotZone;
                        } else if asked
                            .authorities
                            .iter()
                            .all(|record| record.name.to_ascii() != "ignored.example.com.")
                        {
                            let mut zone = zone.lock().unwrap();
                            for record in &asked.authorities {
                                if record.dns_class == DNSClass::ANY {
                                    zone.retain(|has| {
                                        !(has.name == record.name
                                            && has.record_type() == record.record_type())
                                    });
                                } else {
                                    zone.push(record.clone());
                                }
                            }
                        }
                        if let Some(signer) = signer.filter(|_| allowed && !late) {
                            // Signed as an answer is: covering the request's signature too.
                            let request = asked.signature.as_ref().unwrap().data.mac.clone();
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap()
                                .as_secs();
                            let context = TSigResponseContext::new(
                                asked.metadata.id,
                                now,
                                signer,
                                request,
                                None,
                            );
                            let unsigned = answer.to_vec().unwrap();
                            answer.set_signature(context.sign(&unsigned).unwrap());
                        }
                    } else {
                        let query = &asked.queries[0];
                        if !query.name.to_ascii().ends_with("example.com.") {
                            // Authoritative only, like most primaries: nothing outside its zone.
                            answer.metadata.response_code = ResponseCode::Refused;
                        }
                        let zone = zone.lock().unwrap();
                        let mut records: Vec<Record> = zone
                            .iter()
                            .filter(|r| r.name == query.name && r.record_type() == query.query_type)
                            .cloned()
                            .collect();
                        // A wildcard answers for every name under it that has no records.
                        if records.is_empty() {
                            let star = Name::from_ascii("*")
                                .unwrap()
                                .append_domain(&query.name.base_name())
                                .unwrap();
                            records = zone
                                .iter()
                                .filter(|r| r.name == star && r.record_type() == query.query_type)
                                .cloned()
                                .collect();
                            for record in &mut records {
                                record.name = query.name.clone();
                            }
                        }
                        // A set in a different order on every other query, as BIND does.
                        if QUESTIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed) % 2 == 1 {
                            records.reverse();
                        }
                        answer.answers = records;
                    }
                    let bytes = answer.to_vec().unwrap();
                    let _ = stream.write_all(&(bytes.len() as u16).to_be_bytes()).await;
                    let _ = stream.write_all(&bytes).await;
                });
            }
        });
        at
    }

    static QUESTIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    const SECRET: &str = "c2VjcmV0LWtleS1vZi0zMi1ieXRlcy1sb25nISEhISE=";

    fn signer() -> TSigner {
        let key = base64::engine::general_purpose::STANDARD
            .decode(SECRET)
            .unwrap();
        TSigner::new(
            key,
            TsigAlgorithm::HmacSha256,
            Name::from_ascii("live-key.").unwrap(),
            300,
        )
        .unwrap()
    }

    fn provider(server: &str, key: Option<(&str, &str)>) -> Rfc2136 {
        let settings: Settings = serde_json::from_value(json!({
            "server": server, "zone": "example.com", "ttl": "5m",
            "tsig_key": key.map(|k| k.0), "tsig_secret": key.map(|k| k.1),
        }))
        .unwrap();
        Rfc2136::new(settings).unwrap()
    }

    #[test]
    fn a_ttl_is_never_more_than_a_record_can_have() {
        let settings = |ttl: &str| {
            serde_json::from_value::<Settings>(
                json!({"server": "127.0.0.1", "zone": "example.com", "ttl": ttl}),
            )
        };
        assert!(settings("30000d").is_err());
        let longest = Rfc2136::new(settings("3650d").unwrap()).unwrap();
        assert!(longest.ttl <= i32::MAX as u64);
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(zone: &Zone) -> Vec<String> {
        let mut all: Vec<String> = zone
            .lock()
            .unwrap()
            .iter()
            .map(|r| format!("{} {} {} {}", r.name, r.record_type(), r.ttl, r.data))
            .collect();
        all.sort();
        all
    }

    #[tokio::test]
    async fn it_replaces_the_records_of_a_name_in_one_signed_update() {
        let zone: Zone = Arc::default();
        let server = primary(&zone, Some(signer())).await;
        // The key's name in a different case is the same key.
        let dns = provider(&server, Some(("Live-Key", SECRET)));
        let name: Fqdn = "nas.example.com".parse().unwrap();
        dns.set(&name, &addresses(&["2001:db8::1", "192.0.2.1"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&zone),
            [
                "nas.example.com. A 300 192.0.2.1",
                "nas.example.com. AAAA 300 2001:db8::1"
            ]
        );
        dns.set(&name, &addresses(&["2001:db8::2"])).await.unwrap();
        assert_eq!(stored(&zone), ["nas.example.com. AAAA 300 2001:db8::2"]);

        // A text alongside the addresses, and then none of either.
        let text = Values::Text(["token".to_string()].into());
        dns.set(&name, &text).await.unwrap();
        assert_eq!(
            stored(&zone),
            [
                "nas.example.com. AAAA 300 2001:db8::2",
                "nas.example.com. TXT 60 token"
            ]
        );
        assert_eq!(
            dns.texts(&name).await.unwrap(),
            Some(["token".to_string()].into())
        );
        dns.set(&name, &Values::Text(Default::default()))
            .await
            .unwrap();
        dns.set(&name, &addresses(&[])).await.unwrap();
        assert!(stored(&zone).is_empty());
    }

    fn record(name: &str, data: RData) -> Record {
        Record::from_rdata(Name::from_ascii(name).unwrap(), 300, data)
    }

    fn text(value: &str) -> RData {
        RData::TXT(TXT::try_new([value.as_bytes().to_vec()].into_iter()).unwrap())
    }

    #[tokio::test]
    async fn once_right_an_update_sends_nothing_and_another_ttl_is_a_change() {
        let zone: Zone = Arc::default();
        {
            let mut has = zone.lock().unwrap();
            has.push(record("nas.example.com.", text("kept")));
            has.push(record(
                "other.example.com.",
                RData::AAAA(AAAA("2001:db8::f".parse().unwrap())),
            ));
        }
        let updates = Arc::default();
        let server = primary_counting(&zone, None, &updates).await;
        let dns = provider(&server, None);
        let name: Fqdn = "nas.example.com".parse().unwrap();
        let wanted = addresses(&["2001:db8::1"]);
        dns.set(&name, &wanted).await.unwrap();
        assert_eq!(*updates.lock().unwrap(), 1);
        dns.set(&name, &wanted).await.unwrap();
        assert_eq!(*updates.lock().unwrap(), 1, "once right, no update");

        // A different TTL is a change.
        let settings: Settings =
            serde_json::from_value(json!({"server": server, "zone": "example.com", "ttl": "10m"}))
                .unwrap();
        Rfc2136::new(settings)
            .unwrap()
            .set(&name, &wanted)
            .await
            .unwrap();
        assert_eq!(*updates.lock().unwrap(), 2);
        assert_eq!(
            stored(&zone),
            [
                "nas.example.com. AAAA 600 2001:db8::1",
                "nas.example.com. TXT 300 kept",
                "other.example.com. AAAA 300 2001:db8::f"
            ],
            "the name's text and another name's records are as they were"
        );
    }

    #[tokio::test]
    async fn an_update_the_server_answers_and_does_not_make_is_an_error() {
        let zone: Zone = Arc::default();
        let server = primary(&zone, None).await;
        let dns = provider(&server, None);
        let name: Fqdn = "ignored.example.com".parse().unwrap();
        let error = dns
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            format!(
                "after the update, the provider has none for ignored.example.com AAAA, not 2001:db8::1, 5 seconds after {server} accepted it: is it the zone's primary?"
            )
        );
    }

    #[tokio::test]
    async fn the_records_of_a_wildcard_are_not_the_names_own() {
        let zone: Zone = Arc::default();
        let star = Name::from_ascii("*.example.com.").unwrap();
        zone.lock().unwrap().push(Record::from_rdata(
            star,
            300,
            RData::TXT(TXT::try_new([b"wild".to_vec()].into_iter()).unwrap()),
        ));
        let server = primary(&zone, None).await;
        let dns = provider(&server, None);
        let name: Fqdn = "_acme-challenge.example.com".parse().unwrap();
        // The name has no text of its own: there's nothing to remove, and nothing is removed.
        dns.set(&name, &Values::Text(Default::default()))
            .await
            .unwrap();
        assert_eq!(stored(&zone), ["*.example.com. TXT 300 wild"]);
        assert_eq!(dns.texts(&name).await.unwrap(), Some(BTreeSet::new()));
    }

    #[tokio::test]
    async fn the_addresses_of_a_wildcard_are_not_the_names_own() {
        let zone: Zone = Arc::default();
        {
            let mut has = zone.lock().unwrap();
            has.push(record(
                "*.example.com.",
                RData::A(A("192.0.2.9".parse().unwrap())),
            ));
            has.push(record(
                "*.example.com.",
                RData::AAAA(AAAA("2001:db8::9".parse().unwrap())),
            ));
        }
        let updates = Arc::default();
        let server = primary_counting(&zone, None, &updates).await;
        let dns = provider(&server, None);
        let name: Fqdn = "nas.example.com".parse().unwrap();
        let wildcard = [
            "*.example.com. A 300 192.0.2.9",
            "*.example.com. AAAA 300 2001:db8::9",
        ];
        // The name has no addresses of its own: the delete changes nothing, and what is read back
        // afterwards, the wildcard's records, is treated as none.
        dns.set(&name, &addresses(&[])).await.unwrap();
        dns.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(*updates.lock().unwrap(), 2);
        assert_eq!(stored(&zone), wildcard);

        dns.set(&name, &addresses(&["2001:db8::1"])).await.unwrap();
        assert_eq!(
            stored(&zone),
            [
                wildcard[0],
                wildcard[1],
                "nas.example.com. AAAA 300 2001:db8::1"
            ]
        );
        dns.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(stored(&zone), wildcard);
    }

    #[tokio::test]
    async fn a_name_loses_its_own_records_that_are_the_same_as_a_wildcards() {
        let zone: Zone = Arc::default();
        {
            let mut has = zone.lock().unwrap();
            for name in ["*.example.com.", "nas.example.com."] {
                has.push(record(name, RData::A(A("192.0.2.10".parse().unwrap()))));
            }
        }
        let server = primary(&zone, None).await;
        let dns = provider(&server, None);
        let name: Fqdn = "nas.example.com".parse().unwrap();
        dns.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(stored(&zone), ["*.example.com. A 300 192.0.2.10"]);
    }

    #[tokio::test]
    async fn the_zone_itself_loses_its_records_at_a_primary_that_answers_its_zone_alone() {
        let zone: Zone = Arc::default();
        zone.lock().unwrap().push(record(
            "example.com.",
            RData::A(A("192.0.2.1".parse().unwrap())),
        ));
        let server = primary(&zone, None).await;
        let dns = provider(&server, None);
        let apex: Fqdn = "example.com".parse().unwrap();
        dns.set(&apex, &addresses(&["2001:db8::1"])).await.unwrap();
        assert_eq!(stored(&zone), ["example.com. AAAA 300 2001:db8::1"]);
        dns.set(&apex, &addresses(&[])).await.unwrap();
        assert!(stored(&zone).is_empty());
    }

    #[tokio::test]
    async fn a_wildcard_of_several_records_is_known_in_any_order() {
        let zone: Zone = Arc::default();
        {
            let mut has = zone.lock().unwrap();
            for text in [b"a", b"b"] {
                has.push(record(
                    "*.example.com.",
                    RData::TXT(TXT::try_new([text.to_vec()].into_iter()).unwrap()),
                ));
            }
            for address in ["192.0.2.8", "192.0.2.9"] {
                has.push(record(
                    "*.example.com.",
                    RData::A(A(address.parse().unwrap())),
                ));
            }
        }
        let updates = Arc::default();
        let server = primary_counting(&zone, None, &updates).await;
        let dns = provider(&server, None);
        let challenge: Fqdn = "_acme-challenge.example.com".parse().unwrap();
        for _ in 0..4 {
            assert_eq!(dns.texts(&challenge).await.unwrap(), Some(BTreeSet::new()));
        }
        let name: Fqdn = "nas.example.com".parse().unwrap();
        for _ in 0..4 {
            dns.set(&name, &addresses(&[])).await.unwrap();
        }
        assert_eq!(stored(&zone).len(), 4, "the wildcard's records are kept");
    }

    #[tokio::test]
    async fn a_wildcard_itself_is_a_name_as_any() {
        let zone: Zone = Arc::default();
        let server = primary(&zone, None).await;
        let dns = provider(&server, None);
        let star: Fqdn = "*.example.com".parse().unwrap();
        dns.set(&star, &addresses(&["2001:db8::1"])).await.unwrap();
        assert_eq!(stored(&zone), ["*.example.com. AAAA 300 2001:db8::1"]);
        dns.set(&star, &addresses(&[])).await.unwrap();
        assert!(stored(&zone).is_empty());
    }

    #[tokio::test]
    async fn what_the_server_refuses_says_what_to_check() {
        let zone: Zone = Arc::default();
        let server = primary(&zone, Some(signer())).await;
        let name: Fqdn = "nas.example.com".parse().unwrap();
        let other =
            base64::engine::general_purpose::STANDARD.encode(b"another-key-of-32-bytes-long!!!!");
        let error = provider(&server, Some(("live-key", &other)))
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(error.starts_with("writing the records of nas.example.com: the server doesn't accept the key, or isn't the zone's primary"), "{error}");
        assert!(!error.contains(&other));
        let unsigned = provider(&server, None)
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            unsigned.contains("the server is not the zone's primary"),
            "{unsigned}"
        );
        // Refused over the time: the error names the clock, not the key.
        let late: Fqdn = "late.example.com".parse().unwrap();
        let error = provider(&server, Some(("live-key", SECRET)))
            .set(&late, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "writing the records of late.example.com: the server refused the update because of its time: this machine's clock and the server's are more than 5 minutes apart. Set the clock right, as with NTP"
        );
        // Refused by the server's policy: unsigned, it names this address; signed, the key.
        let refused: Fqdn = "refused.example.com".parse().unwrap();
        let unsigned = primary(&zone, None).await;
        let error = provider(&unsigned, None)
            .set(&refused, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "writing the records of refused.example.com: the server refused the update: it accepts none from this machine's address. Allow it, or write tsig_key and tsig_secret"
        );
        let error = provider(&server, Some(("live-key", SECRET)))
            .set(&refused, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "writing the records of refused.example.com: the server refused the update: its policy doesn't let the key change this name"
        );
        let nobody = provider("127.0.0.1:1", None)
            .set(&name, &addresses(&[]))
            .await
            .unwrap_err()
            .to_string();
        assert!(
            nobody.starts_with(
                "reading the A records of nas.example.com: 127.0.0.1:1 can't be reached over TCP"
            ),
            "{nobody}"
        );

        let settings = |more: Value| -> Result<Rfc2136, String> {
            let mut all = json!({"server": "ns", "zone": "example.com"});
            all.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            Rfc2136::new(serde_json::from_value(all).unwrap())
        };
        assert!(
            settings(json!({"tsig_key": "k"}))
                .err()
                .unwrap()
                .starts_with("tsig_secret: it is missing")
        );
        assert!(
            settings(json!({"tsig_key": "k", "tsig_secret": "not base64!"}))
                .err()
                .unwrap()
                .starts_with("tsig_secret: it isn't base64")
        );
        assert!(
            settings(json!({"tsig_key": "k", "tsig_secret": SECRET, "tsig_algorithm": "hmac-md5"}))
                .err()
                .unwrap()
                .starts_with("tsig_algorithm: \"hmac-md5\" isn't one of")
        );
        assert_eq!(with_port("fd00::1"), "[fd00::1]:53");
        assert_eq!(with_port("ns.example.com:5353"), "ns.example.com:5353");
    }

    use serde_json::Value;
}
