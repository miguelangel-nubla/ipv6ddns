//! Dynamic updates at work: each key's permissions, and where what it changes goes.
//!
//! - A challenge goes to the provider of its zone, as TXT records.
//! - The addresses of a name go to a push source.
//! - The names of the hosts of a zone go to the discovery, each to the host of its address.
//!
//! An update is of one permission, whole: the first of its key that holds all of it. What it
//! changes is written before it is answered, and one that can't be written changes nothing.

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;
use std::sync::Arc;
// A count of 64 bits where the processor has none, as ARMv5.
use portable_atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hickory_proto::op::{Message, OpCode, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use providers::{Provider, Values};
use resolver::update::{Key, Signed, Store, Update};
use serde_json::{Value, json};
use tracing::{info, warn};
use values::Fqdn;

use crate::dns::{Allow, allows};

/// The record a DHCP server writes beside a client's name, to tell whose the name is: it has
/// no name of its own in the library.
const DHCID: RecordType = RecordType::Unknown(49);
/// How many updates of challenges a key may send in a minute.
const A_MINUTE: usize = 60;

/// What a key may change, and where it goes.
pub enum Grant {
    Challenges {
        /// The zone, as the configuration calls it, and the names as it spells them: the
        /// zone's own name is asked of its provider once.
        zone: String,
        spelled: Vec<String>,
        provider: Arc<dyn Provider>,
        resolved: tokio::sync::OnceCell<(Name, Vec<Name>)>,
    },
    Addresses {
        origin: Name,
        name: Name,
        push: Arc<sources::Push>,
    },
    Names {
        origin: Name,
        reports: discovery::Reports,
        reporter: discovery::Reporter,
    },
}

impl Grant {
    /// The zone a client updates for it, and the names it holds: none of names, which holds
    /// every name of its zone.
    async fn scope(&self) -> Result<(Name, Option<Vec<Name>>), String> {
        match self {
            Self::Addresses { origin, name, .. } => Ok((origin.clone(), Some(vec![name.clone()]))),
            Self::Names { origin, .. } => Ok((origin.clone(), None)),
            Self::Challenges {
                zone,
                spelled,
                provider,
                resolved,
            } => {
                let found = resolved
                    .get_or_try_init(|| async {
                        let origin = provider.zone().await.map_err(|error| {
                            format!("the zone {zone} did not tell its name: {error}")
                        })?;
                        let mut names = Vec::new();
                        for name in spelled {
                            let full = config::names::in_zone(name, &origin)
                                .map_err(|error| format!("zones.{zone}: {error}"))?;
                            names.push(
                                Name::from_ascii(format!("_acme-challenge.{}.", full.as_str()))
                                    .map_err(|error| error.to_string())?
                                    .to_lowercase(),
                            );
                        }
                        Ok::<_, String>((config::dns::name_of(&origin).to_lowercase(), names))
                    })
                    .await?;
                Ok((found.0.clone(), Some(found.1.clone())))
            }
        }
    }

    fn types(&self) -> &'static [RecordType] {
        match self {
            Self::Challenges { .. } => &[RecordType::TXT, RecordType::ANY],
            Self::Addresses { .. } => &[RecordType::A, RecordType::AAAA, RecordType::ANY],
            Self::Names { .. } => &[
                RecordType::A,
                RecordType::AAAA,
                DHCID,
                RecordType::TXT,
                RecordType::ANY,
            ],
        }
    }

    fn told(&self) -> &'static str {
        match self {
            Self::Challenges { .. } => "challenges",
            Self::Addresses { .. } => "addresses",
            Self::Names { .. } => "names",
        }
    }
}

pub struct KeyAtWork {
    pub name: String,
    key: Key,
    /// Where it may be used from: none, of one that is used from where the resolver answers.
    allow: Option<Allow>,
    /// Each permission, with the records the key changed by it.
    grants: Vec<(Grant, tokio::sync::Mutex<Store>)>,
    applied: AtomicU64,
    refused: AtomicU64,
    last: AtomicU64,
    recent: std::sync::Mutex<VecDeque<Instant>>,
}

impl KeyAtWork {
    pub fn new(
        name: &str,
        secret: Vec<u8>,
        allow: Option<Allow>,
        grants: Vec<Grant>,
    ) -> Result<Self, String> {
        Ok(Self {
            name: name.to_string(),
            key: Key::new(name, secret)?,
            allow,
            grants: grants
                .into_iter()
                .map(|grant| (grant, tokio::sync::Mutex::default()))
                .collect(),
            applied: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            last: AtomicU64::new(0),
            recent: std::sync::Mutex::default(),
        })
    }
}

/// The keys of a resolver.
pub struct Updates {
    pub keys: Vec<KeyAtWork>,
    /// Where the keys without their own may be used from.
    pub allow: Option<Allow>,
}

/// What a message signed, or an update, came to.
pub enum Handled {
    /// It is answered: nothing more is done.
    Reply(Vec<u8>),
    /// A query of a key that is believed, about a name that is not the key's: it is answered
    /// as any other, and the answer signed with the key at that place.
    Sign(usize, Vec<u8>),
    /// It is no one's: answered as any other.
    No,
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn fqdn(name: &Name) -> Option<Fqdn> {
    name.to_ascii().trim_end_matches('.').parse().ok()
}

impl Updates {
    fn keys(&self) -> Vec<Key> {
        self.keys.iter().map(|key| key.key.clone()).collect()
    }

    /// Takes a message of a client. `signable` is whether it came by a transport whose
    /// signatures are checked, `of_resolver` whether the client is one the resolver answers,
    /// and `limit` the most an answer over UDP has.
    pub async fn handle(
        &self,
        bytes: &[u8],
        message: &Message,
        client: IpAddr,
        signable: bool,
        of_resolver: bool,
        limit: Option<usize>,
    ) -> Handled {
        let update = message.metadata.op_code == OpCode::Update;
        let unsigned = |code: ResponseCode| {
            Handled::Reply(resolver::wire(
                &resolver::update::replied(message, code),
                limit,
            ))
        };
        if message.signature.is_some() && !signable {
            warn!(%client, "an update, or a signed query, came over HTTPS or QUIC, where signatures are not checked: it is refused. Send it over plain DNS, or DNS over TLS");
            return unsigned(ResponseCode::Refused);
        }
        let now = seconds_now();
        let (at, mac) = match resolver::update::signed(bytes, message, &self.keys(), now) {
            Signed::No if update => {
                warn!(%client, "an update that is not signed is refused: a client signs with a key of updates.keys");
                return unsigned(ResponseCode::Refused);
            }
            Signed::No => return Handled::No,
            Signed::Refused(reply) => {
                warn!(%client, "a message signed with a key that is not known, a wrong signature, or a clock more than five minutes apart is refused");
                return Handled::Reply(reply);
            }
            Signed::By(at, mac) => (at, mac),
        };
        let key = &self.keys[at];
        let signed = |reply: &Message| {
            Handled::Reply(resolver::update::sign(
                reply,
                &key.key,
                mac.clone(),
                now,
                limit,
            ))
        };
        let refuse = |why: String| {
            key.refused.fetch_add(1, Ordering::Relaxed);
            warn!(key = %key.name, %client, "key {}: refused: {why}", key.name);
            signed(&resolver::update::replied(message, ResponseCode::Refused))
        };
        let allowed = match key.allow.as_ref().or(self.allow.as_ref()) {
            Some(allow) => allows(allow, client),
            None => of_resolver,
        };
        if !allowed {
            return refuse(format!("{client} is not where the key may be used from"));
        }
        if !update {
            return match self.about(key, message).await {
                Some(reply) => signed(&reply),
                None => Handled::Sign(at, mac),
            };
        }
        let read = match Update::read(message) {
            Ok(read) => read,
            Err(code) => {
                key.refused.fetch_add(1, Ordering::Relaxed);
                warn!(key = %key.name, %client, "key {}: an update that RFC 2136 doesn't allow, or of a name outside its zone: {code}", key.name);
                return signed(&resolver::update::replied(message, code));
            }
        };
        // The first permission that holds all of it: one message can't change records of two.
        let touched = read.touched();
        let mut granted = None;
        for (grant, store) in &key.grants {
            let (origin, names) = match grant.scope().await {
                Ok(scope) => scope,
                Err(error) => {
                    warn!(key = %key.name, "key {}: {error}", key.name);
                    continue;
                }
            };
            let holds = origin == read.zone
                && touched.iter().all(|(name, kind)| {
                    grant.types().contains(kind)
                        && match &names {
                            Some(names) => names.contains(name),
                            None => origin.zone_of(name) && *name != origin,
                        }
                });
            if holds {
                granted = Some((grant, store));
                break;
            }
        }
        let Some((grant, store)) = granted else {
            return refuse(format!(
                "an update of the zone {} has a record that is of none of its permissions",
                read.zone
            ));
        };
        if matches!(grant, Grant::Challenges { .. }) {
            let mut recent = key
                .recent
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let now = Instant::now();
            while recent
                .front()
                .is_some_and(|at| now.duration_since(*at) > Duration::from_secs(60))
            {
                recent.pop_front();
            }
            if recent.len() >= A_MINUTE {
                drop(recent);
                return refuse(format!(
                    "more than {A_MINUTE} updates of challenges in a minute"
                ));
            }
            recent.push_back(now);
        }
        // One update of a permission at a time: what it changes is written before the next.
        let mut store = store.lock().await;
        if let Err(code) = read.holds(&store) {
            info!(key = %key.name, %client, "key {}: an update whose prerequisite doesn't hold: {code}", key.name);
            return signed(&resolver::update::replied(message, code));
        }
        let mut after = store.clone();
        let changed = read.apply(&mut after);
        if let Err(error) = write(grant, &after, &changed, &read.zone).await {
            warn!(key = %key.name, %client, "key {}: an update could not be written, and changed nothing: {error}", key.name);
            return signed(&resolver::update::replied(message, ResponseCode::ServFail));
        }
        *store = after;
        key.applied.fetch_add(1, Ordering::Relaxed);
        key.last.store(now, Ordering::Relaxed);
        let names: Vec<String> = changed.iter().map(ToString::to_string).collect();
        info!(key = %key.name, %client, "key {}: an update of its {} changed {}", key.name, grant.told(), if names.is_empty() { "nothing".to_string() } else { names.join(", ") });
        signed(&resolver::update::replied(message, ResponseCode::NoError))
    }

    /// The answer, with authority, to a signed query about a name of the key's: how its
    /// client finds the zone to update. None, of any other name.
    async fn about(&self, key: &KeyAtWork, message: &Message) -> Option<Message> {
        let question = message.queries.first()?;
        let asked = question.name().to_lowercase();
        for (grant, store) in &key.grants {
            let Ok((origin, names)) = grant.scope().await else {
                continue;
            };
            if !origin.zone_of(&asked) {
                continue;
            }
            // A name of the key's, or one between it and the zone.
            let own = names.as_ref().is_none_or(|names| names.contains(&asked));
            let between = names
                .as_ref()
                .is_some_and(|names| names.iter().any(|name| asked.zone_of(name)));
            if !own && !between {
                continue;
            }
            let mut reply = resolver::update::replied(message, ResponseCode::NoError);
            reply.metadata.authoritative = true;
            reply.metadata.recursion_desired = message.metadata.recursion_desired;
            let soa = resolver::soa_of(&origin);
            let kind = question.query_type();
            if kind == RecordType::SOA {
                // The zone's SOA at the zone, and no data, with the SOA, below it.
                if asked == origin {
                    reply.answers.push(soa)
                } else {
                    reply.authorities.push(soa)
                }
                return Some(reply);
            }
            // Of another type, only a name the key may change is the key's: the names between
            // are the world's.
            if !own || asked == origin {
                continue;
            }
            let store = store.lock().await;
            let records: Vec<Record> = store
                .get(&asked)
                .into_iter()
                .flatten()
                .filter(|record| record.record_type() == kind)
                .cloned()
                .collect();
            if records.is_empty() {
                reply.authorities.push(soa);
            }
            reply.answers = records;
            return Some(reply);
        }
        None
    }

    /// A reply to a signed query that was answered as any other, signed with its key.
    pub fn sign(&self, at: usize, reply: &Message, mac: Vec<u8>, limit: Option<usize>) -> Vec<u8> {
        match self.keys.get(at) {
            Some(key) => resolver::update::sign(reply, &key.key, mac, seconds_now(), limit),
            None => resolver::wire(reply, limit),
        }
    }

    /// Each key, for `/status.json`.
    pub fn status(&self) -> Value {
        let keys: serde_json::Map<String, Value> = self
            .keys
            .iter()
            .map(|key| {
                let last = key.last.load(Ordering::Relaxed);
                let grants: Vec<&str> = key.grants.iter().map(|(grant, _)| grant.told()).collect();
                let value = json!({
                    "permissions": grants,
                    "applied": key.applied.load(Ordering::Relaxed),
                    "refused": key.refused.load(Ordering::Relaxed),
                    "last_update_seconds_ago": (last > 0).then(|| seconds_now().saturating_sub(last)),
                });
                (key.name.clone(), value)
            })
            .collect();
        Value::Object(keys)
    }
}

/// Writes what an update changed where it belongs.
async fn write(
    grant: &Grant,
    after: &Store,
    changed: &BTreeSet<Name>,
    zone: &Name,
) -> Result<(), String> {
    let of = |name: &Name| after.get(name).cloned().unwrap_or_default();
    let addresses = |records: &[Record]| -> Vec<IpAddr> {
        records
            .iter()
            .filter_map(|record| match &record.data {
                RData::A(a) => Some(IpAddr::V4(a.0)),
                RData::AAAA(aaaa) => Some(IpAddr::V6(aaaa.0)),
                _ => None,
            })
            .collect()
    };
    match grant {
        Grant::Challenges { provider, .. } => {
            for name in changed {
                let texts: BTreeSet<String> = of(name)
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
                let full =
                    fqdn(name).ok_or_else(|| format!("{name} is no name a provider takes"))?;
                provider
                    .set(&full, &Values::Text(texts))
                    .await
                    .map_err(|error| error.to_string())?;
            }
        }
        Grant::Addresses { name, push, .. } => {
            if changed.contains(name) {
                push.replace(&addresses(&of(name)));
            }
        }
        Grant::Names {
            reports, reporter, ..
        } => {
            for name in changed {
                // The host's own name: what the name has before its zone.
                let relative = name.to_ascii();
                let host = relative
                    .strip_suffix(&zone.to_ascii())
                    .unwrap_or(&relative)
                    .trim_end_matches('.');
                for ip in addresses(&of(name)) {
                    let claim = discovery::Claim {
                        name: host.to_string(),
                        origin: discovery::NameOrigin::Reported {
                            by: reporter.clone(),
                            from: None,
                        },
                        whose: discovery::Whose::Address(ip),
                    };
                    reports.tell(discovery::Event::Name(claim)).await;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use hickory_proto::op::{MessageType, Query};
    use hickory_proto::rr::rdata::{A, AAAA, TXT};
    use hickory_proto::rr::{DNSClass, TSigner};
    use providers::Error;
    use tokio::sync::{Notify, watch};

    use super::*;

    const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

    /// A provider that keeps what it is told, and fails when told to.
    #[derive(Default)]
    struct Kept {
        texts: Mutex<BTreeMap<String, BTreeSet<String>>>,
        fails: Mutex<bool>,
    }

    #[async_trait::async_trait]
    impl Provider for Kept {
        async fn zone(&self) -> Result<Fqdn, Error> {
            Ok("example.com".parse().unwrap())
        }

        async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
            if *self.fails.lock().unwrap() {
                return Err(Error::new("the provider is down"));
            }
            if let Values::Text(texts) = values {
                self.texts
                    .lock()
                    .unwrap()
                    .insert(name.to_string(), texts.clone());
            }
            Ok(())
        }

        fn writes_text(&self) -> bool {
            true
        }
    }

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    /// A message of that operation about a zone or a name, signed as a client signs.
    fn signed(
        operation: OpCode,
        about: &str,
        kind: RecordType,
        changes: Vec<Record>,
        key: &str,
        secret: &[u8],
    ) -> Vec<u8> {
        use hickory_proto::rr::rdata::tsig::TsigAlgorithm;
        let mut message = Message::new(77, MessageType::Query, operation);
        message.add_query(Query::query(name(about), kind));
        message.authorities = changes;
        let signer =
            TSigner::new(secret.to_vec(), TsigAlgorithm::HmacSha256, name(key), 300).unwrap();
        let (record, _) = signer.sign_message(&message, seconds_now()).unwrap();
        message.set_signature(record);
        message.to_vec().unwrap()
    }

    fn add(owner: &str, data: RData) -> Record {
        Record::from_rdata(name(owner), 300, data)
    }

    fn delete(owner: &str, kind: RecordType) -> Record {
        let mut record = Record::from_rdata(name(owner), 0, RData::Update0(kind));
        record.dns_class = DNSClass::ANY;
        record
    }

    fn text(value: &str) -> RData {
        RData::TXT(TXT::try_new([value.as_bytes().to_vec()].into_iter()).unwrap())
    }

    /// What a message came to: the code of its reply, its records, and whether it is signed.
    async fn send(updates: &Updates, bytes: &[u8], client: &str, signable: bool) -> String {
        let message = Message::from_vec(bytes).unwrap();
        match updates
            .handle(
                bytes,
                &message,
                client.parse().unwrap(),
                signable,
                true,
                None,
            )
            .await
        {
            Handled::No => "as any other".to_string(),
            Handled::Sign(..) => "as any other, signed".to_string(),
            Handled::Reply(reply) => {
                let reply = Message::from_vec(&reply).unwrap();
                let records: Vec<String> = reply
                    .answers
                    .iter()
                    .chain(&reply.authorities)
                    .map(|record| format!("{} {}", record.record_type(), record.name))
                    .collect();
                format!(
                    "{:?}{} [{}]",
                    reply.metadata.response_code,
                    if reply.signature.is_some() {
                        " signed"
                    } else {
                        ""
                    },
                    records.join(", ")
                )
            }
        }
    }

    fn challenges(provider: &Arc<Kept>) -> Updates {
        let grant = Grant::Challenges {
            zone: "public".into(),
            spelled: vec!["nas.lan".into(), "*.lan".into()],
            provider: Arc::clone(provider) as Arc<dyn Provider>,
            resolved: tokio::sync::OnceCell::new(),
        };
        let allow: Allow = Arc::new(vec!["192.168.1.0/24".parse().unwrap()]);
        Updates {
            keys: vec![KeyAtWork::new("nas", SECRET.to_vec(), Some(allow), vec![grant]).unwrap()],
            allow: None,
        }
    }

    #[tokio::test]
    async fn a_challenge_is_written_at_the_provider_before_it_is_answered() {
        let provider = Arc::new(Kept::default());
        let updates = challenges(&provider);
        let challenge = "_acme-challenge.nas.lan.example.com.";
        let lan = "192.168.1.9";
        let update = |changes: Vec<Record>| {
            signed(
                OpCode::Update,
                "example.com.",
                RecordType::SOA,
                changes,
                "nas.",
                SECRET,
            )
        };

        // The client finds the zone first, with signed questions.
        let soa = |about: &str| {
            signed(
                OpCode::Query,
                about,
                RecordType::SOA,
                vec![],
                "nas.",
                SECRET,
            )
        };
        assert_eq!(
            send(&updates, &soa(challenge), lan, true).await,
            "NoError signed [SOA example.com.]",
            "no data, with the zone's SOA"
        );
        assert_eq!(
            send(&updates, &soa("lan.example.com."), lan, true).await,
            "NoError signed [SOA example.com.]",
            "a name between"
        );
        assert_eq!(
            send(&updates, &soa("example.com."), lan, true).await,
            "NoError signed [SOA example.com.]"
        );
        assert_eq!(
            send(&updates, &soa("www.example.com."), lan, true).await,
            "as any other, signed",
            "a name that is not the key's"
        );

        assert_eq!(
            send(
                &updates,
                &update(vec![add(challenge, text("token-1"))]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        assert_eq!(
            send(
                &updates,
                &update(vec![add(
                    "_ACME-challenge.nas.lan.example.com.",
                    text("token-2")
                )]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        let written = |provider: &Kept| {
            provider
                .texts
                .lock()
                .unwrap()
                .get("_acme-challenge.nas.lan.example.com")
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .collect::<Vec<_>>()
        };
        assert_eq!(
            written(&provider),
            ["token-1", "token-2"],
            "both of a certificate with two names of one challenge"
        );
        let txt = signed(
            OpCode::Query,
            challenge,
            RecordType::TXT,
            vec![],
            "nas.",
            SECRET,
        );
        assert_eq!(
            send(&updates, &txt, lan, true).await,
            format!("NoError signed [TXT {challenge}, TXT {challenge}]")
        );

        // The provider fails: nothing changed, here or there.
        *provider.fails.lock().unwrap() = true;
        assert_eq!(
            send(
                &updates,
                &update(vec![delete(challenge, RecordType::TXT)]),
                lan,
                true
            )
            .await,
            "ServFail signed []"
        );
        assert_eq!(
            send(&updates, &txt, lan, true).await.matches("TXT").count(),
            2
        );
        *provider.fails.lock().unwrap() = false;
        assert_eq!(
            send(
                &updates,
                &update(vec![delete(challenge, RecordType::TXT)]),
                lan,
                true
            )
            .await,
            "NoError signed []"
        );
        assert!(written(&provider).is_empty());
        assert_eq!(updates.status()["nas"]["applied"], 3);
    }

    #[tokio::test]
    async fn what_a_key_may_not_do_is_refused_and_changes_nothing() {
        let provider = Arc::new(Kept::default());
        let updates = challenges(&provider);
        let lan = "192.168.1.9";
        let update = |zone: &str, changes: Vec<Record>, secret: &[u8]| {
            signed(
                OpCode::Update,
                zone,
                RecordType::SOA,
                changes,
                "nas.",
                secret,
            )
        };
        let good = update(
            "example.com.",
            vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
            SECRET,
        );

        assert_eq!(
            send(&updates, &good, "203.0.113.5", true).await,
            "Refused signed []",
            "from where the key may not be used"
        );
        assert_eq!(
            send(&updates, &good, lan, false).await,
            "Refused []",
            "over a transport whose signatures are not checked"
        );
        let other = update(
            "example.com.",
            vec![add("_acme-challenge.www.example.com.", text("t"))],
            SECRET,
        );
        assert_eq!(
            send(&updates, &other, lan, true).await,
            "Refused signed []",
            "a name of none of its permissions"
        );
        let address = update(
            "example.com.",
            vec![add(
                "_acme-challenge.nas.lan.example.com.",
                RData::A(A("192.0.2.1".parse().unwrap())),
            )],
            SECRET,
        );
        assert_eq!(
            send(&updates, &address, lan, true).await,
            "Refused signed []",
            "a type of none"
        );
        let zone = update(
            "lan.example.com.",
            vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
            SECRET,
        );
        assert_eq!(
            send(&updates, &zone, lan, true).await,
            "Refused signed []",
            "a zone of none"
        );
        let outside = update(
            "example.com.",
            vec![add("_acme-challenge.nas.example.org.", text("t"))],
            SECRET,
        );
        assert_eq!(
            send(&updates, &outside, lan, true).await,
            "NotZone signed []"
        );
        assert_eq!(
            send(
                &updates,
                &update(
                    "example.com.",
                    vec![add("_acme-challenge.nas.lan.example.com.", text("t"))],
                    b"another-secret-of-thirty-two-byte"
                ),
                lan,
                true
            )
            .await,
            "NotAuth signed []"
        );
        let mut unsigned = Message::new(1, MessageType::Query, OpCode::Update);
        unsigned.add_query(Query::query(name("example.com."), RecordType::SOA));
        assert_eq!(
            send(&updates, &unsigned.to_vec().unwrap(), lan, true).await,
            "Refused []"
        );
        let mut query = Message::new(1, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(name("example.com."), RecordType::SOA));
        assert_eq!(
            send(&updates, &query.to_vec().unwrap(), lan, true).await,
            "as any other",
            "nothing changes for the rest of the network"
        );
        assert!(provider.texts.lock().unwrap().is_empty());

        // Past sixty updates of challenges in a minute, a key is refused.
        for _ in 0..A_MINUTE {
            assert_eq!(send(&updates, &good, lan, true).await, "NoError signed []");
        }
        assert_eq!(send(&updates, &good, lan, true).await, "Refused signed []");
    }

    #[tokio::test]
    async fn a_keys_addresses_are_a_push_sources_and_a_dhcp_servers_names_the_hosts() {
        // The addresses of one name, to a push source.
        let folder = std::env::temp_dir().join(format!("ipv6ddns-updates-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let (tx, status) = watch::channel(sources::Status::default());
        let push = sources::Push::new(
            "vps",
            &serde_json::from_value(serde_json::json!({})).unwrap(),
            &folder,
            tx,
            Arc::new(Notify::new()),
        )
        .unwrap();
        // The names of a zone, to the hosts the discovery found.
        let stop = tokio_util::sync::CancellationToken::new();
        let (reports, mut hosts, _requests, _task) =
            discovery::start(discovery::Config::default(), stop.clone());
        let mac = discovery::Mac::new([0, 0x11, 0x22, 0x33, 0x44, 0x55]);
        let origin = discovery::Origin::Protocol {
            protocol: discovery::Protocol::Ndp,
            way: discovery::Way::Answered,
            on: discovery::Interface::new("eth0"),
        };
        reports
            .tell(discovery::Event::Seen(discovery::Sighting::now(
                mac,
                "fd00::55".parse().unwrap(),
                origin,
            )))
            .await;
        let grants = vec![
            Grant::Addresses {
                origin: name("example.com."),
                name: name("vps.example.com."),
                push: Arc::clone(&push),
            },
            Grant::Names {
                origin: name("lan.example.com."),
                reports: reports.clone(),
                reporter: discovery::Reporter::plugin("kea", "update"),
            },
        ];
        let updates = Updates {
            keys: vec![KeyAtWork::new("vps", SECRET.to_vec(), None, grants).unwrap()],
            allow: None,
        };
        let update = |zone: &str, changes: Vec<Record>| {
            signed(
                OpCode::Update,
                zone,
                RecordType::SOA,
                changes,
                "vps.",
                SECRET,
            )
        };
        let told = |status: &watch::Receiver<sources::Status>| {
            status
                .borrow()
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
        };

        let first = update(
            "example.com.",
            vec![
                delete("vps.example.com.", RecordType::A),
                add(
                    "vps.example.com.",
                    RData::A(A("198.51.100.42".parse().unwrap())),
                ),
                add(
                    "vps.example.com.",
                    RData::AAAA(AAAA("2001:db8:2::42".parse().unwrap())),
                ),
            ],
        );
        assert_eq!(
            send(&updates, &first, "198.51.100.42", true).await,
            "NoError signed []"
        );
        assert_eq!(told(&status), ["198.51.100.42", "2001:db8:2::42"]);
        // Another IPv4 address: the IPv6 one stays, as the update says nothing of it.
        let second = update(
            "example.com.",
            vec![
                delete("vps.example.com.", RecordType::A),
                add(
                    "vps.example.com.",
                    RData::A(A("198.51.100.43".parse().unwrap())),
                ),
            ],
        );
        assert_eq!(
            send(&updates, &second, "198.51.100.42", true).await,
            "NoError signed []"
        );
        assert_eq!(told(&status), ["198.51.100.43", "2001:db8:2::42"]);
        let other = update(
            "example.com.",
            vec![add(
                "www.example.com.",
                RData::A(A("198.51.100.43".parse().unwrap())),
            )],
        );
        assert_eq!(
            send(&updates, &other, "198.51.100.42", true).await,
            "Refused signed []",
            "another name than the source's"
        );

        let lease = update(
            "lan.example.com.",
            vec![
                add(
                    "Laptop.lan.example.com.",
                    RData::AAAA(AAAA("fd00::55".parse().unwrap())),
                ),
                add(
                    "laptop.lan.example.com.",
                    RData::Unknown {
                        code: DHCID,
                        rdata: hickory_proto::rr::rdata::NULL::with(vec![0, 1, 2, 3]),
                    },
                ),
            ],
        );
        assert_eq!(
            send(&updates, &lease, "192.168.1.1", true).await,
            "NoError signed []"
        );
        let named = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let snapshot = hosts.now();
                if let Some(host) = snapshot
                    .hosts
                    .get(&mac)
                    .filter(|host| !host.names.is_empty())
                {
                    return host
                        .names
                        .values()
                        .map(|name| format!("{} by {}", name.name.as_str(), name.said[0].origin))
                        .collect::<Vec<_>>();
                }
                hosts.next().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(named.len(), 1);
        assert!(named[0].starts_with("laptop by "), "{named:?}");
        stop.cancel();
        let _ = std::fs::remove_dir_all(&folder);
    }
}
