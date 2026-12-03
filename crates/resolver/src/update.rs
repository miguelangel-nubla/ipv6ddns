//! Dynamic updates, of RFC 2136, signed with a key, of RFC 8945: who signed a message, and
//! what an update changes in the records a key may change. Where each change goes is not
//! decided here.

use std::collections::{BTreeMap, BTreeSet};

use hickory_proto::op::{Message, MessageType, OpCode, ResponseCode};
use hickory_proto::rr::rdata::tsig::{TSIG, TsigAlgorithm, TsigError, make_tsig_record};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, TSigResponseContext, TSigner};

/// How far the clocks of a client and of the resolver may be apart at the most, five minutes,
/// and the fudge of the resolver's own signatures.
const FUDGE: u16 = 300;

/// A key that signs updates.
#[derive(Clone)]
pub struct Key {
    pub name: Name,
    signer: TSigner,
}

impl Key {
    /// A key of HMAC-SHA256, as `tsig-keygen -a hmac-sha256` makes one.
    pub fn new(name: &str, secret: Vec<u8>) -> Result<Self, String> {
        let name = Name::from_ascii(format!("{}.", name.trim_end_matches('.')))
            .map_err(|error| format!("{name:?} is not the name of a key: {error}"))?
            .to_lowercase();
        let signer = TSigner::new(secret, TsigAlgorithm::HmacSha256, name.clone(), FUDGE)
            .map_err(|error| error.to_string())?;
        Ok(Self { name, signer })
    }
}

/// Who signed a message.
pub enum Signed {
    /// No one: it has no signature.
    No,
    /// The key at that place, with the signature of the request, which the answer is signed
    /// over too.
    By(usize, Vec<u8>),
    /// A signature that is not believed: the answer says why, and nothing else is done.
    Refused(Vec<u8>),
}

fn reply_to(message: &Message, code: ResponseCode) -> Message {
    let mut reply = Message::new(
        message.metadata.id,
        MessageType::Response,
        message.metadata.op_code,
    );
    reply.metadata.response_code = code;
    reply.queries = message.queries.clone();
    reply
}

/// Checks the signature of a message, as it came: its bytes, and what they read as.
///
/// - A key that is not known, or of another algorithm, is `BADKEY`.
/// - A signature that is wrong is `BADSIG`.
/// - Clocks further apart than the fudge the client signed with, or than five minutes, are
///   `BADTIME`.
pub fn signed(bytes: &[u8], message: &Message, keys: &[Key], now: u64) -> Signed {
    // A TSIG that is not the last record, or out of the additional section, fails to read:
    // such a message never gets here, and is dropped.
    let Some(signature) = &message.signature else {
        return Signed::No;
    };
    // A reply that can't be encoded signed is sent unsigned, and one that can't be encoded at
    // all is empty: here and in `sign`, never a panic.
    let refused = |context: TSigResponseContext| {
        let mut reply = reply_to(message, ResponseCode::NotAuth);
        let unsigned = reply.to_vec().unwrap_or_default();
        if let Ok(record) = context.sign(&unsigned) {
            reply.set_signature(record);
        }
        Signed::Refused(reply.to_vec().unwrap_or(unsigned))
    };
    let id = message.metadata.id;
    let found = keys.iter().position(|key| {
        key.name == signature.name.to_lowercase()
            && signature.data.algorithm == TsigAlgorithm::HmacSha256
    });
    let Some(at) = found else {
        return refused(TSigResponseContext::unknown_key(
            id,
            now,
            signature.name.clone(),
        ));
    };
    let signer = keys[at].signer.clone();
    match signer.verify_message_byte(bytes, None, true) {
        Err(_) => refused(TSigResponseContext::bad_signature(id, now, signer)),
        // Within the fudge the client signed with, both ends in, and never past the
        // resolver's own: a replay is believed for that long at the most, as no replay is
        // kept.
        Ok(_) if signature.data.time.abs_diff(now) > u64::from(signature.data.fudge.min(FUDGE)) => {
            // As RFC 8945, 5.2.3, has it: signed with the client's own time and fudge, which
            // the client takes by its clock, and the resolver's time as the other data.
            let mut reply = reply_to(message, ResponseCode::NotAuth);
            let unsigned = reply.to_vec().unwrap_or_default();
            let stub = TSIG::new(
                signature.data.algorithm.clone(),
                signature.data.time,
                signature.data.fudge,
                Vec::new(),
                id,
                Some(TsigError::BadTime),
                (now & 0xffff_ffff_ffff).to_be_bytes()[2..].to_vec(),
            );
            if let Ok(tbs) = signer.encode_response_tbs(&signature.data.mac, &unsigned, &stub)
                && let Ok(mac) = signer.sign(&tbs)
            {
                let record = make_tsig_record(signer.signer_name().clone(), stub.set_mac(mac));
                reply.set_signature(Box::new(record));
            }
            Signed::Refused(reply.to_vec().unwrap_or(unsigned))
        }
        Ok(_) => Signed::By(at, signature.data.mac.clone()),
    }
}

/// A reply as bytes, signed with the key of its request. Over UDP it has a limit, as any.
pub fn sign(
    reply: &Message,
    key: &Key,
    request_mac: Vec<u8>,
    now: u64,
    limit: Option<usize>,
) -> Vec<u8> {
    let signed = |reply: &mut Message| {
        reply.signature = None;
        let unsigned = reply.to_vec().unwrap_or_default();
        let context = TSigResponseContext::new(
            reply.metadata.id,
            now,
            key.signer.clone(),
            request_mac.clone(),
            None,
        );
        if let Ok(record) = context.sign(&unsigned) {
            reply.set_signature(record);
        }
        reply.to_vec().unwrap_or(unsigned)
    };
    let mut reply = reply.clone();
    let whole = signed(&mut reply);
    // What doesn't fit with its signature goes without its records, signed again.
    match limit {
        Some(limit) if whole.len() > limit => {
            reply.answers.clear();
            reply.authorities.clear();
            reply.additionals.clear();
            reply.metadata.truncation = true;
            signed(&mut reply)
        }
        _ => whole,
    }
}

/// The reply to an update, with that code, and nothing else: unsigned.
pub fn replied(message: &Message, code: ResponseCode) -> Message {
    reply_to(message, code)
}

/// The records a key changed, by their name in lower case.
pub type Store = BTreeMap<Name, Vec<Record>>;

/// An update, read: its zone, what must hold before it, and what it changes.
pub struct Update<'a> {
    pub zone: Name,
    pub prerequisites: &'a [Record],
    pub changes: &'a [Record],
}

impl<'a> Update<'a> {
    /// Reads an update: a message RFC 2136 doesn't allow is `FORMERR`, and a record of a
    /// name outside the update's zone is `NOTZONE`.
    pub fn read(message: &'a Message) -> Result<Self, ResponseCode> {
        if message.metadata.op_code != OpCode::Update || message.queries.len() != 1 {
            return Err(ResponseCode::FormErr);
        }
        // The zone section is one question, as just checked.
        let zone = &message.queries[0];
        if zone.query_type() != RecordType::SOA || zone.query_class() != DNSClass::IN {
            return Err(ResponseCode::FormErr);
        }
        let update = Self {
            zone: zone.name().to_lowercase(),
            prerequisites: &message.answers,
            changes: &message.authorities,
        };
        for record in update.prerequisites.iter().chain(update.changes) {
            if !update.zone.zone_of(&record.name.to_lowercase()) {
                return Err(ResponseCode::NotZone);
            }
        }
        for record in update.prerequisites {
            let empty = matches!(record.data, RData::Update0(_));
            let allowed = match record.dns_class {
                DNSClass::ANY | DNSClass::NONE => empty,
                DNSClass::IN => !empty,
                _ => false,
            };
            if !allowed || record.ttl != 0 {
                return Err(ResponseCode::FormErr);
            }
        }
        // A delete's TTL is not checked to be 0: `apply` reads no TTL of a delete, so one of
        // another TTL deletes the same. Of the meta types only ANY is refused: another has no
        // data hickory reads, and the key's grant still holds the name and type an addition has.
        for record in update.changes {
            let empty = matches!(record.data, RData::Update0(_));
            let kind = record.record_type();
            let allowed = match record.dns_class {
                DNSClass::IN => !empty && kind != RecordType::ANY,
                DNSClass::ANY => empty,
                DNSClass::NONE => !empty,
                _ => false,
            };
            if !allowed {
                return Err(ResponseCode::FormErr);
            }
        }
        Ok(update)
    }

    /// Every name it is about, with the type of each record: what a key's permission must
    /// hold all of.
    pub fn touched(&self) -> Vec<(Name, RecordType)> {
        self.prerequisites
            .iter()
            .chain(self.changes)
            .map(|record| (record.name.to_lowercase(), record.record_type()))
            .collect()
    }

    /// Whether what must hold before the update does, in the records of the key: the code of
    /// the first that doesn't, as RFC 4703's conflict checks ask them.
    pub fn holds(&self, store: &Store) -> Result<(), ResponseCode> {
        let none = Vec::new();
        // The records of one name and type that are asked as a set, value for value.
        let mut sets: BTreeMap<(Name, RecordType), Vec<&RData>> = BTreeMap::new();
        for record in self.prerequisites {
            let name = record.name.to_lowercase();
            let has = store.get(&name).unwrap_or(&none);
            let kind = record.record_type();
            let of_type = has.iter().any(|other| other.record_type() == kind);
            match (record.dns_class, kind) {
                (DNSClass::ANY, RecordType::ANY) if has.is_empty() => {
                    return Err(ResponseCode::NXDomain);
                }
                (DNSClass::ANY, RecordType::ANY) => {}
                (DNSClass::ANY, _) if !of_type => return Err(ResponseCode::NXRRSet),
                (DNSClass::NONE, RecordType::ANY) if !has.is_empty() => {
                    return Err(ResponseCode::YXDomain);
                }
                (DNSClass::NONE, RecordType::ANY) => {}
                (DNSClass::NONE, _) if of_type => return Err(ResponseCode::YXRRSet),
                (DNSClass::IN, _) => sets.entry((name, kind)).or_default().push(&record.data),
                _ => {}
            }
        }
        for ((name, kind), wanted) in sets {
            let has: BTreeSet<String> = store
                .get(&name)
                .unwrap_or(&none)
                .iter()
                .filter(|record| record.record_type() == kind)
                .map(|record| record.data.to_string())
                .collect();
            let wanted: BTreeSet<String> = wanted.iter().map(ToString::to_string).collect();
            if has != wanted {
                return Err(ResponseCode::NXRRSet);
            }
        }
        Ok(())
    }

    /// Makes the changes, and returns the names whose records are others than before.
    pub fn apply(&self, store: &mut Store) -> BTreeSet<Name> {
        let mut changed = BTreeSet::new();
        for record in self.changes {
            let name = record.name.to_lowercase();
            let kind = record.record_type();
            let has = store.entry(name.clone()).or_default();
            let before = has.len();
            match record.dns_class {
                DNSClass::IN => {
                    if !has.iter().any(|other| other.data == record.data) {
                        // The TTL sent is not kept: what is written has its own.
                        has.push(Record::from_rdata(name.clone(), 0, record.data.clone()));
                    }
                }
                DNSClass::ANY if kind == RecordType::ANY => has.clear(),
                DNSClass::ANY => has.retain(|other| other.record_type() != kind),
                _ => has.retain(|other| other.data != record.data),
            }
            if has.len() != before {
                changed.insert(name.clone());
            }
            if has.is_empty() {
                store.remove(&name);
            }
        }
        changed
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use hickory_proto::op::Query;

    use super::*;

    pub fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    /// An update of a zone, with those prerequisites and those changes, each written as
    /// `class name type data`: `in`, `any` or `none`, and no data where there is none.
    pub fn update(zone: &str, prerequisites: &[&str], changes: &[&str]) -> Message {
        let mut message = Message::new(9, MessageType::Query, OpCode::Update);
        message.add_query(Query::query(name(zone), RecordType::SOA));
        let record = |text: &str| {
            let mut parts = text.splitn(4, ' ');
            let (class, owner, kind) = (
                parts.next().unwrap(),
                name(parts.next().unwrap()),
                parts.next().unwrap(),
            );
            let data = parts.next();
            let kind: RecordType = kind.parse().unwrap();
            let rdata = match data {
                None => RData::Update0(kind),
                Some(data) => match kind {
                    RecordType::A => RData::A(hickory_proto::rr::rdata::A(data.parse().unwrap())),
                    RecordType::AAAA => {
                        RData::AAAA(hickory_proto::rr::rdata::AAAA(data.parse().unwrap()))
                    }
                    _ => RData::TXT(
                        hickory_proto::rr::rdata::TXT::try_new(
                            [data.as_bytes().to_vec()].into_iter(),
                        )
                        .unwrap(),
                    ),
                },
            };
            let mut record = Record::from_rdata(owner, 0, rdata);
            record.dns_class = match class {
                "any" => DNSClass::ANY,
                "none" => DNSClass::NONE,
                _ => DNSClass::IN,
            };
            if class == "in" && data.is_some() {
                record.ttl = 300;
            }
            record
        };
        message.answers = prerequisites
            .iter()
            .map(|text| {
                let mut r = record(text);
                r.ttl = 0;
                r
            })
            .collect();
        message.authorities = changes.iter().map(|text| record(text)).collect();
        message
    }

    /// A message as a client sends it signed with a key, at that second.
    pub fn signed_by(message: &Message, key: &Key, at: u64) -> Vec<u8> {
        let mut message = message.clone();
        let (record, _) = key.signer.sign_message(&message, at).unwrap();
        message.set_signature(record);
        message.to_vec().unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::testing::{name, signed_by, update};
    use super::*;

    fn told(store: &Store) -> Vec<String> {
        store
            .values()
            .flatten()
            .map(|record| format!("{} {} {}", record.name, record.record_type(), record.data))
            .collect()
    }

    #[test]
    fn an_update_adds_and_deletes_records_as_it_says() {
        let mut store = Store::new();
        let message = update(
            "example.com.",
            &[],
            &[
                "in NAS.example.com. A 192.0.2.1",
                "in nas.example.com. A 192.0.2.1",
                "in nas.example.com. AAAA 2001:db8::1",
                "in nas.example.com. TXT one",
            ],
        );
        let changed = Update::read(&message).unwrap().apply(&mut store);
        assert_eq!(changed.len(), 1);
        assert_eq!(
            told(&store),
            [
                "nas.example.com. A 192.0.2.1",
                "nas.example.com. AAAA 2001:db8::1",
                "nas.example.com. TXT one"
            ],
            "the same twice is once"
        );

        let message = update(
            "example.com.",
            &[],
            &[
                "any nas.example.com. A",
                "none nas.example.com. TXT one",
                "none nas.example.com. TXT other",
            ],
        );
        Update::read(&message).unwrap().apply(&mut store);
        assert_eq!(told(&store), ["nas.example.com. AAAA 2001:db8::1"]);
        let message = update("example.com.", &[], &["any nas.example.com. ANY"]);
        assert_eq!(Update::read(&message).unwrap().apply(&mut store).len(), 1);
        assert!(store.is_empty());
        // What changes nothing changed nothing.
        assert!(Update::read(&message).unwrap().apply(&mut store).is_empty());
    }

    #[test]
    fn what_must_hold_before_an_update_is_checked_against_the_keys_records() {
        let mut store = Store::new();
        Update::read(&update(
            "example.com.",
            &[],
            &[
                "in pc.example.com. A 192.0.2.5",
                "in pc.example.com. TXT id-1",
            ],
        ))
        .unwrap()
        .apply(&mut store);
        let code = |prerequisites: &[&str]| {
            Update::read(&update("example.com.", prerequisites, &[]))
                .unwrap()
                .holds(&store)
                .err()
        };
        assert_eq!(
            code(&["none pc.example.com. ANY"]),
            Some(ResponseCode::YXDomain),
            "the name is in use"
        );
        assert_eq!(code(&["none other.example.com. ANY"]), None);
        assert_eq!(
            code(&["any other.example.com. ANY"]),
            Some(ResponseCode::NXDomain)
        );
        assert_eq!(code(&["any pc.example.com. ANY"]), None);
        assert_eq!(
            code(&["any pc.example.com. AAAA"]),
            Some(ResponseCode::NXRRSet)
        );
        assert_eq!(
            code(&["none pc.example.com. A"]),
            Some(ResponseCode::YXRRSet)
        );
        assert_eq!(
            code(&["in pc.example.com. TXT id-1"]),
            None,
            "the records of the one that made it"
        );
        assert_eq!(
            code(&["in pc.example.com. TXT id-2"]),
            Some(ResponseCode::NXRRSet),
            "of another's"
        );
    }

    #[test]
    fn what_rfc_2136_does_not_allow_is_refused_before_anything_changes() {
        let read = |message: &Message| Update::read(message).err();
        assert_eq!(
            read(&update(
                "example.com.",
                &[],
                &["in nas.example.org. A 192.0.2.1"]
            )),
            Some(ResponseCode::NotZone)
        );
        assert_eq!(
            read(&update("example.com.", &["any nas.example.org. ANY"], &[])),
            Some(ResponseCode::NotZone)
        );
        assert_eq!(
            read(&update("example.com.", &[], &["in nas.example.com. A"])),
            Some(ResponseCode::FormErr),
            "an addition without data"
        );
        assert_eq!(
            read(&update(
                "example.com.",
                &[],
                &["any nas.example.com. A 192.0.2.1"]
            )),
            Some(ResponseCode::FormErr)
        );
        let mut two = update("example.com.", &[], &[]);
        two.add_query(two.queries[0].clone());
        assert_eq!(read(&two), Some(ResponseCode::FormErr));
        let touched = Update::read(&update(
            "example.com.",
            &["none A.example.com. ANY"],
            &["in a.example.com. A 192.0.2.1"],
        ))
        .unwrap()
        .touched();
        assert_eq!(
            touched,
            [
                (name("a.example.com."), RecordType::ANY),
                (name("a.example.com."), RecordType::A)
            ]
        );
    }

    #[test]
    fn a_message_is_believed_by_its_key_its_signature_and_its_time() {
        let keys = [
            Key::new("nas", b"0123456789abcdef0123456789abcdef".to_vec()).unwrap(),
            Key::new("vps.", b"another-secret-of-thirty-two-byte".to_vec()).unwrap(),
        ];
        let message = update("example.com.", &[], &["in nas.example.com. A 192.0.2.1"]);
        let now = 1_800_000_000;
        let bytes = signed_by(&message, &keys[1], now);
        let read = Message::from_vec(&bytes).unwrap();
        let Signed::By(at, mac) = signed(&bytes, &read, &keys, now + 200) else {
            panic!("not believed")
        };
        assert_eq!(at, 1);

        // The answer is signed over the request's signature: the client's own check takes it.
        let reply = sign(
            &replied(&read, ResponseCode::NoError),
            &keys[1],
            mac,
            now,
            None,
        );
        let reply = Message::from_vec(&reply).unwrap();
        assert_eq!(reply.signature.as_ref().unwrap().name, name("vps."));

        let error = |bytes: &[u8], keys: &[Key], now: u64| match signed(
            bytes,
            &Message::from_vec(bytes).unwrap(),
            keys,
            now,
        ) {
            Signed::Refused(reply) => {
                let reply = Message::from_vec(&reply).unwrap();
                format!(
                    "{:?} {:?}",
                    reply.metadata.response_code,
                    reply
                        .signature
                        .as_ref()
                        .and_then(|signature| signature.data.error)
                )
            }
            Signed::By(..) => "believed".to_string(),
            Signed::No => "unsigned".to_string(),
        };
        assert_eq!(
            error(&bytes, &keys[..1], now),
            "NotAuth Some(BadKey)",
            "a key that is not known"
        );
        let other = [
            keys[0].clone(),
            Key::new("vps", b"a-secret-that-is-not-the-clients".to_vec()).unwrap(),
        ];
        assert_eq!(error(&bytes, &other, now), "NotAuth Some(BadSig)");
        assert_eq!(
            error(&bytes, &keys, now + 301),
            "NotAuth Some(BadTime)",
            "clocks more than five minutes apart"
        );
        assert_eq!(error(&bytes, &keys, now - 301), "NotAuth Some(BadTime)");
        assert_eq!(error(&message.to_vec().unwrap(), &keys, now), "unsigned");
    }

    /// A key of that name and secret, signing with that algorithm and fudge, as a client's.
    fn client(name: &str, secret: &[u8], algorithm: TsigAlgorithm, fudge: u16) -> Key {
        let name = super::testing::name(name);
        let signer = TSigner::new(secret.to_vec(), algorithm, name.clone(), fudge).unwrap();
        Key { name, signer }
    }

    #[test]
    fn a_signature_is_believed_within_the_clients_fudge_and_five_minutes_at_most() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let keys = [Key::new("nas", secret.to_vec()).unwrap()];
        let now: u64 = 1_800_000_000;
        let believed = |fudge: u16, at: u64| {
            let sender = client("nas.", secret, TsigAlgorithm::HmacSha256, fudge);
            let message = update("home.arpa.", &[], &["in x.home.arpa. TXT a"]);
            let bytes = signed_by(&message, &sender, at);
            let request = Message::from_vec(&bytes).unwrap();
            matches!(signed(&bytes, &request, &keys, now), Signed::By(..))
        };
        assert!(believed(60, now - 60), "the edge is in");
        assert!(believed(60, now + 60));
        assert!(!believed(60, now - 61));
        assert!(!believed(60, now + 61));
        assert!(
            believed(65535, now - 300),
            "five minutes, whatever the fudge"
        );
        assert!(!believed(65535, now - 301));
        assert!(!believed(65535, now - 3600));
    }

    #[test]
    fn badtime_is_signed_with_the_clients_time_and_the_resolvers_as_other_data() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let keys = [Key::new("nas", secret.to_vec()).unwrap()];
        let sender = client("nas.", secret, TsigAlgorithm::HmacSha256, 123);
        let now: u64 = 1_800_000_000;
        for off in [-3600_i64, 3600] {
            let at = now.checked_add_signed(off).unwrap();
            let message = update("home.arpa.", &[], &["in x.home.arpa. TXT a"]);
            let bytes = signed_by(&message, &sender, at);
            let request = Message::from_vec(&bytes).unwrap();
            let request_mac = request.signature.as_ref().unwrap().data.mac.clone();
            let Signed::Refused(reply) = signed(&bytes, &request, &keys, now) else {
                panic!("{off}: believed")
            };
            let mut reply = Message::from_vec(&reply).unwrap();
            assert_eq!(reply.metadata.response_code, ResponseCode::NotAuth);
            let tsig = reply.signature.take().unwrap().data;
            assert_eq!(tsig.error, Some(TsigError::BadTime), "{off}");
            assert_eq!(tsig.time, at, "{off}: the client's time");
            assert_eq!(tsig.fudge, 123, "{off}: the client's fudge");
            assert_eq!(
                tsig.other,
                now.to_be_bytes()[2..],
                "{off}: the resolver's time"
            );
            // The MAC, made again as the client checks it: over the request's.
            let stub = TSIG::new(
                tsig.algorithm.clone(),
                tsig.time,
                tsig.fudge,
                Vec::new(),
                tsig.oid,
                tsig.error,
                tsig.other.clone(),
            );
            let tbs = sender
                .signer
                .encode_response_tbs(&request_mac, &reply.to_vec().unwrap(), &stub)
                .unwrap();
            assert_eq!(tsig.mac, sender.signer.sign(&tbs).unwrap(), "{off}");
        }
    }

    #[test]
    fn badkey_and_badsig_carry_no_mac_and_the_signature_is_checked_before_the_time() {
        let secret = b"0123456789abcdef0123456789abcdef";
        let keys = [Key::new("nas", secret.to_vec()).unwrap()];
        let now = 1_800_000_000;
        let message = update("example.com.", &[], &["in nas.example.com. A 192.0.2.1"]);
        let refusal =
            |bytes: &[u8]| match signed(bytes, &Message::from_vec(bytes).unwrap(), &keys, now) {
                Signed::Refused(reply) => {
                    let reply = Message::from_vec(&reply).unwrap();
                    let tsig = reply.signature.unwrap().data;
                    assert!(tsig.mac.is_empty(), "{:?} is signed", tsig.error);
                    (reply.metadata.response_code, tsig.error)
                }
                _ => panic!("not refused"),
            };
        let sha512 = client("nas.", secret, TsigAlgorithm::HmacSha512, 300);
        assert_eq!(
            refusal(&signed_by(&message, &sha512, now)),
            (ResponseCode::NotAuth, Some(TsigError::BadKey)),
            "a known name of another algorithm"
        );
        let other = client(
            "nas.",
            b"another secret, of 32 bytes ....",
            TsigAlgorithm::HmacSha256,
            300,
        );
        assert_eq!(
            refusal(&signed_by(&message, &other, now - 3600)),
            (ResponseCode::NotAuth, Some(TsigError::BadSig)),
            "a wrong secret an hour off"
        );
        assert_eq!(
            refusal(&signed_by(&message, &other, now)),
            (ResponseCode::NotAuth, Some(TsigError::BadSig))
        );
        // A MAC cut to half its length is a wrong one.
        let mut cut = message.clone();
        let (mut record, _) = keys[0].signer.sign_message(&cut, now).unwrap();
        let half = record.data.mac.len() / 2;
        record.data.mac.truncate(half);
        cut.set_signature(record);
        assert_eq!(
            refusal(&cut.to_vec().unwrap()),
            (ResponseCode::NotAuth, Some(TsigError::BadSig))
        );
    }

    #[test]
    fn a_signed_answer_with_a_long_key_name_stays_within_the_limit() {
        let long = format!("{}.{}.{}", "k".repeat(60), "e".repeat(60), "y".repeat(60));
        let key = Key::new(&long, b"0123456789abcdef0123456789abcdef".to_vec()).unwrap();
        let mut reply = replied(&update("example.com.", &[], &[]), ResponseCode::NoError);
        let owner = name("_acme-challenge.nas.example.com.");
        let mut truncated = Vec::new();
        for i in 0..40 {
            let text = format!("value number {i}, long enough");
            reply.add_answer(Record::from_rdata(
                owner.clone(),
                60,
                RData::TXT(
                    hickory_proto::rr::rdata::TXT::try_new([text.into_bytes()].into_iter())
                        .unwrap(),
                ),
            ));
            let bytes = sign(&reply, &key, vec![1; 32], 1_800_000_000, Some(512));
            assert!(
                bytes.len() <= 512,
                "{} answers: {} bytes",
                i + 1,
                bytes.len()
            );
            let read = Message::from_vec(&bytes).unwrap();
            assert!(read.signature.is_some());
            truncated.push(read.metadata.truncation);
        }
        assert!(!truncated[0], "one answer fits");
        assert!(truncated[39], "forty don't");
    }

    #[test]
    fn a_zone_section_not_of_soa_is_formerr_and_changes_apply_in_order() {
        let mut message = update("example.com.", &[], &["in x.example.com. TXT x"]);
        message.queries[0].set_query_type(RecordType::A);
        assert_eq!(Update::read(&message).err(), Some(ResponseCode::FormErr));

        let mut store = Store::new();
        let message = update(
            "example.com.",
            &[],
            &[
                "in x.example.com. TXT old",
                "any x.example.com. TXT",
                "in x.example.com. TXT new",
            ],
        );
        Update::read(&message).unwrap().apply(&mut store);
        assert_eq!(told(&store), ["x.example.com. TXT new"]);
    }

    #[test]
    fn a_prerequisite_with_a_ttl_is_formerr_and_a_value_set_is_compared_whole() {
        let mut store = Store::new();
        Update::read(&update(
            "example.com.",
            &[],
            &["in printer.example.com. A 192.168.1.30"],
        ))
        .unwrap()
        .apply(&mut store);
        let code = |prerequisites: &[&str]| {
            Update::read(&update("example.com.", prerequisites, &[]))
                .unwrap()
                .holds(&store)
                .err()
        };
        assert_eq!(code(&["in printer.example.com. A 192.168.1.30"]), None);
        assert_eq!(
            code(&[
                "in printer.example.com. A 192.168.1.30",
                "in printer.example.com. A 192.168.1.31"
            ]),
            Some(ResponseCode::NXRRSet),
            "exactly those two, when one is there"
        );
        let mut message = update("example.com.", &["any printer.example.com. A"], &[]);
        message.answers[0].ttl = 60;
        assert_eq!(Update::read(&message).err(), Some(ResponseCode::FormErr));
    }

    #[test]
    fn any_update_read_is_applied_within_its_zone_and_without_a_panic() {
        // Bytes as a fuzzer makes them, the same at each run: a xorshift of a fixed seed.
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        let mut below = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % bound as u64) as usize
        };
        let seeds: Vec<Vec<u8>> = [
            update(
                "example.com.",
                &["none a.example.com. ANY"],
                &["in a.example.com. A 192.0.2.1", "in b.example.com. TXT x"],
            ),
            update(
                "example.com.",
                &["in a.example.com. A 192.0.2.1"],
                &["any a.example.com. A", "none b.example.com. TXT x"],
            ),
            update("example.com.", &[], &["any a.example.com. ANY"]),
        ]
        .iter()
        .map(|message| message.to_vec().unwrap())
        .collect();
        let zone = name("example.com.");
        let mut store = Store::new();
        let mut read = 0;
        for round in 0..20_000 {
            let mut bytes = seeds[round % seeds.len()].clone();
            if below(3) == 0 {
                bytes.truncate(below(bytes.len() + 1));
            }
            for _ in 0..below(6) {
                let at = below(bytes.len().max(1));
                if let Some(byte) = bytes.get_mut(at) {
                    *byte = below(256) as u8;
                }
            }
            let Ok(message) = Message::from_vec(&bytes) else {
                continue;
            };
            let Ok(update) = Update::read(&message) else {
                continue;
            };
            read += 1;
            let _ = update.holds(&store);
            let changed = update.apply(&mut store);
            // What it changed is of its zone, whatever the bytes were.
            for name in &changed {
                assert!(update.zone.zone_of(name), "{name} of {}", update.zone);
            }
            store.retain(|name, _| zone.zone_of(name));
        }
        assert!(read > 1000, "only {read} updates were read");
    }
}
