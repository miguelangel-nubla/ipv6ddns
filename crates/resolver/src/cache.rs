//! The cache of what upstream answered: each answer for as long as its records say, and
//! never across a restart.

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

/// The longest an answer with records is kept, and one without.
const LONGEST: u32 = 86400;
const LONGEST_WITHOUT: u32 = 3600;

/// What tells one answer from another: the same name and type asked with the DO or CD bit,
/// or without the RD bit, is another answer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct Key {
    name: Name,
    kind: RecordType,
    class: DNSClass,
    dnssec_ok: bool,
    checking_disabled: bool,
    recursion_desired: bool,
}

struct Kept {
    answer: Message,
    since: Instant,
    seconds: u32,
    /// When it was last asked for, in the order of the asking.
    used: u64,
}

pub struct Cache {
    size: usize,
    kept: HashMap<Key, Kept>,
    /// By when each was last asked for: the first is the one to drop.
    order: BTreeMap<u64, Key>,
    uses: u64,
}

/// How long an answer may be kept: none, of one that is never kept.
fn lifetime(answer: &Message) -> Option<u32> {
    if answer.metadata.truncation {
        return None;
    }
    let code = answer.metadata.response_code;
    let seconds = if code == ResponseCode::NoError && !answer.answers.is_empty() {
        // The shortest of its records' TTLs.
        let all = answer
            .answers
            .iter()
            .chain(&answer.authorities)
            .chain(&answer.additionals);
        all.map(|record| record.ttl).min()?.min(LONGEST)
    } else if code == ResponseCode::NoError || code == ResponseCode::NXDomain {
        // No such name, or no data, as RFC 2308 says: for the TTL of the SOA that comes with
        // it or that SOA's minimum, whichever is lower. Without one, there is no time to
        // keep it for.
        answer
            .authorities
            .iter()
            .find_map(|record| match &record.data {
                RData::SOA(soa) => Some(record.ttl.min(soa.minimum)),
                _ => None,
            })?
            .min(LONGEST_WITHOUT)
    } else {
        // A failure is asked again.
        return None;
    };
    (seconds > 0).then_some(seconds)
}

impl Cache {
    /// A cache of that many answers: of none, it keeps nothing.
    pub fn new(size: usize) -> Self {
        Self {
            size,
            kept: HashMap::new(),
            order: BTreeMap::new(),
            uses: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.kept.len()
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    fn key(question: &Message) -> Option<Key> {
        let query: &Query = question.queries.first()?;
        Some(Key {
            name: query.name().to_lowercase(),
            kind: query.query_type(),
            class: query.query_class(),
            dnssec_ok: question
                .edns
                .as_ref()
                .is_some_and(|edns| edns.flags().dnssec_ok),
            checking_disabled: question.metadata.checking_disabled,
            recursion_desired: question.metadata.recursion_desired,
        })
    }

    /// The answer kept of a question, as upstream would answer it now: its TTLs less the
    /// seconds it was kept, and never under one.
    pub fn get(&mut self, question: &Message, now: Instant) -> Option<Message> {
        let key = Self::key(question)?;
        let kept = self.kept.get_mut(&key)?;
        let elapsed =
            u32::try_from(now.saturating_duration_since(kept.since).as_secs()).unwrap_or(u32::MAX);
        if elapsed >= kept.seconds {
            let used = kept.used;
            self.kept.remove(&key);
            self.order.remove(&used);
            return None;
        }
        self.uses += 1;
        self.order.remove(&kept.used);
        kept.used = self.uses;
        self.order.insert(self.uses, key);
        let mut answer = kept.answer.clone();
        for record in answer
            .answers
            .iter_mut()
            .chain(&mut answer.authorities)
            .chain(&mut answer.additionals)
        {
            record.ttl = record.ttl.saturating_sub(elapsed).max(1);
        }
        // No such name, or no data, is told for as long as it is kept, as its SOA says.
        if answer.answers.is_empty() {
            let left = (kept.seconds - elapsed).max(1);
            for record in &mut answer.authorities {
                if record.record_type() == RecordType::SOA {
                    record.ttl = left;
                }
            }
        }
        Some(answer)
    }

    /// Keeps what upstream answered to a question, when it may be kept. One that is full drops
    /// the answer that was asked for longest ago.
    pub fn put(&mut self, question: &Message, answer: &Message, now: Instant) {
        let (Some(key), Some(seconds)) = (Self::key(question), lifetime(answer)) else {
            return;
        };
        if self.size == 0 {
            return;
        }
        if let Some(before) = self.kept.remove(&key) {
            self.order.remove(&before.used);
        }
        while self.kept.len() >= self.size {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            self.kept.remove(&oldest);
        }
        self.uses += 1;
        self.order.insert(self.uses, key.clone());
        self.kept.insert(
            key,
            Kept {
                answer: answer.clone(),
                since: now,
                seconds,
                used: self.uses,
            },
        );
    }

    /// Drops what is over, so that the count is of what would be answered. It returns when the
    /// next ends: for whoever counts, not for the answers, which are checked when asked.
    pub fn sweep(&mut self, now: Instant) -> Option<Duration> {
        let over: Vec<Key> = self
            .kept
            .iter()
            .filter(|(_, kept)| {
                now.saturating_duration_since(kept.since).as_secs() >= u64::from(kept.seconds)
            })
            .map(|(key, _)| key.clone())
            .collect();
        for key in over {
            if let Some(kept) = self.kept.remove(&key) {
                self.order.remove(&kept.used);
            }
        }
        self.kept
            .values()
            .map(|kept| {
                (kept.since + Duration::from_secs(u64::from(kept.seconds)))
                    .saturating_duration_since(now)
            })
            .min()
    }
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{Edns, MessageType, OpCode};
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::{A, SOA};

    use super::*;

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn question(asked: &str) -> Message {
        let mut message = Message::new(1, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = true;
        message.add_query(Query::query(name(asked), RecordType::A));
        message
    }

    fn answer(asked: &str, ttl: u32) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.add_answer(Record::from_rdata(
            name(asked),
            ttl,
            RData::A(A("203.0.113.9".parse().unwrap())),
        ));
        message
    }

    fn nothing(code: ResponseCode, soa: Option<(u32, u32)>) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        message.metadata.response_code = code;
        if let Some((ttl, minimum)) = soa {
            message.authorities.push(Record::from_rdata(
                name("example.org."),
                ttl,
                RData::SOA(SOA::new(name("ns."), name("h."), 1, 2, 3, 4, minimum)),
            ));
        }
        message
    }

    #[test]
    fn an_answer_is_kept_for_as_long_as_its_records_say() {
        let mut cache = Cache::new(10);
        let now = Instant::now();
        cache.put(
            &question("www.example.org."),
            &answer("www.example.org.", 300),
            now,
        );
        let after = |cache: &mut Cache, seconds: u64| {
            cache
                .get(
                    &question("WWW.example.org."),
                    now + Duration::from_secs(seconds),
                )
                .map(|answer| answer.answers[0].ttl)
        };
        assert_eq!(after(&mut cache, 0), Some(300));
        assert_eq!(
            after(&mut cache, 100),
            Some(200),
            "less the time it was kept"
        );
        assert_eq!(after(&mut cache, 299), Some(1));
        assert_eq!(after(&mut cache, 300), None);
        assert!(cache.is_empty(), "what is over is dropped");
        cache.put(
            &question("www.example.org."),
            &answer("www.example.org.", 7 * 86400),
            now,
        );
        assert_eq!(
            after(&mut cache, 86399),
            Some(6 * 86400 + 1),
            "a day at the most"
        );
        assert_eq!(after(&mut cache, 86400), None);
    }

    #[test]
    fn no_such_name_is_kept_as_its_soa_says_and_a_failure_never() {
        let now = Instant::now();
        let kept = |answer: &Message| {
            let mut cache = Cache::new(10);
            cache.put(&question("x.example.org."), answer, now);
            cache.sweep(now).map(|left| left.as_secs())
        };
        assert_eq!(
            kept(&nothing(ResponseCode::NXDomain, Some((900, 300)))),
            Some(300)
        );
        assert_eq!(
            kept(&nothing(ResponseCode::NoError, Some((60, 300)))),
            Some(60)
        );
        assert_eq!(
            kept(&nothing(ResponseCode::NXDomain, Some((86400, 86400)))),
            Some(3600),
            "an hour at the most"
        );
        assert_eq!(
            kept(&nothing(ResponseCode::NoError, None)),
            None,
            "no data without an SOA has no time"
        );
        assert_eq!(kept(&nothing(ResponseCode::ServFail, Some((60, 60)))), None);
        assert_eq!(kept(&nothing(ResponseCode::Refused, None)), None);
        assert_eq!(kept(&answer("x.example.org.", 0)), None);
        let mut cut = answer("x.example.org.", 300);
        cut.metadata.truncation = true;
        assert_eq!(kept(&cut), None);
    }

    #[test]
    fn the_bits_of_a_question_tell_answers_apart_and_a_full_cache_drops_the_least_asked() {
        let now = Instant::now();
        let mut cache = Cache::new(2);
        let plain = question("a.example.org.");
        let mut with_do = question("a.example.org.");
        let mut edns = Edns::new();
        edns.set_dnssec_ok(true);
        with_do.set_edns(edns);
        cache.put(&plain, &answer("a.example.org.", 300), now);
        assert!(cache.get(&with_do, now).is_none());
        let mut no_rd = question("a.example.org.");
        no_rd.metadata.recursion_desired = false;
        assert!(cache.get(&no_rd, now).is_none());
        let mut with_cd = question("a.example.org.");
        with_cd.metadata.checking_disabled = true;
        assert!(
            cache.get(&with_cd, now).is_none(),
            "CD is an entry of its own"
        );

        cache.put(
            &question("b.example.org."),
            &answer("b.example.org.", 300),
            now,
        );
        assert!(cache.get(&plain, now).is_some(), "a is asked for again");
        cache.put(
            &question("c.example.org."),
            &answer("c.example.org.", 300),
            now,
        );
        assert_eq!(cache.len(), 2);
        assert!(
            cache.get(&question("b.example.org."), now).is_none(),
            "b was asked for longest ago"
        );
        assert!(
            cache.get(&plain, now).is_some()
                && cache.get(&question("c.example.org."), now).is_some()
        );

        let mut none = Cache::new(0);
        none.put(&plain, &answer("a.example.org.", 300), now);
        assert!(none.is_empty());
    }

    #[test]
    fn no_such_name_is_told_with_its_soa_at_the_time_left() {
        let now = Instant::now();
        let mut cache = Cache::new(10);
        cache.put(
            &question("x.example.org."),
            &nothing(ResponseCode::NXDomain, Some((900, 300))),
            now,
        );
        cache.put(
            &question("y.example.org."),
            &nothing(ResponseCode::NoError, Some((60, 300))),
            now,
        );
        let mut soa_ttl = |asked: &str, seconds: u64| {
            cache
                .get(&question(asked), now + Duration::from_secs(seconds))
                .map(|answer| answer.authorities[0].ttl)
        };
        assert_eq!(
            soa_ttl("x.example.org.", 0),
            Some(300),
            "the minimum, not 900"
        );
        assert_eq!(soa_ttl("x.example.org.", 100), Some(200));
        assert_eq!(soa_ttl("x.example.org.", 299), Some(1), "never 0");
        assert_eq!(soa_ttl("x.example.org.", 300), None);
        assert_eq!(soa_ttl("y.example.org.", 0), Some(60), "no data, as kept");
        assert_eq!(soa_ttl("y.example.org.", 59), Some(1));
    }
}
