//! The cache of what upstream answered: each answer for as long as its records say, and
//! never across a restart. An answer asked near its end is told to be asked again before it
//! ends, and one that has ended may be kept a while longer, stale, for when upstream fails
//! (RFC 8767).

use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, RecordType};

/// The longest an answer with records is kept, and one without.
const LONGEST: u32 = 86400;
const LONGEST_WITHOUT: u32 = 3600;
/// The TTL of a stale answer, as RFC 8767 recommends.
pub const STALE_TTL: u32 = 30;
/// An answer is asked again before it ends when it is asked in the last tenth of its TTL, and
/// that TTL is this long at the least: of a shorter one, the asking would be most of it.
const PREFETCH_LEAST: u32 = 10;
/// The bytes of the answers kept, all told, are `size` times these at the most, and these at the
/// least: an answer may be as long as 64 KiB, so a cache of many is bounded by its bytes too.
const BYTES_EACH: usize = 4096;
const BYTES_LEAST: usize = 1 << 20;

/// When a stale answer is told.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum StaleAnswer {
    /// When upstream fails, or is slower than the client's time.
    #[default]
    OnFailure,
    /// At once, while upstream is asked again behind it.
    AtOnce,
}

/// How a cache keeps its answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// How many answers it keeps, the stale with the rest: of none, it keeps nothing.
    pub size: usize,
    /// Whether an answer asked in the last tenth of its TTL is asked again before it ends.
    pub prefetch: bool,
    /// How long an answer with records is kept after it ends, stale: of none, not at all.
    pub keep: Duration,
    pub answer: StaleAnswer,
    /// The TTL a stale answer is told with, in seconds.
    pub stale_ttl: u32,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            size: 10000,
            prefetch: true,
            keep: Duration::from_secs(86400),
            answer: StaleAnswer::OnFailure,
            stale_ttl: STALE_TTL,
        }
    }
}

/// What the cache has of a question.
#[derive(Debug)]
pub enum Hit {
    /// An answer that has not ended, with its TTLs less the time it was kept. `refresh`, when
    /// it is to be asked again now, behind it: it is told once until it is put or let go.
    Fresh { answer: Message, refresh: bool },
    /// An answer that has ended and is kept stale, with its TTLs at 30 seconds. `refresh` as
    /// above, of one told at once.
    Stale { answer: Message, refresh: bool },
}

/// What tells one answer from another: the same name and type asked with the DO or CD bit,
/// or without the RD bit, is another answer. The AD bit is not: an answer with AD is served to a
/// client that asked without it, which ignores it, and one without AD to a client that asked with
/// it until it is asked again.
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
    /// What sets it apart among those that end at the same time.
    serial: u64,
    /// Whether it is being asked again.
    refreshing: bool,
    /// Whether it has records of the type asked: an answer that there is no such name, or
    /// no data, is never kept stale, nor is one of a CNAME that leads to either.
    positive: bool,
    /// Its length on the wire.
    bytes: usize,
}

impl Kept {
    fn end(&self) -> Instant {
        self.since + Duration::from_secs(u64::from(self.seconds))
    }
}

pub struct Cache {
    policy: Policy,
    kept: HashMap<Key, Kept>,
    /// By when each was last asked for: the first is the one to drop.
    order: BTreeMap<u64, Key>,
    /// By when each ends: the first that has ended is dropped before any other.
    ends: BTreeMap<(Instant, u64), Key>,
    uses: u64,
    /// The bytes of all that is kept.
    bytes: usize,
}

/// Whether an answer has records of the type asked. The record of that type is at the end of
/// a chain of CNAMEs, so the type alone is looked at; an RRSIG is no data of another type.
fn positive(answer: &Message, kind: RecordType) -> bool {
    answer.metadata.response_code == ResponseCode::NoError
        && answer
            .answers
            .iter()
            .any(|record| kind == RecordType::ANY || record.record_type() == kind)
}

/// Whether upstream answered at all: no such name, no data or records, whole. A failure or a
/// truncated answer says nothing of the name.
fn answered(answer: &Message) -> bool {
    !answer.metadata.truncation
        && matches!(
            answer.metadata.response_code,
            ResponseCode::NoError | ResponseCode::NXDomain
        )
}

/// How long an answer may be kept: none, of one that is never kept.
fn lifetime(answer: &Message, positive: bool) -> Option<u32> {
    if answer.metadata.truncation {
        return None;
    }
    let code = answer.metadata.response_code;
    let seconds = if positive {
        // The shortest of its records' TTLs. An OPT or a TSIG is read apart from these, so
        // never counts. A TTL with its high bit set is kept a day, as is any upstream says:
        // the cache checks nothing of what upstream answers.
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
    /// A cache of that many answers, kept for their TTLs and no longer, and never asked
    /// again before they end: of none, it keeps nothing.
    pub fn new(size: usize) -> Self {
        Self::with(Policy {
            size,
            prefetch: false,
            keep: Duration::ZERO,
            answer: StaleAnswer::OnFailure,
            stale_ttl: STALE_TTL,
        })
    }

    pub fn with(policy: Policy) -> Self {
        Self {
            policy,
            kept: HashMap::new(),
            order: BTreeMap::new(),
            ends: BTreeMap::new(),
            uses: 0,
            bytes: 0,
        }
    }

    pub fn policy(&self) -> Policy {
        self.policy
    }

    /// How many answers it keeps, stale or not.
    pub fn len(&self) -> usize {
        self.kept.len()
    }

    /// The bytes of the answers it keeps, as on the wire.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn is_empty(&self) -> bool {
        self.kept.is_empty()
    }

    /// How many of them have ended, and are kept stale.
    pub fn stale(&self, now: Instant) -> usize {
        self.ends.range(..=(now, u64::MAX)).count()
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

    /// How long one is kept after it ends.
    fn keep(&self, kept: &Kept) -> Duration {
        if kept.positive {
            self.policy.keep
        } else {
            Duration::ZERO
        }
    }

    fn remove(&mut self, key: &Key) -> Option<Kept> {
        let kept = self.kept.remove(key)?;
        self.order.remove(&kept.used);
        self.ends.remove(&(kept.end(), kept.serial));
        self.bytes -= kept.bytes;
        Some(kept)
    }

    /// The answer kept of a question, as upstream would answer it now: its TTLs less the
    /// seconds it was kept, and never under one. None of one that has ended.
    pub fn get(&mut self, question: &Message, now: Instant) -> Option<Message> {
        match self.lookup(question, now)? {
            Hit::Fresh { answer, .. } => Some(answer),
            Hit::Stale { .. } => None,
        }
    }

    /// What is kept of a question: an answer that has not ended, or one kept stale. One kept
    /// past its time is dropped.
    pub fn lookup(&mut self, question: &Message, now: Instant) -> Option<Hit> {
        let key = Self::key(question)?;
        let kept = self.kept.get(&key)?;
        let fresh = kept.end() > now;
        if !fresh && kept.end() + self.keep(kept) <= now {
            self.remove(&key);
            return None;
        }
        let policy = self.policy;
        let kept = self.kept.get_mut(&key)?;
        let elapsed = now.saturating_duration_since(kept.since);
        self.uses += 1;
        self.order.remove(&kept.used);
        kept.used = self.uses;
        self.order.insert(self.uses, key);
        let mut answer = kept.answer.clone();
        let records = |answer: &mut Message, ttl: &dyn Fn(u32) -> u32| {
            for record in answer
                .answers
                .iter_mut()
                .chain(&mut answer.authorities)
                .chain(&mut answer.additionals)
            {
                record.ttl = ttl(record.ttl);
            }
        };
        if !fresh {
            let refresh = policy.answer == StaleAnswer::AtOnce && !kept.refreshing;
            kept.refreshing |= refresh;
            let stale_ttl = policy.stale_ttl;
            records(&mut answer, &|_| stale_ttl);
            return Some(Hit::Stale { answer, refresh });
        }
        let elapsed = u32::try_from(elapsed.as_secs()).unwrap_or(u32::MAX);
        let left = kept.seconds - elapsed.min(kept.seconds);
        // In the last tenth of its time.
        let refresh = policy.prefetch
            && kept.seconds >= PREFETCH_LEAST
            && u64::from(left) * 10 <= u64::from(kept.seconds)
            && !kept.refreshing;
        kept.refreshing |= refresh;
        records(&mut answer, &|ttl| ttl.saturating_sub(elapsed).max(1));
        // No such name, or no data, is told for as long as it is kept, as its SOA says.
        if !kept.positive {
            let left = left.max(1);
            for record in &mut answer.authorities {
                if record.record_type() == RecordType::SOA {
                    record.ttl = left;
                }
            }
        }
        Some(Hit::Fresh { answer, refresh })
    }

    /// That a question being asked again got no answer to keep: it may be asked again.
    pub fn let_go(&mut self, question: &Message) {
        if let Some(kept) = Self::key(question).and_then(|key| self.kept.get_mut(&key)) {
            kept.refreshing = false;
        }
    }

    /// Keeps what upstream answered to a question, when it may be kept. One that is full, of
    /// answers or of bytes, drops a stale answer first, the one that ended longest ago, and
    /// otherwise the answer that was asked for longest ago. A failure keeps what was there, stale or not, and so does an
    /// answer that can't be kept of one still fresh; but such an answer ends one that has
    /// ended, as upstream's word is then that the records kept are no more.
    pub fn put(&mut self, question: &Message, answer: &Message, now: Instant) {
        let Some(key) = Self::key(question) else {
            return;
        };
        let positive = positive(answer, key.kind);
        let Some(seconds) = lifetime(answer, positive) else {
            let ended = self.kept.get(&key).is_some_and(|kept| kept.end() <= now);
            if ended && answered(answer) {
                self.remove(&key);
            } else {
                self.let_go(question);
            }
            return;
        };
        if self.policy.size == 0 {
            return;
        }
        self.remove(&key);
        let limit = self.policy.size.saturating_mul(BYTES_EACH).max(BYTES_LEAST);
        let Some(bytes) = answer.to_vec().ok().map(|wire| wire.len()) else {
            return;
        };
        if bytes > limit {
            return;
        }
        while self.kept.len() >= self.policy.size || self.bytes + bytes > limit {
            let ended = self
                .ends
                .first_key_value()
                .filter(|((end, _), _)| *end <= now)
                .map(|(_, key)| key.clone());
            let Some(oldest) =
                ended.or_else(|| self.order.first_key_value().map(|(_, key)| key.clone()))
            else {
                break;
            };
            self.remove(&oldest);
        }
        self.uses += 1;
        let kept = Kept {
            answer: answer.clone(),
            since: now,
            seconds,
            used: self.uses,
            serial: self.uses,
            refreshing: false,
            positive,
            bytes,
        };
        self.bytes += bytes;
        self.order.insert(self.uses, key.clone());
        self.ends.insert((kept.end(), kept.serial), key.clone());
        self.kept.insert(key, kept);
    }

    /// Drops what is over, and what is stale past its time, so that the count is of what is
    /// kept. It returns when the next ends: for whoever counts, not for the answers, which are
    /// checked when asked.
    pub fn sweep(&mut self, now: Instant) -> Option<Duration> {
        let over: Vec<Key> = self
            .ends
            .range(..=(now, u64::MAX))
            .filter_map(|(_, key)| {
                let kept = self.kept.get(key)?;
                (kept.end() + self.keep(kept) <= now).then(|| key.clone())
            })
            .collect();
        for key in over {
            self.remove(&key);
        }
        self.ends
            .range((
                std::ops::Bound::Excluded((now, u64::MAX)),
                std::ops::Bound::Unbounded,
            ))
            .next()
            .map(|((end, _), _)| end.saturating_duration_since(now))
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

    fn kept_with(prefetch: bool, keep: u64, answer: StaleAnswer, size: usize) -> Cache {
        Cache::with(Policy {
            size,
            prefetch,
            keep: Duration::from_secs(keep),
            answer,
            stale_ttl: STALE_TTL,
        })
    }

    fn told(hit: Option<Hit>) -> Option<(&'static str, u32, bool)> {
        hit.map(|hit| match hit {
            Hit::Fresh { answer, refresh } => ("fresh", answer.answers[0].ttl, refresh),
            Hit::Stale { answer, refresh } => ("stale", answer.answers[0].ttl, refresh),
        })
    }

    #[test]
    fn an_answer_is_prefetched_in_its_last_tenth_once_until_put_or_let_go() {
        let now = Instant::now();
        let at = |seconds: u64| now + Duration::from_secs(seconds);
        let mut cache = kept_with(true, 0, StaleAnswer::OnFailure, 10);
        let asked = question("www.example.org.");
        cache.put(&asked, &answer("www.example.org.", 100), now);
        assert_eq!(
            told(cache.lookup(&asked, at(89))),
            Some(("fresh", 11, false))
        );
        assert_eq!(
            told(cache.lookup(&asked, at(90))),
            Some(("fresh", 10, true)),
            "the last tenth"
        );
        assert_eq!(
            told(cache.lookup(&asked, at(91))),
            Some(("fresh", 9, false)),
            "once while it is asked"
        );
        cache.let_go(&asked);
        assert_eq!(
            told(cache.lookup(&asked, at(92))),
            Some(("fresh", 8, true)),
            "again once let go"
        );
        // A failure upstream lets it go too, and keeps the answer.
        cache.put(&asked, &nothing(ResponseCode::ServFail, None), at(92));
        assert_eq!(told(cache.lookup(&asked, at(93))), Some(("fresh", 7, true)));
        cache.put(&asked, &answer("www.example.org.", 100), at(94));
        assert_eq!(
            told(cache.lookup(&asked, at(95))),
            Some(("fresh", 99, false)),
            "the new answer"
        );

        // A TTL under ten seconds is never prefetched, nor anything without prefetch.
        cache.put(&asked, &answer("www.example.org.", 9), now);
        assert_eq!(told(cache.lookup(&asked, at(8))), Some(("fresh", 1, false)));
        let mut off = kept_with(false, 0, StaleAnswer::OnFailure, 10);
        off.put(&asked, &answer("www.example.org.", 100), now);
        assert_eq!(told(off.lookup(&asked, at(95))), Some(("fresh", 5, false)));
    }

    #[test]
    fn a_stale_answer_is_told_with_the_ttl_the_policy_gives() {
        let now = Instant::now();
        let asked = question("www.example.org.");
        let mut cache = Cache::with(Policy {
            stale_ttl: 5,
            ..Policy::default()
        });
        cache.put(&asked, &answer("www.example.org.", 60), now);
        assert_eq!(
            told(cache.lookup(&asked, now + Duration::from_secs(61))),
            Some(("stale", 5, false))
        );
    }

    #[test]
    fn an_answer_that_ended_is_kept_stale_with_a_ttl_of_30_until_keep_is_over() {
        let now = Instant::now();
        let at = |seconds: u64| now + Duration::from_secs(seconds);
        let asked = question("www.example.org.");
        let mut cache = kept_with(true, 3600, StaleAnswer::OnFailure, 10);
        cache.put(&asked, &answer("www.example.org.", 60), now);
        assert_eq!(cache.get(&asked, at(60)), None, "get tells no stale answer");
        assert_eq!(
            told(cache.lookup(&asked, at(60))),
            Some(("stale", 30, false)),
            "on failure, the asker asks upstream itself"
        );
        assert_eq!(cache.stale(at(60)), 1);
        assert_eq!(cache.sweep(at(3659)), None);
        assert_eq!(cache.len(), 1);
        assert_eq!(
            told(cache.lookup(&asked, at(3659))),
            Some(("stale", 30, false))
        );
        assert_eq!(told(cache.lookup(&asked, at(3660))), None, "past keep");
        assert!(cache.is_empty());
        cache.put(&asked, &answer("www.example.org.", 60), now);
        cache.sweep(at(3660));
        assert!(cache.is_empty(), "a sweep drops it past keep too");

        // Told at once, it is refreshed once.
        let mut at_once = kept_with(true, 3600, StaleAnswer::AtOnce, 10);
        at_once.put(&asked, &answer("www.example.org.", 60), now);
        assert_eq!(
            told(at_once.lookup(&asked, at(100))),
            Some(("stale", 30, true))
        );
        assert_eq!(
            told(at_once.lookup(&asked, at(101))),
            Some(("stale", 30, false))
        );

        // Without keep, it ends with its TTL.
        let mut none = kept_with(true, 0, StaleAnswer::AtOnce, 10);
        none.put(&asked, &answer("www.example.org.", 60), now);
        assert_eq!(told(none.lookup(&asked, at(60))), None);
    }

    #[test]
    fn no_such_name_and_no_data_are_never_kept_stale() {
        let now = Instant::now();
        let mut cache = kept_with(true, 3600, StaleAnswer::AtOnce, 10);
        let asked = question("x.example.org.");
        cache.put(
            &asked,
            &nothing(ResponseCode::NXDomain, Some((300, 300))),
            now,
        );
        assert!(
            cache
                .lookup(&asked, now + Duration::from_secs(299))
                .is_some()
        );
        assert!(
            cache
                .lookup(&asked, now + Duration::from_secs(300))
                .is_none()
        );
        assert!(cache.is_empty());
        cache.put(&asked, &nothing(ResponseCode::NoError, Some((60, 60))), now);
        assert_eq!(cache.sweep(now + Duration::from_secs(60)), None);
        assert!(cache.is_empty());
    }

    #[test]
    fn an_answer_upstream_gave_but_that_cant_be_kept_ends_a_stale_one_and_a_failure_doesnt() {
        let now = Instant::now();
        let at = |seconds: u64| now + Duration::from_secs(seconds);
        let asked = question("www.example.org.");
        let gone = [
            nothing(ResponseCode::NXDomain, None),
            nothing(ResponseCode::NoError, None),
            answer("www.example.org.", 0),
        ];
        for word in gone {
            let mut cache = kept_with(true, 3600, StaleAnswer::AtOnce, 10);
            cache.put(&asked, &answer("www.example.org.", 60), now);
            assert_eq!(
                told(cache.lookup(&asked, at(100))),
                Some(("stale", 30, true))
            );
            cache.put(&asked, &word, at(100));
            assert_eq!(told(cache.lookup(&asked, at(101))), None, "{word:?}");
            assert!(cache.is_empty());
        }
        // One still fresh is kept for its own TTL, and a failure or a truncated answer is no
        // word of upstream's: the stale answer stays.
        let mut truncated = answer("www.example.org.", 60);
        truncated.metadata.truncation = true;
        for word in [
            nothing(ResponseCode::ServFail, None),
            nothing(ResponseCode::Refused, None),
            truncated,
        ] {
            let mut cache = kept_with(true, 3600, StaleAnswer::AtOnce, 10);
            cache.put(&asked, &answer("www.example.org.", 60), now);
            cache.lookup(&asked, at(100));
            cache.put(&asked, &word, at(100));
            assert_eq!(
                told(cache.lookup(&asked, at(101))),
                Some(("stale", 30, true))
            );
        }
        let mut cache = kept_with(true, 3600, StaleAnswer::AtOnce, 10);
        cache.put(&asked, &answer("www.example.org.", 60), now);
        cache.put(&asked, &nothing(ResponseCode::NXDomain, None), at(10));
        assert_eq!(
            told(cache.lookup(&asked, at(11))),
            Some(("fresh", 49, false))
        );
    }

    #[test]
    fn a_cname_to_no_such_name_or_to_no_data_is_never_kept_stale() {
        let now = Instant::now();
        let asked = question("x.example.org.");
        for code in [ResponseCode::NXDomain, ResponseCode::NoError] {
            let mut cache = kept_with(true, 3600, StaleAnswer::AtOnce, 10);
            let mut chain = nothing(code, Some((300, 300)));
            chain.add_answer(Record::from_rdata(
                name("x.example.org."),
                300,
                RData::CNAME(hickory_proto::rr::rdata::CNAME(name("y.example.org."))),
            ));
            cache.put(&asked, &chain, now);
            assert!(
                cache
                    .lookup(&asked, now + Duration::from_secs(299))
                    .is_some()
            );
            assert!(
                cache
                    .lookup(&asked, now + Duration::from_secs(300))
                    .is_none(),
                "{code:?}"
            );
            assert!(cache.is_empty());
        }
        // A CNAME without an SOA and without the type asked is not kept at all.
        let mut cache = kept_with(true, 3600, StaleAnswer::AtOnce, 10);
        let mut chain = nothing(ResponseCode::NoError, None);
        chain.add_answer(Record::from_rdata(
            name("x.example.org."),
            300,
            RData::CNAME(hickory_proto::rr::rdata::CNAME(name("y.example.org."))),
        ));
        cache.put(&asked, &chain, now);
        assert!(cache.is_empty());
    }

    #[test]
    fn a_full_cache_drops_a_stale_answer_before_any_other() {
        let now = Instant::now();
        let at = |seconds: u64| now + Duration::from_secs(seconds);
        let mut cache = kept_with(true, 86400, StaleAnswer::OnFailure, 3);
        let a = question("a.example.org.");
        let b = question("b.example.org.");
        let c = question("c.example.org.");
        let d = question("d.example.org.");
        cache.put(&a, &answer("a.example.org.", 1000), now);
        cache.put(&b, &answer("b.example.org.", 10), now);
        cache.put(&c, &answer("c.example.org.", 1000), now);
        // b is the last asked, and stale.
        assert!(matches!(cache.lookup(&b, at(20)), Some(Hit::Stale { .. })));
        cache.put(&d, &answer("d.example.org.", 1000), at(20));
        assert_eq!(cache.len(), 3);
        assert!(cache.lookup(&b, at(20)).is_none(), "the stale one went");
        assert!(cache.get(&a, at(20)).is_some(), "not the least asked");
        // With none stale, the least asked goes.
        cache.put(&b, &answer("b.example.org.", 1000), at(20));
        assert!(cache.get(&c, at(20)).is_none());
        assert_eq!(cache.len(), 3);
    }
}

#[cfg(test)]
mod bytes {
    use hickory_proto::op::{MessageType, OpCode};
    use hickory_proto::rr::Record;
    use hickory_proto::rr::rdata::TXT;

    use super::*;

    fn question(asked: &str) -> Message {
        let mut message = Message::new(1, MessageType::Query, OpCode::Query);
        message.add_query(Query::query(
            Name::from_ascii(asked).unwrap(),
            RecordType::TXT,
        ));
        message
    }

    fn long(asked: &str) -> Message {
        let mut message = Message::new(1, MessageType::Response, OpCode::Query);
        for _ in 0..240 {
            message.add_answer(Record::from_rdata(
                Name::from_ascii(asked).unwrap(),
                3600,
                RData::TXT(TXT::try_new([vec![b'x'; 250]].into_iter()).unwrap()),
            ));
        }
        message
    }

    #[test]
    fn a_cache_of_long_answers_keeps_so_many_bytes_at_the_most() {
        let size = 300;
        let mut cache = Cache::new(size);
        let now = Instant::now();
        for n in 0..size {
            let asked = format!("n{n}.example.org.");
            cache.put(&question(&asked), &long(&asked), now);
        }
        let limit = (size * BYTES_EACH).max(BYTES_LEAST);
        assert!(cache.bytes() <= limit, "{} of {limit}", cache.bytes());
        assert!(cache.len() < size);
        let last = format!("n{}.example.org.", size - 1);
        assert!(
            cache.get(&question(&last), now).is_some(),
            "the last is kept"
        );
        let total: usize = cache.kept.values().map(|kept| kept.bytes).sum();
        assert_eq!(cache.bytes(), total, "the total is of what is kept");
    }
}
