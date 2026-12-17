//! How a query is answered: from the resolver's own records, a zone or the reverse names, or by
//! asking upstream.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::Instant;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::opt::EdnsCode;
use hickory_proto::rr::rdata::{A, AAAA, NS, PTR, SOA};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

use crate::{BlockedAnswer, PrivateReverse, Reverse, View, Zone, reverse};

/// An address that has a name here, for its reverse lookup.
struct Named {
    ip: IpAddr,
    name: Name,
    ttl: u32,
    /// Where the name stands for the reverse lookup, lowest first: a written record's before any
    /// task's name. None when it answers no reverse lookup.
    rank: Option<(u8, usize, usize, usize)>,
    /// Whether its zone answers the lookup with one name only.
    first: bool,
}

/// The UDP size the resolver advertises, and the most it sends: a size that crosses any path
/// without being fragmented.
pub const UDP_SIZE: u16 = 1232;
/// The EDNS option that says why a query failed (RFC 8914).
const EXTENDED_ERROR: EdnsCode = EdnsCode::Unknown(15);
/// How many CNAMEs are followed among local names.
const CNAMES: usize = 8;
/// How long a client caches a zone's "no data": a host that shows up gets its name a moment later.
pub(crate) const NO_DATA: u32 = 10;

/// How a query was answered, for the counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// From the zones' names, the records, or the reverse names.
    Local,
    /// A local name with nothing of the type asked, or a missing name in a private network.
    NoData,
    Forwarded,
    /// A previous upstream answer, from the cache.
    Cached,
    /// A name on a blocklist.
    Blocked,
    Refused,
    ServFail,
}

#[derive(Clone, Debug)]
pub struct Reply {
    pub message: Message,
    pub kind: Kind,
}

/// What a query needs next.
#[derive(Debug)]
pub enum Step {
    Reply(Reply),
    /// Upstream is asked the question, and its answer completes the reply.
    Ask(Pending),
}

/// Who a question is asked of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// The upstream servers.
    Upstream,
    /// The servers of the `forward` domain that holds the name.
    Domain(usize),
}

/// A reply waiting for upstream's answer.
#[derive(Debug)]
pub struct Pending {
    pub route: Route,
    /// What to ask: the name asked, or the target its local CNAMEs led to.
    pub question: Query,
    /// The reply so far: the local CNAMEs.
    reply: Message,
    /// The client's AD bit, passed upstream: a validating server sets AD in its answer only when
    /// the query has AD or DO (RFC 6840 5.7). It is left out of the reply, since local answers
    /// aren't validated.
    authentic_data: bool,
}

impl Pending {
    /// The query sent upstream: the question, the client's bits that change the answer, and the
    /// resolver's own EDNS when the client's query has EDNS. Nothing else of the client's goes
    /// upstream: no cookie and no subnet.
    pub fn upstream(&self) -> Message {
        let mut message = Message::new(0, MessageType::Query, OpCode::Query);
        message.metadata.recursion_desired = self.reply.metadata.recursion_desired;
        message.metadata.checking_disabled = self.reply.metadata.checking_disabled;
        message.metadata.authentic_data = self.authentic_data;
        message.add_query(self.question.clone());
        if let Some(edns) = &self.reply.edns {
            message.set_edns(edns.clone());
        }
        message
    }

    /// The reply, completed with upstream's answer or the cached one in its place; with neither,
    /// the servers did not answer.
    pub fn complete(self, upstream: Option<&Message>, cached: bool) -> Reply {
        let mut message = self.reply;
        let local = !message.answers.is_empty();
        let Some(upstream) = upstream else {
            message.answers.clear();
            message.metadata.response_code = ResponseCode::ServFail;
            return Reply {
                message,
                kind: Kind::ServFail,
            };
        };
        message.metadata.response_code = upstream.metadata.response_code;
        // Upstream's AD bit vouches for its own answer, not for a local CNAME.
        message.metadata.authentic_data = upstream.metadata.authentic_data && !local;
        message.answers.extend(upstream.answers.iter().cloned());
        message.authorities = upstream.authorities.clone();
        message.additionals = upstream.additionals.clone();
        // Of upstream's EDNS, only the reason it failed is carried over.
        if let (Some(own), Some(theirs)) = (&mut message.edns, &upstream.edns)
            && let Some(error) = theirs.option(EXTENDED_ERROR)
        {
            own.options_mut().insert(error.clone());
        }
        let kind = match (local, cached) {
            (true, _) => Kind::Local,
            (false, true) => Kind::Cached,
            (false, false) => Kind::Forwarded,
        };
        Reply { message, kind }
    }
}

/// An empty reply to a query, with what every reply has.
pub(crate) fn base(query: &Message, code: ResponseCode) -> Message {
    let mut reply = Message::new(
        query.metadata.id,
        MessageType::Response,
        query.metadata.op_code,
    );
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.metadata.checking_disabled = query.metadata.checking_disabled;
    reply.metadata.response_code = code;
    reply.queries = query.queries.clone();
    // Each side gets the resolver's own EDNS; it is never passed through.
    if let Some(asked) = &query.edns {
        let mut edns = Edns::new();
        edns.set_max_payload(UDP_SIZE)
            .set_version(0)
            .set_dnssec_ok(asked.flags().dnssec_ok);
        reply.set_edns(edns);
    }
    reply
}

fn done(message: Message, kind: Kind) -> Step {
    Step::Reply(Reply { message, kind })
}

/// The largest UDP reply for the client that sent this query.
pub fn udp_limit(query: &Message) -> usize {
    usize::from(
        query
            .edns
            .as_ref()
            .map_or(512, |edns| edns.max_payload().clamp(512, UDP_SIZE)),
    )
}

/// A reply as bytes. Over UDP it has a limit: a longer reply is sent without its records and with
/// TC set, so the client asks again over TCP.
pub fn wire(reply: &Message, limit: Option<usize>) -> Vec<u8> {
    let whole = reply.to_vec();
    match (whole, limit) {
        (Ok(bytes), Some(limit)) if bytes.len() > limit => {
            let mut cut = reply.clone();
            cut.answers.clear();
            cut.authorities.clear();
            cut.additionals.clear();
            cut.metadata.truncation = true;
            cut.to_vec().unwrap_or_default()
        }
        (Ok(bytes), _) => bytes,
        (Err(_), _) => {
            // Failing to write it is this server's failure.
            let mut failed = Message::new(
                reply.metadata.id,
                MessageType::Response,
                reply.metadata.op_code,
            );
            failed.metadata.response_code = ResponseCode::ServFail;
            failed.queries = reply.queries.clone();
            failed.to_vec().unwrap_or_default()
        }
    }
}

/// What a name has here.
struct Found<'a> {
    /// Its records of every type, each with the name as asked.
    records: Vec<Record>,
    /// Its zone: none for a name in the resolver's own records.
    zone: Option<&'a Zone>,
}

/// The seconds an address has left, as a TTL, at least one. An address at or past its end has none,
/// checked before any time is subtracted, so nothing here goes below zero.
fn left(expires: Option<Instant>, now: Instant, ttl: u32) -> Option<u32> {
    match expires {
        None => Some(ttl.max(1)),
        Some(at) if at <= now => None,
        Some(at) => {
            let seconds = at.duration_since(now).as_secs().max(1);
            Some(ttl.min(u32::try_from(seconds).unwrap_or(u32::MAX)).max(1))
        }
    }
}

fn address(name: &Name, ttl: u32, ip: IpAddr) -> Record {
    let data = match ip {
        IpAddr::V4(v4) => RData::A(A(v4)),
        IpAddr::V6(v6) => RData::AAAA(AAAA(v6)),
    };
    Record::from_rdata(name.clone(), ttl, data)
}

/// The SOA the resolver makes for a zone, which sets how long "no data" is cached.
pub(crate) fn soa(origin: &Name, ttl: u32) -> Record {
    let contact = Name::from_ascii("hostmaster")
        .ok()
        .and_then(|label| label.append_domain(origin).ok())
        .unwrap_or_else(|| origin.clone());
    Record::from_rdata(
        origin.clone(),
        ttl,
        RData::SOA(SOA::new(origin.clone(), contact, 1, 3600, 600, 86400, ttl)),
    )
}

/// The wildcard that covers `name`: the first one found above it, unless a name in between has data
/// of its own.
fn wildcard<T>(names: &BTreeMap<Name, T>, name: &Name, top: &Name) -> Option<Name> {
    let mut above = name.base_name();
    loop {
        if !top.zone_of(&above) || above.num_labels() < top.num_labels() {
            return None;
        }
        let star = Name::from_ascii("*").ok()?.append_domain(&above).ok()?;
        if names.contains_key(&star) {
            return Some(star);
        }
        // A name here, or below it, has data: the wildcard above doesn't cover this name.
        if names.keys().any(|other| above.zone_of(other)) || above == *top {
            return None;
        }
        above = above.base_name();
    }
}

impl View {
    /// The deepest zone that holds a name.
    fn zone_of(&self, name: &Name) -> Option<&Zone> {
        self.zones
            .iter()
            .filter(|zone| zone.origin.zone_of(name))
            .max_by_key(|zone| zone.origin.num_labels())
    }

    /// Who is asked about a name that isn't the resolver's: the servers of the deepest `forward`
    /// domain that holds it, or else the upstream servers.
    fn route(&self, name: &Name) -> Route {
        let lower = name.to_lowercase();
        self.forward
            .iter()
            .enumerate()
            .filter(|(_, domain)| domain.zone_of(&lower))
            .max_by_key(|(_, domain)| domain.num_labels())
            .map_or(Route::Upstream, |(at, _)| Route::Domain(at))
    }

    /// Whether a name that would go upstream is blocked: on a list, and not among the names that
    /// are never blocked.
    fn blocked(&self, name: &Name) -> bool {
        let Some(block) = &self.block else {
            return false;
        };
        let lower = name.to_lowercase();
        if block.allow.iter().any(|allowed| allowed.zone_of(&lower)) {
            return false;
        }
        let text = lower.to_ascii();
        block.lists.iter().any(|list| list.blocks(&text))
    }

    /// What a name has here: none for a name that isn't the resolver's.
    fn data_at(&self, asked: &Name, kind: RecordType, now: Instant) -> Option<Found<'_>> {
        let name = asked.to_lowercase();
        let renamed = |records: &[Record]| -> Vec<Record> {
            records
                .iter()
                .cloned()
                .map(|mut record| {
                    record.name = asked.clone();
                    record
                })
                .collect()
        };
        // The resolver's own records belong to no zone: each answers only its own name, and a
        // wildcard among them covers no name below it.
        if let Some(records) = self.own.get(&name) {
            return Some(Found {
                records: renamed(records),
                zone: None,
            });
        }
        let zone = self.zone_of(&name)?;
        // The zone's names, from tasks and from records, together.
        let mut all: BTreeMap<Name, ()> =
            zone.hosts.keys().map(|name| (name.clone(), ())).collect();
        all.extend(zone.records.keys().map(|name| (name.clone(), ())));
        let at = if all.contains_key(&name) {
            name
        } else {
            let star = wildcard(&all, &name, &zone.origin)?;
            // A name with names below it exists, with no data of its own: no wildcard covers it
            // (RFC 4592 2.2.3).
            if all
                .keys()
                .any(|other| *other != name && name.zone_of(other))
            {
                return Some(Found {
                    records: Vec::new(),
                    zone: Some(zone),
                });
            }
            star
        };
        let mut records: Vec<Record> = zone
            .hosts
            .get(&at)
            .into_iter()
            .flatten()
            .filter_map(|address_of| {
                Some(address(
                    asked,
                    left(address_of.expires, now, zone.ttl)?,
                    address_of.ip,
                ))
            })
            .collect();
        // One TTL per set, as RFC 2181 says: the soonest of its addresses' ends, and for ANY, of
        // all of them.
        for family in [RecordType::A, RecordType::AAAA] {
            let of = |record: &Record| kind == RecordType::ANY || record.record_type() == family;
            if let Some(ttl) = records.iter().filter(|r| of(r)).map(|r| r.ttl).min() {
                for record in records.iter_mut().filter(|r| of(r)) {
                    record.ttl = ttl;
                }
            }
        }
        records.extend(
            zone.records
                .get(&at)
                .map(|records| renamed(records))
                .unwrap_or_default(),
        );
        Some(Found {
            records,
            zone: Some(zone),
        })
    }

    /// Every address that has a name here, with the name, its TTL, and where it stands for the
    /// address's reverse lookup; a wildcard is not a host. It walks every name of the view, which
    /// costs no more than the network's names.
    fn named(&self, now: Instant) -> Vec<Named> {
        let mut named = Vec::new();
        // A written address record stands before any task's name.
        let of_records = |records: &BTreeMap<Name, Vec<Record>>,
                          keep: &dyn Fn(&Name) -> bool,
                          first: bool,
                          named: &mut Vec<Named>| {
            for record in records
                .iter()
                .filter(|(name, _)| keep(name))
                .flat_map(|(_, records)| records)
                .filter(|record| !record.name.is_wildcard())
            {
                let ip = match &record.data {
                    RData::A(a) => IpAddr::V4(a.0),
                    RData::AAAA(aaaa) => IpAddr::V6(aaaa.0),
                    _ => continue,
                };
                named.push(Named {
                    ip,
                    name: record.name.clone(),
                    ttl: record.ttl,
                    rank: Some((0, 0, 0, 0)),
                    first,
                });
            }
        };
        for zone in &self.zones {
            // A name in a deeper zone isn't this zone's to answer, and neither is its reverse.
            let ours = |name: &Name| {
                !name.is_wildcard()
                    && self
                        .zone_of(name)
                        .is_some_and(|deepest| deepest.origin == zone.origin)
            };
            let first = zone.reverse == Reverse::First;
            for (name, addresses) in zone.hosts.iter().filter(|(name, _)| ours(name)) {
                for address_of in addresses {
                    if let Some(ttl) = left(address_of.expires, now, zone.ttl) {
                        named.push(Named {
                            ip: address_of.ip,
                            name: name.clone(),
                            ttl,
                            rank: address_of
                                .ptr
                                .map(|(task, spec, source)| (1, task, spec, source)),
                            first,
                        });
                    }
                }
            }
            of_records(&zone.records, &ours, first, &mut named);
        }
        // The resolver's own records belong to no zone.
        of_records(&self.own, &|_| true, true, &mut named);
        named
    }

    /// The reply for the reverse name of an address or network: none when the name is asked
    /// upstream.
    fn reverse(
        &self,
        query: &Message,
        asked: &Name,
        kind: RecordType,
        now: Instant,
    ) -> Option<Reply> {
        let address = reverse::address_of(asked);
        let private = reverse::private_zone_of(asked);
        // Any other name is asked upstream: the names here aren't walked for it.
        if address.is_none() && private.is_none() {
            return None;
        }
        // A name written with `ptr: false` answers no reverse lookup: as if it didn't have the
        // address.
        let named: Vec<Named> = self
            .named(now)
            .into_iter()
            .filter(|named| named.rank.is_some())
            .collect();
        if let Some(ip) = address {
            let of_ip = named.iter().filter(|named| named.ip == ip);
            // A zone that answers with every name gives all of them; the others, and the
            // resolver's own records, give one between them: the one of lowest rank, then the
            // first in alphabetical order.
            let best = of_ip
                .clone()
                .filter(|named| named.first)
                .min_by(|a, b| a.rank.cmp(&b.rank).then_with(|| a.name.cmp(&b.name)));
            let chosen: Vec<&Named> = of_ip.filter(|named| !named.first).chain(best).collect();
            // One TTL for the set: the shortest.
            if let Some(ttl) = chosen.iter().map(|named| named.ttl).min() {
                let names: BTreeSet<&Name> = chosen.iter().map(|named| &named.name).collect();
                let mut reply = base(query, ResponseCode::NoError);
                reply.metadata.authoritative = true;
                if matches!(kind, RecordType::PTR | RecordType::ANY) {
                    reply.answers = names
                        .into_iter()
                        .map(|name| {
                            Record::from_rdata(asked.clone(), ttl, RData::PTR(PTR(name.clone())))
                        })
                        .collect();
                    return Some(Reply {
                        message: reply,
                        kind: Kind::Local,
                    });
                }
                reply.authorities.push(soa(asked, NO_DATA));
                return Some(Reply {
                    message: reply,
                    kind: Kind::NoData,
                });
            }
        }
        let zone = private?;
        // A forwarded reverse zone is asked of its servers, not answered here.
        if self.private_reverse == PrivateReverse::Forward || self.route(asked) != Route::Upstream {
            return None;
        }
        // The RFC 6303 zone: its own SOA and NS.
        let ttl = 10800;
        let apex = Record::from_rdata(
            zone.clone(),
            ttl,
            RData::SOA(SOA::new(
                zone.clone(),
                Name::from_ascii("nobody.invalid.").unwrap_or_else(|_| Name::root()),
                1,
                3600,
                1200,
                604_800,
                ttl,
            )),
        );
        let mut reply = base(query, ResponseCode::NoError);
        reply.metadata.authoritative = true;
        if asked.to_lowercase() == zone {
            match kind {
                RecordType::SOA => reply.answers.push(apex),
                RecordType::NS => {
                    reply
                        .answers
                        .push(Record::from_rdata(zone.clone(), ttl, RData::NS(NS(zone))))
                }
                // ANY gets no data too: RFC 8482 lets a server answer it with less.
                _ => reply.authorities.push(apex),
            }
            let kind = if reply.answers.is_empty() {
                Kind::NoData
            } else {
                Kind::Local
            };
            return Some(Reply {
                message: reply,
                kind,
            });
        }
        reply.authorities.push(apex);
        // A name above an address that has a name exists, with no data: answering "no such name"
        // there would say nothing exists below it. The same goes for a name above a written PTR, of
        // the resolver's own or of a reverse zone.
        let lower = asked.to_lowercase();
        let mut written = self.own.keys().chain(
            self.zones
                .iter()
                .flat_map(|zone| zone.records.keys().chain(zone.hosts.keys())),
        );
        if !named
            .iter()
            .any(|named| lower.zone_of(&reverse::name_of(named.ip)))
            && !written.any(|name| lower.zone_of(name))
        {
            reply.metadata.response_code = ResponseCode::NXDomain;
        }
        Some(Reply {
            message: reply,
            kind: Kind::NoData,
        })
    }

    /// Answers a query as far as the resolver can by itself. `allowed` is whether the resolver
    /// answers this client.
    ///
    /// A message that is itself a response would be FORMERR here, but the caller drops it first:
    /// answering one could start a loop between two servers.
    pub fn answer(&self, query: &Message, allowed: bool, now: Instant) -> Step {
        if query.metadata.message_type != MessageType::Query || query.queries.len() != 1 {
            return done(base(query, ResponseCode::FormErr), Kind::Refused);
        }
        if query.metadata.op_code != OpCode::Query {
            // Updates are handled before this, by their key; one that gets here has no key.
            let code = if query.metadata.op_code == OpCode::Update {
                ResponseCode::Refused
            } else {
                ResponseCode::NotImp
            };
            return done(base(query, code), Kind::Refused);
        }
        if !allowed {
            return done(base(query, ResponseCode::Refused), Kind::Refused);
        }
        if query.edns.as_ref().is_some_and(|edns| edns.version() != 0) {
            return done(base(query, ResponseCode::BADVERS), Kind::Refused);
        }
        let question = &query.queries[0];
        let kind = question.query_type();
        let mut reply = base(query, ResponseCode::NoError);
        if question.query_class() != DNSClass::IN {
            return Step::Ask(Pending {
                route: self.route(question.name()),
                question: question.clone(),
                reply,
                authentic_data: query.metadata.authentic_data,
            });
        }
        let mut current = question.name().clone();
        loop {
            let Some(found) = self.data_at(&current, kind, now) else {
                // Only the name asked is answered here as a reverse name: a CNAME to an unwritten
                // one is asked upstream, where the target may be a written PTR.
                if reply.answers.is_empty()
                    && let Some(reversed) = self.reverse(query, &current, kind, now)
                {
                    return Step::Reply(reversed);
                }
                // Not the resolver's: the name asked, or where the local CNAMEs led. A blocklisted
                // one is answered as blocked, after the CNAMEs, and not asked upstream.
                if let Some(block) = &self.block
                    && self.blocked(&current)
                {
                    let unspecified = match (block.answer, kind) {
                        (BlockedAnswer::Null, RecordType::A) => {
                            Some(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED))
                        }
                        (BlockedAnswer::Null, RecordType::AAAA) => {
                            Some(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED))
                        }
                        _ => None,
                    };
                    match unspecified {
                        Some(ip) => reply.answers.push(address(&current, block.ttl, ip)),
                        // No such name, or no data: with an SOA, for how long it is cached.
                        None => {
                            if block.answer == BlockedAnswer::NxDomain {
                                reply.metadata.response_code = ResponseCode::NXDomain;
                            }
                            reply.authorities.push(soa(&current, block.ttl));
                        }
                    }
                    return done(reply, Kind::Blocked);
                }
                let mut question = question.clone();
                let route = self.route(&current);
                question.set_name(current);
                return Step::Ask(Pending {
                    route,
                    question,
                    reply,
                    authentic_data: query.metadata.authentic_data,
                });
            };
            reply.metadata.authoritative = true;
            let cname = found.records.iter().find_map(|record| match &record.data {
                RData::CNAME(target) if kind != RecordType::CNAME && kind != RecordType::ANY => {
                    Some((record.clone(), target.0.clone()))
                }
                _ => None,
            });
            if let Some((record, target)) = cname {
                reply.answers.push(record);
                if reply.answers.len() > CNAMES {
                    reply.answers.clear();
                    reply.metadata.response_code = ResponseCode::ServFail;
                    return done(reply, Kind::ServFail);
                }
                current = target;
                continue;
            }
            let matching: Vec<Record> = found
                .records
                .into_iter()
                .filter(|record| kind == RecordType::ANY || record.record_type() == kind)
                .collect();
            if matching.is_empty() {
                reply.authorities.push(match found.zone {
                    Some(zone) => soa(&zone.origin, NO_DATA),
                    None => soa(&current, NO_DATA),
                });
                let kind = if reply.answers.is_empty() {
                    Kind::NoData
                } else {
                    Kind::Local
                };
                return done(reply, kind);
            }
            reply.answers.extend(matching);
            return done(reply, Kind::Local);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use hickory_proto::rr::rdata::opt::EdnsOption;

    use crate::{Address, parse_records};

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn view(now: Instant) -> View {
        let origin = name("lan.example.com.");
        let host = |list: &[(&str, Option<u64>)]| -> Vec<Address> {
            list.iter()
                .map(|(ip, seconds)| Address {
                    ip: ip.parse().unwrap(),
                    expires: seconds.map(|seconds| now + Duration::from_secs(seconds)),
                    ptr: Some((0, 0, 0)),
                })
                .collect()
        };
        let lines =
            |list: &[&str]| -> Vec<String> { list.iter().map(ToString::to_string).collect() };
        let mut hosts = BTreeMap::new();
        hosts.insert(
            name("nas.lan.example.com."),
            host(&[
                ("2001:db8::55", Some(30)),
                ("192.168.1.5", None),
                ("2001:db8::66", Some(0)),
            ]),
        );
        hosts.insert(name("gone.lan.example.com."), host(&[]));
        hosts.insert(
            name("*.nas.lan.example.com."),
            host(&[("2001:db8::55", None)]),
        );
        let records = parse_records(
            &lines(&[
                "printer A 192.168.1.20",
                "printer 300 TXT color",
                "files CNAME nas",
                "*.dev CNAME nas",
                "b.dev TXT here",
                "out CNAME www.example.org.",
                "bad CNAME blocked.example.org.",
                "l1 CNAME l2",
                "l2 CNAME l1",
                "fd AAAA fd00::20",
            ]),
            Some(&origin),
            60,
        )
        .unwrap();
        View {
            zones: vec![
                Zone {
                    origin,
                    ttl: 60,
                    hosts,
                    records,
                    reverse: Reverse::All,
                },
                Zone {
                    origin: name("lab.lan.example.com."),
                    ttl: 60,
                    hosts: BTreeMap::new(),
                    records: parse_records(
                        &lines(&["printer A 192.168.9.9"]),
                        Some(&name("lab.lan.example.com.")),
                        60,
                    )
                    .unwrap(),
                    reverse: Reverse::All,
                },
            ],
            own: parse_records(
                &lines(&["www.example.com. CNAME NAS.lan.example.com."]),
                None,
                60,
            )
            .unwrap(),
            private_reverse: PrivateReverse::Answer,
            forward: vec![
                name("example.net."),
                name("lab.example.net."),
                name("7.168.192.in-addr.arpa."),
            ],
            block: Some(crate::Block {
                lists: vec![
                    std::sync::Arc::new(crate::Blocklist::parse(
                        "ads.example.org\nblocked.example.org\nnas.lan.example.com\nx.lab.example.net\n",
                    )),
                    std::sync::Arc::new(crate::Blocklist::parse("tracker.example\n")),
                ],
                allow: vec![name("ok.ads.example.org.")],
                answer: BlockedAnswer::NxDomain,
                ttl: 60,
            }),
        }
    }

    fn query(asked: &str, kind: RecordType) -> Message {
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name(asked), kind));
        query
    }

    /// A reply on one line: its code, its answers, and its authority section.
    fn told(step: Step) -> String {
        let reply = match step {
            Step::Reply(reply) => reply,
            Step::Ask(pending) => {
                let chain: Vec<String> = pending
                    .reply
                    .answers
                    .iter()
                    .map(|r| format!("{} {}", r.record_type(), r.data))
                    .collect();
                let whom = match pending.route {
                    Route::Upstream => String::new(),
                    Route::Domain(at) => format!(" of domain {at}"),
                };
                return format!(
                    "ask {} {}{whom} after [{}]",
                    pending.question.name(),
                    pending.question.query_type(),
                    chain.join(", ")
                );
            }
        };
        let answers: Vec<String> = reply
            .message
            .answers
            .iter()
            .map(|r| format!("{} {} {} {}", r.name, r.ttl, r.record_type(), r.data))
            .collect();
        let authority: Vec<String> = reply
            .message
            .authorities
            .iter()
            .map(|r| format!("{} {}", r.record_type(), r.name))
            .collect();
        format!(
            "{:?} {}{:?} [{}] [{}]",
            reply.kind,
            if reply.message.metadata.authoritative {
                "aa "
            } else {
                ""
            },
            reply.message.metadata.response_code,
            answers.join(", "),
            authority.join(", ")
        )
    }

    fn ask(asked: &str, kind: RecordType) -> String {
        let now = Instant::now();
        told(view(now).answer(&query(asked, kind), true, now))
    }

    #[test]
    fn a_tasks_name_has_its_addresses_for_as_long_as_they_last() {
        assert_eq!(
            ask("NAS.lan.example.com.", RecordType::AAAA),
            "Local aa NoError [NAS.lan.example.com. 30 AAAA 2001:db8::55] []",
            "as asked, without the one over, and for no longer than it lasts"
        );
        assert_eq!(
            ask("nas.lan.example.com.", RecordType::A),
            "Local aa NoError [nas.lan.example.com. 60 A 192.168.1.5] []"
        );
        assert_eq!(
            ask("nas.lan.example.com.", RecordType::TXT),
            "NoData aa NoError [] [SOA lan.example.com.]"
        );
        assert_eq!(
            ask("gone.lan.example.com.", RecordType::AAAA),
            "NoData aa NoError [] [SOA lan.example.com.]",
            "a name without addresses is not asked upstream"
        );
        assert_eq!(
            ask("other.lan.example.com.", RecordType::AAAA),
            "ask other.lan.example.com. AAAA after []",
            "a name the zone doesn't have may be the world's"
        );
        assert_eq!(
            ask("example.org.", RecordType::A),
            "ask example.org. A after []"
        );
    }

    #[test]
    fn the_records_written_are_answered_by_their_type() {
        assert_eq!(
            ask("printer.lan.example.com.", RecordType::A),
            "Local aa NoError [printer.lan.example.com. 60 A 192.168.1.20] []"
        );
        assert_eq!(
            ask("printer.lan.example.com.", RecordType::TXT),
            "Local aa NoError [printer.lan.example.com. 300 TXT color] []"
        );
        assert_eq!(
            ask("printer.lan.example.com.", RecordType::ANY)
                .matches("printer.lan.example.com.")
                .count(),
            2
        );
        assert_eq!(
            ask("printer.lab.lan.example.com.", RecordType::A),
            "Local aa NoError [printer.lab.lan.example.com. 60 A 192.168.9.9] []",
            "of the deepest zone"
        );
    }

    #[test]
    fn a_wildcard_is_for_the_names_that_have_nothing_of_their_own() {
        assert_eq!(
            ask("x.nas.lan.example.com.", RecordType::AAAA),
            "Local aa NoError [x.nas.lan.example.com. 60 AAAA 2001:db8::55] []"
        );
        assert_eq!(
            ask("a.dev.lan.example.com.", RecordType::A),
            "Local aa NoError [a.dev.lan.example.com. 60 CNAME nas.lan.example.com., nas.lan.example.com. 60 A 192.168.1.5] []"
        );
        assert_eq!(
            ask("x.y.dev.lan.example.com.", RecordType::CNAME),
            "Local aa NoError [x.y.dev.lan.example.com. 60 CNAME nas.lan.example.com.] []"
        );
        assert_eq!(
            ask("b.dev.lan.example.com.", RecordType::TXT),
            "Local aa NoError [b.dev.lan.example.com. 60 TXT here] []"
        );
        assert_eq!(
            ask("a.b.dev.lan.example.com.", RecordType::A),
            "ask a.b.dev.lan.example.com. A after []",
            "b.dev has something: the wildcard is not for what is below it"
        );
    }

    #[test]
    fn the_clients_ad_bit_is_asked_upstream_for_its_answer_to_have_it() {
        // A validating upstream sets AD only when the query has AD or DO (RFC 6840 5.7).
        let now = Instant::now();
        for ad in [true, false] {
            let mut asked = query("www.example.org.", RecordType::A);
            asked.metadata.authentic_data = ad;
            let Step::Ask(pending) = view(now).answer(&asked, true, now) else {
                panic!()
            };
            assert_eq!(pending.upstream().metadata.authentic_data, ad);
        }
    }

    #[test]
    fn a_cname_is_followed_among_the_local_names_and_asked_upstream_past_them() {
        assert_eq!(
            ask("files.lan.example.com.", RecordType::A),
            "Local aa NoError [files.lan.example.com. 60 CNAME nas.lan.example.com., nas.lan.example.com. 60 A 192.168.1.5] []"
        );
        assert_eq!(
            ask("files.lan.example.com.", RecordType::CNAME),
            "Local aa NoError [files.lan.example.com. 60 CNAME nas.lan.example.com.] []"
        );
        assert_eq!(
            ask("files.lan.example.com.", RecordType::ANY),
            "Local aa NoError [files.lan.example.com. 60 CNAME nas.lan.example.com.] []",
            "the CNAME is the answer to ANY, and not followed"
        );
        assert_eq!(
            ask("files.lan.example.com.", RecordType::MX),
            "Local aa NoError [files.lan.example.com. 60 CNAME nas.lan.example.com.] [SOA lan.example.com.]"
        );
        assert_eq!(
            ask("www.example.com.", RecordType::A),
            "Local aa NoError [www.example.com. 60 CNAME nas.lan.example.com., nas.lan.example.com. 60 A 192.168.1.5] []"
        );
        assert_eq!(
            ask("out.lan.example.com.", RecordType::A),
            "ask www.example.org. A after [CNAME www.example.org.]"
        );
        assert_eq!(
            ask("l1.lan.example.com.", RecordType::A),
            "ServFail aa ServFail [] []"
        );

        // Upstream's answer goes after the CNAME; no answer is a failure.
        let now = Instant::now();
        let Step::Ask(pending) =
            view(now).answer(&query("out.lan.example.com.", RecordType::A), true, now)
        else {
            panic!()
        };
        let mut upstream = Message::new(99, MessageType::Response, OpCode::Query);
        upstream.metadata.authentic_data = true;
        upstream.add_answer(address(
            &name("www.example.org."),
            300,
            "203.0.113.9".parse().unwrap(),
        ));
        let reply = pending.complete(Some(&upstream), false);
        assert!(!reply.message.metadata.authentic_data && reply.message.metadata.id == 7);
        assert_eq!(
            told(Step::Reply(reply)),
            "Local aa NoError [out.lan.example.com. 60 CNAME www.example.org., www.example.org. 300 A 203.0.113.9] []"
        );
        let Step::Ask(pending) = view(now).answer(&query("example.org.", RecordType::A), true, now)
        else {
            panic!()
        };
        assert_eq!(
            told(Step::Reply(pending.complete(None, false))),
            "ServFail ServFail [] []"
        );
        let Step::Ask(pending) = view(now).answer(&query("example.org.", RecordType::A), true, now)
        else {
            panic!()
        };
        upstream.metadata.response_code = ResponseCode::NXDomain;
        upstream.answers.clear();
        assert_eq!(
            told(Step::Reply(pending.complete(Some(&upstream), false))),
            "Forwarded NXDomain [] []"
        );
    }

    /// A view of one zone that answers reverse lookups as `reverse` says, with these names, each
    /// with an address and its rank, or none for a name that answers no reverse lookup.
    fn ranked_view(
        reverse: Reverse,
        names: &[(&str, &str, Option<crate::Rank>)],
        records: &[&str],
    ) -> View {
        let origin = name("lan.example.com.");
        let mut hosts: BTreeMap<Name, Vec<Address>> = BTreeMap::new();
        for (host, ip, ptr) in names {
            hosts.entry(name(host)).or_default().push(Address {
                ip: ip.parse().unwrap(),
                expires: None,
                ptr: *ptr,
            });
        }
        let lines: Vec<String> = records.iter().map(ToString::to_string).collect();
        View {
            zones: vec![Zone {
                origin: origin.clone(),
                ttl: 60,
                hosts,
                records: parse_records(&lines, Some(&origin), 60).unwrap(),
                reverse,
            }],
            ..View::default()
        }
    }

    fn reverse_of(view: &View, ip: &str) -> String {
        let now = Instant::now();
        let asked = reverse::name_of(ip.parse().unwrap()).to_ascii();
        told(view.answer(&query(&asked, RecordType::PTR), true, now))
    }

    #[test]
    fn the_reverse_of_an_address_is_its_first_name_in_a_zone_that_answers_with_one() {
        let names = [
            (
                "esphome-builder.lan.example.com.",
                "192.168.1.5",
                Some((1, 0, 9)),
            ),
            ("macmini.lan.example.com.", "192.168.1.5", Some((1, 0, 0))),
            ("mac.lan.example.com.", "192.168.1.5", Some((1, 0, 3))),
            ("ssh.lan.example.com.", "192.168.1.5", None),
            ("only-forward.lan.example.com.", "192.168.1.6", None),
            ("a.lan.example.com.", "192.168.1.7", Some((0, 0, 0))),
            ("b.lan.example.com.", "192.168.1.7", Some((0, 0, 0))),
        ];
        let first = ranked_view(Reverse::First, &names, &["printer A 192.168.1.7"]);
        assert_eq!(
            reverse_of(&first, "192.168.1.5"),
            "Local aa NoError [5.1.168.192.in-addr.arpa. 60 PTR macmini.lan.example.com.] []",
            "the name of lowest rank"
        );
        assert_eq!(
            reverse_of(&first, "192.168.1.6"),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]",
            "a name written with ptr: false is no address's name"
        );
        assert_eq!(
            reverse_of(&first, "192.168.1.7"),
            "Local aa NoError [7.1.168.192.in-addr.arpa. 60 PTR printer.lan.example.com.] []",
            "a written address record before any task's name"
        );
        let all = ranked_view(Reverse::All, &names, &[]);
        assert_eq!(
            reverse_of(&all, "192.168.1.5"),
            "Local aa NoError [5.1.168.192.in-addr.arpa. 60 PTR esphome-builder.lan.example.com., 5.1.168.192.in-addr.arpa. 60 PTR mac.lan.example.com., 5.1.168.192.in-addr.arpa. 60 PTR macmini.lan.example.com.] []",
            "every name but the one written with ptr: false"
        );
        assert_eq!(
            reverse_of(&first, "192.168.1.7").matches(" PTR ").count(),
            1,
        );
        let tied = ranked_view(Reverse::First, &names[5..], &[]);
        assert_eq!(
            reverse_of(&tied, "192.168.1.7"),
            "Local aa NoError [7.1.168.192.in-addr.arpa. 60 PTR a.lan.example.com.] []",
            "of two of the same rank, the first in alphabetical order"
        );
    }

    #[test]
    fn the_reverse_of_an_address_is_every_name_that_has_it() {
        let rev = |ip: &str| reverse::name_of(ip.parse().unwrap()).to_ascii();
        assert_eq!(
            ask(&rev("192.168.1.5"), RecordType::PTR),
            "Local aa NoError [5.1.168.192.in-addr.arpa. 60 PTR nas.lan.example.com.] []",
            "the task's name, and no wildcard"
        );
        assert_eq!(
            ask(&rev("192.168.1.20"), RecordType::PTR),
            "Local aa NoError [20.1.168.192.in-addr.arpa. 60 PTR printer.lan.example.com.] []"
        );
        assert!(
            ask(&rev("2001:db8::55"), RecordType::PTR).contains(" 30 PTR nas.lan.example.com.] []"),
            "for as long as the address lasts"
        );
        assert_eq!(
            ask(&rev("192.168.1.5"), RecordType::TXT),
            "NoData aa NoError [] [SOA 5.1.168.192.in-addr.arpa.]"
        );
        // The expired address has no name: in a private network, none exists.
        assert_eq!(
            ask(&rev("192.168.1.99"), RecordType::PTR),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]"
        );
        assert_eq!(
            ask("1.168.192.in-addr.arpa.", RecordType::PTR),
            "NoData aa NoError [] [SOA 168.192.in-addr.arpa.]",
            "above an address that has a name"
        );
        assert_eq!(
            ask("2.168.192.in-addr.arpa.", RecordType::PTR),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]"
        );
        assert_eq!(
            ask("168.192.in-addr.arpa.", RecordType::SOA),
            "Local aa NoError [168.192.in-addr.arpa. 10800 SOA 168.192.in-addr.arpa. nobody.invalid. 1 3600 1200 604800 10800] []"
        );
        assert_eq!(
            ask("168.192.in-addr.arpa.", RecordType::NS),
            "Local aa NoError [168.192.in-addr.arpa. 10800 NS 168.192.in-addr.arpa.] []"
        );
        assert_eq!(
            ask(&rev("fd00::21"), RecordType::PTR),
            "NoData aa NXDomain [] [SOA d.f.ip6.arpa.]"
        );
        assert_eq!(
            ask(&rev("8.8.8.8"), RecordType::PTR),
            "ask 8.8.8.8.in-addr.arpa. PTR after []",
            "any other address is asked upstream"
        );

        // Asked upstream instead, since the servers are on the network.
        let now = Instant::now();
        let mut forwards = view(now);
        forwards.private_reverse = PrivateReverse::Forward;
        assert_eq!(
            told(forwards.answer(&query(&rev("192.168.1.99"), RecordType::PTR), true, now)),
            "ask 99.1.168.192.in-addr.arpa. PTR after []"
        );
        assert!(
            told(forwards.answer(&query(&rev("192.168.1.5"), RecordType::PTR), true, now))
                .starts_with("Local aa NoError")
        );
    }

    #[test]
    fn what_is_no_query_of_a_client_it_answers_is_refused() {
        let now = Instant::now();
        let view = view(now);
        assert_eq!(
            told(view.answer(&query("nas.lan.example.com.", RecordType::A), false, now)),
            "Refused Refused [] []"
        );
        let mut update = query("nas.lan.example.com.", RecordType::A);
        update.metadata.op_code = OpCode::Update;
        assert_eq!(
            told(view.answer(&update, true, now)),
            "Refused Refused [] []"
        );
        update.metadata.op_code = OpCode::Notify;
        assert_eq!(
            told(view.answer(&update, true, now)),
            "Refused NotImp [] []"
        );
        let mut two = query("nas.lan.example.com.", RecordType::A);
        two.add_query(Query::query(name("b."), RecordType::A));
        assert_eq!(told(view.answer(&two, true, now)), "Refused FormErr [] []");
        let mut versioned = query("nas.lan.example.com.", RecordType::A);
        let mut edns = Edns::new();
        edns.set_version(1);
        versioned.set_edns(edns);
        let Step::Reply(reply) = view.answer(&versioned, true, now) else {
            panic!()
        };
        let back = Message::from_vec(&wire(&reply.message, None)).unwrap();
        // The code for an unknown version: 16, with its high bits in the EDNS.
        assert_eq!(u16::from(back.metadata.response_code), 16);
        assert!(back.edns.is_some());
        // A client the resolver doesn't answer is refused, whatever version it asks with.
        assert_eq!(
            told(view.answer(&versioned, false, now)),
            "Refused Refused [] []"
        );
    }

    #[test]
    fn a_reply_too_long_for_udp_says_so_and_edns_is_the_resolvers_own() {
        let now = Instant::now();
        let mut view = view(now);
        let many: Vec<String> = (0..60)
            .map(|i| format!("big TXT \"{}\"", "x".repeat(40 + i)))
            .collect();
        view.zones[0]
            .records
            .extend(parse_records(&many, Some(&name("lan.example.com.")), 60).unwrap());
        let plain = query("big.lan.example.com.", RecordType::TXT);
        let Step::Reply(reply) = view.answer(&plain, true, now) else {
            panic!()
        };
        assert_eq!(udp_limit(&plain), 512);
        let cut = Message::from_vec(&wire(&reply.message, Some(udp_limit(&plain)))).unwrap();
        assert!(cut.metadata.truncation && cut.answers.is_empty() && cut.edns.is_none());
        assert_eq!(
            Message::from_vec(&wire(&reply.message, None))
                .unwrap()
                .answers
                .len(),
            60,
            "over TCP it is whole"
        );

        let mut with_edns = query("nas.lan.example.com.", RecordType::A);
        let mut edns = Edns::new();
        edns.set_max_payload(4096).set_dnssec_ok(true);
        with_edns.set_edns(edns);
        assert_eq!(udp_limit(&with_edns), 1232);
        let Step::Reply(reply) = view.answer(&with_edns, true, now) else {
            panic!()
        };
        let back = Message::from_vec(&wire(&reply.message, Some(1232))).unwrap();
        let edns = back.edns.unwrap();
        assert_eq!((edns.max_payload(), edns.flags().dnssec_ok), (1232, true));
    }

    #[test]
    fn a_name_of_a_domain_forwarded_is_asked_of_its_servers() {
        assert_eq!(
            ask("a.example.net.", RecordType::A),
            "ask a.example.net. A of domain 0 after []"
        );
        assert_eq!(
            ask("EXAMPLE.net.", RecordType::A),
            "ask EXAMPLE.net. A of domain 0 after []"
        );
        assert_eq!(
            ask("a.lab.example.net.", RecordType::A),
            "ask a.lab.example.net. A of domain 1 after []",
            "the deepest"
        );
        assert_eq!(
            ask("example.org.", RecordType::A),
            "ask example.org. A after []"
        );
        // A forwarded reverse zone of a private network isn't answered here, but the rest of the
        // network still is.
        assert_eq!(
            ask("9.7.168.192.in-addr.arpa.", RecordType::PTR),
            "ask 9.7.168.192.in-addr.arpa. PTR of domain 2 after []"
        );
        assert_eq!(
            ask("9.3.168.192.in-addr.arpa.", RecordType::PTR),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]"
        );
    }

    #[test]
    fn a_name_of_a_list_is_answered_as_blocked_and_the_resolvers_own_never() {
        assert_eq!(
            ask("ads.example.org.", RecordType::A),
            "Blocked NXDomain [] [SOA ads.example.org.]"
        );
        assert_eq!(
            ask("X.Ads.example.org.", RecordType::TXT),
            "Blocked NXDomain [] [SOA X.Ads.example.org.]"
        );
        assert_eq!(
            ask("tracker.example.", RecordType::AAAA),
            "Blocked NXDomain [] [SOA tracker.example.]",
            "of the second list"
        );
        assert_eq!(
            ask("ok.ads.example.org.", RecordType::A),
            "ask ok.ads.example.org. A after []",
            "allow wins"
        );
        assert_eq!(
            ask("x.ok.ads.example.org.", RecordType::A),
            "ask x.ok.ads.example.org. A after []"
        );
        assert_eq!(
            ask("nas.lan.example.com.", RecordType::A),
            "Local aa NoError [nas.lan.example.com. 60 A 192.168.1.5] []",
            "a name of a zone is never blocked"
        );
        assert_eq!(
            ask("x.lab.example.net.", RecordType::A),
            "Blocked NXDomain [] [SOA x.lab.example.net.]",
            "a name forwarded can be"
        );
        // A local CNAME whose target is blocked: the CNAME, and then the blocked answer.
        assert_eq!(
            ask("bad.lan.example.com.", RecordType::A),
            "Blocked aa NXDomain [bad.lan.example.com. 60 CNAME blocked.example.org.] [SOA blocked.example.org.]"
        );

        assert_eq!(
            ask("xads.example.org.", RecordType::A),
            "ask xads.example.org. A after []",
            "a name that only ends in the same letters is not of the list"
        );
        let now = Instant::now();
        let mut longer = view(now);
        longer.block.as_mut().unwrap().ttl = 300;
        let Step::Reply(reply) =
            longer.answer(&query("ads.example.org.", RecordType::A), true, now)
        else {
            panic!()
        };
        let soa = &reply.message.authorities[0];
        let RData::SOA(data) = &soa.data else {
            panic!()
        };
        assert_eq!((soa.ttl, data.minimum), (300, 300), "the block's TTL");

        // 0.0.0.0 and ::, and no data of another type.
        let now = Instant::now();
        let mut null = view(now);
        null.block.as_mut().unwrap().answer = BlockedAnswer::Null;
        let ask = |asked: &str, kind: RecordType| told(null.answer(&query(asked, kind), true, now));
        assert_eq!(
            ask("ads.example.org.", RecordType::A),
            "Blocked NoError [ads.example.org. 60 A 0.0.0.0] []"
        );
        assert_eq!(
            ask("ads.example.org.", RecordType::AAAA),
            "Blocked NoError [ads.example.org. 60 AAAA ::] []"
        );
        assert_eq!(
            ask("ads.example.org.", RecordType::MX),
            "Blocked NoError [] [SOA ads.example.org.]"
        );
    }
    #[test]
    fn edns_goes_neither_way_but_the_resolvers_own_and_why_upstream_failed() {
        let now = Instant::now();
        let view = view(now);
        let option = |code: u16, data: &[u8]| EdnsOption::Unknown(code, data.to_vec());
        let mut asked = query("www.example.org.", RecordType::A);
        let mut edns = Edns::new();
        edns.set_max_payload(4096).set_dnssec_ok(true);
        for (code, data) in [
            (10, &[1u8; 8][..]),
            (8, &[0, 1, 24, 0, 192, 0, 2][..]),
            (3, &[][..]),
        ] {
            edns.options_mut().insert(option(code, data));
        }
        asked.set_edns(edns);
        let Step::Ask(pending) = view.answer(&asked, true, now) else {
            panic!()
        };
        let sent = pending.upstream();
        let edns = sent.edns.as_ref().unwrap();
        assert_eq!(
            (edns.max_payload(), edns.flags().dnssec_ok),
            (UDP_SIZE, true)
        );
        assert!(
            edns.options().as_ref().is_empty(),
            "no option of the client's"
        );

        let mut answered = Message::new(0, MessageType::Response, OpCode::Query);
        answered.metadata.response_code = ResponseCode::ServFail;
        let mut theirs = Edns::new();
        for (code, data) in [(3, &b"ns1"[..]), (10, &[2u8; 24][..]), (12, &[0u8; 40][..])] {
            theirs.options_mut().insert(option(code, data));
        }
        theirs.options_mut().insert(option(15, &[0, 22]));
        answered.set_edns(theirs);
        let reply = pending.complete(Some(&answered), false).message;
        let edns = reply.edns.unwrap();
        assert_eq!(edns.max_payload(), UDP_SIZE);
        let codes: Vec<u16> = edns
            .options()
            .as_ref()
            .iter()
            .map(|(code, _)| u16::from(*code))
            .collect();
        assert_eq!(codes, [15], "the extended error alone");

        let plain = query("www.example.org.", RecordType::A);
        let Step::Ask(pending) = view.answer(&plain, true, now) else {
            panic!()
        };
        assert!(pending.upstream().edns.is_none(), "no EDNS, none upstream");
        let reply = pending.complete(Some(&answered), false).message;
        assert_eq!(reply.metadata.response_code, ResponseCode::ServFail);
        assert!(reply.edns.is_none());
    }

    /// The tests' view, plus: a wildcard over an empty name in between, several names for one
    /// address, a written PTR, and more of the zone's sets.
    fn fuller(now: Instant) -> View {
        let mut view = view(now);
        let origin = name("lan.example.com.");
        let lines =
            |list: &[&str]| -> Vec<String> { list.iter().map(ToString::to_string).collect() };
        view.zones[0].records.extend(
            parse_records(
                &lines(&[
                    "two A 192.168.1.30",
                    "two A 192.168.1.31",
                    "_http._tcp SRV 0 5 80 nas",
                    "c1 CNAME c2",
                    "c2 CNAME nas",
                    "*.wild A 192.168.1.40",
                    "deep.ent.wild TXT deep",
                    "alias A 192.168.1.5",
                    "pc2.lab A 192.168.1.70",
                ]),
                Some(&origin),
                60,
            )
            .unwrap(),
        );
        let address = |ip: &str, seconds: Option<u64>| crate::Address {
            ip: ip.parse().unwrap(),
            expires: seconds.map(|seconds| now + Duration::from_secs(seconds)),
            ptr: Some((0, 0, 0)),
        };
        let hosts = &mut view.zones[0].hosts;
        hosts.insert(
            name("given.wild.lan.example.com."),
            vec![address("192.168.1.62", None)],
        );
        hosts.insert(
            name("pc.lab.lan.example.com."),
            vec![address("192.168.1.64", None)],
        );
        hosts.insert(
            name("mixed.lan.example.com."),
            vec![
                address("192.168.1.10", Some(20)),
                address("192.168.1.11", None),
                address("fd00::10", Some(10)),
            ],
        );
        hosts.insert(
            name("box.lan.example.com."),
            vec![address("192.168.7.5", None)],
        );
        view.own.extend(
            parse_records(
                &lines(&[
                    "own.example.com. 120 A 192.168.1.5",
                    "7.3.2.10.in-addr.arpa. PTR host.example.com.",
                    "20.1.168.192.in-addr.arpa. PTR written.example.com.",
                    "ownbad.example.com. CNAME ads.example.org.",
                    "fwd.example.com. CNAME x.example.net.",
                ]),
                None,
                60,
            )
            .unwrap(),
        );
        view.zones.push(Zone {
            origin: name("5.10.in-addr.arpa."),
            ttl: 60,
            hosts: BTreeMap::new(),
            records: parse_records(
                &lines(&["1.2 PTR host.example.com."]),
                Some(&name("5.10.in-addr.arpa.")),
                60,
            )
            .unwrap(),
            reverse: Reverse::All,
        });
        view
    }

    fn ask_fuller(asked: &str, kind: RecordType) -> String {
        let now = Instant::now();
        told(fuller(now).answer(&query(asked, kind), true, now))
    }

    #[test]
    fn a_set_is_answered_whole_with_one_ttl_and_a_zone_below_has_its_own_soa() {
        assert_eq!(
            ask_fuller("two.lan.example.com.", RecordType::A),
            "Local aa NoError [two.lan.example.com. 60 A 192.168.1.30, two.lan.example.com. 60 A 192.168.1.31] []"
        );
        assert_eq!(
            ask_fuller("_http._tcp.lan.example.com.", RecordType::SRV),
            "Local aa NoError [_http._tcp.lan.example.com. 60 SRV 0 5 80 nas.lan.example.com.] []"
        );
        assert_eq!(
            ask_fuller("printer.lab.lan.example.com.", RecordType::TXT),
            "NoData aa NoError [] [SOA lab.lan.example.com.]",
            "the deeper zone's SOA"
        );
        assert_eq!(
            ask_fuller("c1.lan.example.com.", RecordType::A),
            "Local aa NoError [c1.lan.example.com. 60 CNAME c2.lan.example.com., c2.lan.example.com. 60 CNAME nas.lan.example.com., nas.lan.example.com. 60 A 192.168.1.5] []",
            "a chain of two"
        );
        let now = Instant::now();
        let view = fuller(now);
        let Step::Reply(reply) =
            view.answer(&query("nas.lan.example.com.", RecordType::TXT), true, now)
        else {
            panic!()
        };
        let soa = &reply.message.authorities[0];
        let RData::SOA(data) = &soa.data else {
            panic!()
        };
        assert_eq!((soa.ttl, data.minimum), (NO_DATA, NO_DATA));
        assert!(
            reply.message.metadata.recursion_available,
            "RA, as every reply"
        );

        // One TTL per set, the soonest of its addresses' ends; for ANY, of all of them.
        let ttls = |kind: RecordType| -> Vec<u32> {
            let Step::Reply(reply) = view.answer(&query("mixed.lan.example.com.", kind), true, now)
            else {
                panic!()
            };
            reply
                .message
                .answers
                .iter()
                .map(|record| record.ttl)
                .collect()
        };
        assert_eq!(ttls(RecordType::A), [20, 20]);
        assert_eq!(ttls(RecordType::AAAA), [10]);
        assert_eq!(ttls(RecordType::ANY), [10, 10, 10]);
    }

    #[test]
    fn an_empty_name_between_or_a_name_given_stops_the_wildcard_above() {
        assert_eq!(
            ask_fuller("x.wild.lan.example.com.", RecordType::A),
            "Local aa NoError [x.wild.lan.example.com. 60 A 192.168.1.40] []"
        );
        assert_eq!(
            ask_fuller("x.ent.wild.lan.example.com.", RecordType::A),
            "ask x.ent.wild.lan.example.com. A after []",
            "ent.wild is, for deep.ent.wild below it"
        );
        assert_eq!(
            ask_fuller("ent.wild.lan.example.com.", RecordType::A),
            "NoData aa NoError [] [SOA lan.example.com.]",
            "nor is the wildcard for ent.wild itself"
        );
        assert_eq!(
            ask_fuller("given.wild.lan.example.com.", RecordType::A),
            "Local aa NoError [given.wild.lan.example.com. 60 A 192.168.1.62] []"
        );
        assert_eq!(
            ask_fuller("below.given.wild.lan.example.com.", RecordType::A),
            "ask below.given.wild.lan.example.com. A after []"
        );
        // With its addresses gone, the wildcard covers the names below it again.
        let now = Instant::now();
        let mut view = fuller(now);
        view.zones[0]
            .hosts
            .remove(&name("given.wild.lan.example.com."));
        assert_eq!(
            told(view.answer(
                &query("below.given.wild.lan.example.com.", RecordType::A),
                true,
                now
            )),
            "Local aa NoError [below.given.wild.lan.example.com. 60 A 192.168.1.40] []"
        );
        // A name given in a zone but belonging to a deeper one: neither it nor its reverse is
        // answered.
        let rev = |ip: &str| reverse::name_of(ip.parse().unwrap()).to_ascii();
        assert_eq!(
            ask_fuller("pc.lab.lan.example.com.", RecordType::A),
            "ask pc.lab.lan.example.com. A after []"
        );
        assert_eq!(
            ask_fuller(&rev("192.168.1.64"), RecordType::PTR),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]"
        );
        // The same for a record written in a zone but belonging to a deeper one.
        assert_eq!(
            ask_fuller("pc2.lab.lan.example.com.", RecordType::A),
            "ask pc2.lab.lan.example.com. A after []"
        );
        assert_eq!(
            ask_fuller(&rev("192.168.1.70"), RecordType::PTR),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]"
        );
    }

    #[test]
    fn the_reverse_has_every_name_sorted_its_shortest_ttl_and_a_ptr_written_first() {
        let rev = |ip: &str| reverse::name_of(ip.parse().unwrap()).to_ascii();
        assert_eq!(
            ask_fuller(&rev("192.168.1.5"), RecordType::PTR),
            "Local aa NoError [5.1.168.192.in-addr.arpa. 60 PTR alias.lan.example.com., 5.1.168.192.in-addr.arpa. 60 PTR nas.lan.example.com., 5.1.168.192.in-addr.arpa. 60 PTR own.example.com.] []",
            "the task's name, the zone's record and the own one, sorted, the shortest TTL"
        );
        assert_eq!(
            ask_fuller(&rev("192.168.9.9"), RecordType::PTR),
            "Local aa NoError [9.9.168.192.in-addr.arpa. 60 PTR printer.lab.lan.example.com.] []",
            "of a deeper zone's record"
        );
        assert_eq!(
            ask_fuller(&rev("192.168.1.40"), RecordType::PTR),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]",
            "a wildcard is no host"
        );
        assert_eq!(
            ask_fuller(&rev("192.168.1.20"), RecordType::PTR),
            "Local aa NoError [20.1.168.192.in-addr.arpa. 60 PTR written.example.com.] []",
            "as written, before the names of the address"
        );
        assert_eq!(
            ask_fuller("5.1.168.192.IN-ADDR.ARPA.", RecordType::PTR)
                .matches("5.1.168.192.IN-ADDR.ARPA. 60 PTR")
                .count(),
            3,
            "of the name as it was asked"
        );
    }

    #[test]
    fn a_reverse_name_above_a_ptr_written_is_there_with_no_data() {
        for kind in [RecordType::PTR, RecordType::NS] {
            for (asked, code) in [
                ("7.3.2.10.in-addr.arpa.", None),
                ("3.2.10.in-addr.arpa.", Some("NoError")),
                ("2.10.in-addr.arpa.", Some("NoError")),
                ("4.2.10.in-addr.arpa.", Some("NXDomain")),
                ("1.2.5.10.in-addr.arpa.", None),
                ("5.10.in-addr.arpa.", Some("NoError")),
                ("2.5.10.in-addr.arpa.", Some("NoError")),
                ("3.5.10.in-addr.arpa.", Some("NXDomain")),
            ] {
                let got = ask_fuller(asked, kind);
                match code {
                    None if kind == RecordType::PTR => {
                        assert!(got.starts_with("Local aa NoError ["), "{asked}: {got}")
                    }
                    None => assert!(got.contains("aa NoError [] [SOA"), "{asked}: {got}"),
                    Some(code) => assert!(
                        got.contains(&format!("aa {code} [] [SOA ")),
                        "{asked} {kind}: {got}"
                    ),
                }
            }
        }
    }

    #[test]
    fn a_named_address_of_a_forwarded_reverse_zone_and_a_zone_in_a_forwarded_domain_are_local() {
        let rev = |ip: &str| reverse::name_of(ip.parse().unwrap()).to_ascii();
        assert_eq!(
            ask_fuller(&rev("192.168.7.5"), RecordType::PTR),
            "Local aa NoError [5.7.168.192.in-addr.arpa. 60 PTR box.lan.example.com.] []"
        );
        assert_eq!(
            ask_fuller("7.168.192.in-addr.arpa.", RecordType::SOA),
            "ask 7.168.192.in-addr.arpa. SOA of domain 2 after []"
        );

        let now = Instant::now();
        let mut view = fuller(now);
        view.forward.push(name("example.com."));
        let ask = |asked: &str| told(view.answer(&query(asked, RecordType::A), true, now));
        assert_eq!(
            ask("nas.lan.example.com."),
            "Local aa NoError [nas.lan.example.com. 60 A 192.168.1.5] []"
        );
        assert_eq!(
            ask("printer.lab.lan.example.com."),
            "Local aa NoError [printer.lab.lan.example.com. 60 A 192.168.9.9] []"
        );
        assert_eq!(
            ask("other.lan.example.com."),
            "ask other.lan.example.com. A of domain 3 after []",
            "the domain's servers, not upstream"
        );
        assert_eq!(
            ask("fwd.example.com."),
            "ask x.example.net. A of domain 0 after [CNAME x.example.net.]",
            "the target's domain"
        );
    }

    #[test]
    fn the_resolvers_own_names_and_reverse_names_are_never_blocked() {
        let now = Instant::now();
        let mut view = fuller(now);
        view.block
            .as_mut()
            .unwrap()
            .lists
            .push(std::sync::Arc::new(crate::Blocklist::parse(
                "own.example.com\n168.192.in-addr.arpa\n",
            )));
        let ask = |view: &View, asked: &str, kind: RecordType| {
            told(view.answer(&query(asked, kind), true, now))
        };
        assert_eq!(
            ask(&view, "own.example.com.", RecordType::A),
            "Local aa NoError [own.example.com. 120 A 192.168.1.5] []"
        );
        assert!(ask(&view, "5.1.168.192.in-addr.arpa.", RecordType::PTR).starts_with("Local"));
        assert_eq!(
            ask(&view, "99.1.168.192.in-addr.arpa.", RecordType::PTR),
            "NoData aa NXDomain [] [SOA 168.192.in-addr.arpa.]"
        );
        assert_eq!(
            ask(&view, "ads.test.example.", RecordType::A),
            "ask ads.test.example. A after []",
            "a name that only shares letters"
        );
        assert_eq!(
            ask(&view, "ownbad.example.com.", RecordType::A),
            "Blocked aa NXDomain [ownbad.example.com. 60 CNAME ads.example.org.] [SOA ads.example.org.]"
        );
        view.block.as_mut().unwrap().answer = BlockedAnswer::Null;
        assert_eq!(
            ask(&view, "ownbad.example.com.", RecordType::AAAA),
            "Blocked aa NoError [ownbad.example.com. 60 CNAME ads.example.org., ads.example.org. 60 AAAA ::] []"
        );
    }

    #[test]
    fn a_cached_answer_has_the_clients_edns_and_a_local_cname_keeps_its_ttl() {
        let now = Instant::now();
        let view = fuller(now);
        let mut cache = crate::Cache::new(10);
        let with_edns = |options: &[(u16, &[u8])]| {
            let mut asked = query("out.lan.example.com.", RecordType::A);
            let mut edns = Edns::new();
            edns.set_max_payload(4096);
            for (code, data) in options {
                edns.options_mut()
                    .insert(EdnsOption::Unknown(*code, data.to_vec()));
            }
            asked.set_edns(edns);
            asked
        };
        let first = with_edns(&[(10, &[1u8; 8])]);
        let Step::Ask(pending) = view.answer(&first, true, now) else {
            panic!()
        };
        let sent = pending.upstream();
        let mut upstream = Message::new(0, MessageType::Response, OpCode::Query);
        upstream.add_query(pending.question.clone());
        upstream.add_answer(address(
            &name("www.example.org."),
            300,
            "203.0.113.9".parse().unwrap(),
        ));
        let mut theirs = Edns::new();
        theirs
            .options_mut()
            .insert(EdnsOption::Unknown(10, vec![2u8; 24]));
        upstream.set_edns(theirs);
        cache.put(&sent, &upstream, now);

        let later = now + Duration::from_secs(100);
        let second = with_edns(&[(3, &[])]);
        let Step::Ask(pending) = view.answer(&second, true, later) else {
            panic!()
        };
        let cached = cache.get(&pending.upstream(), later).expect("kept");
        let reply = pending.complete(Some(&cached), true).message;
        let edns = reply.edns.as_ref().unwrap();
        assert_eq!(edns.max_payload(), UDP_SIZE);
        assert!(
            edns.options().as_ref().is_empty(),
            "the client's own, none of either"
        );
        let ttls: Vec<u32> = reply.answers.iter().map(|record| record.ttl).collect();
        assert_eq!(ttls, [60, 200], "the CNAME whole, the target counting down");
    }

    /// Fuzzer-style bytes, the same at each run: a xorshift with a fixed seed.
    struct Fuzz(u64);

    impl Fuzz {
        fn new() -> Self {
            Self(0x9e37_79b9_7f4a_7c15)
        }

        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % bound as u64) as usize
        }

        /// A message's bytes with some flipped, truncated or extended, or bytes that are no
        /// message.
        fn mutate(&mut self, seed: &[u8]) -> Vec<u8> {
            let mut bytes = seed.to_vec();
            match self.below(4) {
                0 => bytes = (0..self.below(64)).map(|_| self.below(256) as u8).collect(),
                1 => bytes.truncate(self.below(bytes.len() + 1)),
                2 => bytes.extend((0..self.below(32)).map(|_| self.below(256) as u8)),
                _ => {}
            }
            for _ in 0..self.below(6) {
                if !bytes.is_empty() {
                    let at = self.below(bytes.len());
                    bytes[at] = self.below(256) as u8;
                }
            }
            bytes
        }
    }

    #[test]
    fn any_message_is_answered_with_its_id_within_512_bytes_and_without_a_panic() {
        let now = Instant::now();
        let view = view(now);
        let mut seeds: Vec<Vec<u8>> = [
            ("printer.lan.example.com.", RecordType::A),
            ("files.lan.example.com.", RecordType::AAAA),
            ("l1.lan.example.com.", RecordType::A),
            ("x.dev.lan.example.com.", RecordType::TXT),
            ("5.1.168.192.in-addr.arpa.", RecordType::PTR),
            ("ads.example.org.", RecordType::A),
            ("lan.example.com.", RecordType::SOA),
            ("www.example.com.", RecordType::ANY),
        ]
        .iter()
        .map(|(asked, kind)| query(asked, *kind).to_vec().unwrap())
        .collect();
        let mut with_edns = query("nas.lan.example.com.", RecordType::AAAA);
        with_edns.edns = Some(Edns::new());
        seeds.push(with_edns.to_vec().unwrap());
        let mut fuzz = Fuzz::new();
        let mut answered = 0;
        for round in 0..20_000 {
            let bytes = fuzz.mutate(&seeds[round % seeds.len()]);
            let Ok(message) = Message::from_vec(&bytes) else {
                continue;
            };
            let reply = match view.answer(&message, round % 7 != 0, now) {
                Step::Reply(reply) => reply.message,
                Step::Ask(pending) => pending.complete(None, false).message,
            };
            assert_eq!(reply.metadata.id, message.metadata.id, "{bytes:02x?}");
            let wire = wire(&reply, Some(512));
            assert!(wire.len() <= 512, "{bytes:02x?}: {} bytes", wire.len());
            assert_eq!(
                Message::from_vec(&wire).unwrap().metadata.id,
                message.metadata.id
            );
            answered += 1;
        }
        assert!(answered > 1000, "only {answered} messages were read");
    }

    #[test]
    fn a_mapped_address_or_a_class_other_than_in_is_asked_upstream_without_local_data() {
        // nas has 192.168.1.5; its IPv4-mapped IPv6 address belongs to no name, and is in no
        // private reverse zone.
        let mapped = reverse::name_of("::ffff:192.168.1.5".parse().unwrap());
        assert_eq!(
            ask(&mapped.to_string(), RecordType::PTR),
            format!("ask {mapped} PTR after []")
        );
        let now = Instant::now();
        let mut chaos = query("nas.lan.example.com.", RecordType::A);
        chaos.queries[0].set_query_class(DNSClass::CH);
        assert_eq!(
            told(view(now).answer(&chaos, true, now)),
            "ask nas.lan.example.com. A after []",
            "of another class, a local name has nothing of its own"
        );
    }
}
