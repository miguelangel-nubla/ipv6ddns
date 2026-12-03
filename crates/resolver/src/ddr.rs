//! Discovery of Designated Resolvers, of RFC 9462: a client that uses the resolver's plain
//! address asks `_dns.resolver.arpa` for its encrypted transports, and the resolver answers
//! that itself, with authority, and never asks upstream.

use std::net::IpAddr;

use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::rdata::svcb::{Alpn, IpHint, SvcParamKey, SvcParamValue, Unknown};
use hickory_proto::rr::rdata::{A, AAAA, SVCB};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};

use crate::answer::{Kind, Reply, base, soa};

/// How long a client keeps what it was told.
const TTL: u32 = 60;

/// How an encrypted entry is spoken to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protocol {
    /// DNS over TLS.
    Tls,
    /// DNS over HTTPS, at `/dns-query`.
    Https,
    /// DNS over QUIC.
    Quic,
}

/// An encrypted entry a client may use in place of the plain one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Designated {
    /// The name its certificate is for, which the client checks.
    pub name: String,
    pub protocol: Protocol,
    pub port: u16,
    /// The addresses it listens on.
    pub addresses: Vec<IpAddr>,
}

fn arpa() -> Name {
    Name::from_ascii("resolver.arpa.").unwrap_or_else(|_| Name::root())
}

/// The reply to a question about a name under `resolver.arpa`: none, of any other name.
///
/// - `_dns.resolver.arpa` has an SVCB record of each entry, and no data of another type.
/// - No other name there exists.
///
/// A query of more than one question, of a class other than IN or of an EDNS version other
/// than 0 is left to `View::answer`, which tells what is wrong with it as of any name.
pub fn answer(query: &Message, entries: &[Designated]) -> Option<Reply> {
    let [question] = query.queries.as_slice() else {
        return None;
    };
    if question.query_class() != DNSClass::IN
        || query.edns.as_ref().is_some_and(|edns| edns.version() != 0)
    {
        return None;
    }
    let asked = question.name().to_lowercase();
    let zone = arpa();
    if !zone.zone_of(&asked) {
        return None;
    }
    let mut reply = base(query, ResponseCode::NoError);
    reply.metadata.authoritative = true;
    let service = Name::from_ascii("_dns.resolver.arpa.").ok()?;
    if asked != service {
        reply.metadata.response_code = if asked == zone {
            ResponseCode::NoError
        } else {
            ResponseCode::NXDomain
        };
        reply.authorities.push(soa(&zone, TTL));
        return Some(Reply {
            message: reply,
            kind: Kind::NoData,
        });
    }
    if !matches!(question.query_type(), RecordType::SVCB | RecordType::ANY) {
        reply.authorities.push(soa(&zone, TTL));
        return Some(Reply {
            message: reply,
            kind: Kind::NoData,
        });
    }
    for (place, entry) in entries.iter().enumerate() {
        let Ok(target) = Name::from_ascii(format!("{}.", entry.name.trim_end_matches('.'))) else {
            continue;
        };
        let (alpn, default_port) = match entry.protocol {
            Protocol::Tls => ("dot", 853),
            Protocol::Https => ("h2", 443),
            Protocol::Quic => ("doq", 853),
        };
        // The parameters in the order of their keys, as a record has them.
        let mut params = vec![(
            SvcParamKey::Alpn,
            SvcParamValue::Alpn(Alpn(vec![alpn.to_string()])),
        )];
        if entry.port != default_port {
            params.push((SvcParamKey::Port, SvcParamValue::Port(entry.port)));
        }
        let v4: Vec<A> = entry
            .addresses
            .iter()
            .filter_map(|ip| {
                if let IpAddr::V4(ip) = ip {
                    Some(A(*ip))
                } else {
                    None
                }
            })
            .collect();
        let v6: Vec<AAAA> = entry
            .addresses
            .iter()
            .filter_map(|ip| {
                if let IpAddr::V6(ip) = ip {
                    Some(AAAA(*ip))
                } else {
                    None
                }
            })
            .collect();
        if !v4.is_empty() {
            params.push((SvcParamKey::Ipv4Hint, SvcParamValue::Ipv4Hint(IpHint(v4))));
        }
        if !v6.is_empty() {
            params.push((SvcParamKey::Ipv6Hint, SvcParamValue::Ipv6Hint(IpHint(v6))));
        }
        if entry.protocol == Protocol::Https {
            // The path of DNS over HTTPS, as a template: the key 7, of RFC 9461.
            params.push((
                SvcParamKey::from(7),
                SvcParamValue::Unknown(Unknown(b"/dns-query{?dns}".to_vec())),
            ));
        }
        let priority = u16::try_from(place + 1).unwrap_or(u16::MAX);
        reply.answers.push(Record::from_rdata(
            question.name().clone(),
            TTL,
            RData::SVCB(SVCB::new(priority, target, params)),
        ));
    }
    let kind = if reply.answers.is_empty() {
        reply.authorities.push(soa(&zone, TTL));
        Kind::NoData
    } else {
        Kind::Local
    };
    Some(Reply {
        message: reply,
        kind,
    })
}

#[cfg(test)]
mod tests {
    use hickory_proto::op::{MessageType, OpCode, Query};

    use super::*;

    fn query(name: &str, kind: RecordType) -> Message {
        let mut query = Message::new(7, MessageType::Query, OpCode::Query);
        query.add_query(Query::query(Name::from_ascii(name).unwrap(), kind));
        query
    }

    fn entries() -> Vec<Designated> {
        let addresses = vec!["192.168.1.2".parse().unwrap(), "fd00::2".parse().unwrap()];
        vec![
            Designated {
                name: "dns.lan.example.com".into(),
                protocol: Protocol::Tls,
                port: 853,
                addresses: addresses.clone(),
            },
            Designated {
                name: "dns.lan.example.com".into(),
                protocol: Protocol::Https,
                port: 8443,
                addresses: vec![addresses[0]],
            },
            Designated {
                name: "dns.lan.example.com".into(),
                protocol: Protocol::Quic,
                port: 853,
                addresses,
            },
        ]
    }

    #[test]
    fn each_encrypted_entry_is_told_with_its_protocol_its_port_and_its_addresses() {
        let reply = answer(&query("_DNS.resolver.arpa.", RecordType::SVCB), &entries()).unwrap();
        assert!(reply.message.metadata.authoritative);
        // As a client reads it, off the wire.
        let back = Message::from_vec(&crate::wire(&reply.message, None)).unwrap();
        let told: Vec<String> = back
            .answers
            .iter()
            .map(|record| format!("{} {}", record.name, record.data))
            .collect();
        assert_eq!(
            told,
            [
                "_DNS.resolver.arpa. 1 dns.lan.example.com. alpn=dot, ipv4hint=192.168.1.2, ipv6hint=fd00::2,",
                "_DNS.resolver.arpa. 2 dns.lan.example.com. alpn=h2, port=8443 ipv4hint=192.168.1.2, unknown7=\"/dns-query{?dns}\",",
                "_DNS.resolver.arpa. 3 dns.lan.example.com. alpn=doq, ipv4hint=192.168.1.2, ipv6hint=fd00::2,",
            ]
        );
    }

    #[test]
    fn a_query_the_resolver_would_not_answer_as_it_is_is_left_to_it() {
        let asked = query("_dns.resolver.arpa.", RecordType::SVCB);
        let mut versioned = asked.clone();
        let mut edns = hickory_proto::op::Edns::new();
        edns.set_version(1);
        versioned.edns = Some(edns);
        assert!(
            answer(&versioned, &entries()).is_none(),
            "BADVERS is the view's"
        );
        let mut two = asked.clone();
        two.add_query(Query::query(
            Name::from_ascii("example.com.").unwrap(),
            RecordType::A,
        ));
        assert!(answer(&two, &entries()).is_none(), "FORMERR is the view's");
        let mut chaos = Query::query(
            Name::from_ascii("_dns.resolver.arpa.").unwrap(),
            RecordType::SVCB,
        );
        chaos.set_query_class(hickory_proto::rr::DNSClass::CH);
        let mut other = Message::new(7, MessageType::Query, OpCode::Query);
        other.add_query(chaos);
        assert!(answer(&other, &entries()).is_none(), "of a class not IN");
    }

    #[test]
    fn nothing_else_is_there_and_no_other_name_is_the_resolvers() {
        let code = |name: &str, kind: RecordType, entries: &[Designated]| {
            answer(&query(name, kind), entries).map(|reply| {
                (
                    reply.message.metadata.response_code,
                    reply.message.answers.len(),
                    reply.message.authorities.len(),
                )
            })
        };
        assert_eq!(
            code("_dns.resolver.arpa.", RecordType::A, &entries()),
            Some((ResponseCode::NoError, 0, 1)),
            "no data of another type"
        );
        assert_eq!(
            code("other.resolver.arpa.", RecordType::SVCB, &entries()),
            Some((ResponseCode::NXDomain, 0, 1))
        );
        assert_eq!(
            code("resolver.arpa.", RecordType::SVCB, &entries()),
            Some((ResponseCode::NoError, 0, 1))
        );
        assert_eq!(
            code("_dns.resolver.arpa.", RecordType::SVCB, &[]),
            Some((ResponseCode::NoError, 0, 1)),
            "a client admitted to none of them"
        );
        assert_eq!(
            code("_dns.example.com.", RecordType::SVCB, &entries()),
            None
        );
        assert_eq!(code("arpa.", RecordType::SVCB, &entries()), None);
    }
}
