//! The name of an address, asked by a pointer question: of every host of the link, by LLMNR
//! (RFC 4795), or of a DNS server.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::wire::dns::{self, Data, Message, RECURSION_DESIRED, TYPE_PTR};

pub const LLMNR_PORT: u16 = 5355;
pub const LLMNR_GROUP_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 252);
pub const LLMNR_GROUP_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 3);

/// Where LLMNR's question for an address of that family is sent: the group, also for the
/// question of one host, as a host answers none that is sent to it alone.
pub fn llmnr_group(v6: bool) -> SocketAddr {
    if v6 {
        SocketAddr::new(IpAddr::V6(LLMNR_GROUP_V6), LLMNR_PORT)
    } else {
        SocketAddr::new(IpAddr::V4(LLMNR_GROUP_V4), LLMNR_PORT)
    }
}

/// The question for the name of `ip`. `of_a_server` asks it to find the answer elsewhere when
/// it doesn't have it.
pub fn question(id: u16, ip: IpAddr, of_a_server: bool) -> Option<Vec<u8>> {
    let flags = if of_a_server { RECURSION_DESIRED } else { 0 };
    dns::query(id, &dns::reverse_name(ip), TYPE_PTR, flags)
}

/// What a message answers to the question for the name of `asked`.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// It is not an answer to that question: the question waits on.
    Other,
    /// It answers, with no name.
    Nothing,
    /// The name, and how long the answer may be kept, in seconds.
    Name(String, u32),
}

pub fn read(packet: &[u8], asked: IpAddr) -> Answer {
    let Some(message) = Message::parse(packet, 8) else {
        return Answer::Other;
    };
    let name = dns::reverse_name(asked);
    let [question] = message.questions.as_slice() else {
        return Answer::Other;
    };
    if !message.response || question.kind != TYPE_PTR || question.name != name {
        return Answer::Other;
    }
    if message.rcode != 0 {
        return Answer::Nothing;
    }
    message
        .records
        .iter()
        .take(usize::from(message.answers))
        .find_map(|record| match &record.data {
            Data::Ptr(target) if record.name == name => {
                Some(Answer::Name(target.clone(), record.ttl))
            }
            _ => None,
        })
        .unwrap_or(Answer::Nothing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::dns::testing::answer;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn an_answer_gives_the_name_of_the_address_asked() {
        let asked = ip("192.168.1.9");
        let question = question(7, asked, true).unwrap();
        let name = dns::reverse_name(asked);
        let named = answer(&question, &[(&name, 1, 30, Data::Ptr("nas.lan".into()))]);
        assert_eq!(read(&named, asked), Answer::Name("nas.lan".into(), 30));
        assert_eq!(
            read(&named, ip("192.168.1.8")),
            Answer::Other,
            "of another question"
        );
        assert_eq!(read(&question, asked), Answer::Other, "the question itself");

        let other = answer(
            &question,
            &[(
                "8.1.168.192.in-addr.arpa",
                1,
                30,
                Data::Ptr("other.lan".into()),
            )],
        );
        assert_eq!(
            read(&other, asked),
            Answer::Nothing,
            "a record of another name"
        );

        let mut refused = answer(&question, &[]);
        refused[3] |= 3;
        assert_eq!(read(&refused, asked), Answer::Nothing, "no such name");
    }
}
