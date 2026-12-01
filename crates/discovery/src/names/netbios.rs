//! NetBIOS's node status, of RFC 1002: a host is asked for the names it has, over IPv4, as
//! `nmblookup -A` does.

use crate::wire::dns::{self, Data, Message, TYPE_NBSTAT};

pub const PORT: u16 = 137;

/// The name `*`, which stands for whatever names the host has, as NetBIOS writes a name: each
/// half of each of its 16 bytes as a letter.
const ANY: &str = "CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// A name of the host's own: not one of a group.
const GROUP: u16 = 0x8000;
const RELEASED: u16 = 0x1000;
const IN_CONFLICT: u16 = 0x0800;
const ACTIVE: u16 = 0x0400;
/// The kind of a name that is the machine's: the others are of its services.
const WORKSTATION: u8 = 0x00;

pub fn question(id: u16) -> Option<Vec<u8>> {
    dns::query(id, ANY, TYPE_NBSTAT, 0)
}

/// What a message answers to the question of that identifier.
#[derive(Debug, PartialEq, Eq)]
pub enum Answer {
    /// It is not an answer to that question: the question waits on.
    Other,
    /// It answers, with no name of the machine's.
    Nothing,
    Name(String),
}

pub fn read(packet: &[u8], id: u16) -> Answer {
    let Some(message) = Message::parse(packet, 1) else {
        return Answer::Other;
    };
    if !message.response || message.id != id {
        return Answer::Other;
    }
    let [record] = message.records.as_slice() else {
        return Answer::Nothing;
    };
    let Data::Other(data) = &record.data else {
        return Answer::Nothing;
    };
    if message.opcode != 0 || message.rcode != 0 || record.kind != TYPE_NBSTAT {
        return Answer::Nothing;
    }
    let Some((&count, names)) = data.split_first() else {
        return Answer::Nothing;
    };
    names
        .chunks_exact(18)
        .take(usize::from(count))
        .find_map(|entry| {
            let flags = u16::from_be_bytes([entry[16], entry[17]]);
            if entry[15] != WORKSTATION
                || flags & (GROUP | RELEASED | IN_CONFLICT) != 0
                || flags & ACTIVE == 0
            {
                return None;
            }
            let name = std::str::from_utf8(&entry[..15]).ok()?;
            let name = name.trim_end_matches([' ', '\0']);
            (!name.is_empty()).then(|| Answer::Name(name.to_string()))
        })
        .unwrap_or(Answer::Nothing)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::dns::testing::response;

    fn entry(name: &str, kind: u8, flags: u16) -> Vec<u8> {
        let mut entry = format!("{name:<15}").into_bytes();
        entry.push(kind);
        entry.extend_from_slice(&flags.to_be_bytes());
        entry
    }

    fn status(id: u16, entries: &[Vec<u8>]) -> Vec<u8> {
        let mut data = vec![entries.len() as u8];
        for entry in entries {
            data.extend_from_slice(entry);
        }
        // What follows the names: the statistics, which nothing reads.
        data.extend_from_slice(&[0; 46]);
        response(id, &[(ANY, 1, 0, Data::Other(data))])
    }

    #[test]
    fn the_question_is_for_any_name() {
        let packet = question(7).unwrap();
        assert_eq!(packet.len(), 50);
        assert_eq!(&packet[..2], &[0, 7]);
        assert_eq!(packet[12], 32);
        assert_eq!(&packet[46..], &[0, 33, 0, 1]);
    }

    #[test]
    fn the_name_is_the_machines_own() {
        let packet = status(
            7,
            &[
                entry("WORKGROUP", 0x00, 0x8400),
                entry("NAS", 0x20, 0x0400),
                entry("NAS", 0x00, 0x0400),
            ],
        );
        assert_eq!(read(&packet, 7), Answer::Name("NAS".into()));
        assert_eq!(read(&packet, 8), Answer::Other, "of another question");
    }

    #[test]
    fn a_name_it_gives_up_or_shares_is_none() {
        for flags in [0x8400, 0x1400, 0x0c00, 0x0000] {
            let packet = status(7, &[entry("NAS", 0x00, flags)]);
            assert_eq!(read(&packet, 7), Answer::Nothing, "{flags:#x}");
        }
        assert_eq!(read(&status(7, &[]), 7), Answer::Nothing);
        assert_eq!(read(&question(7).unwrap(), 7), Answer::Other);
    }
}
