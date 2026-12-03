//! NetBIOS's node status, of RFC 1002: a host is asked for the names it has, over IPv4, as
//! `nmblookup -A` does. Its messages have the header of DNS and are not DNS: a library of
//! DNS reads the record of a node status as another, so they are read here.

pub const PORT: u16 = 137;

/// The type of a node status, and the class of the Internet.
const NBSTAT: u16 = 33;
const CLASS_IN: u16 = 1;

/// The name `*`, which stands for whatever names the host has, as NetBIOS writes a name: each
/// half of each of its 16 bytes as a letter.
const ANY: &[u8; 32] = b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// The data of the record of a node status: after its name, which is written whole or as a
/// pointer to it, its type, its class, a lifetime, and the length of the data.
fn status(record: &[u8]) -> Option<&[u8]> {
    let mut rest = record;
    loop {
        let (&length, after) = rest.split_first()?;
        match length {
            0 => {
                rest = after;
                break;
            }
            // A pointer ends the name: where it points is not read.
            192..=255 => {
                rest = after.get(1..)?;
                break;
            }
            1..=63 => rest = after.get(usize::from(length)..)?,
            _ => return None,
        }
    }
    let (head, data) = rest.split_first_chunk::<10>()?;
    if u16::from_be_bytes([head[0], head[1]]) != NBSTAT {
        return None;
    }
    data.get(..usize::from(u16::from_be_bytes([head[8], head[9]])))
}

/// A name of the host's own: not one of a group.
const GROUP: u16 = 0x8000;
const RELEASED: u16 = 0x1000;
const IN_CONFLICT: u16 = 0x0800;
const ACTIVE: u16 = 0x0400;
/// The kind of a name that is the machine's: the others are of its services.
const WORKSTATION: u8 = 0x00;

/// The question for the status of a host: a header as DNS has it, with one question.
pub fn question(id: u16) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(50);
    packet.extend_from_slice(&id.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    packet.push(ANY.len() as u8);
    packet.extend_from_slice(ANY);
    packet.push(0);
    packet.extend_from_slice(&NBSTAT.to_be_bytes());
    packet.extend_from_slice(&CLASS_IN.to_be_bytes());
    Some(packet)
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
    let Some((head, rest)) = packet.split_first_chunk::<12>() else {
        return Answer::Other;
    };
    let word = |at: usize| u16::from_be_bytes([head[at], head[at + 1]]);
    let flags = word(2);
    if flags & 0x8000 == 0 || word(0) != id {
        return Answer::Other;
    }
    // An answer without an error, to no other operation, with its one record.
    if flags & 0x780f != 0 || word(4) != 0 || word(6) != 1 {
        return Answer::Nothing;
    }
    let Some(data) = status(rest) else {
        return Answer::Nothing;
    };
    let Some((&count, names)) = data.split_first() else {
        return Answer::Nothing;
    };
    names
        // Whole entries only, and no more than there are whatever the count says: each is
        // 18 bytes, so indexing within one is in bounds.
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
pub(crate) mod testing {
    use super::*;

    /// The answer of a host with that data in its record of a node status.
    pub fn status(id: u16, data: &[u8]) -> Vec<u8> {
        let mut packet = id.to_be_bytes().to_vec();
        packet.extend_from_slice(&[0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
        packet.push(ANY.len() as u8);
        packet.extend_from_slice(ANY);
        packet.push(0);
        packet.extend_from_slice(&NBSTAT.to_be_bytes());
        packet.extend_from_slice(&CLASS_IN.to_be_bytes());
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        packet.extend_from_slice(data);
        packet
    }
}

#[cfg(test)]
mod tests {
    use super::testing::status as status_of;
    use super::*;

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
        status_of(id, &data)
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
