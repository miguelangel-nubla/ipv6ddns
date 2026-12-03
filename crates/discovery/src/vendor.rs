//! Who made a network card: the organization the IEEE gave the first bits of its MAC to.
//!
//! The registry is `data/oui.bin`, written by `cargo xtask oui` from the IEEE's own lists, MA-L
//! (24 bits), MA-M (28 bits) and MA-S (36 bits). It is read where it lies in the program, by a
//! binary search: nothing of it is copied to the heap, and a lookup makes only the name it gives.
//!
//! The file is, in big-endian numbers:
//!
//! ```text
//! "OUI1"
//! u32 counts: MA-L blocks, MA-M blocks, MA-S blocks, names, words of the names, distinct words
//! MA-L: per block, its 24 bits in 3 bytes and the u16 index of its name, sorted
//! MA-M: per block, its 28 bits in 4 bytes and the u16 index of its name, sorted
//! MA-S: per block, its 36 bits in 5 bytes and the u16 index of its name, sorted
//! per name, the u24 index of the end of its words in the list that follows
//! the names' words: per word of each name, the u16 index of the word
//! per distinct word, the u24 offset of its end in the text that follows
//! the words' text, in UTF-8, one after the other
//! ```
//!
//! A name is its words with a space between each.

use crate::Mac;

/// The IEEE's registry, as `cargo xtask oui` wrote it.
static REGISTRY: &[u8] = include_bytes!("../data/oui.bin");

/// The width in bytes and in bits of the blocks of each table, in the order they are written.
const TABLES: [(usize, u32); 3] = [(3, 24), (4, 28), (5, 36)];

const HEADER: usize = 4 + 6 * 4;

/// The organization the IEEE gave this MAC's block to, or None for a MAC given by software (see
/// [`Mac::is_local`]), a group's, or one of a block no list has.
pub fn of(mac: Mac) -> Option<String> {
    if mac.is_local() || mac.is_multicast() {
        return None;
    }
    lookup(REGISTRY, mac)
}

fn number(bytes: &[u8]) -> usize {
    bytes.iter().fold(0, |n, &b| n << 8 | usize::from(b))
}

/// The number of up to eight bytes, in 64 bits whatever the width of `usize`: a MAC and a
/// block of 36 bits don't fit in the 32 bits of some targets.
fn wide(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0, |n, &b| n << 8 | u64::from(b))
}

/// The block of `bits` that a MAC is in.
fn prefix(mac: Mac, bits: u32) -> u64 {
    wide(&mac.bytes()) >> (48 - bits)
}

/// The `at`th of the u24 ends of a list, as the range of its item.
fn range(ends: &[u8], at: usize) -> Option<std::ops::Range<usize>> {
    let end = number(ends.get(at * 3..at * 3 + 3)?);
    let start = match at {
        0 => 0,
        _ => number(&ends[at * 3 - 3..at * 3]),
    };
    Some(start..end)
}

/// The name of the block of `mac` in a registry of the form above: of the longest block that
/// has it, as a longer block is part of a shorter one the IEEE keeps, and says who has it.
pub fn lookup(registry: &[u8], mac: Mac) -> Option<String> {
    let header = registry.get(..HEADER)?;
    if &header[..4] != b"OUI1" {
        return None;
    }
    let count = |i: usize| number(&header[4 + 4 * i..8 + 4 * i]);
    let mut tables = [&registry[..0]; 3];
    let mut at = HEADER;
    for (i, (width, _)) in TABLES.iter().enumerate() {
        let size = count(i) * (width + 2);
        tables[i] = registry.get(at..at + size)?;
        at += size;
    }
    let mut part = |size: usize| {
        let part = registry.get(at..at + size);
        at += size;
        part
    };
    let name_ends = part(count(3) * 3)?;
    let tokens = part(count(4) * 2)?;
    let word_ends = part(count(5) * 3)?;
    let text = registry.get(at..)?;
    let name = TABLES
        .iter()
        .zip(tables)
        .rev()
        .find_map(|((width, bits), rows)| {
            let row = width + 2;
            let prefix = prefix(mac, *bits);
            // A binary search over the rows where they lie, with no list of them made.
            let (mut low, mut high) = (0, rows.len() / row);
            while low < high {
                let middle = (low + high) / 2;
                let r = &rows[middle * row..][..row];
                match wide(&r[..*width]).cmp(&prefix) {
                    std::cmp::Ordering::Less => low = middle + 1,
                    std::cmp::Ordering::Greater => high = middle,
                    std::cmp::Ordering::Equal => return Some(number(&r[*width..])),
                }
            }
            None
        })?;
    let mut out = String::new();
    for token in range(name_ends, name)? {
        let word = number(tokens.get(token * 2..token * 2 + 2)?);
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(std::str::from_utf8(text.get(range(word_ends, word)?)?).ok()?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac(text: &str) -> Mac {
        text.parse().unwrap()
    }

    #[test]
    fn the_block_of_a_mac_is_counted_in_64_bits() {
        assert_eq!(prefix(mac("b8:27:eb:12:34:56"), 24), 0xb8_27eb);
        assert_eq!(prefix(mac("8c:1f:64:af:a1:23"), 36), 0x8_c1f6_4afa);
        assert_eq!(wide(&[0x8c, 0x1f, 0x64, 0xaf, 0xa1]), 0x8c_1f64_afa1);
    }

    #[test]
    fn the_committed_registry_names_a_maker() {
        for (at, name) in [
            // Apple's first block and Raspberry Pi's: of the list of 24 bits.
            ("00:03:93:00:00:01", "Apple, Inc."),
            ("b8:27:eb:12:34:56", "Raspberry Pi Foundation"),
        ] {
            assert_eq!(of(mac(at)).as_deref(), Some(name), "{at}");
        }
        // A block of 36 bits is named by its holder, not by the IEEE that keeps the 24 around it.
        let short = of(mac("8c:1f:64:af:a1:23"));
        assert_eq!(short.as_deref(), Some("DATA ELECTRONIC DEVICES, INC"));
    }

    #[test]
    fn a_mac_given_by_software_or_of_a_group_has_no_maker() {
        // Apple's block with the local bit set, as a phone's private address may look.
        let local = mac("02:03:93:00:00:01");
        assert!(local.is_local());
        assert_eq!(of(local), None);
        assert!(mac("da:a1:19:00:00:01").is_local());
        assert!(!mac("00:03:93:00:00:01").is_local());
        assert_eq!(of(mac("01:00:5e:00:00:01")), None);
    }
}
