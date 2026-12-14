//! `cargo xtask oui`: writes the IEEE's registry of MAC blocks to crates/discovery/data/oui.bin,
//! in the format crates/discovery/src/vendor.rs reads.
//!
//! It reads the IEEE's public lists, which you download first:
//!
//! ```sh
//! curl -O https://standards-oui.ieee.org/oui/oui.csv
//! curl -O https://standards-oui.ieee.org/oui28/mam.csv
//! curl -O https://standards-oui.ieee.org/oui36/oui36.csv
//! cargo xtask oui oui.csv mam.csv oui36.csv
//! ```

use std::collections::{BTreeMap, BTreeSet};

/// Splits one CSV line into fields: a quoted field may contain commas, and "" is a quote.
fn fields(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                chars.next();
                field.push('"');
            }
            '"' => quoted = !quoted,
            ',' if !quoted => out.push(std::mem::take(&mut field)),
            c => field.push(c),
        }
    }
    out.push(field);
    out
}

/// Encodes the lists into the registry file: see crates/discovery/src/vendor.rs for its format.
pub fn encode(lists: &[String]) -> Result<Vec<u8>, String> {
    // For each prefix width in hex digits (6, 7, 9), each block's name.
    let mut tables: [BTreeMap<u64, String>; 3] = Default::default();
    for list in lists {
        for line in list.lines().skip(1).filter(|line| !line.trim().is_empty()) {
            let fields = fields(line);
            let [registry, assignment, name, ..] = fields.as_slice() else {
                return Err(format!("a line of too few fields: {line}"));
            };
            let table = match (registry.as_str(), assignment.len()) {
                ("MA-L", 6) => 0,
                ("MA-M", 7) => 1,
                ("MA-S", 9) => 2,
                _ => continue,
            };
            let name = name.split_whitespace().collect::<Vec<_>>().join(" ");
            // A block whose holder asked to stay unnamed says nothing about the maker.
            if name.is_empty() || name.eq_ignore_ascii_case("private") {
                continue;
            }
            let prefix = u64::from_str_radix(assignment, 16)
                .map_err(|_| format!("not a block: {assignment}"))?;
            tables[table].insert(prefix, name);
        }
    }
    // Each name and each word is stored once, and a name is a list of word indexes, since the
    // same words ("Co.,", "Ltd.", "Technology") make up most names.
    let names: Vec<&str> = tables
        .iter()
        .flat_map(|table| table.values().map(String::as_str))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let words: Vec<&str> = names
        .iter()
        .flat_map(|name| name.split(' '))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    for (what, count) in [("names", names.len()), ("words", words.len())] {
        if count > usize::from(u16::MAX) {
            return Err(format!("{count} {what}, more than an index of 16 bits"));
        }
    }
    let index = |list: &[&str]| -> BTreeMap<String, u16> {
        list.iter()
            .enumerate()
            .map(|(i, item)| (item.to_string(), i as u16))
            .collect()
    };
    let (name_index, word_index) = (index(&names), index(&words));
    let tokens: Vec<u16> = names
        .iter()
        .flat_map(|name| name.split(' ').map(|word| word_index[word]))
        .collect();
    let mut out = b"OUI1".to_vec();
    for count in tables
        .iter()
        .map(BTreeMap::len)
        .chain([names.len(), tokens.len(), words.len()])
    {
        out.extend_from_slice(&(count as u32).to_be_bytes());
    }
    for (table, width) in tables.iter().zip([3, 4, 5]) {
        for (prefix, name) in table {
            out.extend_from_slice(&prefix.to_be_bytes()[8 - width..]);
            out.extend_from_slice(&name_index[name].to_be_bytes());
        }
    }
    let ends = |out: &mut Vec<u8>, lengths: &mut dyn Iterator<Item = usize>| {
        let mut end = 0u32;
        for length in lengths {
            end += length as u32;
            out.extend_from_slice(&end.to_be_bytes()[1..]);
        }
    };
    ends(
        &mut out,
        &mut names.iter().map(|name| name.split(' ').count()),
    );
    for token in &tokens {
        out.extend_from_slice(&token.to_be_bytes());
    }
    ends(&mut out, &mut words.iter().map(|word| word.len()));
    for word in &words {
        out.extend_from_slice(word.as_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use discovery::Mac;
    use discovery::vendor::lookup;

    const LISTS: [&str; 3] = [
        "Registry,Assignment,Organization Name,Organization Address\n\
         MA-L,286FB9,\"Nokia Shanghai Bell Co., Ltd.\",\"No.388 Ning Qiao Road\"\n\
         MA-L,001122,CIMSYS  Inc,somewhere\n\
         MA-L,70B3D5,IEEE Registration Authority,\n\
         MA-L,8C1F64,IEEE Registration Authority,\n",
        "Registry,Assignment,Organization Name,Organization Address\n\
         MA-M,70B3D57,\"Say \"\"Hi\"\" Ltd\",x\n\
         MA-M,70B3D58,Private,\n",
        "Registry,Assignment,Organization Name,Organization Address\n\
         MA-S,8C1F64AFA,\"DATA ELECTRONIC DEVICES, INC\",32 NORTHWESTERN DR\n",
    ];

    fn registry() -> Vec<u8> {
        encode(&LISTS.map(String::from)).unwrap()
    }

    fn mac(text: &str) -> Mac {
        text.parse().unwrap()
    }

    #[test]
    fn a_mac_is_named_by_its_longest_block() {
        let registry = registry();
        for (at, name) in [
            ("28:6f:b9:01:02:03", Some("Nokia Shanghai Bell Co., Ltd.")),
            ("00:11:22:33:44:55", Some("CIMSYS Inc")),
            ("70:b3:d5:7f:ff:ff", Some("Say \"Hi\" Ltd")),
            ("70:b3:d5:80:00:00", Some("IEEE Registration Authority")),
            ("8c:1f:64:af:a1:23", Some("DATA ELECTRONIC DEVICES, INC")),
            ("8c:1f:64:af:b1:23", Some("IEEE Registration Authority")),
            ("00:11:23:00:00:00", None),
            ("ff:ff:ff:00:00:00", None),
        ] {
            assert_eq!(lookup(&registry, mac(at)).as_deref(), name, "{at}");
        }
        assert_eq!(lookup(b"OUI2", mac("00:11:22:33:44:55")), None);
        assert_eq!(lookup(&registry[..30], mac("00:11:22:33:44:55")), None);
    }
}
