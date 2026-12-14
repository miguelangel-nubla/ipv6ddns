//! The records written in the configuration, each a line of a zone file.

use std::collections::BTreeMap;

use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::Parser;

/// Reads a zone's records, or with no zone a resolver's, whose names are written in full. Each
/// error names the line it is in.
///
/// - A name belongs to the zone: relative to it, or in full within it.
/// - A record without a TTL gets `ttl`.
/// - The SOA is the resolver's to make, and a name with a CNAME has nothing else.
pub fn parse(
    lines: &[String],
    zone: Option<&Name>,
    ttl: u32,
) -> Result<BTreeMap<Name, Vec<Record>>, String> {
    let mut records: BTreeMap<Name, Vec<Record>> = BTreeMap::new();
    for line in lines {
        let wrong = |why: String| format!("{line:?}: {why}");
        let text = line.trim();
        if text.is_empty() || text.contains(['\n', '\r']) {
            return Err(wrong(
                "a record is one line: a name, a type and its data, such as printer A 192.168.1.20"
                    .into(),
            ));
        }
        // A zone-file directive, such as one that includes another file, is not a record.
        if text.starts_with('$') {
            return Err(wrong(
                "a line that starts with $ is a zone-file directive, not a record".into(),
            ));
        }
        let first = text.split_whitespace().next().unwrap_or_default();
        if zone.is_none() && !first.ends_with('.') {
            return Err(wrong(format!(
                "the name {first} must be written in full, with a trailing dot, such as {first}.: these records belong to no zone"
            )));
        }
        let origin = zone.cloned().unwrap_or_else(Name::root);
        let parsed = Parser::new(format!("$TTL {ttl}\n{text}\n"), None, Some(origin.clone()))
            .parse()
            .map_err(|error| wrong(format!("it is not a record: {error}. Write a name, a type and its data, such as printer A 192.168.1.20")))?;
        // With no zone, a relative name would be taken as under the root: read again with another
        // origin, the record would differ.
        if zone.is_none() {
            let elsewhere = Name::from_ascii("relative.invalid.").ok();
            let again = Parser::new(format!("$TTL {ttl}\n{text}\n"), None, elsewhere).parse();
            if again.is_ok_and(|again| again.1 != parsed.1) {
                return Err(wrong(
                    "every name in these records must be written in full, with a trailing dot: they belong to no zone".into(),
                ));
            }
        }
        let mut any = false;
        for set in parsed.1.values() {
            for record in set.records_without_rrsigs() {
                any = true;
                let name = record.name.to_lowercase();
                if let Some(zone) = zone
                    && !zone.zone_of(&name)
                {
                    return Err(wrong(format!(
                        "{name} is not in the zone {zone}: a zone's records are for its own names, written relative to it or in full"
                    )));
                }
                if record.dns_class != DNSClass::IN {
                    return Err(wrong(format!(
                        "the class {} isn't served: write IN, or no class",
                        record.dns_class
                    )));
                }
                match record.record_type() {
                    RecordType::SOA => {
                        return Err(wrong(
                            "the resolver makes the SOA itself: leave it out".into(),
                        ));
                    }
                    RecordType::OPT
                    | RecordType::TSIG
                    | RecordType::ANY
                    | RecordType::AXFR
                    | RecordType::IXFR => {
                        return Err(wrong(format!(
                            "the type {} belongs to a message, not to a name",
                            record.record_type()
                        )));
                    }
                    _ => {}
                }
                let mut record = record.clone();
                record.name = name.clone();
                records.entry(name).or_default().push(record);
            }
        }
        if !any {
            return Err(wrong(
                "it has no record: write a name, a type and its data, such as printer A 192.168.1.20"
                    .into(),
            ));
        }
    }
    for (name, of_name) in &records {
        let cnames = of_name
            .iter()
            .filter(|record| matches!(record.data, RData::CNAME(_)))
            .count();
        if cnames > 1 || (cnames == 1 && of_name.len() > 1) {
            return Err(format!(
                "{name} has a CNAME and other records: a name with a CNAME can't have any other records"
            ));
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lines(list: &[&str]) -> Vec<String> {
        list.iter().map(ToString::to_string).collect()
    }

    fn told(records: &BTreeMap<Name, Vec<Record>>) -> Vec<String> {
        records
            .values()
            .flatten()
            .map(|r| format!("{} {} {} {}", r.name, r.ttl, r.record_type(), r.data))
            .collect()
    }

    #[test]
    fn a_zones_records_are_read_relative_to_it() {
        let zone = Name::from_ascii("lan.example.com.").unwrap();
        let records = parse(
            &lines(&[
                "printer A 192.168.1.20",
                "Printer 300 IN TXT \"color\"",
                "files CNAME nas",
                "*.dev CNAME nas.lan.example.com.",
                "@ MX 10 mail.example.com.",
                "_ipp._tcp SRV 0 0 631 printer",
            ]),
            Some(&zone),
            60,
        )
        .unwrap();
        assert_eq!(
            told(&records),
            [
                "lan.example.com. 60 MX 10 mail.example.com.",
                "_ipp._tcp.lan.example.com. 60 SRV 0 0 631 printer.lan.example.com.",
                "*.dev.lan.example.com. 60 CNAME nas.lan.example.com.",
                "files.lan.example.com. 60 CNAME nas.lan.example.com.",
                "printer.lan.example.com. 60 A 192.168.1.20",
                "printer.lan.example.com. 300 TXT color",
            ]
        );
    }

    #[test]
    fn what_is_wrong_is_said_with_its_line() {
        let zone = Name::from_ascii("lan.example.com.").unwrap();
        let error = |list: &[&str], zone: Option<&Name>| parse(&lines(list), zone, 60).unwrap_err();
        assert!(
            error(&["printer.example.com. A 192.168.1.20"], Some(&zone))
                .contains("is not in the zone lan.example.com.")
        );
        assert!(
            error(&["printer A 192.168.1.300"], Some(&zone))
                .starts_with("\"printer A 192.168.1.300\": it is not a record: ")
        );
        assert!(
            error(&["@ SOA a. b. 1 2 3 4 5"], Some(&zone))
                .contains("the resolver makes the SOA itself")
        );
        assert!(error(&["$INCLUDE /etc/passwd"], Some(&zone)).contains("is a zone-file directive"));
        assert!(
            error(&["a A 192.0.2.1\nb A 192.0.2.2"], Some(&zone)).contains("a record is one line")
        );
        assert!(
            error(&["files CNAME nas", "files A 192.0.2.1"], Some(&zone))
                .starts_with("files.lan.example.com. has a CNAME and other records")
        );
        assert!(
            error(&["www.example.com CNAME nas.lan.example.com."], None)
                .contains("must be written in full, with a trailing dot, such as www.example.com.")
        );
        assert!(error(&["printer A"], Some(&zone)).contains("it is not a record"));
        assert!(error(&["printer CH A 192.168.1.20"], Some(&zone)).starts_with("\"printer CH A"));
        assert!(error(&[""], Some(&zone)).contains("a record is one line"));
        assert!(
            error(&["www.example.com. CNAME nas"], None)
                .contains("every name in these records must be written in full")
        );
        assert_eq!(
            told(&parse(&lines(&["note TXT \"a, b\" \"c\""]), Some(&zone), 60).unwrap()),
            ["note.lan.example.com. 60 TXT a, bc"]
        );
        assert_eq!(
            told(
                &parse(
                    &lines(&["www.example.com. CNAME nas.lan.example.com."]),
                    None,
                    60
                )
                .unwrap()
            ),
            ["www.example.com. 60 CNAME nas.lan.example.com."]
        );
    }
}
