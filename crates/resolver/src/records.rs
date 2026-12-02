//! The records written in the configuration, each a line of a zone file.

use std::collections::BTreeMap;

use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use hickory_proto::serialize::txt::Parser;

/// Reads the records of a zone, or with no zone those of a resolver, whose names are written
/// in full. What is wrong is said with the line it is in.
///
/// - A name is of the zone: relative to it, or in full within it.
/// - A record without a TTL has `ttl`.
/// - An SOA is the resolver's to make, and a name with a CNAME has nothing else.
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
                "a record is one line: a name, a type and its data, as printer A 192.168.1.20"
                    .into(),
            ));
        }
        // A directive of a zone file, as one that reads another file, is no record.
        if text.starts_with('$') {
            return Err(wrong(
                "a line that starts with $ is a directive of a zone file, and no record".into(),
            ));
        }
        let first = text.split_whitespace().next().unwrap_or_default();
        if zone.is_none() && !first.ends_with('.') {
            return Err(wrong(format!(
                "the name {first} must be in full, with a dot at its end, as {first}.: these records are of no zone"
            )));
        }
        let origin = zone.cloned().unwrap_or_else(Name::root);
        let parsed = Parser::new(format!("$TTL {ttl}\n{text}\n"), None, Some(origin.clone()))
            .parse()
            .map_err(|error| wrong(format!("it is not a record: {error}. Write a name, a type and its data, as printer A 192.168.1.20")))?;
        // With no zone, a name written relative would be taken as of the root: read again
        // with another origin, the record would differ.
        if zone.is_none() {
            let elsewhere = Name::from_ascii("relative.invalid.").ok();
            let again = Parser::new(format!("$TTL {ttl}\n{text}\n"), None, elsewhere).parse();
            if again.is_ok_and(|again| again.1 != parsed.1) {
                return Err(wrong(
                    "every name in these records must be in full, with a dot at its end: they are of no zone".into(),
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
                        "{name} is not of the zone {zone}: a zone's records are of its names, relative to it or in full within it"
                    )));
                }
                if record.dns_class != DNSClass::IN {
                    return Err(wrong(format!(
                        "the class {} is not answered: a record is of IN, or of no class written",
                        record.dns_class
                    )));
                }
                match record.record_type() {
                    RecordType::SOA => {
                        return Err(wrong(
                            "an SOA is made by the resolver itself: leave it out".into(),
                        ));
                    }
                    RecordType::OPT
                    | RecordType::TSIG
                    | RecordType::ANY
                    | RecordType::AXFR
                    | RecordType::IXFR => {
                        return Err(wrong(format!(
                            "the type {} is of a message, and not of a name",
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
                "it has no record: write a name, a type and its data, as printer A 192.168.1.20"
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
                "{name} has a CNAME and other records: a name with a CNAME has nothing else, as its data is the target's"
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
                .contains("is not of the zone lan.example.com.")
        );
        assert!(
            error(&["printer A 192.168.1.300"], Some(&zone))
                .starts_with("\"printer A 192.168.1.300\": it is not a record: ")
        );
        assert!(
            error(&["@ SOA a. b. 1 2 3 4 5"], Some(&zone))
                .contains("an SOA is made by the resolver itself")
        );
        assert!(error(&["$INCLUDE /etc/passwd"], Some(&zone)).contains("is a directive"));
        assert!(
            error(&["a A 192.0.2.1\nb A 192.0.2.2"], Some(&zone)).contains("a record is one line")
        );
        assert!(
            error(&["files CNAME nas", "files A 192.0.2.1"], Some(&zone))
                .starts_with("files.lan.example.com. has a CNAME and other records")
        );
        assert!(
            error(&["www.example.com CNAME nas.lan.example.com."], None)
                .contains("must be in full, with a dot at its end, as www.example.com.")
        );
        assert!(error(&["printer A"], Some(&zone)).contains("it is not a record"));
        assert!(error(&["printer CH A 192.168.1.20"], Some(&zone)).starts_with("\"printer CH A"));
        assert!(error(&[""], Some(&zone)).contains("a record is one line"));
        assert!(
            error(&["www.example.com. CNAME nas"], None)
                .contains("every name in these records must be in full")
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
