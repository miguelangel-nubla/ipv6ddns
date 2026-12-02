//! What the providers that keep one record for each value share: which records a set of
//! values is, and what to do to the records a server has so that they are exactly those.

use std::collections::BTreeSet;
use std::net::IpAddr;

use async_trait::async_trait;
use values::Fqdn;

use crate::{Error, Values, parse_address};

/// The types of record a set of values is of, each with its values as a server writes them:
/// both types of address, also when there is none of one, so that what is there of it goes.
pub(crate) fn kinds(values: &Values) -> Vec<(&'static str, BTreeSet<String>)> {
    match values {
        Values::Addresses(addresses) => {
            let of = |v4: bool| {
                addresses
                    .iter()
                    .filter(|ip| ip.is_ipv4() == v4)
                    .map(IpAddr::to_string)
                    .collect()
            };
            vec![("A", of(true)), ("AAAA", of(false))]
        }
        Values::Text(texts) => vec![("TXT", texts.clone())],
    }
}

/// A value a server has, in the one form it is compared in: an address however its zeros
/// are written, and a text without the quotes a server may show it in. None, of an address
/// record that has no address.
pub(crate) fn canonical(kind: &str, value: &str) -> Option<String> {
    match kind {
        "A" | "AAAA" => parse_address(value).map(|ip| ip.to_string()),
        _ => Some(unquoted(value)),
    }
}

/// Whether the values a server has of a name after an update, of the record type `kind`, as
/// it tells them, are exactly `wanted`, as [`kinds`] gives them: an error that says what it
/// has otherwise, as of an update that failed, so that a server that took a change and didn't
/// make it, or a mistake of ours, is tried again.
pub(crate) fn check<'a>(
    name: &Fqdn,
    kind: &str,
    has: impl IntoIterator<Item = &'a str>,
    wanted: &BTreeSet<String>,
) -> Result<(), Error> {
    let mut found: Vec<String> = has
        .into_iter()
        .map(|value| canonical(kind, value).unwrap_or_else(|| value.to_string()))
        .collect();
    found.sort();
    if found.iter().eq(wanted.iter()) {
        return Ok(());
    }
    let said = |list: Vec<&str>| {
        if list.is_empty() {
            "none".to_string()
        } else {
            list.join(", ")
        }
    };
    Err(Error::new(format!(
        "after the update, the provider has {} for {name} {kind}, not {}",
        said(found.iter().map(String::as_str).collect()),
        said(wanted.iter().map(String::as_str).collect())
    )))
}

/// [`check`] of each record type of `values`, of what a server has of the name: each record's
/// type and value, of whatever types. One of another type is not looked at.
pub(crate) fn verify<'a>(
    name: &Fqdn,
    values: &Values,
    has: impl IntoIterator<Item = (&'a str, &'a str)> + Clone,
) -> Result<(), Error> {
    for (kind, wanted) in kinds(values) {
        let of_kind = has
            .clone()
            .into_iter()
            .filter(|(of, _)| of.eq_ignore_ascii_case(kind))
            .map(|(_, value)| value);
        check(name, kind, of_kind, &wanted)?;
    }
    Ok(())
}

/// [`verify`] of the addresses of a server whose records can be turned off, each with whether
/// it is on: an address with a record turned off is left as it is, so it is left out of both
/// sides.
pub(crate) fn verify_on(
    name: &Fqdn,
    wanted: &BTreeSet<IpAddr>,
    has: &[(IpAddr, bool)],
) -> Result<(), Error> {
    let off: BTreeSet<IpAddr> = has
        .iter()
        .filter(|(_, on)| !on)
        .map(|(ip, _)| *ip)
        .collect();
    let expected = Values::Addresses(wanted.difference(&off).copied().collect());
    let served: Vec<(&str, String)> = has
        .iter()
        .filter(|(ip, _)| !off.contains(ip))
        .map(|(ip, _)| (crate::record_type(*ip), ip.to_string()))
        .collect();
    verify(
        name,
        &expected,
        served.iter().map(|(kind, ip)| (*kind, ip.as_str())),
    )
}

/// A text as a zone file writes it: in quotes, with those inside it and the backslashes
/// escaped.
pub(crate) fn quoted(text: &str) -> String {
    format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\""))
}

/// A text without the quotes around it, if it has them, and what they escaped as it was.
pub(crate) fn unquoted(text: &str) -> String {
    let text = text.trim();
    match text.strip_prefix('"').and_then(|t| t.strip_suffix('"')) {
        Some(inner) => inner.replace("\\\"", "\"").replace("\\\\", "\\"),
        None => text.to_string(),
    }
}

/// The name as most providers take it: without its zone, and as `apex` for the zone itself.
pub(crate) fn relative(name: &Fqdn, zone: &Fqdn, apex: &str) -> Result<String, Error> {
    match name.relative_to(zone) {
        Some("") => Ok(apex.to_string()),
        Some(relative) => Ok(relative.to_string()),
        None => Err(Error::new(format!("{name} is not of the zone {zone}"))),
    }
}

/// An identifier nobody else has, for a record a provider wants named: as a UUID is written.
pub(crate) fn new_id() -> String {
    use std::hash::{BuildHasher, Hasher};
    let random = || {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    };
    let (a, b) = (random(), random());
    format!(
        "{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        a >> 32,
        (a >> 16) & 0xffff,
        a & 0xfff,
        0x8000 | (b >> 48) & 0x3fff,
        b & 0xffff_ffff_ffff
    )
}

/// A record a server has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Kept<Id> {
    pub id: Id,
    pub value: String,
    /// None, of a server that tells none.
    pub ttl: Option<u64>,
}

/// What to do to the records of one type so that they are exactly the wanted ones.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Changes<Id> {
    /// The values to make a record of: first, so that the name is never without one.
    pub create: Vec<String>,
    /// The records to delete: those of other values, and all but one of those of one value.
    pub delete: Vec<Id>,
    /// The records that stay, and have another TTL than the wanted one.
    pub retime: Vec<Kept<Id>>,
}

impl<Id> Changes<Id> {
    pub fn is_empty(&self) -> bool {
        self.create.is_empty() && self.delete.is_empty() && self.retime.is_empty()
    }
}

/// What to do to `kept`, the records of one type that a server has of a name, so that they
/// are exactly `wanted`, each with `ttl` when one is wanted.
pub(crate) fn changes<Id: Clone>(
    kind: &str,
    kept: &[Kept<Id>],
    wanted: &BTreeSet<String>,
    ttl: Option<u64>,
) -> Result<Changes<Id>, Error> {
    let mut seen = BTreeSet::new();
    let mut changes = Changes {
        create: Vec::new(),
        delete: Vec::new(),
        retime: Vec::new(),
    };
    for record in kept {
        let value = canonical(kind, &record.value).ok_or_else(|| {
            Error::new(format!(
                "a record of the type {kind} is {:?}, which is not of its type",
                record.value
            ))
        })?;
        if !wanted.contains(&value) || !seen.insert(value) {
            changes.delete.push(record.id.clone());
        } else if ttl.is_some() && record.ttl.is_some() && record.ttl != ttl {
            changes.retime.push(record.clone());
        }
    }
    changes.create = wanted.difference(&seen).cloned().collect();
    Ok(changes)
}

/// The API of a provider that keeps one record for each value, each with an identifier.
#[async_trait]
pub(crate) trait PerRecord: Send + Sync {
    type Id: Clone + Send + Sync;

    /// The records of that type that the server has of the name, and of no other name.
    async fn list(&self, name: &Fqdn, kind: &str) -> Result<Vec<Kept<Self::Id>>, Error>;
    async fn create(&self, name: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<(), Error>;
    async fn delete(&self, id: &Self::Id) -> Result<(), Error>;
    /// Gives a record that stays the TTL.
    async fn retime(
        &self,
        name: &Fqdn,
        kind: &str,
        record: &Kept<Self::Id>,
        ttl: u64,
    ) -> Result<(), Error>;
}

/// Makes the records of the name exactly the values, at such a provider: the missing ones
/// first, then the others out, then the TTL of those that stay. It returns whether it
/// changed anything.
pub(crate) async fn apply<P: PerRecord>(
    api: &P,
    name: &Fqdn,
    values: &Values,
    ttl: u64,
) -> Result<bool, Error> {
    let mut changed = false;
    for (kind, wanted) in kinds(values) {
        let kept = api
            .list(name, kind)
            .await
            .map_err(|e| e.while_doing(format_args!("reading the {kind} records of {name}")))?;
        let changes = changes(kind, &kept, &wanted, Some(ttl))?;
        changed |= !changes.is_empty();
        for value in &changes.create {
            api.create(name, kind, value, ttl).await.map_err(|e| {
                e.while_doing(format_args!("making the {kind} record {value} of {name}"))
            })?;
        }
        for id in &changes.delete {
            api.delete(id)
                .await
                .map_err(|e| e.while_doing(format_args!("deleting a {kind} record of {name}")))?;
        }
        for record in &changes.retime {
            api.retime(name, kind, record, ttl).await.map_err(|e| {
                e.while_doing(format_args!(
                    "setting the TTL of the {kind} record {} of {name}",
                    record.value
                ))
            })?;
        }
        // What was changed is read back: a type nothing was done to is as it was just read.
        if !changes.is_empty() {
            let after = api.list(name, kind).await.map_err(|e| {
                e.while_doing(format_args!(
                    "reading the {kind} records of {name} after the update"
                ))
            })?;
            check(
                name,
                kind,
                after.iter().map(|record| record.value.as_str()),
                &wanted,
            )?;
        }
    }
    Ok(changed)
}

/// The values of the TXT records of the name, at such a provider, as
/// [`crate::Provider::texts`] gives them.
pub(crate) async fn texts<P: PerRecord>(api: &P, name: &Fqdn) -> Result<BTreeSet<String>, Error> {
    let kept = api
        .list(name, "TXT")
        .await
        .map_err(|e| e.while_doing(format_args!("reading the TXT records of {name}")))?;
    Ok(kept.iter().map(|record| unquoted(&record.value)).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn kept(id: u32, value: &str, ttl: u64) -> Kept<u32> {
        Kept {
            id,
            value: value.into(),
            ttl: Some(ttl),
        }
    }

    fn set(values: &[&str]) -> BTreeSet<String> {
        values.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn the_missing_are_made_and_the_others_and_the_doubles_go() {
        let has = [
            kept(1, "2001:db8::1", 300),
            kept(2, "2001:0db8:0:0:0:0:0:1", 300),
            kept(3, "2001:db8::2", 300),
            kept(4, "2001:db8::3", 60),
        ];
        let wanted = set(&["2001:db8::1", "2001:db8::3", "2001:db8::4"]);
        let changes = changes("AAAA", &has, &wanted, Some(300)).unwrap();
        assert_eq!(changes.create, ["2001:db8::4"]);
        assert_eq!(
            changes.delete,
            [2, 3],
            "the same address written another way, and another"
        );
        assert_eq!(changes.retime, [kept(4, "2001:db8::3", 60)]);

        let same = super::changes("AAAA", &has[..1], &set(&["2001:db8::1"]), Some(300)).unwrap();
        assert!(same.is_empty());
        let none = super::changes("AAAA", &has, &set(&[]), None).unwrap();
        assert_eq!(none.delete, [1, 2, 3, 4]);
        assert!(super::changes("A", &[kept(1, "router", 300)], &set(&[]), None).is_err());
    }

    /// A server of one record for each value, which takes a new record as made, and makes it
    /// alone when it doesn't `ignore` it.
    #[derive(Default)]
    struct Server {
        records: std::sync::Mutex<Vec<(String, Kept<u32>)>>,
        ignores: bool,
    }

    #[async_trait]
    impl PerRecord for Server {
        type Id = u32;

        async fn list(&self, _: &Fqdn, kind: &str) -> Result<Vec<Kept<u32>>, Error> {
            let records = self.records.lock().unwrap();
            let of_kind = records.iter().filter(|(of, _)| of == kind);
            Ok(of_kind.map(|(_, record)| record.clone()).collect())
        }

        async fn create(&self, _: &Fqdn, kind: &str, value: &str, ttl: u64) -> Result<(), Error> {
            if !self.ignores {
                let mut records = self.records.lock().unwrap();
                let id = u32::try_from(records.len()).unwrap() + 100;
                records.push((kind.to_string(), kept(id, value, ttl)));
            }
            Ok(())
        }

        async fn delete(&self, id: &u32) -> Result<(), Error> {
            self.records.lock().unwrap().retain(|(_, r)| r.id != *id);
            Ok(())
        }

        async fn retime(&self, _: &Fqdn, _: &str, _: &Kept<u32>, _: u64) -> Result<(), Error> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn what_is_written_is_read_back() {
        let name: Fqdn = "nas.example.com".parse().unwrap();
        let wanted = Values::Addresses(
            ["2001:db8::1".parse().unwrap(), "192.0.2.1".parse().unwrap()].into(),
        );
        let server = Server::default();
        assert!(apply(&server, &name, &wanted, 300).await.unwrap());
        assert!(!apply(&server, &name, &wanted, 300).await.unwrap());

        // A server that answers a write as done, and does nothing.
        let server = Server {
            ignores: true,
            ..Server::default()
        };
        server
            .records
            .lock()
            .unwrap()
            .push(("AAAA".into(), kept(1, "2001:db8::9", 300)));
        let error = apply(&server, &name, &wanted, 300).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "after the update, the provider has none for nas.example.com A, not 192.0.2.1"
        );

        let has = [("A", "192.0.2.1"), ("AAAA", "2001:0db8::1"), ("MX", "mail")];
        assert!(verify(&name, &wanted, has).is_ok());
        let error = verify(
            &name,
            &wanted,
            [
                ("A", "192.0.2.1"),
                ("AAAA", "2001:db8::1"),
                ("AAAA", "2001:db8::2"),
            ],
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "after the update, the provider has 2001:db8::1, 2001:db8::2 for nas.example.com AAAA, not 2001:db8::1"
        );
        let on = [
            ("2001:db8::1".parse().unwrap(), true),
            ("192.0.2.1".parse().unwrap(), false),
            ("192.0.2.1".parse().unwrap(), true),
        ];
        assert!(
            verify_on(&name, &["2001:db8::1".parse().unwrap()].into(), &on).is_ok(),
            "an address with a record turned off is left as it is"
        );
    }

    #[test]
    fn a_text_is_compared_without_its_quotes() {
        assert_eq!(quoted(r#"a "b" \c"#), r#""a \"b\" \\c""#);
        assert_eq!(unquoted(&quoted(r#"a "b" \c"#)), r#"a "b" \c"#);
        assert_eq!(unquoted("plain"), "plain");
        let has = [kept(1, "\"token\"", 60)];
        assert!(
            changes("TXT", &has, &set(&["token"]), Some(60))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_set_of_addresses_is_of_both_types() {
        let values = Values::Addresses(["2001:db8::1".parse().unwrap()].into());
        let kinds = kinds(&values);
        assert_eq!(kinds[0], ("A", set(&[])));
        assert_eq!(kinds[1], ("AAAA", set(&["2001:db8::1"])));
        let zone: Fqdn = "example.com".parse().unwrap();
        let name: Fqdn = "nas.example.com".parse().unwrap();
        assert_eq!(relative(&name, &zone, "@").unwrap(), "nas");
        assert_eq!(relative(&zone, &zone, "@").unwrap(), "@");
        assert!(relative(&"nas.other.org".parse().unwrap(), &zone, "@").is_err());
    }
}
