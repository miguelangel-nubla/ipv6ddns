//! Amazon Route 53, through its API, with a user's access keys; each request is signed with AWS
//! Signature Version 4. The zone is given by its ID, and its name is read from Route 53.

use std::collections::BTreeSet;
use std::time::SystemTime;

use async_trait::async_trait;
use aws_credential_types::Credentials;
use aws_sigv4::http_request::{SignableBody, SignableRequest, SigningSettings, sign};
use aws_sigv4::sign::v4;
use quick_xml::Reader;
use quick_xml::events::Event;
use reqwest::Method;
use serde::Deserialize;
use values::{Fqdn, Secret, Span};

use crate::http::{Answer, Http, send};
use crate::records::{canonical, check, kinds, quoted, unquoted};
use crate::{Error, Provider, Values};

const VERSION: &str = "2013-04-01";
const DEFAULT_TTL: u64 = 300;
/// The TTL of a challenge's TXT records, which are read once and removed.
const TEXT_TTL: u64 = 60;

/// Amazon Route 53, through its API, with a user's access keys; each request is signed with AWS
/// Signature Version 4. The zone is given by its ID, and its name is read from Route 53.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The access key of a user that may read the zone and change its records.
    pub access_key_id: String,
    /// The access key's secret.
    pub secret_access_key: Secret,
    /// The hosted zone's ID, such as `Z0123456789ABCDEFGHIJ`. Its name is read from Route 53.
    pub hosted_zone_id: String,
    /// The TTL of the records. Default: five minutes.
    #[serde(default)]
    pub ttl: Option<Span>,
    /// The account's region, such as `cn-north-1`. Needed only for China and GovCloud, which are
    /// separate from the rest of AWS: Route 53 is one service for every other region.
    #[serde(default)]
    pub region: Option<String>,
    /// Where the API is: another than Route 53's only in the tests.
    #[serde(skip)]
    pub api: Option<String>,
}

pub struct Route53 {
    settings: Settings,
    /// Where the API is, and the region its requests are signed for.
    api: String,
    signed_for: &'static str,
    ttl: u64,
    http: Http,
}

/// A record set, as Route 53 lists it.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct RecordSet {
    name: String,
    kind: String,
    ttl: u64,
    values: Vec<String>,
    /// Set on one of several record sets of a name that Route 53 chooses between, such as weighted
    /// ones.
    chosen_by: bool,
    /// Set on an alias, which has no TTL or values of its own.
    alias: bool,
}

/// The text of each element of an XML document, with the names of its enclosing elements.
fn texts(document: &str) -> Vec<(Vec<String>, String)> {
    let mut reader = Reader::from_str(document);
    let mut path: Vec<String> = Vec::new();
    let mut found: Vec<(Vec<String>, String)> = Vec::new();
    // Set right after text or an entity reference that the next one continues: the rest of a value
    // split by a character reference, not another element's text.
    let mut joins = false;
    while let Ok(event) = reader.read_event() {
        match event {
            Event::Start(element) => {
                joins = false;
                let local = element.local_name();
                let name: &str = local.as_ref();
                path.push(name.to_string());
            }
            Event::End(_) => {
                joins = false;
                path.pop();
            }
            Event::Text(text) => {
                let text: &str = &text;
                let text = text.trim();
                match found.last_mut().filter(|_| joins) {
                    Some((_, before)) => before.push_str(text),
                    None => found.push((path.clone(), text.to_string())),
                }
                joins = true;
            }
            Event::GeneralRef(reference) => {
                // Text that is escaped, such as the quotes in a TXT record's value.
                let name: &str = &reference;
                let c = match name {
                    "quot" => "\"",
                    "amp" => "&",
                    "lt" => "<",
                    "gt" => ">",
                    "apos" => "'",
                    _ => "",
                };
                match found.last_mut().filter(|_| joins) {
                    Some((_, text)) => text.push_str(c),
                    None => found.push((path.clone(), c.to_string())),
                }
                joins = true;
            }
            Event::Eof => break,
            _ => {}
        }
    }
    found
}

/// The record sets of a list.
fn record_sets(document: &str) -> Vec<RecordSet> {
    let mut sets: Vec<RecordSet> = Vec::new();
    for (path, text) in texts(document) {
        let Some(at) = path.iter().position(|part| part == "ResourceRecordSet") else {
            continue;
        };
        // A new set starts at a name.
        let field = path[at + 1..].join("/");
        if field == "Name" || sets.is_empty() {
            sets.push(RecordSet::default());
        }
        let Some(set) = sets.last_mut() else { continue };
        match field.as_str() {
            "Name" => set.name = text,
            "Type" => set.kind = text,
            "TTL" => set.ttl = text.parse().unwrap_or(0),
            "ResourceRecords/ResourceRecord/Value" => set.values.push(text),
            "SetIdentifier" => set.chosen_by = true,
            field if field.starts_with("AliasTarget/") => set.alias = true,
            _ => {}
        }
    }
    sets
}

/// A name as Route 53 writes it, in the form used for comparison: lower case, without the trailing
/// dot, and with `*` written as `\052`.
fn plain(name: &str) -> String {
    name.trim_end_matches('.')
        .replace("\\052", "*")
        .to_ascii_lowercase()
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// A change in a batch: the set as it should be, or as it is, to delete it.
fn change(action: &str, name: &str, kind: &str, ttl: u64, values: &[String]) -> String {
    let records: String = values
        .iter()
        .map(|value| {
            format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                escaped(value)
            )
        })
        .collect();
    format!(
        "<Change><Action>{action}</Action><ResourceRecordSet><Name>{}</Name><Type>{kind}</Type><TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet></Change>",
        escaped(name)
    )
}

/// Where Route 53's API is for an account in `region`, and the region requests are signed for.
/// China and GovCloud have their own; every other region uses the global one.
fn partition(region: Option<&str>) -> Result<(&'static str, &'static str), String> {
    let Some(region) = region.map(str::trim) else {
        return Ok(("https://route53.amazonaws.com", "us-east-1"));
    };
    let mut parts = region.split('-');
    let well_made = parts.clone().count() >= 3
        && parts.all(|part| {
            !part.is_empty()
                && part
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
        && region.ends_with(|c: char| c.is_ascii_digit());
    if !well_made {
        return Err(format!(
            "region: {region:?} is not an AWS region: write it as the console shows it, such as cn-north-1 or us-gov-west-1, or leave it out"
        ));
    }
    Ok(if region.starts_with("cn-") {
        ("https://route53.amazonaws.com.cn", "cn-northwest-1")
    } else if region.starts_with("us-gov-") {
        ("https://route53.us-gov.amazonaws.com", "us-gov-west-1")
    } else {
        ("https://route53.amazonaws.com", "us-east-1")
    })
}

impl Route53 {
    pub fn new(settings: Settings, http: Http) -> Result<Self, String> {
        let id = settings.hosted_zone_id.trim();
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            return Err(format!(
                "hosted_zone_id: {:?} is not a hosted zone ID: write it as the console shows it, such as Z0123456789ABCDEFGHIJ",
                settings.hosted_zone_id
            ));
        }
        let (api, signed_for) = partition(settings.region.as_deref())?;
        Ok(Self {
            ttl: settings.ttl.map_or(DEFAULT_TTL, |span| span.0.as_secs()),
            api: settings.api.clone().unwrap_or_else(|| api.to_string()),
            signed_for,
            settings,
            http,
        })
    }

    /// The name's record sets of that type: one or none, except for sets Route 53 chooses between.
    async fn sets(&self, name: &Fqdn, kind: &str) -> Result<Vec<RecordSet>, Error> {
        let query = [
            ("name", name.with_dot()),
            ("type", kind.to_string()),
            ("maxitems", "10".to_string()),
        ];
        let listed = self.call(Method::GET, "/rrset", &query, None).await?;
        // The list starts at the requested name and continues with the names after it.
        Ok(record_sets(&String::from_utf8_lossy(&listed.body))
            .into_iter()
            .filter(|set| plain(&set.name) == name.as_str() && set.kind == kind)
            .collect())
    }

    /// Calls the API about the hosted zone, where `path` follows the zone in the URL.
    async fn call(
        &self,
        method: Method,
        path: &str,
        query: &[(&str, String)],
        body: Option<String>,
    ) -> Result<Answer, Error> {
        let api = &self.api;
        let base = format!(
            "{api}/{VERSION}/hostedzone/{}{path}",
            self.settings.hosted_zone_id.trim()
        );
        let url = if query.is_empty() {
            reqwest::Url::parse(&base)
        } else {
            reqwest::Url::parse_with_params(&base, query)
        }
        .map_err(|error| Error::new(format!("the API's URL is not valid: {error}")))?;
        let body = body.unwrap_or_default();
        let unsigned = |error: &dyn std::fmt::Display| {
            Error::new(format!("the request can't be signed: {error}"))
        };
        let identity = Credentials::new(
            &self.settings.access_key_id,
            self.settings.secret_access_key.expose(),
            None,
            None,
            "settings",
        )
        .into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(self.signed_for)
            .name("route53")
            .time(SystemTime::now())
            .settings(SigningSettings::default())
            .build()
            .map_err(|error| unsigned(&error))?
            .into();
        let headers = [("content-type", "text/xml")];
        let signable = SignableRequest::new(
            method.as_str(),
            url.as_str(),
            headers.into_iter(),
            SignableBody::Bytes(body.as_bytes()),
        )
        .map_err(|error| unsigned(&error))?;
        let (instructions, _) = sign(signable, &params)
            .map_err(|error| unsigned(&error))?
            .into_parts();
        let mut request = self
            .http
            .client()
            .request(method, url)
            .header("content-type", "text/xml");
        for (name, value) in instructions.headers() {
            request = request.header(name, value);
        }
        if !body.is_empty() {
            request = request.body(body);
        }
        let answer = send(request).await?;
        if answer.status.is_success() {
            return Ok(answer);
        }
        let said = texts(&String::from_utf8_lossy(&answer.body));
        let of = |field: &str| {
            said.iter()
                .find(|(path, _)| path.last().is_some_and(|last| last == field))
                .map(|(_, text)| text.clone())
                .unwrap_or_default()
        };
        let (code, message) = (of("Code"), of("Message"));
        let hint = match code.as_str() {
            "InvalidClientTokenId" | "SignatureDoesNotMatch" | "UnrecognizedClientException" => {
                ". The keys were refused: check access_key_id and secret_access_key"
            }
            "AccessDenied" | "AccessDeniedException" => {
                ". The user isn't allowed to do this: it needs route53:GetHostedZone, route53:ListResourceRecordSets and route53:ChangeResourceRecordSets on the zone"
            }
            "NoSuchHostedZone" => {
                ". The account has no hosted zone with that ID: check hosted_zone_id"
            }
            _ => "",
        };
        let mut error = answer.refused(&format!("{code}: {message}{hint}"));
        // Rate-limited, or a previous change to the zone is still in progress.
        if ["Throttling", "PriorRequestNotComplete"].contains(&code.as_str())
            && error.retry_after.is_none()
        {
            error.retry_after = Some(std::time::Duration::from_secs(2));
        }
        Err(error)
    }
}

#[async_trait]
impl Provider for Route53 {
    /// Returned each time: the zone's name is read once at start, and the names are under it. A
    /// hosted zone's name doesn't change, so updates don't fetch it again: they write by ID, and a
    /// deleted zone shows up as an error there.
    async fn zone(&self) -> Result<Fqdn, Error> {
        let id = self.settings.hosted_zone_id.trim();
        let answer = self
            .call(Method::GET, "", &[], None)
            .await
            .map_err(|e| e.while_doing(format_args!("asking for the hosted zone {id}")))?;
        let said = texts(&String::from_utf8_lossy(&answer.body));
        let name = said
            .iter()
            .find(|(path, _)| path.ends_with(&["HostedZone".to_string(), "Name".to_string()]))
            .map(|(_, text)| plain(text))
            .unwrap_or_default();
        let zone: Fqdn = name.parse().map_err(|_| {
            Error::new(format!(
                "Route 53 told no name of the hosted zone {id}: {name:?}"
            ))
        })?;
        Ok(zone)
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let ttl = match values {
            Values::Addresses(_) => self.ttl,
            Values::Text(_) => TEXT_TTL,
        };
        let owner = name.with_dot();
        let mut changes = String::new();
        let mut changed = Vec::new();
        for (kind, wanted) in kinds(values) {
            let sets = self
                .sets(name, kind)
                .await
                .map_err(|e| e.while_doing(format_args!("reading the {kind} records of {name}")))?;
            if sets.iter().any(|set| set.chosen_by) {
                return Err(Error::new(format!(
                    "{name} has several sets of {kind} records that Route 53 chooses between, such as weighted ones: ipv6ddns doesn't manage such a name"
                )));
            }
            let current = sets.first();
            let mut has = BTreeSet::new();
            for value in current.iter().flat_map(|set| &set.values) {
                has.insert(canonical(kind, value).ok_or_else(|| {
                    Error::new(format!("{name} has a {kind} record whose value, {value:?}, isn't valid for its type"))
                })?);
            }
            let before = changes.len();
            match current {
                // An alias belongs to a user, since ipv6ddns writes none, and Route 53 deletes one
                // only as it is, by its target, so it's left alone. Wanted values of its type
                // replace it.
                Some(current) if wanted.is_empty() && current.alias => {}
                Some(current) if wanted.is_empty() => {
                    // A set is deleted exactly as it is, value for value.
                    changes.push_str(&change(
                        "DELETE",
                        &owner,
                        kind,
                        current.ttl,
                        &current.values,
                    ));
                }
                None if wanted.is_empty() => {}
                _ if has == wanted && current.is_some_and(|set| set.ttl == ttl) => {}
                _ => {
                    let values: Vec<String> = wanted
                        .iter()
                        .map(|value| {
                            if kind == "TXT" {
                                quoted(value)
                            } else {
                                value.clone()
                            }
                        })
                        .collect();
                    changes.push_str(&change("UPSERT", &owner, kind, ttl, &values));
                }
            }
            if changes.len() > before {
                changed.push((kind, wanted));
            }
        }
        if changes.is_empty() {
            return Ok(());
        }
        // One batch: Route 53 applies all of it, or none.
        let batch = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ChangeResourceRecordSetsRequest xmlns=\"https://route53.amazonaws.com/doc/{VERSION}/\"><ChangeBatch><Changes>{changes}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"
        );
        self.call(Method::POST, "/rrset", &[], Some(batch))
            .await
            .map_err(|e| e.while_doing(format_args!("writing the records of {name}")))?;
        // The changes are read back. The API lists a change as soon as it accepts it: PENDING
        // refers to its name servers, which get it within a minute.
        for (kind, wanted) in changed {
            let sets = self.sets(name, kind).await.map_err(|e| {
                e.while_doing(format_args!(
                    "reading the {kind} records of {name} after the update"
                ))
            })?;
            let values = sets.iter().flat_map(|set| &set.values);
            check(name, kind, values.map(String::as_str), &wanted)?;
        }
        Ok(())
    }

    fn writes_text(&self) -> bool {
        true
    }

    async fn texts(&self, name: &Fqdn) -> Result<Option<BTreeSet<String>>, Error> {
        let sets = self
            .sets(name, "TXT")
            .await
            .map_err(|e| e.while_doing(format_args!("reading the TXT records of {name}")))?;
        Ok(Some(
            sets.iter()
                .flat_map(|set| &set.values)
                .map(|value| unquoted(value))
                .collect(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex as StdMutex};

    use serde_json::json;

    use super::*;
    use crate::testing::{Fake, Reply, Request};

    type Sets = Arc<StdMutex<BTreeMap<(String, String), (u64, Vec<String>)>>>;

    fn xml(status: u16, body: String) -> Reply {
        Reply::text(status, &body)
    }

    fn serve(sets: &Sets, batches: &Arc<StdMutex<usize>>) -> Fake {
        let (sets, batches) = (Arc::clone(sets), Arc::clone(batches));
        Fake::start(move |request: Request| {
            let signed = request
                .headers
                .get("authorization")
                .cloned()
                .unwrap_or_default();
            if !signed.starts_with("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/")
                || !signed.contains("/us-east-1/route53/aws4_request")
                || !request.headers.contains_key("x-amz-date")
            {
                return xml(403, "<ErrorResponse><Error><Type>Sender</Type><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error></ErrorResponse>".into());
            }
            let mut sets = sets.lock().unwrap();
            match (request.method.as_str(), request.path.as_str()) {
                ("GET", "/2013-04-01/hostedzone/Z123") => xml(200, "<GetHostedZoneResponse><HostedZone><Id>/hostedzone/Z123</Id><Name>Example.com.</Name></HostedZone></GetHostedZoneResponse>".into()),
                ("GET", "/2013-04-01/hostedzone/Z123/rrset") => {
                    // From the requested name on, as Route 53 lists: later names too.
                    let from = (request.query["name"].clone(), request.query["type"].clone());
                    let listed: String = sets
                        .range(from..)
                        .map(|((name, kind), (ttl, values))| {
                            // An alias, written in the test as the single value ALIAS.
                            if values == &["ALIAS"] {
                                return format!("<ResourceRecordSet><Name>{name}</Name><Type>{kind}</Type><AliasTarget><HostedZoneId>Z2FDTNDATAQYW2</HostedZoneId><DNSName>lb.example.net.</DNSName><EvaluateTargetHealth>false</EvaluateTargetHealth></AliasTarget></ResourceRecordSet>");
                            }
                            let records: String = values.iter().map(|v| format!("<ResourceRecord><Value>{}</Value></ResourceRecord>", v.replace('"', "&quot;"))).collect();
                            format!("<ResourceRecordSet><Name>{}</Name><Type>{kind}</Type><TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>", name.replace('*', "\\052"))
                        })
                        .collect();
                    xml(200, format!("<ListResourceRecordSetsResponse><ResourceRecordSets>{listed}</ResourceRecordSets></ListResourceRecordSetsResponse>"))
                }
                ("POST", "/2013-04-01/hostedzone/Z123/rrset") => {
                    *batches.lock().unwrap() += 1;
                    let body = String::from_utf8_lossy(&request.body).into_owned();
                    for change in body.split("<Change>").skip(1) {
                        let field = |tag: &str| change.split(&format!("<{tag}>")).nth(1).and_then(|rest| rest.split(&format!("</{tag}>")).next()).unwrap_or_default().to_string();
                        let values: Vec<String> = change.split("<Value>").skip(1).filter_map(|rest| rest.split("</Value>").next()).map(str::to_string).collect();
                        let key = (field("Name"), field("Type"));
                        if field("Action") == "DELETE" {
                            // Deleted only as it is.
                            if sets.get(&key) != Some(&(field("TTL").parse().unwrap(), values)) {
                                return xml(400, "<ErrorResponse><Error><Code>InvalidChangeBatch</Code><Message>values provided do not match the current values</Message></Error></ErrorResponse>".into());
                            }
                            sets.remove(&key);
                        } else {
                            sets.insert(key, (field("TTL").parse().unwrap(), values));
                        }
                    }
                    xml(200, "<ChangeResourceRecordSetsResponse><ChangeInfo><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>".into())
                }
                _ => xml(404, "<ErrorResponse><Error><Code>NoSuchHostedZone</Code><Message>No hosted zone found with ID: Z999</Message></Error></ErrorResponse>".into()),
            }
        })
    }

    #[test]
    fn china_and_govcloud_have_their_own_api() {
        assert_eq!(
            partition(None).unwrap(),
            ("https://route53.amazonaws.com", "us-east-1")
        );
        assert_eq!(
            partition(Some("eu-west-3")).unwrap(),
            ("https://route53.amazonaws.com", "us-east-1")
        );
        assert_eq!(
            partition(Some("cn-north-1")).unwrap(),
            ("https://route53.amazonaws.com.cn", "cn-northwest-1")
        );
        assert_eq!(
            partition(Some("us-gov-east-1")).unwrap(),
            ("https://route53.us-gov.amazonaws.com", "us-gov-west-1")
        );
        for wrong in ["", "China", "cn-north", "us_east_1", "us--east-1"] {
            let error = partition(Some(wrong)).unwrap_err();
            assert!(
                error.starts_with("region: ") && error.ends_with("or leave it out"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_set_of_two_values_is_read_as_two() {
        let document = "<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>a.example.com.</Name><Type>AAAA</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>2001:db8::1</Value></ResourceRecord><ResourceRecord><Value>2001:db8::2</Value></ResourceRecord></ResourceRecords></ResourceRecordSet><ResourceRecordSet><Name>a.example.com.</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords><ResourceRecord><Value>&quot;one&quot;</Value></ResourceRecord><ResourceRecord><Value>&quot;two&quot;</Value></ResourceRecord></ResourceRecords></ResourceRecordSet></ResourceRecordSets></ListResourceRecordSetsResponse>";
        let sets = record_sets(document);
        assert_eq!(sets.len(), 2);
        assert_eq!(sets[0].values, ["2001:db8::1", "2001:db8::2"]);
        assert_eq!(sets[1].values, ["\"one\"", "\"two\""]);
    }

    fn provider(fake: &Fake, key: &str, zone: &str) -> Route53 {
        let mut settings: Settings = serde_json::from_value(json!({"access_key_id": key, "secret_access_key": "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "hosted_zone_id": zone})).unwrap();
        settings.api = Some(fake.url());
        Route53::new(settings, Http::new().unwrap()).unwrap()
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    fn stored(sets: &Sets) -> Vec<String> {
        sets.lock()
            .unwrap()
            .iter()
            .map(|((name, kind), (ttl, values))| format!("{name} {kind} {ttl} {values:?}"))
            .collect()
    }

    #[tokio::test]
    async fn the_zone_is_asked_and_its_records_change_in_one_batch() {
        let (sets, batches): (Sets, _) = (Arc::default(), Arc::new(StdMutex::new(0)));
        sets.lock().unwrap().insert(
            ("other.example.com.".into(), "AAAA".into()),
            (300, vec!["2001:db8::f".into()]),
        );
        let fake = serve(&sets, &batches);
        let route53 = provider(&fake, "AKIDEXAMPLE", "Z123");
        assert_eq!(route53.zone().await.unwrap().as_str(), "example.com");
        let name: Fqdn = "nas.example.com".parse().unwrap();
        route53
            .set(&name, &addresses(&["2001:db8::1", "192.0.2.1"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&sets),
            [
                r#"nas.example.com. A 300 ["192.0.2.1"]"#,
                r#"nas.example.com. AAAA 300 ["2001:db8::1"]"#,
                r#"other.example.com. AAAA 300 ["2001:db8::f"]"#
            ]
        );
        assert_eq!(*batches.lock().unwrap(), 1, "both types in one batch");

        // The same update writes nothing, and an empty set deletes that type's set as it is.
        route53
            .set(&name, &addresses(&["2001:db8::1", "192.0.2.1"]))
            .await
            .unwrap();
        assert_eq!(*batches.lock().unwrap(), 1);
        route53.set(&name, &addresses(&[])).await.unwrap();
        assert_eq!(stored(&sets).len(), 1);

        // A wildcard, which Route 53 writes its own way, and a quoted text.
        let star: Fqdn = "*.nas.example.com".parse().unwrap();
        route53
            .set(&star, &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        route53
            .set(&star, &addresses(&["2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(*batches.lock().unwrap(), 3, "the wildcard is found again");
        let challenge: Fqdn = "_acme-challenge.example.com".parse().unwrap();
        let text = Values::Text(["token".to_string()].into());
        route53.set(&challenge, &text).await.unwrap();
        route53.set(&challenge, &text).await.unwrap();
        assert_eq!(*batches.lock().unwrap(), 4, "the text is found again");
        assert_eq!(
            route53.texts(&challenge).await.unwrap(),
            Some(["token".to_string()].into())
        );
        assert!(
            stored(&sets)
                .contains(&r#"_acme-challenge.example.com. TXT 60 ["\"token\""]"#.to_string()),
            "{:?}",
            stored(&sets)
        );
        route53
            .set(&challenge, &Values::Text(Default::default()))
            .await
            .unwrap();
        assert_eq!(stored(&sets).len(), 2);

        // Removing what isn't there succeeds and sends nothing.
        let batches_before = *batches.lock().unwrap();
        route53
            .set(&challenge, &Values::Text(Default::default()))
            .await
            .unwrap();
        route53
            .set(&name, &Values::Text(Default::default()))
            .await
            .unwrap();
        assert_eq!(*batches.lock().unwrap(), batches_before);
    }

    #[tokio::test]
    async fn an_alias_of_a_type_none_is_wanted_of_is_left_as_it_is() {
        let (sets, batches): (Sets, _) = (Arc::default(), Arc::new(StdMutex::new(0)));
        sets.lock().unwrap().insert(
            ("www.example.com.".into(), "A".into()),
            (0, vec!["ALIAS".into()]),
        );
        let fake = serve(&sets, &batches);
        let route53 = provider(&fake, "AKIDEXAMPLE", "Z123");
        let name: Fqdn = "www.example.com".parse().unwrap();
        route53
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(
            stored(&sets),
            [
                r#"www.example.com. A 0 ["ALIAS"]"#,
                r#"www.example.com. AAAA 300 ["2001:db8::1"]"#
            ]
        );
        route53
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert_eq!(*batches.lock().unwrap(), 1);
    }

    #[tokio::test]
    async fn what_it_refuses_says_what_to_check() {
        let (sets, batches): (Sets, _) = (Arc::default(), Arc::new(StdMutex::new(0)));
        let fake = serve(&sets, &batches);
        let error = provider(&fake, "AKIDOTHER", "Z123")
            .zone()
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "asking for the hosted zone Z123: HTTP 403: InvalidClientTokenId: The security token included in the request is invalid.. The keys were refused: check access_key_id and secret_access_key"
        );
        assert!(!error.contains("wJalr"));
        let error = provider(&fake, "AKIDEXAMPLE", "Z999")
            .zone()
            .await
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("NoSuchHostedZone") && error.contains("check hosted_zone_id"),
            "{error}"
        );
        let bad: Settings = serde_json::from_value(json!({"access_key_id": "k", "secret_access_key": "s", "hosted_zone_id": "/hostedzone/Z1"})).unwrap();
        assert!(
            Route53::new(bad, Http::new().unwrap())
                .err()
                .unwrap()
                .starts_with("hosted_zone_id: ")
        );
    }
}
