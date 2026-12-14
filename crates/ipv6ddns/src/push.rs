//! A push source's addresses: what a router sends to `/nic/update`, as to a dyndns2 DynDNS service,
//! and what a script puts at `/push/<source>`.
//!
//! - `hostname` names the source, or several, separated by commas.
//! - `myip` holds the addresses, separated by commas, and `myipv6` the IPv6 ones, for routers
//!   that send them separately. Without either, the request's source address, if it is public.
//! - `ip6lanprefix` is the router's LAN IPv6 prefix, as a Fritz!Box sends it.
//! - The password comes from HTTP basic authentication, or from `password` in the URL, for
//!   routers that put it there. The username is not checked.
//!
//! Each source answers with a line: `good` or `nochg`, and its addresses. A failure answers with
//! the dyndns2 keyword and a non-200 HTTP status, for routers that read only the status.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use indexmap::IndexMap;
use sources::Push;
use tracing::{info, warn};
use values::Prefix;

pub const PATH: &str = "/nic/update";
/// The longest an update's body may be: it is one line, with a few names and addresses.
pub const LONGEST: usize = 64 << 10;

/// The answer to an update.
#[derive(Debug, PartialEq, Eq)]
pub struct Reply {
    pub status: u16,
    pub body: String,
}

/// Ranges unreachable from the Internet, besides those below: carrier-grade NAT (which tunnel
/// addresses also use), protocol assignments, benchmarking, documentation and reserved ranges.
const NOT_PUBLIC_V4: &[(Ipv4Addr, u8)] = &[
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(100, 64, 0, 0), 10),
    (Ipv4Addr::new(192, 0, 0, 0), 24),
    (Ipv4Addr::new(192, 0, 2, 0), 24),
    (Ipv4Addr::new(198, 18, 0, 0), 15),
    (Ipv4Addr::new(198, 51, 100, 0), 24),
    (Ipv4Addr::new(203, 0, 113, 0), 24),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];
const NOT_PUBLIC_V6: &[(Ipv6Addr, u8)] = &[
    (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0), 32),
    (Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0), 20),
];

/// Whether the Internet can reach the address: only then is the source address of a request without
/// `myip` used.
pub fn is_public(ip: IpAddr) -> bool {
    let within = |list: &[(IpAddr, u8)]| {
        list.iter().any(|(net, length)| {
            Prefix::new(*net, *length).is_some_and(|prefix| prefix.contains(ip))
        })
    };
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let listed: Vec<(IpAddr, u8)> = NOT_PUBLIC_V4
                .iter()
                .map(|(net, length)| (IpAddr::V4(*net), *length))
                .collect();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
                || v4.is_unspecified()
                || within(&listed))
        }
        IpAddr::V6(v6) => {
            let listed: Vec<(IpAddr, u8)> = NOT_PUBLIC_V6
                .iter()
                .map(|(net, length)| (IpAddr::V6(*net), *length))
                .collect();
            // Internet addresses are in 2000::/3.
            v6.segments()[0] & 0xe000 == 0x2000 && !within(&listed)
        }
    }
}

/// Takes an update. `params` are the URL's, then the body's; `basic` is the password from HTTP
/// basic authentication; `from` is where the request came from.
pub fn update(
    pushes: &IndexMap<String, Arc<Push>>,
    params: &[(String, String)],
    basic: Option<&str>,
    from: IpAddr,
) -> Reply {
    let param = |key: &str| {
        params
            .iter()
            .find(|(name, _)| name == key)
            .map_or("", |(_, value)| value.as_str())
    };
    let fail = |status: u16, word: &str, why: String| {
        warn!(%from, "{PATH}: {why}");
        Reply {
            status,
            body: format!("{word}\n"),
        }
    };
    let password = basic.unwrap_or_else(|| param("password"));
    let hosts: Vec<&str> = param("hostname")
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .collect();
    if hosts.is_empty() {
        return fail(400, "notfqdn", "an update has no hostname: the router must send the push source's name as the hostname".into());
    }
    let mut addresses: Vec<IpAddr> = Vec::new();
    for key in ["myip", "myipv6"] {
        // An empty value is no address, as a router without IPv6 sends.
        for value in param(key)
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
        {
            // An address with a zone, such as fe80::1%eth0, counts as the address: the zone is the
            // router's.
            let address = value.split_once('%').map_or(value, |(address, _)| address);
            match address.parse::<IpAddr>() {
                Ok(ip) => addresses.push(ip.to_canonical()),
                Err(_) => {
                    return fail(
                        400,
                        "911",
                        format!("an update has {key}={value:?}, which isn't an address"),
                    );
                }
            }
        }
    }
    // With its length, or /64 when there is none.
    let mut prefix = None;
    let sent = param("ip6lanprefix").trim();
    if !sent.is_empty() {
        let whole = if sent.contains('/') {
            sent.to_string()
        } else {
            format!("{sent}/64")
        };
        match whole.parse::<Prefix>() {
            Ok(parsed) if parsed.address().is_ipv6() => prefix = Some(parsed),
            _ => {
                return fail(
                    400,
                    "911",
                    format!("an update has ip6lanprefix={sent:?}, which isn't an IPv6 prefix"),
                );
            }
        }
    }
    if addresses.is_empty() && prefix.is_none() {
        let from = from.to_canonical();
        if !is_public(from) {
            return fail(
                400,
                "911",
                format!(
                    "an update has no myip, and comes from {from}, which isn't a public address: the router must send its address as myip"
                ),
            );
        }
        addresses.push(from);
    }
    // Every source and its password are checked before any takes the addresses: a refused update
    // changes nothing.
    let mut taking = Vec::new();
    for host in &hosts {
        // Reported before the password is checked: the source names are in the report anyway.
        let Some(push) = pushes.get(*host) else {
            return fail(
                404,
                "nohost",
                format!(
                    "an update has the hostname {host:?}, which isn't a push source: the router must send the name of one of sources: as the hostname"
                ),
            );
        };
        if !push.accepts(password) {
            return fail(
                401,
                "badauth",
                format!("an update of the source {host} has the wrong password"),
            );
        }
        taking.push((host, push));
    }
    let mut lines = Vec::new();
    for (host, push) in taking {
        let changed = push.update(&addresses, prefix);
        let now: Vec<String> = push.addresses().iter().map(ToString::to_string).collect();
        if changed {
            let prefix = prefix
                .map(|prefix| format!(", and the prefix {prefix}"))
                .unwrap_or_default();
            info!(source = %host, %from, "source {host}: its router sent {}{prefix}", now.join(", "));
        }
        lines.push(format!(
            "{} {}",
            if changed { "good" } else { "nochg" },
            now.join(",")
        ));
    }
    Reply {
        status: 200,
        body: format!("{}\n", lines.join("\n")),
    }
}

/// Where a script or program puts a push source's full set of addresses: `/push/<source>`.
pub const PUT_PREFIX: &str = "/push/";

/// Which addresses a [`put`] update replaces.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// Both: the addresses sent are all the source has.
    Both,
    V4,
    V6,
}

impl Family {
    /// From `?family=`; none means both.
    pub fn of_query(query: Option<&str>) -> Result<Self, String> {
        let mut family = Self::Both;
        for (key, value) in url::form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
            family = match (key.as_ref(), value.as_ref()) {
                ("family", "4") => Self::V4,
                ("family", "6") => Self::V6,
                ("family", other) => {
                    return Err(format!(
                        "family={other:?}: use 4 or 6, or leave it out for both"
                    ));
                }
                (other, _) => {
                    return Err(format!(
                        "{other}: not a parameter here: family is the only one"
                    ));
                }
            };
        }
        Ok(family)
    }

    fn holds(self, ip: &IpAddr) -> bool {
        match self {
            Self::Both => true,
            Self::V4 => ip.is_ipv4(),
            Self::V6 => ip.is_ipv6(),
        }
    }
}

/// Puts a push source's addresses, as a script sends them with `curl -X PUT`. `body` has them one
/// per line, and replaces all of the source's addresses of `family`; an empty body, or a DELETE,
/// removes them. `token` is the password, from a Bearer or Basic authorization, never from the URL,
/// which logs keep. The answer is JSON. A body with a line that isn't an address changes nothing,
/// so a script that fails halfway removes nothing by accident.
pub fn put(
    pushes: &IndexMap<String, Arc<Push>>,
    name: &str,
    body: &str,
    token: Option<&str>,
    family: Family,
    from: IpAddr,
) -> Reply {
    let json = |status: u16, value: serde_json::Value| Reply {
        status,
        body: format!("{value}\n"),
    };
    let fail = |status: u16, why: String| {
        warn!(%from, "{PUT_PREFIX}{name}: {why}");
        json(status, serde_json::json!({ "error": why }))
    };
    // Reported before the password is checked: the source names are in the report anyway.
    let Some(push) = pushes.get(name) else {
        return fail(
            404,
            format!(
                "{name:?} isn't a push source: the path is {PUT_PREFIX}<source>, for a source of type push"
            ),
        );
    };
    if !token.is_some_and(|token| push.accepts(token)) {
        return fail(
            401,
            format!(
                "the source {name} only accepts updates with its password, as a Bearer token or HTTP basic"
            ),
        );
    }
    let mut addresses = BTreeSet::new();
    for (number, line) in body.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let Ok(ip) = line.parse::<IpAddr>().map(|ip| ip.to_canonical()) else {
            return fail(
                400,
                format!(
                    "line {}, {line:?}, isn't an address: write one address per line, and nothing else",
                    number + 1
                ),
            );
        };
        if !family.holds(&ip) {
            return fail(
                400,
                format!(
                    "line {}, {ip}, isn't of the family the update replaces",
                    number + 1
                ),
            );
        }
        addresses.insert(ip);
    }
    let changed = push.change(|now| {
        let mut after: BTreeSet<IpAddr> =
            now.iter().filter(|ip| !family.holds(ip)).copied().collect();
        after.extend(addresses.iter().copied());
        Ok::<_, std::convert::Infallible>((after, addresses.clone()))
    });
    let changed = match changed {
        Ok(changed) => changed,
        Err(never) => match never {},
    };
    let now: Vec<String> = push.addresses().iter().map(ToString::to_string).collect();
    if changed {
        info!(source = %name, %from, "source {name}: put {}", if now.is_empty() { "no address".to_string() } else { now.join(", ") });
    }
    json(
        200,
        serde_json::json!({ "source": name, "changed": changed, "addresses": now }),
    )
}

#[cfg(test)]
mod tests {
    use tokio::sync::{Notify, watch};

    use super::*;

    fn pushes() -> IndexMap<String, Arc<Push>> {
        let mut pushes = IndexMap::new();
        for (name, password) in [("wan", "s3cret"), ("other", "s3cret"), ("third", "another")] {
            let settings =
                serde_json::from_value(serde_json::json!({"password": password})).unwrap();
            let (tx, _) = watch::channel(sources::Status::default());
            let folder = std::env::temp_dir().join(format!(
                "ipv6ddns-dyndns2-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            std::fs::create_dir_all(&folder).unwrap();
            let _ = std::fs::remove_file(folder.join(format!("push-{name}.json")));
            pushes.insert(
                name.to_string(),
                Push::new(name, &settings, &folder, tx, Arc::new(Notify::new())).unwrap(),
            );
        }
        pushes
    }

    fn send(
        pushes: &IndexMap<String, Arc<Push>>,
        query: &str,
        basic: Option<&str>,
        from: &str,
    ) -> (u16, String) {
        let params: Vec<(String, String)> = query
            .split('&')
            .filter(|pair| !pair.is_empty())
            .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        let reply = update(pushes, &params, basic, from.parse().unwrap());
        (reply.status, reply.body)
    }

    #[test]
    fn an_update_is_taken_as_dyndns2_has_it() {
        let pushes = pushes();
        let lan = "192.168.1.1";
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=198.51.100.5",
                Some("s3cret"),
                lan
            ),
            (200, "good 198.51.100.5\n".into())
        );
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=198.51.100.5",
                Some("s3cret"),
                lan
            ),
            (200, "nochg 198.51.100.5\n".into())
        );
        // Each family separately, and both in one, as ddclient sends them; an empty value is none.
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myipv6=2001:db8::1&password=s3cret",
                None,
                lan
            ),
            (200, "good 198.51.100.5,2001:db8::1\n".into())
        );
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=198.51.100.6,2001:db8::2&myipv6=",
                Some("s3cret"),
                lan
            ),
            (200, "good 198.51.100.6,2001:db8::2\n".into())
        );
        // Two sources with one password, and a prefix without its length.
        assert_eq!(
            send(
                &pushes,
                "hostname=wan,other&myip=198.51.100.6&ip6lanprefix=2001:db8:1:2::",
                Some("s3cret"),
                lan
            ),
            (
                200,
                "good 198.51.100.6,2001:db8::2\ngood 198.51.100.6\n".into()
            )
        );
        // A prefix alone is an update.
        assert_eq!(
            send(
                &pushes,
                "hostname=other&ip6lanprefix=2001:db8:1:3::/56",
                Some("s3cret"),
                lan
            ),
            (200, "good 198.51.100.6\n".into())
        );
    }

    #[test]
    fn what_is_refused_changes_nothing_and_never_answers_200() {
        let pushes = pushes();
        let lan = "192.168.1.1";
        assert_eq!(
            send(&pushes, "myip=198.51.100.5", Some("s3cret"), lan),
            (400, "notfqdn\n".into())
        );
        assert_eq!(
            send(&pushes, "hostname=wan&myip=home", Some("s3cret"), lan),
            (400, "911\n".into())
        );
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&ip6lanprefix=192.168.1.0/24",
                Some("s3cret"),
                lan
            ),
            (400, "911\n".into())
        );
        assert_eq!(
            send(
                &pushes,
                "hostname=nas&myip=198.51.100.5",
                Some("s3cret"),
                lan
            ),
            (404, "nohost\n".into())
        );
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=198.51.100.5",
                Some("guess"),
                lan
            ),
            (401, "badauth\n".into())
        );
        assert_eq!(
            send(&pushes, "hostname=wan&myip=198.51.100.5", None, lan),
            (401, "badauth\n".into())
        );
        // Where both are sent, the basic one is the password.
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=198.51.100.5&password=s3cret",
                Some("guess"),
                lan
            )
            .0,
            401
        );
        // The second source refuses, so the first took nothing.
        assert_eq!(
            send(
                &pushes,
                "hostname=wan,third&myip=198.51.100.5",
                Some("s3cret"),
                lan
            ),
            (401, "badauth\n".into())
        );
        assert!(pushes["wan"].addresses().is_empty());

        // Without myip: the source address, when the Internet can reach it.
        assert_eq!(
            send(&pushes, "hostname=wan", Some("s3cret"), lan),
            (400, "911\n".into())
        );
        assert_eq!(
            send(&pushes, "hostname=wan", Some("s3cret"), "100.64.1.1"),
            (400, "911\n".into())
        );
        assert_eq!(
            send(&pushes, "hostname=wan", Some("s3cret"), "::ffff:8.8.4.4"),
            (200, "good 8.8.4.4\n".into())
        );
    }

    #[test]
    fn an_address_is_public_when_the_internet_reaches_it() {
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "2606:4700::1111",
            "2a00:1450::1",
            "::ffff:9.9.9.9",
            "2620:fe::fe",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public}");
        }
        for not in [
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "203.0.113.5",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "ff02::1",
            "::",
            "::ffff:192.168.1.1",
            "198.18.0.1",
            "192.0.0.8",
            "240.0.0.1",
            "64:ff9b:1::1",
            "::ffff:100.64.0.7",
            "3fff::1",
            "3fff:fff::1",
        ] {
            assert!(!is_public(not.parse().unwrap()), "{not}");
        }
    }

    /// A push source with its own folder, and its status.
    fn alone(
        of: &str,
    ) -> (
        IndexMap<String, Arc<Push>>,
        watch::Receiver<sources::Status>,
    ) {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-dyndns2-{of}-{}", std::process::id()));
        let _ = std::fs::remove_file(&folder);
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let settings = serde_json::from_value(serde_json::json!({"password": "s3cret"})).unwrap();
        let (tx, rx) = watch::channel(sources::Status::default());
        let push = Push::new("wan", &settings, &folder, tx, Arc::new(Notify::new())).unwrap();
        ([("wan".to_string(), push)].into(), rx)
    }

    /// What is logged while `run` runs, on this thread.
    fn logged(run: impl FnOnce()) -> String {
        #[derive(Clone)]
        struct Writer(Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Writer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let writer = Writer(Arc::default());
        let made = writer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || made.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        String::from_utf8(writer.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn an_address_is_taken_without_its_mapping_or_its_zone() {
        let pushes = pushes();
        let lan = "192.168.1.1";
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=::ffff:203.0.113.9",
                Some("s3cret"),
                lan
            ),
            (200, "good 203.0.113.9\n".into())
        );
        assert_eq!(
            send(
                &pushes,
                "hostname=other&myipv6=fe80::1%eth0",
                Some("s3cret"),
                lan
            ),
            (200, "good fe80::1\n".into())
        );
    }

    #[test]
    fn a_prefix_without_its_length_is_a_64_and_the_same_again_is_no_change() {
        let (pushes, status) = alone("prefix");
        let lan = "192.168.1.1";
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=198.51.100.5&ip6lanprefix=2001:db8:1:3::",
                Some("s3cret"),
                lan
            ),
            (200, "good 198.51.100.5\n".into())
        );
        assert_eq!(
            status.borrow().prefix,
            Some("2001:db8:1:3::/64".parse().unwrap())
        );
        assert_eq!(
            send(
                &pushes,
                "hostname=wan&myip=198.51.100.5&ip6lanprefix=2001:db8:1:3::/64",
                Some("s3cret"),
                lan
            ),
            (200, "nochg 198.51.100.5\n".into())
        );
    }

    #[test]
    fn an_update_from_an_address_that_is_not_public_takes_nothing() {
        let pushes = pushes();
        for from in [
            "198.18.0.1",
            "192.0.0.8",
            "240.0.0.1",
            "64:ff9b:1::1",
            "::ffff:100.64.0.7",
            "3fff::1",
        ] {
            assert_eq!(
                send(&pushes, "hostname=wan", Some("s3cret"), from),
                (400, "911\n".into()),
                "{from}"
            );
        }
        assert!(pushes["wan"].addresses().is_empty());
        assert_eq!(
            send(&pushes, "hostname=wan", Some("s3cret"), "2620:fe::fe"),
            (200, "good 2620:fe::fe\n".into())
        );
    }

    #[test]
    fn no_password_is_logged() {
        let pushes = pushes();
        let lan = "192.168.1.1";
        let log = logged(|| {
            for (query, basic) in [
                ("hostname=wan&myip=198.51.100.5&password=w4rong", None),
                ("hostname=wan&myip=198.51.100.5", Some("w4rong")),
                ("hostname=nas&myip=198.51.100.5&password=s3cret", None),
                ("hostname=wan&myip=home&password=s3cret", None),
                ("hostname=wan&myip=home", Some("s3cret")),
                ("hostname=wan&myip=198.51.100.5&password=s3cret", None),
                ("hostname=wan&myip=198.51.100.6", Some("s3cret")),
            ] {
                send(&pushes, query, basic, lan);
            }
        });
        assert!(log.contains("198.51.100.6"), "{log}");
        assert!(!log.contains("s3cret") && !log.contains("w4rong"), "{log}");
    }

    #[test]
    fn an_update_that_cant_be_kept_is_taken_and_logged() {
        let (pushes, _status) = alone("unkept");
        // The folder is now a file: nothing can be written in it.
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-dyndns2-unkept-{}", std::process::id()));
        std::fs::remove_dir_all(&folder).unwrap();
        std::fs::write(&folder, "").unwrap();
        let mut answer = (0, String::new());
        let log = logged(|| {
            answer = send(
                &pushes,
                "hostname=wan&myip=198.51.100.5",
                Some("s3cret"),
                "192.168.1.1",
            );
        });
        std::fs::remove_file(&folder).unwrap();
        assert_eq!(answer, (200, "good 198.51.100.5\n".into()));
        assert!(
            log.contains("WARN") && log.contains("can't be saved"),
            "{log}"
        );
    }

    fn put_of(
        pushes: &IndexMap<String, Arc<Push>>,
        name: &str,
        body: &str,
        token: Option<&str>,
        family: Family,
    ) -> (u16, serde_json::Value) {
        let reply = put(
            pushes,
            name,
            body,
            token,
            family,
            "192.168.1.9".parse().unwrap(),
        );
        (reply.status, serde_json::from_str(&reply.body).unwrap())
    }

    #[test]
    fn a_put_replaces_the_addresses_of_its_family_whole() {
        let (pushes, _) = alone("put");
        let (status, said) = put_of(
            &pushes,
            "wan",
            "198.51.100.5\n2001:db8::5\n",
            Some("s3cret"),
            Family::Both,
        );
        assert_eq!(status, 200, "{said}");
        assert_eq!(said["changed"], true);
        assert_eq!(
            said["addresses"],
            serde_json::json!(["198.51.100.5", "2001:db8::5"])
        );
        // The same again changes nothing; blank lines and surrounding spaces are ignored.
        let (_, said) = put_of(
            &pushes,
            "wan",
            "\n  2001:db8::5 \n198.51.100.5",
            Some("s3cret"),
            Family::Both,
        );
        assert_eq!(said["changed"], false);
        // One family: the other one stays.
        let (_, said) = put_of(
            &pushes,
            "wan",
            "2001:db8::6\n2001:db8::7",
            Some("s3cret"),
            Family::V6,
        );
        assert_eq!(
            said["addresses"],
            serde_json::json!(["198.51.100.5", "2001:db8::6", "2001:db8::7"])
        );
        // Both, with fewer: those not sent are removed, which /nic/update never does within its
        // family.
        let (_, said) = put_of(&pushes, "wan", "2001:db8::6", Some("s3cret"), Family::Both);
        assert_eq!(said["addresses"], serde_json::json!(["2001:db8::6"]));
        // Empty: none of that family.
        let (_, said) = put_of(&pushes, "wan", "", Some("s3cret"), Family::V4);
        assert_eq!(said["addresses"], serde_json::json!(["2001:db8::6"]));
        let (_, said) = put_of(&pushes, "wan", "", Some("s3cret"), Family::Both);
        assert_eq!(said["changed"], true);
        assert!(pushes["wan"].addresses().is_empty());
    }

    #[test]
    fn a_put_refused_changes_nothing() {
        let (pushes, _) = alone("put-refused");
        put_of(&pushes, "wan", "198.51.100.5", Some("s3cret"), Family::Both);
        for (name, body, token, family, status) in [
            ("wan", "198.51.100.6", Some("guess"), Family::Both, 401),
            ("wan", "198.51.100.6", None, Family::Both, 401),
            ("nas", "198.51.100.6", Some("s3cret"), Family::Both, 404),
            // A line that isn't an address refuses the whole body: a script's error message,
            // printed where its address would be, removes nothing.
            (
                "wan",
                "198.51.100.6\ncurl: (6) Could not resolve host",
                Some("s3cret"),
                Family::Both,
                400,
            ),
            ("wan", "198.51.100.6/24", Some("s3cret"), Family::Both, 400),
            ("wan", "2001:db8::6", Some("s3cret"), Family::V4, 400),
        ] {
            let (got, said) = put_of(&pushes, name, body, token, family);
            assert_eq!(got, status, "{body}: {said}");
            assert!(said["error"].is_string(), "{said}");
        }
        assert_eq!(
            pushes["wan"].addresses().into_iter().collect::<Vec<_>>(),
            vec!["198.51.100.5".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn the_family_is_4_or_6_or_both_and_nothing_else_is_asked() {
        assert_eq!(Family::of_query(None), Ok(Family::Both));
        assert_eq!(Family::of_query(Some("")), Ok(Family::Both));
        assert_eq!(Family::of_query(Some("family=4")), Ok(Family::V4));
        assert_eq!(Family::of_query(Some("family=6")), Ok(Family::V6));
        assert!(Family::of_query(Some("family=both")).is_err());
        // The password never comes from the URL.
        assert!(Family::of_query(Some("password=s3cret")).is_err());
    }
}
