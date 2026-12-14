//! `alerts`: what the network guard allows, and where its alarms are sent.

use std::net::IpAddr;
use std::time::Duration;

use discovery::Mac;
use discovery::guard::{Allowed, Guarding, Protected, QUIET};
use serde::Deserialize;
use values::{Secret, Span};

use crate::load::Problem;

/// The shortest `quiet` allowed. An address that flaps is reported once per 10 minutes, and a
/// router advertises at most every 10 minutes by default, so anything shorter would end and
/// restart an alarm while the problem continues.
const QUIET_LEAST: Duration = Duration::from_secs(10 * 60);

/// The guard's settings, as they are written.
#[derive(Default, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(crate) struct AlertsSection {
    /// Whether the guard runs. Default: true, wherever discovery runs.
    #[serde(default)]
    enabled: Option<bool>,
    /// Where each alarm is sent when it starts and ends, besides the log, the report,
    /// `/status.json`, the metrics and Home Assistant's device. Each is a URL: `apprise://` or
    /// `apprises://` for an Apprise API server, which forwards to any of its services, such as
    /// `apprises://apprise.example.com/KEY?tags=security`; or `https://` or `http://`, where the
    /// alarm is posted as JSON.
    #[serde(default)]
    notify: Vec<Secret>,
    /// Routers allowed to send router advertisements, each a MAC or the address they advertise
    /// from, such as `fe80::1`. Default: those heard in the guard's first 10 minutes, which it
    /// solicits at start.
    #[serde(default)]
    routers: Vec<String>,
    /// DHCP servers allowed to answer, each a MAC or the server's address, such as `192.168.1.1`.
    /// Default: those heard in the guard's first 10 minutes.
    #[serde(default)]
    dhcp_servers: Vec<String>,
    /// Addresses no other MAC may answer for, in addition to each router's. Each is an address,
    /// optionally followed by the MACs allowed to have it, such as `192.168.1.1 00:00:5e:00:01:01`.
    /// Without MACs, the first MAC seen with it. VRRP virtual MACs may have any of them.
    #[serde(default)]
    protected: Vec<String>,
    /// How long an alarm lasts after it was last triggered. Default: 1h.
    #[serde(default)]
    quiet: Option<Span>,
}

/// Where an alarm is sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Notify {
    /// The URL it is posted to, which may contain a key.
    pub url: Secret,
    /// The username and password from the URL.
    pub login: Option<(Secret, Secret)>,
    pub kind: NotifyKind,
    /// As the report shows it, without secrets: `apprises://apprise.example.com`.
    pub told: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum NotifyKind {
    /// An Apprise API server's `/notify/KEY`, with the tags of the services it sends to.
    Apprise { tags: Option<String> },
    /// Posted as JSON.
    Webhook,
}

/// The parsed alerts settings.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Alerts {
    pub notify: Vec<Notify>,
}

fn allowed(text: &str) -> Option<Allowed> {
    let text = text.trim();
    if let Ok(mac) = text.parse::<Mac>() {
        return Some(Allowed::Mac(mac));
    }
    text.parse::<IpAddr>().ok().map(Allowed::Address)
}

/// Decodes part of a URL's login: only `%XX` escapes, since `+` and `&` mean themselves there.
fn decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |at: usize| {
            bytes
                .get(at..at + 2)
                .and_then(|pair| std::str::from_utf8(pair).ok())
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
        };
        match (bytes[i], hex(i + 1)) {
            (b'%', Some(byte)) => {
                out.push(byte);
                i += 3;
            }
            (byte, _) => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Reads a URL to notify.
pub fn notify(url: &Secret) -> Result<Notify, String> {
    let written = url.expose().trim();
    let parsed = url::Url::parse(written)
        .map_err(|error| format!("it is not a URL ({error}): write one such as apprises://apprise.example.com/KEY or https://example.com/hook"))?;
    let host = parsed
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or("it has no host: write one such as apprises://apprise.example.com/KEY")?
        .to_string();
    let login = (!parsed.username().is_empty()).then(|| {
        (
            Secret::new(decode(parsed.username())),
            Secret::new(decode(parsed.password().unwrap_or(""))),
        )
    });
    let port = parsed
        .port()
        .map_or_else(String::new, |port| format!(":{port}"));
    match parsed.scheme() {
        scheme @ ("apprise" | "apprises") => {
            let mut path: Vec<&str> = parsed
                .path_segments()
                .map(|segments| segments.filter(|s| !s.is_empty()).collect())
                .unwrap_or_default();
            let key = path
                .pop()
                .ok_or("it has no key: write the Apprise server's configuration key after the host, such as apprises://apprise.example.com/KEY")?;
            let tags = parsed
                .query_pairs()
                .find(|(name, _)| name == "tags" || name == "tag")
                .map(|(_, value)| value.into_owned())
                .filter(|tags| !tags.is_empty());
            let web = if scheme == "apprises" {
                "https"
            } else {
                "http"
            };
            let prefix: String = path.iter().map(|segment| format!("/{segment}")).collect();
            Ok(Notify {
                url: Secret::new(format!("{web}://{host}{port}{prefix}/notify/{key}")),
                login,
                kind: NotifyKind::Apprise { tags },
                told: format!("{scheme}://{host}{port}{prefix}"),
            })
        }
        scheme @ ("http" | "https") => {
            let mut bare = parsed.clone();
            let _ = bare.set_username("");
            let _ = bare.set_password(None);
            Ok(Notify {
                url: Secret::new(bare.to_string()),
                login,
                kind: NotifyKind::Webhook,
                told: format!("{scheme}://{host}{port}"),
            })
        }
        other => Err(format!(
            "{other}:// is not supported: write apprise:// or apprises:// for an Apprise API server, which sends to any of its services, or https:// to post the alarm as JSON"
        )),
    }
}

impl AlertsSection {
    /// The guard's settings and where its alarms go.
    pub(crate) fn read(self, problems: &mut Vec<Problem>) -> (Guarding, Alerts) {
        let mut guarding = Guarding {
            enabled: self.enabled.unwrap_or(true),
            quiet: QUIET,
            ..Guarding::default()
        };
        let mut sources = |written: Vec<String>, key: &str, what: &str| {
            let mut all = Vec::new();
            for (i, text) in written.iter().enumerate() {
                match allowed(text) {
                    Some(one) => all.push(one),
                    None => problems.push(Problem::at(
                        &format!("alerts.{key}[{i}]"),
                        format!("{text:?} is neither a MAC nor an address: write {what}"),
                    )),
                }
            }
            all
        };
        guarding.routers = sources(
            self.routers,
            "routers",
            "the router's MAC, such as 02:11:22:33:44:55, or the address it advertises from, such as fe80::1",
        );
        guarding.dhcp_servers = sources(
            self.dhcp_servers,
            "dhcp_servers",
            "the server's MAC, such as 02:11:22:33:44:55, or its address, such as 192.168.1.1",
        );
        for (i, text) in self.protected.iter().enumerate() {
            let at = format!("alerts.protected[{i}]");
            let mut words = text.split_whitespace();
            let Some(ip) = words.next().and_then(|ip| ip.parse::<IpAddr>().ok()) else {
                problems.push(Problem::at(&at, format!("{text:?} is not an address: write one, followed by the MACs that may have it if you know them, such as 192.168.1.1 00:00:5e:00:01:01")));
                continue;
            };
            let mut macs = Vec::new();
            for word in words {
                match word.parse::<Mac>() {
                    Ok(mac) => macs.push(mac),
                    Err(_) => problems.push(Problem::at(
                        &at,
                        format!("{word:?} is not a MAC: write the MACs that may have {ip}, such as 02:11:22:33:44:55"),
                    )),
                }
            }
            guarding.protected.push(Protected { ip, macs });
        }
        if let Some(quiet) = self.quiet {
            if quiet.0 < QUIET_LEAST {
                problems.push(Problem::at(
                    "alerts.quiet",
                    "it is shorter than 10 minutes: an ongoing alarm would end and start again, since an address that flips back and forth is reported once every 10 minutes. Write 10m or more",
                ));
            } else {
                guarding.quiet = quiet.0;
            }
        }
        let mut alerts = Alerts::default();
        for (i, url) in self.notify.iter().enumerate() {
            match notify(url) {
                Ok(one) => alerts.notify.push(one),
                Err(error) => problems.push(Problem::at(&format!("alerts.notify[{i}]"), error)),
            }
        }
        if !guarding.enabled && !alerts.notify.is_empty() {
            problems.push(Problem::at(
                "alerts.notify",
                "the guard is off, so nothing is sent: leave notify out, or turn the guard on",
            ));
        }
        (guarding, alerts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(url: &str) -> Result<Notify, String> {
        notify(&Secret::new(url))
    }

    #[test]
    fn an_apprise_url_is_its_servers_notify_of_its_key() {
        let one = read("apprises://apprise.example.com/abc123?tags=security,phone").unwrap();
        assert_eq!(
            one.url.expose(),
            "https://apprise.example.com/notify/abc123"
        );
        assert_eq!(
            one.kind,
            NotifyKind::Apprise {
                tags: Some("security,phone".into())
            }
        );
        assert_eq!(one.told, "apprises://apprise.example.com");
        assert_eq!(one.login, None);
        let plus = read("apprise://u:a+b&c=d@host/k").unwrap().login.unwrap();
        assert_eq!(plus.1.expose(), "a+b&c=d");
        let behind = read("apprise://user:p%40ss@apprise.lan:8000/api/abc123").unwrap();
        assert_eq!(
            behind.url.expose(),
            "http://apprise.lan:8000/api/notify/abc123"
        );
        let (user, password) = behind.login.unwrap();
        assert_eq!((user.expose(), password.expose()), ("user", "p@ss"));
        assert_eq!(behind.told, "apprise://apprise.lan:8000/api");
        assert!(
            read("apprises://apprise.example.com/")
                .unwrap_err()
                .contains("no key")
        );
    }

    #[test]
    fn a_web_url_is_posted_to_without_its_login_in_it() {
        let hook = read("https://me:secret@hooks.example.com/alerts?x=1").unwrap();
        assert_eq!(hook.url.expose(), "https://hooks.example.com/alerts?x=1");
        assert_eq!(hook.kind, NotifyKind::Webhook);
        assert_eq!(hook.told, "https://hooks.example.com");
        assert!(read("discord://1/2").unwrap_err().contains("apprise://"));
        assert!(read("not a url").is_err());
    }

    #[test]
    fn routers_servers_and_protected_addresses_are_macs_or_addresses() {
        let mut problems = Vec::new();
        let (guarding, _) = AlertsSection {
            routers: vec![
                "fe80::1".into(),
                "02:11:22:33:44:55".into(),
                "router".into(),
            ],
            protected: vec![
                "192.168.1.1 00:00:5e:00:01:01".into(),
                "10.0.0.1 nope".into(),
            ],
            quiet: Some(Span(Duration::from_secs(5))),
            ..AlertsSection::default()
        }
        .read(&mut problems);
        assert!(guarding.enabled);
        assert_eq!(guarding.routers.len(), 2);
        assert_eq!(guarding.protected[0].macs.len(), 1);
        assert_eq!(guarding.quiet, QUIET);
        let at: Vec<&str> = problems.iter().map(|p| p.path.as_str()).collect();
        assert_eq!(
            at,
            ["alerts.routers[2]", "alerts.protected[1]", "alerts.quiet"]
        );
    }
}
