//! OpenWrt, over SSH: the names are the `domain` sections of dnsmasq's configuration, which
//! have no zone and no TTL. A static lease of the same name is a `host` section, and is
//! never touched.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use routers::host_and_port;
use routers::ssh::Ssh;
use serde::Deserialize;
use sha1::{Digest, Sha1};
use tokio::sync::Mutex;
use tokio::time::{Instant, sleep};
use tracing::warn;
use values::{Fqdn, Secret};

use crate::records::verify;
use crate::{Error, Provider, Values, parse_address, record_type};

/// One update at a time, at any OpenWrt: a commit takes in every change that waits, also
/// the half of another update's.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());

/// What a command prints last when every part of it worked.
const DONE: &str = "ipv6ddns-done";
/// How long dnsmasq is given to serve what it was told.
const SERVED: Duration = Duration::from_secs(10);
/// How long it is asked without any server answering before the reload is taken as done:
/// it restarts, or is not where it is asked.
const NOBODY: Duration = Duration::from_secs(3);

/// OpenWrt, over SSH: the names are the `domain` sections of dnsmasq's configuration, which have no
/// zone and no TTL. A static lease of the same name is a `host` section, and is never touched.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The router: a name or an address, with a port or without, as `192.168.1.1`.
    pub address: String,
    /// A user of the router that may change its configuration: root, as OpenWrt has it.
    pub username: String,
    /// The password of the user: not needed with `identity_file`.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The file of a private key of the user, tried before the password.
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    /// The fingerprint of a key of the router, as `SHA256:...`: nothing is sent to a host
    /// that shows none with it. Without it any host is believed, and the log tells the
    /// fingerprint to write here.
    #[serde(default)]
    pub host_key: Option<String>,
    /// The zone the names are of, as `lan`: dnsmasq has none, so it only completes a name
    /// written without it.
    pub zone: Fqdn,
}

pub struct OpenWrt {
    ssh: Ssh,
    zone: Fqdn,
    /// Whether a change was written and not seen served yet: it stays so past an update that
    /// fails, so that the next one commits and reloads whatever it finds.
    unapplied: AtomicBool,
    /// Whether the log already told the fingerprint of a host that is not pinned.
    told: AtomicBool,
}

/// A `domain` section of dnsmasq's configuration: a name and one address.
#[derive(Debug, PartialEq, Eq)]
struct Section {
    id: String,
    name: String,
    ip: Option<IpAddr>,
}

/// The `domain` sections of what `uci -X show dhcp` prints: `dhcp.cfg01=domain`, and then
/// `dhcp.cfg01.name='nas.lan'` and `dhcp.cfg01.ip='2001:db8::1'`.
fn sections(shown: &str) -> Vec<Section> {
    let mut found: Vec<Section> = Vec::new();
    for line in shown.lines() {
        let Some((key, value)) = line
            .trim()
            .strip_prefix("dhcp.")
            .and_then(|rest| rest.split_once('='))
        else {
            continue;
        };
        match key.split_once('.') {
            None if value == "domain" => found.push(Section {
                id: key.to_string(),
                name: String::new(),
                ip: None,
            }),
            None => {}
            Some((id, option)) => {
                // A value in its quotes, with none inside it: another is not read.
                let Some(value) = value
                    .strip_prefix('\'')
                    .and_then(|v| v.strip_suffix('\''))
                    .filter(|v| !v.contains('\''))
                else {
                    continue;
                };
                if let Some(section) = found.iter_mut().find(|section| section.id == id) {
                    match option {
                        "name" => section.name = value.to_string(),
                        "ip" => section.ip = parse_address(value),
                        _ => {}
                    }
                }
            }
        }
    }
    found
}

/// A text as a shell takes it for one word, whatever is in it.
fn quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

/// The name of the section of a name and an address: the same each time, so that one written
/// twice is one section.
fn section_id(name: &Fqdn, ip: IpAddr) -> String {
    let digest = Sha1::digest(format!("{name} {ip}").as_bytes());
    let hex: String = digest
        .iter()
        .take(4)
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("ipv6ddns_{hex}")
}

/// What to delete and what to add so that the sections of the name are exactly the wanted
/// addresses: the sections to delete, and the addresses to add.
fn changes(
    sections: &[Section],
    name: &Fqdn,
    wanted: &BTreeSet<IpAddr>,
) -> (Vec<String>, Vec<IpAddr>) {
    let mut kept = BTreeSet::new();
    let mut delete = Vec::new();
    // dnsmasq answers for a name in any letters.
    for section in sections.iter().filter(|s| {
        s.name
            .trim_end_matches('.')
            .eq_ignore_ascii_case(name.as_str())
    }) {
        match section.ip {
            Some(ip) if wanted.contains(&ip) && kept.insert(ip) => {}
            _ => delete.push(section.id.clone()),
        }
    }
    (delete, wanted.difference(&kept).copied().collect())
}

/// The command that makes the changes, commits them and has dnsmasq read them: all of it or
/// none, so that a connection that drops leaves no half. What it committed is shown after
/// the line that says it is done.
fn command(name: &Fqdn, delete: &[String], add: &[IpAddr]) -> String {
    let mut parts: Vec<String> = delete
        .iter()
        .map(|id| format!("uci delete dhcp.{id}"))
        .collect();
    for ip in add {
        let id = section_id(name, *ip);
        parts.push(format!("uci set dhcp.{id}=domain"));
        parts.push(format!("uci set dhcp.{id}.name={}", quoted(name.as_str())));
        parts.push(format!("uci set dhcp.{id}.ip={}", quoted(&ip.to_string())));
    }
    parts.push("uci commit dhcp".to_string());
    parts.push("/etc/init.d/dnsmasq reload".to_string());
    parts.push(format!("echo {DONE}"));
    parts.push("uci -X show dhcp".to_string());
    parts.join(" && ")
}

/// What BusyBox's nslookup printed: whether a server answered, and the addresses of the name.
fn looked_up(output: &str) -> (bool, BTreeSet<IpAddr>) {
    let answered = output
        .lines()
        .any(|line| line.trim_start().starts_with("Server:"));
    let mut addresses = BTreeSet::new();
    let mut of_the_name = false;
    for line in output.lines() {
        let line = line.trim();
        if line.starts_with("Name:") {
            of_the_name = true;
        } else if of_the_name && let Some(rest) = line.strip_prefix("Address") {
            // `Address: 2001:db8::1`, or `Address 1: 2001:db8::1 nas.lan` of an older one.
            let value = rest.split_once(':').map_or("", |(_, value)| value);
            addresses.extend(value.split_whitespace().next().and_then(parse_address));
        }
    }
    (answered, addresses)
}

/// Whether the sections of the name that uci shows after a commit are exactly the wanted
/// addresses.
fn committed_is(name: &Fqdn, wanted: &BTreeSet<IpAddr>, shown: &str) -> Result<(), Error> {
    let found: Vec<(&str, String)> = sections(shown)
        .iter()
        .filter(|s| {
            s.name
                .trim_end_matches('.')
                .eq_ignore_ascii_case(name.as_str())
        })
        .filter_map(|s| s.ip)
        .map(|ip| (record_type(ip), ip.to_string()))
        .collect();
    verify(
        name,
        &Values::Addresses(wanted.clone()),
        found.iter().map(|(kind, ip)| (*kind, ip.as_str())),
    )
}

impl OpenWrt {
    pub fn new(settings: Settings) -> Result<Self, String> {
        if settings.password.is_none() && settings.identity_file.is_none() {
            return Err(
                "password: it is missing, and so is identity_file: write one of the two, or both"
                    .into(),
            );
        }
        if let Some(host_key) = &settings.host_key
            && (!host_key.starts_with("SHA256:") || host_key.len() < 20)
        {
            return Err(format!(
                "host_key: {host_key:?} is not the fingerprint of a key: write it as ssh-keygen -lf prints it, as SHA256:..."
            ));
        }
        if settings.address.trim().is_empty() || settings.username.trim().is_empty() {
            return Err("address: it and username must not be empty".into());
        }
        let (_, address) = host_and_port(&settings.address, 22);
        Ok(Self {
            ssh: Ssh::new(
                address,
                settings.username,
                settings.password,
                settings.identity_file,
                settings.host_key,
            ),
            zone: settings.zone,
            unapplied: AtomicBool::new(false),
            told: AtomicBool::new(false),
        })
    }

    async fn run(&self, command: &str) -> Result<String, Error> {
        let output = self.ssh.run(command).await.map_err(Error::new)?;
        if self.ssh.host_key.is_none() && !self.told.swap(true, Ordering::Relaxed) {
            warn!(
                "the zone of OpenWrt at {} has no host_key, so any host there is believed. Its key is {}: write host_key: {} to speak with that host alone",
                self.ssh.address, output.fingerprint, output.fingerprint
            );
        }
        Ok(output.text)
    }

    async fn reconcile(&self, name: &Fqdn, wanted: &BTreeSet<IpAddr>) -> Result<(), Error> {
        // With the names uci gives each section for good: its numbers move when one goes.
        let shown = self
            .run("uci -X show dhcp")
            .await
            .map_err(|e| e.while_doing(format_args!("reading the sections of {name}")))?;
        let (delete, add) = changes(&sections(&shown), name, wanted);
        if delete.is_empty() && add.is_empty() && !self.unapplied.load(Ordering::Relaxed) {
            // What waits, written and not committed, is shown as if it were: an update that
            // was cut short left it so.
            let waiting = self.run("uci changes dhcp").await?;
            if waiting.trim().is_empty() {
                return Ok(());
            }
        }
        self.unapplied.store(true, Ordering::Relaxed);
        let output = self
            .run(&command(name, &delete, &add))
            .await
            .map_err(|e| e.while_doing(format_args!("writing the sections of {name}")))?;
        let Some((_, committed)) = output.split_once(DONE) else {
            return Err(Error::new(format!(
                "writing the sections of {name}: a command of uci failed on the router: logread tells why"
            )));
        };
        committed_is(name, wanted, committed)?;
        // The reload only signals dnsmasq: it is asked until it serves what it was told.
        let gone: BTreeSet<IpAddr> = sections(&shown)
            .iter()
            .filter(|s| delete.contains(&s.id))
            .filter_map(|s| s.ip)
            .filter(|ip| !wanted.contains(ip))
            .collect();
        let lookup = format!("nslookup {} 127.0.0.1 2>&1 || true", quoted(name.as_str()));
        let start = Instant::now();
        let mut ever_answered = false;
        loop {
            let (answered, addresses) = looked_up(&self.run(&lookup).await?);
            ever_answered |= answered;
            let served = wanted.is_subset(&addresses) && gone.is_disjoint(&addresses);
            if (answered && served) || (!ever_answered && start.elapsed() >= NOBODY) {
                break;
            }
            if start.elapsed() >= SERVED {
                return Err(Error::new(format!(
                    "dnsmasq doesn't serve {name} as it was written, {} seconds after its reload: is the reload failing? logread tells",
                    SERVED.as_secs()
                )));
            }
            sleep(Duration::from_millis(100)).await;
        }
        self.unapplied.store(false, Ordering::Relaxed);
        Ok(())
    }
}

#[async_trait]
impl Provider for OpenWrt {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new("the TXT records of OpenWrt are not written"));
        };
        let _one = ONE_AT_A_TIME.lock().await;
        self.reconcile(name, wanted).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOWN: &str = "\
dhcp.cfg01411c=dnsmasq
dhcp.cfg01411c.domain='lan'
dhcp.lan=dhcp
dhcp.fixture_other=domain
dhcp.fixture_other.name='other.lan'
dhcp.fixture_other.ip='2001:db8::f'
dhcp.fixture_host=host
dhcp.fixture_host.name='nas.lan'
dhcp.fixture_host.ip='192.0.2.99'
dhcp.cfg0af37d=domain
dhcp.cfg0af37d.name='NAS.lan'
dhcp.cfg0af37d.ip='2001:db8::1'
dhcp.cfg0bf37d=domain
dhcp.cfg0bf37d.name='nas.lan'
dhcp.cfg0bf37d.ip='2001:0db8::1'
dhcp.cfg0cf37d=domain
dhcp.cfg0cf37d.name='nas.lan'
dhcp.cfg0cf37d.ip='2001:db8::9'
dhcp.cfg0df37d=domain
dhcp.cfg0df37d.name='nas.lan'
dhcp.cfg0df37d.ip='it's broken'
";

    fn set(list: &[&str]) -> BTreeSet<IpAddr> {
        list.iter().map(|a| a.parse().unwrap()).collect()
    }

    #[test]
    fn the_domain_sections_are_read_and_no_other() {
        let all = sections(SHOWN);
        let told: Vec<String> = all
            .iter()
            .map(|s| format!("{} {} {:?}", s.id, s.name, s.ip.map(|ip| ip.to_string())))
            .collect();
        assert_eq!(
            told,
            [
                r#"fixture_other other.lan Some("2001:db8::f")"#,
                r#"cfg0af37d NAS.lan Some("2001:db8::1")"#,
                r#"cfg0bf37d nas.lan Some("2001:db8::1")"#,
                r#"cfg0cf37d nas.lan Some("2001:db8::9")"#,
                "cfg0df37d nas.lan None",
            ],
            "a static lease of the name is no domain section"
        );
    }

    #[test]
    fn the_sections_of_a_name_are_made_exactly_its_addresses() {
        let name: Fqdn = "nas.lan".parse().unwrap();
        let (delete, add) = changes(
            &sections(SHOWN),
            &name,
            &set(&["2001:db8::1", "192.168.1.9"]),
        );
        assert_eq!(
            delete,
            ["cfg0bf37d", "cfg0cf37d", "cfg0df37d"],
            "the second of an address, another, and one without"
        );
        assert_eq!(add, set(&["192.168.1.9"]).into_iter().collect::<Vec<_>>());
        let (delete, add) = changes(&sections(SHOWN), &name, &set(&[]));
        assert_eq!((delete.len(), add.len()), (4, 0));
    }

    #[test]
    fn the_changes_are_one_command_that_a_name_can_not_break() {
        let name: Fqdn = "nas.lan".parse().unwrap();
        let text = command(
            &name,
            &["cfg0c".to_string()],
            &["2001:db8::2".parse().unwrap()],
        );
        let id = section_id(&name, "2001:db8::2".parse().unwrap());
        assert!(id.starts_with("ipv6ddns_") && id.len() == 17, "{id}");
        assert_eq!(
            text,
            format!(
                "uci delete dhcp.cfg0c && uci set dhcp.{id}=domain && uci set dhcp.{id}.name='nas.lan' && uci set dhcp.{id}.ip='2001:db8::2' && uci commit dhcp && /etc/init.d/dnsmasq reload && echo ipv6ddns-done && uci -X show dhcp"
            )
        );
        assert_eq!(quoted("it's; rm -rf /"), r"'it'\''s; rm -rf /'");

        // What uci shows after the commit is read back.
        assert!(committed_is(&name, &set(&["2001:db8::f"]), "").is_err());
        let error = committed_is(&name, &set(&["2001:db8::1"]), SHOWN)
            .unwrap_err()
            .to_string();
        assert_eq!(
            error,
            "after the update, the provider has 2001:db8::1, 2001:db8::1, 2001:db8::9 for nas.lan AAAA, not 2001:db8::1"
        );
        let shown = "dhcp.a=domain\ndhcp.a.name='nas.lan'\ndhcp.a.ip='2001:db8::1'\n";
        assert!(committed_is(&name, &set(&["2001:db8::1"]), shown).is_ok());
    }

    #[test]
    fn what_nslookup_prints_is_read() {
        let answered = "Server:\t\t127.0.0.1\nAddress:\t127.0.0.1:53\n\nName:\tnas.lan\nAddress: 2001:db8::1\nName:\tnas.lan\nAddress: 192.168.1.9\n";
        assert_eq!(
            looked_up(answered),
            (true, set(&["2001:db8::1", "192.168.1.9"]))
        );
        let older = "Server:    127.0.0.1\nAddress 1: 127.0.0.1 localhost\n\nName:      nas.lan\nAddress 1: 2001:db8::1 nas.lan\n";
        assert_eq!(looked_up(older), (true, set(&["2001:db8::1"])));
        let nothing = "Server:\t\t127.0.0.1\nAddress:\t127.0.0.1:53\n\n** server can't find nas.lan: NXDOMAIN\n";
        assert_eq!(looked_up(nothing), (true, set(&[])));
        assert_eq!(
            looked_up(";; connection timed out; no servers could be reached\n"),
            (false, set(&[]))
        );
    }

    #[test]
    fn its_settings_say_what_is_wrong() {
        let make = |more: serde_json::Value| -> Result<OpenWrt, String> {
            let mut all =
                serde_json::json!({"address": "192.168.1.1", "username": "root", "zone": "lan"});
            all.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            OpenWrt::new(serde_json::from_value(all).unwrap())
        };
        assert!(
            make(serde_json::json!({}))
                .err()
                .unwrap()
                .starts_with("password: it is missing")
        );
        assert!(
            make(serde_json::json!({"password": "x", "host_key": "aa:bb"}))
                .err()
                .unwrap()
                .starts_with("host_key: ")
        );
        assert_eq!(
            make(serde_json::json!({"password": "x"}))
                .unwrap()
                .ssh
                .address,
            "192.168.1.1:22"
        );
    }
}
