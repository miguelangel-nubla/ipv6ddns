//! Windows DNS Server, through its PowerShell cmdlets: run over SSH, or locally when ipv6ddns runs
//! on the server itself.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use routers::host_and_port;
use routers::ssh::Ssh;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::timeout;
use tracing::warn;
use values::{Fqdn, KeyFile, Secret, Span};

use crate::records::{relative, verify};
use crate::{Error, Provider, Values, parse_address, record_type};

/// The last line a script prints when every part of it succeeded.
const DONE: &str = "ipv6ddns-done";
/// How long a script may take when run locally on the server.
const TIMEOUT: Duration = Duration::from_secs(120);

/// Windows DNS Server, through its PowerShell cmdlets: run over SSH, or locally when ipv6ddns runs
/// on the server itself.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The zone the names are in, such as `corp.example.com`.
    pub zone: Fqdn,
    /// The server's name or address, with an optional port, reached over SSH. Without it, the
    /// cmdlets run on this machine, which must be the server.
    #[serde(default)]
    pub address: Option<String>,
    /// A user of the server that may change the zone's records.
    #[serde(default)]
    pub username: Option<String>,
    /// The user's password. Not needed with `identity_file`.
    #[serde(default)]
    pub password: Option<Secret>,
    /// A private key file of the user, tried before the password. Read once at start; a relative
    /// path is relative to the configuration's folder.
    #[serde(default)]
    pub identity_file: Option<KeyFile>,
    /// The fingerprint of one of the server's host keys, such as `SHA256:...`: nothing is sent to a
    /// host that doesn't show it. Without it, any host is trusted, and the log prints the
    /// fingerprint to write here.
    #[serde(default)]
    pub host_key: Option<String>,
    /// The TTL of the records. Default: the zone's own.
    #[serde(default)]
    pub ttl: Option<Span>,
}

pub struct Windows {
    zone: Fqdn,
    ttl: Option<u64>,
    /// `None` when running on the server itself.
    ssh: Option<Ssh>,
    /// Whether the log has already printed the fingerprint of an unpinned host.
    told: AtomicBool,
    /// What a test's server prints for a command, replacing SSH or local PowerShell.
    #[cfg(test)]
    fake: Option<FakeRun>,
    /// The local PowerShell command, and how long it may take: a test's own, which may hang.
    #[cfg(test)]
    local: (std::path::PathBuf, Duration),
}

/// What a test's server prints for a command.
#[cfg(test)]
type FakeRun = std::sync::Arc<dyn Fn(&str) -> String + Send + Sync>;

/// Text quoted as one PowerShell string, whatever it contains: in single quotes, with inner ones
/// doubled. PowerShell also ends a string at typographic quotes, so those are doubled too.
fn quoted(text: &str) -> String {
    let mut out = String::from("'");
    for c in text.chars() {
        out.push(c);
        if ['\'', '\u{2018}', '\u{2019}', '\u{201a}', '\u{201b}'].contains(&c) {
            out.push(c);
        }
    }
    out.push('\'');
    out
}

/// A duration as a TimeSpan is written: `[d.]hh:mm:ss`.
fn time_span(seconds: u64) -> String {
    let (days, rest) = (seconds / 86400, seconds % 86400);
    let clock = format!(
        "{:02}:{:02}:{:02}",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    );
    if days > 0 {
        format!("{days}.{clock}")
    } else {
        clock
    }
}

/// A script encoded for PowerShell's `-EncodedCommand`, which no shell on the way interprets, with
/// the progress output it would otherwise print suppressed.
fn encoded(script: &str) -> String {
    let script = format!(
        "$ProgressPreference='SilentlyContinue'; $InformationPreference='SilentlyContinue'; {script}"
    );
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The script that prints the name's address records as JSON, each as `address seconds`. `-Node`
/// asks for the name alone; without it, the names under it come too.
fn read_script(zone: &Fqdn, name: &str) -> String {
    let (zone, name) = (quoted(zone.as_str()), quoted(name));
    format!(
        "$r = @(); foreach ($t in 'A','AAAA') {{ Get-DnsServerResourceRecord -ZoneName {zone} -Name {name} -RRType $t -Node -ErrorAction SilentlyContinue | ForEach-Object {{ if ($t -eq 'A') {{ $a = $_.RecordData.IPv4Address }} else {{ $a = $_.RecordData.IPv6Address }}; $r += \"$a $([int]$_.TimeToLive.TotalSeconds)\" }} }}; ConvertTo-Json -Compress -InputObject $r"
    )
}

/// The records from the read script's output: each address with its TTL. PowerShell prints a bare
/// string for a one-item list, and nothing for an empty one.
fn records(output: &str) -> Result<BTreeMap<IpAddr, u64>, Error> {
    let text = output.trim().trim_start_matches('\u{feff}');
    let json: Value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(text).map_err(|_| {
            Error::new(format!(
                "PowerShell's output is not a list of records: {}",
                text.chars().take(200).collect::<String>()
            ))
        })?
    };
    let items: Vec<&str> = match &json {
        Value::String(one) => vec![one.as_str()],
        Value::Array(many) => many.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    Ok(items
        .into_iter()
        .filter_map(|item| {
            let (address, ttl) = item.split_once(' ')?;
            Some((parse_address(address)?, ttl.trim().parse().ok()?))
        })
        .collect())
}

/// The script that deletes and adds records, stopping at the first failure.
fn write_script(
    zone: &Fqdn,
    name: &str,
    delete: &[IpAddr],
    add: &[IpAddr],
    ttl: Option<u64>,
) -> String {
    let (zone, name) = (quoted(zone.as_str()), quoted(name));
    let adding = |ip: &IpAddr| {
        let of = if ip.is_ipv4() {
            "-A -IPv4Address"
        } else {
            "-AAAA -IPv6Address"
        };
        let ttl = ttl
            .map(|seconds| format!(" -TimeToLive {}", quoted(&time_span(seconds))))
            .unwrap_or_default();
        format!(
            "Add-DnsServerResourceRecord -ZoneName {zone} -Name {name} {of} {}{ttl}",
            quoted(&ip.to_string())
        )
    };
    let mut parts = vec!["$ErrorActionPreference='Stop'".to_string()];
    // New addresses are added first and the others removed after, so the name is never without an
    // address, and a script that stops halfway leaves the old ones. A record recreated with another
    // TTL is added after it is removed.
    let (again, new): (Vec<&IpAddr>, Vec<&IpAddr>) = add.iter().partition(|ip| delete.contains(ip));
    parts.extend(new.into_iter().map(adding));
    for ip in delete {
        let kind = if ip.is_ipv4() { "A" } else { "AAAA" };
        parts.push(format!("Remove-DnsServerResourceRecord -ZoneName {zone} -Name {name} -RRType {kind} -RecordData {} -Force", quoted(&ip.to_string())));
    }
    parts.extend(again.into_iter().map(adding));
    parts.push(format!("'{DONE}'"));
    parts.join("; ")
}

impl Windows {
    pub fn new(settings: Settings) -> Result<Self, String> {
        let ssh = match &settings.address {
            None => {
                if settings.username.is_some()
                    || settings.password.is_some()
                    || settings.identity_file.is_some()
                    || settings.host_key.is_some()
                {
                    return Err("address: it is missing, but the SSH login settings are set: write the server's address, or leave those out to run on the server itself".into());
                }
                None
            }
            Some(address) => {
                let Some(username) = settings
                    .username
                    .clone()
                    .filter(|name| !name.trim().is_empty())
                else {
                    return Err("username: it is missing".into());
                };
                if settings.password.is_none() && settings.identity_file.is_none() {
                    return Err("password: it is missing, and so is identity_file: write one of the two, or both".into());
                }
                if let Some(host_key) = &settings.host_key
                    && (!host_key.starts_with("SHA256:") || host_key.len() < 20)
                {
                    return Err(format!(
                        "host_key: {host_key:?} is not a key fingerprint: write it as ssh-keygen -lf prints it, such as SHA256:..."
                    ));
                }
                let (_, address) = host_and_port(address, 22);
                Some(Ssh::new(
                    address,
                    username,
                    settings.password.clone(),
                    settings.identity_file.clone(),
                    settings.host_key.clone(),
                ))
            }
        };
        Ok(Self {
            zone: settings.zone,
            ttl: settings.ttl.map(|span| span.0.as_secs()),
            ssh,
            told: AtomicBool::new(false),
            #[cfg(test)]
            fake: None,
            #[cfg(test)]
            local: ("powershell".into(), TIMEOUT),
        })
    }

    /// Runs a script and returns what it printed.
    async fn run(&self, script: &str) -> Result<String, Error> {
        let script = encoded(script);
        let command = format!("powershell -NoProfile -NonInteractive -EncodedCommand {script}");
        #[cfg(test)]
        if let Some(fake) = &self.fake {
            return Ok(fake(&command));
        }
        if let Some(ssh) = &self.ssh {
            let output = ssh.run(&command).await.map_err(Error::new)?;
            if ssh.host_key.is_none() && !self.told.swap(true, Ordering::Relaxed) {
                warn!(
                    "the Windows zone at {} has no host_key, so any host there is trusted. Its key is {}: write host_key: {} to trust only that host",
                    ssh.address, output.fingerprint, output.fingerprint
                );
            }
            return Ok(output.text);
        }
        #[cfg(not(test))]
        let (program, limit) = ("powershell", TIMEOUT);
        #[cfg(test)]
        let (program, limit) = (&self.local.0, self.local.1);
        let ran = tokio::process::Command::new(program)
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &script])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        match timeout(limit, ran).await {
            Ok(Ok(output)) if output.status.success() => {
                Ok(String::from_utf8_lossy(&output.stdout).into_owned())
            }
            Ok(Ok(output)) => Err(Error::new(format!(
                "PowerShell failed: {}",
                String::from_utf8_lossy(&output.stderr)
                    .trim()
                    .chars()
                    .take(300)
                    .collect::<String>()
            ))),
            Ok(Err(error)) => Err(Error::new(format!(
                "PowerShell can't be run on this machine: {error}. Write address to reach the DNS server over SSH"
            ))),
            Err(_) => Err(Error::new(format!(
                "PowerShell didn't finish within {} seconds",
                limit.as_secs()
            ))),
        }
    }
}

#[async_trait]
impl Provider for Windows {
    async fn zone(&self) -> Result<Fqdn, Error> {
        Ok(self.zone.clone())
    }

    async fn set(&self, name: &Fqdn, values: &Values) -> Result<(), Error> {
        let Values::Addresses(wanted) = values else {
            return Err(Error::new(
                "ipv6ddns doesn't write TXT records at a Windows DNS server",
            ));
        };
        let node = relative(name, &self.zone, "@")?;
        let printed = self
            .run(&read_script(&self.zone, &node))
            .await
            .map_err(|e| e.while_doing(format_args!("reading the records of {name}")))?;
        let has = records(&printed)?;
        // A record's TTL can't be changed: one with another TTL is deleted and recreated.
        let stays = |ip: &IpAddr| {
            has.get(ip)
                .is_some_and(|ttl| self.ttl.is_none_or(|wanted| wanted == *ttl))
        };
        let delete: Vec<IpAddr> = has
            .keys()
            .filter(|ip| !wanted.contains(ip) || !stays(ip))
            .copied()
            .collect();
        let add: Vec<IpAddr> = wanted.iter().filter(|ip| !stays(ip)).copied().collect();
        if delete.is_empty() && add.is_empty() {
            return Ok(());
        }
        // The records are read back after the line that says the write is done, in the same script.
        let script = format!(
            "{}; {}",
            write_script(&self.zone, &node, &delete, &add, self.ttl),
            read_script(&self.zone, &node)
        );
        let printed = self
            .run(&script)
            .await
            .map_err(|e| e.while_doing(format_args!("writing the records of {name}")))?;
        let mut lines = printed.lines();
        if !lines.any(|line| line.trim() == DONE) {
            return Err(Error::new(format!(
                "writing the records of {name}: a cmdlet failed on the server: {}",
                printed.trim().chars().take(300).collect::<String>()
            )));
        }
        let after = records(&lines.collect::<Vec<_>>().join("\n")).map_err(|e| {
            e.while_doing(format_args!(
                "reading the records of {name} after the update"
            ))
        })?;
        let found: Vec<(&str, String)> = after
            .keys()
            .map(|ip| (record_type(*ip), ip.to_string()))
            .collect();
        verify(
            name,
            values,
            found.iter().map(|(kind, ip)| (*kind, ip.as_str())),
        )
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn zone() -> Fqdn {
        "corp.example.com".parse().unwrap()
    }

    #[test]
    fn a_text_can_not_end_its_string() {
        assert_eq!(quoted("nas"), "'nas'");
        assert_eq!(quoted("it's"), "'it''s'");
        assert_eq!(
            quoted("a\u{2019}; Remove-Item C:\\"),
            "'a\u{2019}\u{2019}; Remove-Item C:\\'"
        );
        assert_eq!(time_span(300), "00:05:00");
        assert_eq!(time_span(90061), "1.01:01:01");
    }

    #[test]
    fn a_script_is_sent_as_no_shell_reads_it() {
        let sent = encoded("'x'");
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(sent)
            .unwrap();
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        let script = String::from_utf16(&units).unwrap();
        assert!(
            script.starts_with("$ProgressPreference='SilentlyContinue';")
                && script.ends_with("'x'"),
            "{script}"
        );
    }

    #[test]
    fn the_scripts_ask_for_the_name_alone_and_stop_at_a_failure() {
        let read = read_script(&zone(), "nas");
        assert!(
            read.contains("-ZoneName 'corp.example.com' -Name 'nas' -RRType $t -Node"),
            "{read}"
        );
        let delete = ["192.168.1.8".parse().unwrap()];
        let add = [
            "2001:db8::1".parse().unwrap(),
            "192.168.1.9".parse().unwrap(),
        ];
        assert_eq!(
            write_script(&zone(), "@", &delete, &add, Some(300)),
            "$ErrorActionPreference='Stop'; \
             Add-DnsServerResourceRecord -ZoneName 'corp.example.com' -Name '@' -AAAA -IPv6Address '2001:db8::1' -TimeToLive '00:05:00'; \
             Add-DnsServerResourceRecord -ZoneName 'corp.example.com' -Name '@' -A -IPv4Address '192.168.1.9' -TimeToLive '00:05:00'; \
             Remove-DnsServerResourceRecord -ZoneName 'corp.example.com' -Name '@' -RRType A -RecordData '192.168.1.8' -Force; \
             'ipv6ddns-done'"
        );
        assert!(!write_script(&zone(), "nas", &[], &add, None).contains("TimeToLive"));
    }

    #[test]
    fn what_powershell_prints_is_read_whatever_its_shape() {
        let told = |output: &str| -> Vec<String> {
            records(output)
                .unwrap()
                .iter()
                .map(|(ip, ttl)| format!("{ip} {ttl}"))
                .collect()
        };
        assert_eq!(
            told(r#"["192.168.1.9 300","2001:db8::1 3600"]"#),
            ["192.168.1.9 300", "2001:db8::1 3600"]
        );
        assert_eq!(
            told("\"192.168.1.9 300\"\r\n"),
            ["192.168.1.9 300"],
            "one item alone"
        );
        assert!(told("[]").is_empty() && told("").is_empty() && told("null").is_empty());
        assert!(records("Get-DnsServerResourceRecord : not recognized").is_err());
    }

    #[test]
    fn its_settings_say_what_is_wrong() {
        let make = |more: Value| -> Result<Windows, String> {
            let mut all = json!({"zone": "corp.example.com"});
            all.as_object_mut()
                .unwrap()
                .extend(more.as_object().unwrap().clone());
            Windows::new(serde_json::from_value(all).unwrap())
        };
        assert!(
            make(json!({})).unwrap().ssh.is_none(),
            "on the server itself"
        );
        assert!(
            make(json!({"username": "admin"}))
                .err()
                .unwrap()
                .starts_with("address: it is missing")
        );
        assert!(
            make(json!({"address": "dc1"}))
                .err()
                .unwrap()
                .starts_with("username: it is missing")
        );
        assert!(
            make(json!({"address": "dc1", "username": "admin"}))
                .err()
                .unwrap()
                .starts_with("password: it is missing")
        );
        assert_eq!(
            make(json!({"address": "dc1", "username": "admin", "password": "x"}))
                .unwrap()
                .ssh
                .unwrap()
                .address,
            "dc1:22"
        );
    }

    /// A Windows DNS server as the scripts see it: its records, each a node, an address and a TTL,
    /// and the cmdlets that changed them.
    #[derive(Default)]
    struct Server {
        records: Vec<(String, String, u64)>,
        /// Each change, such as `Add nas 2001:db8::1 300` or `Remove nas 2001:db8::1`.
        changes: Vec<String>,
        /// How many commands ran.
        runs: usize,
    }

    /// The text of a cmdlet parameter, such as the `'nas'` in `-Name 'nas'`.
    fn parameter<'a>(cmdlet: &'a str, name: &str) -> Option<&'a str> {
        let (_, rest) = cmdlet.split_once(&format!("{name} '"))?;
        rest.split_once('\'').map(|(value, _)| value)
    }

    impl Server {
        /// What PowerShell prints for the command that runs a script.
        fn run(&mut self, command: &str) -> String {
            self.runs += 1;
            let encoded = command
                .strip_prefix("powershell -NoProfile -NonInteractive -EncodedCommand ")
                .expect("PowerShell, with no profile and the script encoded");
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(encoded)
                .unwrap();
            let units: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                .collect();
            let script = String::from_utf16(&units).unwrap();
            let (writes, read) = script.split_once("$r = @();").unwrap();
            let mut printed = String::new();
            for cmdlet in writes.split("; ") {
                let node = parameter(cmdlet, "-Name").unwrap_or_default().to_string();
                if cmdlet.starts_with("Remove-DnsServerResourceRecord") {
                    let ip = parameter(cmdlet, "-RecordData").unwrap().to_string();
                    self.changes.push(format!("Remove {node} {ip}"));
                    self.records.retain(|r| !(r.0 == node && r.1 == ip));
                } else if cmdlet.starts_with("Add-DnsServerResourceRecord") {
                    let ip = parameter(cmdlet, "-IPv4Address")
                        .or_else(|| parameter(cmdlet, "-IPv6Address"))
                        .unwrap()
                        .to_string();
                    // Without one, the zone's own TTL.
                    let ttl = parameter(cmdlet, "-TimeToLive").map_or(3600, |span| {
                        let (days, clock) = span.split_once('.').unwrap_or(("0", span));
                        let parts: Vec<u64> =
                            clock.split(':').map(|p| p.parse().unwrap()).collect();
                        days.parse::<u64>().unwrap() * 86400
                            + parts[0] * 3600
                            + parts[1] * 60
                            + parts[2]
                    });
                    self.changes.push(format!("Add {node} {ip} {ttl}"));
                    self.records.push((node, ip, ttl));
                } else if cmdlet == format!("'{DONE}'") {
                    printed += &format!("{DONE}\n");
                }
            }
            let node = parameter(read, "-Name").unwrap();
            let listed: Vec<String> = self
                .records
                .iter()
                .filter(|r| r.0 == node)
                .map(|r| format!("{} {}", r.1, r.2))
                .collect();
            printed + &serde_json::to_string(&listed).unwrap()
        }
    }

    fn provider(server: &std::sync::Arc<std::sync::Mutex<Server>>, more: Value) -> Windows {
        let mut settings = json!({"zone": "corp.example.com"});
        settings
            .as_object_mut()
            .unwrap()
            .extend(more.as_object().unwrap().clone());
        let mut windows = Windows::new(serde_json::from_value(settings).unwrap()).unwrap();
        let server = std::sync::Arc::clone(server);
        windows.fake = Some(std::sync::Arc::new(move |command: &str| {
            server.lock().unwrap().run(command)
        }));
        windows
    }

    fn addresses(list: &[&str]) -> Values {
        Values::Addresses(list.iter().map(|a| a.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn a_record_of_another_ttl_is_made_again_and_the_names_under_it_are_left() {
        let server = std::sync::Arc::new(std::sync::Mutex::new(Server::default()));
        for (node, ip, ttl) in [
            ("nas", "2001:db8::1", 300),
            ("nas", "2001:db8::2", 60),
            ("nas", "2001:db8::9", 300),
            ("a.nas", "2001:db8::a", 300),
            ("*.nas", "2001:db8::b", 300),
        ] {
            server
                .lock()
                .unwrap()
                .records
                .push((node.into(), ip.into(), ttl));
        }
        // Over SSH, where the command is the same.
        let windows = provider(
            &server,
            json!({"address": "dc1", "username": "admin", "password": "x", "ttl": "5m"}),
        );
        let name: Fqdn = "nas.corp.example.com".parse().unwrap();
        let wanted = addresses(&["2001:db8::1", "2001:db8::2", "192.0.2.1"]);
        windows.set(&name, &wanted).await.unwrap();
        assert_eq!(
            server.lock().unwrap().changes,
            [
                "Add nas 192.0.2.1 300",
                "Remove nas 2001:db8::2",
                "Remove nas 2001:db8::9",
                "Add nas 2001:db8::2 300"
            ],
            "a new address is made before any goes, and the one of the right TTL is not made again"
        );
        let others: Vec<String> = server
            .lock()
            .unwrap()
            .records
            .iter()
            .filter(|r| r.0 != "nas")
            .map(|r| r.0.clone())
            .collect();
        assert_eq!(others, ["a.nas", "*.nas"]);

        // Once correct, only the read runs.
        server.lock().unwrap().runs = 0;
        windows.set(&name, &wanted).await.unwrap();
        assert_eq!(server.lock().unwrap().runs, 1);
    }

    #[tokio::test]
    async fn without_a_ttl_a_record_keeps_its_own() {
        let server = std::sync::Arc::new(std::sync::Mutex::new(Server::default()));
        server
            .lock()
            .unwrap()
            .records
            .push(("nas".into(), "2001:db8::1".into(), 60));
        let windows = provider(&server, json!({}));
        let name: Fqdn = "nas.corp.example.com".parse().unwrap();
        windows
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        assert!(server.lock().unwrap().changes.is_empty());
        windows
            .set(&name, &addresses(&["2001:db8::1", "2001:db8::2"]))
            .await
            .unwrap();
        assert_eq!(server.lock().unwrap().changes, ["Add nas 2001:db8::2 3600"]);
    }

    fn over_ssh(address: &str, host_key: &str) -> Windows {
        let settings = json!({"zone": "corp.example.com", "address": address, "username": "root", "password": "secret", "host_key": host_key});
        Windows::new(serde_json::from_value(settings).unwrap()).unwrap()
    }

    #[tokio::test]
    async fn over_ssh_unpinned_it_warns_once_with_the_key_to_pin() {
        #[derive(Clone, Default)]
        struct Log(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
        impl std::io::Write for Log {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let fake = std::sync::Arc::new(std::sync::Mutex::new(Server::default()));
        let shared = std::sync::Arc::clone(&fake);
        let server = routers::ssh_server::start(
            "root",
            "secret",
            std::sync::Arc::new(move |command: &str| Some(shared.lock().unwrap().run(command))),
        )
        .await;
        let settings = json!({"zone": "corp.example.com", "address": server.address, "username": "root", "password": "secret"});
        let windows = Windows::new(serde_json::from_value(settings).unwrap()).unwrap();
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        let _default = tracing::subscriber::set_default(subscriber);
        let name: Fqdn = "nas.corp.example.com".parse().unwrap();
        windows
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        windows
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap();
        let log = String::from_utf8_lossy(&log.0.lock().unwrap()).into_owned();
        assert_eq!(log.matches("has no host_key").count(), 1, "{log}");
        assert!(
            log.contains(&format!("write host_key: {}", server.host_keys[0])),
            "{log}"
        );
    }

    #[tokio::test]
    async fn over_ssh_the_script_is_sent_encoded_and_once_right_only_read() {
        let fake = std::sync::Arc::new(std::sync::Mutex::new(Server::default()));
        let shared = std::sync::Arc::clone(&fake);
        let server = routers::ssh_server::start(
            "root",
            "secret",
            std::sync::Arc::new(move |command: &str| Some(shared.lock().unwrap().run(command))),
        )
        .await;
        let windows = over_ssh(&server.address, &server.host_keys[0]);
        let name: Fqdn = "nas.corp.example.com".parse().unwrap();
        let wanted = addresses(&["2001:db8::1"]);
        windows.set(&name, &wanted).await.unwrap();
        assert_eq!(fake.lock().unwrap().changes, ["Add nas 2001:db8::1 3600"]);
        let commands = server.seen.lock().unwrap().commands.clone();
        assert!(!commands.is_empty());
        for command in &commands {
            assert!(
                command.starts_with("powershell -NoProfile -NonInteractive -EncodedCommand "),
                "{command}"
            );
        }

        let before = commands.len();
        windows.set(&name, &wanted).await.unwrap();
        assert_eq!(server.seen.lock().unwrap().commands.len(), before + 1);
    }

    #[tokio::test]
    async fn an_update_over_ssh_that_hangs_fails_within_the_timeout() {
        let name: Fqdn = "nas.corp.example.com".parse().unwrap();
        let silent = routers::ssh_server::silent().await;
        let mut windows = over_ssh(
            &silent,
            "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        );
        windows.ssh.as_mut().unwrap().connect_timeout = Duration::from_millis(300);
        let error = windows
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err();
        assert!(
            error.to_string().contains("didn't answer within"),
            "{error}"
        );

        let server =
            routers::ssh_server::start("root", "secret", std::sync::Arc::new(|_: &str| None)).await;
        let mut windows = over_ssh(&server.address, &server.host_keys[0]);
        windows.ssh.as_mut().unwrap().run_timeout = Duration::from_millis(300);
        let error = windows
            .set(&name, &addresses(&["2001:db8::1"]))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("the command didn't finish within"),
            "{error}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_powershell_that_never_ends_is_stopped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ipv6ddns-pwsh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let program = dir.join("powershell");
        std::fs::write(&program, "#!/bin/sh\nexec sleep 30\n").unwrap();
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut windows =
            Windows::new(serde_json::from_value(json!({"zone": "corp.example.com"})).unwrap())
                .unwrap();
        windows.local = (program, Duration::from_millis(300));
        let started = std::time::Instant::now();
        let error = windows
            .set(
                &"nas.corp.example.com".parse().unwrap(),
                &addresses(&["2001:db8::1"]),
            )
            .await
            .unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(
            error
                .to_string()
                .contains("PowerShell didn't finish within"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
    }
}
