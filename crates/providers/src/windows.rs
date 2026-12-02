//! The DNS server of Windows, by its PowerShell cmdlets: run over SSH, or on the server
//! itself when ipv6ddns runs there.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine;
use routers::host_and_port;
use routers::ssh::Ssh;
use serde::Deserialize;
use serde_json::Value;
use tokio::time::timeout;
use values::{Fqdn, Secret, Span};

use crate::records::{relative, verify};
use crate::{Error, Provider, Values, parse_address, record_type};

/// What a script prints last when every part of it worked.
const DONE: &str = "ipv6ddns-done";
/// How long a script may take on the server itself.
const TIMEOUT: Duration = Duration::from_secs(120);

/// The DNS server of Windows, by its PowerShell cmdlets: run over SSH, or on the server itself when
/// ipv6ddns runs there.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The zone the names are of, as `corp.example.com`.
    pub zone: Fqdn,
    /// The server, reached over SSH: a name or an address, with a port or without. Without
    /// it, the cmdlets are run on this machine, which is the server itself.
    #[serde(default)]
    pub address: Option<String>,
    /// A user of the server that may change the zone's records.
    #[serde(default)]
    pub username: Option<String>,
    /// The user's password: not needed with `identity_file`.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The file of a private key of the user, tried before the password.
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    /// The fingerprint of a key of the server, as `SHA256:...`: nothing is sent to a host
    /// that shows none with it.
    #[serde(default)]
    pub host_key: Option<String>,
    /// The TTL of the records. Without it they get the zone's own.
    #[serde(default)]
    pub ttl: Option<Span>,
}

pub struct Windows {
    zone: Fqdn,
    ttl: Option<u64>,
    /// None, of the server itself.
    ssh: Option<Ssh>,
}

/// A text as PowerShell takes it for one string, whatever is in it: in single quotes, with
/// each one inside it doubled. PowerShell ends a string at the typographic ones too.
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

/// A time as a TimeSpan is written: `[d.]hh:mm:ss`.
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

/// A script as PowerShell's `-EncodedCommand` takes it, which no shell on the way reads:
/// without the progress it would print among its output.
fn encoded(script: &str) -> String {
    let script = format!(
        "$ProgressPreference='SilentlyContinue'; $InformationPreference='SilentlyContinue'; {script}"
    );
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

/// The script that prints the address records of the name, each as `address seconds`, as
/// JSON. `-Node` asks for the name alone: without it, the names under it come too.
fn read_script(zone: &Fqdn, name: &str) -> String {
    let (zone, name) = (quoted(zone.as_str()), quoted(name));
    format!(
        "$r = @(); foreach ($t in 'A','AAAA') {{ Get-DnsServerResourceRecord -ZoneName {zone} -Name {name} -RRType $t -Node -ErrorAction SilentlyContinue | ForEach-Object {{ if ($t -eq 'A') {{ $a = $_.RecordData.IPv4Address }} else {{ $a = $_.RecordData.IPv6Address }}; $r += \"$a $([int]$_.TimeToLive.TotalSeconds)\" }} }}; ConvertTo-Json -Compress -InputObject $r"
    )
}

/// The records of what the read script printed: each address with its TTL. PowerShell writes
/// one string where a list has one item, and nothing where it has none.
fn records(output: &str) -> Result<BTreeMap<IpAddr, u64>, Error> {
    let text = output.trim().trim_start_matches('\u{feff}');
    let json: Value = if text.is_empty() {
        Value::Null
    } else {
        serde_json::from_str(text).map_err(|_| {
            Error::new(format!(
                "PowerShell printed what is no list of records: {}",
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

/// The script that deletes and adds records, and stops at the first that fails.
fn write_script(
    zone: &Fqdn,
    name: &str,
    delete: &[IpAddr],
    add: &[IpAddr],
    ttl: Option<u64>,
) -> String {
    let (zone, name) = (quoted(zone.as_str()), quoted(name));
    let mut parts = vec!["$ErrorActionPreference='Stop'".to_string()];
    for ip in delete {
        let kind = if ip.is_ipv4() { "A" } else { "AAAA" };
        parts.push(format!("Remove-DnsServerResourceRecord -ZoneName {zone} -Name {name} -RRType {kind} -RecordData {} -Force", quoted(&ip.to_string())));
    }
    for ip in add {
        let of = if ip.is_ipv4() {
            "-A -IPv4Address"
        } else {
            "-AAAA -IPv6Address"
        };
        let ttl = ttl
            .map(|seconds| format!(" -TimeToLive {}", quoted(&time_span(seconds))))
            .unwrap_or_default();
        parts.push(format!(
            "Add-DnsServerResourceRecord -ZoneName {zone} -Name {name} {of} {}{ttl}",
            quoted(&ip.to_string())
        ));
    }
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
                    return Err("address: it is missing, and there is what a login over SSH has: write the server's address, or leave those out to run on the server itself".into());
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
                        "host_key: {host_key:?} is not the fingerprint of a key: write it as ssh-keygen -lf prints it, as SHA256:..."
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
        })
    }

    /// Runs a script, and returns what it printed.
    async fn run(&self, script: &str) -> Result<String, Error> {
        let script = encoded(script);
        if let Some(ssh) = &self.ssh {
            let command = format!("powershell -NoProfile -NonInteractive -EncodedCommand {script}");
            return ssh
                .run(&command)
                .await
                .map(|output| output.text)
                .map_err(Error::new);
        }
        let ran = tokio::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-EncodedCommand", &script])
            .stdin(Stdio::null())
            .kill_on_drop(true)
            .output();
        match timeout(TIMEOUT, ran).await {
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
                "PowerShell did not end within {} seconds",
                TIMEOUT.as_secs()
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
                "the TXT records of a Windows DNS server are not written",
            ));
        };
        let node = relative(name, &self.zone, "@")?;
        let printed = self
            .run(&read_script(&self.zone, &node))
            .await
            .map_err(|e| e.while_doing(format_args!("reading the records of {name}")))?;
        let has = records(&printed)?;
        // A record has no TTL to change: one of another TTL is deleted, and made again.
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
        // The records are read back after the line that says the write is done, in the same
        // script.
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
             Remove-DnsServerResourceRecord -ZoneName 'corp.example.com' -Name '@' -RRType A -RecordData '192.168.1.8' -Force; \
             Add-DnsServerResourceRecord -ZoneName 'corp.example.com' -Name '@' -AAAA -IPv6Address '2001:db8::1' -TimeToLive '00:05:00'; \
             Add-DnsServerResourceRecord -ZoneName 'corp.example.com' -Name '@' -A -IPv4Address '192.168.1.9' -TimeToLive '00:05:00'; \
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
}
