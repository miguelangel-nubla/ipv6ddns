//! Routers read by a command over SSH: Linux ones, such as OpenWrt, and FreeBSD ones, such as
//! pfSense and OPNsense.

use routers::ssh::Ssh;
use serde::Deserialize;
use tracing::warn;
use values::{KeyFile, Secret};

use crate::own::{OwnAddresses, assign};
use crate::parse::{freebsd, linux};
use crate::{Error, Report, Source};

/// How to reach a router over SSH.
#[derive(Clone, Debug, Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    /// The router's host name or address, with an optional port, such as `192.168.1.1` or
    /// `[fd00::1]:2222`.
    pub address: String,
    /// A user on the router that can read its neighbor and lease tables.
    pub username: String,
    /// The user's password. Not needed with `identity_file`.
    #[serde(default)]
    pub password: Option<Secret>,
    /// The user's private key file, tried before the password. Read once, at start, relative to the
    /// configuration's folder unless absolute.
    #[serde(default)]
    pub identity_file: Option<KeyFile>,
    /// The router's host key fingerprint, such as `SHA256:...`; nothing is sent to a host that
    /// doesn't show it. Without it, any host key is accepted, and the log prints the fingerprint to
    /// write here.
    #[serde(default)]
    pub host_key: Option<String>,
    /// Also read the router's own addresses, with `enabled: true`: by `ip -o addr` on Linux and
    /// `ifconfig -a` on FreeBSD. Each is placed at its interface's MAC.
    #[serde(default)]
    pub own_addresses: Option<OwnAddresses>,
}

impl Settings {
    /// What the types can't express: reported at its key.
    pub fn check(&self) -> Result<(), String> {
        if let Some(own) = &self.own_addresses {
            own.check()?;
        }
        if self.password.is_none() && self.identity_file.is_none() {
            return Err(
                "password: it is missing, and so is identity_file: write one of the two, or both"
                    .into(),
            );
        }
        if let Some(host_key) = &self.host_key
            && (!host_key.starts_with("SHA256:") || host_key.len() < 20)
        {
            return Err(format!(
                "host_key: {host_key:?} is not the fingerprint of a key: write it as ssh-keygen -lf prints it, as SHA256:..."
            ));
        }
        if self.address.trim().is_empty() || self.username.trim().is_empty() {
            return Err("address: it and username must not be empty".into());
        }
        Ok(())
    }

    /// The address with SSH's port, when it has none.
    fn with_port(&self) -> String {
        crate::host_and_port(&self.address, 22).1
    }
}

/// A router's system, which decides what is run on it and how its output is parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum System {
    Linux,
    Freebsd,
}

/// A router read over SSH.
pub struct OverSsh {
    name: String,
    system: System,
    ssh: Ssh,
    /// The `own_addresses` settings, when it is on.
    own: Option<OwnAddresses>,
    /// Whether the log already showed the fingerprint of an unpinned host.
    told: bool,
}

impl OverSsh {
    pub fn new(name: &str, system: System, settings: &Settings) -> Self {
        Self {
            name: name.to_string(),
            system,
            ssh: Ssh::new(
                settings.with_port(),
                settings.username.clone(),
                settings.password.clone(),
                settings.identity_file.clone(),
                settings.host_key.clone(),
            ),
            own: settings.own_addresses.clone().filter(|own| own.enabled),
            told: false,
        }
    }
}

#[async_trait::async_trait]
impl Source for OverSsh {
    async fn read(&mut self) -> Result<Report, Error> {
        let command = match self.system {
            System::Linux => linux::COMMAND,
            System::Freebsd => freebsd::COMMAND,
        };
        let output = self.ssh.run(command).await.map_err(Error)?;
        if self.ssh.host_key.is_none() && !self.told {
            self.told = true;
            warn!(
                plugin = %self.name,
                "plugins.{}.host_key: it is missing, so any host at {} is believed. Its key is {}: write host_key: {} to speak with that host alone",
                self.name, self.ssh.address, output.fingerprint, output.fingerprint
            );
        }
        let (mut report, listed) = match self.system {
            System::Linux => (linux::read(&output.text), linux::own(&output.text)),
            System::Freebsd => (freebsd::read(&output.text), freebsd::own(&output.text)),
        };
        if let Some(settings) = &self.own {
            match listed {
                Some(listed) => {
                    let assigned = assign(listed, settings);
                    report.own = Some(assigned.addresses);
                    report.networks = Some(assigned.networks);
                    report.notes.extend(assigned.notes);
                }
                // The forced command of a login that runs its own read, such as the NixOS module's,
                // from an ipv6ddns older than these.
                None => report.notes.push(
                    "own_addresses: the router printed none, as a command of an older ipv6ddns does: update the router's read, as the NixOS module nixosModules.router".into(),
                ),
            }
        }
        Ok(report)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(address: &str) -> Settings {
        Settings {
            address: address.into(),
            username: "root".into(),
            password: Some(Secret::new("x")),
            identity_file: None,
            host_key: None,
            own_addresses: None,
        }
    }

    #[test]
    fn an_address_without_a_port_gets_sshs() {
        for (address, with_port) in [
            ("192.168.1.1", "192.168.1.1:22"),
            ("router.lan:2222", "router.lan:2222"),
            ("fd00::1", "[fd00::1]:22"),
            ("[fd00::1]", "[fd00::1]:22"),
            ("[fd00::1]:2222", "[fd00::1]:2222"),
        ] {
            assert_eq!(settings(address).with_port(), with_port);
        }
    }

    #[test]
    fn what_can_not_log_in_or_pin_is_said_at_its_key() {
        assert!(settings("router").check().is_ok());
        let mut none = settings("router");
        none.password = None;
        assert!(none.check().unwrap_err().starts_with("password: "));
        let mut pinned = settings("router");
        pinned.host_key = Some("MD5:aa:bb".into());
        assert!(pinned.check().unwrap_err().starts_with("host_key: "));
    }
}
