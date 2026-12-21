//! Runs a command on a router over SSH, optionally pinning the host's key.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::client::{self, AuthResult, Handle};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{Channel, ChannelMsg, Disconnect, Preferred};
use tokio::time::timeout;
use values::{KeyFile, Secret};

/// How long connecting and the key exchange may take.
const CONNECT: Duration = Duration::from_secs(10);
/// How long the login may take after the key exchange, and how long the command after that.
const RUN: Duration = Duration::from_secs(120);
/// How long a connection waits for the next command before it closes. Commands that far apart log
/// in seldom anyway, and a firewall on the way forgets a connection that is quiet for long.
const KEEP: Duration = Duration::from_secs(300);
/// How long a kept connection may take to accept the next command before a new connection is made
/// instead: a host that went away without closing it never answers.
const KEPT_ANSWER: Duration = Duration::from_secs(10);
/// The most output read from a command; a router's list of hosts is far less.
const LONGEST: usize = 4 << 20;

/// Where a command runs, and as which user.
#[derive(Debug)]
pub struct Ssh {
    /// The host and port, such as `192.168.1.1:22`.
    pub address: String,
    pub username: String,
    pub password: Option<Secret>,
    /// A private key, tried before the password.
    pub identity_file: Option<KeyFile>,
    /// The fingerprint of the host's key, such as `SHA256:...`. A host that doesn't show this key
    /// is refused. Without it, any host is accepted.
    pub host_key: Option<String>,
    /// How long connecting and the key exchange may take.
    pub connect_timeout: Duration,
    /// How long the login may take after that, and how long the command after the login.
    pub run_timeout: Duration,
    /// How long a connection is kept for the next command, which then needs no login; zero keeps
    /// none. Each login is a key exchange and a line in the host's log, and on some routers a
    /// write to their flash.
    pub keep: Duration,
    /// How long a kept connection may take to accept the next command.
    pub kept_answer: Duration,
    /// The key types that showed the pinned key, asked for first next time.
    found: Mutex<usize>,
    /// The logged-in connection of the last command that ended, for the next.
    kept: Mutex<Option<Kept>>,
}

/// A logged-in connection, and the fingerprint of the key its host showed.
struct Kept(Handle<Check>, String);

impl std::fmt::Debug for Kept {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "a connection to the host of {}", self.1)
    }
}

/// What a command printed, and the key its host showed.
#[derive(Debug)]
pub struct Output {
    pub text: String,
    /// The fingerprint of the host's key, for pinning it.
    pub fingerprint: String,
}

/// Checks the setting `host_key`, a key's fingerprint as `ssh-keygen -lf` prints it. The error is
/// reported at the key.
pub fn check_host_key(host_key: &str) -> Result<(), String> {
    if !host_key.starts_with("SHA256:") || host_key.len() < 20 {
        return Err(format!(
            "host_key: {host_key:?} is not a key fingerprint: write it as ssh-keygen -lf prints it, such as SHA256:..."
        ));
    }
    Ok(())
}

/// Closes a connection, without waiting long for a host that no longer answers.
async fn close(session: Handle<Check>) {
    let closing = session.disconnect(Disconnect::ByApplication, "", "");
    let _ = timeout(Duration::from_secs(1), closing).await;
}

/// The key types a host is asked for, in turn. A host shows one key, of the first asked type it
/// has, and a fingerprint doesn't reveal its type. So when the first key shown is not the pinned
/// one, each type is asked for on its own.
fn kinds(at: usize) -> Option<Vec<Algorithm>> {
    let ecdsa = |curve| Algorithm::Ecdsa { curve };
    let rsa = |hash| Algorithm::Rsa { hash: Some(hash) };
    match at {
        1 => Some(vec![Algorithm::Ed25519]),
        2 => Some(vec![
            ecdsa(EcdsaCurve::NistP256),
            ecdsa(EcdsaCurve::NistP384),
            ecdsa(EcdsaCurve::NistP521),
        ]),
        3 => Some(vec![rsa(HashAlg::Sha512), rsa(HashAlg::Sha256)]),
        _ => None,
    }
}
const KINDS: usize = 4;

/// Checks the key a host shows, and records its fingerprint.
struct Check {
    pinned: Option<String>,
    shown: Arc<Mutex<Option<String>>>,
}

impl client::Handler for Check {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let trusted = self
            .pinned
            .as_ref()
            .is_none_or(|pinned| *pinned == fingerprint);
        if let Ok(mut shown) = self.shown.lock() {
            *shown = Some(fingerprint);
        }
        Ok(trusted)
    }
}

impl Ssh {
    pub fn new(
        address: String,
        username: String,
        password: Option<Secret>,
        identity_file: Option<KeyFile>,
        host_key: Option<String>,
    ) -> Self {
        Self {
            address,
            username,
            password,
            identity_file,
            host_key,
            connect_timeout: CONNECT,
            run_timeout: RUN,
            keep: KEEP,
            kept_answer: KEPT_ANSWER,
            found: Mutex::new(0),
            kept: Mutex::new(None),
        }
    }

    /// Runs a command and returns what it printed. A host whose key is not the pinned one gets
    /// nothing but the key exchange: no password and no command.
    ///
    /// The connection of a command that ended is kept for the next, for [`Ssh::keep`]. A kept
    /// connection that closed meanwhile, or that doesn't accept the command in time, is replaced
    /// by a new one before the command is sent. Once it is sent, a failure is the command's: it is
    /// not sent again, since it may have changed the host.
    pub async fn run(&self, command: &str) -> Result<Output, String> {
        let late = |what: &str| {
            format!(
                "{}: {what} didn't finish within {} seconds",
                self.address,
                self.run_timeout.as_secs()
            )
        };
        let (session, fingerprint, channel) = match self.on_kept().await {
            Some(begun) => begun,
            None => {
                let (mut session, fingerprint) = self.connect().await?;
                let begun = timeout(self.run_timeout, self.begin(&mut session))
                    .await
                    .unwrap_or_else(|_| Err(late("the login")));
                match begun {
                    Ok(channel) => (session, fingerprint, channel),
                    Err(error) => {
                        close(session).await;
                        return Err(error);
                    }
                }
            }
        };
        // If this is abandoned halfway, as at a plugin's deadline, the connection is dropped with
        // it and not kept.
        let result = timeout(self.run_timeout, self.run_on(channel, command))
            .await
            .unwrap_or_else(|_| Err(late("the command")));
        if result.is_ok() && !self.keep.is_zero() && !session.is_closed() {
            let before = self
                .kept
                .lock()
                .ok()
                .and_then(|mut kept| kept.replace(Kept(session, fingerprint.clone())));
            // Of two commands at once, one connection is kept.
            if let Some(Kept(other, _)) = before {
                close(other).await;
            }
        } else {
            close(session).await;
        }
        result.map(|text| Output { text, fingerprint })
    }

    /// The kept connection with a channel open for the next command, when there is one that still
    /// answers.
    async fn on_kept(&self) -> Option<(Handle<Check>, String, Channel<client::Msg>)> {
        let Kept(session, fingerprint) = self.kept.lock().ok()?.take()?;
        if !session.is_closed()
            && let Ok(Ok(channel)) = timeout(self.kept_answer, session.channel_open_session()).await
        {
            return Some((session, fingerprint, channel));
        }
        close(session).await;
        None
    }

    async fn connect(&self) -> Result<(Handle<Check>, String), String> {
        let first = self.found.lock().map(|found| *found).unwrap_or(0);
        let mut seen: Vec<String> = Vec::new();
        for turn in 0..KINDS {
            let at = (first + turn) % KINDS;
            let mut config = client::Config::default();
            // A kept connection closes by itself when no command came for that long.
            if !self.keep.is_zero() {
                config.inactivity_timeout = Some(self.keep);
            }
            if let Some(kinds) = kinds(at) {
                config.preferred = Preferred {
                    key: kinds.into(),
                    ..Preferred::default()
                };
            }
            let shown = Arc::new(Mutex::new(None));
            let check = Check {
                pinned: self.host_key.clone(),
                shown: Arc::clone(&shown),
            };
            let connected = timeout(
                self.connect_timeout,
                client::connect(Arc::new(config), self.address.as_str(), check),
            )
            .await;
            let shown = shown.lock().ok().and_then(|shown| shown.clone());
            match (connected, shown) {
                (Ok(Ok(session)), Some(fingerprint)) => {
                    if let Ok(mut found) = self.found.lock() {
                        *found = at;
                    }
                    return Ok((session, fingerprint));
                }
                // The host showed a key that isn't the pinned one; it may have another type.
                // A host that showed the pinned key and then failed goes on to the arms below, so
                // its error is told and not taken for a wrong key.
                (_, Some(fingerprint))
                    if self
                        .host_key
                        .as_deref()
                        .is_some_and(|pinned| pinned != fingerprint) =>
                {
                    if !seen.contains(&fingerprint) {
                        seen.push(fingerprint);
                    }
                }
                // The host has no key of the types asked for: try the next type.
                (Ok(Err(russh::Error::NoCommonAlgo { .. })), _) if at != 0 => {}
                (Ok(Err(error)), _) => {
                    return Err(format!(
                        "{}: the SSH connection failed: {error}",
                        self.address
                    ));
                }
                (Ok(Ok(_)), None) => {
                    return Err(format!("{} offered no host key", self.address));
                }
                (Err(_), _) => {
                    return Err(format!(
                        "{} didn't answer within {} seconds",
                        self.address,
                        self.connect_timeout.as_secs()
                    ));
                }
            }
        }
        Err(match seen.as_slice() {
            [] => format!("{} has no host key of a supported type", self.address),
            seen => format!(
                "{} doesn't have the key of host_key: its keys are {}. If this is the right host, write one of them as host_key",
                self.address,
                seen.join(" and ")
            ),
        })
    }

    /// Logs in on a new connection and opens the channel of its first command.
    async fn begin(&self, session: &mut Handle<Check>) -> Result<Channel<client::Msg>, String> {
        let failed = |what: &str, error: russh::Error| format!("{}: {what}: {error}", self.address);
        let mut accepted = false;
        let mut tried = Vec::new();
        if let Some(file) = &self.identity_file {
            let text = file
                .key()
                .map_err(|error| format!("identity_file: {error}"))?;
            let key = russh::keys::decode_secret_key(text.expose(), None).map_err(|error| {
                format!(
                    "identity_file {} can't be read: {error}",
                    file.path.display()
                )
            })?;
            let hash = session
                .best_supported_rsa_hash()
                .await
                .ok()
                .flatten()
                .flatten();
            let key = PrivateKeyWithHashAlg::new(Arc::new(key), hash);
            let result = session
                .authenticate_publickey(&self.username, key)
                .await
                .map_err(|error| failed("the login failed", error))?;
            accepted = matches!(result, AuthResult::Success);
            tried.push("the key");
        }
        if !accepted && let Some(password) = &self.password {
            let result = session
                .authenticate_password(&self.username, password.expose())
                .await
                .map_err(|error| failed("the login failed", error))?;
            accepted = matches!(result, AuthResult::Success);
            tried.push("the password");
        }
        if !accepted {
            return Err(format!(
                "{} refused {} of {}",
                self.address,
                tried.join(" and "),
                self.username
            ));
        }
        session
            .channel_open_session()
            .await
            .map_err(|error| failed("no command could be run", error))
    }

    async fn run_on(
        &self,
        mut channel: Channel<client::Msg>,
        command: &str,
    ) -> Result<String, String> {
        let failed = |what: &str, error: russh::Error| format!("{}: {what}: {error}", self.address);
        channel
            .exec(true, command)
            .await
            .map_err(|error| failed("the command couldn't be run", error))?;
        let mut output = Vec::new();
        // The channel closes the same way when the command ends and when the connection is cut, as
        // by a rebooting router. Only a command that ended reports how it ended.
        let mut ended = false;
        while let Some(message) = channel.wait().await {
            if matches!(
                message,
                ChannelMsg::ExitStatus { .. } | ChannelMsg::ExitSignal { .. }
            ) {
                ended = true;
            }
            if let ChannelMsg::Data { data } = message {
                if output.len() + data.len() > LONGEST {
                    return Err(format!(
                        "{} printed more than {} MiB, which can't be a list of hosts",
                        self.address,
                        LONGEST >> 20
                    ));
                }
                output.extend_from_slice(&data);
            }
        }
        if !ended {
            return Err(format!(
                "{}: the connection closed before the command finished",
                self.address
            ));
        }
        Ok(String::from_utf8_lossy(&output).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh_server::{self, Answer, Seen};

    fn echo() -> Answer {
        Arc::new(|command: &str| Some(format!("ran {command}")))
    }

    fn client(address: &str, password: &str, host_key: Option<&str>) -> Ssh {
        Ssh::new(
            address.into(),
            "root".into(),
            Some(Secret::new(password)),
            None,
            host_key.map(str::to_string),
        )
    }

    #[tokio::test]
    async fn host_key_may_be_any_of_the_hosts_keys_and_another_gets_no_password() {
        let server = ssh_server::start_with_keys("root", "secret", echo(), true).await;
        let seen = |count: fn(&Seen) -> usize| count(&server.seen.lock().unwrap());
        // How many connections each run took.
        let mut connections = Vec::new();
        for host_key in &server.host_keys {
            let mut ssh = client(&server.address, "secret", Some(host_key));
            // A connection for each run, to count them.
            ssh.keep = Duration::ZERO;
            // Twice: the second time, the type that showed the key is asked for first.
            for _ in 0..2 {
                let before = seen(|s| s.connections);
                let output = ssh.run("uptime").await.unwrap();
                assert_eq!(output.text, "ran uptime");
                assert_eq!(&output.fingerprint, host_key);
                connections.push(seen(|s| s.connections) - before);
            }
        }
        assert_eq!(seen(|s| s.logins), 4, "a password for each run, once");
        // The default key is found at once. The other takes extra connections the first time, and
        // is found at once once the type that showed it is remembered.
        assert_eq!(connections[..2], [1, 1], "{connections:?}");
        assert!(connections[2] > 1, "{connections:?}");
        assert_eq!(connections[3], 1, "{connections:?}");

        // Another host's key: the error names the keys shown, and no password is sent.
        let other = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let commands = server.seen.lock().unwrap().commands.len();
        let error = client(&server.address, "secret", Some(other))
            .run("uptime")
            .await
            .unwrap_err();
        assert!(
            error.contains("doesn't have the key of host_key"),
            "{error}"
        );
        for host_key in &server.host_keys {
            assert!(error.contains(host_key.as_str()), "{error}");
        }
        assert_eq!(seen(|s| s.logins), 4, "a password sent to another host");
        assert_eq!(server.seen.lock().unwrap().commands.len(), commands);

        // A wrong password is tried once, not again for each key type.
        let error = client(&server.address, "wrong", Some(&server.host_keys[0]))
            .run("uptime")
            .await
            .unwrap_err();
        assert!(error.contains("refused the password of root"), "{error}");
        assert_eq!(seen(|s| s.logins), 5);

        // Unpinned: the key it shows, for pinning.
        let output = client(&server.address, "secret", None)
            .run("uptime")
            .await
            .unwrap();
        assert!(server.host_keys.contains(&output.fingerprint));
    }

    #[tokio::test]
    async fn commands_close_together_share_a_login_and_ones_far_apart_do_not() {
        let server = ssh_server::start("root", "secret", echo()).await;
        let seen = |count: fn(&Seen) -> usize| count(&server.seen.lock().unwrap());
        let ssh = client(&server.address, "secret", Some(&server.host_keys[0]));
        for command in ["one", "two", "three"] {
            let output = ssh.run(command).await.unwrap();
            assert_eq!(output.text, format!("ran {command}"));
            assert_eq!(output.fingerprint, server.host_keys[0]);
        }
        assert_eq!((seen(|s| s.connections), seen(|s| s.logins)), (1, 1));

        // Past its time the connection closed by itself, and the next command logs in.
        let mut brief = client(&server.address, "secret", Some(&server.host_keys[0]));
        brief.keep = Duration::from_millis(300);
        brief.run("four").await.unwrap();
        tokio::time::sleep(Duration::from_millis(900)).await;
        brief.run("five").await.unwrap();
        assert_eq!((seen(|s| s.connections), seen(|s| s.logins)), (3, 3));
        assert_eq!(seen(|s| s.commands.len()), 5);
    }

    #[tokio::test]
    async fn a_kept_connection_that_closed_or_went_silent_is_replaced_before_the_command() {
        for then in [ssh_server::CLOSE, ssh_server::SILENT] {
            let answer: Answer = Arc::new(move |command: &str| {
                let then = if command == "first" { then } else { "" };
                Some(format!("ran {command}{then}"))
            });
            let server = ssh_server::start("root", "secret", answer).await;
            let mut ssh = client(&server.address, "secret", None);
            ssh.kept_answer = Duration::from_millis(300);
            assert_eq!(ssh.run("first").await.unwrap().text, "ran first");
            // Time for the host's close to arrive.
            tokio::time::sleep(Duration::from_millis(200)).await;
            let started = std::time::Instant::now();
            assert_eq!(
                ssh.run("second").await.unwrap().text,
                "ran second",
                "{then}"
            );
            assert!(started.elapsed() < Duration::from_secs(5), "{then}");
            // The new connection is kept in turn.
            assert_eq!(ssh.run("third").await.unwrap().text, "ran third", "{then}");
            let seen = server.seen.lock().unwrap();
            assert_eq!((seen.connections, seen.logins), (2, 2), "{then}");
            assert_eq!(seen.commands, ["first", "second", "third"], "{then}");
        }
    }

    #[tokio::test]
    async fn a_command_cut_on_a_kept_connection_is_not_sent_again() {
        let answer: Answer = Arc::new(|command: &str| {
            let cut = if command == "uci commit" {
                ssh_server::CUT
            } else {
                ""
            };
            Some(format!("ran {command}{cut}"))
        });
        let server = ssh_server::start("root", "secret", answer).await;
        let ssh = client(&server.address, "secret", None);
        ssh.run("uci show").await.unwrap();
        let error = ssh.run("uci commit").await.unwrap_err();
        assert!(
            error.contains("closed before the command finished"),
            "{error}"
        );
        // What failed isn't kept: the next command logs in.
        ssh.run("uci show").await.unwrap();
        let seen = server.seen.lock().unwrap();
        assert_eq!(seen.commands, ["uci show", "uci commit", "uci show"]);
        assert_eq!((seen.connections, seen.logins), (2, 2));
    }

    #[tokio::test]
    async fn a_command_whose_connection_is_cut_is_not_taken_as_done() {
        let cut: Answer = Arc::new(|_: &str| Some(format!("half a list{}", ssh_server::CUT)));
        let server = ssh_server::start("root", "secret", cut).await;
        let ssh = client(&server.address, "secret", None);
        assert_eq!(
            ssh.run("uci -X show dhcp").await.unwrap_err(),
            format!(
                "{}: the connection closed before the command finished",
                server.address
            )
        );
    }

    #[tokio::test]
    async fn a_host_that_stops_answering_fails_within_the_timeout() {
        let silent = ssh_server::silent().await;
        let mut ssh = client(&silent, "secret", None);
        ssh.connect_timeout = Duration::from_millis(300);
        let started = std::time::Instant::now();
        let error = ssh.run("uptime").await.unwrap_err();
        assert!(error.contains("didn't answer within"), "{error}");
        assert!(started.elapsed() < Duration::from_secs(5));

        let server = ssh_server::start("root", "secret", Arc::new(|_: &str| None)).await;
        let mut ssh = client(&server.address, "secret", Some(&server.host_keys[0]));
        ssh.run_timeout = Duration::from_millis(300);
        let started = std::time::Instant::now();
        let error = ssh.run("sleep forever").await.unwrap_err();
        assert!(
            error.contains("the command didn't finish within"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(server.seen.lock().unwrap().commands, ["sleep forever"]);
    }
}
