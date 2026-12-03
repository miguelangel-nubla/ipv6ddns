//! An SSH server in the process, for the tests of what runs commands over SSH: it logs in a
//! user with a password, and answers each command as the test says.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{HashAlg, PrivateKey};
use russh::server::{self, Auth, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::net::TcpListener;

/// A key of Ed25519, the kind a client asks for first.
const ED25519: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCdOlq/EQoJXe3iBmTWZWw1MfsxoVwj2GhCQaanD1duiAAAAIgX1nkzF9Z5
MwAAAAtzc2gtZWQyNTUxOQAAACCdOlq/EQoJXe3iBmTWZWw1MfsxoVwj2GhCQaanD1duiA
AAAEBQwBWwhDKO1wX4uMx3Z43qNgTSVVnOXoGqKgPW0Xl1Z506Wr8RCgld7eIGZNZlbDUx
+zGhXCPYaEJBpqcPV26IAAAAAAECAwQF
-----END OPENSSH PRIVATE KEY-----
";

/// A key of ECDSA on P-256, which a host that has one of Ed25519 too doesn't show by default.
const ECDSA: &str = "-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQRHBbGzISOLAlaZAqEsNiAvxDoLn6OE
YsP1mxmiGk7yRBiKuHaXYfyomiY+2kfsWbDChvAOsZSPfGkJjK6yhcyWAAAAmFsHbNRbB2
zUAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEcFsbMhI4sCVpkC
oSw2IC/EOgufo4Riw/WbGaIaTvJEGIq4dpdh/KiaJj7aR+xZsMKG8A6xlI98aQmMrrKFzJ
YAAAAgdYhcHUwmOhYVsOZJet1GksYQ9GCYO1xLyRKut5rBg4MAAAAA
-----END OPENSSH PRIVATE KEY-----
";

/// What a command prints, or `None` for one that never ends. A text that ends with [`CUT`]
/// is printed without it, and the connection is then cut before the command ends.
pub type Answer = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// The end of an answer whose connection is cut, as a router that reboots cuts it.
pub const CUT: &str = "<cut>";

/// What the server saw.
#[derive(Debug, Default)]
pub struct Seen {
    /// The connections it accepted.
    pub connections: usize,
    /// The passwords it was given, right or wrong.
    pub logins: usize,
    /// The commands it was asked to run.
    pub commands: Vec<String>,
}

/// A server that runs until the test's runtime ends.
pub struct Server {
    /// Its address, as `127.0.0.1:port`.
    pub address: String,
    /// The fingerprints of its keys, as `SHA256:...`: the one shown by default first.
    pub host_keys: Vec<String>,
    pub seen: Arc<Mutex<Seen>>,
}

/// The fingerprint of a key, as a client sees it.
fn fingerprint(key: &PrivateKey) -> String {
    key.public_key().fingerprint(HashAlg::Sha256).to_string()
}

/// A host with a key of Ed25519, that logs `username` in with `password`.
pub async fn start(username: &str, password: &str, answer: Answer) -> Server {
    start_with_keys(username, password, answer, false).await
}

/// A host with a key of Ed25519 and, with `ecdsa`, one of ECDSA too.
pub async fn start_with_keys(
    username: &str,
    password: &str,
    answer: Answer,
    ecdsa: bool,
) -> Server {
    let mut keys = vec![PrivateKey::from_openssh(ED25519).expect("a key of Ed25519")];
    if ecdsa {
        keys.push(PrivateKey::from_openssh(ECDSA).expect("a key of ECDSA"));
    }
    let host_keys = keys.iter().map(fingerprint).collect();
    let config = Arc::new(server::Config {
        keys,
        auth_rejection_time: Duration::ZERO,
        auth_rejection_time_initial: Some(Duration::ZERO),
        ..server::Config::default()
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("its address").to_string();
    let seen = Arc::new(Mutex::new(Seen::default()));
    let (username, password) = (username.to_string(), password.to_string());
    let shared = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            shared.lock().expect("seen").connections += 1;
            let handler = Handler {
                username: username.clone(),
                password: password.clone(),
                answer: Arc::clone(&answer),
                seen: Arc::clone(&shared),
            };
            let config = Arc::clone(&config);
            tokio::spawn(async move {
                if let Ok(running) = server::run_stream(config, stream, handler).await {
                    let _ = running.await;
                }
            });
        }
    });
    Server {
        address,
        host_keys,
        seen,
    }
}

/// A host that accepts connections and never says a thing on them.
pub async fn silent() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("a port");
    let address = listener.local_addr().expect("its address").to_string();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = listener.accept().await {
            held.push(stream);
        }
    });
    address
}

struct Handler {
    username: String,
    password: String,
    answer: Answer,
    seen: Arc<Mutex<Seen>>,
}

impl server::Handler for Handler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.seen.lock().expect("seen").logins += 1;
        // A plain comparison: this server is built for tests alone, and no product reaches it.
        if user == self.username && password == self.password {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.seen
            .lock()
            .expect("seen")
            .commands
            .push(command.clone());
        session.channel_success(channel)?;
        // A command that never ends is left so.
        if let Some(text) = (self.answer)(&command) {
            if let Some(printed) = text.strip_suffix(CUT) {
                session.data(channel, printed.as_bytes().to_vec())?;
                return Err(russh::Error::Disconnect);
            }
            session.data(channel, text.into_bytes())?;
            session.exit_status_request(channel, 0)?;
            session.eof(channel)?;
            session.close(channel)?;
        }
        Ok(())
    }
}
