//! MikroTik's RouterOS API: sentences of words over TCP, with or without TLS.
//!
//! A sentence is a list of words, each preceded by its length, ending with an empty word. A command
//! is one sentence, such as `/ip/arp/print`. The answer is one `!re` sentence per row, with a word
//! `=key=value` per field, then `!done`, or `!trap` with the reason it failed.

use std::collections::BTreeMap;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use values::Secret;

use crate::tls::{self, Fingerprint};

/// How long connecting, TLS included, may take.
const CONNECT: Duration = Duration::from_secs(10);
/// The longest word read; a row's field is far shorter.
const LONGEST_WORD: usize = 1 << 16;
/// The most rows read for one command.
const MOST_ROWS: usize = 100_000;
/// The most bytes read for one answer, all its sentences and words together. A router's table is
/// far smaller, and a peer that sends forever is stopped long before memory runs out.
const LONGEST_ANSWER: usize = 16 << 20;

/// A row of an answer: its fields.
pub type Row = BTreeMap<String, String>;

/// Where a router's API is, and the user to log in as.
#[derive(Debug)]
pub struct RouterOs {
    /// The host and port, such as `192.168.88.1:8728`.
    pub address: String,
    /// The host alone, which must be named in a certificate the system trusts.
    pub host: String,
    pub username: String,
    pub password: Secret,
    /// Whether to use TLS, and how to check the router's certificate. `None` means no TLS.
    pub tls: Option<Option<Fingerprint>>,
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A logged-in connection.
pub struct Connection {
    stream: Box<dyn Stream>,
    address: String,
    /// Whether a command was sent whose answer wasn't read to its end.
    midway: bool,
}

/// Encodes the length of a word, as it is written before the word.
fn length(length: usize) -> Vec<u8> {
    let n = length as u32;
    match n {
        0..=0x7f => vec![n as u8],
        0x80..=0x3fff => (n | 0x8000).to_be_bytes()[2..].to_vec(),
        0x4000..=0x1f_ffff => (n | 0xc0_0000).to_be_bytes()[1..].to_vec(),
        0x20_0000..=0x0fff_ffff => (n | 0xe000_0000).to_be_bytes().to_vec(),
        _ => {
            let mut bytes = vec![0xf0];
            bytes.extend_from_slice(&n.to_be_bytes());
            bytes
        }
    }
}

/// Encodes a sentence for sending.
pub fn sentence(words: &[&str]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for word in words {
        bytes.extend(length(word.len()));
        bytes.extend_from_slice(word.as_bytes());
    }
    bytes.push(0);
    bytes
}

async fn read_length<S: AsyncRead + Unpin + ?Sized>(stream: &mut S) -> std::io::Result<usize> {
    let first = stream.read_u8().await?;
    let more = match first {
        0..=0x7f => return Ok(usize::from(first)),
        0x80..=0xbf => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    };
    let mut value = if more == 4 {
        0
    } else {
        u32::from(first) & (0xff >> (more + 1))
    };
    for _ in 0..more {
        value = value << 8 | u32::from(stream.read_u8().await?);
    }
    // At most four bytes fill the u32, so it can't overflow. The length read is bounded by the
    // answer's own limit, `LONGEST_ANSWER`, before anything is kept.
    Ok(value as usize)
}

/// Reads a sentence's words.
pub async fn read_sentence<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
) -> std::io::Result<Vec<String>> {
    let mut left = LONGEST_ANSWER;
    read_words(stream, &mut left).await
}

/// Reads a sentence of at most `left` bytes, and subtracts what it read from `left`. Each length
/// counts as a byte, so an answer of empty sentences still ends.
async fn read_words<S: AsyncRead + Unpin + ?Sized>(
    stream: &mut S,
    left: &mut usize,
) -> std::io::Result<Vec<String>> {
    let mut words = Vec::new();
    loop {
        let length = read_length(stream).await?;
        if length > LONGEST_WORD {
            return Err(std::io::Error::other("a word longer than the API allows"));
        }
        *left = left
            .checked_sub(length + 1)
            .ok_or_else(|| std::io::Error::other(format!("more than {LONGEST_ANSWER} bytes")))?;
        if length == 0 {
            return Ok(words);
        }
        let mut word = vec![0u8; length];
        stream.read_exact(&mut word).await?;
        words.push(String::from_utf8_lossy(&word).into_owned());
    }
}

/// The fields of a row, from its `=key=value` words.
fn fields(words: &[String]) -> Row {
    words
        .iter()
        .filter_map(|word| word.strip_prefix('=')?.split_once('='))
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

impl RouterOs {
    /// Connects and logs in.
    pub async fn connect(&self) -> Result<Connection, String> {
        let address = &self.address;
        let connecting = async {
            let tcp = TcpStream::connect(address.as_str())
                .await
                .map_err(|error| format!("{address} can't be reached: {error}"))?;
            let stream: Box<dyn Stream> = match self.tls {
                None => Box::new(tcp),
                Some(pinned) => {
                    let name = ServerName::try_from(self.host.clone())
                        .map_err(|_| format!("{} is not a valid host name", self.host))?;
                    let connector = TlsConnector::from(tls::verifying(pinned)?);
                    let stream = connector.connect(name, tcp).await.map_err(|error| {
                        format!("{address}: the TLS connection failed: {error}")
                    })?;
                    Box::new(stream)
                }
            };
            Ok::<_, String>(stream)
        };
        let stream = timeout(CONNECT, connecting).await.map_err(|_| {
            format!(
                "{address} didn't answer within {} seconds",
                CONNECT.as_secs()
            )
        })??;
        let mut connection = Connection {
            stream,
            address: address.clone(),
            midway: false,
        };
        let name = format!("=name={}", self.username);
        let password = format!("=password={}", self.password.expose());
        let answer = connection
            .ask(&["/login", &name, &password])
            .await
            .map_err(
                |error| match error.strip_prefix(&format!("{address}: /login: ")) {
                    Some(why) => {
                        format!("{address} refused the login for {}: {why}", self.username)
                    }
                    None => error,
                },
            )?;
        // RouterOS older than 6.43 answers with a challenge instead of logging in.
        if answer.iter().any(|row| row.contains_key("ret")) {
            return Err(format!(
                "{address} runs RouterOS older than 6.43, whose login isn't supported: update the router"
            ));
        }
        Ok(connection)
    }
}

impl Connection {
    /// Whether the next command can be asked on it: every answer so far was read to its end. It is
    /// false after a command that the connection failed, that the router ended with `!fatal`, whose
    /// answer was too long, or that was abandoned halfway. A command the router refused with
    /// `!trap` leaves it usable.
    pub fn usable(&self) -> bool {
        !self.midway
    }

    /// Runs a command and returns the rows of its answer.
    pub async fn ask(&mut self, words: &[&str]) -> Result<Vec<Row>, String> {
        let command = words.first().copied().unwrap_or_default().to_string();
        let address = self.address.clone();
        let failed = |what: String| format!("{address}: {command}: {what}");
        // Until the answer's end is read: every other way out leaves the answer unread.
        self.midway = true;
        self.stream
            .write_all(&sentence(words))
            .await
            .map_err(|error| failed(format!("it couldn't be sent: {error}")))?;
        let mut rows = Vec::new();
        let mut trap: Option<String> = None;
        let mut left = LONGEST_ANSWER;
        loop {
            let words = read_words(&mut *self.stream, &mut left)
                .await
                .map_err(|error| failed(format!("the answer was cut short: {error}")))?;
            let Some((kind, rest)) = words.split_first() else {
                continue;
            };
            match kind.as_str() {
                "!re" => {
                    if rows.len() >= MOST_ROWS {
                        return Err(failed(format!("more than {MOST_ROWS} rows")));
                    }
                    rows.push(fields(rest));
                }
                "!done" => {
                    self.midway = false;
                    return match trap {
                        Some(why) => Err(failed(why)),
                        None => {
                            // What a command returns along with its end, such as a login's
                            // challenge.
                            let last = fields(rest);
                            if !last.is_empty() {
                                rows.push(last);
                            }
                            Ok(rows)
                        }
                    };
                }
                // The command failed, but its end still comes.
                "!trap" => {
                    let why = fields(rest).remove("message");
                    trap = Some(why.unwrap_or_else(|| "the router refused it".to_string()));
                }
                "!fatal" => {
                    return Err(failed(
                        rest.first()
                            .cloned()
                            .unwrap_or_else(|| "the router closed the connection".to_string()),
                    ));
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn a_length_is_written_in_as_few_bytes_as_it_needs() {
        assert_eq!(length(0x7f), [0x7f]);
        assert_eq!(length(0x80), [0x80, 0x80]);
        assert_eq!(length(0x3fff), [0xbf, 0xff]);
        assert_eq!(length(0x4000), [0xc0, 0x40, 0x00]);
        assert_eq!(length(0x20_0000), [0xe0, 0x20, 0x00, 0x00]);
        assert_eq!(length(0x1000_0000), [0xf0, 0x10, 0x00, 0x00, 0x00]);
    }

    #[tokio::test]
    async fn a_sentence_reads_as_it_was_written() {
        let long = "x".repeat(300);
        let bytes = sentence(&["/login", "=name=admin", &long]);
        let words = read_sentence(&mut bytes.as_slice()).await.unwrap();
        assert_eq!(words, ["/login", "=name=admin", &long]);
        assert!(
            read_sentence(&mut &bytes[..bytes.len() - 2]).await.is_err(),
            "cut short"
        );
    }

    /// A router that accepts one login and answers each command as `answers` says.
    async fn router(password: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        // Not awaited: the fake router lives as long as the test's runtime. No product code spawns
        // a task of its own.
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            loop {
                let Ok(words) = read_sentence(&mut stream).await else {
                    return;
                };
                let answer = match words[0].as_str() {
                    "/login" if words[2] == format!("=password={password}") => sentence(&["!done"]),
                    "/login" => {
                        let mut bytes =
                            sentence(&["!trap", "=message=invalid user name or password (6)"]);
                        bytes.extend(sentence(&["!done"]));
                        bytes
                    }
                    "/ip/arp/print" => {
                        let mut bytes = sentence(&[
                            "!re",
                            "=address=192.168.88.9",
                            "=mac-address=02:00:00:00:00:09",
                            "=status=reachable",
                        ]);
                        bytes.extend(sentence(&[
                            "!re",
                            "=address=192.168.88.10",
                            "=status=failed",
                        ]));
                        bytes.extend(sentence(&["!done"]));
                        bytes
                    }
                    _ => {
                        let mut bytes = sentence(&["!trap", "=message=no such command"]);
                        bytes.extend(sentence(&["!done"]));
                        bytes
                    }
                };
                stream.write_all(&answer).await.unwrap();
            }
        });
        address
    }

    fn client(address: &str, password: &str) -> RouterOs {
        RouterOs {
            address: address.to_string(),
            host: "127.0.0.1".into(),
            username: "admin".into(),
            password: Secret::new(password),
            tls: None,
        }
    }

    #[tokio::test]
    async fn it_logs_in_and_reads_the_rows_of_a_command() {
        let address = router("secret").await;
        let mut connection = client(&address, "secret").connect().await.unwrap();
        let rows = connection.ask(&["/ip/arp/print"]).await.unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["mac-address"], "02:00:00:00:00:09");
        assert_eq!(rows[1].get("mac-address"), None);
        let error = connection.ask(&["/ip/nothing"]).await.unwrap_err();
        assert_eq!(error, format!("{address}: /ip/nothing: no such command"));
        // The connection still works after a command that failed.
        assert!(connection.usable());
        assert_eq!(connection.ask(&["/ip/arp/print"]).await.unwrap().len(), 2);
    }

    /// A router that speaks TLS with a self-signed certificate and accepts any login. Returns its
    /// address and its certificate.
    async fn tls_router() -> (String, Vec<u8>) {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let made = rcgen::generate_simple_self_signed(vec!["router".to_string()]).unwrap();
        let certificate = made.cert.der().to_vec();
        let key = PrivateKeyDer::try_from(made.signing_key.serialize_der()).unwrap();
        let provider = std::sync::Arc::new(crate::tls::provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![CertificateDer::from(certificate.clone())], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    while read_sentence(&mut stream).await.is_ok() {
                        if stream.write_all(&sentence(&["!done"])).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (address, certificate)
    }

    #[tokio::test]
    async fn over_tls_it_speaks_with_the_router_of_the_pinned_certificate_alone() {
        let (address, certificate) = tls_router().await;
        let pinned = |fingerprint| RouterOs {
            tls: Some(Some(fingerprint)),
            ..client(&address, "secret")
        };
        let theirs = tls::of(&certificate);
        assert!(pinned(theirs).connect().await.is_ok());

        let error = pinned([7; 32]).connect().await.err().unwrap();
        let shown: String = theirs.iter().map(|b| format!("{b:02x}")).collect();
        assert!(
            error.contains("its certificate doesn't match tls_fingerprint")
                && error.contains(&shown),
            "{error}"
        );

        // Without a fingerprint, a self-signed certificate is not trusted.
        let unpinned = RouterOs {
            tls: Some(None),
            ..client(&address, "secret")
        };
        let error = unpinned.connect().await.err().unwrap();
        assert!(error.contains("the TLS connection failed"), "{error}");
    }

    #[tokio::test]
    async fn an_answer_longer_than_any_router_sends_is_refused_before_it_is_all_kept() {
        let (near, mut far) = tokio::io::duplex(1 << 16);
        let mut connection = Connection {
            stream: Box::new(near),
            address: "router".to_string(),
            midway: false,
        };
        tokio::spawn(async move {
            let _ = read_sentence(&mut far).await;
            // One row of 64 KiB words, 20 MiB in all, and then its end.
            let word = format!("={}={}", "k", "v".repeat(LONGEST_WORD - 3));
            let _ = far.write_all(&length(3)).await;
            let _ = far.write_all(b"!re").await;
            for _ in 0..320 {
                let _ = far.write_all(&length(word.len())).await;
                let _ = far.write_all(word.as_bytes()).await;
            }
            let _ = far.write_all(&[0]).await;
            let _ = far.write_all(&sentence(&["!done"])).await;
        });
        let error = connection.ask(&["/ip/arp/print"]).await.unwrap_err();
        assert_eq!(
            error,
            "router: /ip/arp/print: the answer was cut short: more than 16777216 bytes"
        );
        assert!(!connection.usable(), "the rest of the answer is unread");
    }

    #[tokio::test]
    async fn a_login_that_is_refused_says_so_without_the_password() {
        let address = router("secret").await;
        let error = client(&address, "wrong-one").connect().await.err().unwrap();
        assert_eq!(
            error,
            format!("{address} refused the login for admin: invalid user name or password (6)")
        );
        // Port 1 is closed on any machine that runs the tests, so the connection is refused at
        // once.
        let nobody = client("127.0.0.1:1", "x").connect().await.err().unwrap();
        assert!(
            nobody.starts_with("127.0.0.1:1 can't be reached: "),
            "{nobody}"
        );
    }
}
