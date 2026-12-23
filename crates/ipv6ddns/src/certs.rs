//! The certificates the encrypted entries show: read from their files at start, and reread when a
//! renewal writes new ones.

use std::net::IpAddr;
use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::{Duration, SystemTime};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// How often the files are checked for a renewal.
const AGAIN: Duration = Duration::from_secs(5);

/// A certificate as shown: with its key, the names it covers, and when it expires.
pub struct Shown {
    pub key: Arc<CertifiedKey>,
    /// The names it covers, in lower case: DNS names, and addresses as written.
    pub names: Vec<String>,
    /// When it starts and ends, in wall-clock seconds.
    pub not_before: i64,
    pub not_after: i64,
}

/// A certificate from `certificates`.
pub struct Cert {
    pub name: String,
    files: config::Certificate,
    /// None for a certificate ipv6ddns obtains itself and hasn't obtained yet; its encrypted
    /// entries refuse connections meanwhile.
    shown: RwLock<Option<Arc<Shown>>>,
    /// The names it will cover, for one not obtained yet, as written.
    declared: Vec<String>,
    /// The progress of obtaining it, for one ipv6ddns obtains itself.
    pub getting: Mutex<Getting>,
    /// When its files were last modified, as of the last read.
    stamps: Mutex<[Option<SystemTime>; 2]>,
    /// Why files written since then don't load; the previous certificate is shown meanwhile.
    pub error: Mutex<Option<String>>,
}

/// The progress of obtaining a certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Getting {
    /// Why the last attempt failed; none when it didn't.
    pub error: Option<String>,
    /// The wall-clock second of the next attempt.
    pub next_attempt: Option<u64>,
}

/// Whether a certificate's name covers a requested name: the same name, or a one-label wildcard.
pub fn is_for(of_certificate: &str, asked: &str) -> bool {
    let asked = asked.trim_end_matches('.').to_ascii_lowercase();
    match of_certificate.strip_prefix("*.") {
        Some(above) => asked
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == above),
        None => !asked.is_empty() && of_certificate == asked,
    }
}

fn read(files: &config::Certificate) -> Result<Shown, String> {
    // Reread at each renewal, after root is given up: a file only root can read would be reported
    // as an invalid certificate.
    for file in [&files.certificate, &files.key] {
        if let Err(error) = std::fs::File::open(file)
            && error.kind() == std::io::ErrorKind::PermissionDenied
        {
            return Err(format!(
                "can't read {}: {error}. ipv6ddns rereads a certificate when it is renewed, as the user it runs as: make the file readable by that user or its group",
                file.display()
            ));
        }
    }
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&files.certificate)
        .and_then(Iterator::collect)
        .map_err(|error| {
            format!(
                "{} isn't PEM certificates: {error}",
                files.certificate.display()
            )
        })?;
    let Some(first) = chain.first() else {
        return Err(format!(
            "{} has no certificate: give the certificate with its chain, in PEM, such as Let's Encrypt's fullchain.pem",
            files.certificate.display()
        ));
    };
    let key = PrivateKeyDer::from_pem_file(&files.key)
        .map_err(|error| format!("{} isn't a PEM private key: {error}", files.key.display()))?;
    let (_, parsed) = x509_parser::parse_x509_certificate(first).map_err(|error| {
        format!(
            "{} holds something that isn't a certificate: {error}",
            files.certificate.display()
        )
    })?;
    let mut names = Vec::new();
    if let Ok(Some(alternative)) = parsed.subject_alternative_name() {
        for name in &alternative.value.general_names {
            match name {
                x509_parser::extensions::GeneralName::DNSName(name) => {
                    names.push(name.to_ascii_lowercase())
                }
                x509_parser::extensions::GeneralName::IPAddress(bytes) => {
                    let ip = <[u8; 4]>::try_from(*bytes)
                        .map(IpAddr::from)
                        .ok()
                        .or_else(|| <[u8; 16]>::try_from(*bytes).map(IpAddr::from).ok());
                    names.extend(ip.map(|ip| ip.to_string()));
                }
                _ => {}
            }
        }
    }
    in_order(&mut names);
    let (not_before, not_after) = (
        parsed.validity().not_before.timestamp(),
        parsed.validity().not_after.timestamp(),
    );
    let provider = routers::tls::provider();
    // Checked as a pair: a key from another certificate is reported now, not at a handshake.
    let key = CertifiedKey::from_der(chain, key, &provider).map_err(|error| {
        format!(
            "{} and {} don't match: {error}",
            files.certificate.display(),
            files.key.display()
        )
    })?;
    Ok(Shown {
        key: Arc::new(key),
        names,
        not_before,
        not_after,
    })
}

fn stamps(files: &config::Certificate) -> [Option<SystemTime>; 2] {
    let of = |file: &Path| {
        std::fs::metadata(file)
            .and_then(|metadata| metadata.modified())
            .ok()
    };
    [of(&files.certificate), of(&files.key)]
}

impl Cert {
    /// Reads a certificate. Files that don't load as a pair stop the start, unless ipv6ddns obtains
    /// the certificate itself, which it then does.
    pub fn new(name: &str, files: &config::Certificate) -> Result<Arc<Self>, String> {
        let stamps = stamps(files);
        let shown = match (read(files), &files.acme) {
            (Ok(shown), _) => Some(Arc::new(shown)),
            (Err(_), Some(_)) => None,
            (Err(error), None) => return Err(error),
        };
        Ok(Arc::new(Self {
            name: name.to_string(),
            files: files.clone(),
            shown: RwLock::new(shown),
            declared: files
                .acme
                .as_ref()
                .map(|acme| acme.names.clone())
                .unwrap_or_default(),
            stamps: Mutex::new(stamps),
            error: Mutex::new(None),
            getting: Mutex::default(),
        }))
    }

    /// The certificate currently shown; none for one not obtained yet.
    pub fn shown(&self) -> Option<Arc<Shown>> {
        self.shown
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The names it covers, in `in_order` order; for one not obtained yet, the names it will
    /// cover.
    pub fn names(&self) -> Vec<String> {
        match self.shown() {
            Some(shown) => shown.names.clone(),
            None => {
                let mut names: Vec<String> = self
                    .declared
                    .iter()
                    // A name of another domain is written in full, with a dot at its end.
                    .map(|name| name.trim_end_matches('.').to_ascii_lowercase())
                    .collect();
                in_order(&mut names);
                names
            }
        }
    }

    /// Whether ipv6ddns obtains it itself.
    pub fn is_got(&self) -> bool {
        self.files.acme.is_some()
    }

    /// Rereads the files when they changed. Files that don't load leave the shown certificate in
    /// place, and the log says why, once.
    pub fn renew(&self) {
        // Held from checking the times to storing what was read: a check during another's read
        // waits for it, and then finds the new certificate shown, which acme::run relies on for the
        // files it just wrote.
        let mut error = self.error.lock().unwrap_or_else(PoisonError::into_inner);
        let now = stamps(&self.files);
        // While its files don't load, they are read at every check, so a change of owner or mode,
        // which leaves the times unchanged, is seen too.
        {
            let mut before = self.stamps.lock().unwrap_or_else(PoisonError::into_inner);
            if *before == now && error.is_none() {
                return;
            }
            *before = now;
        }
        match read(&self.files) {
            Ok(shown) => {
                info!(certificate = %self.name, "certificate {}: its files changed, showing the new one from now on: for {}", self.name, shown.names.join(", "));
                *self.shown.write().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(shown));
                *error = None;
            }
            // One not obtained yet has no loadable files: nothing is wrong.
            Err(_) if self.shown().is_none() => {}
            Err(why) => {
                if error.as_ref() != Some(&why) {
                    warn!(certificate = %self.name, "certificate {}: its files changed, but can't be read: {why}. Still showing the previous one", self.name);
                }
                *error = Some(why);
            }
        }
    }
}

/// Checks the certificates' files every few seconds, until `stop`.
pub async fn watch(certificates: Vec<Arc<Cert>>, stop: CancellationToken) {
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(AGAIN) => {}
        }
        for certificate in &certificates {
            certificate.renew();
        }
    }
}

#[cfg(test)]
pub(crate) mod testing {
    use std::path::PathBuf;

    /// Writes a self-signed certificate for those names, and returns its files.
    pub fn write(folder: &std::path::Path, file: &str, names: &[&str]) -> config::Certificate {
        let made = rcgen::generate_simple_self_signed(
            names.iter().map(ToString::to_string).collect::<Vec<_>>(),
        )
        .unwrap();
        std::fs::create_dir_all(folder).unwrap();
        let files = config::Certificate {
            certificate: folder.join(format!("{file}.pem")),
            key: folder.join(format!("{file}.key")),
            acme: None,
        };
        std::fs::write(&files.certificate, made.cert.pem()).unwrap();
        std::fs::write(&files.key, made.signing_key.serialize_pem()).unwrap();
        files
    }

    pub fn folder(of: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-certs-{of}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }
}

/// A certificate's names in display order: its DNS names in zone order, [`values::name_order`],
/// then its addresses.
fn in_order(names: &mut [String]) {
    names.sort_by(
        |a, b| match (a.parse::<IpAddr>().ok(), b.parse::<IpAddr>().ok()) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => std::cmp::Ordering::Greater,
            (None, Some(_)) => std::cmp::Ordering::Less,
            (None, None) => values::name_order(a, b),
        },
    );
}

#[cfg(test)]
mod tests {
    use super::testing::{folder, write};
    use super::*;

    #[test]
    fn a_name_of_a_certificate_is_for_itself_or_one_label_under_a_wildcard() {
        assert!(is_for("dns.lan.example.com", "DNS.lan.example.com."));
        assert!(is_for("*.lan.example.com", "kids.lan.example.com"));
        assert!(!is_for("*.lan.example.com", "a.kids.lan.example.com"));
        assert!(!is_for("*.lan.example.com", "lan.example.com"));
        assert!(!is_for("dns.lan.example.com", "lan.example.com"));
    }

    #[test]
    fn a_certificate_is_read_with_its_names_and_again_when_its_files_change() {
        let folder = folder("renew");
        let files = write(
            &folder,
            "home",
            &[
                "192.168.1.2",
                "*.dns.lan.example.com",
                "dns.lan.example.com",
            ],
        );
        let certificate = Cert::new("home", &files).unwrap();
        let shown = certificate.shown().unwrap();
        // A name before those under it, and the addresses after the names.
        assert_eq!(
            shown.names,
            [
                "dns.lan.example.com",
                "*.dns.lan.example.com",
                "192.168.1.2"
            ]
        );
        assert!(shown.not_after > 1_800_000_000);

        // Files that don't load keep the shown certificate.
        let later = SystemTime::now() + Duration::from_secs(10);
        std::fs::write(&files.certificate, "not a certificate").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&files.certificate)
            .unwrap()
            .set_modified(later)
            .unwrap();
        certificate.renew();
        assert!(
            certificate
                .error
                .lock()
                .unwrap()
                .as_ref()
                .unwrap()
                .contains("has no certificate")
        );
        assert_eq!(certificate.shown().unwrap().names.len(), 3);

        // A renewal, for another name.
        let renewed = write(&folder, "home", &["other.example.com"]);
        std::fs::File::options()
            .write(true)
            .open(&renewed.certificate)
            .unwrap()
            .set_modified(later + Duration::from_secs(10))
            .unwrap();
        certificate.renew();
        assert_eq!(certificate.shown().unwrap().names, ["other.example.com"]);
        assert!(certificate.error.lock().unwrap().is_none());

        // Files that aren't a pair stop the start.
        let other = write(&folder, "other", &["x.example.com"]);
        let mixed = config::Certificate {
            certificate: files.certificate.clone(),
            key: other.key,
            acme: None,
        };
        assert!(
            Cert::new("mixed", &mixed)
                .err()
                .unwrap()
                .contains("don't match")
        );
        let missing = config::Certificate {
            certificate: folder.join("none.pem"),
            key: files.key.clone(),
            acme: None,
        };
        assert!(
            Cert::new("missing", &missing)
                .err()
                .unwrap()
                .contains("isn't PEM certificates")
        );
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_name_of_a_certificate_matches_no_empty_label_nor_an_empty_name() {
        assert!(!is_for("*.lan.example.com", ".lan.example.com"));
        assert!(!is_for("", ""));
        assert!(is_for("*.lan.example.com", "KIDS.Lan.Example.com."));
    }

    /// What is logged while `run` runs.
    fn logged(run: impl FnOnce()) -> String {
        #[derive(Clone, Default)]
        struct Buffer(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buffer = Buffer::default();
        let writer = buffer.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .finish();
        tracing::subscriber::with_default(subscriber, run);
        let bytes = buffer.0.lock().unwrap().clone();
        String::from_utf8(bytes).unwrap()
    }

    /// Sets a file's modification time to that many seconds from now.
    fn touch(file: &Path, seconds: u64) {
        std::fs::File::options()
            .write(true)
            .open(file)
            .unwrap()
            .set_modified(SystemTime::now() + Duration::from_secs(seconds))
            .unwrap();
    }

    #[test]
    fn a_certificate_acme_has_not_got_yet_does_not_stop_the_start() {
        let folder = folder("not-yet");
        let files = config::Certificate {
            certificate: folder.join("none.pem"),
            key: folder.join("none.key"),
            acme: Some(config::dns::Acme {
                alias: None,
                names: vec![
                    "DNS.lan.example.com".into(),
                    "*.Lan.example.com".into(),
                    "dns.example.org.".into(),
                ],
                zone: "example.com".into(),
                email: None,
                directory: "https://acme.example/directory".into(),
                root: None,
            }),
        };
        let certificate = Cert::new("home", &files).unwrap();
        assert!(certificate.shown().is_none());
        // In zone order: the wildcard of lan.example.com before its other names.
        // A name of another domain without the dot it is written with: a listener's server_name
        // is compared with it.
        let mut names = certificate.names();
        names.sort();
        assert_eq!(
            names,
            [
                "*.lan.example.com",
                "dns.example.org",
                "dns.lan.example.com"
            ]
        );
        std::fs::write(&files.certificate, "not yet").unwrap();
        let said = logged(|| certificate.renew());
        assert!(certificate.error.lock().unwrap().is_none());
        assert_eq!(said, "");
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_renewal_writes_the_key_first_and_the_certificate_after() {
        let folder = folder("halfway");
        let files = write(&folder, "home", &["old.example.com"]);
        let certificate = Cert::new("home", &files).unwrap();
        let new = write(&folder.join("new"), "home", &["new.example.com"]);

        // Only the key: not a pair, so the old certificate is shown, and that is logged once
        // however often it is checked.
        std::fs::copy(&new.key, &files.key).unwrap();
        let said = logged(|| {
            for second in 1..4 {
                touch(&files.key, second);
                certificate.renew();
            }
        });
        assert_eq!(said.matches("can't be read").count(), 1, "{said}");
        assert!(said.contains("don't match"), "{said}");
        assert_eq!(certificate.shown().unwrap().names, ["old.example.com"]);
        assert!(certificate.error.lock().unwrap().is_some());

        // Then the certificate.
        std::fs::copy(&new.certificate, &files.certificate).unwrap();
        touch(&files.certificate, 5);
        certificate.renew();
        assert_eq!(certificate.shown().unwrap().names, ["new.example.com"]);
        assert!(certificate.error.lock().unwrap().is_none());

        // A truncated certificate keeps the previous one.
        let pem = std::fs::read_to_string(&files.certificate).unwrap();
        std::fs::write(&files.certificate, &pem[..pem.len() / 2]).unwrap();
        touch(&files.certificate, 6);
        let said = logged(|| certificate.renew());
        assert_eq!(said.matches("can't be read").count(), 1, "{said}");
        assert_eq!(certificate.shown().unwrap().names, ["new.example.com"]);
        assert!(certificate.error.lock().unwrap().is_some());
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_renewal_read_by_two_at_once_is_shown_to_both_when_they_return() {
        let folder = folder("at-once");
        let files = write(&folder, "home", &["old.example.com"]);
        let a = write(&folder.join("a"), "home", &["a.example.com"]);
        let b = write(&folder.join("b"), "home", &["b.example.com"]);
        let certificate = Cert::new("home", &files).unwrap();
        for round in 1..200u64 {
            let new = if round % 2 == 0 { &a } else { &b };
            std::fs::copy(&new.key, &files.key).unwrap();
            std::fs::copy(&new.certificate, &files.certificate).unwrap();
            touch(&files.certificate, round);
            let wanted = new_names(new);
            let together = std::sync::Barrier::new(2);
            std::thread::scope(|scope| {
                for _ in 0..2 {
                    scope.spawn(|| {
                        together.wait();
                        // Like acme::run: it reads the files it just wrote and uses them.
                        certificate.renew();
                        assert_eq!(certificate.shown().unwrap().names, wanted, "round {round}");
                    });
                }
            });
        }
        let _ = std::fs::remove_dir_all(&folder);
    }

    fn new_names(files: &config::Certificate) -> Vec<String> {
        read(files).unwrap().names
    }
}
