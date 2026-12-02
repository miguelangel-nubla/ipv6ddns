//! The blocklists: each read from its copy at the start, and downloaded again every so often.
//!
//! - The start never waits for a list: one without a copy is downloaded then, and the
//!   resolvers answer without it meanwhile.
//! - A download that fails, or that is no list, keeps the list as it was, on disk and in
//!   memory, and is tried again ten minutes later.
//! - A copy is named after its URL, as a hash: a list whose URL changed has no copy, and is
//!   downloaded at once. A URL may have a token, so none is logged: its server's name alone.

use std::path::{Path, PathBuf};

use sha1::Digest;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use resolver::Blocklist;
use serde::{Deserialize, Serialize};
use tokio::sync::{Notify, watch};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

/// How long a download may take, and the longest list taken.
const TIMEOUT: Duration = Duration::from_secs(120);
const LONGEST: usize = 64 << 20;
/// How long after a download that failed the next is tried.
const RETRY: Duration = Duration::from_secs(600);
const REDIRECTS: usize = 5;

/// A list as it is now, and how its downloads go.
#[derive(Clone, Debug, Default)]
pub struct Loaded {
    pub list: Arc<Blocklist>,
    /// The seconds, of the clock of the wall, of the last download that worked, of the last
    /// one tried, and of the next.
    pub last_success: Option<u64>,
    pub last_refresh: Option<u64>,
    pub next_refresh: Option<u64>,
    pub last_error: Option<String>,
}

/// What is kept beside a list's copy: what its server said of it, to ask whether it changed.
#[derive(Default, Serialize, Deserialize)]
struct Told {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_modified: Option<String>,
    /// When it was downloaded, or found not to have changed.
    #[serde(default)]
    at: u64,
}

fn seconds_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// The name of the copy of a list of that URL, without its extension: a hash of the URL, of
/// 16 hex digits.
fn copy_of(url: &str) -> String {
    let hash = sha1::Sha1::digest(url.as_bytes());
    hash.iter()
        .take(8)
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// The server's name of a URL, which is all of it a log says: its path, its query and its
/// user may have a token.
fn host_of(url: &str) -> String {
    url::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_string))
        .unwrap_or_else(|| "a URL that is none".to_string())
}

/// Removes the copies, in the state folder, of the lists of URLs no list has now.
pub fn remove_unused(state_dir: &Path, urls: &[&str]) {
    let folder = state_dir.join("blocklists");
    let Ok(files) = std::fs::read_dir(&folder) else {
        return;
    };
    let used: Vec<String> = urls.iter().map(|url| copy_of(url)).collect();
    for file in files.flatten() {
        let name = file.file_name().to_string_lossy().into_owned();
        let stem = name.split('.').next().unwrap_or_default();
        if used.iter().any(|used| used == stem) || !file.path().is_file() {
            continue;
        }
        match std::fs::remove_file(file.path()) {
            Ok(()) => info!(
                "blocklists: {name} removed from {}: no list has its URL now",
                folder.display()
            ),
            Err(error) => warn!(
                "blocklists: {name} can't be removed from {}, where no list has its URL now: {error}",
                folder.display()
            ),
        }
    }
}

/// Writes a file whole, or not at all: beside it first, and then in its place.
fn write_whole(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let mut beside = file.as_os_str().to_owned();
    beside.push(".new");
    let result = std::fs::write(&beside, bytes).and_then(|()| std::fs::rename(&beside, file));
    // What failed leaves nothing beside.
    if result.is_err() {
        let _ = std::fs::remove_file(&beside);
    }
    result
}

/// What a download gave.
enum Downloaded {
    /// The server says the copy is still the list.
    Unchanged,
    List(String, Told),
}

fn client() -> Result<reqwest::Client, String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    // A few redirects, and none of an https:// list to http://, which would have it in plain
    // text. A proxy of the environment is used.
    let policy = reqwest::redirect::Policy::custom(|attempt| {
        let from_https = attempt
            .previous()
            .last()
            .is_some_and(|url| url.scheme() == "https");
        if attempt.previous().len() > REDIRECTS {
            attempt.error("more than 5 redirects")
        } else if from_https && attempt.url().scheme() != "https" {
            attempt.error("a redirect from https:// to http://")
        } else {
            attempt.follow()
        }
    });
    reqwest::Client::builder()
        .redirect(policy)
        .tls_backend_preconfigured(routers::tls::for_http())
        .user_agent(concat!("ipv6ddns/", env!("CARGO_PKG_VERSION")))
        .build()
        .map_err(|error| format!("the HTTP client can't be made: {error}"))
}

async fn download(
    client: &reqwest::Client,
    url: &str,
    told: Option<&Told>,
) -> Result<Downloaded, String> {
    // An error of reqwest names the URL, which may have a token.
    let plain = |error: reqwest::Error| {
        let error = error.without_url();
        let mut said = error.to_string();
        let mut cause = std::error::Error::source(&error);
        while let Some(inner) = cause {
            said = format!("{said}: {inner}");
            cause = inner.source();
        }
        said
    };
    let mut request = client.get(url);
    // Whether it changed since the copy: one that didn't is not sent again.
    if let Some(told) = told {
        if let Some(etag) = &told.etag {
            request = request.header("if-none-match", etag);
        }
        if let Some(modified) = &told.last_modified {
            request = request.header("if-modified-since", modified);
        }
    }
    let mut response = request.send().await.map_err(plain)?;
    if response.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(Downloaded::Unchanged);
    }
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!(
            "its server answered HTTP {}",
            response.status().as_u16()
        ));
    }
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    };
    let told = Told {
        etag: header("etag"),
        last_modified: header("last-modified"),
        at: seconds_now(),
    };
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(plain)? {
        body.extend_from_slice(&chunk);
        if body.len() > LONGEST {
            return Err(format!(
                "it is longer than {} MiB, which no list is",
                LONGEST >> 20
            ));
        }
    }
    Ok(Downloaded::List(
        String::from_utf8_lossy(&body).into_owned(),
        told,
    ))
}

/// Whether what was downloaded is a list: not one without names, nor what looks like the
/// page a server or a proxy sends in a list's place.
fn is_a_list(list: &Blocklist, before: usize) -> Result<(), String> {
    if list.is_empty() {
        return Err("what its server sent has no name it could read: it is no list".into());
    }
    if list.unreadable > list.len() && list.len() < before / 2 {
        return Err(format!(
            "what its server sent has {} names and {} lines that are none, where the copy has {before} names: it looks like a page sent in the list's place",
            list.len(),
            list.unreadable
        ));
    }
    Ok(())
}

/// Keeps a list: read from its copy, and downloaded when it is due, until `stop`.
pub async fn run(
    name: String,
    settings: config::dns::Blocklist,
    state_dir: PathBuf,
    loaded: watch::Sender<Loaded>,
    changed: Arc<Notify>,
    stop: CancellationToken,
) {
    let folder = state_dir.join("blocklists");
    let of_url = copy_of(&settings.url);
    let (copy, beside) = (
        folder.join(format!("{of_url}.txt")),
        folder.join(format!("{of_url}.json")),
    );
    let host = host_of(&settings.url);
    let client = match client() {
        Ok(client) => client,
        Err(error) => {
            warn!(blocklist = %name, "blocklist {name}: {error}");
            return;
        }
    };
    // The copy first: a start blocks at once, and needs no network.
    let mut told: Option<Told> = None;
    let read = {
        let copy = copy.clone();
        tokio::task::spawn_blocking(move || {
            std::fs::read_to_string(copy)
                .ok()
                .map(|text| Blocklist::parse(&text))
        })
        .await
        .ok()
        .flatten()
    };
    let mut due = Duration::ZERO;
    match read {
        // A copy with no names, as one emptied by hand, is not used.
        Some(list) if !list.is_empty() => {
            told = std::fs::read_to_string(&beside)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok());
            let at = told.as_ref().map_or(0, |told| told.at);
            due = settings
                .every
                .saturating_sub(Duration::from_secs(seconds_now().saturating_sub(at)));
            info!(blocklist = %name, names = list.len(), "blocklist {name}: {} names, of its copy", list.len());
            loaded.send_modify(|loaded| {
                loaded.list = Arc::new(list);
                loaded.last_success = (at > 0).then_some(at);
                loaded.next_refresh = Some(seconds_now() + due.as_secs());
            });
            changed.notify_one();
        }
        _ => {
            warn!(blocklist = %name, "blocklist {name}: there is no copy of it yet: the resolvers answer without it until it is downloaded")
        }
    }
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(due) => {}
        }
        let before = loaded.borrow().list.len();
        // Only a copy that is used is asked about: without one, the list is asked for whole.
        let asked = if before > 0 { told.as_ref() } else { None };
        let got = tokio::select! {
            () = stop.cancelled() => return,
            got = tokio::time::timeout(TIMEOUT, download(&client, &settings.url, asked)) => got.unwrap_or_else(|_| Err(format!("it was not downloaded within {} seconds", TIMEOUT.as_secs()))),
        };
        let now = seconds_now();
        let result = match got {
            Err(error) => Err(error),
            Ok(Downloaded::Unchanged) => {
                let mut same = told.take().unwrap_or_default();
                same.at = now;
                told = Some(same);
                Ok(None)
            }
            Ok(Downloaded::List(text, of_it)) => {
                let parsed = tokio::task::spawn_blocking(move || {
                    let list = Blocklist::parse(&text);
                    (list, text)
                })
                .await;
                match parsed {
                    Err(_) => Err("it could not be read".to_string()),
                    Ok((list, text)) => is_a_list(&list, before).map(|()| {
                        told = Some(of_it);
                        Some((list, text))
                    }),
                }
            }
        };
        match result {
            Err(error) => {
                due = RETRY;
                let kept = if before > 0 {
                    "the list stays as it was"
                } else {
                    "the resolvers answer without it"
                };
                warn!(blocklist = %name, "blocklist {name}: its download from {host} failed: {error}. It is tried again in {} minutes, and {kept} meanwhile", RETRY.as_secs() / 60);
                loaded.send_modify(|loaded| {
                    loaded.last_refresh = Some(now);
                    loaded.last_error = Some(error);
                    loaded.next_refresh = Some(now + due.as_secs());
                });
            }
            Ok(new) => {
                due = settings.every;
                // The copy, and what its server said of it: a start reads them.
                let kept = std::fs::create_dir_all(&folder)
                    .and_then(|()| match &new {
                        Some((_, text)) => write_whole(&copy, text.as_bytes()),
                        None => Ok(()),
                    })
                    .and_then(|()| {
                        write_whole(
                            &beside,
                            serde_json::to_string(told.as_ref().unwrap_or(&Told::default()))
                                .unwrap_or_default()
                                .as_bytes(),
                        )
                    });
                if let Err(error) = kept {
                    warn!(blocklist = %name, "blocklist {name}: its copy can't be kept in {}: {error}. The next start downloads it again: is state_dir a folder ipv6ddns can write?", folder.display());
                }
                let differs = new.is_some();
                loaded.send_modify(|loaded| {
                    if let Some((list, _)) = new {
                        info!(blocklist = %name, names = list.len(), unreadable = list.unreadable, "blocklist {name}: {} names, downloaded", list.len());
                        loaded.list = Arc::new(list);
                    }
                    loaded.last_refresh = Some(now);
                    loaded.last_success = Some(now);
                    loaded.last_error = None;
                    loaded.next_refresh = Some(now + due.as_secs());
                });
                if differs {
                    changed.notify_one();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    /// A server of a list: it answers each request with the next of these, and tells what
    /// each request asked.
    async fn serve(
        answers: Vec<(u16, &'static str, &'static str)>,
    ) -> (String, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list.txt", listener.local_addr().unwrap());
        let asked: Arc<Mutex<Vec<String>>> = Arc::default();
        let seen = Arc::clone(&asked);
        tokio::spawn(async move {
            for (status, headers, body) in answers {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut request = [0u8; 4096];
                let length = stream.read(&mut request).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&request[..length]).to_ascii_lowercase();
                let conditional: Vec<&str> = text
                    .lines()
                    .filter(|line| line.starts_with("if-"))
                    .collect();
                seen.lock().unwrap().push(conditional.join("; "));
                let answer = format!(
                    "HTTP/1.1 {status} X\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        (url, asked)
    }

    fn folder(of: &str) -> PathBuf {
        let folder =
            std::env::temp_dir().join(format!("ipv6ddns-lists-{of}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        folder
    }

    #[tokio::test]
    async fn a_list_is_downloaded_kept_and_read_from_its_copy_at_the_next_start() {
        let (url, asked) = serve(vec![(
            200,
            "etag: \"v1\"\r\nlast-modified: Tue, 01 Dec 2026 00:00:00 GMT\r\n",
            "ads.example.com\ntracker.example.net\n",
        )])
        .await;
        let state = folder("copy");
        let settings = config::dns::Blocklist {
            url,
            every: Duration::from_secs(3600),
        };
        let (tx, mut loaded) = watch::channel(Loaded::default());
        let (changed, stop) = (Arc::new(Notify::new()), CancellationToken::new());
        let task = tokio::spawn(run(
            "pro".into(),
            settings.clone(),
            state.clone(),
            tx,
            Arc::clone(&changed),
            stop.clone(),
        ));
        loaded
            .wait_for(|loaded| loaded.list.len() == 2)
            .await
            .unwrap();
        changed.notified().await;
        assert!(loaded.borrow().last_success.is_some() && loaded.borrow().last_error.is_none());
        stop.cancel();
        task.await.unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            [""],
            "the first time, it is asked for whole"
        );
        let copy = state.join(format!("blocklists/{}.txt", copy_of(&settings.url)));
        assert_eq!(
            std::fs::read_to_string(&copy).unwrap(),
            "ads.example.com\ntracker.example.net\n"
        );

        // The next start reads the copy, and asks no server: it is not due, and the server is
        // gone.
        let (tx, mut loaded) = watch::channel(Loaded::default());
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(
            "pro".into(),
            settings.clone(),
            state.clone(),
            tx,
            Arc::clone(&changed),
            stop.clone(),
        ));
        loaded
            .wait_for(|loaded| loaded.list.len() == 2)
            .await
            .unwrap();
        assert!(loaded.borrow().list.blocks("x.ads.example.com"));
        stop.cancel();
        task.await.unwrap();

        // Another URL has no copy: it is downloaded at once, and the old copy is not served.
        // What fails says nothing of the URL, which has a token.
        let moved = config::dns::Blocklist {
            url: "http://user:secret@127.0.0.1:1/other.txt?key=token".into(),
            every: Duration::from_secs(3600),
        };
        let (tx, mut loaded) = watch::channel(Loaded::default());
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(
            "pro".into(),
            moved.clone(),
            state.clone(),
            tx,
            changed,
            stop.clone(),
        ));
        loaded
            .wait_for(|loaded| loaded.last_refresh.is_some())
            .await
            .unwrap();
        assert!(loaded.borrow().list.is_empty());
        let error = loaded.borrow().last_error.clone().unwrap();
        for secret in ["secret", "token", "other.txt", "user"] {
            assert!(!error.contains(secret), "{error}");
        }
        stop.cancel();
        task.await.unwrap();

        // At a start, the copies no list's URL has are removed.
        std::fs::write(
            state.join("blocklists/0123456789abcdef.txt"),
            "old.example.com",
        )
        .unwrap();
        remove_unused(&state, &[moved.url.as_str()]);
        assert!(!copy.exists() && !copy.with_extension("json").exists());
        assert!(!state.join("blocklists/0123456789abcdef.txt").exists());
        remove_unused(&state, &[]);
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn a_log_says_a_lists_server_alone() {
        assert_eq!(
            host_of("https://user:pass@lists.example.com:8443/a/b.txt?key=token#x"),
            "lists.example.com"
        );
        assert_eq!(host_of("not a url?key=token"), "a URL that is none");
        assert_eq!(copy_of("https://a.example/list").len(), 16);
        assert_ne!(
            copy_of("https://a.example/list"),
            copy_of("https://a.example/list2")
        );
    }

    #[tokio::test]
    async fn a_copy_that_is_due_is_asked_whether_it_changed_and_what_is_no_list_is_not_taken() {
        let state = folder("due");
        std::fs::create_dir_all(state.join("blocklists")).unwrap();
        let names: String = (0..10).map(|i| format!("ads{i}.example.com\n")).collect();
        // A copy of the list of a URL, and what its server said of it.
        let file = |url: &str, extension: &str| {
            state.join(format!("blocklists/{}.{extension}", copy_of(url)))
        };
        let keep = |url: &str, told: &str| {
            std::fs::write(file(url, "txt"), &names).unwrap();
            std::fs::write(file(url, "json"), told).unwrap();
        };

        // Not changed: the copy stays, and is not due again.
        let (url, asked) = serve(vec![(304, "", "")]).await;
        keep(
            &url,
            r#"{"etag":"\"v1\"","last_modified":"Tue, 01 Dec 2026 00:00:00 GMT","at":1}"#,
        );
        let json = file(&url, "json");
        let settings = config::dns::Blocklist {
            url,
            every: Duration::from_secs(3600),
        };
        let (tx, mut loaded) = watch::channel(Loaded::default());
        let (changed, stop) = (Arc::new(Notify::new()), CancellationToken::new());
        let task = tokio::spawn(run(
            "pro".into(),
            settings,
            state.clone(),
            tx,
            Arc::clone(&changed),
            stop.clone(),
        ));
        loaded
            .wait_for(|loaded| loaded.last_refresh.is_some())
            .await
            .unwrap();
        assert_eq!(
            (
                loaded.borrow().list.len(),
                loaded.borrow().last_error.clone()
            ),
            (10, None)
        );
        stop.cancel();
        task.await.unwrap();
        assert_eq!(
            *asked.lock().unwrap(),
            ["if-none-match: \"v1\"; if-modified-since: tue, 01 dec 2026 00:00:00 gmt"]
        );
        let told: Told = serde_json::from_str(&std::fs::read_to_string(json).unwrap()).unwrap();
        assert!(told.at > 1 && told.etag.as_deref() == Some("\"v1\""));

        // A page in the list's place, and a server that fails: the list stays as it was.
        for (status, body, why) in [
            (
                200,
                "<html>\n<body>\nmaintenance.example.com\n</body>\n</html>\n",
                "it looks like a page",
            ),
            (200, "", "it is no list"),
            (503, "busy", "HTTP 503"),
        ] {
            let (url, _) = serve(vec![(status, "", body)]).await;
            keep(&url, r#"{"at":1}"#);
            let copy = file(&url, "txt");
            let settings = config::dns::Blocklist {
                url,
                every: Duration::from_secs(3600),
            };
            let (tx, mut loaded) = watch::channel(Loaded::default());
            let stop = CancellationToken::new();
            let task = tokio::spawn(run(
                "pro".into(),
                settings,
                state.clone(),
                tx,
                Arc::clone(&changed),
                stop.clone(),
            ));
            loaded
                .wait_for(|loaded| loaded.last_refresh.is_some())
                .await
                .unwrap();
            let error = loaded.borrow().last_error.clone().unwrap();
            assert!(error.contains(why), "{error}");
            assert_eq!(loaded.borrow().list.len(), 10);
            stop.cancel();
            task.await.unwrap();
            assert_eq!(std::fs::read_to_string(copy).unwrap(), names);
        }
        let _ = std::fs::remove_dir_all(&state);
    }
}
