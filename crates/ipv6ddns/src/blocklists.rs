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
        // Before the first dot: <hash>.txt.new follows its list, used or not.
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

/// Writes a file whole, or not at all: beside it first, on the disk, and then in its place, so
/// that a power cut can't leave a copy cut short beside an ETag that says it is whole.
///
/// Its mode is the umask's, not 0600: a copy is the public list, its `.json` an ETag and a
/// time, and the URL, which may hold a token, is in the name only as a hash.
fn write_whole(file: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut beside = file.as_os_str().to_owned();
    beside.push(".new");
    let result = std::fs::File::create(&beside)
        .and_then(|mut written| {
            written.write_all(bytes)?;
            written.sync_all()
        })
        .and_then(|()| std::fs::rename(&beside, file));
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
    let longer = || format!("it is longer than {} MiB, which no list is", LONGEST >> 20);
    // The length its server says it has, taken at once: no more than any list.
    let said = response.content_length();
    if said.is_some_and(|said| said > LONGEST as u64) {
        return Err(longer());
    }
    let mut body = Vec::with_capacity(capacity(said));
    while let Some(chunk) = response.chunk().await.map_err(plain)? {
        body.extend_from_slice(&chunk);
        if body.len() > LONGEST {
            return Err(longer());
        }
    }
    Ok(Downloaded::List(text_of(body), told))
}

/// The room to take for a download its server says the length of, at most the longest list:
/// any more it sends is refused as it comes.
fn capacity(said: Option<u64>) -> usize {
    said.map_or(0, |said| {
        usize::try_from(said).unwrap_or(LONGEST).min(LONGEST)
    })
}

/// The text of a download, in the bytes it came in, held once: copied only when it has bytes
/// that are no UTF-8, each made a replacement character, so that only their lines are lost.
fn text_of(body: Vec<u8>) -> String {
    String::from_utf8(body)
        .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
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

/// One list is read at a time, of all of them, at the start and after a download: what reading
/// takes for a while is taken once, not for every list at once.
static PARSING: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// Reads a list away from the tasks that answer, once no other is read: None, if it panicked.
async fn parse_one<T: Send + 'static>(read: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    // The turn goes with the reading: a task stopped as it waits leaves no other reading
    // beside it.
    let turn = PARSING.acquire().await.ok()?;
    tokio::task::spawn_blocking(move || {
        let read = read();
        drop(turn);
        read
    })
    .await
    .ok()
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
        parse_one(move || {
            std::fs::read_to_string(copy)
                .ok()
                .map(|text| Blocklist::parse(&text))
        })
        .await
        .flatten()
    };
    let mut due = Duration::ZERO;
    match read {
        // A copy with no names, as one emptied by hand, is not used.
        Some(list) if !list.is_empty() => {
            told = std::fs::read_to_string(&beside)
                .ok()
                .and_then(|text| serde_json::from_str(&text).ok());
            // A time ahead of now, as after the clock is set back, is due within `every`.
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
                // The text is kept as the copy once it is found a list, and let go before the
                // list is taken.
                let (folder, copy) = (folder.clone(), copy.clone());
                let parsed = parse_one(move || {
                    let list = Blocklist::parse(&text);
                    is_a_list(&list, before)?;
                    let kept = std::fs::create_dir_all(&folder)
                        .and_then(|()| write_whole(&copy, text.as_bytes()));
                    Ok((list, kept))
                })
                .await;
                match parsed {
                    None => Err("it could not be read".to_string()),
                    Some(Err(error)) => Err(error),
                    Some(Ok((list, kept))) => {
                        // What the server said is of the copy: with none written, an older
                        // copy must not be told it is the new one, so the list is asked whole.
                        told = kept.is_ok().then_some(of_it);
                        Ok(Some((list, kept)))
                    }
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
                let new = new.map(|(list, kept)| {
                    if let Err(error) = kept {
                        warn!(blocklist = %name, "blocklist {name}: its copy can't be kept in {}: {error}. The next start downloads it again: is state_dir a folder ipv6ddns can write?", folder.display());
                    }
                    list
                });
                let kept = std::fs::create_dir_all(&folder).and_then(|()| {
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
                    if let Some(list) = new {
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

    /// Starts a list over a copy of these, and waits for its first download.
    async fn started(
        settings: config::dns::Blocklist,
        state: &Path,
    ) -> (
        watch::Receiver<Loaded>,
        CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let (tx, mut loaded) = watch::channel(Loaded::default());
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(
            "pro".into(),
            settings,
            state.to_path_buf(),
            tx,
            Arc::new(Notify::new()),
            stop.clone(),
        ));
        loaded
            .wait_for(|loaded| loaded.last_refresh.is_some())
            .await
            .unwrap();
        (loaded, stop, task)
    }

    #[tokio::test]
    async fn a_list_that_changed_replaces_the_one_in_use_and_its_copy() {
        let state = folder("changed");
        std::fs::create_dir_all(state.join("blocklists")).unwrap();
        let (url, asked) = serve(vec![(200, "etag: \"v2\"\r\n", "new.example.com\n")]).await;
        let file =
            |extension: &str| state.join(format!("blocklists/{}.{extension}", copy_of(&url)));
        std::fs::write(file("txt"), "old.example.com\n").unwrap();
        std::fs::write(file("json"), r#"{"etag":"\"v1\"","at":1}"#).unwrap();
        let settings = config::dns::Blocklist {
            url: url.clone(),
            every: Duration::from_secs(3600),
        };
        let before = seconds_now();
        let (loaded, stop, task) = started(settings, &state).await;
        {
            let loaded = loaded.borrow();
            assert!(
                loaded.list.blocks("new.example.com") && !loaded.list.blocks("old.example.com")
            );
            assert_eq!(loaded.last_error, None);
            let next = loaded.next_refresh.unwrap();
            assert!(
                (before + 3600..=seconds_now() + 3600).contains(&next),
                "after a success, the next is every from now"
            );
        }
        stop.cancel();
        task.await.unwrap();
        assert_eq!(*asked.lock().unwrap(), ["if-none-match: \"v1\""]);
        assert_eq!(
            std::fs::read_to_string(file("txt")).unwrap(),
            "new.example.com\n"
        );
        let told: Told =
            serde_json::from_str(&std::fs::read_to_string(file("json")).unwrap()).unwrap();
        assert_eq!(told.etag.as_deref(), Some("\"v2\""));
        for left in std::fs::read_dir(state.join("blocklists")).unwrap() {
            let name = left.unwrap().file_name();
            assert!(!name.to_string_lossy().ends_with(".new"), "{name:?}");
        }
        let _ = std::fs::remove_dir_all(&state);
    }

    #[tokio::test]
    async fn a_copy_with_no_name_is_not_used_and_the_list_is_asked_for_whole() {
        let state = folder("nameless");
        std::fs::create_dir_all(state.join("blocklists")).unwrap();
        for nameless in ["", "# only\n! comments\n", "<html>\n"] {
            let (url, asked) = serve(vec![(200, "", "ads.example.com\n")]).await;
            let file =
                |extension: &str| state.join(format!("blocklists/{}.{extension}", copy_of(&url)));
            std::fs::write(file("txt"), nameless).unwrap();
            let at = seconds_now();
            std::fs::write(file("json"), format!(r#"{{"etag":"\"v1\"","at":{at}}}"#)).unwrap();
            let settings = config::dns::Blocklist {
                url,
                every: Duration::from_secs(3600),
            };
            let (loaded, stop, task) = started(settings, &state).await;
            assert!(
                loaded.borrow().list.blocks("ads.example.com"),
                "{nameless:?}"
            );
            stop.cancel();
            task.await.unwrap();
            assert_eq!(*asked.lock().unwrap(), [""], "{nameless:?}");
        }
        let _ = std::fs::remove_dir_all(&state);
    }

    #[tokio::test]
    async fn a_failure_is_tried_again_after_the_retry_and_a_copy_of_the_future_is_due_within_every()
    {
        let state = folder("schedule");
        let (url, _) = serve(vec![(503, "", "busy")]).await;
        let settings = config::dns::Blocklist {
            url,
            every: Duration::from_secs(3600),
        };
        let before = seconds_now();
        let (loaded, stop, task) = started(settings, &state).await;
        let next = loaded.borrow().next_refresh.unwrap();
        assert!((before + RETRY.as_secs()..=seconds_now() + RETRY.as_secs()).contains(&next));
        stop.cancel();
        task.await.unwrap();

        // The clock was set back: the copy says it was downloaded a day from now.
        std::fs::create_dir_all(state.join("blocklists")).unwrap();
        let url = "http://127.0.0.1:1/later.txt".to_string();
        let file =
            |extension: &str| state.join(format!("blocklists/{}.{extension}", copy_of(&url)));
        std::fs::write(file("txt"), "ads.example.com\n").unwrap();
        std::fs::write(
            file("json"),
            format!(r#"{{"at":{}}}"#, seconds_now() + 86400),
        )
        .unwrap();
        let (tx, mut loaded) = watch::channel(Loaded::default());
        let stop = CancellationToken::new();
        let task = tokio::spawn(run(
            "pro".into(),
            config::dns::Blocklist {
                url,
                every: Duration::from_secs(3600),
            },
            state.clone(),
            tx,
            Arc::new(Notify::new()),
            stop.clone(),
        ));
        loaded
            .wait_for(|loaded| loaded.next_refresh.is_some())
            .await
            .unwrap();
        assert!(loaded.borrow().next_refresh.unwrap() <= seconds_now() + 3600);
        stop.cancel();
        task.await.unwrap();
        let _ = std::fs::remove_dir_all(&state);
    }

    #[tokio::test]
    async fn a_download_longer_than_any_list_is_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list.txt", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).await;
            // No length said: the body ends as the connection does, and is counted as it
            // comes.
            let length = LONGEST + (1 << 20);
            let head = "HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n";
            let _ = stream.write_all(head.as_bytes()).await;
            let line = "ads.example.com\n".repeat(1 << 16);
            let mut sent = 0;
            while sent < length {
                if stream.write_all(line.as_bytes()).await.is_err() {
                    return;
                }
                sent += line.len();
            }
        });
        let Err(error) = download(&client().unwrap(), &url, None).await else {
            panic!("taken");
        };
        assert!(error.contains("64 MiB"), "{error}");
    }

    #[tokio::test]
    async fn one_list_is_read_at_a_time_even_when_the_task_that_asked_is_stopped() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let (now, most) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let (go, wait) = std::sync::mpsc::channel::<()>();
        // The first reading waits until it is let go, and its task is stopped meanwhile.
        let first = {
            let now = Arc::clone(&now);
            tokio::spawn(parse_one(move || {
                now.fetch_add(1, Ordering::SeqCst);
                let _ = wait.recv();
                now.fetch_sub(1, Ordering::SeqCst);
            }))
        };
        while now.load(Ordering::SeqCst) == 0 {
            tokio::task::yield_now().await;
        }
        first.abort();
        let _ = first.await;
        let others: Vec<_> = (0..4)
            .map(|_| {
                let (now, most) = (Arc::clone(&now), Arc::clone(&most));
                tokio::spawn(parse_one(move || {
                    let reading = now.fetch_add(1, Ordering::SeqCst) + 1;
                    most.fetch_max(reading, Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(10));
                    now.fetch_sub(1, Ordering::SeqCst);
                }))
            })
            .collect();
        for _ in 0..100 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            most.load(Ordering::SeqCst),
            0,
            "none began beside the first"
        );
        go.send(()).unwrap();
        for other in others {
            assert_eq!(other.await.unwrap(), Some(()));
        }
        assert_eq!(most.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_download_said_longer_than_any_list_is_refused_before_its_body() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list.txt", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0u8; 4096];
            let _ = stream.read(&mut request).await;
            // The length alone, and the connection closed: a body read would fail otherwise.
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\nads.example.com\n",
                LONGEST + 1
            );
            let _ = stream.write_all(head.as_bytes()).await;
        });
        let Err(error) = download(&client().unwrap(), &url, None).await else {
            panic!("taken");
        };
        assert!(error.contains("64 MiB"), "{error}");
    }

    #[test]
    fn a_download_is_held_once_and_its_bytes_that_are_no_utf8_lose_their_lines_alone() {
        let body = b"ads.example.com\n".to_vec();
        let at = body.as_ptr();
        let text = text_of(body);
        assert_eq!(text.as_ptr(), at, "not copied");
        let text = text_of(b"bad\xff.example\nads.example.com\n".to_vec());
        assert_eq!(text, "bad\u{fffd}.example\nads.example.com\n");
        let list = Blocklist::parse(&text);
        assert_eq!((list.len(), list.unreadable), (1, 1));
        assert!(list.blocks("ads.example.com"));
    }

    #[test]
    fn the_room_taken_for_a_download_is_its_length_said_and_never_more_than_any_list() {
        assert_eq!(capacity(None), 0);
        assert_eq!(capacity(Some(16)), 16);
        assert_eq!(capacity(Some(LONGEST as u64)), LONGEST);
        assert_eq!(capacity(Some(u64::MAX)), LONGEST);
    }

    #[tokio::test]
    async fn more_than_5_redirects_are_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/list.txt", listener.local_addr().unwrap());
        let again = url.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0u8; 4096];
                let _ = stream.read(&mut request).await;
                let answer = format!(
                    "HTTP/1.1 302 Found\r\nlocation: {again}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                let _ = stream.write_all(answer.as_bytes()).await;
            }
        });
        let Err(error) = download(&client().unwrap(), &url, None).await else {
            panic!("taken");
        };
        assert!(error.contains("more than 5 redirects"), "{error}");
    }

    #[test]
    fn a_browser_list_is_taken_and_only_a_page_that_loses_half_its_names_is_not() {
        let browser = |names: usize, rules: usize| {
            let mut text: String = (0..names)
                .map(|i| format!("||ads{i}.example.com^\n"))
                .collect();
            text.extend((0..rules).map(|i| format!("example.com##.ad{i}\n")));
            Blocklist::parse(&text)
        };
        let first = browser(100, 1000);
        assert_eq!((first.len(), first.unreadable), (100, 1000));
        assert_eq!(is_a_list(&first, 0), Ok(()), "at its first download");
        assert_eq!(is_a_list(&browser(120, 1100), 100), Ok(()), "larger");
        assert_eq!(is_a_list(&browser(50, 1000), 100), Ok(()), "half");
        assert!(is_a_list(&browser(49, 1000), 100).is_err(), "under half");
        assert_eq!(
            is_a_list(&Blocklist::parse("one.example.com\n"), 100),
            Ok(())
        );
        for page in [
            "{\"error\": \"none\"}\n",
            "<html>\n<body>\n</body>\n</html>\n",
        ] {
            assert!(is_a_list(&Blocklist::parse(page), 0).is_err(), "{page}");
        }
        for format in [
            "# hagezi wildcard\n*.ads.example.com\n*.tracker.example.net\n",
            "# onlydomains\nads.example.com\ntracker.example.net\n",
            "# hosts\n127.0.0.1 localhost\n::1 localhost\n0.0.0.0 ads.example.com\n0.0.0.0 tracker.example.net\n",
            "[Adblock Plus]\n! Title: a list for DNS\n||ads.example.com^\n||tracker.example.net^\n",
        ] {
            let list = Blocklist::parse(format);
            assert_eq!((list.len(), list.unreadable), (2, 0), "{format}");
        }
    }
}
