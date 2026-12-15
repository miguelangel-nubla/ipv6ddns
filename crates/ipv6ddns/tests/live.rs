//! The whole program against a real kernel: a host at the other end of a veth pair, in its own
//! namespace, and a DNS server that records what it is told. They need Linux, root and iproute2:
//! `tools/live-test.sh` runs them.
#![cfg(all(target_os = "linux", feature = "live"))]
// Test helpers may unwrap too: clippy.toml allows it only inside test functions.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use config::Sources;
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};
use tokio_util::sync::CancellationToken;

fn ip(arguments: &[&str]) {
    let output = Command::new("ip")
        .args(arguments)
        .output()
        .expect("ip runs: iproute2 is installed");
    assert!(
        output.status.success(),
        "ip {}: {}",
        arguments.join(" "),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// A link from this machine to one host at the other end, in its own namespace.
struct Lan {
    namespace: String,
    ours: String,
    theirs: String,
}

const THEIR_MAC: &str = "02:00:00:00:ee:02";

impl Lan {
    fn new() -> Self {
        let n = std::process::id() % 10_000;
        let lan = Self {
            namespace: format!("e2e{n}"),
            ours: format!("e2eo{n}"),
            theirs: format!("e2et{n}"),
        };
        ip(&["netns", "add", &lan.namespace]);
        ip(&[
            "link",
            "add",
            &lan.ours,
            "type",
            "veth",
            "peer",
            "name",
            &lan.theirs,
            "netns",
            &lan.namespace,
        ]);
        lan.peer(&["link", "set", &lan.theirs, "address", THEIR_MAC]);
        ip(&[
            "addr",
            "add",
            "2001:db8:e2e::1/64",
            "dev",
            &lan.ours,
            "nodad",
        ]);
        lan.peer(&[
            "addr",
            "add",
            "2001:db8:e2e::2/64",
            "dev",
            &lan.theirs,
            "nodad",
        ]);
        ip(&["link", "set", &lan.ours, "up"]);
        lan.peer(&["link", "set", &lan.theirs, "up"]);
        lan
    }

    /// What the host on the other side gets from the resolver at this machine's address in the
    /// network: dig's lines, sorted.
    fn asks(&self, arguments: &[&str]) -> Vec<String> {
        let mut all = vec![
            "netns",
            "exec",
            &self.namespace,
            "dig",
            "@2001:db8:e2e::1",
            "-p",
            "5353",
            "+time=2",
            "+tries=1",
        ];
        all.extend_from_slice(arguments);
        let output = Command::new("ip")
            .args(&all)
            .output()
            .expect("dig runs: dnsutils is installed");
        let mut lines: Vec<String> = String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(str::to_string)
            .filter(|line| !line.is_empty())
            .collect();
        lines.sort();
        lines
    }

    fn peer(&self, arguments: &[&str]) {
        let mut all = vec!["-n", &self.namespace];
        all.extend_from_slice(arguments);
        ip(&all);
    }
}

impl Drop for Lan {
    fn drop(&mut self) {
        let _ = Command::new("ip")
            .args(["link", "del", &self.ours])
            .output();
        let _ = Command::new("ip")
            .args(["netns", "del", &self.namespace])
            .output();
    }
}

/// The records of each name, as a Technitium server would have them.
type Records = Arc<Mutex<BTreeMap<String, Vec<String>>>>;

/// A server that answers Technitium's API from a map of records.
async fn technitium(records: Records) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let records = Arc::clone(&records);
            tokio::spawn(async move {
                let service = service_fn(move |request: hyper::Request<Incoming>| {
                    let records = Arc::clone(&records);
                    async move {
                        let query: BTreeMap<String, String> = request
                            .uri()
                            .query()
                            .unwrap_or_default()
                            .split('&')
                            .filter_map(|pair| pair.split_once('='))
                            .map(|(k, v)| (k.to_string(), v.replace("%3A", ":")))
                            .collect();
                        let get = |key: &str| query.get(key).cloned().unwrap_or_default();
                        let mut records = records.lock().unwrap();
                        let body = match request.uri().path().rsplit('/').next().unwrap_or_default()
                        {
                            "get" => {
                                let listed: Vec<_> = records
                                    .get(&get("domain"))
                                    .into_iter()
                                    .flatten()
                                    .map(|ip| serde_json::json!({"type": if ip.contains(':') { "AAAA" } else { "A" }, "ttl": 300, "disabled": false, "rData": {"ipAddress": ip}}))
                                    .collect();
                                serde_json::json!({"status": "ok", "response": {"records": listed}})
                            }
                            "add" => {
                                records
                                    .entry(get("domain"))
                                    .or_default()
                                    .push(get("ipAddress"));
                                serde_json::json!({"status": "ok"})
                            }
                            "delete" => {
                                records
                                    .entry(get("domain"))
                                    .or_default()
                                    .retain(|ip| *ip != get("ipAddress"));
                                serde_json::json!({"status": "ok"})
                            }
                            _ => serde_json::json!({"status": "ok"}),
                        };
                        Ok::<_, Infallible>(hyper::Response::new(Full::new(Bytes::from(
                            body.to_string(),
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    format!("http://{address}")
}

/// Waits until the name's records are exactly these, in any order.
async fn until_records(records: &Records, name: &str, wanted: &[&str]) {
    let mut wanted: Vec<String> = wanted.iter().map(ToString::to_string).collect();
    wanted.sort();
    let found = timeout(Duration::from_secs(20), async {
        loop {
            let mut has = records
                .lock()
                .unwrap()
                .get(name)
                .cloned()
                .unwrap_or_default();
            has.sort();
            if has == wanted {
                return;
            }
            sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(
        found.is_ok(),
        "{name} is not {wanted:?} within 20 seconds: the server has {:?}",
        records.lock().unwrap()
    );
}

async fn get(address: &str, path: &str) -> String {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

#[tokio::test(flavor = "multi_thread")]
async fn a_name_follows_the_addresses_of_its_host() {
    let lan = Lan::new();
    let records: Records = Arc::default();
    let server = technitium(Arc::clone(&records)).await;
    let text = format!(
        r#"
discovery:
  interfaces:
    - {ours}
  rediscover: 2s
zones:
  lan:
    provider: technitium
    url: {server}
    token: t
    zone: lan
    debounce: 1s
  home:
    provider: resolver
    zone: home.arpa
    records:
      - printer AAAA 2001:db8:e2e::20
listeners:
  lan:
    listen:
      - dns://2001:db8:e2e::/64:5353
      - http://127.0.0.1:18054
resolvers:
  lan:
    listeners:
      - lan
    upstream:
      - 2001:db8:e2e::2
tasks:
  nas:
    hosts:
      - mac: {THEIR_MAC}
        address:
          prefix: 2001:db8:e2e::/64
    names:
      lan:
        - nas
        - "*.nas"
      home:
        - nas
  everyone:
    hosts:
      - self: true
        address:
          prefix: 2001:db8:e2e::/64
    names:
      lan:
        - "host-{{mac}}"
web:
  listeners:
    - lan
"#,
        ours = lan.ours
    );
    let config =
        config::load(&text, &Sources::none()).unwrap_or_else(|problems| panic!("{problems:#?}"));
    let stop = CancellationToken::new();
    let program = tokio::spawn(ipv6ddns::app::run(config, stop.clone()));

    // The host is found, and its names have its address, not its link-local one.
    until_records(&records, "nas.lan", &["2001:db8:e2e::2"]).await;
    until_records(&records, "*.nas.lan", &["2001:db8:e2e::2"]).await;
    // The resolver answers the host's name, at this machine's address in the network, when asked
    // from the other side, over UDP and over TCP.
    assert_eq!(
        lan.asks(&["nas.home.arpa", "AAAA", "+short"]),
        ["2001:db8:e2e::2"]
    );
    assert_eq!(
        lan.asks(&["nas.home.arpa", "AAAA", "+short", "+tcp"]),
        ["2001:db8:e2e::2"]
    );
    assert_eq!(
        lan.asks(&["-x", "2001:db8:e2e::2", "+short"]),
        ["nas.home.arpa."]
    );
    assert_eq!(
        lan.asks(&["printer.home.arpa", "AAAA", "+short"]),
        ["2001:db8:e2e::20"]
    );
    // A name it doesn't have is asked upstream, where no one answers.
    let failed = lan.asks(&["www.example.org", "A", "+time=6"]).join("\n");
    assert!(failed.contains("status: SERVFAIL"), "{failed}");
    // This machine's own name, from a template.
    let own = records
        .lock()
        .unwrap()
        .keys()
        .find(|name| name.starts_with("host-"))
        .cloned();
    assert!(
        own.is_some(),
        "a name of the template: {:?}",
        records.lock().unwrap()
    );

    // It gets another address: the name has both.
    lan.peer(&[
        "addr",
        "add",
        "2001:db8:e2e::3/64",
        "dev",
        &lan.theirs,
        "nodad",
    ]);
    until_records(&records, "nas.lan", &["2001:db8:e2e::2", "2001:db8:e2e::3"]).await;

    // The resolver has it at once: nothing is written, and nothing waits.
    assert_eq!(
        lan.asks(&["nas.home.arpa", "AAAA", "+short"]),
        ["2001:db8:e2e::2", "2001:db8:e2e::3"]
    );
    // A client in another network is answered too: without an allow, the resolver answers every
    // client that reaches it.
    ip(&[
        "addr",
        "add",
        "2001:db8:ffff::1/64",
        "dev",
        &lan.ours,
        "nodad",
    ]);
    let other = Command::new("dig")
        .args([
            "@2001:db8:e2e::1",
            "-b",
            "2001:db8:ffff::1",
            "-p",
            "5353",
            "+time=2",
            "+tries=1",
            "nas.home.arpa",
            "AAAA",
        ])
        .output()
        .unwrap();
    let other = String::from_utf8_lossy(&other.stdout).into_owned();
    assert!(other.contains("status: NOERROR"), "{other}");

    let status = get("127.0.0.1:18054", "/status.json").await;
    assert!(status.starts_with("HTTP/1.1 200"), "{status}");
    assert!(
        status.contains("\"name\": \"nas.lan\"")
            && status.contains(THEIR_MAC)
            && status.contains("ndp:answered"),
        "{status}"
    );

    stop.cancel();
    timeout(Duration::from_secs(15), program)
        .await
        .expect("it stops")
        .unwrap()
        .unwrap();
}

/// A service that tells anyone who asks their public address, as text, while `up`, and fails with
/// 503 while it isn't.
async fn whoami(up: Arc<std::sync::atomic::AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let up = Arc::clone(&up);
            tokio::spawn(async move {
                let service = service_fn(move |_: hyper::Request<Incoming>| {
                    let up = up.load(std::sync::atomic::Ordering::SeqCst);
                    async move {
                        let mut response = hyper::Response::new(Full::new(Bytes::from(if up {
                            "203.0.113.5\n"
                        } else {
                            "down\n"
                        })));
                        if !up {
                            *response.status_mut() = hyper::StatusCode::SERVICE_UNAVAILABLE;
                        }
                        Ok::<_, Infallible>(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    format!("http://{address}/")
}

/// Whether the condition holds within `within`.
async fn within(within: Duration, mut holds: impl AsyncFnMut() -> bool) -> bool {
    timeout(within, async {
        while !holds().await {
            sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .is_ok()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restart_keeps_what_was_found_and_removes_what_nothing_has() {
    let lan = Lan::new();
    let records: Records = Arc::default();
    let server = technitium(Arc::clone(&records)).await;
    let up = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let whoami = whoami(Arc::clone(&up)).await;
    let folder = std::env::temp_dir().join(format!("ipv6ddns-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let configuration = |old: bool| {
        let old_task = if old {
            "  old:\n    sources:\n      - gone\n    names:\n      lan:\n        - old\n"
        } else {
            ""
        };
        let old_source = if old {
            "  gone:\n    type: static\n    addresses:\n      - 2001:db8:e2e::99\n"
        } else {
            ""
        };
        format!(
            r#"
discovery:
  interfaces:
    - {ours}
  lifetime: 30s
  remember: true
state_dir: {state}
sources:
  wan:
    type: http
    urls:
      - {whoami}
    every: 2s
    remember: true
{old_source}zones:
  lan:
    provider: technitium
    url: {server}
    token: t
    zone: lan
    debounce: 1s
    retry: 1s
    remove_orphans: true
listeners:
  web:
    listen:
      - http://127.0.0.1:18056
tasks:
  nas:
    hosts:
      - mac: {THEIR_MAC}
        address:
          prefix: 2001:db8:e2e::/64
    names:
      lan:
        - nas
  wan:
    sources:
      - wan
    names:
      lan:
        - wan
{old_task}web:
  listeners:
    - web
"#,
            ours = lan.ours,
            state = folder.display(),
        )
    };
    let start = |text: String| {
        let config = config::load(&text, &Sources::none())
            .unwrap_or_else(|problems| panic!("{problems:#?}"));
        let stop = CancellationToken::new();
        (stop.clone(), tokio::spawn(ipv6ddns::app::run(config, stop)))
    };
    // Nothing, while the web server isn't listening yet.
    let status = || async {
        if TcpStream::connect("127.0.0.1:18056").await.is_err() {
            return String::new();
        }
        let answer = get("127.0.0.1:18056", "/status.json").await;
        answer
            .split_once("\r\n\r\n")
            .map(|(_, body)| body.to_string())
            .unwrap_or_default()
    };

    // The first run finds the host, asks the service, and writes the three names.
    let (stop, program) = start(configuration(true));
    until_records(&records, "nas.lan", &["2001:db8:e2e::2"]).await;
    until_records(&records, "wan.lan", &["203.0.113.5"]).await;
    until_records(&records, "old.lan", &["2001:db8:e2e::99"]).await;
    stop.cancel();
    timeout(Duration::from_secs(15), program)
        .await
        .expect("it stops")
        .unwrap()
        .unwrap();
    for file in ["discovery.json", "published-lan.json", "source-wan.json"] {
        assert!(folder.join(file).is_file(), "{file} is written");
    }

    // While it is stopped: the host goes quiet, with no IPv6 at all, so nothing can find it again
    // (its link stays up, like this machine's network); the service fails; and the old task is
    // removed from the configuration.
    let quiet = Command::new("ip")
        .args(["netns", "exec", &lan.namespace, "sh", "-c"])
        .arg(format!(
            "echo 1 > /proc/sys/net/ipv6/conf/{}/disable_ipv6",
            lan.theirs
        ))
        .output()
        .unwrap();
    assert!(
        quiet.status.success(),
        "{}",
        String::from_utf8_lossy(&quiet.stderr)
    );
    up.store(false, std::sync::atomic::Ordering::SeqCst);
    let (stop, program) = start(configuration(false));

    // The host is there at once, from the file: nothing could have found it.
    let back = within(Duration::from_secs(10), async || {
        status().await.contains(THEIR_MAC)
    })
    .await;
    assert!(
        back,
        "the host is not taken again from discovery.json within 10 seconds.\nThe file: {}\nThe status: {}",
        std::fs::read_to_string(folder.join("discovery.json")).unwrap_or_default(),
        status().await
    );
    // The service fails, and the source keeps what it reported before the start.
    let kept = within(Duration::from_secs(10), async || {
        let now: serde_json::Value = serde_json::from_str(&status().await).unwrap_or_default();
        let source = &now["sources"]["wan"];
        source["error"].is_string() && source["addresses"] == serde_json::json!(["203.0.113.5"])
    })
    .await;
    assert!(
        kept,
        "the source is not failing with its address within 10 seconds: {}",
        status().await
    );
    assert_eq!(
        records
            .lock()
            .unwrap()
            .get("wan.lan")
            .cloned()
            .unwrap_or_default(),
        ["203.0.113.5"],
        "its name keeps its record"
    );
    // The name nothing has now waits for the discovery lifetime, then goes.
    let waits = status().await;
    assert!(waits.contains("\"orphan\""), "{waits}");
    assert_eq!(
        records
            .lock()
            .unwrap()
            .get("old.lan")
            .cloned()
            .unwrap_or_default(),
        ["2001:db8:e2e::99"],
        "not before its wait is over"
    );
    let removed = within(Duration::from_secs(45), async || {
        records
            .lock()
            .unwrap()
            .get("old.lan")
            .is_none_or(Vec::is_empty)
    })
    .await;
    assert!(
        removed,
        "old.lan is not removed within 45 seconds: {}",
        status().await
    );
    // The file is written once the provider has the change, so a moment after the record goes.
    let forgotten = within(Duration::from_secs(5), async || {
        !std::fs::read_to_string(folder.join("published-lan.json"))
            .unwrap_or_default()
            .contains("old.lan")
    })
    .await;
    assert!(
        forgotten,
        "published-lan.json still has old.lan 5 seconds after its record went: {}",
        std::fs::read_to_string(folder.join("published-lan.json")).unwrap_or_default()
    );

    stop.cancel();
    timeout(Duration::from_secs(15), program)
        .await
        .expect("it stops")
        .unwrap()
        .unwrap();
    std::fs::remove_dir_all(&folder).unwrap();
}

/// A process's identity, from its status: its uid, its capabilities, and whether it may gain more.
fn status_of(pid: u32) -> BTreeMap<String, String> {
    std::fs::read_to_string(format!("/proc/{pid}/status"))
        .unwrap()
        .lines()
        .filter_map(|line| line.split_once(':'))
        .map(|(key, value)| (key.to_string(), value.trim().to_string()))
        .collect()
}

#[test]
fn the_program_gives_root_up_at_its_start_and_its_state_folder_alone_becomes_its_users() {
    let folder = std::env::temp_dir().join(format!("ipv6ddns-root-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(folder.join("blocklists")).unwrap();
    // Closed to others, like /etc/ipv6ddns: the user can pass through it but read nothing there.
    Command::new("chmod")
        .args(["711", folder.to_str().unwrap()])
        .status()
        .unwrap();
    let config = folder.join("config.yaml");
    std::fs::write(
        &config,
        "listeners:\n  web:\n    listen:\n      - http://127.0.0.1:18053\n      - dns://127.0.0.1:53\nweb:\n  listeners: [web]\nresolvers:\n  r:\n    listeners: [web]\n    upstream: [192.0.2.1]\nsources:\n  wan:\n    type: push\n    password: s3cret\n",
    )
    .unwrap();
    Command::new("chmod")
        .args(["600", config.to_str().unwrap()])
        .status()
        .unwrap();
    // A file from an older version, which moves into state, and what an older version's user could
    // have left among the files that move: a link to a root-owned file, and a hard link to another.
    std::fs::write(folder.join("push-wan.json"), r#"{"addresses":{}}"#).unwrap();
    std::os::unix::fs::symlink("/etc/shadow", folder.join("blocklists/link")).unwrap();
    std::fs::hard_link("/etc/passwd", folder.join("blocklists/second")).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_ipv6ddns"))
        .args([
            "--config",
            config.to_str().unwrap(),
            "--user",
            "65532:65533",
        ])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Until it listens: it gave up root before that.
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect("127.0.0.1:18053").is_err() {
        assert!(std::time::Instant::now() < deadline, "it never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
    let status = status_of(child.id());
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(status["Uid"], "65532\t65532\t65532\t65532", "{status:?}");
    assert_eq!(status["Gid"], "65533\t65533\t65533\t65533", "{status:?}");
    assert_eq!(status["Groups"], "", "no group of root's is kept");
    assert_eq!(status["NoNewPrivs"], "1");
    assert_eq!(status["CapAmb"], "0000000000000000");
    assert_eq!(status["CapInh"], "0000000000000000");
    // CAP_NET_RAW is bit 13 and CAP_NET_BIND_SERVICE bit 10; the second only where the kernel
    // reserves port 53 from ordinary users.
    let unprivileged: u32 =
        std::fs::read_to_string("/proc/sys/net/ipv4/ip_unprivileged_port_start")
            .unwrap()
            .trim()
            .parse()
            .unwrap();
    let kept = if unprivileged > 53 {
        "0000000000002400"
    } else {
        "0000000000002000"
    };
    for set in ["CapPrm", "CapEff", "CapBnd"] {
        assert_eq!(status[set], kept, "{set}: {status:?}");
    }

    use std::os::unix::fs::MetadataExt;
    let state = folder.join("state");
    let owner = |path: &std::path::Path| {
        let metadata = std::fs::symlink_metadata(path).unwrap();
        (metadata.uid(), metadata.gid())
    };
    assert_eq!(owner(&state), (65532, 65533));
    assert_eq!(owner(&state.join("push-wan.json")), (65532, 65533));
    assert!(!folder.join("push-wan.json").exists(), "it moved");
    // Root's files stay root's, whatever links to them, and so does the configuration.
    assert_eq!(owner(std::path::Path::new("/etc/shadow")).0, 0);
    assert_eq!(owner(std::path::Path::new("/etc/passwd")).0, 0);
    assert_eq!(owner(&config), (0, 0));

    // A state folder that holds the configuration is refused before anything is handed to the user.
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("state_dir: .\n");
    std::fs::write(&config, text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_ipv6ddns"))
        .args(["--config", config.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(78));
    assert!(String::from_utf8_lossy(&output.stderr).contains("which ipv6ddns reads as root"));
    assert_eq!(owner(&config), (0, 0));
    let _ = std::fs::remove_dir_all(&folder);
}

/// Starts the program as root with only the capabilities its service and container start it with,
/// waits until its web server serves, and returns what it became.
fn start_hardened(config: &std::path::Path, port: u16) -> BTreeMap<String, String> {
    let mut child = Command::new("setpriv")
        .args([
            "--inh-caps=-all",
            "--bounding-set=-all,+net_raw,+net_bind_service,+setuid,+setgid,+setpcap,+chown",
            "--",
            env!("CARGO_BIN_EXE_ipv6ddns"),
            "--config",
            config.to_str().unwrap(),
        ])
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(20);
    while std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
        if let Ok(Some(_)) = child.try_wait() {
            let mut said = String::new();
            std::io::Read::read_to_string(child.stderr.as_mut().unwrap(), &mut said).unwrap();
            panic!("it ended: {said}");
        }
        assert!(std::time::Instant::now() < deadline, "it never listened");
        std::thread::sleep(Duration::from_millis(100));
    }
    let status = status_of(child.id());
    let _ = child.kill();
    let _ = child.wait();
    status
}

#[test]
fn it_starts_again_without_root_reading_what_it_gave_its_user_and_refuses_what_would_give_it_more()
{
    let folder = std::env::temp_dir().join(format!("ipv6ddns-again-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    Command::new("chmod")
        .args(["711", folder.to_str().unwrap()])
        .status()
        .unwrap();
    let config = folder.join("config.yaml");
    let text = "listeners:\n  web:\n    listen:\n      - http://127.0.0.1:18054\nweb:\n  listeners: [web]\nsources:\n  wan:\n    type: push\n    password: s3cret\n";
    std::fs::write(&config, text).unwrap();
    // An older state folder, root's and private, with files and a folder in it, like a container's
    // volume: root without CAP_DAC_OVERRIDE hands all of it to the user.
    let state = folder.join("state");
    std::fs::create_dir_all(state.join("blocklists/deeper")).unwrap();
    std::fs::write(state.join("push-wan.json"), r#"{"addresses":{}}"#).unwrap();
    std::fs::write(state.join("blocklists/deeper/list.txt"), "x").unwrap();
    for (mode, path) in [("700", &state), ("700", &state.join("blocklists"))] {
        Command::new("chmod")
            .args([mode, path.to_str().unwrap()])
            .status()
            .unwrap();
    }
    // Twice: the second start finds the state folder already the user's, mode 700, which root
    // without CAP_DAC_OVERRIDE can't read.
    for _ in 0..2 {
        let status = start_hardened(&config, 18054);
        assert_eq!(status["Uid"], "65532\t65532\t65532\t65532", "{status:?}");
        assert_eq!(status["CapEff"], "0000000000002000", "{status:?}");
        assert_eq!(status["CapBnd"], "0000000000002000", "{status:?}");
    }
    {
        use std::os::unix::fs::MetadataExt;
        for path in [
            "",
            "push-wan.json",
            "blocklists",
            "blocklists/deeper",
            "blocklists/deeper/list.txt",
        ] {
            let metadata = std::fs::metadata(state.join(path)).unwrap();
            assert_eq!(
                (metadata.uid(), metadata.gid()),
                (65532, 65532),
                "state/{path}"
            );
        }
    }
    std::fs::write(folder.join("state/kept"), "x").unwrap();
    assert!(start_hardened(&config, 18054)["Uid"].starts_with("65532"));

    let refused = |text: &str, says: &str| {
        std::fs::write(&config, text).unwrap();
        let output = Command::new(env!("CARGO_BIN_EXE_ipv6ddns"))
            .args(["--config", config.to_str().unwrap()])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(78), "{stderr}");
        assert!(stderr.contains(says), "{stderr}");
    };
    // A system folder, or a shared one with files in it, is never handed to the user.
    refused(&format!("{text}state_dir: /var\n"), "is a system folder");
    let shared = folder.join("shared");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("theirs"), "x").unwrap();
    Command::new("chmod")
        .args(["755", shared.to_str().unwrap()])
        .status()
        .unwrap();
    refused(&format!("{text}state_dir: shared\n"), "isn't private");
    use std::os::unix::fs::MetadataExt;
    assert_eq!(std::fs::metadata(shared.join("theirs")).unwrap().uid(), 0);
    // Nor is a file root reads at start allowed in the folder the user owns.
    std::fs::write(folder.join("state/token"), "s3cret").unwrap();
    refused(
        &text.replace("password: s3cret", "password: ${file:state/token}"),
        "which ipv6ddns reads as root",
    );
    let _ = std::fs::remove_dir_all(&folder);
}

#[test]
fn a_start_that_cant_give_root_up_moves_nothing_of_before() {
    let folder = std::env::temp_dir().join(format!("ipv6ddns-unmoved-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).unwrap();
    let config = folder.join("config.yaml");
    std::fs::write(
        &config,
        "listeners:\n  web:\n    listen:\n      - http://127.0.0.1:18055\nweb:\n  listeners: [web]\nsources:\n  wan:\n    type: push\n    password: s3cret\n",
    )
    .unwrap();
    std::fs::write(folder.join("push-wan.json"), r#"{"addresses":{}}"#).unwrap();
    // Started without CAP_NET_RAW, which discovery's sockets need.
    let output = Command::new("setpriv")
        .args([
            "--inh-caps=-all",
            "--bounding-set=-all,+setuid,+setgid,+setpcap,+chown",
            "--",
            env!("CARGO_BIN_EXE_ipv6ddns"),
            "--config",
            config.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(78), "{stderr}");
    assert!(stderr.contains("CAP_NET_RAW"), "{stderr}");
    // What 0.34 read at start is still where it was, and there is no state folder.
    assert!(folder.join("push-wan.json").exists(), "it moved");
    assert!(!folder.join("state").exists(), "the state folder was made");
    let _ = std::fs::remove_dir_all(&folder);
}
