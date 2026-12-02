//! The program whole, against a real kernel: a host at the other end of a veth pair, in a
//! namespace of its own, and a DNS server that keeps what it is told. They need Linux, root
//! and iproute2: `tools/live-test.sh` runs them.
#![cfg(all(target_os = "linux", feature = "live"))]
// Helpers of tests, outside a test function, where clippy.toml already allows it.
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

/// A link of this machine with one host at its other end, in a namespace of its own.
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

    /// What the host on the other side is answered by the resolver at this machine's address
    /// of the network: the lines of dig, sorted.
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
                                    .map(|ip| serde_json::json!({"type": "AAAA", "ttl": 300, "disabled": false, "rData": {"ipAddress": ip}}))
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

    // The host is found, and its names have its address: not its link-local one.
    until_records(&records, "nas.lan", &["2001:db8:e2e::2"]).await;
    until_records(&records, "*.nas.lan", &["2001:db8:e2e::2"]).await;
    // The resolver answers the host on the network, at this machine's address there, with
    // the same name: it is asked from the other side, over UDP and over TCP.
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
    // This machine's own, by a template.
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

    // It takes another address: the name has both.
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
    // A client of another network is answered too: without an allow, every client that
    // reaches the resolver is.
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
