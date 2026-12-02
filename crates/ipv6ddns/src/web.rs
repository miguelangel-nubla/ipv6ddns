//! The web server: the report at `/` and `/status.txt`, `/status.json`, `/healthz`, and
//! `/nic/update`, where a router sends the addresses of a push source.

use std::convert::Infallible;

use base64::Engine;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::app::State;

/// How long a client has to send the headers of a request, or the body of an update, and how
/// long a stop waits for what is being answered: a stalled client holds no task forever.
const READ_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Serves the connections of a socket, until `stop`.
pub async fn serve(
    listener: TcpListener,
    state: State,
    allow: Option<std::sync::Arc<Vec<values::Prefix>>>,
    stop: CancellationToken,
) {
    loop {
        let stream = tokio::select! {
            () = stop.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    debug!(%error, "a connection to the web server was not accepted");
                    continue;
                }
            },
        };
        let (stream, from) = stream;
        // The clients outside those written are refused.
        let refused = allow
            .as_ref()
            .is_some_and(|allow| !crate::dns::allows(allow, from.ip()));
        let state = state.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(respond(request, &state, from.ip(), refused).await) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(READ_WAIT)
                .serve_connection(TokioIo::new(stream), service);
            tokio::pin!(connection);
            tokio::select! {
                _ = &mut connection => {}
                () = stop.cancelled() => {
                    // What is being answered is answered, and nothing after it.
                    connection.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(READ_WAIT, connection).await;
                }
            }
        });
    }
}

/// Answers a request of the web server. `refused` is whether its client is outside those the
/// web server answers there.
pub async fn respond(
    request: Request<Incoming>,
    state: &State,
    from: std::net::IpAddr,
    refused: bool,
) -> Response<Full<Bytes>> {
    if refused {
        let mut response = Response::new(Full::new(Bytes::from(
            "this address is none the web server answers\n",
        )));
        *response.status_mut() = StatusCode::FORBIDDEN;
        return response;
    }
    if request.uri().path() == crate::push::PATH {
        return update(request, state, from).await;
    }
    answer(&request, state)
}

/// How long a refused password waits for its answer: it slows guessing.
const REFUSED_WAIT: std::time::Duration = std::time::Duration::from_secs(1);

/// An update of a push source: its parameters are those of the URL, and of the body of a POST.
async fn update(
    request: Request<Incoming>,
    state: &State,
    from: std::net::IpAddr,
) -> Response<Full<Bytes>> {
    let reply = |status: u16, body: String| {
        let mut response = Response::new(Full::new(Bytes::from(body)));
        *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
        let headers = response.headers_mut();
        headers.insert(
            hyper::header::CONTENT_TYPE,
            hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        headers.insert(
            hyper::header::CACHE_CONTROL,
            hyper::header::HeaderValue::from_static("no-store"),
        );
        if status == 401 {
            headers.insert(
                hyper::header::WWW_AUTHENTICATE,
                hyper::header::HeaderValue::from_static("Basic realm=\"ipv6ddns\""),
            );
        }
        response
    };
    if ![Method::GET, Method::POST].contains(request.method()) {
        return reply(405, "911\n".into());
    }
    // The password of HTTP's basic authentication: what follows the first colon.
    let basic = request
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .and_then(|(_, encoded)| {
            base64::engine::general_purpose::STANDARD
                .decode(encoded.trim())
                .ok()
        })
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .and_then(|both| {
            both.split_once(':')
                .map(|(_, password)| password.to_string())
        });
    let mut params: Vec<(String, String)> =
        url::form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
            .into_owned()
            .collect();
    // Read before any password, and so bounded: anyone the web server answers can send it.
    // And in time: a body that never ends holds nothing for long.
    match tokio::time::timeout(
        READ_WAIT,
        Limited::new(request.into_body(), crate::push::LONGEST).collect(),
    )
    .await
    {
        Ok(Ok(body)) => params.extend(url::form_urlencoded::parse(&body.to_bytes()).into_owned()),
        Ok(Err(_)) => return reply(413, "911\n".into()),
        Err(_) => return reply(408, "911\n".into()),
    }
    let answer = crate::push::update(&state.pushes, &params, basic.as_deref(), from);
    if answer.status == 401 {
        tokio::time::sleep(REFUSED_WAIT).await;
    }
    reply(answer.status, answer.body)
}

fn answer<B>(request: &Request<B>, state: &State) -> Response<Full<Bytes>> {
    let reply = |status: StatusCode, kind: &str, body: String| {
        let mut response = Response::new(Full::new(Bytes::from(body)));
        *response.status_mut() = status;
        if let Ok(kind) = kind.parse() {
            response
                .headers_mut()
                .insert(hyper::header::CONTENT_TYPE, kind);
        }
        response
    };
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return reply(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            "only GET is answered here\n".into(),
        );
    }
    match request.uri().path() {
        "/status.json" => reply(
            StatusCode::OK,
            "application/json",
            format!("{:#}\n", status(state)),
        ),
        "/healthz" => {
            // A resolver with no socket open answers no one.
            let down: Vec<String> = state
                .resolvers
                .iter()
                .filter(|(_, runtime)| runtime.sockets() == 0)
                .map(|(name, _)| {
                    format!(
                        "the resolver {name} is not serving: none of its addresses is listened on\n"
                    )
                })
                .collect();
            if down.is_empty() {
                reply(StatusCode::OK, "text/plain; charset=utf-8", "ok\n".into())
            } else {
                reply(
                    StatusCode::SERVICE_UNAVAILABLE,
                    "text/plain; charset=utf-8",
                    down.concat(),
                )
            }
        }
        "/metrics" => reply(
            StatusCode::OK,
            "text/plain; version=0.0.4; charset=utf-8",
            crate::metrics::metrics(state),
        ),
        "/status.txt" => reply(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            crate::report::text(&crate::report::report(state)),
        ),
        // A browser gets the page, and anything else, as curl, the same report as text.
        "/" => {
            let browser = request
                .headers()
                .get(hyper::header::ACCEPT)
                .and_then(|value| value.to_str().ok())
                .is_some_and(takes_html);
            let sections = crate::report::report(state);
            if browser {
                reply(
                    StatusCode::OK,
                    "text/html; charset=utf-8",
                    crate::report::page(&sections),
                )
            } else {
                reply(
                    StatusCode::OK,
                    "text/plain; charset=utf-8",
                    crate::report::text(&sections),
                )
            }
        }
        _ => reply(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "there is /, /status.txt, /status.json, /metrics and /healthz\n".into(),
        ),
    }
}

/// Whether an Accept header names HTML, and not with a quality of 0, which refuses it.
fn takes_html(accept: &str) -> bool {
    accept.split(',').any(|range| {
        let mut parts = range.split(';').map(str::trim);
        parts
            .next()
            .is_some_and(|kind| kind.eq_ignore_ascii_case("text/html"))
            && !parts.any(|param| {
                param
                    .split_once('=')
                    .filter(|(key, _)| key.trim().eq_ignore_ascii_case("q"))
                    .and_then(|(_, value)| value.trim().parse::<f32>().ok())
                    .is_some_and(|q| q <= 0.0)
            })
    })
}

fn seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// What the discovery sent and received: of all protocols together, and by interface and
/// protocol, where none is a DNS server, which is reached by no interface of its own.
fn traffic(state: &State) -> Value {
    let report = state.traffic.report();
    let counts = |counts: &discovery::traffic::Counts| {
        json!({
            "sent": counts.sent,
            "received": counts.received,
            "sent_last_minute": counts.last_minute,
            "busiest_second": counts.busiest_second,
        })
    };
    let each: Vec<Value> = report
        .each
        .iter()
        .map(|(on, protocol, of)| {
            let mut value = counts(of);
            value["interface"] = json!(on);
            value["protocol"] = json!(protocol.name());
            value
        })
        .collect();
    json!({"all": counts(&report.all), "each": each})
}

/// Everything the program knows, as JSON. A time is said as the seconds until it, or since it:
/// whoever reads it has another clock.
pub fn status(state: &State) -> Value {
    let now = Instant::now();
    let until = |at: Instant| at.saturating_duration_since(now).as_secs();
    let since = |at: Instant| now.saturating_duration_since(at).as_secs();
    let zones: serde_json::Map<String, Value> = state
        .zones
        .iter()
        .map(|(name, (provider, status))| {
            let status = status.borrow().clone();
            let names: Vec<Value> = status
                .names
                .iter()
                .map(|n| {
                    json!({
                        "name": n.name,
                        "tasks": n.tasks,
                        "addresses": n.wanted,
                        "error": n.error,
                        "updated_seconds_ago": n.updated.map(since),
                        "next_update_in_seconds": n.due.map(until),
                        "next_update_reason": n.waits.map(crate::reconcile::Why::as_str),
                        "writing": n.writing,
                    })
                })
                .collect();
            let value = json!({
                "provider": provider,
                "zone": status.zone,
                "error": status.error,
                "names": names,
            });
            (name.clone(), value)
        })
        .collect();
    let plugins: serde_json::Map<String, Value> = state
        .plugins
        .iter()
        .map(|(name, (kind, status))| {
            let status = status.borrow().clone();
            let value = json!({
                "type": kind,
                "readings": status.readings,
                "neighbors": status.neighbors,
                "leases": status.leases,
                "error": status.error,
            });
            (name.clone(), value)
        })
        .collect();
    let sources: serde_json::Map<String, Value> = state
        .sources
        .iter()
        .map(|(name, (kind, status))| {
            let status = status.borrow().clone();
            let value = json!({
                "type": kind,
                "addresses": status.addresses,
                "prefix": status.prefix,
                "asked": status.asked,
                "failed": status.failed,
                "error": status.error,
                "waiting_for": status.waiting.as_ref().map(|waiting| &waiting.what),
                "waiting_seconds": status.waiting.as_ref().map(|waiting| seconds_now().saturating_sub(waiting.since)),
            });
            (name.clone(), value)
        })
        .collect();
    let resolvers: serde_json::Map<String, Value> = state
        .resolvers
        .iter()
        .map(|(name, runtime)| (name.clone(), runtime.status()))
        .collect();
    let blocklists: serde_json::Map<String, Value> = state
        .blocklists
        .iter()
        .map(|(name, loaded)| {
            let loaded = loaded.borrow().clone();
            let seconds = seconds_now();
            let value = json!({
                "names": loaded.list.len(),
                "bytes": loaded.list.bytes(),
                "unreadable": loaded.list.unreadable,
                "last_success_seconds_ago": loaded.last_success.map(|at| seconds.saturating_sub(at)),
                "last_refresh_seconds_ago": loaded.last_refresh.map(|at| seconds.saturating_sub(at)),
                "next_refresh_in_seconds": loaded.next_refresh.map(|at| at.saturating_sub(seconds)),
                "error": loaded.last_error,
            });
            (name.clone(), value)
        })
        .collect();
    let listening: Vec<Value> = state
        .listening()
        .iter()
        .map(|socket| json!({"listener": socket.listener, "resolver": socket.resolver, "at": socket.told()}))
        .collect();
    let certificates: serde_json::Map<String, Value> = state
        .certificates
        .iter()
        .map(|certificate| {
            let failed = certificate.error.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            let getting = certificate.getting.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
            let shown = certificate.shown();
            let value = json!({
                "names": certificate.names(),
                "not_after": shown.as_ref().map(|shown| crate::report::date(shown.not_after)),
                "expires_in_seconds": shown.as_ref().map(|shown| shown.not_after - i64::try_from(seconds_now()).unwrap_or(i64::MAX)),
                "error": failed.or(getting.error),
                "acme": certificate.is_got(),
                "next_attempt_in_seconds": getting.next_attempt.map(|at| at.saturating_sub(seconds_now())),
            });
            (certificate.name.clone(), value)
        })
        .collect();
    let snapshot = state.hosts.now();
    let hosts: Vec<Value> = snapshot
        .hosts
        .values()
        .map(|host| {
            let names: Vec<Value> = host
                .names
                .values()
                .map(|n| json!({"name": n.name.as_str(), "said_by": n.said.iter().map(|s| s.origin.to_string()).collect::<Vec<_>>(), "expires_in_seconds": until(n.expires)}))
                .collect();
            let addresses: Vec<Value> = host
                .addresses
                .values()
                .map(|a| {
                    json!({
                        "address": a.ip,
                        "own": a.own,
                        "temporary": a.temporary,
                        "seen": a.records.iter().map(|r| r.origin.to_string()).collect::<Vec<_>>(),
                        "first_seen_seconds_ago": since(a.first_seen()),
                        "expires_in_seconds": a.expires.map(until),
                    })
                })
                .collect();
            json!({"mac": host.mac.to_string(), "names": names, "addresses": addresses})
        })
        .collect();
    let warnings: Vec<Value> = state
        .events
        .warnings()
        .iter()
        .map(|warning| json!({"text": warning.text, "since": crate::report::date(warning.at)}))
        .collect();
    let events: Vec<Value> = state
        .events
        .recent()
        .iter()
        .map(|event| {
            let mood = match event.mood {
                crate::report::Mood::Plain => "info",
                crate::report::Mood::Works => "works",
                crate::report::Mood::Waits => "waits",
                crate::report::Mood::Fails => "fails",
            };
            json!({"at": crate::report::date(event.at), "mood": mood, "text": event.text})
        })
        .collect();
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "warnings": warnings,
        "events": events,
        "zones": zones,
        "plugins": plugins,
        "sources": sources,
        "resolvers": resolvers,
        "blocklists": blocklists,
        "listeners": listening,
        "homeassistant": state.device.as_ref().map(|server| json!({
            "name": server.device.name,
            "mac": server.device.mac,
            "has_key": server.key.read().unwrap_or_else(std::sync::PoisonError::into_inner).is_some(),
            "connected": state.home_assistant.as_ref().is_some_and(|connected| *connected.borrow()),
        })),
        "certificates": certificates,
        "traffic": traffic(state),
        "hosts": hosts,
    })
}

#[cfg(test)]
mod tests {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    /// Sends `sent` to a web server and reads what it answers, until it closes.
    async fn stalled(sent: &[u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let server = tokio::spawn(serve(listener, State::empty(), None, stop.clone()));
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client.write_all(sent).await.unwrap();
        let mut answer = Vec::new();
        tokio::time::timeout(READ_WAIT * 3, client.read_to_end(&mut answer))
            .await
            .expect("a stalled client is let go")
            .ok();
        stop.cancel();
        server.await.unwrap();
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_whose_headers_never_end_is_let_go() {
        stalled(b"GET / HTTP/1.1\r\nHost: x\r\n").await;
    }

    #[tokio::test(start_paused = true)]
    async fn an_update_whose_body_never_ends_is_let_go() {
        let answer = stalled(
            b"POST /nic/update HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: 100\r\n\r\nhost",
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 408"), "{answer}");
    }
}
