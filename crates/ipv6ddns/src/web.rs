//! The web server: the report at `/` and `/status.txt`, `/status.json`, `/healthz`,
//! `/nic/update`, where a router sends the addresses of a push source, and `/push/<source>`,
//! where a script puts them.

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
/// How many connections are open at once: past it, one more is closed unanswered.
const CONNECTIONS: usize = 512;

/// Serves the connections of a socket, until `stop`.
pub async fn serve(
    listener: TcpListener,
    state: State,
    allow: Option<crate::dns::Allow>,
    stop: CancellationToken,
) {
    let open = std::sync::Arc::new(tokio::sync::Semaphore::new(CONNECTIONS));
    loop {
        let stream = tokio::select! {
            () = stop.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok(accepted) => accepted,
                Err(error) => {
                    debug!(%error, "a connection to the web server was not accepted");
                    if !crate::dns::after_failed_accept(&stop).await {
                        return;
                    }
                    continue;
                }
            },
        };
        let (stream, from) = stream;
        let Ok(permit) = std::sync::Arc::clone(&open).try_acquire_owned() else {
            continue;
        };
        // The clients outside those written are refused.
        let refused = allow
            .as_ref()
            .is_some_and(|allow| !crate::dns::allows(allow, from.ip()));
        let state = state.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let _permit = permit;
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
    if let Some(name) = request.uri().path().strip_prefix(crate::push::PUT_PREFIX) {
        let name = name.to_string();
        return put(request, state, &name, from).await;
    }
    answer(&request, state)
}

/// The password of an `Authorization` header: a Bearer token, or what follows the first colon
/// of HTTP's basic authentication.
fn password_of<B>(request: &Request<B>) -> Option<String> {
    let (scheme, value) = request
        .headers()
        .get(hyper::header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    if scheme.eq_ignore_ascii_case("bearer") {
        return Some(value.trim().to_string());
    }
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value.trim())
        .ok()?;
    let both = String::from_utf8(bytes).ok()?;
    both.split_once(':')
        .map(|(_, password)| password.to_string())
}

/// A plain answer of the push endpoints: never cached, and with the scheme of a password where
/// one was refused.
fn pushed(status: u16, kind: &'static str, body: String) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::from(body)));
    *response.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST);
    let headers = response.headers_mut();
    headers.insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static(kind),
    );
    headers.insert(
        hyper::header::CACHE_CONTROL,
        hyper::header::HeaderValue::from_static("no-store"),
    );
    if status == 401 {
        headers.insert(
            hyper::header::WWW_AUTHENTICATE,
            hyper::header::HeaderValue::from_static(
                "Bearer realm=\"ipv6ddns\", Basic realm=\"ipv6ddns\"",
            ),
        );
    }
    response
}

/// A source's addresses, put whole: PUT with them, one per line, or DELETE to take them away.
async fn put(
    request: Request<Incoming>,
    state: &State,
    name: &str,
    from: std::net::IpAddr,
) -> Response<Full<Bytes>> {
    const JSON: &str = "application/json";
    let error =
        |status: u16, why: &str| pushed(status, JSON, format!("{}\n", json!({ "error": why })));
    let deleting = request.method() == Method::DELETE;
    if !deleting && request.method() != Method::PUT {
        return error(
            405,
            "only PUT, with the addresses, and DELETE are answered here",
        );
    }
    let family = match crate::push::Family::of_query(request.uri().query()) {
        Ok(family) => family,
        Err(why) => return error(400, &why),
    };
    let token = password_of(&request);
    // Read before any password, and so bounded and in time, as an update of /nic/update.
    let body = match tokio::time::timeout(
        READ_WAIT,
        Limited::new(request.into_body(), crate::push::LONGEST).collect(),
    )
    .await
    {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(_)) => {
            return error(
                413,
                "the body is too long: it is the addresses, one per line",
            );
        }
        Err(_) => return error(408, "the body did not come in time"),
    };
    let text = if deleting {
        String::new()
    } else {
        match String::from_utf8(body.to_vec()) {
            Ok(text) => text,
            Err(_) => {
                return error(
                    400,
                    "the body is not text: it is the addresses, one per line",
                );
            }
        }
    };
    let answer = crate::push::put(&state.pushes, name, &text, token.as_deref(), family, from);
    if answer.status == 401 {
        tokio::time::sleep(REFUSED_WAIT).await;
    }
    pushed(answer.status, JSON, answer.body)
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
    // The password of HTTP's basic authentication: what follows the first colon. A Bearer
    // token is no router's, and dyndns2 knows none.
    let basic = request
        .headers()
        .get(hyper::header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.len() > 6 && value[..6].eq_ignore_ascii_case("basic "))
        .then(|| password_of(&request))
        .flatten();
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
    // HEAD is answered as GET: hyper leaves out the body of the answer.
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
                "addresses": status.addresses,
                "networks": status.networks,
                "notes": status.notes,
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
                "last_success_seconds_ago": status.last_success.map(|at| seconds_now().saturating_sub(at)),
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
        .map(|socket| {
            let names: Vec<Value> = socket
                .names
                .iter()
                .map(|(name, covered)| json!({"name": name, "certificate_covers": covered}))
                .collect();
            json!({"listener": socket.listener, "resolver": socket.resolver, "at": socket.told(), "names": names, "default": socket.default})
        })
        .collect();
    let announced: Vec<Value> = state
        .advertising
        .borrow()
        .iter()
        .map(|of| {
            let told: Vec<Value> = of
                .told
                .iter()
                .map(|dnr| json!({"priority": dnr.priority, "name": dnr.name, "addresses": dnr.addresses, "alpn": dnr.alpn, "port": dnr.port, "dohpath": dnr.dohpath}))
                .collect();
            let last = of.last.and_then(|at| at.duration_since(std::time::UNIX_EPOCH).ok());
            json!({
                "listener": of.listener,
                "interface": of.interface,
                "told": told,
                "sent": of.sent,
                "last_sent_seconds_ago": last.map(|at| seconds_now().saturating_sub(at.as_secs())),
                "solicited": of.solicited,
                "problem": of.problem,
            })
        })
        .collect();
    let guarded = std::sync::Arc::clone(&state.guarded.borrow());
    let wall_ago = |at: std::time::SystemTime| {
        seconds_now().saturating_sub(
            at.duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |at| at.as_secs()),
        )
    };
    let heard = |all: &[discovery::guard::Heard]| -> Vec<Value> {
        all.iter()
            .map(|heard| json!({"from": heard.from, "mac": heard.mac.map(|mac| mac.to_string()), "interface": heard.on, "allowed": heard.allowed, "last_seconds_ago": wall_ago(heard.last)}))
            .collect()
    };
    let guard = json!({
        "enabled": guarded.enabled,
        "learning": guarded.learning,
        "alarms": guarded.alarms.iter().map(|alarm| json!({
            "kind": alarm.kind.name(),
            "subject": alarm.subject,
            "interface": alarm.on,
            "text": alarm.text,
            "active": alarm.active,
            "count": alarm.count,
            "first_seconds_ago": wall_ago(alarm.first),
            "last_seconds_ago": wall_ago(alarm.last),
        })).collect::<Vec<_>>(),
        "routers": heard(&guarded.routers),
        "dhcp_servers": heard(&guarded.dhcp_servers),
        "notify": state.deliveries.now().iter().map(|delivery| json!({
            "to": delivery.told,
            "sent": delivery.sent,
            "given_up": delivery.failed,
            "error": delivery.error,
        })).collect::<Vec<_>>(),
    });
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
    let trace = crate::insight::trace(state, &snapshot);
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
                        "network": snapshot.prefix_of(a.ip).map(|prefix| prefix.network.to_string()),
                        "own": a.own,
                        "temporary": a.temporary,
                        "deprecated": a.deprecated,
                        "types": config::filter::kinds_of(host.mac, a),
                        "taken": crate::insight::taken_json(trace.as_ref(), host.mac, a.ip),
                        "seen": a.records.iter().map(|r| r.origin.to_string()).collect::<Vec<_>>(),
                        "found_by": a.found_by(),
                        "checking": (a.probes > 0).then(|| json!({"asked": a.probes, "of": discovery::PROBES})),
                        "first_seen_seconds_ago": since(a.first_seen()),
                        "expires_in_seconds": a.expires.map(until),
                    })
                })
                .collect();
            let services: Vec<Value> = host
                .services
                .iter()
                .map(|s| {
                    let txt: serde_json::Map<String, Value> = s
                        .service
                        .txt
                        .iter()
                        .map(|(key, value)| (key.clone(), json!(value)))
                        .collect();
                    json!({
                        "type": s.service.kind,
                        "instance": s.service.instance,
                        "port": s.service.port,
                        "host": s.service.target,
                        "txt": txt,
                        "on": s.on.iter().map(|on| on.name()).collect::<Vec<_>>(),
                        "first_seen_seconds_ago": since(s.first_seen),
                        "expires_in_seconds": until(s.expires),
                    })
                })
                .collect();
            json!({"mac": host.mac.to_string(), "maker": discovery::vendor::of(host.mac), "locally_administered": host.mac.is_local(), "names": names, "addresses": addresses, "services": services})
        })
        .collect();
    let warnings: Vec<Value> = state
        .events
        .warnings()
        .iter()
        .map(|warning| json!({"text": warning.text(), "since": crate::report::date(warning.at)}))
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
            json!({"at": crate::report::date(event.at), "mood": mood, "text": event.text()})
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
        "announced": announced,
        "guard": guard,
        "homeassistant": state.device.as_ref().map(|server| json!({
            "name": server.device.name,
            "mac": server.device.mac,
            "has_key": server.key.read().unwrap_or_else(std::sync::PoisonError::into_inner).is_some(),
            "connected": state.home_assistant.as_ref().is_some_and(|connected| *connected.borrow()),
        })),
        "certificates": certificates,
        "tasks": crate::insight::tasks_json(state, &snapshot),
        "traffic": traffic(state),
        "networks": crate::report::networks_json(&snapshot, now),
        "hosts": hosts,
    })
}

/// Reads `stream` to its end on the paused clock, moving the clock a second at a time up to
/// `limit`, with real time between the steps: a jump straight to the limit could pass before a
/// server on a loaded machine took the connection or read it. `None` past the limit.
#[cfg(test)]
pub(crate) async fn read_on_a_paused_clock(
    stream: &mut (impl tokio::io::AsyncRead + Unpin),
    limit: std::time::Duration,
) -> Option<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let mut answer = Vec::new();
    let mut gone = std::time::Duration::ZERO;
    {
        let read = stream.read_to_end(&mut answer);
        tokio::pin!(read);
        loop {
            // A blocking task in flight keeps the paused clock from jumping by itself.
            let step = tokio::task::spawn_blocking(|| {
                std::thread::sleep(std::time::Duration::from_millis(5));
            });
            tokio::select! {
                _ = &mut read => break,
                _ = step => {}
            }
            if gone >= limit {
                return None;
            }
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            gone += std::time::Duration::from_secs(1);
        }
    }
    Some(answer)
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
        let answer = read_on_a_paused_clock(&mut client, READ_WAIT * 3)
            .await
            .expect("a stalled client is let go");
        stop.cancel();
        server.await.unwrap();
        String::from_utf8_lossy(&answer).into_owned()
    }

    #[tokio::test]
    async fn the_web_server_has_so_many_connections_at_once_at_the_most() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve(listener, State::empty(), None, stop.clone()));
        let mut open = Vec::new();
        for _ in 0..CONNECTIONS {
            open.push(tokio::net::TcpStream::connect(address).await.unwrap());
        }
        // One past them is closed unanswered; the others are answered.
        let mut past = tokio::net::TcpStream::connect(address).await.unwrap();
        let _ = past
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n")
            .await;
        let mut answer = Vec::new();
        let _ = past.read_to_end(&mut answer).await;
        assert!(answer.is_empty(), "{}", String::from_utf8_lossy(&answer));
        let first = &mut open[0];
        first
            .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        first.read_to_end(&mut answer).await.unwrap();
        assert!(
            answer.starts_with(b"HTTP/1.1 "),
            "{}",
            String::from_utf8_lossy(&answer)
        );
        stop.cancel();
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

    /// A state with the push source `wan`, of the password `s3cret`.
    fn with_push(of: &str) -> State {
        let folder = std::env::temp_dir().join(format!("ipv6ddns-web-{of}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let settings = serde_json::from_value(json!({"password": "s3cret"})).unwrap();
        let (tx, _) = tokio::sync::watch::channel(sources::Status::default());
        let push = sources::Push::new(
            "wan",
            &settings,
            &folder,
            tx,
            std::sync::Arc::new(tokio::sync::Notify::new()),
        )
        .unwrap();
        let mut state = State::empty();
        state.pushes.insert("wan".into(), push);
        state
    }

    /// A web server of that state, until the token is cancelled.
    async fn server(
        state: State,
        allow: Option<Vec<values::Prefix>>,
    ) -> (std::net::SocketAddr, CancellationToken) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        tokio::spawn(serve(
            listener,
            state,
            allow.map(|allow| std::sync::Arc::new(allow.into())),
            stop.clone(),
        ));
        (address, stop)
    }

    /// Sends a request, which closes the connection, and reads its whole answer.
    async fn ask(address: std::net::SocketAddr, sent: &[u8]) -> String {
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        // A body the server refuses may not be read whole: the answer is what counts.
        let _ = client.write_all(sent).await;
        let mut answer = Vec::new();
        let _ = client.read_to_end(&mut answer).await;
        String::from_utf8_lossy(&answer).into_owned()
    }

    fn post(body: &str, headers: &str) -> Vec<u8> {
        format!(
            "POST /nic/update?hostname=wan HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{headers}Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn basic(both: &str) -> String {
        format!(
            "Authorization: Basic {}\r\n",
            base64::engine::general_purpose::STANDARD.encode(both)
        )
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_too_long_is_refused_before_the_password() {
        let state = with_push("long");
        let pushes = state.pushes.clone();
        let (address, stop) = server(state, None).await;
        let long = format!("myip=198.51.100.5&x={}", "a".repeat(crate::push::LONGEST));
        let answer = ask(address, &post(&long, "")).await;
        assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
        assert!(pushes["wan"].addresses().is_empty());
        // What a router sends is far shorter.
        let answer = ask(address, &post("myip=198.51.100.5", &basic("router:s3cret"))).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn the_body_of_a_post_is_read_with_the_url() {
        let state = with_push("post");
        let pushes = state.pushes.clone();
        let (address, stop) = server(state, None).await;
        let answer = ask(address, &post("myip=198.51.100.5&password=s3cret", "")).await;
        assert!(
            answer.starts_with("HTTP/1.1 200") && answer.ends_with("\r\n\r\ngood 198.51.100.5\n"),
            "{answer}"
        );
        assert_eq!(
            pushes["wan"].addresses(),
            ["198.51.100.5".parse().unwrap()].into()
        );
        let answer = ask(address, &post("myip=%zz&password=s3cret", "")).await;
        assert!(
            answer.starts_with("HTTP/1.1 400") && answer.ends_with("\r\n\r\n911\n"),
            "{answer}"
        );
        stop.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn the_password_is_what_follows_the_first_colon_of_basic() {
        let (address, stop) = server(with_push("basic"), None).await;
        let answer = ask(address, &post("myip=198.51.100.5", &basic("anyone:s3cret"))).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        let lower = answer.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: text/plain") && lower.contains("cache-control: no-store"),
            "{answer}"
        );
        let answer = ask(address, &post("myip=198.51.100.5", &basic("a:b:s3cret"))).await;
        assert!(
            answer.starts_with("HTTP/1.1 401") && answer.ends_with("\r\n\r\nbadauth\n"),
            "{answer}"
        );
        assert!(
            answer
                .to_ascii_lowercase()
                .contains("www-authenticate: basic realm=\"ipv6ddns\"\r\n"),
            "{answer}"
        );
        stop.cancel();
    }

    #[tokio::test]
    async fn a_client_outside_those_allowed_is_refused() {
        let get = b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        let (address, stop) =
            server(State::empty(), Some(vec!["192.0.2.0/24".parse().unwrap()])).await;
        let answer = ask(address, get).await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        stop.cancel();
        let (address, stop) =
            server(State::empty(), Some(vec!["127.0.0.0/8".parse().unwrap()])).await;
        let answer = ask(address, get).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        stop.cancel();
        // A link-local client is told by its address: its scope is no part of it.
        let link: crate::dns::Clients = vec!["fe80::/10".parse().unwrap()].into();
        let scoped: std::net::SocketAddrV6 = "[fe80::1%2]:80".parse().unwrap();
        assert!(crate::dns::allows(&link, (*scoped.ip()).into()));
        assert!(!crate::dns::allows(&link, "2001:db8::1".parse().unwrap()));
    }

    // In the clock's own time: the request must be read before the stop.
    #[tokio::test]
    async fn a_stop_answers_what_is_being_answered_and_lets_go_of_the_rest() {
        let (address, stop) = server(with_push("stop"), None).await;
        // Open, and asking nothing.
        let mut idle = tokio::net::TcpStream::connect(address).await.unwrap();
        // A refused password waits for its answer: it is being answered at the stop.
        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(&post("myip=198.51.100.5", &basic("router:guess")))
            .await
            .unwrap();
        tokio::time::sleep(REFUSED_WAIT / 2).await;
        stop.cancel();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).await.unwrap();
        let answer = String::from_utf8_lossy(&answer);
        assert!(
            answer.starts_with("HTTP/1.1 401") && answer.ends_with("badauth\n"),
            "{answer}"
        );
        let mut rest = Vec::new();
        tokio::time::timeout(READ_WAIT * 2, idle.read_to_end(&mut rest))
            .await
            .expect("a connection open at the stop is closed")
            .ok();
    }

    fn get<'a>(path: &str, accept: impl Into<Option<&'a str>>) -> Request<()> {
        let mut request = Request::get(path);
        if let Some(accept) = accept.into() {
            request = request.header(hyper::header::ACCEPT, accept);
        }
        request.body(()).unwrap()
    }

    async fn body(response: Response<Full<Bytes>>) -> String {
        String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap()
    }

    fn kind(response: &Response<Full<Bytes>>) -> &str {
        response.headers()[hyper::header::CONTENT_TYPE]
            .to_str()
            .unwrap()
    }

    const BROWSER: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

    #[tokio::test(start_paused = true)]
    async fn each_route_has_its_status_and_its_type() {
        let state = State::empty();
        for (path, accept, status, starts) in [
            ("/", None, 200, "text/plain"),
            ("/", Some(BROWSER), 200, "text/html"),
            ("/", Some("*/*"), 200, "text/plain"),
            ("/", Some("text/html;q=0, text/plain"), 200, "text/plain"),
            ("/", Some("TEXT/HTML; q=0.5"), 200, "text/html"),
            ("/status.txt", None, 200, "text/plain"),
            ("/status.txt", Some(BROWSER), 200, "text/plain"),
            ("/status.json", None, 200, "application/json"),
            ("/healthz", None, 200, "text/plain"),
            ("/metrics", None, 200, "text/plain; version=0.0.4"),
            ("/nothing", None, 404, "text/plain"),
        ] {
            let response = answer(&get(path, accept), &state);
            assert_eq!(response.status(), status, "{path} {accept:?}");
            assert!(
                kind(&response).starts_with(starts),
                "{path} {accept:?}: {}",
                kind(&response)
            );
            let body = body(response).await;
            match path {
                "/status.json" => {
                    serde_json::from_str::<Value>(&body).unwrap();
                }
                "/healthz" => assert_eq!(body, "ok\n"),
                _ => {}
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn healthz_fails_while_a_resolver_listens_on_nothing() {
        let config = config::load(
            "listeners:\n  lan:\n    listen:\n      - dns://127.0.0.1:5300\nresolvers:\n  lan:\n    listeners:\n      - lan\n    upstream:\n      - 127.0.0.1:1\n",
            &config::Sources::none(),
        )
        .unwrap_or_else(|problems| panic!("{problems:#?}"));
        let runtime = crate::dns::Runtime::new("lan", &config.resolvers["lan"]);
        let mut state = State::empty();
        state.resolvers.insert("lan".into(), runtime.clone());
        let response = answer(&get("/healthz", None), &state);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let said = body(response).await;
        assert!(said.contains("the resolver lan is not serving"), "{said}");
        runtime.set_sockets(1);
        let response = answer(&get("/healthz", None), &state);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(body(response).await, "ok\n");
    }

    #[tokio::test(start_paused = true)]
    async fn no_secret_of_the_configuration_is_shown() {
        let text = r"
plugins:
  router:
    type: linux
    address: 192.168.1.1
    username: root
    password: pl4ginpass
    host_key: SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8
sources:
  script:
    type: push
    password: pushp4ssword
  web:
    type: http
    urls:
      - https://us3r:p4ssword@ip.example/?token=urlt0ken
zones:
  public:
    provider: cloudflare
    token: pr0vidertoken
    zone: example.com
tasks:
  web:
    sources:
      - script
      - web
    names:
      public:
        - www
";
        let config = config::load(text, &config::Sources::none())
            .unwrap_or_else(|problems| panic!("{problems:#?}"));
        let mut state = State::empty();
        state.config = Some(std::sync::Arc::new(config));
        let mut shown = Vec::new();
        for (path, accept) in [
            ("/", None),
            ("/", Some(BROWSER)),
            ("/status.txt", None),
            ("/status.json", None),
            ("/metrics", None),
        ] {
            shown.push(body(answer(&get(path, accept), &state)).await);
        }
        for said in &shown {
            for secret in [
                "pl4ginpass",
                "pushp4ssword",
                "us3r",
                "p4ssword",
                "urlt0ken",
                "pr0vidertoken",
            ] {
                assert!(!said.contains(secret), "{secret} in\n{said}");
            }
        }
        // The sections have a blank line between them.
        assert!(shown[0].contains("\n\nConfig:\n"), "{}", shown[0]);
        assert!(shown[0].contains("Tasks:"), "{}", shown[0]);
    }

    #[tokio::test]
    async fn the_health_is_bad_while_a_resolver_has_no_socket_open() {
        let config = config::load(
            "listeners:\n  lan:\n    listen:\n      - dns://192.168.1.2\nresolvers:\n  lan:\n    listeners:\n      - lan\n    upstream: 127.0.0.1:1\n",
            &config::Sources::none(),
        )
        .unwrap();
        let runtime = crate::dns::Runtime::new("lan", &config.resolvers["lan"]);
        let mut state = State::empty();
        state
            .resolvers
            .insert("lan".into(), std::sync::Arc::clone(&runtime));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let stop = CancellationToken::new();
        let server = tokio::spawn(serve(listener, state, None, stop.clone()));
        let health = || async {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            client
                .write_all(b"GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut answer = Vec::new();
            client.read_to_end(&mut answer).await.unwrap();
            String::from_utf8_lossy(&answer).into_owned()
        };
        let answer = health().await;
        assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
        assert!(
            answer.ends_with(
                "the resolver lan is not serving: none of its addresses is listened on\n"
            ),
            "{answer}"
        );
        runtime.set_sockets(1);
        let answer = health().await;
        assert!(
            answer.starts_with("HTTP/1.1 200") && answer.ends_with("\r\n\r\nok\n"),
            "{answer}"
        );
        stop.cancel();
        server.await.unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_script_puts_the_addresses_with_its_token() {
        let state = with_push("put");
        let pushes = state.pushes.clone();
        let (address, stop) = server(state, None).await;
        let put = |method: &str, path: &str, body: &str, auth: &str| {
            format!(
                "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n{auth}Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        };
        let bearer = "Authorization: Bearer s3cret\r\n";
        let answer = ask(
            address,
            &put("PUT", "/push/wan", "198.51.100.5\n2001:db8::5\n", bearer),
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(
            answer.contains("application/json") && answer.contains("\"changed\":true"),
            "{answer}"
        );
        assert_eq!(pushes["wan"].addresses().len(), 2);
        // Basic, as curl -u sends it, and one family.
        let answer = ask(
            address,
            &put("PUT", "/push/wan?family=6", "", &basic("script:s3cret")),
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert_eq!(pushes["wan"].addresses().len(), 1);
        // A wrong token, waited for, and told how to send one.
        let answer = ask(
            address,
            &put(
                "PUT",
                "/push/wan",
                "198.51.100.6",
                "Authorization: Bearer guess\r\n",
            ),
        )
        .await;
        assert!(answer.starts_with("HTTP/1.1 401"), "{answer}");
        assert!(
            answer
                .to_ascii_lowercase()
                .contains("www-authenticate: bearer"),
            "{answer}"
        );
        // GET, as of a browser, puts nothing.
        let answer = ask(address, &put("GET", "/push/wan", "", bearer)).await;
        assert!(answer.starts_with("HTTP/1.1 405"), "{answer}");
        // DELETE takes them all away, whatever its body.
        let answer = ask(address, &put("DELETE", "/push/wan", "198.51.100.6", bearer)).await;
        assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        assert!(pushes["wan"].addresses().is_empty());
        stop.cancel();
    }
}
