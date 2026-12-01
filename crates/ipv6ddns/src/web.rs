//! The web server: `/status.json`, which says everything the program knows, and `/healthz`.

use std::convert::Infallible;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::app::State;

/// What an error of a provider is said as, where anyone who reaches the web server reads it:
/// a provider's own words can have what is no one else's to see.
const HIDDEN: &str = "it failed: the log says why";

/// Serves the connections of a socket, until `stop`.
pub async fn serve(listener: TcpListener, state: State, stop: CancellationToken) {
    loop {
        let stream = tokio::select! {
            () = stop.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => stream,
                Err(error) => {
                    debug!(%error, "a connection to the web server was not accepted");
                    continue;
                }
            },
        };
        let state = state.clone();
        let stop = stop.clone();
        tokio::spawn(async move {
            let service = service_fn(move |request: Request<Incoming>| {
                let state = state.clone();
                async move { Ok::<_, Infallible>(answer(&request, &state)) }
            });
            let connection = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service);
            tokio::pin!(connection);
            tokio::select! {
                _ = &mut connection => {}
                () = stop.cancelled() => {
                    // What is being answered is answered, and nothing after it.
                    connection.as_mut().graceful_shutdown();
                    let _ = connection.await;
                }
            }
        });
    }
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
        "/healthz" => reply(StatusCode::OK, "text/plain; charset=utf-8", "ok\n".into()),
        _ => reply(
            StatusCode::NOT_FOUND,
            "text/plain; charset=utf-8",
            "there is /status.json and /healthz\n".into(),
        ),
    }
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
                        "written": n.written,
                        "error": n.error.as_ref().map(|_| HIDDEN),
                        "updated_seconds_ago": n.updated.map(since),
                        "next_update_in_seconds": n.due.map(until),
                    })
                })
                .collect();
            let value = json!({
                "provider": provider,
                "zone": status.zone,
                "error": status.error.as_ref().map(|_| HIDDEN),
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
                "error": status.error.as_ref().map(|_| HIDDEN),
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
                "asked": status.asked,
                "failed": status.failed,
                "error": status.error.as_ref().map(|_| HIDDEN),
            });
            (name.clone(), value)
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
    json!({
        "version": env!("CARGO_PKG_VERSION"),
        "zones": zones,
        "plugins": plugins,
        "sources": sources,
        "hosts": hosts,
    })
}
