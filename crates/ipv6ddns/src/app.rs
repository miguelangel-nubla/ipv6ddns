//! The program, whole: the discovery, the records every name should have, a task for each
//! zone, and the web server.

use std::sync::Arc;
use std::time::Duration;

use config::Config;
use discovery::{Discovery, Hosts};
use indexmap::IndexMap;
use tokio::net::TcpListener;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::desired::{Desired, Given, desired};
use crate::zone::{Zone, ZoneStatus};

/// How long the tasks are waited for at a stop.
const STOP: Duration = Duration::from_secs(30);

/// What the report shows: where each part of the program publishes its state.
#[derive(Clone)]
pub struct State {
    pub hosts: Hosts,
    /// Each zone by the name the configuration calls it, with its provider's name.
    pub zones: IndexMap<String, (&'static str, watch::Receiver<Arc<ZoneStatus>>)>,
    /// Each plugin by its name, with its type.
    pub plugins: IndexMap<String, (&'static str, watch::Receiver<plugins::Status>)>,
    /// The sources, each with its type and how it is doing.
    pub sources: IndexMap<String, (&'static str, watch::Receiver<sources::Status>)>,
    /// Told to write every name again now.
    pub update_now: Arc<Notify>,
}

/// Runs the configuration until `stop` is cancelled. It fails at once when something it needs
/// can't be had, as a socket: nothing runs then.
pub async fn run(config: Config, stop: CancellationToken) -> Result<(), String> {
    // The sockets first: an address that can't be listened on stops the start, with nothing
    // started.
    let mut listeners = Vec::new();
    for address in config.web.iter().flat_map(|web| &web.listen) {
        let listener = TcpListener::bind(address)
            .await
            .map_err(|error| format!("web.listen: {address} can't be listened on: {error}"))?;
        listeners.push(listener);
    }
    let http = providers::Http::new()?;
    let mut providers = Vec::new();
    for (name, zone) in &config.zones {
        providers.push(
            zone.settings
                .build(&http)
                .map_err(|error| format!("zones.{name}.{error}"))?,
        );
    }
    let mut sources = Vec::new();
    for (name, plugin) in &config.plugins {
        let source = plugin
            .settings
            .source(name)
            .map_err(|error| format!("plugins.{name}: {error}"))?;
        sources.push(source);
    }
    let mut sources = sources.into_iter();
    let mut asked = Vec::new();
    for (name, source) in &config.sources {
        asked.push(
            source
                .settings
                .source(&source.folder)
                .map_err(|error| format!("sources.{name}: {error}"))?,
        );
    }
    let discovery = Discovery::start(config.discovery.clone(), stop.clone())
        .map_err(|error| error.to_string())?;

    let mut tasks = JoinSet::new();
    let (desired_tx, desired_rx) = watch::channel(Arc::new(Desired::default()));
    let update_now = Arc::new(Notify::new());
    let mut zones = IndexMap::new();
    for ((name, zone), provider) in config.zones.iter().zip(providers) {
        let (status_tx, status_rx) = watch::channel(Arc::new(ZoneStatus::default()));
        zones.insert(name.clone(), (zone.settings.provider(), status_rx));
        let zone = Zone {
            key: name.clone(),
            provider,
            debounce: zone.debounce,
            retry: zone.retry,
            desired: desired_rx.clone(),
            status: status_tx,
            update_now: Arc::clone(&update_now),
        };
        tasks.spawn(crate::zone::run(zone, stop.clone()));
    }
    let mut plugin_states = IndexMap::new();
    for (name, plugin) in &config.plugins {
        let kind = plugin.settings.kind();
        let (status_tx, status_rx) = watch::channel(plugins::Status::default());
        plugin_states.insert(name.clone(), (kind, status_rx));
        let Some(source) = sources.next() else {
            continue;
        };
        tasks.spawn(plugins::run(
            source,
            discovery::Reporter::plugin(name, kind),
            plugin.every,
            discovery.reports.clone(),
            status_tx,
            stop.clone(),
        ));
    }
    let mut source_states = IndexMap::new();
    let given_changed = Arc::new(Notify::new());
    for ((name, source), asks) in config.sources.iter().zip(asked) {
        let (status_tx, status_rx) = watch::channel(sources::Status::default());
        source_states.insert(name.clone(), (source.settings.kind(), status_rx));
        tasks.spawn(sources::run(
            name.clone(),
            asks,
            source.settings.every(),
            source.settings.lifetime(),
            status_tx,
            Arc::clone(&given_changed),
            stop.clone(),
        ));
    }
    let state = State {
        hosts: discovery.hosts.clone(),
        plugins: plugin_states,
        sources: source_states,
        zones,
        update_now,
    };
    for listener in listeners {
        if let Ok(address) = listener.local_addr() {
            info!(%address, "the web server listens");
        }
        tasks.spawn(crate::web::serve(listener, state.clone(), stop.clone()));
    }
    tasks.spawn(follow(
        config,
        discovery.hosts.clone(),
        state.sources.clone(),
        given_changed,
        desired_tx,
        stop.clone(),
    ));
    if state.zones.is_empty() {
        info!("there are no zones: ipv6ddns discovers the hosts, and writes no name");
    }

    stop.cancelled().await;
    let all = async {
        discovery.stopped().await;
        while tasks.join_next().await.is_some() {}
    };
    if timeout(STOP, all).await.is_err() {
        warn!("not everything stopped within {STOP:?}: ipv6ddns ends all the same");
    }
    Ok(())
}

/// Keeps the records every name should have as the hosts are, and as the sources give:
/// computed again when a host, an address, a record or a name comes or goes, or a source's
/// addresses change, and told when they differ.
async fn follow(
    config: Config,
    mut hosts: Hosts,
    sources: IndexMap<String, (&'static str, watch::Receiver<sources::Status>)>,
    given_changed: Arc<Notify>,
    desired_tx: watch::Sender<Arc<Desired>>,
    stop: CancellationToken,
) {
    let mut snapshot = hosts.now();
    loop {
        let given: Given = sources
            .iter()
            .map(|(name, (_, status))| (name.clone(), status.borrow().addresses.clone()))
            .collect();
        let now = desired(&config, &snapshot, &given);
        desired_tx.send_if_modified(|current| {
            let changed = **current != now;
            if changed {
                *current = Arc::new(now);
            }
            changed
        });
        tokio::select! {
            () = stop.cancelled() => return,
            () = given_changed.notified() => {}
            next = hosts.changed_since(snapshot.generation) => match next {
                Some(next) => snapshot = next,
                None => return,
            },
        }
    }
}
