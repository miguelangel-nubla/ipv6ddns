//! The program, whole: the discovery, the records every name should have, a task for each
//! zone, and the web server.

use std::sync::Arc;
use std::time::Duration;

use config::Config;
use discovery::{Discovery, Hosts};
use indexmap::IndexMap;
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::desired::{Desired, desired};
use crate::dns::Runtime;
use crate::zone::{Zone, ZoneStatus};

/// How long the tasks are waited for at a stop.
const STOP: Duration = Duration::from_secs(30);

/// What the report shows: where each part of the program publishes its state.
#[derive(Clone)]
pub struct State {
    pub hosts: Hosts,
    /// What the discovery sent and received.
    pub traffic: discovery::Traffic,
    /// What router advertisements tell of the encrypted DNS on each interface.
    pub advertising: watch::Receiver<Arc<Vec<discovery::Advertising>>>,
    /// The guard's alarms, and the routers and DHCP servers it heard.
    pub guarded: watch::Receiver<Arc<discovery::guard::Guarded>>,
    /// How the sending of the alarms to each target goes.
    pub deliveries: crate::alerts::Deliveries,
    /// When the program started.
    pub started: tokio::time::Instant,
    /// Each zone by the name the configuration calls it, with its provider's name.
    pub zones: IndexMap<String, (&'static str, watch::Receiver<Arc<ZoneStatus>>)>,
    /// Each plugin by its name, with its type.
    pub plugins: IndexMap<String, (&'static str, watch::Receiver<plugins::Status>)>,
    /// The sources, each with its type and how it is doing.
    pub sources: IndexMap<String, (&'static str, watch::Receiver<sources::Status>)>,
    /// The push sources, which the web server gives their updates to.
    pub pushes: IndexMap<String, Arc<sources::Push>>,
    /// How many updates were asked for: see [`State::ask_update`].
    pub update_now: Arc<watch::Sender<u64>>,
    /// The resolvers, each by its name.
    pub resolvers: IndexMap<String, Arc<Runtime>>,
    /// The blocklists, each as it is now.
    pub blocklists: IndexMap<String, watch::Receiver<crate::blocklists::Loaded>>,
    /// The certificates the encrypted entries show.
    pub certificates: Vec<Arc<crate::certs::Cert>>,
    /// The sockets that are open now.
    pub sockets: Arc<std::sync::RwLock<Vec<Socket>>>,
    /// The configuration as it was read: none, of a state made for a test.
    pub config: Option<Arc<Config>>,
    /// The device of Home Assistant: none, without the block.
    pub device: Option<Arc<esphome::Server>>,
    /// Whether a client of the device that has its key is connected.
    pub home_assistant: Option<watch::Receiver<bool>>,
    /// What happened lately, and the warnings.
    pub events: crate::events::Events,
    /// The addresses each task that an `allow` names takes now.
    pub admitted: crate::dns::Admitted,
}

/// A socket that is open: whose it is, and where.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Socket {
    pub listener: String,
    /// Of an encrypted one, the names a client asks to reach its listener there, each with
    /// whether its certificate is for it.
    pub names: Vec<(String, bool)>,
    /// Whether its listener is the one there of a client that asks no name, or one of none.
    pub default: bool,
    /// The resolver it is of: none, of one that is the web server's alone.
    pub resolver: Option<String>,
    pub scheme: &'static str,
    pub at: std::net::SocketAddr,
}

impl Socket {
    /// As an entry is written: `tls://192.168.1.2:853`.
    pub fn told(&self) -> String {
        format!("{}://{}", self.scheme, self.at)
    }
}

impl State {
    /// Asks every zone for a pass of each of its names now. A zone whose provider is being asked
    /// makes it once that is over: the count waits for it.
    pub fn ask_update(&self) {
        self.update_now
            .send_modify(|count| *count = count.wrapping_add(1));
    }

    /// A state with nothing in it: for the servers that are tested alone.
    pub fn empty() -> Self {
        Self {
            hosts: Hosts::none(),
            traffic: discovery::Traffic::new(),
            advertising: watch::channel(Arc::new(Vec::new())).1,
            guarded: watch::channel(Arc::default()).1,
            deliveries: crate::alerts::Deliveries::default(),
            started: tokio::time::Instant::now(),
            zones: IndexMap::new(),
            plugins: IndexMap::new(),
            sources: IndexMap::new(),
            pushes: IndexMap::new(),
            update_now: Arc::new(watch::channel(0).0),
            resolvers: IndexMap::new(),
            blocklists: IndexMap::new(),
            certificates: Vec::new(),
            sockets: Arc::default(),
            config: None,
            device: None,
            home_assistant: None,
            events: crate::events::Events::default(),
            admitted: watch::channel(Arc::default()).1,
        }
    }

    /// The sockets that are open now.
    pub fn listening(&self) -> Vec<Socket> {
        self.sockets
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }
}

/// Runs the configuration until `stop` is cancelled. It fails at once when something it needs
/// can't be had, as a socket: nothing runs then.
pub async fn run(config: Config, stop: CancellationToken) -> Result<(), String> {
    run_with(config, stop, None).await
}

/// The same, and tells the state once everything it needs is had: for what shows it, as the
/// terminal view.
pub async fn run_with(
    config: Config,
    stop: CancellationToken,
    started: Option<tokio::sync::oneshot::Sender<State>>,
) -> Result<(), String> {
    // The sockets first: an address that can't be listened on stops the start, with nothing
    // started.
    let runtimes: IndexMap<String, Arc<Runtime>> = config
        .resolvers
        .iter()
        .map(|(name, settings)| (name.clone(), Runtime::new(name, settings)))
        .collect();
    let bound = crate::listen::bind(&config, &runtimes).await?;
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
        // A push source is not asked: it is given its addresses.
        asked.push(match &source.settings {
            sources::Settings::Push(_) | sources::Settings::HomeAssistant(_) => None,
            settings => Some(
                settings
                    .source()
                    .map_err(|error| format!("sources.{name}: {error}"))?,
            ),
        });
    }
    // What router advertisements tell of the listeners that announce their encrypted DNS: the
    // listeners tell it as they serve.
    let (announcements, announced) = watch::channel(Arc::new(Vec::new()));
    let mut settings = config.discovery.clone();
    if config
        .listeners
        .values()
        .any(|listener| listener.announce.is_some())
    {
        settings.announcements = Some(announced);
    }
    let discovery = Discovery::start(settings, stop.clone()).map_err(|error| error.to_string())?;

    // An error of the start after this returns with the tasks still in the set: its drop
    // aborts them, and main ends with a failure (with --live, the dropped `started` stops it).
    let mut tasks = JoinSet::new();
    let events = crate::events::Events::default();
    let (desired_tx, desired_rx) = watch::channel(Arc::new(Desired::default()));
    // Empty until the discovery finds the tasks' hosts: till then, a task admits no one.
    let (admitted_tx, admitted) = watch::channel(Arc::default());
    let update_now = Arc::new(watch::channel(0).0);
    let mut zones = IndexMap::new();
    // Each zone's provider, for the keys that write challenges there.
    let of_zone: IndexMap<String, Arc<dyn providers::Provider>> = config
        .zones
        .keys()
        .cloned()
        .zip(providers.iter().cloned())
        .collect();
    // A name written before the start is an orphan once the discovery would have found its
    // host again: after its lifetime.
    let orphans_after = [
        config.discovery.table.ipv6,
        config.discovery.table.ipv4,
        config.discovery.table.names,
    ]
    .into_iter()
    .flatten()
    .max()
    .unwrap_or(Duration::from_secs(3600));
    // Each zone's state first: a zone that removes orphans asks the others whether they have
    // the name now.
    let statuses: Vec<_> = config
        .zones
        .keys()
        .map(|name| {
            (
                name.clone(),
                watch::channel(Arc::new(ZoneStatus::default())),
            )
        })
        .collect();
    let all: Vec<(String, watch::Receiver<Arc<ZoneStatus>>)> = statuses
        .iter()
        .map(|(name, (_, status_rx))| (name.clone(), status_rx.clone()))
        .collect();
    for (((name, zone), provider), (_, (status_tx, status_rx))) in
        config.zones.iter().zip(providers).zip(statuses)
    {
        zones.insert(name.clone(), (zone.settings.provider(), status_rx));
        let others = all
            .iter()
            .filter(|(other, _)| other != name)
            .cloned()
            .collect();
        let zone = Zone {
            key: name.clone(),
            provider,
            debounce: zone.debounce,
            retry: zone.retry,
            desired: desired_rx.clone(),
            status: status_tx,
            update_now: update_now.subscribe(),
            events: events.clone(),
            orphans: zone.remove_orphans.then(|| crate::zone::Orphans {
                file: crate::zone::published_file(&config.state_dir, name),
                after: orphans_after,
                others,
            }),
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
    let mut lists = IndexMap::new();
    let mut list_senders = Vec::new();
    for name in config.blocklists.keys() {
        let (loaded_tx, loaded_rx) = watch::channel(crate::blocklists::Loaded::default());
        lists.insert(name.clone(), loaded_rx);
        list_senders.push(loaded_tx);
    }
    let mut source_states = IndexMap::new();
    let mut pushes = IndexMap::new();
    let mut watched = Vec::new();
    // Each sender calls notify_one, which keeps a permit while no one waits: a change between
    // the computation of the records and their wait is not missed.
    let given_changed = Arc::new(Notify::new());
    for ((name, source), asks) in config.sources.iter().zip(asked) {
        let (status_tx, status_rx) = watch::channel(sources::Status::default());
        source_states.insert(name.clone(), (source.settings.kind(), status_rx));
        let remembered = source
            .settings
            .remember()
            .then(|| sources::Remembered::new(name, &config.state_dir));
        let Some(asks) = asks else {
            if let sources::Settings::Push(settings) = &source.settings {
                let push = sources::Push::new(
                    name,
                    settings,
                    &config.state_dir,
                    status_tx,
                    Arc::clone(&given_changed),
                )
                .map_err(|error| format!("sources.{name}: {error}"))?;
                tasks.spawn(Arc::clone(&push).run(stop.clone()));
                pushes.insert(name.clone(), push);
            } else if let sources::Settings::HomeAssistant(settings) = &source.settings {
                watched.push(sources::homeassistant::Entity::new(
                    name,
                    settings,
                    status_tx,
                    Arc::clone(&given_changed),
                    remembered,
                ));
            }
            continue;
        };
        tasks.spawn(sources::run(
            name.clone(),
            asks,
            source.settings.every(),
            status_tx,
            Arc::clone(&given_changed),
            remembered,
            stop.clone(),
        ));
    }
    if !pushes.is_empty() && !bound.has_web() {
        let warning =
            "there is a push source, and no web server: nothing takes its router's updates";
        warn!("{warning}");
        events.warn(warning);
    }
    // The device of Home Assistant, which its sources are told the states of.
    let device = match &config.homeassistant {
        Some(settings) => {
            let wanted = watched
                .iter()
                .map(|source| (source.entity.clone(), source.attribute.clone()))
                .collect();
            Some(
                crate::device::make(
                    settings,
                    &config.state_dir,
                    wanted,
                    &crate::device::configured_zones(&config),
                )
                .map_err(|error| format!("homeassistant: {error}"))?,
            )
        }
        None => None,
    };
    let state = State {
        hosts: discovery.hosts.clone(),
        traffic: discovery.traffic.clone(),
        advertising: discovery.advertising.clone(),
        guarded: discovery.guarded.clone(),
        deliveries: crate::alerts::Deliveries::default(),
        started: tokio::time::Instant::now(),
        plugins: plugin_states,
        sources: source_states,
        pushes,
        zones,
        update_now,
        resolvers: runtimes.clone(),
        blocklists: lists.clone(),
        certificates: bound.certificates.clone(),
        sockets: Arc::default(),
        config: Some(Arc::new(config.clone())),
        device: device.as_ref().map(|made| Arc::clone(&made.server)),
        home_assistant: device.as_ref().map(|made| made.connected.subscribe()),
        events,
        admitted,
    };
    tasks.spawn(crate::events::follow(state.clone(), stop.clone()));
    if config.discovery.guard.enabled {
        tasks.spawn(crate::alerts::run(
            state.guarded.clone(),
            config.alerts.notify.clone(),
            http.client().clone(),
            state.events.clone(),
            state.deliveries.clone(),
            stop.clone(),
        ));
    }
    if let Some(made) = device {
        for source in &watched {
            tasks.spawn(Arc::clone(source).run(made.connected.subscribe(), stop.clone()));
        }
        tasks.spawn(crate::device::run(
            made,
            state.clone(),
            watched,
            stop.clone(),
        ));
        if config
            .homeassistant
            .as_ref()
            .is_some_and(|device| device.announce)
        {
            tasks.spawn(crate::announce::run(state.clone(), stop.clone()));
        }
    }
    // The keys of dynamic updates, now that what they write to is there.
    let mut challenge_files = std::collections::BTreeSet::new();
    for (name, settings) in &config.resolvers {
        if settings.updates.keys.is_empty() {
            continue;
        }
        let at = |key: &str| format!("resolvers.{name}.updates.keys.{key}");
        let mut keys = Vec::new();
        for (key_name, key) in &settings.updates.keys {
            let mut grants = Vec::new();
            // The zones of its permissions of names: a zone written twice is one grant, of
            // one file, which two would each rewrite with their own names.
            let mut names_of = std::collections::BTreeSet::new();
            for permission in &key.permissions {
                if let config::Permission::Names { zone } = permission
                    && !names_of.insert(config::dns::name_of(zone).to_lowercase())
                {
                    continue;
                }
                grants.push(match permission {
                    config::Permission::Challenges { zone, names } => {
                        // Of its key, its zone and its names, and a number after a second
                        // permission of the same.
                        let mut file = crate::updates::challenges_file(
                            &config.state_dir,
                            name,
                            key_name,
                            zone,
                            names,
                        );
                        let first = file.clone();
                        for again in 2.. {
                            if !challenge_files.contains(&file) {
                                break;
                            }
                            let stem = first.file_stem().unwrap_or_default().to_string_lossy();
                            file = first.with_file_name(format!("{stem},{again}.json"));
                        }
                        challenge_files.insert(file.clone());
                        crate::updates::Grant::Challenges {
                            written: crate::updates::Written::new(
                                file,
                                zone,
                                crate::updates::EXPIRY,
                            ),
                            zone: zone.clone(),
                            spelled: names.clone(),
                            provider: of_zone.get(zone).cloned().ok_or_else(|| {
                                format!("{}: there is no zone {zone}", at(key_name))
                            })?,
                            resolved: tokio::sync::OnceCell::new(),
                        }
                    }
                    config::Permission::Addresses { source, zone, name } => {
                        let full = config::names::in_zone(name.as_deref().unwrap_or(source), zone)
                            .map_err(|error| format!("{}: {error}", at(key_name)))?;
                        crate::updates::Grant::Addresses {
                            origin: config::dns::name_of(zone).to_lowercase(),
                            name: config::dns::name_of(&full).to_lowercase(),
                            push: state.pushes.get(source).cloned().ok_or_else(|| {
                                format!("{}: there is no push source {source}", at(key_name))
                            })?,
                        }
                    }
                    config::Permission::Names { zone } => {
                        let origin = config::dns::name_of(zone).to_lowercase();
                        crate::updates::Grant::Names {
                            file: Some(crate::updates::names_file(
                                &config.state_dir,
                                key_name,
                                &origin,
                            )),
                            origin,
                            reports: discovery.reports.clone(),
                            reporter: discovery::Reporter::plugin(key_name, "update"),
                        }
                    }
                });
            }
            let allow = crate::dns::allow_of(key.allow.as_ref(), &state.admitted);
            let key = crate::updates::KeyAtWork::new(key_name, key.secret.clone(), allow, grants)
                .map_err(|error| format!("{}: {error}", at(key_name)))?;
            for expiry in key.expiries(&stop) {
                tasks.spawn(expiry);
            }
            keys.push(key);
        }
        if let Some(runtime) = state.resolvers.get(name) {
            runtime.set_updates(crate::updates::Updates {
                keys,
                allow: crate::dns::allow_of(settings.updates.allow.as_ref(), &state.admitted),
            });
        }
    }
    // The files of challenges no permission uses any more, with what they list at the zone.
    tasks.spawn(crate::updates::remove_unused(
        config.state_dir.clone(),
        challenge_files,
        of_zone.clone(),
    ));
    if let Some(started) = started {
        let _ = started.send(state.clone());
    }
    bound.run(&mut tasks, state.clone(), announcements, stop.clone());
    // The certificates ipv6ddns gets by itself, once the resolvers serve: the system's
    // resolver, which the authority's name is asked of, may be this program.
    for certificate in &state.certificates {
        let Some(files) = config
            .certificates
            .get(&certificate.name)
            .filter(|files| files.acme.is_some())
        else {
            continue;
        };
        let zone = files
            .acme
            .as_ref()
            .map(|acme| acme.zone.clone())
            .unwrap_or_default();
        // Not reached after `started` is sent: the configuration refuses an acme.zone that is
        // no provider's zone, or whose provider writes no TXT records.
        let Some(provider) = of_zone.get(&zone).cloned() else {
            return Err(format!(
                "certificates.{}.acme.zone: there is no zone {zone}",
                certificate.name
            ));
        };
        tasks.spawn(crate::acme::run(
            Arc::clone(certificate),
            files.clone(),
            provider,
            stop.clone(),
        ));
    }
    // The lists once the resolvers serve: the name of a list's server may be asked of them.
    // The copies of the URLs no list has now go first.
    let urls: Vec<&str> = config
        .blocklists
        .values()
        .map(|list| list.url.as_str())
        .collect();
    crate::blocklists::remove_unused(&config.state_dir, &urls);
    for ((name, settings), loaded) in config.blocklists.iter().zip(list_senders) {
        tasks.spawn(crate::blocklists::run(
            name.clone(),
            settings.clone(),
            config.state_dir.clone(),
            loaded,
            Arc::clone(&given_changed),
            stop.clone(),
        ));
    }
    tasks.spawn(follow(
        config,
        discovery.hosts.clone(),
        state.clone(),
        given_changed,
        desired_tx,
        admitted_tx,
        stop.clone(),
    ));
    if state.zones.is_empty() && state.resolvers.is_empty() {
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
    state: State,
    given_changed: Arc<Notify>,
    desired_tx: watch::Sender<Arc<Desired>>,
    admitted_tx: watch::Sender<Arc<crate::dns::TaskAddresses>>,
    stop: CancellationToken,
) {
    let (sources, resolvers, lists) = (state.sources, state.resolvers, state.blocklists);
    let admitted_tasks = crate::desired::admitted_tasks(&config);
    let mut snapshot = hosts.now();
    let mut names = std::collections::BTreeMap::new();
    loop {
        let named = crate::events::host_names(&snapshot);
        if named != names {
            crate::events::names_changed(&state.events, &names, &named);
            names = named;
        }
        let given = crate::desired::given_of(&sources);
        let now = desired(&config, &snapshot, &given);
        // The clients the tasks admit, before the names: a host found now may ask at once.
        if !admitted_tasks.is_empty() {
            let admitted =
                crate::desired::task_addresses(&config, &admitted_tasks, &snapshot, &given);
            admitted_tx.send_if_modified(|current| {
                let changed = **current != admitted;
                if changed {
                    *current = Arc::new(admitted);
                }
                changed
            });
        }
        // The resolvers read the same records, with when each address ends: nothing is
        // written, so nothing waits and nothing fails.
        if !resolvers.is_empty() {
            let mut ends: std::collections::HashMap<std::net::IpAddr, Option<std::time::Instant>> =
                std::collections::HashMap::new();
            for address in snapshot
                .hosts
                .values()
                .flat_map(|host| host.addresses.values())
            {
                let end = address.expires.map(tokio::time::Instant::into_std);
                // Of an address two hosts have, the later end: none is never.
                ends.entry(address.ip)
                    .and_modify(|known| {
                        *known = match (*known, end) {
                            (Some(a), Some(b)) => Some(a.max(b)),
                            _ => None,
                        }
                    })
                    .or_insert(end);
            }
            // The lists as they are now: one with no names yet blocks nothing.
            let blocked: std::collections::BTreeMap<String, Arc<resolver::Blocklist>> = lists
                .iter()
                .map(|(name, loaded)| (name.clone(), Arc::clone(&loaded.borrow().list)))
                .filter(|(_, list)| !list.is_empty())
                .collect();
            for (name, runtime) in &resolvers {
                runtime.set_view(crate::dns::view_of(&config, name, &now, &blocked, &|ip| {
                    ends.get(&ip).copied().flatten()
                }));
            }
        }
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
