//! The command.

use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::Parser;
use config::{Config, LogFormat, LogLevel, Sources};
use ipv6ddns::flags::Flags;
use ipv6ddns::privilege::RunAs;
use tokio_util::sync::CancellationToken;
use tracing::{error, info};

/// The exit code for an unusable configuration: it tells a service manager not to restart the
/// program, since it would only fail the same way.
const EXIT_CONFIGURATION: u8 = 78;

/// Where the configuration is looked for, without `--config`.
const DEFAULT_PATHS: [&str; 2] = ["config.yaml", "/etc/ipv6ddns/config.yaml"];

/// The allocator of the static Linux builds. musl's own allocator holds on to what this program
/// frees under its steady churn of small allocations, and grows without end, where mimalloc stays
/// flat. Not used without 64-bit atomics, as on ARMv5, where mimalloc's C code doesn't link.
#[cfg(all(target_os = "linux", target_env = "musl", target_has_atomic = "64"))]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn main() -> ExitCode {
    let flags = Flags::parse();
    if let Some(url) = flags.health.as_deref() {
        return match health(url) {
            Ok(()) => ExitCode::SUCCESS,
            Err(problem) => {
                eprintln!("ipv6ddns: {url}: {problem}");
                ExitCode::FAILURE
            }
        };
    }
    if let (Some(config), Some(starter)) = (&flags.config, &flags.starter)
        && let Err(problem) = write_starter(config, starter)
    {
        eprintln!("ipv6ddns: {problem}");
        return ExitCode::from(EXIT_CONFIGURATION);
    }
    let (path, mut config) = match read(flags.config.as_deref()) {
        Ok(read) => read,
        Err(problems) => {
            for problem in problems {
                eprintln!("ipv6ddns: {problem}");
            }
            return ExitCode::from(EXIT_CONFIGURATION);
        }
    };
    if let Some(query) = flags.explain.as_deref() {
        return explain(&config, query);
    }
    // The keys are read now, while ipv6ddns still has the rights to read them: --check reports what
    // it can't read, as the start would.
    let problems = config.read_keys(&folder_of(&path));
    if !problems.is_empty() {
        for problem in problems {
            eprintln!("ipv6ddns: {}: {problem}", path.display());
        }
        return ExitCode::from(EXIT_CONFIGURATION);
    }
    let run_as = match RunAs::parse(&flags.user) {
        Ok(run_as) => run_as,
        Err(problem) => {
            eprintln!("ipv6ddns: {problem}");
            return ExitCode::from(EXIT_CONFIGURATION);
        }
    };
    if flags.check {
        println!(
            "{}: the configuration is valid: {} zones, {} tasks",
            path.display(),
            // Those written to a provider, and those the resolvers answer (provider resolver).
            config.zones.len() + config.local_zones.len(),
            config.tasks.len()
        );
        return ExitCode::SUCCESS;
    }
    // As root, before any socket is open and before a second thread starts; then root is given up.
    ipv6ddns::dns::raise_open_files();
    let started = match start(&config, &path, &run_as) {
        Ok(started) => started,
        Err(problem) => {
            eprintln!("ipv6ddns: {problem}");
            return ExitCode::from(EXIT_CONFIGURATION);
        }
    };
    if flags.live {
        return live(config);
    }
    log(&config);
    info!(version = env!("CARGO_PKG_VERSION"), configuration = %path.display(), "ipv6ddns starts");
    for said in started {
        info!("{said}");
    }

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            error!(%error, "the program can't start its tasks");
            return ExitCode::FAILURE;
        }
    };
    let stop = CancellationToken::new();
    runtime.spawn(signals(stop.clone()));
    let result = runtime.block_on(ipv6ddns::app::run(config, stop));
    runtime.shutdown_timeout(LEFT);
    match result {
        Ok(()) => {
            info!("ipv6ddns stopped");
            ExitCode::SUCCESS
        }
        Err(message) => {
            error!("{message}");
            ExitCode::FAILURE
        }
    }
}

/// What ipv6ddns does as root: prepares its state folder and, on Linux, switches to the user it
/// runs as. Returns what it did, for the log, which starts afterwards.
fn start(config: &Config, path: &Path, run_as: &RunAs) -> Result<Vec<String>, String> {
    // Nothing is done as root that would be left done by a start that then fails to give root up.
    #[cfg(target_os = "linux")]
    ipv6ddns::privilege::ready(config, path, run_as)?;
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut said = ipv6ddns::privilege::prepare_state(config, &folder_of(path))?;
    #[cfg(target_os = "linux")]
    {
        let given = ipv6ddns::privilege::give_up(config, path, run_as)?;
        said.push(format!(
            "running as uid {} and gid {}, with {}{}",
            given.uid,
            given.gid,
            given.kept.join(" and "),
            // The count covers the folder and its contents.
            match given.owned {
                0 => String::new(),
                1 => format!("; took ownership of {}", config.state_dir.display()),
                2 => format!(
                    "; took ownership of {} and the one file or folder in it",
                    config.state_dir.display()
                ),
                owned => format!(
                    "; took ownership of {} and the {} files and folders in it",
                    config.state_dir.display(),
                    owned - 1
                ),
            }
        ));
        for left in given.left {
            said.push(format!("state_dir: left unchanged: {left}"));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = run_as;
    Ok(said)
}

/// How long the exit waits for blocking work still running (a host name lookup, or on Apple a run
/// of ndp or arp) whose timeout left its thread behind. Dropping the runtime would wait for it
/// without limit, and with the signal task gone, a second signal could not end it.
const LEFT: std::time::Duration = std::time::Duration::from_secs(1);

/// Runs the program with the report in the terminal and no log. Whatever stops the start is printed
/// once the terminal is restored.
fn live(config: Config) -> ExitCode {
    if !std::io::stdout().is_terminal() {
        eprintln!(
            "ipv6ddns: --live needs a terminal, and the output isn't one: run it in a terminal, or without --live"
        );
        return ExitCode::FAILURE;
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("ipv6ddns: the program can't start its tasks: {error}");
            return ExitCode::FAILURE;
        }
    };
    let stop = CancellationToken::new();
    runtime.spawn(signals(stop.clone()));
    let result = runtime.block_on(async {
        let (started_tx, started) = tokio::sync::oneshot::channel();
        let program = tokio::spawn(ipv6ddns::app::run_with(
            config,
            stop.clone(),
            Some(started_tx),
        ));
        // The state arrives once the start is over; a start that fails gives none.
        let shown = match started.await {
            Ok(state) => ipv6ddns::live::show(state, stop.clone()).await,
            Err(_) => Ok(()),
        };
        stop.cancel();
        let ran = program
            .await
            .unwrap_or_else(|error| Err(format!("the program stopped unexpectedly: {error}")));
        shown.and(ran)
    });
    runtime.shutdown_timeout(LEFT);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("ipv6ddns: {message}");
            ExitCode::FAILURE
        }
    }
}

/// Explains why the tasks take or leave each address of the host, among the hosts the running
/// ipv6ddns knows.
fn explain(config: &Config, query: &str) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("ipv6ddns: the program can't start its tasks: {error}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(ipv6ddns::explain::run(config, query)) {
        Ok(said) => {
            print!("{said}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("ipv6ddns: {message}");
            ExitCode::FAILURE
        }
    }
}

/// How long the health check waits for the whole answer.
const HEALTH_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Requests that http:// URL and says whether the server answered 200. No TLS and no redirects: the
/// health check asks the web server on its own machine.
fn health(url: &str) -> Result<(), String> {
    use std::io::{Read, Write};
    use std::net::ToSocketAddrs;
    let rest = url
        .strip_prefix("http://")
        .ok_or("the URL must start with http://, such as http://127.0.0.1:8053/healthz")?;
    let (host, path) = rest
        .split_once('/')
        .map_or((rest, "/".to_string()), |(host, path)| {
            (host, format!("/{path}"))
        });
    let at = if host
        .rsplit_once(':')
        .is_some_and(|(_, port)| port.parse::<u16>().is_ok())
        && !host.ends_with(']')
    {
        host.to_string()
    } else {
        format!("{host}:80")
    };
    let address = at
        .to_socket_addrs()
        .map_err(|error| error.to_string())?
        .next()
        .ok_or("the host has no address")?;
    let mut stream = std::net::TcpStream::connect_timeout(&address, HEALTH_WAIT)
        .map_err(|error| error.to_string())?;
    stream
        .set_read_timeout(Some(HEALTH_WAIT))
        .and_then(|()| stream.set_write_timeout(Some(HEALTH_WAIT)))
        .map_err(|error| error.to_string())?;
    // In one write: a request sent in pieces is read in pieces.
    let request = format!("GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    // "HTTP/1.1 200 ", up to the end of the status code: three digits, then a space or the end of
    // the line.
    let mut first = [0u8; 13];
    stream
        .read_exact(&mut first)
        .map_err(|error| error.to_string())?;
    if !first.starts_with(b"HTTP/1.") || first[8] != b' ' || !matches!(first[12], b' ' | b'\r') {
        return Err("the answer is not HTTP".into());
    }
    match std::str::from_utf8(&first[9..12]).ok() {
        Some("200") => Ok(()),
        Some(status) => Err(format!("it answered {status}")),
        None => Err("the answer is not HTTP".into()),
    }
}

/// Writes the starting configuration at `config` if there is none yet, readable by the owner only,
/// since it will hold secrets. An existing file is left as it is, whatever it contains.
fn write_starter(config: &Path, starter: &Path) -> Result<(), String> {
    use std::io::Write;
    if config.exists() {
        return Ok(());
    }
    let text = std::fs::read(starter).map_err(|error| {
        format!(
            "{}: can't read the starting configuration: {error}",
            starter.display()
        )
    })?;
    let mut options = std::fs::OpenOptions::new();
    // Never overwrite a file that appeared in the meantime: it is the user's.
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(config)
        .and_then(|mut file| {
            file.write_all(&text)?;
            file.sync_all()
        })
        .map_err(|error| {
            format!(
                "{}: can't write the starting configuration there: {error}",
                config.display()
            )
        })?;
    eprintln!(
        "ipv6ddns: there was no configuration yet, so a starting one was written to {}. Edit it, then restart ipv6ddns.",
        config.display()
    );
    Ok(())
}

/// Reads the configuration at that path, or at the first default path that exists.
fn read(path: Option<&Path>) -> Result<(PathBuf, Config), Vec<String>> {
    let path = match path {
        Some(path) => path.to_path_buf(),
        None => DEFAULT_PATHS.iter().map(PathBuf::from).find(|path| path.exists()).ok_or_else(|| {
            vec![format!("no configuration found at {} or {}. Write one, or give its path with --config FILE", DEFAULT_PATHS[0], DEFAULT_PATHS[1])]
        })?,
    };
    let text = std::fs::read_to_string(&path).map_err(|error| {
        vec![format!(
            "{}: can't read the configuration: {error}",
            path.display()
        )]
    })?;
    let folder = folder_of(&path);
    match config::load(&text, &Sources::of_the_process(folder)) {
        Ok(config) => Ok((path, config)),
        Err(problems) => Err(problems
            .iter()
            .map(|problem| format!("{}: {problem}", path.display()))
            .collect()),
    }
}

/// The configuration's folder, which its relative paths are relative to. For `config.yaml` given
/// without a folder, that is the working directory, `.`: the empty path that `Path::parent` returns
/// can't be joined to and opened.
fn folder_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(folder) if !folder.as_os_str().is_empty() => folder.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

fn log(config: &Config) {
    let level = match config.log.level {
        LogLevel::Debug => tracing::Level::DEBUG,
        LogLevel::Info => tracing::Level::INFO,
        LogLevel::Warn => tracing::Level::WARN,
        LogLevel::Error => tracing::Level::ERROR,
    };
    let terminal = std::io::stderr().is_terminal();
    let json = match config.log.format {
        LogFormat::Json => true,
        LogFormat::Text => false,
        LogFormat::Auto => !terminal,
    };
    let builder = tracing_subscriber::fmt()
        .with_max_level(level)
        .with_writer(std::io::stderr)
        .with_target(false);
    if json {
        builder.json().flatten_event(true).init();
    } else {
        builder.with_ansi(terminal).init();
    }
}

/// Stops the program at the first termination signal, and exits at once on the second.
async fn signals(stop: CancellationToken) {
    let mut asked = false;
    loop {
        wait_for_signal().await;
        if asked {
            eprintln!("ipv6ddns: asked to stop again: exiting now");
            std::process::exit(1);
        }
        asked = true;
        info!("asked to stop: letting running updates finish");
        stop.cancel();
    }
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut interrupt), Ok(mut terminate)) = (
        signal(SignalKind::interrupt()),
        signal(SignalKind::terminate()),
    ) else {
        return std::future::pending().await;
    };
    tokio::select! {
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
}

#[cfg(not(unix))]
async fn wait_for_signal() {
    if tokio::signal::ctrl_c().await.is_err() {
        std::future::pending::<()>().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_health_check_is_well_of_200_alone() {
        let serve = |status: &'static str| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            std::thread::spawn(move || {
                use std::io::{Read, Write};
                let (mut stream, _) = listener.accept().unwrap();
                let mut asked = [0u8; 256];
                let read = stream.read(&mut asked).unwrap();
                assert!(
                    String::from_utf8_lossy(&asked[..read])
                        .starts_with("GET /healthz HTTP/1.0\r\n")
                );
                let _ = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            });
            format!("http://127.0.0.1:{port}/healthz")
        };
        assert_eq!(health(&serve("200 OK")), Ok(()));
        assert_eq!(
            health(&serve("503 Service Unavailable")),
            Err("it answered 503".into())
        );
        assert!(health("https://127.0.0.1/healthz").is_err());
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        assert!(health(&format!("http://{closed}/healthz")).is_err());
    }

    #[test]
    fn a_starter_is_written_where_there_is_no_configuration_and_never_over_one() {
        let folder = std::env::temp_dir().join(format!("ipv6ddns-starter-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        let (config, starter) = (folder.join("config.yaml"), folder.join("starter.yaml"));
        std::fs::write(&starter, "log:\n  level: info\n").unwrap();
        write_starter(&config, &starter).unwrap();
        assert_eq!(
            std::fs::read_to_string(&config).unwrap(),
            "log:\n  level: info\n"
        );
        #[cfg(unix)]
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(
                &std::fs::metadata(&config).unwrap().permissions()
            ) & 0o777,
            0o600
        );
        std::fs::write(&config, "mine\n").unwrap();
        write_starter(&config, &starter).unwrap();
        assert_eq!(std::fs::read_to_string(&config).unwrap(), "mine\n");
        // A missing starter stops the start only where it would be written.
        let missing = folder.join("none.yaml");
        assert!(write_starter(&config, &missing).is_ok());
        let error = write_starter(&folder.join("other.yaml"), &missing).unwrap_err();
        assert!(error.contains("none.yaml"), "{error}");
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn a_configuration_given_without_its_folder_is_of_the_folder_ipv6ddns_runs_in() {
        // The empty path, which Path::parent returns for config.yaml, is not a folder: the old
        // command source's program could not be run in it.
        assert_eq!(folder_of(Path::new("config.yaml")), PathBuf::from("."));
        assert_eq!(
            folder_of(Path::new("/etc/ipv6ddns/config.yaml")),
            PathBuf::from("/etc/ipv6ddns")
        );
        assert_eq!(
            folder_of(Path::new("conf/config.yaml")),
            PathBuf::from("conf")
        );
    }
}
