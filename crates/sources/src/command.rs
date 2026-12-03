//! The addresses a program prints, one on each line.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::time::sleep;

use crate::{Outcome, Source};

pub struct Command {
    command: String,
    args: Vec<String>,
    folder: PathBuf,
}

impl Command {
    pub fn new(settings: &crate::Command, folder: &Path) -> Self {
        Self {
            command: settings.command.clone(),
            args: settings.args.clone(),
            folder: folder.to_path_buf(),
        }
    }
}

/// The addresses of what a program printed: a line without one is said, and the others read.
fn printed(output: &str) -> Outcome {
    let mut addresses = BTreeSet::new();
    let mut wrong = Vec::new();
    for line in output
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
    {
        match line.parse::<IpAddr>() {
            Ok(ip) => {
                addresses.insert(ip.to_canonical());
            }
            Err(_) => wrong.push(format!("{:?}", line.chars().take(80).collect::<String>())),
        }
    }
    let error = (!wrong.is_empty()).then(|| format!("it printed what is no address: {}: it must print addresses alone, one on each line, and end with an error when it can't tell them", wrong.join(", ")));
    Outcome { addresses, error }
}

/// Ends the program and what it started, where the system can tell what that is.
fn end(pid: Option<u32>) {
    #[cfg(unix)]
    if let Some(pid) = pid.and_then(|pid| i32::try_from(pid).ok()) {
        // Its group, which is its own: a script's curl that hangs goes with the script.
        // After the program is reaped its id is still the group's while any of the group
        // lives, and is free only once none does, when the signal finds no one or, for it to
        // reach another, the ids must wrap round to a new group's leader in between.
        let _ = nix::sys::signal::killpg(
            nix::unistd::Pid::from_raw(pid),
            nix::sys::signal::Signal::SIGKILL,
        );
    }
    #[cfg(not(unix))]
    let _ = pid;
}

/// What a program prints on one of its outputs, up to [`LONGEST`] and one byte more: a program
/// that prints past it is ended, as one gone wrong would otherwise fill the memory until it is
/// ended at the timeout.
async fn bounded(
    pipe: Option<&mut (impl tokio::io::AsyncRead + Unpin)>,
    pid: Option<u32>,
) -> Vec<u8> {
    let mut bytes = Vec::new();
    if let Some(pipe) = pipe {
        let _ = pipe.take(LONGEST as u64 + 1).read_to_end(&mut bytes).await;
        if bytes.len() > LONGEST {
            end(pid);
        }
    }
    bytes
}

/// The most a program may print, on each of its outputs: far more than any list of addresses.
const LONGEST: usize = 64 * 1024;

#[async_trait::async_trait]
impl Source for Command {
    async fn ask(&mut self, within: Duration) -> Outcome {
        let name = &self.command;
        let mut command = tokio::process::Command::new(name);
        command
            .args(&self.args)
            .current_dir(&self.folder)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(unix)]
        command.process_group(0);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(error) => {
                return Outcome::failed(format!(
                    "the command {name} can't be run in {}: {error}",
                    self.folder.display()
                ));
            }
        };
        let pid = child.id();
        let (mut stdout, mut stderr) = (child.stdout.take(), child.stderr.take());
        let ran = async {
            let waited = async {
                let status = child.wait().await;
                // What it left running is ended too: it would hold the output open.
                end(pid);
                status
            };
            // Each is read up to a bound, and a program that prints past it is ended: one gone
            // wrong would otherwise fill the memory until it is ended at the timeout.
            let printed = bounded(stdout.as_mut(), pid);
            let said = bounded(stderr.as_mut(), pid);
            tokio::join!(waited, printed, said)
        };
        let (status, stdout, stderr) = tokio::select! {
            ran = ran => ran,
            () = sleep(within) => {
                end(pid);
                return Outcome::failed(format!("the command {name} did not end within {} seconds, and was ended", within.as_secs().max(1)));
            }
        };
        if stdout.len() > LONGEST || stderr.len() > LONGEST {
            return Outcome::failed(format!(
                "the command {name} printed more than {} KiB, which is no list of addresses, and was ended",
                LONGEST / 1024
            ));
        }
        let output = status.map(|status| std::process::Output {
            status,
            stdout,
            stderr,
        });
        match output {
            Err(error) => Outcome::failed(format!("the command {name} failed: {error}")),
            Ok(output) if !output.status.success() => {
                let said = String::from_utf8_lossy(&output.stderr);
                let said: String = said.trim().chars().take(300).collect();
                let said = if said.is_empty() {
                    String::new()
                } else {
                    format!(": {said}")
                };
                Outcome::failed(format!(
                    "the command {name} failed, with {}{said}",
                    output.status
                ))
            }
            Ok(output) => {
                let mut outcome = printed(&String::from_utf8_lossy(&output.stdout));
                if let Some(error) = &mut outcome.error {
                    *error = format!("the command {name}: {error}");
                }
                outcome
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_it_prints_is_addresses_alone() {
        let outcome = printed("203.0.113.5\n\n  2001:db8::1  \r\n::ffff:192.0.2.1\n");
        let told: Vec<String> = outcome.addresses.iter().map(ToString::to_string).collect();
        assert_eq!(told, ["192.0.2.1", "203.0.113.5", "2001:db8::1"]);
        assert_eq!(outcome.error, None);
        assert_eq!(
            printed("\n \n"),
            Outcome::default(),
            "nothing printed is no address, and no error"
        );
        let outcome = printed("203.0.113.5\nnull\n");
        assert_eq!(outcome.addresses.len(), 1);
        assert!(
            outcome
                .error
                .unwrap()
                .starts_with("it printed what is no address: \"null\"")
        );
    }

    #[cfg(unix)]
    fn script(text: &str) -> Command {
        Command {
            command: "sh".into(),
            args: vec!["-c".into(), text.into()],
            folder: std::env::temp_dir(),
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_program_is_run_and_one_that_fails_or_hangs_is_an_error() {
        let outcome = script("echo 203.0.113.5; pwd >&2")
            .ask(Duration::from_secs(10))
            .await;
        assert_eq!(
            outcome.addresses,
            ["203.0.113.5".parse().unwrap()].into(),
            "{:?}",
            outcome.error
        );

        let outcome = script("echo 203.0.113.5; echo the router is down >&2; exit 3")
            .ask(Duration::from_secs(10))
            .await;
        assert!(
            outcome.addresses.is_empty(),
            "what one that failed printed is not believed"
        );
        let error = outcome.error.unwrap();
        assert!(
            error.starts_with("the command sh failed, with exit status: 3: the router is down"),
            "{error}"
        );

        // One that hangs, with what it started, which holds its output open.
        let start = std::time::Instant::now();
        let outcome = script("sleep 30 & sleep 30")
            .ask(Duration::from_millis(300))
            .await;
        assert!(outcome.error.unwrap().contains("did not end within"));
        assert!(start.elapsed() < Duration::from_secs(5));
        // What it started is killed with it, and is not only no longer waited for.
        let file = std::env::temp_dir().join(format!("ipv6ddns-child-{}", std::process::id()));
        let outcome = script(&format!(
            "sleep 30 & echo $! > {}; sleep 30",
            file.display()
        ))
        .ask(Duration::from_millis(500))
        .await;
        assert!(outcome.error.unwrap().contains("did not end within"));
        let child: i32 = std::fs::read_to_string(&file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        let _ = std::fs::remove_file(&file);
        let alive = || nix::sys::signal::kill(nix::unistd::Pid::from_raw(child), None).is_ok();
        let until = std::time::Instant::now() + Duration::from_secs(5);
        while alive() && std::time::Instant::now() < until {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert!(!alive(), "the child {child} still runs");
        // One that ends, and leaves another running with its output: it holds nothing up.
        let start = std::time::Instant::now();
        let outcome = script("echo 203.0.113.5; sleep 30 &")
            .ask(Duration::from_secs(10))
            .await;
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
        assert_eq!(outcome.addresses.len(), 1, "{:?}", outcome.error);

        // One that prints without end is ended at the bound, long before its time.
        let start = std::time::Instant::now();
        let outcome = script("yes 203.0.113.5").ask(Duration::from_secs(20)).await;
        let error = outcome.error.unwrap();
        assert!(
            error.starts_with("the command sh printed more than 64 KiB"),
            "{error}"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );

        let mut missing = script("");
        missing.command = "./no-such-program".into();
        assert!(
            missing
                .ask(Duration::from_secs(1))
                .await
                .error
                .unwrap()
                .starts_with("the command ./no-such-program can't be run in ")
        );
    }
}
