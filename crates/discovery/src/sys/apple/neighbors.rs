//! This machine's neighbor table, as its own `arp` and `ndp` print it. The kernel only gives the
//! table to those two, no longer to any program that asks.

use std::io;
use std::process::{Command, Stdio};
use std::time::Duration;

use tokio::time::timeout;

use crate::tables::{self, Entry};

/// How long a command may take: it resolves nothing, and returns at once.
const TIMEOUT: Duration = Duration::from_secs(10);

/// The system's current neighbors of one family.
pub async fn neighbors(v6: bool) -> io::Result<Vec<Entry>> {
    // By full path, not whatever the search path finds under that name.
    let program = if v6 { "/usr/sbin/ndp" } else { "/usr/sbin/arp" };
    let run = tokio::task::spawn_blocking(move || {
        Command::new(program)
            .arg("-an")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
    });
    let output = timeout(TIMEOUT, run)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, format!("{program} didn't finish")))?
        .map_err(io::Error::other)??;
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(if v6 {
        tables::ndp(&text)
    } else {
        tables::arp(&text)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn the_system_answers() {
        // Whatever it has: the commands run, and their output is parsed.
        for v6 in [true, false] {
            let table = neighbors(v6).await.unwrap();
            assert!(
                table.iter().all(|entry| entry.ip.is_ipv6() == v6),
                "{table:?}"
            );
        }
    }
}
