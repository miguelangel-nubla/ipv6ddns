//! The flags of the command: what the manual page is made of, too.

use std::path::PathBuf;

use clap::Parser;

/// DNS names for every device on your network, wherever its addresses move.
#[derive(Parser)]
#[command(version, about)]
pub struct Flags {
    /// The configuration file: config.yaml, or else /etc/ipv6ddns/config.yaml, without it.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// Read the configuration, tell what is wrong with it, and end without starting.
    #[arg(long)]
    pub check: bool,
    /// Show the report in the terminal, as it changes, instead of the log: q, Esc or Ctrl-C
    /// ends it. It needs a terminal.
    #[arg(long)]
    pub live: bool,
}
