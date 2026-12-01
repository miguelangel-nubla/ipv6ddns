//! The command. Until the first slice of REWRITE.md, it only tells its version.

use std::process::ExitCode;

fn main() -> ExitCode {
    match std::env::args().nth(1).as_deref() {
        Some("--version") => {
            println!("ipv6ddns {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("ipv6ddns: this is the Rust rewrite, which runs nothing yet: see REWRITE.md");
            ExitCode::FAILURE
        }
    }
}
