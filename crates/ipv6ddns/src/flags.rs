//! The command's flags, which the manual page is also made from.

use std::path::PathBuf;

use clap::Parser;

/// DNS names for every device on your network, wherever its addresses move.
#[derive(Parser)]
#[command(version, about)]
pub struct Flags {
    /// The configuration file. Default: config.yaml, or else /etc/ipv6ddns/config.yaml.
    #[arg(long, value_name = "FILE")]
    pub config: Option<PathBuf>,
    /// If --config names a file that doesn't exist yet, write this one there first and start with
    /// it: a starting configuration, like the Home Assistant app's.
    #[arg(long, value_name = "FILE", requires = "config")]
    pub starter: Option<PathBuf>,
    /// On Linux, the user ipv6ddns switches to after starting as root: a name, or a uid and gid
    /// separated by a colon. Never root.
    #[arg(long, value_name = "USER", default_value = crate::privilege::DEFAULT_USER)]
    pub user: String,
    /// Ask a running ipv6ddns's web server whether it is healthy, at a URL such as
    /// http://127.0.0.1:8053/healthz, and exit with 0 if it answers 200. Meant as a container
    /// health check, where there is no curl. It reads no configuration.
    #[arg(long, value_name = "URL", conflicts_with_all = ["config", "check", "live", "explain", "starter"])]
    pub health: Option<String>,
    /// Check the configuration, report what is wrong with it, and exit without starting.
    #[arg(long)]
    pub check: bool,
    /// Show the live report in the terminal instead of the log. q, Esc or Ctrl-C quits. Needs a
    /// terminal.
    #[arg(long)]
    pub live: bool,
    /// Explain why each task's filters take or leave each address of a host, given by MAC, address
    /// or name. The hosts are those the running ipv6ddns knows, read from the /status.json of the
    /// configuration's web server; the tasks are those of the configuration on disk now.
    #[arg(long, value_name = "HOST")]
    pub explain: Option<String>,
}

#[cfg(test)]
mod tests {
    use clap::error::ErrorKind;

    use super::*;

    fn parse(args: &[&str]) -> Result<Flags, clap::Error> {
        Flags::try_parse_from(std::iter::once("ipv6ddns").chain(args.iter().copied()))
    }

    #[test]
    fn the_command_takes_its_flags_and_nothing_else() {
        let flags = parse(&["--config", "a.yaml", "--check", "--live"]).unwrap();
        assert_eq!(flags.config, Some(PathBuf::from("a.yaml")));
        assert!(flags.check && flags.live);
        let flags = parse(&[]).unwrap();
        assert!(flags.config.is_none() && !flags.check && !flags.live);
        let flags = parse(&["--config", "a.yaml", "--starter", "s.yaml"]).unwrap();
        assert_eq!(flags.starter, Some(PathBuf::from("s.yaml")));
        // A starter needs --config to say where to write it: there is no default location.
        assert!(parse(&["--starter", "s.yaml"]).is_err());
        assert!(flags.explain.is_none());
        let flags = parse(&["--explain", "nas.lan"]).unwrap();
        assert_eq!(flags.explain.as_deref(), Some("nas.lan"));
        assert_eq!(
            parse(&["--version"]).err().unwrap().kind(),
            ErrorKind::DisplayVersion
        );
        assert_eq!(
            parse(&["--help"]).err().unwrap().kind(),
            ErrorKind::DisplayHelp
        );
        // The old Go program's flags, and any leftover word, are errors: nothing is left unread.
        for args in [
            &["-config_file", "a.yaml"][..],
            &["-log_level", "debug"],
            &["-lifetime", "1h"],
            &["-webserver_listen", ":8080"],
            &["--live", "false"],
            &["config.yaml"],
        ] {
            let said = parse(args)
                .err()
                .unwrap_or_else(|| panic!("{args:?} is taken"));
            assert_eq!(said.exit_code(), 2, "{args:?}");
        }
    }

    #[test]
    fn the_help_names_where_the_configuration_is_looked_for() {
        let help = parse(&["--help"]).err().unwrap().to_string();
        assert!(
            help.contains("config.yaml") && help.contains("/etc/ipv6ddns/config.yaml"),
            "{help}"
        );
    }
}
