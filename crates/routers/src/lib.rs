//! Router clients shared by the plugins and the providers.

pub mod routeros;
pub mod ssh;
#[cfg(any(test, feature = "testing"))]
pub mod ssh_server;
pub mod tls;
pub mod unifi;

/// Splits an address into its host and its host with a port, using `port` when it has none. A bare
/// IPv6 address has colons and no port, and gets brackets when a port is added.
pub fn host_and_port(address: &str, port: u16) -> (String, String) {
    let address = address.trim();
    let split = match address.rsplit_once(':') {
        Some((host, said))
            if said.parse::<u16>().is_ok() && (!host.contains(':') || host.ends_with(']')) =>
        {
            Some(host)
        }
        _ => None,
    };
    let bare = |host: &str| {
        host.trim_start_matches('[')
            .trim_end_matches(']')
            .to_string()
    };
    match split {
        Some(host) => (bare(host), address.to_string()),
        None => {
            let host = bare(address);
            if host.contains(':') {
                (host.clone(), format!("[{host}]:{port}"))
            } else {
                (host.clone(), format!("{host}:{port}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_gets_the_port_it_does_not_say() {
        let pair = |host: &str, address: &str| (host.to_string(), address.to_string());
        for (address, wanted) in [
            ("router.lan", pair("router.lan", "router.lan:22")),
            ("router.lan:2222", pair("router.lan", "router.lan:2222")),
            (" 192.168.1.1 ", pair("192.168.1.1", "192.168.1.1:22")),
            ("192.168.1.1:2222", pair("192.168.1.1", "192.168.1.1:2222")),
            ("fd00::1", pair("fd00::1", "[fd00::1]:22")),
            ("[fd00::1]", pair("fd00::1", "[fd00::1]:22")),
            ("[fd00::1]:2222", pair("fd00::1", "[fd00::1]:2222")),
        ] {
            assert_eq!(host_and_port(address, 22), wanted, "{address}");
        }
    }
}
