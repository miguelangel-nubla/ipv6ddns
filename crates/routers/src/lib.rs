//! The clients of the routers that a plugin and a provider both speak with.

pub mod routeros;
pub mod ssh;
pub mod tls;
pub mod unifi;

/// The host of an address, and the address with a port: `port`, when it says none. An IPv6
/// address alone has colons and no port, and is written in brackets with one.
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
