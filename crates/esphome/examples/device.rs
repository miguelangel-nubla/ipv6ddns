//! A device with one entity of each kind, for a real client to speak with:
//!
//!   cargo run -p esphome --example device -- <port> <key, as 64 hexadecimal digits, or none>
//!
//! Without a key it waits for its client to give it one. It prints what its clients do.

use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, RwLock};

use esphome::{Device, Entity, Kind, Server, State, Told};
use tokio::sync::{mpsc, watch};

fn entity(id: &str, name: &str, kind: Kind) -> Entity {
    Entity {
        id: id.to_string(),
        name: name.to_string(),
        kind,
        diagnostic: false,
        disabled_by_default: false,
        device: None,
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut arguments = std::env::args().skip(1);
    let port: u16 = arguments
        .next()
        .and_then(|port| port.parse().ok())
        .expect("a port");
    // A tool of its own command line: a key that is not 64 hexadecimal digits stops it.
    let key = arguments.next().filter(|key| key != "none").map(|hex| {
        let bytes: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).expect("hexadecimal digits"))
            .collect();
        <[u8; 32]>::try_from(bytes).expect("32 bytes")
    });
    let entities = vec![
        (
            entity(
                "lan_nas_addresses",
                "nas.lan addresses",
                Kind::Text {
                    device_class: "",
                    icon: "mdi:ip-network",
                },
            ),
            State::Text("2001:db8::1, 192.168.1.9".into()),
        ),
        (
            entity(
                "lan_nas_last_update",
                "nas.lan last update",
                Kind::Text {
                    device_class: "timestamp",
                    icon: "",
                },
            ),
            State::Text("2026-12-01T16:10:28+00:00".into()),
        ),
        (
            entity("lan_nas_update", "nas.lan update", Kind::Problem),
            State::On(false),
        ),
        (
            entity(
                "discovered_hosts",
                "Discovered hosts",
                Kind::Count {
                    unit: "hosts",
                    icon: "mdi:lan",
                },
            ),
            State::Number(4.0),
        ),
        (
            entity(
                "update_now",
                "Update now",
                Kind::Button {
                    icon: "mdi:refresh",
                },
            ),
            State::None,
        ),
    ];
    let (entities_tx, entities_rx) = watch::channel(Arc::new(entities.clone()));
    let (told_tx, mut told) = mpsc::channel(16);
    let server = Arc::new(Server {
        device: Device {
            name: "ipv6ddns".into(),
            friendly_name: "ipv6ddns test".into(),
            mac: "02:11:22:33:44:55".into(),
            version: "0.0.0".into(),
            devices: Vec::new(),
        },
        entities: entities_rx,
        wanted: vec![
            ("sensor.router_wan_ip".into(), String::new()),
            ("sensor.router".into(), "wan_ip".into()),
        ],
        key: RwLock::new(key),
        provisioning: key.is_none(),
        told: told_tx,
        trusted: AtomicUsize::new(0),
    });
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .expect("the port");
    println!("listening on {port}");
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(esphome::serve(stream, Arc::clone(&server)));
        }
    });
    while let Some(event) = told.recv().await {
        match &event {
            // A press changes what an entity is, which its clients are told.
            Told::Pressed(_) => {
                let mut now = entities.clone();
                now[3].1 = State::Number(5.0);
                now[2].1 = State::On(true);
                let _ = entities_tx.send(Arc::new(now));
            }
            Told::Key(Some(_)) => println!("a key was given"),
            Told::Key(None) => println!("the key was taken away"),
            _ => {}
        }
        if !matches!(event, Told::Key(_)) {
            println!("{event:?}");
        }
    }
}
