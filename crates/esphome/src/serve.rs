//! Serving one client connection, such as Home Assistant's.

use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::debug;

use crate::frame::{self, Mode, Raw, Refused};
use crate::messages::{self as m, id};
use crate::{Entities, Entity, Kind, Server, State, SubDevice, Told};

/// How long a connection may stay silent: a live client answers the device's ping, sent
/// after `QUIET`, well before this.
const SILENT: Duration = Duration::from_secs(180);

/// How long a client may stay silent before the device pings it. Home Assistant treats any
/// message from the device as a ping, so while it receives states often it never pings. So the
/// device pings, as ESPHome devices do, and listens for the answer.
const QUIET: Duration = Duration::from_secs(60);

/// How long a client may take to say hello, from its connection: the handshake, and the hello
/// after it. Until then a ping is all it can do, which would otherwise keep it from being silent.
const BEGINNING: Duration = Duration::from_secs(10);

/// How long writing the replies to one message may take. A client that stops reading would
/// otherwise hold the connection, which checks silence and key changes only between writes.
const WRITING: Duration = Duration::from_secs(30);

/// An encoded message, with its type.
fn message<M: Message>(kind: u32, message: &M) -> (u32, Vec<u8>) {
    (kind, message.encode_to_vec())
}

/// The message that tells a client an entity exists.
fn listed(entity: &Entity) -> (u32, Vec<u8>) {
    let category = if entity.diagnostic { m::DIAGNOSTIC } else { 0 };
    let (object_id, key, name) = (entity.id.clone(), entity.key(), entity.name.clone());
    match &entity.kind {
        Kind::Text { device_class, icon } => message(
            id::LIST_ENTITIES_TEXT_SENSOR,
            &m::ListEntitiesTextSensor {
                object_id,
                key,
                name,
                icon: (*icon).to_string(),
                entity_category: category,
                disabled_by_default: entity.disabled_by_default,
                device_id: entity.device.as_ref().map_or(0, |device| device.id),
                device_class: (*device_class).to_string(),
            },
        ),
        Kind::Problem => message(
            id::LIST_ENTITIES_BINARY_SENSOR,
            &m::ListEntitiesBinarySensor {
                object_id,
                key,
                name,
                device_class: "problem".to_string(),
                icon: String::new(),
                entity_category: category,
                disabled_by_default: entity.disabled_by_default,
                device_id: entity.device.as_ref().map_or(0, |device| device.id),
            },
        ),
        Kind::Count { unit, icon } => message(
            id::LIST_ENTITIES_SENSOR,
            &m::ListEntitiesSensor {
                object_id,
                key,
                name,
                icon: (*icon).to_string(),
                unit_of_measurement: (*unit).to_string(),
                accuracy_decimals: 0,
                device_class: String::new(),
                state_class: 1,
                entity_category: category,
                disabled_by_default: entity.disabled_by_default,
                device_id: entity.device.as_ref().map_or(0, |device| device.id),
            },
        ),
        Kind::Button { icon } => message(
            id::LIST_ENTITIES_BUTTON,
            &m::ListEntitiesButton {
                object_id,
                key,
                name,
                icon: (*icon).to_string(),
                entity_category: category,
                disabled_by_default: entity.disabled_by_default,
                device_id: entity.device.as_ref().map_or(0, |device| device.id),
                device_class: String::new(),
            },
        ),
    }
}

/// The message with an entity's current state; `None` for a button, which has none.
fn stated(entity: &Entity, state: &State) -> Option<(u32, Vec<u8>)> {
    let key = entity.key();
    let device_id = entity.device.as_ref().map_or(0, |device| device.id);
    Some(match (&entity.kind, state) {
        (Kind::Button { .. }, _) => return None,
        (Kind::Text { .. }, State::Text(text)) => message(
            id::TEXT_SENSOR_STATE,
            &m::TextSensorState {
                key,
                // A Home Assistant state holds up to 255 characters.
                state: text.chars().take(255).collect(),
                missing_state: false,
                device_id,
            },
        ),
        (Kind::Text { .. }, _) => message(
            id::TEXT_SENSOR_STATE,
            &m::TextSensorState {
                key,
                state: String::new(),
                missing_state: true,
                device_id,
            },
        ),
        (Kind::Problem, State::On(on)) => message(
            id::BINARY_SENSOR_STATE,
            &m::BinarySensorState {
                key,
                state: *on,
                missing_state: false,
                device_id,
            },
        ),
        (Kind::Problem, _) => message(
            id::BINARY_SENSOR_STATE,
            &m::BinarySensorState {
                key,
                state: false,
                missing_state: true,
                device_id,
            },
        ),
        (Kind::Count { .. }, State::Number(number)) => message(
            id::SENSOR_STATE,
            &m::SensorState {
                key,
                state: *number,
                missing_state: false,
                device_id,
            },
        ),
        (Kind::Count { .. }, _) => message(
            id::SENSOR_STATE,
            &m::SensorState {
                key,
                state: 0.0,
                missing_state: true,
                device_id,
            },
        ),
    })
}

/// The device's sub-devices and those of its entities, each once.
fn devices(always: &[SubDevice], all: &Entities) -> Vec<m::SubDeviceInfo> {
    let mut devices: Vec<&SubDevice> = always
        .iter()
        .chain(all.iter().filter_map(|(entity, _)| entity.device.as_ref()))
        .collect();
    devices.sort();
    devices.dedup();
    devices
        .into_iter()
        .map(|device| m::SubDeviceInfo {
            device_id: device.id,
            name: device.name.clone(),
        })
        .collect()
}

/// The entities' ids, in order.
fn ids(all: &Entities) -> Vec<String> {
    all.iter().map(|(entity, _)| entity.id.clone()).collect()
}

/// Serves a connection until it ends.
///
/// A client with the device's key is trusted: its button presses and the states it sends are
/// accepted. One that connects unencrypted, to a device waiting for its key, sees the entities
/// and can do nothing but provide the key.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    server: Arc<Server>,
) {
    let key = *server.key.read().unwrap_or_else(PoisonError::into_inner);
    let began = tokio::time::Instant::now();
    let accepted = tokio::time::timeout(
        BEGINNING,
        frame::accept(
            &mut stream,
            &server.device.name,
            &server.device.mac,
            key.as_ref(),
            server.provisioning,
        ),
    )
    .await;
    let Ok(accepted) = accepted else {
        return debug!("a connection to the device didn't start in time");
    };
    let (mut mode, trusted) = match accepted {
        Ok(taken) => taken,
        Err(Refused::Broken(error)) => {
            return debug!(%error, "a connection to the device closed before it started");
        }
        Err(refused) => return debug!(?refused, "a connection to the device was refused"),
    };
    let plain = matches!(mode, Mode::Plain);
    let (mut reader, mut writer) = tokio::io::split(stream);
    // Frames are read in a separate task, so a half-read frame isn't lost while something
    // else happens. It buffers at most 8 frames of 64 KiB, and waits for room before reading
    // more.
    let (frames_tx, mut frames) = mpsc::channel::<Raw>(8);
    let reading = tokio::spawn(async move {
        let mut started = plain;
        while let Ok(raw) = frame::read(&mut reader, plain, started).await {
            started = false;
            if frames_tx.send(raw).await.is_err() {
                return;
            }
        }
    });
    let mut entities = server.entities.clone();
    let mut sent: Option<Entities> = None;
    // The ids last listed to the client: it is disconnected if it subscribes to others.
    let mut listed_ids: Option<Vec<String>> = None;
    // The entities whose sub-devices the client was told about. Its list uses the same ones, as
    // an entity of an unannounced sub-device would belong to none.
    let mut seen: Option<Entities> = None;
    let mut greeted = false;
    let mut counted = false;
    let mut heard = tokio::time::Instant::now();
    let mut pinged = false;
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let mut out: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut ends = false;
        tokio::select! {
            // A connection using a key other than the device's current one ends, as when Home
            // Assistant provided the key over another connection: the client reconnects with it.
            _ = tick.tick() => {
                if heard.elapsed() > SILENT || (!greeted && began.elapsed() > BEGINNING) {
                    break;
                }
                if greeted && !pinged && heard.elapsed() > QUIET {
                    pinged = true;
                    out.push(message(id::PING_REQUEST, &m::Empty {}));
                }
                if *server.key.read().unwrap_or_else(PoisonError::into_inner) != key {
                    break;
                }
            }
            raw = frames.recv() => {
                let Some(raw) = raw else { break };
                heard = tokio::time::Instant::now();
                pinged = false;
                let Ok((kind, data)) = frame::open(raw, &mut mode) else { break };
                // A connection whose key has since changed is dropped at the next tick: anything it
                // sends meanwhile is ignored.
                let trusted = trusted && *server.key.read().unwrap_or_else(PoisonError::into_inner) == key;
                match kind {
                    id::HELLO_REQUEST => {
                        greeted = true;
                        out.push(message(id::HELLO_RESPONSE, &m::HelloResponse {
                            api_version_major: 1,
                            api_version_minor: 10,
                            server_info: format!("ipv6ddns {}", server.device.version),
                            name: server.device.name.clone(),
                        }));
                        if trusted && !counted {
                            counted = true;
                            let now = server.trusted.fetch_add(1, Ordering::SeqCst) + 1;
                            let _ = server.told.send(Told::Connected(now)).await;
                        }
                    }
                    // An old client asks to log in with a password: there is none.
                    id::CONNECT_REQUEST => out.push(message(id::CONNECT_RESPONSE, &m::ConnectResponse { invalid_password: false })),
                    id::PING_REQUEST => out.push(message(id::PING_RESPONSE, &m::Empty {})),
                    id::DISCONNECT_REQUEST => {
                        out.push(message(id::DISCONNECT_RESPONSE, &m::Empty {}));
                        ends = true;
                    }
                    _ if !greeted => {}
                    id::DEVICE_INFO_REQUEST => {
                        let now = Arc::clone(seen.insert(Arc::clone(&entities.borrow())));
                        out.push(message(id::DEVICE_INFO_RESPONSE, &m::DeviceInfoResponse {
                        uses_password: false,
                        name: server.device.name.clone(),
                        mac_address: server.device.mac.to_ascii_uppercase(),
                        esphome_version: server.device.version.clone(),
                        compilation_time: String::new(),
                        model: "ipv6ddns".to_string(),
                        project_name: "ipv6ddns.ipv6ddns".to_string(),
                        project_version: server.device.version.clone(),
                        manufacturer: "ipv6ddns".to_string(),
                        friendly_name: server.device.friendly_name.clone(),
                        api_encryption_supported: true,
                        devices: devices(&server.device.devices, &now),
                        api_encryption_provisionable: server.provisioning && server.key.read().unwrap_or_else(PoisonError::into_inner).is_none(),
                    }));
                    }
                    id::LIST_ENTITIES_REQUEST => {
                        // Those of the announced sub-devices, if any: anything newer is
                        // caught at subscription, which disconnects the client to ask again.
                        let now = Arc::clone(seen.get_or_insert_with(|| Arc::clone(&entities.borrow())));
                        out.extend(now.iter().map(|(entity, _)| listed(entity)));
                        listed_ids = Some(ids(&now));
                        out.push(message(id::LIST_ENTITIES_DONE, &m::Empty {}));
                    }
                    id::SUBSCRIBE_STATES_REQUEST => {
                        let now = Arc::clone(&entities.borrow_and_update());
                        // An entity appeared or disappeared since the client listed them:
                        // it lists them again when it reconnects.
                        if listed_ids.as_ref().is_some_and(|listed| *listed != ids(&now)) {
                            break;
                        }
                        out.extend(now.iter().filter_map(|(entity, state)| stated(entity, state)));
                        sent = Some(now);
                    }
                    id::SUBSCRIBE_HOME_ASSISTANT_STATES_REQUEST => {
                        out.extend(server.wanted.iter().map(|(entity, attribute)| message(id::SUBSCRIBE_HOME_ASSISTANT_STATE, &m::SubscribeHomeAssistantState {
                            entity_id: entity.clone(),
                            attribute: attribute.clone(),
                            once: false,
                        })));
                    }
                    // Actions only a client with the key may take.
                    id::HOME_ASSISTANT_STATE if trusted => {
                        if let Ok(state) = m::HomeAssistantState::decode(data.as_slice()) {
                            let _ = server.told.send(Told::State { entity: state.entity_id, attribute: state.attribute, state: state.state }).await;
                        }
                    }
                    id::BUTTON_COMMAND if trusted => {
                        if let Ok(command) = m::ButtonCommand::decode(data.as_slice()) {
                            let pressed = entities.borrow().iter().find(|(entity, _)| entity.key() == command.key && matches!(entity.kind, Kind::Button { .. })).map(|(entity, _)| entity.id.clone());
                            if let Some(pressed) = pressed {
                                let _ = server.told.send(Told::Pressed(pressed)).await;
                            }
                        }
                    }
                    // The key: set by whoever has it, or by anyone while there is none.
                    id::NOISE_ENCRYPTION_SET_KEY_REQUEST => {
                        let given = m::NoiseEncryptionSetKeyRequest::decode(data.as_slice()).ok().map(|request| request.key);
                        use base64::Engine;
                        // Checked and changed atomically: of two clients providing it at once,
                        // one sets it, and the other finds the device already has one.
                        let new = {
                        let mut held = server.key.write().unwrap_or_else(PoisonError::into_inner);
                        let (current, none_yet) = (*held == key, held.is_none());
                        let new = match given.as_deref() {
                            _ if !current => None,
                            // An empty key removes it, which only a holder may do: the
                            // device then waits for one again.
                            Some([]) if server.provisioning && trusted => Some(None),
                            // The key in base64, as Home Assistant writes it, or as raw bytes.
                            Some(bytes) if server.provisioning && (trusted || none_yet) => base64::engine::general_purpose::STANDARD
                                .decode(bytes)
                                .ok()
                                .and_then(|decoded| <[u8; 32]>::try_from(decoded).ok())
                                .or_else(|| <[u8; 32]>::try_from(bytes).ok())
                                .filter(|key| *key != [0u8; 32])
                                .map(Some),
                            _ => None,
                        };
                        if let Some(new) = new {
                            *held = new;
                        }
                        new
                        };
                        // Reported after releasing the lock. Reporting two keys out of order
                        // would need another client to finish its handshake, hello and key with
                        // this new key just before this send, so the last key reported is the
                        // one held. Only this connection, which has the key, waits for room.
                        if let Some(new) = new {
                            let _ = server.told.send(Told::Key(new)).await;
                        }
                        out.push(message(id::NOISE_ENCRYPTION_SET_KEY_RESPONSE, &m::NoiseEncryptionSetKeyResponse { success: new.is_some() }));
                    }
                    _ => {}
                }
            }
            changed = entities.changed(), if sent.is_some() => {
                if changed.is_err() {
                    break;
                }
                // Whatever differs from what the client was told last.
                let now = Arc::clone(&entities.borrow_and_update());
                let before = sent.take().unwrap_or_default();
                // An entity appeared or disappeared: the client is disconnected, and lists them
                // again when it reconnects, which it does at once.
                if ids(&now) != ids(&before) {
                    break;
                }
                for (entity, state) in now.iter() {
                    if before.iter().find(|(known, _)| known.id == entity.id).is_none_or(|(_, was)| was != state) {
                        out.extend(stated(entity, state));
                    }
                }
                sent = Some(now);
            }
        }
        let mut failed = false;
        let writing = async {
            for (kind, data) in out {
                match frame::seal(kind, &data, &mut mode) {
                    Ok(frame) if writer.write_all(&frame).await.is_ok() => {}
                    _ => return false,
                }
            }
            true
        };
        if !tokio::time::timeout(WRITING, writing)
            .await
            .unwrap_or(false)
        {
            failed = true;
        }
        if failed || ends {
            break;
        }
    }
    // If the future is dropped before this point, the reading task is left behind; that only
    // happens when the program stops, which ends it too.
    reading.abort();
    if counted {
        let now = server.trusted.fetch_sub(1, Ordering::SeqCst) - 1;
        let _ = server.told.send(Told::Connected(now)).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::RwLock;
    use std::sync::atomic::AtomicUsize;

    use tokio::io::DuplexStream;
    use tokio::sync::watch;

    use super::*;
    use crate::Device;
    use crate::frame::testing::connect;

    const KEY: [u8; 32] = [7; 32];

    fn entity(id: &str, kind: Kind) -> Entity {
        Entity {
            id: id.into(),
            name: id.into(),
            kind,
            diagnostic: false,
            disabled_by_default: false,
            device: None,
        }
    }

    fn button() -> Entity {
        entity("update", Kind::Button { icon: "" })
    }

    fn text() -> Entity {
        entity(
            "addresses",
            Kind::Text {
                device_class: "",
                icon: "",
            },
        )
    }

    fn count() -> Entity {
        entity("hosts", Kind::Count { unit: "", icon: "" })
    }

    /// A device with that key, with what its clients report and its entities, to change them.
    fn device(
        key: Option<[u8; 32]>,
        provisioning: bool,
    ) -> (Arc<Server>, mpsc::Receiver<Told>, watch::Sender<Entities>) {
        let (told, heard) = mpsc::channel(64);
        let (changes, entities) = watch::channel(Arc::new(vec![
            (text(), State::Text("a".into())),
            (count(), State::Number(1.0)),
            (button(), State::None),
        ]));
        let server = Server {
            device: Device {
                name: "ipv6ddns".into(),
                friendly_name: "ipv6ddns".into(),
                mac: "02:11:22:33:44:55".into(),
                version: "1.0".into(),
                devices: Vec::new(),
            },
            entities,
            wanted: Vec::new(),
            key: RwLock::new(key),
            provisioning,
            told,
            trusted: AtomicUsize::new(0),
        };
        (Arc::new(server), heard, changes)
    }

    struct Client {
        stream: DuplexStream,
        mode: Mode,
    }

    impl Client {
        /// An unencrypted client.
        fn plain(server: &Arc<Server>) -> Self {
            let (stream, device) = tokio::io::duplex(1 << 16);
            tokio::spawn(serve(device, Arc::clone(server)));
            Self {
                stream,
                mode: Mode::Plain,
            }
        }

        /// A client using Noise with that key.
        async fn noise(server: &Arc<Server>, key: &[u8; 32]) -> Self {
            let (mut stream, device) = tokio::io::duplex(1 << 16);
            tokio::spawn(serve(device, Arc::clone(server)));
            let (mode, _, _) = connect(&mut stream, key).await.unwrap();
            Self { stream, mode }
        }

        async fn send<M: Message>(&mut self, kind: u32, message: &M) {
            let frame = frame::seal(kind, &message.encode_to_vec(), &mut self.mode).unwrap();
            self.stream.write_all(&frame).await.unwrap();
        }

        /// The next message; `None` once the device has disconnected the client.
        async fn next(&mut self) -> Option<(u32, Vec<u8>)> {
            let plain = matches!(self.mode, Mode::Plain);
            let raw = tokio::time::timeout(
                Duration::from_secs(5),
                frame::read(&mut self.stream, plain, false),
            )
            .await
            .expect("the device said nothing")
            .ok()?;
            frame::open(raw, &mut self.mode).ok()
        }

        /// The next message within that time; `None` once the device has disconnected the client.
        async fn next_within(&mut self, within: Duration) -> Option<(u32, Vec<u8>)> {
            let plain = matches!(self.mode, Mode::Plain);
            let raw = tokio::time::timeout(within, frame::read(&mut self.stream, plain, false))
                .await
                .expect("the device said nothing")
                .ok()?;
            frame::open(raw, &mut self.mode).ok()
        }

        async fn hello(&mut self) {
            self.send(id::HELLO_REQUEST, &m::HelloRequest::default())
                .await;
            assert_eq!(self.next().await.unwrap().0, id::HELLO_RESPONSE);
        }

        /// Pings and waits for the answer, so everything sent before has been handled.
        async fn ping(&mut self) -> bool {
            self.send(id::PING_REQUEST, &m::Empty {}).await;
            self.next().await.map(|(kind, _)| kind) == Some(id::PING_RESPONSE)
        }

        /// Provides a key, and returns whether it was accepted.
        async fn give(&mut self, key: &[u8]) -> bool {
            self.send(
                id::NOISE_ENCRYPTION_SET_KEY_REQUEST,
                &m::NoiseEncryptionSetKeyRequest { key: key.to_vec() },
            )
            .await;
            // One disconnected first, as with a key that changed meanwhile, got no answer.
            let Some((kind, data)) = self.next().await else {
                return false;
            };
            assert_eq!(kind, id::NOISE_ENCRYPTION_SET_KEY_RESPONSE);
            m::NoiseEncryptionSetKeyResponse::decode(data.as_slice())
                .unwrap()
                .success
        }

        /// Presses the button and sends a state.
        async fn act(&mut self) {
            self.send(
                id::BUTTON_COMMAND,
                &m::ButtonCommand {
                    key: button().key(),
                },
            )
            .await;
            self.send(
                id::HOME_ASSISTANT_STATE,
                &m::HomeAssistantState {
                    entity_id: "sensor.x".into(),
                    state: "on".into(),
                    attribute: String::new(),
                },
            )
            .await;
        }

        /// Whether the device disconnects it.
        async fn let_go(&mut self) -> bool {
            loop {
                match self.next().await {
                    None => return true,
                    Some((id::NOISE_ENCRYPTION_SET_KEY_RESPONSE | id::PING_RESPONSE, _)) => {}
                    Some(other) => panic!("{other:?}"),
                }
            }
        }
    }

    /// What the clients have reported so far.
    fn heard(told: &mut mpsc::Receiver<Told>) -> Vec<Told> {
        std::iter::from_fn(|| told.try_recv().ok()).collect()
    }

    #[tokio::test]
    async fn a_client_without_the_key_can_give_it_and_do_nothing_else() {
        use base64::Engine;
        let (server, mut told, _changes) = device(None, true);
        let mut plain = Client::plain(&server);
        plain.hello().await;
        plain.act().await;
        assert!(plain.ping().await);
        assert_eq!(heard(&mut told), [], "a plain client is not trusted");
        assert!(!plain.give(&[0; 32]).await, "a key of zeros is no key");
        assert!(!plain.give(b"").await, "only who has the key takes it away");
        assert!(!plain.give(&[1; 31]).await);
        let given = base64::engine::general_purpose::STANDARD.encode([9u8; 32]);
        assert!(plain.give(given.as_bytes()).await, "in base64");
        assert_eq!(heard(&mut told), [Told::Key(Some([9; 32]))]);
        assert!(plain.let_go().await);

        // Over Noise with the all-zero key, as used by a device that may be given its key.
        let (server, mut told, _changes) = device(None, true);
        let mut zeros = Client::noise(&server, &[0; 32]).await;
        zeros.hello().await;
        zeros.act().await;
        assert!(zeros.ping().await);
        assert_eq!(heard(&mut told), []);
        assert!(zeros.give(&[5; 32]).await, "as its 32 bytes");
        assert_eq!(heard(&mut told), [Told::Key(Some([5; 32]))]);

        // A client with the key presses the button, sends states, and may remove the key.
        let (server, mut told, _changes) = device(Some(KEY), true);
        let mut trusted = Client::noise(&server, &KEY).await;
        trusted.hello().await;
        trusted.act().await;
        assert!(trusted.ping().await);
        assert_eq!(
            heard(&mut told),
            [
                Told::Connected(1),
                Told::Pressed("update".into()),
                Told::State {
                    entity: "sensor.x".into(),
                    attribute: String::new(),
                    state: "on".into(),
                },
            ]
        );
        assert!(trusted.give(b"").await);
        assert_eq!(heard(&mut told), [Told::Key(None)]);

        // Without provisioning, no one's key is accepted.
        let (server, mut told, _changes) = device(Some(KEY), false);
        let mut trusted = Client::noise(&server, &KEY).await;
        trusted.hello().await;
        assert!(!trusted.give(&[5; 32]).await);
        assert!(!trusted.give(b"").await);
        assert_eq!(heard(&mut told), [Told::Connected(1)]);
        let (server, _, _changes) = device(None, false);
        let mut plain = Client::plain(&server);
        plain.hello().await;
        assert!(!plain.give(&[5; 32]).await);
    }

    #[tokio::test]
    async fn a_key_that_changes_lets_go_every_connection_of_the_one_before() {
        let (server, _told, _changes) = device(Some(KEY), true);
        let mut other = Client::noise(&server, &KEY).await;
        other.hello().await;
        // A handshake started before the change, with the old key.
        let (mut started, at_device) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve(at_device, Arc::clone(&server)));
        tokio::task::yield_now().await;
        let mut giver = Client::noise(&server, &KEY).await;
        giver.hello().await;
        assert!(giver.give(&[9; 32]).await, "its answer comes first");
        let (mode, _, _) = connect(&mut started, &KEY).await.unwrap();
        let mut started = Client {
            stream: started,
            mode,
        };
        assert!(giver.let_go().await);
        assert!(other.let_go().await);
        assert!(started.let_go().await);

        // A device without a key: its plain clients, and those using the all-zero key.
        let (server, _told, _changes) = device(None, true);
        let mut plain = Client::plain(&server);
        plain.hello().await;
        let mut zeros = Client::noise(&server, &[0; 32]).await;
        zeros.hello().await;
        let mut giver = Client::plain(&server);
        giver.hello().await;
        assert!(giver.give(&[9; 32]).await);
        assert!(plain.let_go().await);
        assert!(zeros.let_go().await);
        assert!(giver.let_go().await);
    }

    #[tokio::test]
    async fn what_a_connection_of_the_old_key_sends_after_the_change_is_not_taken() {
        let (server, mut told, _changes) = device(Some(KEY), true);
        let mut old = Client::noise(&server, &KEY).await;
        old.hello().await;
        let mut giver = Client::noise(&server, &KEY).await;
        giver.hello().await;
        assert!(giver.give(&[9; 32]).await);
        old.act().await;
        assert!(!old.give(&[8; 32]).await, "nor a key");
        assert!(old.let_go().await);
        let all = heard(&mut told);
        assert!(
            !all.iter()
                .any(|told| matches!(told, Told::Pressed(_) | Told::State { .. })),
            "{all:?}"
        );
        assert_eq!(*server.key.read().unwrap(), Some([9; 32]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn of_two_keys_given_at_once_one_is_taken() {
        for _ in 0..20 {
            let (server, _told, _changes) = device(None, true);
            let (mut a, mut b) = (Client::plain(&server), Client::plain(&server));
            a.hello().await;
            b.hello().await;
            let (a, b) = tokio::join!(a.give(&[1; 32]), b.give(&[2; 32]));
            assert!(a ^ b, "{a} {b}");
            let kept = *server.key.read().unwrap();
            assert_eq!(kept, Some(if a { [1; 32] } else { [2; 32] }));
        }
    }

    #[tokio::test]
    async fn the_trusted_clients_are_counted_after_their_hello() {
        let (server, mut told, _changes) = device(None, true);
        let mut plain = Client::plain(&server);
        plain.hello().await;
        let mut zeros = Client::noise(&server, &[0; 32]).await;
        zeros.hello().await;
        assert_eq!(heard(&mut told), []);

        let (server, mut told, _changes) = device(Some(KEY), true);
        let mut first = Client::noise(&server, &KEY).await;
        assert!(first.ping().await);
        assert_eq!(heard(&mut told), [], "not before its hello");
        first.hello().await;
        let mut second = Client::noise(&server, &KEY).await;
        second.hello().await;
        assert_eq!(heard(&mut told), [Told::Connected(1), Told::Connected(2)]);
        drop(first);
        assert_eq!(told.recv().await, Some(Told::Connected(1)));
    }

    #[tokio::test]
    async fn the_states_are_followed_each_once_as_they_are_at_the_end() {
        let (server, _told, changes) = device(Some(KEY), true);
        let mut client = Client::noise(&server, &KEY).await;
        client.hello().await;
        client
            .send(id::SUBSCRIBE_STATES_REQUEST, &m::Empty {})
            .await;
        let first: Vec<u32> = [client.next().await, client.next().await]
            .into_iter()
            .map(|told| told.unwrap().0)
            .collect();
        assert_eq!(first, [id::TEXT_SENSOR_STATE, id::SENSOR_STATE]);
        for i in 0..5 {
            changes.send_replace(Arc::new(vec![
                (text(), State::Text(format!("b{i}"))),
                (count(), State::Number(1.0)),
                (button(), State::None),
            ]));
        }
        let (kind, data) = client.next().await.unwrap();
        assert_eq!(kind, id::TEXT_SENSOR_STATE);
        assert_eq!(
            m::TextSensorState::decode(data.as_slice()).unwrap().state,
            "b4"
        );
        assert!(client.ping().await, "and nothing else");

        // A new entity: the client is disconnected, to list them again.
        changes.send_replace(Arc::new(vec![
            (text(), State::Text("b4".into())),
            (count(), State::Number(1.0)),
            (button(), State::None),
            (entity("new", Kind::Problem), State::On(true)),
        ]));
        assert!(client.let_go().await);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_is_let_go_after_it_says_nothing_for_a_while() {
        let (server, _told, _changes) = device(None, true);
        let mut client = Client::plain(&server);
        // Before its hello, only hello, connect, ping and disconnect requests are
        // answered.
        client.send(id::DEVICE_INFO_REQUEST, &m::Empty {}).await;
        client.send(id::LIST_ENTITIES_REQUEST, &m::Empty {}).await;
        assert!(client.ping().await);
        client.hello().await;
        let start = tokio::time::Instant::now();
        let plain = true;
        // It is pinged once after a while, and doesn't answer.
        let (kind, _) = client.next_within(SILENT).await.unwrap();
        assert_eq!(kind, id::PING_REQUEST);
        assert!(start.elapsed() >= QUIET);
        assert!(
            tokio::time::timeout(
                SILENT - start.elapsed() - Duration::from_secs(5),
                frame::read(&mut client.stream, plain, false)
            )
            .await
            .is_err(),
            "not before"
        );
        assert!(frame::read(&mut client.stream, plain, false).await.is_err());
        assert!(start.elapsed() >= SILENT);
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_told_states_that_answers_the_device_pings_is_kept() {
        // Like Home Assistant: any message from the device counts as a ping, so it sends none
        // while states arrive, and only answers the device's pings.
        let (server, _told, changes) = device(Some(KEY), true);
        let mut client = Client::noise(&server, &KEY).await;
        client.hello().await;
        client
            .send(id::SUBSCRIBE_STATES_REQUEST, &m::Empty {})
            .await;
        let start = tokio::time::Instant::now();
        let mut n = 0.0;
        let mut pinged = 0;
        while start.elapsed() < SILENT * 3 {
            tokio::time::sleep(Duration::from_secs(10)).await;
            n += 1.0;
            changes.send_replace(Arc::new(vec![
                (text(), State::Text("a".into())),
                (count(), State::Number(n)),
                (button(), State::None),
            ]));
            loop {
                let next = tokio::time::timeout(Duration::from_millis(100), async {
                    let plain = matches!(client.mode, Mode::Plain);
                    frame::read(&mut client.stream, plain, false).await
                })
                .await;
                let Ok(raw) = next else { break };
                let (kind, _) = frame::open(raw.expect("let go"), &mut client.mode).unwrap();
                if kind == id::PING_REQUEST {
                    pinged += 1;
                    client.send(id::PING_RESPONSE, &m::Empty {}).await;
                }
            }
        }
        assert!(pinged > 0, "never pinged");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_finish_its_handshake_is_let_go() {
        let (server, _told, _changes) = device(Some(KEY), true);
        for said in [&[][..], &[0x01, 0xff, 0xff][..]] {
            let (mut client, at_device) = tokio::io::duplex(1 << 16);
            let serving = tokio::spawn(serve(at_device, Arc::clone(&server)));
            client.write_all(said).await.unwrap();
            tokio::time::timeout(Duration::from_secs(30), serving)
                .await
                .expect("still held")
                .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_say_hello_is_let_go() {
        let (server, _told, _changes) = device(None, true);
        let (stream, at_device) = tokio::io::duplex(1 << 16);
        let serving = tokio::spawn(serve(at_device, Arc::clone(&server)));
        let mut client = Client {
            stream,
            mode: Mode::Plain,
        };
        // Its pings keep it from being silent, but it never says hello.
        for _ in 0..12 {
            if serving.is_finished() {
                return;
            }
            client.send(id::PING_REQUEST, &m::Empty {}).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        panic!("still held after a minute without hello");
    }

    #[tokio::test(start_paused = true)]
    async fn a_client_that_does_not_read_is_let_go() {
        let (server, _told, _changes) = device(None, true);
        let (stream, at_device) = tokio::io::duplex(64);
        let serving = tokio::spawn(serve(at_device, Arc::clone(&server)));
        let mut client = Client {
            stream,
            mode: Mode::Plain,
        };
        client.hello().await;
        for _ in 0..8 {
            client.send(id::LIST_ENTITIES_REQUEST, &m::Empty {}).await;
        }
        tokio::time::timeout(Duration::from_secs(60), serving)
            .await
            .expect("still held")
            .unwrap();
    }

    #[tokio::test]
    async fn an_entity_that_comes_between_the_list_and_the_subscription_lets_the_client_go() {
        let (server, _told, changes) = device(Some(KEY), true);
        let mut client = Client::noise(&server, &KEY).await;
        client.hello().await;
        client.send(id::LIST_ENTITIES_REQUEST, &m::Empty {}).await;
        while client.next().await.unwrap().0 != id::LIST_ENTITIES_DONE {}
        changes.send_replace(Arc::new(vec![
            (text(), State::Text("a".into())),
            (count(), State::Number(1.0)),
            (button(), State::None),
            (entity("new", Kind::Problem), State::On(true)),
        ]));
        client
            .send(id::SUBSCRIBE_STATES_REQUEST, &m::Empty {})
            .await;
        assert!(client.let_go().await);
    }

    #[test]
    fn the_device_lists_its_own_sub_devices_with_entities_or_not() {
        // Home Assistant removes an unlisted sub-device, with its entities and their settings.
        let zone = |id: u32, name: &str| SubDevice {
            id,
            name: name.into(),
        };
        let mut of = entity("of", Kind::Problem);
        of.device = Some(zone(3, "c"));
        let also = entity("also", Kind::Problem);
        let listed = devices(
            &[zone(2, "b"), zone(3, "c")],
            &Arc::new(vec![(of, State::None), (also, State::None)]),
        );
        let listed: Vec<(u32, &str)> = listed
            .iter()
            .map(|device| (device.device_id, device.name.as_str()))
            .collect();
        assert_eq!(listed, [(2, "b"), (3, "c")]);
    }

    #[tokio::test]
    async fn the_entities_listed_are_those_the_sub_devices_were_told_of() {
        // An entity of a new sub-device appears between the device information and the list:
        // if listed, it would belong to a sub-device the client was never told about.
        let (server, _told, changes) = device(Some(KEY), true);
        let mut client = Client::noise(&server, &KEY).await;
        client.hello().await;
        client.send(id::DEVICE_INFO_REQUEST, &m::Empty {}).await;
        let (kind, data) = client.next().await.unwrap();
        assert_eq!(kind, id::DEVICE_INFO_RESPONSE);
        let info = m::DeviceInfoResponse::decode(data.as_slice()).unwrap();
        assert!(info.devices.is_empty());
        let mut new = entity("new", Kind::Problem);
        new.device = Some(SubDevice {
            id: 5,
            name: "zone".into(),
        });
        changes.send_replace(Arc::new(vec![
            (text(), State::Text("a".into())),
            (count(), State::Number(1.0)),
            (button(), State::None),
            (new, State::On(true)),
        ]));
        client.send(id::LIST_ENTITIES_REQUEST, &m::Empty {}).await;
        let mut listed = 0;
        while client.next().await.unwrap().0 != id::LIST_ENTITIES_DONE {
            listed += 1;
        }
        assert_eq!(listed, 3);
        // And it is disconnected at subscription, to ask for both again.
        client
            .send(id::SUBSCRIBE_STATES_REQUEST, &m::Empty {})
            .await;
        assert!(client.let_go().await);
    }
}
