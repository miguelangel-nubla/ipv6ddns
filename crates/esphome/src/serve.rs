//! A connection of a client of the device, as Home Assistant is.

use std::sync::atomic::Ordering;
use std::sync::{Arc, PoisonError};
use std::time::Duration;

use prost::Message;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tracing::debug;

use crate::frame::{self, Mode, Raw, Refused};
use crate::messages::{self as m, id};
use crate::{Entities, Entity, Kind, Server, State, Told};

/// How long a connection may say nothing: Home Assistant asks every minute whether the
/// device is there.
const SILENT: Duration = Duration::from_secs(180);

/// A message, encoded, with its type.
fn message<M: Message>(kind: u32, message: &M) -> (u32, Vec<u8>) {
    (kind, message.encode_to_vec())
}

/// What tells a client that an entity is there.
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
                device_class: String::new(),
            },
        ),
    }
}

/// What tells a client what an entity is now: none, of a button, which is nothing.
fn stated(entity: &Entity, state: &State) -> Option<(u32, Vec<u8>)> {
    let key = entity.key();
    Some(match (&entity.kind, state) {
        (Kind::Button { .. }, _) => return None,
        (Kind::Text { .. }, State::Text(text)) => message(
            id::TEXT_SENSOR_STATE,
            &m::TextSensorState {
                key,
                // A state of Home Assistant's holds 255 characters.
                state: text.chars().take(255).collect(),
                missing_state: false,
            },
        ),
        (Kind::Text { .. }, _) => message(
            id::TEXT_SENSOR_STATE,
            &m::TextSensorState {
                key,
                state: String::new(),
                missing_state: true,
            },
        ),
        (Kind::Problem, State::On(on)) => message(
            id::BINARY_SENSOR_STATE,
            &m::BinarySensorState {
                key,
                state: *on,
                missing_state: false,
            },
        ),
        (Kind::Problem, _) => message(
            id::BINARY_SENSOR_STATE,
            &m::BinarySensorState {
                key,
                state: false,
                missing_state: true,
            },
        ),
        (Kind::Count { .. }, State::Number(number)) => message(
            id::SENSOR_STATE,
            &m::SensorState {
                key,
                state: *number,
                missing_state: false,
            },
        ),
        (Kind::Count { .. }, _) => message(
            id::SENSOR_STATE,
            &m::SensorState {
                key,
                state: 0.0,
                missing_state: true,
            },
        ),
    })
}

/// Serves a connection until it ends.
///
/// A client that has the device's key is trusted: its button presses and the states it sends
/// are taken. One that connects plainly, to a device that waits for its key, sees the
/// entities and can do nothing but give the key.
pub async fn serve<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    server: Arc<Server>,
) {
    let key = *server.key.read().unwrap_or_else(PoisonError::into_inner);
    let (mut mode, trusted) = match frame::accept(
        &mut stream,
        &server.device.name,
        &server.device.mac,
        key.as_ref(),
        server.provisioning,
    )
    .await
    {
        Ok(taken) => taken,
        Err(Refused::Broken(error)) => {
            return debug!(%error, "a connection to the device ended before it began");
        }
        Err(refused) => return debug!(?refused, "a connection to the device is refused"),
    };
    let plain = matches!(mode, Mode::Plain);
    let (mut reader, mut writer) = tokio::io::split(stream);
    // The frames are read by a task of their own: a frame half read is not lost when
    // something else is done meanwhile.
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
    let mut greeted = false;
    let mut counted = false;
    let mut heard = tokio::time::Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(1));
    loop {
        let mut out: Vec<(u32, Vec<u8>)> = Vec::new();
        let mut ends = false;
        tokio::select! {
            // A connection made with another key than the device's now ends, as when Home
            // Assistant gave it its key over another: its client connects again with it.
            _ = tick.tick() => {
                if heard.elapsed() > SILENT {
                    break;
                }
                if *server.key.read().unwrap_or_else(PoisonError::into_inner) != key {
                    break;
                }
            }
            raw = frames.recv() => {
                let Some(raw) = raw else { break };
                heard = tokio::time::Instant::now();
                let Ok((kind, data)) = frame::open(raw, &mut mode) else { break };
                // A connection of a key that changed since is let go at the next tick: what it
                // sends meanwhile is not taken.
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
                    // A client of before asks to be let in with a password: there is none.
                    id::CONNECT_REQUEST => out.push(message(id::CONNECT_RESPONSE, &m::ConnectResponse { invalid_password: false })),
                    id::PING_REQUEST => out.push(message(id::PING_RESPONSE, &m::Empty {})),
                    id::DISCONNECT_REQUEST => {
                        out.push(message(id::DISCONNECT_RESPONSE, &m::Empty {}));
                        ends = true;
                    }
                    _ if !greeted => {}
                    id::DEVICE_INFO_REQUEST => out.push(message(id::DEVICE_INFO_RESPONSE, &m::DeviceInfoResponse {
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
                        api_encryption_provisionable: server.provisioning && server.key.read().unwrap_or_else(PoisonError::into_inner).is_none(),
                    })),
                    id::LIST_ENTITIES_REQUEST => {
                        out.extend(entities.borrow().iter().map(|(entity, _)| listed(entity)));
                        out.push(message(id::LIST_ENTITIES_DONE, &m::Empty {}));
                    }
                    id::SUBSCRIBE_STATES_REQUEST => {
                        let now = Arc::clone(&entities.borrow_and_update());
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
                    // What only a client that has the key may do.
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
                    // The key: given by whoever has it, or by anyone while there is none.
                    id::NOISE_ENCRYPTION_SET_KEY_REQUEST => {
                        let given = m::NoiseEncryptionSetKeyRequest::decode(data.as_slice()).ok().map(|request| request.key);
                        use base64::Engine;
                        // Looked at and changed at once: of two clients that give it together,
                        // one gives it, and the other gives it to a device that has one.
                        let new = {
                        let mut held = server.key.write().unwrap_or_else(PoisonError::into_inner);
                        let (current, none_yet) = (*held == key, held.is_none());
                        let new = match given.as_deref() {
                            _ if !current => None,
                            // No key takes the key away, which only who has it may: the
                            // device waits for one again.
                            Some([]) if server.provisioning && trusted => Some(None),
                            // The key as Home Assistant writes one, in base64, or as its bytes.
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
                // What is another than what the client was told last.
                let now = Arc::clone(&entities.borrow_and_update());
                let before = sent.take().unwrap_or_default();
                // An entity came or went: the client is let go, and lists them again when it
                // connects again, as it does at once.
                let ids = |all: &Entities| all.iter().map(|(entity, _)| entity.id.clone()).collect::<Vec<_>>();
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
        for (kind, data) in out {
            match frame::seal(kind, &data, &mut mode) {
                Ok(frame) if writer.write_all(&frame).await.is_ok() => {}
                _ => failed = true,
            }
        }
        if failed || ends {
            break;
        }
    }
    reading.abort();
    if counted {
        let now = server.trusted.fetch_sub(1, Ordering::SeqCst) - 1;
        let _ = server.told.send(Told::Connected(now)).await;
    }
}

