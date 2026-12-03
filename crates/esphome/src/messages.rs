//! The messages of ESPHome's native API that a device like this one takes and sends, as its
//! `api.proto` has them: written as types, so that no build needs the compiler of protobuf.

use prost::Message;

/// The number of each message's type, which a frame has before the message.
pub mod id {
    pub const HELLO_REQUEST: u32 = 1;
    pub const HELLO_RESPONSE: u32 = 2;
    pub const CONNECT_REQUEST: u32 = 3;
    pub const CONNECT_RESPONSE: u32 = 4;
    pub const DISCONNECT_REQUEST: u32 = 5;
    pub const DISCONNECT_RESPONSE: u32 = 6;
    pub const PING_REQUEST: u32 = 7;
    pub const PING_RESPONSE: u32 = 8;
    pub const DEVICE_INFO_REQUEST: u32 = 9;
    pub const DEVICE_INFO_RESPONSE: u32 = 10;
    pub const LIST_ENTITIES_REQUEST: u32 = 11;
    pub const LIST_ENTITIES_BINARY_SENSOR: u32 = 12;
    pub const LIST_ENTITIES_SENSOR: u32 = 16;
    pub const LIST_ENTITIES_TEXT_SENSOR: u32 = 18;
    pub const LIST_ENTITIES_DONE: u32 = 19;
    pub const SUBSCRIBE_STATES_REQUEST: u32 = 20;
    pub const BINARY_SENSOR_STATE: u32 = 21;
    pub const SENSOR_STATE: u32 = 25;
    pub const TEXT_SENSOR_STATE: u32 = 27;
    pub const SUBSCRIBE_HOME_ASSISTANT_STATES_REQUEST: u32 = 38;
    pub const SUBSCRIBE_HOME_ASSISTANT_STATE: u32 = 39;
    pub const HOME_ASSISTANT_STATE: u32 = 40;
    pub const LIST_ENTITIES_BUTTON: u32 = 61;
    pub const BUTTON_COMMAND: u32 = 62;
    pub const NOISE_ENCRYPTION_SET_KEY_REQUEST: u32 = 124;
    pub const NOISE_ENCRYPTION_SET_KEY_RESPONSE: u32 = 125;
}

/// The category of an entity that tells of the device itself, and not of what it is for.
pub const DIAGNOSTIC: i32 = 2;

#[derive(Clone, PartialEq, Message)]
pub struct HelloRequest {
    #[prost(string, tag = "1")]
    pub client_info: String,
    #[prost(uint32, tag = "2")]
    pub api_version_major: u32,
    #[prost(uint32, tag = "3")]
    pub api_version_minor: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct HelloResponse {
    #[prost(uint32, tag = "1")]
    pub api_version_major: u32,
    #[prost(uint32, tag = "2")]
    pub api_version_minor: u32,
    #[prost(string, tag = "3")]
    pub server_info: String,
    #[prost(string, tag = "4")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ConnectResponse {
    #[prost(bool, tag = "1")]
    pub invalid_password: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct DeviceInfoResponse {
    #[prost(bool, tag = "1")]
    pub uses_password: bool,
    #[prost(string, tag = "2")]
    pub name: String,
    #[prost(string, tag = "3")]
    pub mac_address: String,
    #[prost(string, tag = "4")]
    pub esphome_version: String,
    #[prost(string, tag = "5")]
    pub compilation_time: String,
    #[prost(string, tag = "6")]
    pub model: String,
    #[prost(string, tag = "8")]
    pub project_name: String,
    #[prost(string, tag = "9")]
    pub project_version: String,
    #[prost(string, tag = "12")]
    pub manufacturer: String,
    #[prost(string, tag = "13")]
    pub friendly_name: String,
    #[prost(bool, tag = "19")]
    pub api_encryption_supported: bool,
    #[prost(message, repeated, tag = "20")]
    pub devices: Vec<SubDeviceInfo>,
    /// Whether the device waits for its client to give it its key.
    #[prost(bool, tag = "26")]
    pub api_encryption_provisionable: bool,
}

/// A sub-device, as the device's information lists it.
#[derive(Clone, PartialEq, Message)]
pub struct SubDeviceInfo {
    #[prost(uint32, tag = "1")]
    pub device_id: u32,
    #[prost(string, tag = "2")]
    pub name: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ListEntitiesBinarySensor {
    #[prost(string, tag = "1")]
    pub object_id: String,
    #[prost(fixed32, tag = "2")]
    pub key: u32,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(string, tag = "5")]
    pub device_class: String,
    #[prost(bool, tag = "7")]
    pub disabled_by_default: bool,
    #[prost(string, tag = "8")]
    pub icon: String,
    #[prost(int32, tag = "9")]
    pub entity_category: i32,
    #[prost(uint32, tag = "10")]
    pub device_id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ListEntitiesSensor {
    #[prost(string, tag = "1")]
    pub object_id: String,
    #[prost(fixed32, tag = "2")]
    pub key: u32,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(string, tag = "5")]
    pub icon: String,
    #[prost(string, tag = "6")]
    pub unit_of_measurement: String,
    #[prost(int32, tag = "7")]
    pub accuracy_decimals: i32,
    #[prost(string, tag = "9")]
    pub device_class: String,
    /// 1 is a measurement.
    #[prost(int32, tag = "10")]
    pub state_class: i32,
    #[prost(bool, tag = "12")]
    pub disabled_by_default: bool,
    #[prost(int32, tag = "13")]
    pub entity_category: i32,
    #[prost(uint32, tag = "14")]
    pub device_id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ListEntitiesTextSensor {
    #[prost(string, tag = "1")]
    pub object_id: String,
    #[prost(fixed32, tag = "2")]
    pub key: u32,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(string, tag = "5")]
    pub icon: String,
    #[prost(bool, tag = "6")]
    pub disabled_by_default: bool,
    #[prost(int32, tag = "7")]
    pub entity_category: i32,
    #[prost(string, tag = "8")]
    pub device_class: String,
    #[prost(uint32, tag = "9")]
    pub device_id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct ListEntitiesButton {
    #[prost(string, tag = "1")]
    pub object_id: String,
    #[prost(fixed32, tag = "2")]
    pub key: u32,
    #[prost(string, tag = "3")]
    pub name: String,
    #[prost(string, tag = "5")]
    pub icon: String,
    #[prost(bool, tag = "6")]
    pub disabled_by_default: bool,
    #[prost(int32, tag = "7")]
    pub entity_category: i32,
    #[prost(string, tag = "8")]
    pub device_class: String,
    #[prost(uint32, tag = "9")]
    pub device_id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct BinarySensorState {
    #[prost(fixed32, tag = "1")]
    pub key: u32,
    #[prost(bool, tag = "2")]
    pub state: bool,
    #[prost(bool, tag = "3")]
    pub missing_state: bool,
    #[prost(uint32, tag = "4")]
    pub device_id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct SensorState {
    #[prost(fixed32, tag = "1")]
    pub key: u32,
    #[prost(float, tag = "2")]
    pub state: f32,
    #[prost(bool, tag = "3")]
    pub missing_state: bool,
    #[prost(uint32, tag = "4")]
    pub device_id: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct TextSensorState {
    #[prost(fixed32, tag = "1")]
    pub key: u32,
    #[prost(string, tag = "2")]
    pub state: String,
    #[prost(bool, tag = "3")]
    pub missing_state: bool,
    #[prost(uint32, tag = "4")]
    pub device_id: u32,
}

/// What the device asks Home Assistant to send: the state of an entity, or of its attribute.
#[derive(Clone, PartialEq, Message)]
pub struct SubscribeHomeAssistantState {
    #[prost(string, tag = "1")]
    pub entity_id: String,
    #[prost(string, tag = "2")]
    pub attribute: String,
    #[prost(bool, tag = "3")]
    pub once: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct HomeAssistantState {
    #[prost(string, tag = "1")]
    pub entity_id: String,
    #[prost(string, tag = "2")]
    pub state: String,
    #[prost(string, tag = "3")]
    pub attribute: String,
}

#[derive(Clone, PartialEq, Message)]
pub struct ButtonCommand {
    #[prost(fixed32, tag = "1")]
    pub key: u32,
}

#[derive(Clone, PartialEq, Message)]
pub struct NoiseEncryptionSetKeyRequest {
    #[prost(bytes = "vec", tag = "1")]
    pub key: Vec<u8>,
}

#[derive(Clone, PartialEq, Message)]
pub struct NoiseEncryptionSetKeyResponse {
    #[prost(bool, tag = "1")]
    pub success: bool,
}

/// A message with no field, as a request to list the entities is.
#[derive(Clone, PartialEq, Message)]
pub struct Empty {}

#[cfg(test)]
mod tests {
    use super::*;

    /// The bytes of a message, in hex.
    fn hex<M: Message>(message: &M) -> String {
        message
            .encode_to_vec()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    /// The bytes of the messages the device writes are those of `api.proto`'s fields: a
    /// number that slips shows here, without Home Assistant's library.
    #[test]
    fn a_message_is_written_with_the_numbers_of_its_fields() {
        let key = 0x0403_0201;
        // The object id is 1, the key 2 (fixed32), the name 3.
        let head = "0a026964".to_string() + "1501020304" + "1a024e6d";
        assert_eq!(
            hex(&HelloResponse {
                api_version_major: 1,
                api_version_minor: 10,
                server_info: "x".into(),
                name: "n".into(),
            }),
            "0801100a1a0178".to_string() + "22016e"
        );
        assert_eq!(
            hex(&DeviceInfoResponse {
                uses_password: false,
                name: "ddns".into(),
                mac_address: "02:00:5E:10:00:01".into(),
                esphome_version: "2026.11.0".into(),
                compilation_time: String::new(),
                model: "md".into(),
                project_name: "a.b".into(),
                project_version: "1.2".into(),
                manufacturer: "mf".into(),
                friendly_name: "DDNS".into(),
                api_encryption_supported: true,
                devices: Vec::new(),
                api_encryption_provisionable: true,
            }),
            "120464646e73".to_string()
                + "1a1130323a30303a35453a31303a30303a3031"
                + "2209323032362e31312e30"
                + "32026d64"
                + "4203612e62"
                + "4a03312e32"
                + "62026d66"
                + "6a0444444e53"
                + "9801"
                + "01"
                + "d001"
                + "01"
        );
        let text = ListEntitiesTextSensor {
            object_id: "id".into(),
            key,
            name: "Nm".into(),
            icon: "mdi:x".into(),
            entity_category: DIAGNOSTIC,
            disabled_by_default: false,
            device_id: 0,
            device_class: "dc".into(),
        };
        assert_eq!(
            hex(&text),
            head.clone() + "2a056d64693a78" + "3802" + "42026463"
        );
        let button = ListEntitiesButton {
            object_id: "id".into(),
            key,
            name: "Nm".into(),
            icon: "mdi:x".into(),
            entity_category: DIAGNOSTIC,
            disabled_by_default: false,
            device_id: 0,
            device_class: "dc".into(),
        };
        assert_eq!(
            hex(&button),
            head.clone() + "2a056d64693a78" + "3802" + "42026463"
        );
        let sensor = ListEntitiesSensor {
            object_id: "id".into(),
            key,
            name: "Nm".into(),
            icon: "mdi:x".into(),
            unit_of_measurement: "u".into(),
            accuracy_decimals: 0,
            device_class: "dc".into(),
            state_class: 1,
            entity_category: DIAGNOSTIC,
            disabled_by_default: false,
            device_id: 0,
        };
        assert_eq!(
            hex(&sensor),
            head.clone() + "2a056d64693a78" + "320175" + "4a026463" + "5001" + "6802"
        );
        let binary = ListEntitiesBinarySensor {
            object_id: "id".into(),
            key,
            name: "Nm".into(),
            device_class: "dc".into(),
            icon: "mdi:x".into(),
            entity_category: DIAGNOSTIC,
            disabled_by_default: false,
            device_id: 0,
        };
        assert_eq!(hex(&binary), head + "2a026463" + "42056d64693a78" + "4802");
        let state = |state: &str, missing_state: bool| TextSensorState {
            key,
            state: state.into(),
            missing_state,
            device_id: 0,
        };
        assert_eq!(
            hex(&state("ab", false)),
            "0d01020304".to_string() + "12026162"
        );
        assert_eq!(hex(&state("", true)), "0d01020304".to_string() + "1801");
        let number = SensorState {
            key,
            state: 3.0,
            missing_state: false,
            device_id: 0,
        };
        assert_eq!(hex(&number), "0d01020304".to_string() + "1500004040");
        let on = BinarySensorState {
            key,
            state: true,
            missing_state: false,
            device_id: 0,
        };
        assert_eq!(hex(&on), "0d01020304".to_string() + "1001");
        // A state of a sub-device's entity names it, field 4.
        assert_eq!(
            hex(&BinarySensorState { device_id: 5, ..on }),
            "0d01020304".to_string() + "1001" + "2005"
        );
        assert_eq!(
            hex(&NoiseEncryptionSetKeyResponse { success: true }),
            "0801"
        );
        let wanted = SubscribeHomeAssistantState {
            entity_id: "a".into(),
            attribute: "b".into(),
            once: false,
        };
        assert_eq!(hex(&wanted), "0a0161".to_string() + "120162");
    }
}
