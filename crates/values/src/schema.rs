//! The JSON schema of the values a configuration writes as text: each is a string, of the form
//! its own reader takes, and a time a number of seconds too.

use std::borrow::Cow;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};

use crate::{Fqdn, KeyFile, Prefix, Secret, Span};

impl JsonSchema for Span {
    fn schema_name() -> Cow<'static, str> {
        "Duration".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A duration such as `90s`, `5m`, `1h30m` or `2d`, in the units ms, s, m, h and d; or a plain number of seconds.",
            "anyOf": [
                { "type": "string", "pattern": "^([0-9]+(ms|s|m|h|d))+$" },
                { "type": "integer", "minimum": 0 }
            ]
        })
    }
}

impl JsonSchema for Fqdn {
    fn schema_name() -> Cow<'static, str> {
        "Name".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A full DNS name, such as `nas.example.com`, without a trailing dot.",
            "type": "string"
        })
    }
}

impl JsonSchema for KeyFile {
    fn schema_name() -> Cow<'static, str> {
        "KeyFile".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "The path of a private key file, relative to the configuration's folder unless absolute. Read once, at start.",
            "type": "string"
        })
    }
}

impl JsonSchema for Secret {
    fn schema_name() -> Cow<'static, str> {
        "Secret".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A secret, never shown. Best written as `${NAME}`, from the environment, or `${file:PATH}`, from a file.",
            "type": "string"
        })
    }
}

impl JsonSchema for Prefix {
    fn schema_name() -> Cow<'static, str> {
        "Network".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A network, such as `2001:db8::/32` or `192.168.1.0/24`. An address alone means that one address.",
            "type": "string"
        })
    }
}
