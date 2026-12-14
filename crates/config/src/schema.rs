//! The JSON schema of the configuration, made of its types: each section's is derived from the
//! type serde reads it with, and its descriptions are the types' doc comments. The pages of the
//! reference are made of it, by `cargo xtask reference`.

use std::borrow::Cow;

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};

use crate::filter::{
    Family, InstancePattern, KindRule, MacPattern, MacTypeRule, MaskedAddress, PrefixFilter,
    PrefixWritten, ServiceFilter, ServiceType, ServiceWritten,
};
use crate::names::NameSpec;

/// A key that takes one value, or a list of them: one needs no dash.
pub(crate) fn one_or_many<T: JsonSchema>(generator: &mut SchemaGenerator) -> Schema {
    let one = generator.subschema_for::<T>();
    json_schema!({
        "anyOf": [
            one,
            { "type": "array", "items": one }
        ]
    })
}

impl JsonSchema for Family {
    fn schema_name() -> Cow<'static, str> {
        "Family".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "`4` or `6`: IPv4 or IPv6.",
            "enum": [4, 6]
        })
    }
}

impl JsonSchema for KindRule {
    fn schema_name() -> Cow<'static, str> {
        "AddressKind".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let kinds: Vec<String> = crate::filter::KINDS
            .iter()
            .flat_map(|(name, _)| [(*name).to_string(), format!("!{name}")])
            .collect();
        json_schema!({
            "description": "A kind of address, or with `!` before it, a kind it is not.",
            "enum": kinds
        })
    }
}

impl JsonSchema for MacTypeRule {
    fn schema_name() -> Cow<'static, str> {
        "MacType".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let kinds: Vec<String> = crate::filter::MAC_TYPES
            .iter()
            .flat_map(|(name, _)| [(*name).to_string(), format!("!{name}")])
            .collect();
        json_schema!({
            "description": "A kind of MAC, or with `!` before it, a kind it is not.",
            "enum": kinds
        })
    }
}

impl JsonSchema for MacPattern {
    fn schema_name() -> Cow<'static, str> {
        "MacPattern".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A MAC, as `00:11:22:33:44:55`, or a MAC and a mask, as `00:11:22:00:00:00/ff:ff:ff:00:00:00`.",
            "type": "string",
            "pattern": "^[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5}(/[0-9A-Fa-f]{2}([:-][0-9A-Fa-f]{2}){5})?$"
        })
    }
}

impl JsonSchema for ServiceType {
    fn schema_name() -> Cow<'static, str> {
        "ServiceType".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A type of DNS-SD service, as `_esphomelib._tcp`.",
            "type": "string",
            "pattern": "^_[A-Za-z0-9-]{1,15}\\._(tcp|udp|TCP|UDP)(\\.local)?\\.?$"
        })
    }
}

impl JsonSchema for InstancePattern {
    fn schema_name() -> Cow<'static, str> {
        "InstancePattern".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A pattern of a service's instance's name, whatever its case: `*` for any characters, `?` for one.",
            "type": "string",
            "minLength": 1,
            "maxLength": 63
        })
    }
}

impl JsonSchema for PrefixFilter {
    fn schema_name() -> Cow<'static, str> {
        "PrefixFilter".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let network = generator.subschema_for::<values::Prefix>();
        let written = generator.subschema_for::<PrefixWritten>();
        json_schema!({
            "description": "A network, or `address`, `source` and `plugin`.",
            "anyOf": [network, written]
        })
    }
}

impl JsonSchema for ServiceFilter {
    fn schema_name() -> Cow<'static, str> {
        "ServiceFilter".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        let types = one_or_many::<ServiceType>(generator);
        let written = generator.subschema_for::<ServiceWritten>();
        json_schema!({
            "description": "A type of service, a list of them, or `type` and `instance`.",
            "anyOf": [types, written]
        })
    }
}

impl JsonSchema for MaskedAddress {
    fn schema_name() -> Cow<'static, str> {
        "MaskedAddress".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "An address and a mask, of one family, as `::1/::ffff:ffff:ffff:ffff`.",
            "type": "string",
            "pattern": "/"
        })
    }
}

impl JsonSchema for NameSpec {
    fn schema_name() -> Cow<'static, str> {
        "NameOfTask".into()
    }

    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "A name of the zone, as `nas` or `nas.example.com`, `@` for the zone itself, or a template of `{hostname}`, `{mac}` and `{n}`.",
            "type": "string"
        })
    }
}

/// The JSON schema of a configuration file.
pub fn schema() -> serde_json::Value {
    use crate::dns::{
        BlocklistSection, CertificateSection, ListenerSection, ResolverSection, ZoneSection,
    };
    use crate::load::{
        DiscoverySection, HomeAssistantSection, LogSection, PluginCommon, TOP, TaskSection,
        WebSection, ZoneCommon,
    };

    let mut generator = schemars::generate::SchemaSettings::draft2020_12().into_generator();
    let mut properties = serde_json::Map::new();
    for (key, description) in TOP {
        let mut part = match *key {
            "log" => generator.subschema_for::<LogSection>(),
            "discovery" => generator.subschema_for::<DiscoverySection>(),
            "web" => generator.subschema_for::<WebSection>(),
            "homeassistant" => generator.subschema_for::<HomeAssistantSection>(),
            "alerts" => generator.subschema_for::<crate::alerts::AlertsSection>(),
            "state_dir" => json_schema!({ "type": "string" }),
            "listeners" => by_name(generator.subschema_for::<ListenerSection>()),
            "resolvers" => by_name(generator.subschema_for::<ResolverSection>()),
            "blocklists" => by_name(generator.subschema_for::<BlocklistSection>()),
            "certificates" => by_name(generator.subschema_for::<CertificateSection>()),
            "tasks" => by_name(generator.subschema_for::<TaskSection>()),
            "plugins" => {
                let common = generator.subschema_for::<PluginCommon>();
                let each = plugins::TYPES
                    .iter()
                    .map(|kind| {
                        let own = plugins::Settings::schema(kind, &mut generator);
                        merged(&generator, "type", kind, &[&common], own)
                    })
                    .collect();
                by_name(json_schema!({ "oneOf": serde_json::Value::Array(each) }))
            }
            "sources" => {
                let each = sources::TYPES
                    .iter()
                    .map(|kind| {
                        let own = sources::Settings::schema(kind, &mut generator);
                        merged(&generator, "type", kind, &[], own)
                    })
                    .collect();
                by_name(json_schema!({ "oneOf": serde_json::Value::Array(each) }))
            }
            "zones" => {
                let common = generator.subschema_for::<ZoneCommon>();
                let mut each: Vec<serde_json::Value> = providers::PROVIDERS
                    .iter()
                    .map(|provider| {
                        let own = providers::Settings::schema(provider, &mut generator);
                        merged(&generator, "provider", provider, &[&common], own)
                    })
                    .collect();
                let resolver = generator.subschema_for::<ZoneSection>();
                each.push(merged(
                    &generator,
                    "provider",
                    "resolver",
                    &[],
                    Some(resolver),
                ));
                by_name(json_schema!({ "oneOf": serde_json::Value::Array(each) }))
            }
            _ => unreachable!("the key {key} of the configuration has no schema"),
        };
        part.insert("description".into(), (*description).into());
        properties.insert((*key).to_string(), part.to_value());
    }
    let definitions: serde_json::Map<String, serde_json::Value> = generator
        .definitions()
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://raw.githubusercontent.com/miguelangel-nubla/ipv6ddns/main/docs/reference/config.schema.json",
        "title": "ipv6ddns",
        "description": "The configuration of ipv6ddns.",
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "$defs": definitions,
    })
}

/// A map of names of your choice, each one of these.
fn by_name(each: Schema) -> Schema {
    json_schema!({
        "type": "object",
        "additionalProperties": each,
    })
}

/// One type of a part picked by a key, as a zone by its `provider`: the key, with that type's
/// name, the keys every type takes, and the type's own settings, in one object.
fn merged(
    generator: &SchemaGenerator,
    key: &str,
    name: &str,
    common: &[&Schema],
    own: Option<Schema>,
) -> serde_json::Value {
    let own = own.unwrap_or_else(|| panic!("the type {name} has no schema of its settings"));
    let mut properties = serde_json::Map::new();
    properties.insert(key.into(), serde_json::json!({ "const": name }));
    let mut required = vec![serde_json::Value::from(key)];
    let mut description = None;
    for part in common.iter().copied().chain([&own]) {
        let part = resolved(generator, part);
        if let Some(serde_json::Value::Object(each)) = part.get("properties") {
            properties.extend(each.clone());
        }
        if let Some(serde_json::Value::Array(each)) = part.get("required") {
            required.extend(each.iter().cloned());
        }
        if std::ptr::eq(part, resolved(generator, &own)) {
            description = part.get("description").cloned();
        }
    }
    let mut object = serde_json::json!({
        "type": "object",
        "title": name,
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    });
    if let Some(description) = description {
        object["description"] = description;
    }
    object
}

/// The schema a reference points to, of the generator's definitions, or the schema itself.
fn resolved<'a>(generator: &'a SchemaGenerator, schema: &'a Schema) -> &'a serde_json::Value {
    let value = schema.as_value();
    match value
        .get("$ref")
        .and_then(serde_json::Value::as_str)
        .and_then(|reference| reference.strip_prefix("#/$defs/"))
    {
        Some(name) => generator.definitions().get(name).unwrap_or(value),
        None => value,
    }
}
