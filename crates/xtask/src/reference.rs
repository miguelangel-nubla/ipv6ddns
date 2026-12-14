//! The reference pages generated from the configuration's schema:
//! docs/reference/configuration.md and docs/reference/providers.md. Their text is the types'
//! doc comments, and for top-level keys, the loader's list of them.

use serde_json::{Map, Value};

const MADE: &str = "<!-- Made of the code by `cargo xtask reference`: edit the configuration's types and their comments, not this page. -->";

/// The schema, and the definitions its `$ref`s point to.
struct Schema {
    root: Value,
    /// The definitions that already have a section, with its heading: another key of the same
    /// type refers to that section.
    shown: std::cell::RefCell<Vec<(String, String)>>,
}

impl Schema {
    fn new() -> Self {
        Self {
            root: config::schema::schema(),
            shown: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// The schema a `$ref` points to, or the schema itself.
    fn resolve<'a>(&'a self, schema: &'a Value) -> &'a Value {
        match schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| reference.strip_prefix("#/$defs/"))
        {
            Some(name) => self.root["$defs"].get(name).unwrap_or(schema),
            None => schema,
        }
    }

    /// The name of the definition a schema's `$ref` points to.
    fn named(schema: &Value) -> Option<&str> {
        schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|reference| reference.strip_prefix("#/$defs/"))
    }

    /// A short description of what a key takes.
    fn takes(&self, schema: &Value) -> String {
        if let Some(name) = Self::named(schema) {
            let words = match name {
                "Duration" => Some("duration"),
                "Secret" => Some("secret"),
                "Name" => Some("DNS name"),
                "Network" => Some("network"),
                "MacPattern" => Some("MAC"),
                "MaskedAddress" => Some("address/mask"),
                "NameOfTask" => Some("name"),
                "AddressKind" => Some("kind of address"),
                "Family" => Some("`4` or `6`"),
                "OneOrMany" => Some("one or a list"),
                "Clients" => Some("one or a list of clients"),
                "ListenerAllow" => Some("clients, or by server"),
                "Announce" => Some("`true`, or where"),
                _ => None,
            };
            if let Some(words) = words {
                return words.to_string();
            }
            let resolved = self.resolve(schema);
            if resolved.get("properties").is_some() {
                return "object".to_string();
            }
            return self.takes(resolved);
        }
        if let Some(Value::Array(values)) = schema.get("enum") {
            return values
                .iter()
                .map(|value| match value {
                    Value::String(text) => format!("`{text}`"),
                    other => format!("`{other}`"),
                })
                .collect::<Vec<_>>()
                .join(", ");
        }
        if let Some(Value::Array(each)) = schema.get("oneOf") {
            // Variants named by a word, such as `text`, or by a key, such as `challenges:`.
            let mut words = Vec::new();
            for one in each {
                if let Some(text) = one.get("const").and_then(Value::as_str) {
                    words.push(format!("`{text}`"));
                } else if let Some(Value::Array(texts)) = one.get("enum") {
                    words.extend(
                        texts
                            .iter()
                            .filter_map(Value::as_str)
                            .map(|text| format!("`{text}`")),
                    );
                } else if let Some(properties) = one
                    .get("properties")
                    .and_then(Value::as_object)
                    .filter(|p| p.len() == 1)
                {
                    words.extend(properties.keys().map(|key| format!("`{key}`")));
                } else {
                    words.clear();
                    break;
                }
            }
            if !words.is_empty() {
                return words.join(", ");
            }
        }
        if let Some(Value::Array(each)) = schema.get("anyOf") {
            // An option, as serde writes it: the type, or null.
            let some: Vec<&Value> = each
                .iter()
                .filter(|one| one.get("type").and_then(Value::as_str) != Some("null"))
                .collect();
            if some.len() == 1 {
                return self.takes(some[0]);
            }
            if some.len() == 2 && some[1].get("type").and_then(Value::as_str) == Some("array") {
                return format!("one or a list of {}", self.takes(some[0]));
            }
        }
        let kinds: Vec<&str> = match schema.get("type") {
            Some(Value::String(kind)) => vec![kind.as_str()],
            Some(Value::Array(kinds)) => kinds
                .iter()
                .filter_map(Value::as_str)
                .filter(|kind| *kind != "null")
                .collect(),
            _ => Vec::new(),
        };
        match kinds.as_slice() {
            ["array"] => format!("list of {}", self.takes(&schema["items"])),
            ["object"]
                if schema
                    .get("additionalProperties")
                    .is_some_and(Value::is_object) =>
            {
                let each = &schema["additionalProperties"];
                if self.resolve(each).get("properties").is_some() {
                    "by name".to_string()
                } else {
                    format!("by name: {}", self.takes(each))
                }
            }
            ["object"] => "object".to_string(),
            ["integer"] => "number".to_string(),
            [kind] => (*kind).to_string(),
            _ => "value".to_string(),
        }
    }

    /// The table of an object's keys, then each nested object in its own section under `level`.
    fn object(&self, out: &mut String, path: &str, object: &Value, level: usize) {
        let empty = Map::new();
        let properties = object
            .get("properties")
            .and_then(Value::as_object)
            .unwrap_or(&empty);
        let required: Vec<&str> = object
            .get("required")
            .and_then(Value::as_array)
            .map(|each| each.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        out.push_str("| Key | Takes | |\n|---|---|---|\n");
        let mut below = Vec::new();
        for (key, schema) in properties {
            let mut text = String::new();
            if required.contains(&key.as_str()) {
                text.push_str("**Required.** ");
            }
            text.push_str(&cell(description(schema).unwrap_or_default()));
            if let Some(value) = schema.get("const") {
                text = format!("**Required:** `{}`.", value.as_str().unwrap_or_default());
            }
            let takes = if schema.get("const").is_some() {
                "string".to_string()
            } else {
                self.takes(schema)
            };
            out.push_str(&format!("| `{key}` | {takes} | {text} |\n"));
            if let Some(inner) = self.inner(schema) {
                let by_name = self
                    .resolve(schema)
                    .get("additionalProperties")
                    .is_some_and(Value::is_object);
                below.push((key.clone(), inner, by_name));
            }
        }
        for (key, (inner, many, definition), by_name) in below {
            let path = match (many, by_name) {
                (true, _) => format!("{path}.{key}[]"),
                (false, true) => format!("{path}.{key}.<name>"),
                (false, false) => format!("{path}.{key}"),
            };
            if let Some(definition) = definition {
                let earlier = self
                    .shown
                    .borrow()
                    .iter()
                    .find(|(name, _)| name == definition)
                    .map(|(_, heading)| heading.clone());
                if let Some(heading) = earlier {
                    let hashes = "#".repeat(level.min(4));
                    out.push_str(&format!(
                        "\n{hashes} {key}\n\n`{path}`\n\nThe same keys as [`{heading}`](#{}).\n",
                        anchor(&heading)
                    ));
                    continue;
                }
                self.shown
                    .borrow_mut()
                    .push((definition.to_string(), key.clone()));
            }
            self.section(out, &path, &key, inner, level);
        }
    }

    /// The object under a key, and whether the key holds a list of them; `None` for a plain value.
    fn inner<'a>(&'a self, schema: &'a Value) -> Option<(&'a Value, bool, Option<&'a str>)> {
        let schema = match schema.get("anyOf").and_then(Value::as_array) {
            Some(each) => each
                .iter()
                .find(|one| one.get("type").and_then(Value::as_str) != Some("null"))?,
            None => schema,
        };
        let resolved = self.resolve(schema);
        if resolved.get("properties").is_some()
            || resolved.get("oneOf").is_some_and(|each| {
                each.as_array()
                    .is_some_and(|each| each.iter().any(|one| one.get("properties").is_some()))
            })
        {
            return Some((resolved, false, Self::named(schema)));
        }
        if resolved.get("type").and_then(Value::as_str) == Some("array") {
            let item = self.resolve(&resolved["items"]);
            if item.get("properties").is_some() || item.get("oneOf").is_some() {
                return Some((item, true, Self::named(&resolved["items"])));
            }
        }
        if let Some(each) = resolved
            .get("additionalProperties")
            .filter(|each| each.is_object())
        {
            let item = self.resolve(each);
            if item.get("properties").is_some() {
                return Some((item, false, Self::named(each)));
            }
        }
        None
    }

    /// An object's section: its heading, description and keys; or, for an object with several
    /// variants, a section for each.
    fn section(&self, out: &mut String, path: &str, title: &str, object: &Value, level: usize) {
        let hashes = "#".repeat(level.min(4));
        if let Some(Value::Array(kinds)) = object.get("oneOf") {
            for kind in kinds {
                let Some(properties) = kind.get("properties").and_then(Value::as_object) else {
                    continue;
                };
                // A variant chosen by one key, such as a permission, is that key and its contents.
                if properties.len() == 1 {
                    let (key, inner) = properties.iter().next().unwrap_or_else(|| unreachable!());
                    out.push_str(&format!("\n{hashes} {title}: {key}\n\n`{path}.{key}`\n\n"));
                    if let Some(text) = description(kind) {
                        out.push_str(&format!("{text}\n\n"));
                    }
                    self.object(
                        out,
                        &format!("{path}.{key}"),
                        self.resolve(inner),
                        level + 1,
                    );
                }
            }
            return;
        }
        out.push_str(&format!("\n{hashes} {title}\n\n`{path}`\n\n"));
        if let Some(text) = description(object) {
            out.push_str(&format!("{text}\n\n"));
        }
        self.object(out, path, object, level + 1);
    }
}

/// A heading's anchor, as GitHub makes it.
fn anchor(heading: &str) -> String {
    heading
        .to_lowercase()
        .chars()
        .filter(|c| c.is_alphanumeric() || *c == ' ' || *c == '-' || *c == '_')
        .map(|c| if c == ' ' { '-' } else { c })
        .collect()
}

/// A description as one paragraph: the doc comment's lines joined.
fn description(schema: &Value) -> Option<String> {
    let text = schema.get("description")?.as_str()?;
    Some(
        text.split("\n\n")
            .map(|paragraph| paragraph.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join("\n\n"),
    )
}

/// A text as a table cell: on one line, with no `|` that would end the cell.
fn cell(text: String) -> String {
    text.replace("\n\n", " ").replace('|', "\\|")
}

/// docs/reference/configuration.md.
pub fn configuration() -> String {
    let schema = Schema::new();
    let mut out = String::new();
    out.push_str("# Configuration reference\n\n");
    out.push_str(MADE);
    out.push_str("\n\nThe configuration file is YAML. Every text takes `${NAME}`, an environment variable, and `${file:PATH}`, a file's content: see [secrets](../configuration.md#secrets). A duration is `90s`, `5m`, `1h30m` or `2d`, or a number of seconds written as a number. A key that is not here is an error. The schema is [`config.schema.json`](config.schema.json), for an editor: put `# yaml-language-server: $schema=https://ipv6ddns.com/reference/config.schema.json` at the top of the file.\n\n");
    out.push_str("## Top level\n\n");
    let top = &schema.root;
    schema_table_top(&schema, &mut out, top);
    let properties = top["properties"].as_object().cloned().unwrap_or_default();
    for (key, part) in &properties {
        match key.as_str() {
            "zones" => {
                out.push_str("\n## zones\n\n`zones.<name>`\n\n");
                out.push_str(&format!("{}\n\nEach zone's `provider` is one of [the providers](providers.md), with that provider's keys; or `resolver`, a zone that ipv6ddns's resolvers answer. Every zone at a provider also takes these:\n\n", description(part).unwrap_or_default()));
                let common = schema.resolve(&schema.root["$defs"]["ZoneCommon"]).clone();
                schema.object(&mut out, "zones.<name>", &common, 3);
            }
            "sources" | "plugins" => {
                out.push_str(&format!("\n## {key}\n\n`{key}.<name>`\n\n"));
                out.push_str(&format!("{}\n\n", description(part).unwrap_or_default()));
                let kinds = part["additionalProperties"]["oneOf"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default();
                for kind in &kinds {
                    let name = kind["title"].as_str().unwrap_or_default();
                    out.push_str(&format!("\n### type: {name}\n\n"));
                    if let Some(text) = description(kind) {
                        out.push_str(&format!("{text}\n\n"));
                    }
                    schema.object(&mut out, &format!("{key}.<name>"), kind, 4);
                }
            }
            "state_dir" => {}
            _ => {
                let (object, path) = match part
                    .get("additionalProperties")
                    .filter(|each| each.is_object())
                {
                    Some(each) => (schema.resolve(each).clone(), format!("{key}.<name>")),
                    None => (schema.resolve(part).clone(), key.clone()),
                };
                out.push_str(&format!("\n## {key}\n\n`{path}`\n\n"));
                out.push_str(&format!("{}\n\n", description(part).unwrap_or_default()));
                schema.object(&mut out, &path, &object, 3);
            }
        }
    }
    out
}

fn schema_table_top(schema: &Schema, out: &mut String, top: &Value) {
    out.push_str("| Key | Takes | |\n|---|---|---|\n");
    for (key, part) in top["properties"].as_object().into_iter().flatten() {
        let takes = if part
            .get("additionalProperties")
            .is_some_and(Value::is_object)
        {
            "by name".to_string()
        } else {
            schema.takes(part)
        };
        let link = if key == "state_dir" {
            format!("`{key}`")
        } else {
            format!("[`{key}`](#{key})")
        };
        out.push_str(&format!(
            "| {link} | {takes} | {} |\n",
            cell(description(part).unwrap_or_default())
        ));
    }
}

/// docs/reference/providers.md.
pub fn providers() -> String {
    let schema = Schema::new();
    let mut out = String::new();
    out.push_str("# DNS providers\n\n");
    out.push_str(MADE);
    out.push_str("\n\nA zone's `provider` is one of these. Its other keys are the provider's keys below, plus `debounce` and `retry`, which [every zone](configuration.md#zones) takes. Any other key is an error. After each update, ipv6ddns reads the name's records back from the provider: if they differ from what it wrote, the update counts as failed and is retried after the zone's `retry`. To add a provider, see [CONTRIBUTING](../../CONTRIBUTING.md).\n\n");
    let kinds = schema.root["properties"]["zones"]["additionalProperties"]["oneOf"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut names: Vec<&str> = kinds
        .iter()
        .filter_map(|kind| kind["title"].as_str())
        .collect();
    names.sort_unstable();
    for name in &names {
        out.push_str(&format!("- [`{name}`](#{name})\n"));
    }
    let mut sorted: Vec<&Value> = kinds.iter().collect();
    sorted.sort_by_key(|kind| kind["title"].as_str().unwrap_or_default().to_string());
    for kind in sorted {
        let name = kind["title"].as_str().unwrap_or_default();
        out.push_str(&format!("\n## {name}\n\n"));
        if let Some(text) = description(kind) {
            out.push_str(&format!("{text}\n\n"));
        }
        // The keys every zone has are on the configuration page; here, only the provider's own.
        let mut own = kind.clone();
        if let Some(properties) = own.get_mut("properties").and_then(Value::as_object_mut) {
            properties.shift_remove("debounce");
            properties.shift_remove("retry");
        }
        schema.object(&mut out, &format!("zones.<name> ({name})"), &own, 3);
    }
    out
}
