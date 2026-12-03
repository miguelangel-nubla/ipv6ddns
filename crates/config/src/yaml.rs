//! A YAML file, read into a tree of values: the first step of reading a configuration.
//!
//! The tree is what the secrets are expanded in, and what the types are then read from, so a
//! secret's text is never read as YAML.

use serde_json::Value;
use serde_saphyr::{DuplicateKeyPolicy, Options};

/// Why a text is not the YAML of a configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YamlError {
    /// The line the problem is at, from 1, when the reader tells.
    pub line: Option<u64>,
    pub message: String,
}

/// Reads YAML into a tree.
///
/// - A key written twice in a map is an error: one of the two would be lost without a word.
/// - It is YAML 1.2: `yes`, `no`, `on` and `off` are words, not true and false.
/// - The keys of a map stay in the order they are written in.
///
/// Aliases are expanded as the reader's defaults allow. The file is written by the owner of the
/// machine, who could as well write it long, so it is not where a stranger fills the memory.
pub fn tree(text: &str) -> Result<Value, YamlError> {
    let mut options = Options::default();
    options.duplicate_keys = DuplicateKeyPolicy::Error;
    options.strict_booleans = true;
    serde_saphyr::from_str_with_options::<Value>(text, options).map_err(|error| {
        let line = error.location().map(|l| l.line()).filter(|line| *line > 0);
        YamlError {
            line,
            message: error.without_snippet().to_string(),
        }
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn a_key_written_twice_is_an_error_with_its_line() {
        let error = tree("tasks:\n  nas:\n    a: 1\n  nas:\n    a: 2\n").unwrap_err();
        assert_eq!(error.line, Some(4), "{error:?}");
        assert!(error.message.contains("nas"), "{error:?}");
    }

    #[test]
    fn a_key_written_twice_under_a_merge_is_an_error_too() {
        let text = "base: &base\n  ttl: 60\nzone:\n  <<: *base\n  name: a\n  name: b\n";
        assert!(tree(text).is_err());
        // What a merge brings, and the map then says itself, is no key twice: the map's wins.
        let merged =
            tree("base: &base\n  ttl: 60\n  name: a\nzone:\n  <<: *base\n  name: b\n").unwrap();
        assert_eq!(merged["zone"], json!({"ttl": 60, "name": "b"}));
    }

    #[test]
    fn a_syntax_error_tells_its_line() {
        let error = tree("tasks:\n  nas:\n    names: [a, b\n  other: 1\n").unwrap_err();
        assert!(error.line.is_some(), "{error:?}");
    }

    #[test]
    fn the_keys_stay_in_the_order_written() {
        let value = tree("listeners:\n  zeta: 1\n  alpha: 2\n  mid: 3\n").unwrap();
        let keys: Vec<&String> = value["listeners"].as_object().unwrap().keys().collect();
        assert_eq!(keys, ["zeta", "alpha", "mid"]);
    }

    #[test]
    fn a_name_written_as_a_number_is_that_name_in_the_order_written() {
        let value = tree("sources:\n  7: {}\n  2001: {}\nlisteners:\n  10: {}\n  2: {}\n").unwrap();
        let keys =
            |of: &str| -> Vec<String> { value[of].as_object().unwrap().keys().cloned().collect() };
        assert_eq!(keys("sources"), ["7", "2001"]);
        assert_eq!(keys("listeners"), ["10", "2"]);
    }

    #[test]
    fn the_words_of_yaml_1_1_are_words() {
        let value =
            tree("a: yes\nb: no\nc: on\nd: off\ne: y\nf: true\ng: False\nyes: 1\n").unwrap();
        assert_eq!(
            value,
            json!({"a": "yes", "b": "no", "c": "on", "d": "off", "e": "y", "f": true, "g": false, "yes": 1})
        );
    }

    #[test]
    fn a_number_is_read_as_yaml_1_2_reads_it() {
        let value =
            tree("a: 010\nb: 0x10\nc: 1.5\nd: \"010\"\ne: 1e3\nf: 00:11:22:33:44:55\ng: 12:30\n")
                .unwrap();
        assert_eq!(value["d"], json!("010"));
        assert_eq!(value["c"], json!(1.5));
        assert_eq!(
            value["f"],
            json!("00:11:22:33:44:55"),
            "a MAC address is a word"
        );
        // Said here so that a change of the reader's is seen: what each of these is read as.
        assert!(
            value["a"].is_number(),
            "a number, whatever its zero: quote it to write a word"
        );
        assert_eq!(value["b"], json!(16));
        assert_eq!(value["g"], json!("12:30"));
    }

    #[test]
    fn nothing_is_run_or_included() {
        assert!(
            tree("a: !include other.yaml\n").is_err()
                || tree("a: !include other.yaml\n").unwrap()["a"].is_string()
        );
        assert_eq!(tree("").unwrap(), Value::Null);
    }
}
