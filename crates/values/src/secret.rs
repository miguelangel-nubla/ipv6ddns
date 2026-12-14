//! A text that is never shown.

use std::fmt;

use serde::{Deserialize, Deserializer};

/// A secret: a token, a password, a key. It never prints, not in the log, a debug dump or the
/// report. Code that needs the text must ask for it explicitly, with [`Secret::expose`].
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    pub fn new(text: impl Into<String>) -> Self {
        Self(text.into())
    }

    /// The secret's text, for the code that actually sends it.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<hidden>")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self)
    }
}

/// A private key file, such as an SSH login's `identity_file`: its path as written, and its
/// text, read once with the configuration, while still root. Nothing reads the file again
/// after ipv6ddns drops root, so it can stay readable by root only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyFile {
    pub path: std::path::PathBuf,
    key: Option<Secret>,
}

impl KeyFile {
    pub fn new(path: impl Into<std::path::PathBuf>) -> Self {
        Self {
            path: path.into(),
            key: None,
        }
    }

    /// Reads the key. A relative path is relative to `folder`, the configuration's folder.
    pub fn read(&mut self, folder: &std::path::Path) -> Result<(), String> {
        let text = std::fs::read_to_string(folder.join(&self.path))
            .map_err(|error| format!("{}: the key can't be read: {error}", self.path.display()))?;
        self.key = Some(Secret::new(text));
        Ok(())
    }

    /// The key as read with the configuration, or read now if it wasn't, as in a test.
    pub fn key(&self) -> Result<Secret, String> {
        match &self.key {
            Some(key) => Ok(key.clone()),
            None => std::fs::read_to_string(&self.path)
                .map(Secret::new)
                .map_err(|error| {
                    format!("{}: the key can't be read: {error}", self.path.display())
                }),
        }
    }
}

impl<'de> Deserialize<'de> for KeyFile {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        std::path::PathBuf::deserialize(deserializer).map(Self::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_file_is_read_once_and_its_key_never_prints() {
        let folder = std::env::temp_dir().join(format!("values-keyfile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).unwrap();
        std::fs::write(folder.join("id"), "PRIVATE KEY").unwrap();
        let mut file: KeyFile = serde_json::from_str("\"id\"").unwrap();
        assert!(file.read(std::path::Path::new("/no/such/folder")).is_err());
        file.read(&folder).unwrap();
        // Unreadable now, as after root is dropped: it was read before.
        std::fs::remove_file(folder.join("id")).unwrap();
        assert_eq!(file.key().unwrap().expose(), "PRIVATE KEY");
        assert!(!format!("{file:?}").contains("PRIVATE"));
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn it_does_not_print() {
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Settings {
            token: Secret,
        }
        let settings = Settings {
            token: Secret::new("hunter2"),
        };
        assert!(!format!("{settings:?}").contains("hunter2"));
        assert_eq!(settings.token.expose(), "hunter2");
    }
}
