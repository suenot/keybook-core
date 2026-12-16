use serde::{Deserialize, Serialize};

/// Prefix of every fnox secret key that holds a KeyBook entry.
pub const KEY_PREFIX: &str = "KB_";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    #[default]
    Login,
    Note,
}

/// One vault entry. Stored as a JSON blob, age-encrypted by fnox, under the key `KB_<id>`.
/// Timestamps are integer microseconds since the Unix epoch.
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Entry {
    pub id: String,
    #[serde(default)]
    pub kind: Kind,
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub totp: String,
    #[serde(default)]
    pub notes: String,
    /// Public half of a key pair whose private key is the password (an RSA key), PEM or OpenSSH.
    /// Not secret.
    #[serde(default)]
    pub public_key: String,
    #[serde(default)]
    pub folder: String,
    #[serde(default)]
    pub favorite: bool,
    #[serde(default)]
    pub created_us: i64,
    #[serde(default)]
    pub updated_us: i64,
}

// Secrets must never reach logs through Debug.
impl std::fmt::Debug for Entry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Entry").field("id", &self.id).field("name", &"<redacted>").finish()
    }
}

impl Entry {
    pub fn key(&self) -> String {
        format!("{KEY_PREFIX}{}", self.id.to_uppercase())
    }
}

pub fn now_us() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as i64).unwrap_or(0)
}
