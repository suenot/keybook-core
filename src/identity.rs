use anyhow::{Context, Result};
use std::path::PathBuf;

const SERVICE: &str = "cc.marketmaker.keybook";
const ACCOUNT: &str = "vault-identity";

/// Where the age identity (private key) of the vault lives.
pub enum IdentityStore {
    /// macOS login Keychain (default for the app).
    Keychain,
    /// Plain file, 0600. For tests and headless use only.
    File(PathBuf),
}

impl IdentityStore {
    /// `KEYBOOK_IDENTITY_FILE` selects the file store, otherwise the Keychain.
    pub fn from_env() -> Self {
        match std::env::var_os("KEYBOOK_IDENTITY_FILE") {
            Some(p) => IdentityStore::File(p.into()),
            None => IdentityStore::Keychain,
        }
    }

    pub fn load(&self) -> Result<Option<String>> {
        match self {
            IdentityStore::Keychain => match security_framework::passwords::get_generic_password(SERVICE, ACCOUNT) {
                Ok(b) => Ok(Some(String::from_utf8(b).context("identity is not utf-8")?)),
                Err(e) if e.code() == -25300 => Ok(None), // errSecItemNotFound
                Err(e) => Err(e).context("keychain read failed"),
            },
            IdentityStore::File(p) => match std::fs::read_to_string(p) {
                Ok(s) => Ok(Some(s.trim().to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).context("identity file read failed"),
            },
        }
    }

    pub fn save(&self, identity: &str) -> Result<()> {
        match self {
            IdentityStore::Keychain => security_framework::passwords::set_generic_password(SERVICE, ACCOUNT, identity.as_bytes())
                .context("keychain write failed"),
            IdentityStore::File(p) => {
                use std::os::unix::fs::OpenOptionsExt;
                use std::io::Write;
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).context("identity file create failed")?;
                f.write_all(identity.as_bytes())?;
                Ok(())
            }
        }
    }
}
