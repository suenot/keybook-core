use anyhow::{Context, Result};
use std::path::PathBuf;

const SERVICE: &str = "cc.marketmaker.keybook";
const ACCOUNT: &str = "vault-identity";

/// Where the age identity (private key) of the vault lives.
pub enum IdentityStore {
    /// The system key store (default for the app): macOS login Keychain, or the Secret Service on Linux.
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
            IdentityStore::Keychain => system::load(),
            IdentityStore::File(p) => match std::fs::read_to_string(p) {
                Ok(s) => Ok(Some(s.trim().to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).context("identity file read failed"),
            },
        }
    }

    pub fn save(&self, identity: &str) -> Result<()> {
        match self {
            IdentityStore::Keychain => system::save(identity),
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

#[cfg(target_os = "macos")]
mod system {
    use super::{ACCOUNT, SERVICE};
    use anyhow::{Context, Result};

    pub fn load() -> Result<Option<String>> {
        match security_framework::passwords::get_generic_password(SERVICE, ACCOUNT) {
            Ok(b) => Ok(Some(String::from_utf8(b).context("identity is not utf-8")?)),
            Err(e) if e.code() == -25300 => Ok(None), // errSecItemNotFound
            Err(e) => Err(e).context("keychain read failed"),
        }
    }

    pub fn save(identity: &str) -> Result<()> {
        security_framework::passwords::set_generic_password(SERVICE, ACCOUNT, identity.as_bytes()).context("keychain write failed")
    }
}

#[cfg(target_os = "linux")]
mod system {
    use super::{ACCOUNT, SERVICE};
    use anyhow::{anyhow, Result};

    fn entry() -> Result<keyring::Entry> {
        keyring::Entry::new(SERVICE, ACCOUNT).map_err(|e| anyhow!("secret service unavailable: {e}"))
    }

    pub fn load() -> Result<Option<String>> {
        match entry()?.get_password() {
            Ok(s) => Ok(Some(s)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(anyhow!("secret service read failed: {e}")),
        }
    }

    pub fn save(identity: &str) -> Result<()> {
        entry()?.set_password(identity).map_err(|e| anyhow!("secret service write failed: {e}"))
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod system {
    use anyhow::{bail, Result};
    pub fn load() -> Result<Option<String>> {
        bail!("no system key store on this platform; set KEYBOOK_IDENTITY_FILE")
    }
    pub fn save(_identity: &str) -> Result<()> {
        bail!("no system key store on this platform; set KEYBOOK_IDENTITY_FILE")
    }
}
