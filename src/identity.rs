use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::path::PathBuf;

const SERVICE: &str = "cc.marketmaker.keybook";
const ACCOUNT: &str = "vault-identity";

/// Where the age identity (private key) of the vault lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStore {
    /// The system key store: macOS login Keychain, or the Secret Service on Linux. Another program
    /// needs the user's approval to read it.
    Keychain,
    /// A plain file, mode 0600 in a 0700 directory. Any program running as the user can read it
    /// without asking; FileVault protects it while the Mac is off.
    File(PathBuf),
}

/// Where the key is, for the app and the CLI. Never holds the key itself.
#[derive(Clone, Debug, Serialize)]
pub struct StoreInfo {
    /// "keychain" or "file".
    pub kind: &'static str,
    /// The key file, for the file store.
    pub path: Option<String>,
    /// The file a move to the file store writes: `IdentityStore::default_file()`.
    pub file: String,
    /// `KEYBOOK_IDENTITY_FILE` is set, so the store cannot be changed here.
    pub fixed: bool,
}

impl IdentityStore {
    /// The key file KeyBook uses when the key is kept in a file: `~/.config/keybook/identity.txt`
    /// (`$XDG_CONFIG_HOME/keybook` when set). It is outside the vault folder, so a copy of the
    /// vault does not carry the key with it.
    pub fn default_file() -> PathBuf {
        let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| {
            std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default().join(".config")
        });
        base.join("keybook").join("identity.txt")
    }

    /// `KEYBOOK_IDENTITY_FILE` when set; else the default key file when it exists; else the
    /// Keychain. Where the key is is the setting itself, so the app, the CLI and the MCP server
    /// always agree and there is no second config to drift from it.
    pub fn resolve() -> Self {
        if let Some(p) = std::env::var_os("KEYBOOK_IDENTITY_FILE") {
            return IdentityStore::File(p.into());
        }
        let f = Self::default_file();
        if f.is_file() {
            IdentityStore::File(f)
        } else {
            IdentityStore::Keychain
        }
    }

    /// The store is pinned by `KEYBOOK_IDENTITY_FILE` (tests, headless use).
    pub fn env_fixed() -> bool {
        std::env::var_os("KEYBOOK_IDENTITY_FILE").is_some()
    }

    pub fn info(&self) -> StoreInfo {
        match self {
            IdentityStore::Keychain => StoreInfo { kind: "keychain", path: None, file: Self::default_file().display().to_string(), fixed: Self::env_fixed() },
            IdentityStore::File(p) => StoreInfo { kind: "file", path: Some(p.display().to_string()), file: Self::default_file().display().to_string(), fixed: Self::env_fixed() },
        }
    }

    /// For messages: "the Keychain" or "the file <path>".
    pub fn describe(&self) -> String {
        match self {
            IdentityStore::Keychain => "the Keychain".into(),
            IdentityStore::File(p) => format!("the file {}", p.display()),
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
                use std::io::Write;
                use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
                if let Some(dir) = p.parent() {
                    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).context("key folder create failed")?;
                }
                let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).context("identity file create failed")?;
                f.write_all(identity.as_bytes())?;
                f.sync_all()?;
                Ok(())
            }
        }
    }

    /// Removes the key from this store. A store that holds no key is not an error.
    pub fn delete(&self) -> Result<()> {
        match self {
            IdentityStore::Keychain => system::delete(),
            IdentityStore::File(p) => match std::fs::remove_file(p) {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e).context("identity file remove failed"),
            },
        }
    }
}

/// Parses "keychain" or "file" (the default key file) for the CLI and the app.
pub fn store_named(name: &str) -> Result<IdentityStore> {
    match name {
        "keychain" => Ok(IdentityStore::Keychain),
        "file" => Ok(IdentityStore::File(IdentityStore::default_file())),
        _ => bail!("unknown key store {name:?}; use keychain or file"),
    }
}

#[cfg(target_os = "macos")]
mod system {
    use super::{ACCOUNT, SERVICE};
    use anyhow::{Context, Result};

    const NOT_FOUND: i32 = -25300; // errSecItemNotFound

    pub fn load() -> Result<Option<String>> {
        match security_framework::passwords::get_generic_password(SERVICE, ACCOUNT) {
            Ok(b) => Ok(Some(String::from_utf8(b).context("identity is not utf-8")?)),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err(e).context("keychain read failed"),
        }
    }

    pub fn save(identity: &str) -> Result<()> {
        security_framework::passwords::set_generic_password(SERVICE, ACCOUNT, identity.as_bytes()).context("keychain write failed")
    }

    pub fn delete() -> Result<()> {
        match security_framework::passwords::delete_generic_password(SERVICE, ACCOUNT) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == NOT_FOUND => Ok(()),
            Err(e) => Err(e).context("keychain delete failed"),
        }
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

    pub fn delete() -> Result<()> {
        match entry()?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(anyhow!("secret service delete failed: {e}")),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod system {
    use anyhow::{bail, Result};
    pub fn load() -> Result<Option<String>> {
        bail!("no system key store on this platform; keep the key in a file")
    }
    pub fn save(_identity: &str) -> Result<()> {
        bail!("no system key store on this platform; keep the key in a file")
    }
    pub fn delete() -> Result<()> {
        bail!("no system key store on this platform; keep the key in a file")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_store_round_trip_and_delete() {
        let dir = std::env::temp_dir().join(format!("kb-id-{}", std::process::id()));
        let s = IdentityStore::File(dir.join("sub").join("identity.txt"));
        assert_eq!(s.load().unwrap(), None);
        s.save("AGE-SECRET-KEY-1TEST").unwrap();
        use std::os::unix::fs::PermissionsExt;
        let IdentityStore::File(p) = &s else { unreachable!() };
        assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(s.load().unwrap().as_deref(), Some("AGE-SECRET-KEY-1TEST"));
        assert!(s.save("other").is_err(), "an existing key file is never overwritten");
        s.delete().unwrap();
        s.delete().unwrap();
        assert_eq!(s.load().unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn store_names() {
        assert_eq!(store_named("keychain").unwrap(), IdentityStore::Keychain);
        assert_eq!(store_named("file").unwrap(), IdentityStore::File(IdentityStore::default_file()));
        assert!(store_named("cloud").is_err());
        assert!(IdentityStore::default_file().ends_with("keybook/identity.txt"));
    }
}
