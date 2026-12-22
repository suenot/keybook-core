pub use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use std::path::{Path, PathBuf};

const SERVICE: &str = "cc.marketmaker.keybook";
const ACCOUNT: &str = "vault-identity";
/// First line of every age file. A key file that starts with it is locked with a password.
const AGE_HEADER: &[u8] = b"age-encryption.org/v1";
/// Shortest password KeyBook accepts for the key file (the Bitwarden minimum).
pub const MIN_PASSWORD: usize = 12;
/// scrypt work factor of the key file, N = 2^18 (256 MiB, about a second): the default of the
/// reference age. Fixed rather than measured, so a busy or slow run never writes a weaker file.
const WORK_FACTOR: u8 = 18;
/// Highest work factor KeyBook reads, as in the reference age.
const MAX_WORK_FACTOR: u8 = 22;

/// The key file is locked with a password and none was given: ask the user for it.
#[derive(Debug, thiserror::Error)]
#[error("the key file is locked with a password")]
pub struct PasswordNeeded;

/// The password does not open the key file.
#[derive(Debug, thiserror::Error)]
#[error("wrong password")]
pub struct WrongPassword;

pub fn is_password_needed(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<PasswordNeeded>())
}

pub fn is_wrong_password(e: &anyhow::Error) -> bool {
    e.chain().any(|c| c.is::<WrongPassword>())
}

/// Checks a new password for the key file.
pub fn check_new_password(p: &str) -> Result<()> {
    if p.chars().count() < MIN_PASSWORD {
        bail!("use at least {MIN_PASSWORD} characters");
    }
    Ok(())
}

/// Locks the key with a password: an age file with one scrypt recipient, the same format as
/// `age -p`, so `age -d` opens it too.
fn seal(identity: &str, password: &SecretString) -> Result<Vec<u8>> {
    let mut r = age::scrypt::Recipient::new(password.clone());
    r.set_work_factor(WORK_FACTOR);
    age::encrypt(&r, identity.as_bytes()).map_err(|e| anyhow!("key file encryption failed: {e}"))
}

fn open_sealed(bytes: &[u8], password: &SecretString) -> Result<String> {
    let mut i = age::scrypt::Identity::new(password.clone());
    i.set_max_work_factor(MAX_WORK_FACTOR);
    match age::decrypt(&i, bytes) {
        Ok(b) => Ok(String::from_utf8(b).context("identity is not utf-8")?.trim().to_string()),
        Err(age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys) => Err(WrongPassword.into()),
        Err(e) => Err(anyhow!("key file decryption failed: {e}")),
    }
}

/// Writes a new file, mode 0600 in a 0700 folder. Never replaces an existing file.
fn write_new(p: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = p.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir).context("key folder create failed")?;
    }
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p).context("identity file create failed")?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

/// Where the age identity (private key) of the vault lives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IdentityStore {
    /// The system key store: macOS login Keychain, or the Secret Service on Linux. Another program
    /// needs the user's approval to read it.
    Keychain,
    /// A file, mode 0600 in a 0700 directory. KeyBook's own key file is locked with the user's
    /// password (age with scrypt); a plain file is read only when `KEYBOOK_IDENTITY_FILE` names
    /// it (tests, servers) or when it is the unlocked file of KeyBook 0.10.0, waiting for a password.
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
    /// The key file is locked with a password.
    pub locked: bool,
}

impl IdentityStore {
    fn config_dir() -> PathBuf {
        let base = std::env::var_os("XDG_CONFIG_HOME").map(PathBuf::from).unwrap_or_else(|| {
            std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default().join(".config")
        });
        base.join("keybook")
    }

    /// The key file KeyBook uses when the key is kept in a file: `~/.config/keybook/identity.age`
    /// (`$XDG_CONFIG_HOME/keybook` when set), locked with the user's password. It is outside the
    /// vault folder, so a copy of the vault does not carry the key with it.
    pub fn default_file() -> PathBuf {
        Self::config_dir().join("identity.age")
    }

    /// The unlocked key file of KeyBook 0.10.0. It is still read, so nobody is locked out, and the
    /// app asks for a password to lock it (a move to `default_file`, which removes this one).
    pub fn legacy_file() -> PathBuf {
        Self::config_dir().join("identity.txt")
    }

    /// `KEYBOOK_IDENTITY_FILE` when set; else the key file when it exists; else the Keychain.
    /// Where the key is is the setting itself, so the app, the CLI and the MCP server always agree
    /// and there is no second config to drift from it.
    pub fn resolve() -> Self {
        if let Some(p) = std::env::var_os("KEYBOOK_IDENTITY_FILE") {
            return IdentityStore::File(p.into());
        }
        for f in [Self::default_file(), Self::legacy_file()] {
            if f.is_file() {
                return IdentityStore::File(f);
            }
        }
        IdentityStore::Keychain
    }

    /// The key file is locked with a password. Reads only the first line of the file.
    pub fn locked(&self) -> bool {
        use std::io::Read;
        let IdentityStore::File(p) = self else { return false };
        let mut head = [0u8; 21];
        std::fs::File::open(p).and_then(|mut f| f.read_exact(&mut head)).is_ok() && head == AGE_HEADER
    }

    /// The store holds a key. For a file this does not need the password.
    pub fn has_key(&self) -> Result<bool> {
        match self {
            IdentityStore::Keychain => Ok(system::load()?.is_some()),
            IdentityStore::File(p) => Ok(p.is_file()),
        }
    }

    /// The store is pinned by `KEYBOOK_IDENTITY_FILE` (tests, headless use).
    pub fn env_fixed() -> bool {
        std::env::var_os("KEYBOOK_IDENTITY_FILE").is_some()
    }

    pub fn info(&self) -> StoreInfo {
        match self {
            IdentityStore::Keychain => StoreInfo { kind: "keychain", path: None, file: Self::default_file().display().to_string(), fixed: Self::env_fixed(), locked: false },
            IdentityStore::File(p) => StoreInfo { kind: "file", path: Some(p.display().to_string()), file: Self::default_file().display().to_string(), fixed: Self::env_fixed(), locked: self.locked() },
        }
    }

    /// For messages: "the Keychain" or "the file <path>".
    pub fn describe(&self) -> String {
        match self {
            IdentityStore::Keychain => "the Keychain".into(),
            IdentityStore::File(p) => format!("the file {}", p.display()),
        }
    }

    /// Reads the key. A locked key file needs its password: without one this fails with
    /// `PasswordNeeded`, with a wrong one with `WrongPassword`. The Keychain ignores the password.
    pub fn load(&self, password: Option<&SecretString>) -> Result<Option<String>> {
        match self {
            IdentityStore::Keychain => system::load(),
            IdentityStore::File(p) => match std::fs::read(p) {
                Ok(b) if b.starts_with(AGE_HEADER) => open_sealed(&b, password.ok_or(PasswordNeeded)?).map(Some),
                Ok(b) => Ok(Some(String::from_utf8(b).context("identity is not utf-8")?.trim().to_string())),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e).context("identity file read failed"),
            },
        }
    }

    /// Stores the key. A file with a password is locked with it; KeyBook's own key file is never
    /// written without one. An existing key file is never overwritten.
    pub fn save(&self, identity: &str, password: Option<&SecretString>) -> Result<()> {
        match self {
            IdentityStore::Keychain => system::save(identity),
            IdentityStore::File(p) => match password {
                Some(pw) => write_new(p, &seal(identity, pw)?),
                None if *p == Self::default_file() || *p == Self::legacy_file() => bail!("the key file needs a password"),
                None => write_new(p, identity.as_bytes()),
            },
        }
    }

    /// Locks the key file with a new password: the new file is written next to it, opened with
    /// the new password and compared, and only then renamed over the old one.
    pub fn reseal(&self, identity: &str, password: &SecretString) -> Result<()> {
        let IdentityStore::File(p) = self else { bail!("only a key file has a password") };
        let tmp = p.with_extension("age.new");
        let _ = std::fs::remove_file(&tmp);
        write_new(&tmp, &seal(identity, password)?)?;
        let back = std::fs::read(&tmp).context("new key file read failed").and_then(|b| open_sealed(&b, password));
        if back.ok().as_deref() != Some(identity) {
            let _ = std::fs::remove_file(&tmp);
            bail!("the new key file did not read back the same key; the old one was kept");
        }
        std::fs::rename(&tmp, p).context("key file replace failed")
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

/// Before a restore writes `key` into the Keychain: a different key already there is kept under
/// the account name `vault-identity.old-<µs>` instead of being overwritten. Returns that name.
pub fn keychain_set_aside(key: &str) -> Result<Option<String>> {
    match system::load()? {
        Some(old) if old.trim() != key => {
            let account = format!("{ACCOUNT}.old-{}", crate::model::now_us());
            system::save_as(&account, &old)?;
            Ok(Some(account))
        }
        _ => Ok(None),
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
        save_as(ACCOUNT, identity)
    }

    pub fn save_as(account: &str, identity: &str) -> Result<()> {
        security_framework::passwords::set_generic_password(SERVICE, account, identity.as_bytes()).context("keychain write failed")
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

    pub fn save_as(account: &str, identity: &str) -> Result<()> {
        keyring::Entry::new(SERVICE, account)
            .and_then(|e| e.set_password(identity))
            .map_err(|e| anyhow!("secret service write failed: {e}"))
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
    pub fn save_as(_account: &str, _identity: &str) -> Result<()> {
        bail!("no system key store on this platform; keep the key in a file")
    }
    pub fn delete() -> Result<()> {
        bail!("no system key store on this platform; keep the key in a file")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn file_store_round_trip_and_delete() {
        let dir = std::env::temp_dir().join(format!("kb-id-{}", std::process::id()));
        let s = IdentityStore::File(dir.join("sub").join("identity.txt"));
        assert_eq!(s.load(None).unwrap(), None);
        s.save("AGE-SECRET-KEY-1TEST", None).unwrap();
        assert!(!s.locked());
        let IdentityStore::File(p) = &s else { unreachable!() };
        assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(p.parent().unwrap()).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(s.load(None).unwrap().as_deref(), Some("AGE-SECRET-KEY-1TEST"));
        assert!(s.save("other", None).is_err(), "an existing key file is never overwritten");
        s.delete().unwrap();
        s.delete().unwrap();
        assert_eq!(s.load(None).unwrap(), None);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn locked_file_needs_the_password() {
        let dir = std::env::temp_dir().join(format!("kb-lock-{}", std::process::id()));
        let s = IdentityStore::File(dir.join("identity.age"));
        let pw = SecretString::from("correct horse battery".to_string());
        s.save("AGE-SECRET-KEY-1TEST", Some(&pw)).unwrap();
        assert!(s.locked());
        let IdentityStore::File(p) = &s else { unreachable!() };
        let raw = std::fs::read(p).unwrap();
        assert!(raw.starts_with(AGE_HEADER));
        assert!(String::from_utf8_lossy(&raw).lines().nth(1).is_some_and(|l| l.starts_with("-> scrypt ") && l.ends_with(" 18")), "scrypt stanza with work factor 18");
        assert!(!raw.windows(14).any(|w| w == b"AGE-SECRET-KEY"), "the key is not in the file in the clear");
        assert!(is_password_needed(&s.load(None).unwrap_err()));
        assert!(is_wrong_password(&s.load(Some(&SecretString::from("wrong password!!".to_string()))).unwrap_err()));
        assert_eq!(s.load(Some(&pw)).unwrap().as_deref(), Some("AGE-SECRET-KEY-1TEST"));
        let pw2 = SecretString::from("a different long password".to_string());
        s.reseal("AGE-SECRET-KEY-1TEST", &pw2).unwrap();
        assert!(is_wrong_password(&s.load(Some(&pw)).unwrap_err()));
        assert_eq!(s.load(Some(&pw2)).unwrap().as_deref(), Some("AGE-SECRET-KEY-1TEST"));
        assert_eq!(std::fs::metadata(p).unwrap().permissions().mode() & 0o777, 0o600);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn own_key_file_is_never_written_in_the_clear() {
        assert!(IdentityStore::File(IdentityStore::default_file()).save("AGE-SECRET-KEY-1TEST", None).is_err());
        assert!(check_new_password("short").is_err());
        assert!(check_new_password("twelve chars").is_ok());
    }

    #[test]
    fn store_names() {
        assert_eq!(store_named("keychain").unwrap(), IdentityStore::Keychain);
        assert_eq!(store_named("file").unwrap(), IdentityStore::File(IdentityStore::default_file()));
        assert!(store_named("cloud").is_err());
        assert!(IdentityStore::default_file().ends_with("keybook/identity.age"));
    }
}
