use crate::identity::{self, IdentityStore, StoreInfo};
use age::secrecy::{ExposeSecret, SecretString};
use crate::model::{now_us, Entry, KEY_PREFIX};
use anyhow::{anyhow, bail, Context, Result};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A KeyBook vault: a fnox config (age provider) in its own directory, isolated from the user's own fnox setup.
pub struct Vault {
    dir: PathBuf,
    fnox_bin: PathBuf,
    /// Where the key is. Behind a lock because the app can move the key while it runs.
    store: std::sync::Mutex<IdentityStore>,
    /// The private key, read from the identity store once per process. Reading the Keychain item
    /// can bring up a system dialog, so a long-running program must not read it on every call.
    cached: std::sync::Mutex<Option<String>>,
    /// The password of a locked key file, once the user has given it. Kept for the run, so a move
    /// or a password change does not ask again; zeroed when dropped.
    password: std::sync::Mutex<Option<SecretString>>,
    /// Finds the key again before each use (`open_default`). A long-running program, such as the
    /// MCP server of an agent session, then follows a key that another process (the app's
    /// Settings, the CLI) moved while it ran, instead of looking in the old place forever.
    resolver: Option<Box<dyn Fn() -> IdentityStore + Send + Sync>>,
}

pub fn default_dir() -> PathBuf {
    if let Some(p) = std::env::var_os("KEYBOOK_HOME") {
        return p.into();
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_default();
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/KeyBook")
    } else {
        std::env::var_os("XDG_DATA_HOME").map(PathBuf::from).unwrap_or_else(|| home.join(".local/share")).join("keybook")
    }
}

/// fnox binary: `KEYBOOK_FNOX`, else a `fnox` next to this executable (app sidecar), else `fnox` on PATH.
pub fn find_fnox() -> PathBuf {
    if let Some(p) = std::env::var_os("KEYBOOK_FNOX") {
        return p.into();
    }
    // canonicalize: a symlink in ~/.local/bin must still find the fnox that sits next to the real binary
    if let Some(exe) = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()) {
        if let Some(side) = exe.parent().map(|d| d.join("fnox")) {
            if side.is_file() {
                return side;
            }
        }
    }
    PathBuf::from("fnox")
}

impl Vault {
    pub fn open(dir: PathBuf, fnox_bin: PathBuf, store: IdentityStore) -> Self {
        Vault { dir, fnox_bin, store: std::sync::Mutex::new(store), cached: std::sync::Mutex::new(None), password: std::sync::Mutex::new(None), resolver: None }
    }

    /// A vault whose key store is looked up again by `resolver` before each use.
    pub fn following(dir: PathBuf, fnox_bin: PathBuf, resolver: Box<dyn Fn() -> IdentityStore + Send + Sync>) -> Self {
        let store = resolver();
        Vault { resolver: Some(resolver), ..Self::open(dir, fnox_bin, store) }
    }

    pub fn open_default() -> Self {
        Self::following(default_dir(), find_fnox(), Box::new(IdentityStore::resolve))
    }

    fn store(&self) -> Result<IdentityStore> {
        let mut g = self.store.lock().map_err(|_| anyhow!("key store lock poisoned"))?;
        if let Some(resolve) = &self.resolver {
            let now = resolve();
            if *g != now {
                *g = now;
            }
        }
        Ok(g.clone())
    }

    /// Where the vault key is kept. Does not read the key.
    pub fn key_store(&self) -> Result<StoreInfo> {
        Ok(self.store()?.info())
    }

    fn password(&self) -> Result<std::sync::MutexGuard<'_, Option<SecretString>>> {
        self.password.lock().map_err(|_| anyhow!("password lock poisoned"))
    }

    /// The key is in a locked key file and has not been opened in this run yet.
    pub fn needs_password(&self) -> Result<bool> {
        let opened = self.cached.lock().map_err(|_| anyhow!("identity cache poisoned"))?.is_some();
        Ok(!opened && self.store()?.locked())
    }

    /// Opens a locked key file with the user's password. A wrong password fails with
    /// `identity::WrongPassword` and changes nothing.
    pub fn unlock_with(&self, password: SecretString) -> Result<()> {
        let store = self.store()?;
        let key = store.load(Some(&password))?.ok_or_else(|| anyhow!("vault identity not found in {}", store.describe()))?;
        *self.cached.lock().map_err(|_| anyhow!("identity cache poisoned"))? = Some(key);
        *self.password()? = Some(password);
        Ok(())
    }

    /// Moves the vault key to another store: copy, read back and compare, then remove the old copy.
    /// A key file is locked with `password` (KeyBook's own key file needs one). The encrypted
    /// entries do not change. A target that already holds a different key is left alone.
    pub fn move_key(&self, to: IdentityStore, password: Option<SecretString>) -> Result<StoreInfo> {
        let from = self.store()?;
        if from == to {
            return Ok(to.info());
        }
        if let Some(pw) = &password {
            identity::check_new_password(pw.expose_secret())?;
        }
        let key = self.identity()?;
        let pw = password.as_ref();
        match to.load(pw) {
            Ok(Some(k)) if k == key => {}
            Ok(Some(_)) => bail!("{} already holds a different key; KeyBook does not overwrite it", to.describe()),
            Ok(None) => to.save(&key, pw)?,
            Err(e) if identity::is_wrong_password(&e) || identity::is_password_needed(&e) => {
                bail!("{} already holds a key locked with another password; KeyBook does not overwrite it", to.describe())
            }
            Err(e) => return Err(e),
        }
        if to.load(pw)?.as_deref() != Some(key.as_str()) {
            bail!("the key read back from {} does not match; the old copy was kept", to.describe());
        }
        *self.store.lock().map_err(|_| anyhow!("key store lock poisoned"))? = to.clone();
        *self.password()? = password;
        from.delete().with_context(|| format!("the key is now in {}, but the old copy in {} was not removed", to.describe(), from.describe()))?;
        Ok(to.info())
    }

    /// Locks the key file with a new password. The current one is checked first.
    pub fn change_password(&self, current: SecretString, new: SecretString) -> Result<()> {
        let store = self.store()?;
        if !store.locked() {
            bail!("the key is not in a key file locked with a password");
        }
        identity::check_new_password(new.expose_secret())?;
        let key = store.load(Some(&current))?.ok_or_else(|| anyhow!("vault identity not found in {}", store.describe()))?;
        store.reseal(&key, &new)?;
        *self.password()? = Some(new);
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn config_path(&self) -> PathBuf {
        self.dir.join("fnox.toml")
    }

    fn identity(&self) -> Result<String> {
        let mut g = self.cached.lock().map_err(|_| anyhow!("identity cache poisoned"))?;
        if g.is_none() {
            let store = self.store()?;
            *g = store.load(self.password()?.as_ref())?;
            if g.is_none() {
                bail!("vault identity not found in {}", store.describe());
            }
        }
        g.clone().ok_or_else(|| anyhow!("vault identity not found"))
    }

    /// A vault was created here (its config exists). Does not read the key, so it never shows a Keychain dialog.
    pub fn has_config(&self) -> bool {
        self.config_path().is_file()
    }

    /// A vault exists and its key is there. A locked key file is not opened for this.
    pub fn is_initialized(&self) -> bool {
        self.config_path().is_file()
            && match self.store() {
                Ok(s @ IdentityStore::File(_)) => s.has_key().unwrap_or(false),
                Ok(IdentityStore::Keychain) => self.identity().is_ok(),
                Err(_) => false,
            }
    }

    /// Create the vault: fresh age identity into the identity store, public recipient into fnox.toml.
    /// Returns the identity so the caller can show it once as a recovery key.
    pub fn init(&self) -> Result<String> {
        if self.config_path().exists() {
            bail!("vault already exists at {}", self.dir.display());
        }
        let store = self.store()?;
        if store.has_key()? {
            bail!("an identity already exists in the identity store; refusing to overwrite it");
        }
        use age::secrecy::ExposeSecret;
        let id = age::x25519::Identity::generate();
        let secret = id.to_string().expose_secret().to_string();
        let recipient = id.to_public().to_string();
        store.save(&secret, self.password()?.as_ref())?;
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir)?;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.dir.join("fnox-config"))?;
        }
        let toml = format!(
            "# KeyBook vault. Values are age-encrypted; the private key lives in the identity store, not here.\ndefault_provider = \"age\"\nif_missing = \"error\"\n\n[providers.age]\ntype = \"age\"\nrecipients = [\"{recipient}\"]\n"
        );
        write_private(&self.config_path(), &toml)?;
        Ok(secret)
    }

    /// The vault private key. Whoever holds it can decrypt every entry.
    pub fn recovery_key(&self) -> Result<String> {
        self.identity()
    }

    fn fnox(&self) -> Result<Command> {
        let identity = self.identity()?;
        let mut c = Command::new(&self.fnox_bin);
        c.env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin")
            .env("HOME", std::env::var_os("HOME").unwrap_or_default())
            .env("FNOX_CONFIG_DIR", self.dir.join("fnox-config"))
            .env("FNOX_AGE_KEY", identity)
            .current_dir(&self.dir)
            .arg("-c")
            .arg(self.config_path());
        Ok(c)
    }

    fn run(&self, mut cmd: Command, stdin: Option<&str>) -> Result<String> {
        cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = cmd.spawn().with_context(|| format!("cannot start fnox at {}", self.fnox_bin.display()))?;
        if let Some(data) = stdin {
            let mut si = child.stdin.take().ok_or_else(|| anyhow!("no stdin"))?;
            let data = data.to_string();
            // write from a thread: large payloads would deadlock against a full stdout pipe otherwise
            let h = std::thread::spawn(move || si.write_all(data.as_bytes()));
            let out = child.wait_with_output()?;
            h.join().map_err(|_| anyhow!("stdin writer panicked"))??;
            return finish(out);
        }
        finish(child.wait_with_output()?)
    }

    /// All entries, decrypted in one fnox call.
    pub fn list(&self) -> Result<Vec<Entry>> {
        let mut c = self.fnox()?;
        c.args(["export", "--all", "-f", "json"]);
        let out = self.run(c, None)?;
        let v: serde_json::Value = serde_json::from_str(&out).context("fnox export is not json")?;
        let secrets = v.get("secrets").and_then(|s| s.as_object()).ok_or_else(|| anyhow!("fnox export has no secrets object"))?;
        let mut entries = Vec::new();
        for (k, val) in secrets {
            if !k.starts_with(KEY_PREFIX) {
                continue;
            }
            let s = val.as_str().ok_or_else(|| anyhow!("entry {k} is not a string"))?;
            entries.push(serde_json::from_str::<Entry>(s).with_context(|| format!("entry {k} is not valid"))?);
        }
        entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(entries)
    }

    /// Create or update one entry.
    pub fn put(&self, mut e: Entry) -> Result<Entry> {
        if e.id.is_empty() {
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
            e.id = hex::encode(b);
        }
        let now = now_us();
        if e.created_us == 0 {
            e.created_us = now;
        }
        e.updated_us = now;
        let mut c = self.fnox()?;
        c.args(["set", &e.key(), "--provider", "age"]);
        self.run(c, Some(&serde_json::to_string(&e)?))?;
        Ok(e)
    }

    /// Import an Authenticator export: attach to matching logins, add the rest to the 2FA folder.
    pub fn import_authenticator(&self, path: &Path) -> Result<(crate::authenticator::ParseStats, crate::authenticator::MergeStats)> {
        let (accounts, ps) = crate::authenticator::parse(path)?;
        let existing = self.list()?;
        let (to_write, ms) = crate::authenticator::plan(&existing, &accounts);
        if !to_write.is_empty() {
            self.put_many(&to_write)?;
        }
        Ok((ps, ms))
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        let key = format!("{KEY_PREFIX}{}", id.to_uppercase());
        let mut c = self.fnox()?;
        c.args(["remove", &key]);
        self.run(c, None)?;
        Ok(())
    }

    /// Encrypt many entries at once (one fnox call). Values go through stdin only.
    pub fn put_many(&self, entries: &[Entry]) -> Result<()> {
        let mut map = serde_json::Map::new();
        for e in entries {
            map.insert(e.key(), serde_json::Value::String(serde_json::to_string(e)?));
        }
        let mut c = self.fnox()?;
        c.args(["import", "json", "-p", "age", "--force"]);
        self.run(c, Some(&serde_json::to_string(&map)?))?;
        Ok(())
    }
}

fn finish(out: std::process::Output) -> Result<String> {
    if out.status.success() {
        return Ok(String::from_utf8(out.stdout).context("fnox output is not utf-8")?);
    }
    // stderr only, first lines; stdout may hold secret values.
    let err = String::from_utf8_lossy(&out.stderr);
    let first: Vec<&str> = err.lines().take(3).collect();
    bail!("fnox failed ({}): {}", out.status, first.join(" | "))
}

fn write_private(p: &Path, body: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)?;
    f.write_all(body.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod key_move_tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("kb-move-{}-{name}", std::process::id()))
    }

    fn pw(s: &str) -> SecretString {
        SecretString::from(s.to_string())
    }

    #[test]
    fn move_key_copies_checks_and_removes_the_old_copy() {
        let root = tmp("ok");
        let (a, b) = (IdentityStore::File(root.join("a/identity.txt")), IdentityStore::File(root.join("b/identity.age")));
        a.save("AGE-SECRET-KEY-1MOVE", None).unwrap();
        let v = Vault::open(root.join("vault"), PathBuf::from("fnox"), a.clone());
        assert!(v.move_key(b.clone(), Some(pw("short"))).is_err(), "a short password is refused");
        let info = v.move_key(b.clone(), Some(pw("correct horse battery"))).unwrap();
        assert_eq!(info.kind, "file");
        assert!(info.locked);
        assert!(info.path.unwrap().ends_with("b/identity.age"));
        assert_eq!(a.load(None).unwrap(), None, "old copy removed");
        assert!(b.locked());
        assert_eq!(b.load(Some(&pw("correct horse battery"))).unwrap().as_deref(), Some("AGE-SECRET-KEY-1MOVE"));
        assert_eq!(v.recovery_key().unwrap(), "AGE-SECRET-KEY-1MOVE");
        // moving to where the key already is does nothing
        v.move_key(b.clone(), None).unwrap();
        // a new run has to give the password
        let v2 = Vault::open(root.join("vault"), PathBuf::from("fnox"), b.clone());
        assert!(v2.needs_password().unwrap());
        assert!(identity::is_password_needed(&v2.recovery_key().unwrap_err()));
        assert!(identity::is_wrong_password(&v2.unlock_with(pw("not the password")).unwrap_err()));
        assert!(v2.needs_password().unwrap());
        v2.unlock_with(pw("correct horse battery")).unwrap();
        assert!(!v2.needs_password().unwrap());
        assert_eq!(v2.recovery_key().unwrap(), "AGE-SECRET-KEY-1MOVE");
        // change the password, then move back out of the file
        assert!(identity::is_wrong_password(&v2.change_password(pw("not the password"), pw("a brand new password")).unwrap_err()));
        v2.change_password(pw("correct horse battery"), pw("a brand new password")).unwrap();
        assert_eq!(b.load(Some(&pw("a brand new password"))).unwrap().as_deref(), Some("AGE-SECRET-KEY-1MOVE"));
        let c = IdentityStore::File(root.join("c/identity.txt"));
        v2.move_key(c.clone(), None).unwrap();
        assert!(!v2.key_store().unwrap().locked);
        assert_eq!(b.load(None).unwrap(), None);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_default_vault_follows_a_key_moved_by_another_process() {
        let root = tmp("follow");
        let (old, new) = (IdentityStore::File(root.join("a/identity.txt")), IdentityStore::File(root.join("b/identity.age")));
        let at = std::sync::Arc::new(std::sync::Mutex::new(old.clone()));
        let seen = at.clone();
        let v = Vault::following(root.join("vault"), PathBuf::from("fnox"), Box::new(move || seen.lock().unwrap().clone()));
        let e = v.recovery_key().unwrap_err().to_string();
        assert!(e.contains("a/identity.txt"), "the error names where it looked: {e}");
        // another process puts the key into a locked file while this one runs
        new.save("AGE-SECRET-KEY-1FOLLOW", Some(&pw("correct horse battery"))).unwrap();
        *at.lock().unwrap() = new.clone();
        assert!(v.needs_password().unwrap(), "the moved key is found and is locked");
        v.unlock_with(pw("correct horse battery")).unwrap();
        assert_eq!(v.recovery_key().unwrap(), "AGE-SECRET-KEY-1FOLLOW");
        // a vault opened on a fixed store does not follow
        let fixed = Vault::open(root.join("vault"), PathBuf::from("fnox"), old.clone());
        assert!(fixed.recovery_key().is_err());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn move_key_never_overwrites_a_different_key() {
        let root = tmp("clash");
        let (a, b, c) = (IdentityStore::File(root.join("a/identity.txt")), IdentityStore::File(root.join("b/identity.txt")), IdentityStore::File(root.join("c/identity.age")));
        a.save("AGE-SECRET-KEY-1MINE", None).unwrap();
        b.save("AGE-SECRET-KEY-1OTHER", None).unwrap();
        c.save("AGE-SECRET-KEY-1MINE", Some(&pw("someone else's password"))).unwrap();
        let v = Vault::open(root.join("vault"), PathBuf::from("fnox"), a.clone());
        assert!(v.move_key(b.clone(), None).is_err());
        assert!(v.move_key(c.clone(), Some(pw("my own long password"))).is_err(), "a file locked with another password is left alone");
        assert_eq!(a.load(None).unwrap().as_deref(), Some("AGE-SECRET-KEY-1MINE"), "source kept");
        assert_eq!(b.load(None).unwrap().as_deref(), Some("AGE-SECRET-KEY-1OTHER"), "target untouched");
        assert!(v.key_store().unwrap().path.unwrap().ends_with("a/identity.txt"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
