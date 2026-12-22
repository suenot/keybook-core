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

/// Shown when the recovery key is the key of some other vault.
pub const NOT_THIS_VAULT: &str = "This recovery key does not open this vault.";
/// Shown when the text is not an age private key at all.
pub const NOT_A_KEY: &str = "This is not a recovery key. It starts with AGE-SECRET-KEY-1.";
/// Shown when a file picked as a backup is not a KeyBook vault file.
pub const NOT_A_BACKUP: &str = "This file is not a KeyBook backup.";

/// What the stored key does for this vault.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum KeyState {
    /// The key is there and the vault is encrypted to it.
    Ok,
    /// No key in the store: a new Mac, a wiped Keychain, a deleted key file.
    Missing,
    /// A key that does not open this vault, such as the key of a second vault made here.
    Wrong,
}

/// Where a restored key went, and what was set aside to make room (paths, a Keychain account).
#[derive(Clone, Debug, serde::Serialize)]
pub struct Restored {
    pub store: StoreInfo,
    pub kept: Vec<String>,
}

/// The public keys a vault file is encrypted to: the age keys under `[providers.age]`.
fn recipients_in(toml: &str) -> Vec<String> {
    let mut in_age = false;
    let mut out = Vec::new();
    for line in toml.lines() {
        let l = line.trim();
        if l.starts_with('[') && l.ends_with(']') && !l.contains('"') {
            if in_age {
                break;
            }
            in_age = l == "[providers.age]";
            continue;
        }
        if in_age {
            out.extend(l.split(|c: char| !c.is_ascii_alphanumeric()).filter(|w| w.starts_with("age1") && w.len() > 50).map(str::to_string));
        }
    }
    out
}

/// A recovery key as typed or pasted (spaces and line breaks dropped, any letter case): the key
/// itself and its public half.
fn parse_recovery(text: &str) -> Result<(String, String)> {
    let key = text.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_ascii_uppercase();
    let id: age::x25519::Identity = key.parse().map_err(|_| anyhow!(NOT_A_KEY))?;
    Ok((key, id.to_public().to_string()))
}

/// The password a restored key file is locked with; the Keychain takes none.
fn restore_password(to: &IdentityStore, password: Option<SecretString>) -> Result<Option<SecretString>> {
    if IdentityStore::env_fixed() {
        bail!("KEYBOOK_IDENTITY_FILE is set, so the key stays in that file; unset it to restore");
    }
    match (to, password) {
        (IdentityStore::File(_), Some(p)) => {
            identity::check_new_password(p.expose_secret())?;
            Ok(Some(p))
        }
        (IdentityStore::File(_), None) => bail!("the key file needs a password"),
        (IdentityStore::Keychain, _) => Ok(None),
    }
}

/// Renames a key file out of the way to `<name>.old-<µs>`: (where it was, where it is now).
fn set_aside(p: &Path) -> Result<(PathBuf, PathBuf)> {
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let to = p.with_file_name(format!("{name}.old-{}", now_us()));
    std::fs::rename(p, &to).with_context(|| format!("could not move {} out of the way", p.display()))?;
    Ok((p.to_path_buf(), to))
}

/// Undoes `set_aside` after a restore that failed.
fn put_back(kept: &[(PathBuf, PathBuf)]) {
    for (was, now) in kept {
        let _ = std::fs::rename(now, was);
    }
}

/// Year, month and day of a moment, in UTC.
pub(crate) fn date_of(now_us: i64) -> (i64, i64, i64) {
    // days since 1970-01-01 to a civil date (H. Hinnant's algorithm)
    let z = now_us.div_euclid(86_400_000_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// A file name for a backup made on `now_us`: "KeyBook backup 2026-12-17.toml".
pub fn backup_name(now_us: i64) -> String {
    let (y, m, d) = date_of(now_us);
    format!("KeyBook backup {y:04}-{m:02}-{d:02}.toml")
}

/// `backup_name` for today in the local time zone, the date the user sees on the clock.
pub fn backup_name_today() -> String {
    let now = now_us();
    // SAFETY: localtime_r only writes the `tm` it is given; a zeroed `tm` is a valid value.
    let offset = unsafe {
        let t = (now / 1_000_000) as libc::time_t;
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&t, &mut tm).is_null() { 0 } else { tm.tm_gmtoff as i64 * 1_000_000 }
    };
    backup_name(now + offset)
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

    pub(crate) fn config_path(&self) -> PathBuf {
        self.dir.join("fnox.toml")
    }

    /// The key from the store, read once per run; None when the store holds none.
    fn stored_key(&self) -> Result<Option<String>> {
        let mut g = self.cached.lock().map_err(|_| anyhow!("identity cache poisoned"))?;
        if g.is_none() {
            *g = self.store()?.load(self.password()?.as_ref())?;
        }
        Ok(g.clone())
    }

    fn identity(&self) -> Result<String> {
        match self.stored_key()? {
            Some(k) => Ok(k),
            None => bail!("vault identity not found in {}", self.store()?.describe()),
        }
    }

    /// Forgets the key and the key file password read in this run: the next use reads the key
    /// again (the Keychain) or needs the password again (a locked key file). For a manual lock.
    pub fn forget(&self) -> Result<()> {
        *self.cached.lock().map_err(|_| anyhow!("identity cache poisoned"))? = None;
        *self.password()? = None;
        Ok(())
    }

    /// Opens the vault with a key somebody already read: the agent gives it to the app and to
    /// commands. Refuses the key of another vault.
    pub fn adopt(&self, key: &str) -> Result<()> {
        let key = self.check_recovery(key)?;
        *self.cached.lock().map_err(|_| anyhow!("identity cache poisoned"))? = Some(key);
        Ok(())
    }

    /// The public keys this vault is encrypted to.
    pub(crate) fn recipients(&self) -> Result<Vec<String>> {
        let toml = std::fs::read_to_string(self.config_path()).context("vault file read failed")?;
        Ok(recipients_in(&toml))
    }

    /// Whether the stored key opens this vault. Reads the key, so call it after the fingerprint
    /// (Keychain) or the password (key file), as the first read of a run.
    pub fn key_state(&self) -> Result<KeyState> {
        let Some(key) = self.stored_key()? else { return Ok(KeyState::Missing) };
        let public = parse_recovery(&key).map(|(_, p)| p).ok();
        Ok(match public {
            Some(p) if self.recipients()?.contains(&p) => KeyState::Ok,
            _ => KeyState::Wrong,
        })
    }

    /// Checks a recovery key before anything else is asked: against this vault, or against a
    /// backup copy when there is no vault yet.
    pub fn recovery_fits(&self, text: &str, backup: Option<&Path>) -> Result<()> {
        let (_, public) = parse_recovery(text)?;
        let publics = match backup {
            Some(b) => recipients_in(&std::fs::read_to_string(b).map_err(|_| anyhow!(NOT_A_BACKUP))?),
            None => self.recipients()?,
        };
        if publics.is_empty() {
            bail!(NOT_A_BACKUP);
        }
        if !publics.contains(&public) {
            bail!(NOT_THIS_VAULT);
        }
        Ok(())
    }

    /// The recovery key, cleaned up, when it is the key this vault is encrypted to.
    fn check_recovery(&self, text: &str) -> Result<String> {
        let (key, public) = parse_recovery(text)?;
        if !self.recipients()?.contains(&public) {
            bail!(NOT_THIS_VAULT);
        }
        Ok(key)
    }

    /// Puts the vault key back from the recovery key: into the Keychain, or into KeyBook's key
    /// file locked with a new `password`. For a lost key (a new Mac, a wiped Keychain, a deleted
    /// key file) or a forgotten password. The recovery key must be the key this vault is encrypted
    /// to. A key file in the way is renamed to `<name>.old-<µs>` and a different key in the
    /// Keychain is kept under another account name, so nothing is deleted. The entries do not change.
    pub fn restore_key(&self, recovery: &str, to: IdentityStore, password: Option<SecretString>) -> Result<Restored> {
        self.restore_into(recovery, to, password, &[IdentityStore::default_file(), IdentityStore::legacy_file()])
    }

    /// `restore_key` with the key files KeyBook would read given explicitly (tests).
    fn restore_into(&self, recovery: &str, to: IdentityStore, password: Option<SecretString>, key_files: &[PathBuf]) -> Result<Restored> {
        if !self.has_config() {
            bail!("there is no vault at {}; restore the vault file first", self.dir.display());
        }
        let key = self.check_recovery(recovery)?;
        let pw = restore_password(&to, password)?;
        // A key file is read before the Keychain, so every one is in the way of a Keychain
        // restore; for a file restore only the file it goes to.
        let mut kept: Vec<(PathBuf, PathBuf)> = Vec::new();
        for f in key_files {
            let in_way = match &to {
                IdentityStore::File(p) => p == f,
                IdentityStore::Keychain => true,
            };
            if in_way && f.is_file() {
                match set_aside(f) {
                    Ok(m) => kept.push(m),
                    Err(e) => {
                        put_back(&kept);
                        return Err(e);
                    }
                }
            }
        }
        let mut notes: Vec<String> = kept.iter().map(|(_, m)| m.display().to_string()).collect();
        let written = (|| -> Result<()> {
            if to == IdentityStore::Keychain {
                if let Some(old) = identity::keychain_set_aside(&key)? {
                    notes.push(format!("Keychain item {old}"));
                }
            }
            to.save(&key, pw.as_ref())?;
            if to.load(pw.as_ref())?.as_deref() != Some(key.as_str()) {
                bail!("the key read back from {} does not match", to.describe());
            }
            Ok(())
        })();
        if let Err(e) = written {
            put_back(&kept);
            return Err(e);
        }
        *self.store.lock().map_err(|_| anyhow!("key store lock poisoned"))? = to.clone();
        *self.cached.lock().map_err(|_| anyhow!("identity cache poisoned"))? = Some(key);
        *self.password()? = pw;
        Ok(Restored { store: to.info(), kept: notes })
    }

    /// Copies the vault file to `to`: every entry, still encrypted, and not the key. The copy
    /// opens only with this vault's key (the recovery key), so it can go on any drive or into any
    /// cloud folder. Written next to `to`, then renamed over it. Returns its size in bytes.
    pub fn backup_to(&self, to: &Path) -> Result<u64> {
        let bytes = self.encrypted()?;
        if to.canonicalize().ok() == self.config_path().canonicalize().ok() {
            bail!("pick a place outside the vault folder for the backup");
        }
        if to.file_name().is_none() {
            bail!("the backup needs a file name");
        }
        replace_private(to, &bytes).context("backup write failed")?;
        Ok(bytes.len() as u64)
    }

    /// The vault file as it is: every entry, encrypted, and not the key.
    pub(crate) fn encrypted(&self) -> Result<Vec<u8>> {
        if !self.has_config() {
            bail!("there is no vault at {}", self.dir.display());
        }
        let bytes = std::fs::read(self.config_path()).context("vault file read failed")?;
        if recipients_in(&String::from_utf8_lossy(&bytes)).is_empty() {
            bail!("the vault file names no age key; it is not a KeyBook vault");
        }
        Ok(bytes)
    }

    /// Opens a copy of the vault file in a folder of its own with this vault's key and counts the
    /// entries: proof that the copy can be restored.
    pub(crate) fn entries_in(&self, copy: &[u8]) -> Result<usize> {
        use std::os::unix::fs::DirBuilderExt;
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|e| anyhow!("rng: {e}"))?;
        let dir = std::env::temp_dir().join(format!("keybook-check-{}", hex::encode(b)));
        std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
        let opened = (|| {
            let v = Vault::open(dir.clone(), self.fnox_bin.clone(), self.store()?);
            replace_private(&v.config_path(), copy)?;
            v.adopt(&self.identity()?)?;
            Ok(v.list()?.len())
        })();
        let _ = std::fs::remove_dir_all(&dir);
        opened
    }

    /// Makes this the vault from a backup copy and puts its key back from the recovery key. Only
    /// where no vault exists yet. The copy and the key are checked against each other before
    /// anything is written; when the key cannot be stored, the copied vault file is removed again.
    pub fn restore_from(&self, backup: &Path, recovery: &str, to: IdentityStore, password: Option<SecretString>) -> Result<Restored> {
        self.restore_from_into(backup, recovery, to, password, &[IdentityStore::default_file(), IdentityStore::legacy_file()])
    }

    fn restore_from_into(&self, backup: &Path, recovery: &str, to: IdentityStore, password: Option<SecretString>, key_files: &[PathBuf]) -> Result<Restored> {
        if self.has_config() {
            bail!("a vault already exists at {}; KeyBook does not replace it", self.dir.display());
        }
        let text = std::fs::read_to_string(backup).map_err(|_| anyhow!(NOT_A_BACKUP))?;
        let publics = recipients_in(&text);
        if publics.is_empty() {
            bail!(NOT_A_BACKUP);
        }
        let (key, public) = parse_recovery(recovery)?;
        if !publics.contains(&public) {
            bail!(NOT_THIS_VAULT);
        }
        let password = restore_password(&to, password)?;
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&self.dir)?;
            std::fs::DirBuilder::new().recursive(true).mode(0o700).create(self.dir.join("fnox-config"))?;
        }
        write_private(&self.config_path(), &text).context("vault file write failed")?;
        let r = self.restore_into(recovery, to, password, key_files).inspect_err(|_| {
            let _ = std::fs::remove_file(self.config_path());
        })?;
        self.start_balanced(&key);
        Ok(r)
    }

    /// The protection mode of a new vault. The vault is already there and its key must reach the
    /// user, so a failure here is not an error: without the file the stricter Manual applies.
    fn start_balanced(&self, key: &str) {
        let _ = crate::policy::save(&self.dir, key, crate::policy::Policy::BALANCED);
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
        self.start_balanced(&secret);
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

/// Writes a file only this user can read: next to it first, then renamed over it, so nobody ever
/// sees half of it.
pub(crate) fn replace_private(to: &Path, body: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let name = to.file_name().unwrap_or_default().to_string_lossy();
    let part = to.with_file_name(format!(".{name}.{}-{}.part", std::process::id(), now_us()));
    let written = (|| {
        let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&part)?;
        f.write_all(body)?;
        f.sync_all()?;
        std::fs::rename(&part, to)
    })();
    if written.is_err() {
        let _ = std::fs::remove_file(&part);
    }
    written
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

    /// A vault folder whose fnox.toml is encrypted to `key` (no entries; fnox is not needed).
    fn vault_for(root: &Path, key: &age::x25519::Identity, store: IdentityStore) -> Vault {
        let dir = root.join("vault");
        std::fs::create_dir_all(&dir).unwrap();
        let toml = format!("default_provider = \"age\"\n\n[providers.age]\ntype = \"age\"\nrecipients = [\"{}\"]\n\n[secrets]\n", key.to_public());
        std::fs::write(dir.join("fnox.toml"), toml).unwrap();
        Vault::open(dir, PathBuf::from("fnox"), store)
    }

    fn secret(id: &age::x25519::Identity) -> String {
        id.to_string().expose_secret().to_string()
    }

    #[test]
    fn restore_puts_a_forgotten_password_key_back_and_keeps_the_old_file() {
        let root = tmp("restore");
        let (mine, other) = (age::x25519::Identity::generate(), age::x25519::Identity::generate());
        let file = root.join("cfg/identity.age");
        let store = IdentityStore::File(file.clone());
        store.save(&secret(&mine), Some(&pw("a password I forgot"))).unwrap();
        let v = vault_for(&root, &mine, store.clone());
        let files = [file.clone(), root.join("cfg/identity.txt")];
        let e = v.restore_into("not a key", store.clone(), Some(pw("a brand new password")), &files).unwrap_err();
        assert_eq!(e.to_string(), NOT_A_KEY);
        let e = v.restore_into(&secret(&other), store.clone(), Some(pw("a brand new password")), &files).unwrap_err();
        assert_eq!(e.to_string(), NOT_THIS_VAULT);
        assert!(v.restore_into(&secret(&mine), store.clone(), Some(pw("short")), &files).is_err(), "a short password is refused");
        assert!(file.is_file(), "nothing moved before the checks pass");
        // typed from paper: lower case, broken over lines
        let typed = secret(&mine).to_lowercase().replace("-1", "-1\n  ");
        let r = v.restore_into(&typed, store.clone(), Some(pw("a brand new password")), &files).unwrap();
        assert!(r.store.locked);
        assert_eq!(r.kept.len(), 1);
        assert!(r.kept[0].contains("identity.age.old-"), "old file renamed: {:?}", r.kept);
        assert!(Path::new(&r.kept[0]).is_file());
        assert_eq!(store.load(Some(&pw("a brand new password"))).unwrap().as_deref(), Some(secret(&mine).as_str()));
        assert_eq!(v.key_state().unwrap(), KeyState::Ok);
        let again = Vault::open(root.join("vault"), PathBuf::from("fnox"), store.clone());
        again.unlock_with(pw("a brand new password")).unwrap();
        assert_eq!(again.key_state().unwrap(), KeyState::Ok);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn key_state_tells_missing_from_wrong() {
        let root = tmp("state");
        let (mine, other) = (age::x25519::Identity::generate(), age::x25519::Identity::generate());
        let store = IdentityStore::File(root.join("cfg/identity.txt"));
        let v = vault_for(&root, &mine, store.clone());
        assert_eq!(v.key_state().unwrap(), KeyState::Missing);
        store.save(&secret(&other), None).unwrap();
        let v = Vault::open(root.join("vault"), PathBuf::from("fnox"), store.clone());
        assert_eq!(v.key_state().unwrap(), KeyState::Wrong);
        v.forget().unwrap();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn backup_then_restore_on_a_new_mac() {
        let root = tmp("backup");
        let (mine, other) = (age::x25519::Identity::generate(), age::x25519::Identity::generate());
        let v = vault_for(&root, &mine, IdentityStore::File(root.join("cfg/identity.txt")));
        let copy = root.join("drive/KeyBook backup.toml");
        std::fs::create_dir_all(copy.parent().unwrap()).unwrap();
        let n = v.backup_to(&copy).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), std::fs::read(root.join("vault/fnox.toml")).unwrap());
        assert_eq!(n, std::fs::metadata(&copy).unwrap().len());
        assert!(v.backup_to(&root.join("vault/fnox.toml")).is_err(), "the vault file is not its own backup");
        // a new Mac: no vault, no key
        let key = root.join("new/cfg/identity.age");
        let store = IdentityStore::File(key.clone());
        let files = [key.clone()];
        let fresh = Vault::open(root.join("new/vault"), PathBuf::from("fnox"), store.clone());
        let not_backup = root.join("drive/notes.txt");
        std::fs::write(&not_backup, "hello").unwrap();
        assert_eq!(fresh.restore_from_into(&not_backup, &secret(&mine), store.clone(), Some(pw("a brand new password")), &files).unwrap_err().to_string(), NOT_A_BACKUP);
        assert_eq!(fresh.restore_from_into(&copy, &secret(&other), store.clone(), Some(pw("a brand new password")), &files).unwrap_err().to_string(), NOT_THIS_VAULT);
        assert!(!fresh.has_config(), "nothing written for a wrong key");
        let r = fresh.restore_from_into(&copy, &secret(&mine), store.clone(), Some(pw("a brand new password")), &files).unwrap();
        assert!(r.kept.is_empty());
        assert!(fresh.has_config());
        assert_eq!(fresh.key_state().unwrap(), KeyState::Ok);
        assert!(fresh.restore_from_into(&copy, &secret(&mine), store.clone(), Some(pw("a brand new password")), &files).is_err(), "an existing vault is not replaced");
        assert_eq!(backup_name(1_797_465_600_000_000), "KeyBook backup 2026-12-17.toml");
        assert_eq!(backup_name(0), "KeyBook backup 1970-01-01.toml");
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
