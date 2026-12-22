//! Automatic backups: copies of the vault file in a folder and in a bucket of an S3-compatible
//! storage.
//!
//! The vault file is encrypted and does not hold its key, so it is copied as it is. Where the copies
//! go is in `backup.json`, signed with the vault key. The storage's key pair is kept in entries of
//! the vault and an access key ID is sent over the network, so a program that could point the settings
//! at other entries would get them sent out. How the last copies went is in `backup-state.json`: it
//! only says when the next one is due, so it is not signed.
use crate::audit::{self, Event};
use crate::model::{now_us, Entry};
use crate::s3::{Address, Bucket, Keys};
use crate::vault::{date_of, replace_private, Vault};
use age::secrecy::SecretString;
use anyhow::{anyhow, bail, Context, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

const FILE: &str = "backup.json";
const STATE: &str = "backup-state.json";
const VERSION: u32 = 1;

const MINUTE_US: i64 = 60_000_000;
const DAY_US: i64 = 24 * 60 * MINUTE_US;
/// A copy waits until the vault has been left alone this long.
const QUIET_US: i64 = 10 * MINUTE_US;
/// Between two copies.
const GAP_US: i64 = 60 * MINUTE_US;
/// After a copy that failed.
const RETRY_US: i64 = 15 * MINUTE_US;
/// An unchanged vault gets a copy this often, so that a storage that stopped working is noticed.
const REFRESH_US: i64 = 5 * DAY_US;
/// Without a good copy for this long KeyBook warns.
const LATE_US: i64 = 7 * DAY_US;
/// Every copy stays this long, then one for each month. A day more than the 30 days a bucket is
/// usually told to refuse deletions for.
const KEEP_US: i64 = 31 * DAY_US;

/// A bucket and the entries that hold its key pair.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BucketTarget {
    /// "https://<storage>/<bucket>", as the storage shows it.
    pub address: String,
    /// Entry ids. The same id in both: a login with the access key ID as its username and the secret
    /// access key as its password. Two ids: each value is the password of its entry.
    pub key_id: String,
    pub secret: String,
}

impl BucketTarget {
    fn pair<'a>(&self, entries: &'a [Entry]) -> Result<(&'a Entry, &'a Entry)> {
        let find = |id: &str| entries.iter().find(|e| e.id == id).ok_or_else(|| anyhow!("the entry with the key of the storage is not in the vault any more"));
        Ok((find(&self.key_id)?, find(&self.secret)?))
    }

    /// The names of the entries, for the fingerprint prompt.
    fn entry_names(&self, entries: &[Entry]) -> Result<Vec<String>> {
        let (id, secret) = self.pair(entries)?;
        Ok(if id.id == secret.id { vec![id.name.clone()] } else { vec![id.name.clone(), secret.name.clone()] })
    }

    fn open(&self, entries: &[Entry]) -> Result<Bucket> {
        let (id, secret) = self.pair(entries)?;
        let key_id = if id.id == secret.id { &id.username } else { &id.password };
        Ok(Bucket::new(Address::parse(&self.address)?, Keys::new(key_id, SecretString::from(secret.password.clone()))?))
    }
}

/// Where the copies go. Each target is on when it is there.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub folder: Option<PathBuf>,
    pub bucket: Option<BucketTarget>,
}

impl Settings {
    pub fn is_empty(&self) -> bool {
        self.folder.is_none() && self.bucket.is_none()
    }
}

/// One target switched on, moved or switched off (None).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Folder(Option<PathBuf>),
    Bucket(Option<BucketTarget>),
}

impl Change {
    /// What the fingerprint prompt says. macOS puts "KeyBook is trying to" before it.
    pub(crate) fn prompt(&self, entries: &[Entry]) -> Result<String> {
        Ok(match self {
            Change::Folder(Some(f)) => format!("keep encrypted copies of the vault in {}", audit::clean(&f.display().to_string(), 80)),
            Change::Folder(None) => "stop the automatic copies of the vault to the folder".into(),
            Change::Bucket(Some(b)) => {
                let names: Vec<String> = b.entry_names(entries)?.iter().map(|n| format!("\"{}\"", audit::clean(n, 40))).collect();
                format!("send encrypted copies of the vault to {}, signed with the key in {}", Address::parse(&b.address)?, names.join(" and "))
            }
            Change::Bucket(None) => "stop the automatic copies of the vault to the bucket".into(),
        })
    }

    pub(crate) fn switches_on(&self) -> bool {
        matches!(self, Change::Folder(Some(_)) | Change::Bucket(Some(_)))
    }

    fn field(&self) -> &'static str {
        match self {
            Change::Folder(_) => "folder",
            Change::Bucket(_) => "bucket",
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Stored {
    v: u32,
    settings: Settings,
    changed_us: i64,
    mac: String,
}

impl Stored {
    fn read(dir: &Path) -> Option<Stored> {
        serde_json::from_slice(&std::fs::read(dir.join(FILE)).ok()?).ok().filter(|s: &Stored| s.v == VERSION)
    }

    fn mac(&self, key: &str) -> Hmac<Sha256> {
        let mut m = <Hmac<Sha256> as hmac::digest::KeyInit>::new_from_slice(key.as_bytes()).expect("hmac accepts any key length");
        let settings = serde_json::to_string(&self.settings).expect("settings are plain data");
        m.update(format!("keybook backup\n{}\n{}\n{settings}", self.v, self.changed_us).as_bytes());
        m
    }

    fn signed(&self, key: &str) -> bool {
        hex::decode(&self.mac).is_ok_and(|m| self.mac(key).verify_slice(&m).is_ok())
    }
}

/// The settings of the vault in `dir`, checked with the vault key. Anything wrong with the file
/// means that no copies are set up.
pub(crate) fn settings(dir: &Path, key: &str) -> Settings {
    Stored::read(dir).filter(|s| s.signed(key)).map(|s| s.settings).unwrap_or_default()
}

fn save(dir: &Path, key: &str, settings: Settings) -> Result<()> {
    let mut s = Stored { v: VERSION, settings, changed_us: now_us(), mac: String::new() };
    s.mac = hex::encode(s.mac(key).finalize().into_bytes());
    replace_private(&dir.join(FILE), &serde_json::to_vec_pretty(&s)?).context("the backup settings were not saved")
}

/// How the copies to one target went.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mark {
    /// The last good copy: when, its file name and size. 0: there is none yet.
    pub ok_us: i64,
    pub name: String,
    pub bytes: u64,
    /// The last attempt. Equal to `ok_us` when it worked.
    pub tried_us: i64,
    pub error: Option<String>,
    /// The copy is there, but the old ones could not be cleared.
    pub warning: Option<String>,
    /// When the vault file that was copied had last changed.
    file_us: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Next {
    /// The last copy is current.
    Nothing,
    Later,
    Now,
}

/// Time since `then`. A moment in the future means the clock was set back: long ago.
fn age(now: i64, then: i64) -> i64 {
    if then > now { i64::MAX } else { now - then }
}

impl Mark {
    fn failed(&self) -> bool {
        self.tried_us != self.ok_us
    }

    fn next(&self, now: i64, file_us: i64) -> Next {
        let when = |due: bool| if due { Next::Now } else { Next::Later };
        let since = age(now, self.ok_us);
        if self.failed() {
            return when(age(now, self.tried_us) >= RETRY_US);
        }
        if self.file_us != file_us {
            // Changes that never stop must not put the copy off forever.
            return when(since >= GAP_US && (age(now, file_us) >= QUIET_US || since >= DAY_US));
        }
        if since >= REFRESH_US { Next::Now } else { Next::Nothing }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct State {
    folder: Mark,
    bucket: Mark,
}

impl State {
    fn read(dir: &Path) -> State {
        std::fs::read(dir.join(STATE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn write(&self, dir: &Path) -> Result<()> {
        replace_private(&dir.join(STATE), &serde_json::to_vec_pretty(self)?).context("the state of the backups was not saved")
    }
}

/// One target for people: where it is and how the last copy went.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    /// The folder, or the address of the bucket.
    pub place: String,
    #[serde(flatten)]
    pub last: Mark,
    /// No good copy for 7 days.
    pub late: bool,
    /// The vault changed since the last copy.
    pub waiting: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Overview {
    pub folder: Option<Report>,
    pub bucket: Option<Report>,
}

impl Overview {
    pub fn targets(&self) -> impl Iterator<Item = (&'static str, &Report)> {
        [("folder", &self.folder), ("bucket", &self.bucket)].into_iter().filter_map(|(what, r)| Some((what, r.as_ref()?)))
    }
}

/// What is set up and how it went. Needs no key and asks nothing.
pub fn overview(vault: &Vault) -> Overview {
    let Some(stored) = Stored::read(vault.dir()) else { return Overview::default() };
    let state = State::read(vault.dir());
    let (now, file_us) = (now_us(), file_time(vault).unwrap_or_default());
    let report = |place: String, last: Mark| Report { place, late: age(now, last.ok_us) >= LATE_US, waiting: last.file_us != file_us, last };
    Overview {
        folder: stored.settings.folder.map(|f| report(f.display().to_string(), state.folder)),
        bucket: stored.settings.bucket.map(|b| report(b.address, state.bucket)),
    }
}

/// A copy should be made now. Without the key (`open` is false) only the folder can get one.
pub fn due(vault: &Vault, open: bool) -> bool {
    let (Some(stored), Ok(file_us)) = (Stored::read(vault.dir()), file_time(vault)) else { return false };
    let (state, now) = (State::read(vault.dir()), now_us());
    let on = [(stored.settings.folder.is_some(), &state.folder), (open && stored.settings.bucket.is_some(), &state.bucket)];
    on.iter().any(|(on, m)| *on && m.next(now, file_us) == Next::Now)
}

/// The folder will need a copy soon, so the agent stays for it. It does not stay for a folder that
/// is not there, and for the bucket it needs the open key anyway.
pub(crate) fn folder_waits(vault: &Vault) -> bool {
    let (Some(stored), Ok(file_us)) = (Stored::read(vault.dir()), file_time(vault)) else { return false };
    let mark = State::read(vault.dir()).folder;
    stored.settings.folder.is_some() && !mark.failed() && mark.next(now_us(), file_us) != Next::Nothing
}

/// One copy at a time, whoever asks for it.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

pub(crate) fn busy() -> bool {
    matches!(TURN.try_lock(), Err(std::sync::TryLockError::WouldBlock))
}

/// "20261222T021530Z"
pub(crate) fn stamp(us: i64) -> String {
    let (y, m, d) = date_of(us);
    let s = us.div_euclid(1_000_000).rem_euclid(86_400);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", s / 3600, s / 60 % 60, s % 60)
}

/// How the names of this vault's copies begin: a piece of its public key keeps the copies of two
/// vaults in one place apart.
fn name_start(vault: &Vault) -> Result<String> {
    let public = vault.recipients()?;
    let piece = public.first().and_then(|p| p.get(4..12)).ok_or_else(|| anyhow!("the vault file names no age key"))?;
    Ok(format!("keybook-{piece}-"))
}

fn stamp_in<'a>(name: &'a str, start: &str) -> Option<&'a str> {
    let s = name.strip_prefix(start)?.strip_suffix(".toml")?;
    let shape = s.len() == 16 && s.bytes().enumerate().all(|(i, b)| match i {
        8 => b == b'T',
        15 => b == b'Z',
        _ => b.is_ascii_digit(),
    });
    shape.then_some(s)
}

/// The copies that can go: older than 31 days and not the newest of their month. So the newest of
/// all always stays, and files that are not copies of this vault are never named here.
fn outdated(names: &[String], start: &str, now: i64) -> Vec<String> {
    let mut copies: Vec<(&str, &String)> = names.iter().filter_map(|n| Some((stamp_in(n, start)?, n))).collect();
    copies.sort_unstable();
    let limit = stamp(now - KEEP_US);
    let mut month = "";
    let mut old = Vec::new();
    for (s, name) in copies.into_iter().rev() {
        let newest_of_month = &s[..6] != month;
        month = &s[..6];
        if !newest_of_month && s < limit.as_str() {
            old.push(name.clone());
        }
    }
    old
}

/// Where a copy goes.
enum Place {
    Folder(PathBuf),
    Bucket(Bucket),
}

impl Place {
    fn put(&self, name: &str, bytes: &[u8]) -> Result<()> {
        match self {
            Place::Folder(f) => {
                // Never created: a drive that is not connected must be an error, not a folder in its place.
                if !f.is_dir() {
                    bail!("the folder {} is not there; is the drive connected?", f.display());
                }
                replace_private(&f.join(name), bytes).with_context(|| format!("cannot write to {}", f.display()))
            }
            Place::Bucket(b) => b.put(name, bytes),
        }
    }

    fn get(&self, name: &str) -> Result<Vec<u8>> {
        match self {
            Place::Folder(f) => Ok(std::fs::read(f.join(name))?),
            Place::Bucket(b) => b.get(name),
        }
    }

    fn names(&self, start: &str) -> Result<Vec<String>> {
        match self {
            Place::Folder(f) => Ok(std::fs::read_dir(f)?.filter_map(|e| e.ok()?.file_name().into_string().ok()).filter(|n| n.starts_with(start)).collect()),
            Place::Bucket(b) => b.names(start),
        }
    }

    fn delete(&self, name: &str) -> Result<()> {
        match self {
            Place::Folder(f) => Ok(std::fs::remove_file(f.join(name))?),
            Place::Bucket(b) => b.delete(name),
        }
    }
}

fn file_time(vault: &Vault) -> Result<i64> {
    let t = std::fs::metadata(vault.config_path())?.modified()?;
    Ok(t.duration_since(std::time::UNIX_EPOCH)?.as_micros() as i64)
}

/// Makes one copy and clears old ones. `check`: reads the copy back, compares it and opens it.
fn copy(vault: &Vault, place: &Place, check: bool) -> Result<Mark> {
    let file_us = file_time(vault)?;
    let bytes = vault.encrypted()?;
    if file_time(vault)? != file_us {
        bail!("the vault is being written; try again in a moment");
    }
    let (start, now) = (name_start(vault)?, now_us());
    let name = format!("{start}{}.toml", stamp(now));
    place.put(&name, &bytes)?;
    if check {
        if place.get(&name).context("the copy cannot be read back")? != bytes {
            bail!("the copy read back is not the same as the vault");
        }
        let (there, here) = (vault.entries_in(&bytes).context("the copy does not open")?, vault.list()?.len());
        if there != here {
            bail!("the copy holds {there} entries and the vault {here}");
        }
    }
    let cleared = place.names(&start).and_then(|all| outdated(&all, &start, now).iter().try_for_each(|n| place.delete(n)));
    let warning = cleared.err().map(|e| format!("old copies were not cleared: {e:#}"));
    Ok(Mark { ok_us: now, name, bytes: bytes.len() as u64, tried_us: now, error: None, warning, file_us })
}

fn log(vault: &Vault, field: &str, result: &'static str, reason: &str) {
    audit::write(vault.dir(), Event { client: "keybook", tool: "backup", field, result, reason: &audit::clean(reason, 200), ..Default::default() });
}

/// Switches one target on or off. A new target gets its first copy now, checked in full, and is
/// saved only when that worked.
pub(crate) fn change(vault: &Vault, key: &str, change: &Change) -> Result<()> {
    let _turn = turn();
    vault.adopt(key)?;
    let dir = vault.dir();
    let (mut settings, mut state) = (settings(dir, key), State::read(dir));
    let said = match change {
        Change::Folder(None) => {
            (settings.folder, state.folder) = (None, Mark::default());
            "off".to_string()
        }
        Change::Folder(Some(f)) => {
            let folder = f.canonicalize().ok().filter(|f| f.is_dir()).ok_or_else(|| anyhow!("there is no folder {}", f.display()))?;
            if dir.canonicalize().is_ok_and(|d| folder.starts_with(d)) {
                bail!("pick a folder outside the vault folder for the backups");
            }
            state.folder = copy(vault, &Place::Folder(folder.clone()), true)?;
            let said = folder.display().to_string();
            settings.folder = Some(folder);
            said
        }
        Change::Bucket(None) => {
            (settings.bucket, state.bucket) = (None, Mark::default());
            "off".to_string()
        }
        Change::Bucket(Some(b)) => {
            let b = BucketTarget { address: Address::parse(&b.address)?.to_string(), ..b.clone() };
            state.bucket = copy(vault, &Place::Bucket(b.open(&vault.list()?)?), true)?;
            let said = b.address.clone();
            settings.bucket = Some(b);
            said
        }
    };
    state.write(dir)?;
    save(dir, key, settings)?;
    log(vault, change.field(), "changed", &said);
    Ok(())
}

/// Makes the copies that are due; with `force` also those that would be due later. Without the key
/// only the folder gets one. A copy that fails is in the overview and in the log, not an error here.
pub(crate) fn run(vault: &Vault, key: Option<&str>, force: bool) -> Result<()> {
    let _turn = turn();
    let dir = vault.dir();
    let Some(stored) = Stored::read(dir) else { return Ok(()) };
    if let Some(k) = key {
        vault.adopt(k)?;
    }
    let mut state = State::read(dir);
    let attempt = |field: &str, state: &mut State, mark: fn(&mut State) -> &mut Mark, place: &dyn Fn() -> Result<Place>| -> Result<()> {
        let next = mark(state).next(now_us(), file_time(vault)?);
        if next == Next::Nothing || (next == Next::Later && !force) {
            return Ok(());
        }
        // On disk before the copy: if the outcome cannot be saved, the next try still waits its time.
        mark(state).tried_us = now_us();
        state.write(dir)?;
        match place().and_then(|p| copy(vault, &p, false)) {
            Ok(m) => {
                log(vault, field, "copied", &m.name);
                *mark(state) = m;
            }
            Err(e) => {
                let e = format!("{e:#}");
                let m = mark(state);
                if m.error.as_deref() != Some(&e) {
                    log(vault, field, "failed", &e);
                }
                m.error = Some(e);
            }
        }
        state.write(dir)
    };
    if let Some(f) = &stored.settings.folder {
        attempt("folder", &mut state, |s| &mut s.folder, &|| Ok(Place::Folder(f.clone())))?;
    }
    if let (Some(b), Some(k)) = (&stored.settings.bucket, key) {
        attempt("bucket", &mut state, |s| &mut s.bucket, &|| {
            if !stored.signed(k) {
                bail!("the backup settings were changed outside KeyBook; set the bucket again");
            }
            Ok(Place::Bucket(b.open(&vault.list()?)?))
        })?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "backup_tests.rs"]
mod tests;
