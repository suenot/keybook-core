//! What the agent asks the user and what it releases. No sockets and no processes here: the
//! outside (clock, prompts, vault, log) comes in through `World`, so the tests use a fake one.
use super::{Asker, Failure, FailureKind, Listed, Purpose, Released, Status};
use crate::audit::{clean, Event};
use crate::auth::AuthError;
use crate::backup::{Change, Settings};
use crate::caller::Program;
use crate::envvars::{self, Var};
use crate::model::Entry;
use crate::policy::{Grants, Period, Policy};
use age::secrecy::{ExposeSecret, SecretString};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Refusals in a row, from any program, before KeyBook stops asking for a while.
const MAX_DENIALS: u32 = 3;
const PAUSE_US: u64 = 300_000_000;
/// Between two prompts for the same connection.
const MIN_GAP_US: u64 = 2_000_000;
/// A password typed this recently says the user is here, so no fingerprint on top of it.
const FRESH_US: u64 = 120_000_000;
const TRIES: usize = 3;

pub type Done<T> = Result<T, Failure>;

/// Everything the rules need from outside.
pub trait World: Send + Sync {
    /// Microseconds since the computer started, sleep included.
    fn now(&self) -> u64;
    /// The vault key is in a file locked with a password.
    fn has_password(&self) -> Done<bool>;
    /// Reads the vault key and checks that it opens this vault.
    fn load_key(&self, password: Option<SecretString>) -> Done<SecretString>;
    /// The key as given, when it opens this vault.
    fn check_key(&self, key: &str) -> Done<SecretString>;
    fn entries(&self, key: &SecretString) -> Done<Vec<Entry>>;
    fn policy(&self, key: &SecretString) -> Policy;
    fn save_policy(&self, key: &SecretString, policy: Policy) -> Done<()>;
    /// `text` is the recovery key of this vault.
    fn recovery_fits(&self, text: &str) -> Done<()>;
    fn backup_settings(&self, key: &SecretString) -> Settings;
    fn change_backup(&self, key: &SecretString, change: &Change) -> Done<()>;
    fn fingerprint(&self, text: &str) -> Result<(), AuthError>;
    /// None when the user cancels.
    fn password_dialog(&self, asker: Asker, again: bool) -> Done<Option<SecretString>>;
    fn log(&self, e: Event);
}

/// One connected program.
pub struct Session {
    pub program: Program,
    /// The program at the other end is KeyBook itself, installed next to this agent. Only it may
    /// get the key or change the mode.
    pub own_program: bool,
    /// The other end still waits for the answer.
    pub alive: Box<dyn Fn() -> bool + Send>,
    opened: Option<Opened>,
    password_at: Option<u64>,
    last_prompt: Option<u64>,
}

impl Session {
    pub fn new(program: Program, own_program: bool, alive: Box<dyn Fn() -> bool + Send>) -> Session {
        Session { program, own_program, alive, opened: None, password_at: None, last_prompt: None }
    }
}

/// An opened vault key.
struct Opened {
    key: SecretString,
    /// When the user gave the password.
    at: u64,
    /// `State::epoch` at that time: a lock in between makes it void.
    epoch: u64,
    /// Opened with a password, not read from the Keychain.
    typed: bool,
}

struct State {
    /// The key all programs share, when the mode lets a password last.
    shared: Option<Opened>,
    grants: Grants,
    /// The mode last seen with an open key, for tidying up when the key is gone.
    policy: Policy,
    epoch: u64,
    denials: u32,
    paused_until: Option<u64>,
}

pub struct Rules<W> {
    world: W,
    state: Mutex<State>,
    /// One prompt on the screen at a time. Never taken while `state` is held.
    prompting: Mutex<()>,
}

fn password_needed() -> Failure {
    Failure::new(FailureKind::PasswordNeeded, "the vault is locked with a password")
}

/// "claude can have it again for 24 hours": what this answer allows from now on.
fn from_now_on(program: &Program, period: Period) -> String {
    match (&program.id, period.in_words()) {
        (Some(_), Some(words)) => format!(". {} can have it again {words} without asking", clean(&program.name, 40)),
        _ => String::new(),
    }
}

impl<W: World> Rules<W> {
    pub fn new(world: W) -> Rules<W> {
        let state = State { shared: None, grants: Grants::default(), policy: Policy::MANUAL, epoch: 0, denials: 0, paused_until: None };
        Rules { world, state: Mutex::new(state), prompting: Mutex::new(()) }
    }

    /// Every change of the state is complete before anything can panic, so a poisoned lock is usable.
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The open key for this program and the mode, or None when a password is needed.
    fn held(&self, s: &Session) -> Option<(SecretString, Policy)> {
        let now = self.world.now();
        let mut st = self.state();
        if let Some(o) = &st.shared {
            let p = self.world.policy(&o.key);
            if p.password.holds(o.at, now) {
                let key = o.key.clone();
                st.policy = p;
                return Some((key, p));
            }
            st.shared = None;
        }
        let o = s.opened.as_ref().filter(|o| o.epoch == st.epoch)?;
        let p = self.world.policy(&o.key);
        // In Manual the password counts for the connection that gave it: one agent session, one command.
        let counts = !o.typed || p.password == Period::Every || p.password.holds(o.at, now);
        counts.then(|| {
            st.policy = p;
            (o.key.clone(), p)
        })
    }

    fn keep(&self, s: &mut Session, key: SecretString, typed: bool) {
        let policy = self.world.policy(&key);
        let at = self.world.now();
        let mut st = self.state();
        let opened = Opened { key, at, epoch: st.epoch, typed };
        st.policy = policy;
        if typed {
            s.password_at = Some(at);
        }
        if typed && policy.password != Period::Every {
            st.shared = Some(opened);
        } else {
            s.opened = Some(opened);
        }
    }

    /// KeyBook asks nothing for a while after several refusals.
    fn paused(&self) -> bool {
        let now = self.world.now();
        let mut st = self.state();
        match st.paused_until {
            Some(until) if now < until => true,
            Some(_) => {
                st.paused_until = None;
                st.denials = 0;
                false
            }
            None => false,
        }
    }

    fn refused(&self) {
        let now = self.world.now();
        let mut st = self.state();
        st.denials += 1;
        if st.denials >= MAX_DENIALS {
            st.paused_until = Some(now + PAUSE_US);
        }
    }

    /// Before a prompt goes on the screen: not paused, not too soon, and somebody still waits.
    fn may_prompt(&self, s: &mut Session, e: Event) -> Done<()> {
        if self.paused() {
            self.world.log(Event { result: "locked", ..e });
            return Err(Failure::new(FailureKind::Refused, "too many refused requests, KeyBook does not ask again for a few minutes"));
        }
        let now = self.world.now();
        if s.last_prompt.is_some_and(|t| now.saturating_sub(t) < MIN_GAP_US) {
            return Err(Failure::new(FailureKind::Refused, "wait a moment before asking again"));
        }
        if !(s.alive)() {
            return Err(Failure::new(FailureKind::Other, "nobody waits for the answer"));
        }
        s.last_prompt = Some(now);
        Ok(())
    }

    /// Asks for the fingerprint. `covers`: the entries and fields the answer is about, remembered
    /// for `period` before the next question gets its turn, so sessions that want the same secret at
    /// once cause one question. Ok(false): it was answered while this one waited, nothing was asked.
    fn ask(&self, s: &mut Session, e: Event, text: &str, covers: &[(&str, &str)], period: Period) -> Done<bool> {
        let _turn = self.prompting.lock().unwrap_or_else(PoisonError::into_inner);
        if !covers.is_empty() && covers.iter().all(|(id, field)| self.granted(s, id, field, period)) {
            return Ok(false);
        }
        self.may_prompt(s, e)?;
        let epoch = self.state().epoch;
        let answer = self.world.fingerprint(text);
        match answer {
            Ok(()) => {
                let mut st = self.state();
                st.denials = 0;
                if st.epoch != epoch {
                    drop(st);
                    self.world.log(Event { result: "locked", ..e });
                    return Err(Failure::new(FailureKind::Refused, "KeyBook was locked in the meantime"));
                }
                if period != Period::Every {
                    let now = self.world.now();
                    for (id, field) in covers {
                        st.grants.confirm(s.program.id.as_deref(), id, field, now);
                    }
                }
                Ok(true)
            }
            Err(a @ AuthError::Unavailable(_)) => {
                self.world.log(Event { result: "unavailable", ..e });
                Err(Failure::new(FailureKind::NoFingerprint, a.to_string()))
            }
            Err(a @ AuthError::Denied(_)) => {
                self.refused();
                self.world.log(Event { result: "denied", ..e });
                Err(Failure::new(FailureKind::Refused, a.to_string()))
            }
        }
    }

    pub fn status(&self, s: &Session) -> Done<Status> {
        let held = self.held(s);
        let open = held.is_some() || !self.world.has_password()?;
        Ok(Status { version: env!("CARGO_PKG_VERSION").into(), open, policy: held.map(|(_, p)| p) })
    }

    /// Opens the vault: with the password the program sends, else through the password dialog when
    /// one is needed.
    pub fn unlock(&self, s: &mut Session, password: Option<SecretString>, asker: Asker) -> Done<()> {
        let program = clean(&s.program.name, 40);
        let e = Event { client: asker.id(), program: &program, tool: "unlock", ..Default::default() };
        if password.is_some() {
            let key = self.world.load_key(password)?;
            self.keep(s, key, true);
            self.world.log(Event { result: "granted", ..e });
            return Ok(());
        }
        if self.held(s).is_some() {
            return Ok(());
        }
        if !self.world.has_password()? {
            let key = self.world.load_key(None)?;
            self.keep(s, key, false);
            return Ok(());
        }
        let _turn = self.prompting.lock().unwrap_or_else(PoisonError::into_inner);
        if self.held(s).is_some() {
            return Ok(());
        }
        self.may_prompt(s, e)?;
        for n in 0..TRIES {
            let Some(pw) = self.world.password_dialog(asker, n > 0)? else {
                self.refused();
                self.world.log(Event { result: "denied", ..e });
                return Err(Failure::new(FailureKind::Refused, "the KeyBook password was not given"));
            };
            match self.world.load_key(Some(pw)) {
                Ok(key) => {
                    self.state().denials = 0;
                    // The fingerprint for the secret may follow at once.
                    s.last_prompt = None;
                    self.keep(s, key, true);
                    self.world.log(Event { result: "granted", ..e });
                    return Ok(());
                }
                Err(f) if f.kind == FailureKind::WrongPassword => continue,
                Err(f) => return Err(f),
            }
        }
        self.refused();
        self.world.log(Event { result: "denied", ..e });
        Err(Failure::new(FailureKind::WrongPassword, format!("wrong password {TRIES} times")))
    }

    /// Names and metadata of every entry. `client`: an agent asks, so it goes to the log.
    pub fn list(&self, s: &Session, client: Option<&str>) -> Done<Vec<Listed>> {
        let (key, _) = self.held(s).ok_or_else(password_needed)?;
        let listed = self.world.entries(&key)?.iter().map(Listed::from).collect();
        if let Some(c) = client {
            self.world.log(Event { client: &clean(c, 40), program: &clean(&s.program.name, 40), tool: "find_entries", result: "listed", ..Default::default() });
        }
        Ok(listed)
    }

    fn granted(&self, s: &Session, id: &str, field: &str, period: Period) -> bool {
        self.state().grants.holds(s.program.id.as_deref(), id, field, period, self.world.now())
    }

    /// One secret of one entry, for an agent.
    pub fn secret(&self, s: &mut Session, id: &str, field: &str, reason: &str, client: &str) -> Done<Released> {
        let bad = |t: String| Err(Failure::new(FailureKind::BadRequest, t));
        let (reason, client, program) = (clean(reason, 140), clean(client, 40), clean(&s.program.name, 40));
        let label = match field {
            "password" | "notes" => field,
            "totp_code" => "one-time code",
            "totp_secret" => "one-time secret",
            _ => return bad("Give an entry id and a field: password, totp_code, totp_secret or notes.".into()),
        };
        if id.is_empty() {
            return bad("Give an entry id and a field: password, totp_code, totp_secret or notes.".into());
        }
        if reason.trim().is_empty() {
            return bad("Give a short reason: the user sees it in the fingerprint prompt.".into());
        }
        let (key, policy) = self.held(s).ok_or_else(password_needed)?;
        let Some(entry) = self.world.entries(&key)?.into_iter().find(|e| e.id == id) else {
            return bad("No entry with that id. Use find_entries.".into());
        };
        let value = match field {
            "password" => &entry.password,
            "notes" => &entry.notes,
            _ => &entry.totp,
        };
        if field == "totp_code" && value.trim().is_empty() {
            return bad("This entry has no two-factor secret.".into());
        }
        if value.is_empty() {
            return bad(format!("This entry has no {field}."));
        }
        let e = Event { client: &client, program: &program, tool: "get_secret", id, field, reason: &reason, result: "" };
        let period = policy.fingerprint;
        // macOS puts "keybook is trying to" before this text, so it starts with a verb. The name and
        // the user come from the vault by the id, the program from the system; only the last part is
        // the agent's own words and it says so.
        let user = if entry.username.trim().is_empty() { String::new() } else { format!(" ({})", clean(&entry.username, 40)) };
        let text = format!(
            "reveal the {label} of \"{}\"{user} to {program}{}. The agent says it is {client} and gives this reason: \"{reason}\"",
            clean(&entry.name, 60),
            from_now_on(&s.program, period),
        );
        let asked = !self.granted(s, id, field, period) && self.ask(s, e, &text, &[(id, field)], period)?;
        self.world.log(Event { result: if asked { "granted" } else { "remembered" }, ..e });
        if field == "totp_code" {
            let c = crate::totp::code_now(value).map_err(|_| Failure::new(FailureKind::BadRequest, "The stored one-time secret cannot be read."))?;
            return Ok(Released { value: c.code, valid_s: Some(c.remaining) });
        }
        Ok(Released { value: value.clone(), valid_s: None })
    }

    /// Entries as environment variables. Asks once, and only about those this program did not get
    /// confirmed before.
    pub fn vars(&self, s: &mut Session, tool: &str, folder: &str, names: &[String], to: &str) -> Done<Vec<Var>> {
        let (key, policy) = self.held(s).ok_or_else(password_needed)?;
        let vars = envvars::select(&self.world.entries(&key)?, folder, names).map_err(|e| Failure::new(FailureKind::BadRequest, e.to_string()))?;
        let (program, to, period) = (clean(&s.program.name, 40), clean(to, 80), policy.fingerprint);
        let (known, mut new): (Vec<&Var>, Vec<&Var>) = vars.iter().partition(|v| self.granted(s, &v.id, "password", period));
        let join = |v: &[&Var]| v.iter().map(|v| v.name.as_str()).collect::<Vec<_>>().join(",");
        let e = Event { client: "cli", program: &program, tool, reason: &to, ..Default::default() };
        if !new.is_empty() {
            let text = format!("{}{}", envvars::prompt_reason(&new, &to), from_now_on(&s.program, period));
            let field = join(&new);
            let covers: Vec<(&str, &str)> = new.iter().map(|v| (v.id.as_str(), "password")).collect();
            if self.ask(s, Event { field: &field, ..e }, &text, &covers, period)? {
                self.world.log(Event { field: &field, result: "granted", ..e });
                new.clear();
            }
        }
        let silent: Vec<&Var> = known.into_iter().chain(new).collect();
        if !silent.is_empty() {
            self.world.log(Event { field: &join(&silent), result: "remembered", ..e });
        }
        Ok(vars)
    }

    /// Fingerprint, or a password typed just now where there is no reader. `strict`: the
    /// fingerprint even right after the password.
    fn present(&self, s: &mut Session, e: Event, text: &str, strict: bool, without_either: bool) -> Done<()> {
        let now = self.world.now();
        let fresh = s.password_at.is_some_and(|t| now.saturating_sub(t) < FRESH_US);
        if fresh && !strict {
            return Ok(());
        }
        match self.ask(s, e, text, &[], Period::Every) {
            Err(f) if f.kind == FailureKind::NoFingerprint => {
                // The key in the Keychain has no password to ask for instead.
                if fresh || (without_either && !self.world.has_password()?) { Ok(()) } else { Err(f) }
            }
            r => r.map(|_| ()),
        }
    }

    /// The vault key, for KeyBook's own programs.
    pub fn key(&self, s: &mut Session, purpose: Purpose) -> Done<SecretString> {
        self.own_only(s)?;
        let (key, _) = self.held(s).ok_or_else(password_needed)?;
        let program = clean(&s.program.name, 40);
        let e = Event { client: "keybook", program: &program, tool: "open_vault", reason: purpose.prompt(), ..Default::default() };
        self.present(s, e, purpose.prompt(), purpose.always_asks(), purpose != Purpose::Export)?;
        self.world.log(Event { result: "granted", ..e });
        Ok(key)
    }

    fn own_only(&self, s: &Session) -> Done<()> {
        if s.own_program {
            return Ok(());
        }
        Err(Failure::new(FailureKind::Refused, "only the KeyBook app and the keybook command installed together with the agent can do this"))
    }

    /// Changes the protection mode. A mode that asks less needs a fingerprint; a stricter one does
    /// not, and it drops what it no longer allows.
    pub fn protect(&self, s: &mut Session, policy: Policy, key: Option<&str>) -> Done<()> {
        self.own_only(s)?;
        let epoch = self.state().epoch;
        let key = self.given_or_held(s, key)?;
        let now = self.world.now();
        let old = self.world.policy(&key);
        let program = clean(&s.program.name, 40);
        let change = format!("{} (password {}, fingerprint {})", policy.mode, policy.password, policy.fingerprint);
        let e = Event { client: "keybook", program: &program, tool: "protection", reason: &change, ..Default::default() };
        let weaker = policy.weaker_than(&old);
        if weaker {
            let text = format!("change the protection mode from {} to {}: it asks for your password and fingerprint less often", old.mode, policy.mode);
            self.present(s, e, &text, true, true)?;
        }
        // Confirmations that ran out under the old mode must not come back to life under a longer one.
        self.state().grants.drop_expired(old.fingerprint, now);
        self.world.save_policy(&key, policy)?;
        {
            let mut st = self.state();
            st.policy = policy;
            st.grants.drop_expired(policy.fingerprint, now);
            if policy.password == Period::Every {
                if let Some(o) = st.shared.take() {
                    s.opened = Some(Opened { epoch: st.epoch, ..o });
                }
            } else if weaker && st.epoch == epoch && self.world.has_password()? {
                // A key that is already shared keeps its time: a change of mode is not a password.
                let at = st.shared.as_ref().map_or(now, |o| o.at);
                st.shared = Some(Opened { key, at, epoch: st.epoch, typed: true });
            }
        }
        self.world.log(Event { result: "changed", ..e });
        Ok(())
    }

    /// Switches a target of the automatic backups on or off. The first one needs the recovery key,
    /// which also proves who asks; every other change needs a fingerprint.
    pub fn set_backup(&self, s: &mut Session, change: &Change, recovery: Option<&str>, key: Option<&str>) -> Done<()> {
        self.own_only(s)?;
        let key = self.given_or_held(s, key)?;
        if let Some(r) = recovery {
            self.world.recovery_fits(r)?;
        } else if change.switches_on() && self.world.backup_settings(&key).is_empty() {
            return Err(Failure::new(FailureKind::RecoveryNeeded, "a backup opens only with your recovery key; give it to show that you have it"));
        }
        let text = change.prompt(&self.world.entries(&key)?).map_err(|e| Failure::new(FailureKind::BadRequest, e.to_string()))?;
        if recovery.is_none() {
            let program = clean(&s.program.name, 40);
            let e = Event { client: "keybook", program: &program, tool: "backup", reason: &text, ..Default::default() };
            self.present(s, e, &text, true, true)?;
        }
        self.world.change_backup(&key, change)
    }

    /// The key for the backups a program asks for: its own, or the open one. None while locked.
    pub fn backup_key(&self, s: &Session, key: Option<&str>) -> Done<Option<SecretString>> {
        self.own_only(s)?;
        match self.given_or_held(s, key) {
            Err(f) if f.kind == FailureKind::PasswordNeeded => Ok(None),
            r => r.map(Some),
        }
    }

    /// The open key for the agent's own work: the one this program opened, or without a program the
    /// one all of them share.
    pub fn open_key(&self, s: Option<&Session>) -> Option<SecretString> {
        if let Some(s) = s {
            return self.held(s).map(|(k, _)| k);
        }
        let now = self.world.now();
        let st = self.state();
        st.shared.as_ref().filter(|o| self.world.policy(&o.key).password.holds(o.at, now)).map(|o| o.key.clone())
    }

    fn given_or_held(&self, s: &Session, key: Option<&str>) -> Done<SecretString> {
        match key {
            Some(k) => self.world.check_key(k),
            None => Ok(self.held(s).ok_or_else(password_needed)?.0),
        }
    }

    /// Forgets the key and every confirmation, for all programs.
    pub fn lock(&self) {
        let mut st = self.state();
        st.shared = None;
        st.grants.clear();
        st.epoch += 1;
    }

    /// Drops what has run out. True when nothing is held and no prompt is up.
    pub fn tidy(&self) -> bool {
        let now = self.world.now();
        let quiet = self.prompting.try_lock().is_ok();
        let mut st = self.state();
        if let Some(o) = &st.shared {
            let p = self.world.policy(&o.key);
            if !p.password.holds(o.at, now) {
                st.shared = None;
            }
            st.policy = p;
        }
        let period = st.policy.fingerprint;
        st.grants.drop_expired(period, now);
        quiet && st.shared.is_none() && st.grants.is_empty()
    }
}

/// Used by the real world too: a key as text for the vault.
pub fn key_text(key: &SecretString) -> &str {
    key.expose_secret()
}

#[cfg(test)]
#[path = "rules_tests.rs"]
mod tests;
