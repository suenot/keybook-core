//! Talking to the agent: finds the one that serves this vault, replaces one that no longer fits and
//! starts one when there is none.
use super::{build_of, daemon, hello, program_file, settled, socket_in, Answer, Asker, Failure, FailureKind, Hello, Listed, Purpose, Released, Request, Status, Var, PROTOCOL};
use crate::backup::Change;
use crate::policy::Policy;
use crate::vault::Vault;
use crate::{caller, prompt};
use age::secrecy::zeroize::Zeroize;
use age::secrecy::{ExposeSecret, SecretString};
use anyhow::{anyhow, bail, Context, Result};
use serde::de::DeserializeOwned;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const START: Duration = Duration::from_secs(10);
/// For questions the agent answers without the user.
const QUICK: Duration = Duration::from_secs(5);
/// Wrong passwords in a terminal before giving up.
const TRIES: usize = 3;

/// The agent went away in the middle: replaced after an update, or stopped.
#[derive(Debug, thiserror::Error)]
#[error("the KeyBook agent stopped")]
struct Gone;

/// It is there and gives no answer in time.
#[derive(Debug, thiserror::Error)]
#[error("the KeyBook agent does not answer")]
struct Silent;

/// A connection to the agent.
pub struct Client {
    dir: PathBuf,
    link: BufReader<UnixStream>,
}

#[derive(Debug, PartialEq, Eq)]
enum Fit {
    Use,
    Replace,
    /// This program is older than the agent and cannot talk to it.
    Outdated,
}

/// Whether the running agent does for a program that would start one like `mine`.
fn fit(mine: &Hello, agent: &Hello) -> Fit {
    if agent.protocol > mine.protocol {
        return Fit::Outdated;
    }
    // An agent started before an update, for another key place or with another fnox, or one that
    // cannot show its prompts to this user any more.
    let other = agent.protocol != mine.protocol || agent.build != mine.build || agent.fnox != mine.fnox || agent.store != mine.store;
    let unseen = mine.screen && (!agent.screen || agent.session != mine.session);
    if other || unseen { Fit::Replace } else { Fit::Use }
}

/// The program at the other end is the `keybook` this program would start. Checked before a password
/// goes over: any program of the user could have made the socket.
fn genuine(s: &UnixStream) -> bool {
    let Ok(expected) = program_file().and_then(|p| Ok(p.canonicalize()?)) else { return false };
    // SAFETY: geteuid has no preconditions.
    let me = unsafe { libc::geteuid() };
    daemon::peer(s).is_some_and(|(pid, uid)| uid == me && caller::executable(pid).is_some_and(|p| p == expected || p.canonicalize().is_ok_and(|p| p == expected)))
}

/// Starts the agent as a process of its own: no terminal, its own session, and only the
/// environment it needs, so secrets in this program's environment do not live on in it.
fn start(dir: &Path) -> Result<std::process::Child> {
    let program = program_file()?;
    if !program.is_file() {
        bail!("{} is missing; install KeyBook again", program.display());
    }
    let mut c = Command::new(program);
    c.arg("agent").env_clear().current_dir("/").stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    for (k, v) in std::env::vars_os() {
        let name = k.to_string_lossy();
        let wanted = matches!(&*name, "HOME" | "USER" | "LOGNAME" | "PATH" | "TMPDIR" | "LANG" | "DISPLAY" | "WAYLAND_DISPLAY" | "XAUTHORITY" | "DBUS_SESSION_BUS_ADDRESS")
            || name.starts_with("LC_")
            || name.starts_with("XDG_")
            || name.starts_with("KEYBOOK_");
        if wanted {
            c.env(k, v);
        }
    }
    for k in ["KEYBOOK_FNOX", "KEYBOOK_IDENTITY_FILE"] {
        if let Some(v) = std::env::var_os(k) {
            c.env(k, settled(v.into()));
        }
    }
    if std::env::var_os("KEYBOOK_HOME").is_some() {
        c.env("KEYBOOK_HOME", std::path::absolute(dir)?);
    }
    // SAFETY: setsid is safe to call between fork and exec.
    unsafe {
        c.pre_exec(|| {
            libc::setsid();
            Ok(())
        })
    };
    c.spawn().context("the KeyBook agent did not start")
}

impl Client {
    fn link(dir: &Path) -> std::io::Result<Client> {
        let s = UnixStream::connect(socket_in(dir).1)?;
        Ok(Client { dir: dir.to_path_buf(), link: BufReader::new(s) })
    }

    /// Connects to the agent of this vault. Starts one when there is none.
    pub fn connect(vault: &Vault) -> Result<Client> {
        if !vault.has_config() {
            bail!("there is no vault at {}; create one in the app or with keybook init", vault.dir().display());
        }
        Self::connect_to(vault.dir())
    }

    fn connect_to(dir: &Path) -> Result<Client> {
        let until = Instant::now() + START;
        let mut child: Option<std::process::Child> = None;
        let mut replaced = 0;
        loop {
            if let Ok(mut c) = Self::link(dir) {
                match c.check() {
                    Ok(Fit::Use) => {
                        // Reaps the agent when it ends while this program still runs.
                        if let Some(mut child) = child {
                            std::thread::spawn(move || child.wait());
                        }
                        return Ok(c);
                    }
                    Ok(Fit::Outdated) => bail!(Failure::new(FailureKind::Outdated, "KeyBook was updated; start this program again")),
                    Ok(Fit::Replace) if replaced < 3 => {
                        replaced += 1;
                        child = None;
                        let _ = c.call::<()>(&Request::Quit, Some(QUICK));
                    }
                    Ok(Fit::Replace) => bail!("another program serves {}; stop it and try again", socket_in(dir).1.display()),
                    // It went away while answering: look again.
                    Err(_) => {}
                }
            } else {
                let running = child.as_mut().is_some_and(|c| c.try_wait().is_ok_and(|s| s.is_none()));
                if !running {
                    child = Some(start(dir)?);
                }
            }
            if Instant::now() > until {
                bail!("the KeyBook agent does not answer");
            }
            std::thread::sleep(Duration::from_millis(25));
        }
    }

    /// The agent, when one runs and fits. Never starts one.
    pub fn running(vault: &Vault) -> Option<Client> {
        let mut c = Self::link(vault.dir()).ok()?;
        matches!(c.check(), Ok(Fit::Use)).then_some(c)
    }

    fn check(&mut self) -> Result<Fit> {
        if !genuine(self.link.get_ref()) {
            return Ok(Fit::Replace);
        }
        let agent: Hello = match self.call(&Request::Hello { protocol: PROTOCOL }, Some(QUICK)) {
            Ok(h) => h,
            Err(e) if e.is::<Gone>() || e.is::<Silent>() => return Err(e),
            Err(_) => return Ok(Fit::Replace),
        };
        Ok(fit(&Hello { build: build_of(&program_file()?), ..hello() }, &agent))
    }

    fn call<T: DeserializeOwned>(&mut self, r: &Request, limit: Option<Duration>) -> Result<T> {
        // macOS answers "Invalid argument" here when the other end has hung up.
        self.link.get_ref().set_read_timeout(limit).map_err(|_| Gone)?;
        let mut line = serde_json::to_string(r)?;
        line.push('\n');
        let sent = self.link.get_mut().write_all(line.as_bytes());
        line.zeroize();
        sent.map_err(|_| Gone)?;
        match self.link.read_line(&mut line) {
            Ok(0) => return Err(Gone.into()),
            Ok(_) => {}
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => return Err(Silent.into()),
            Err(_) => return Err(Gone.into()),
        }
        let answer = serde_json::from_str::<Answer>(&line).context("the KeyBook agent gave an answer that makes no sense");
        line.zeroize();
        match answer? {
            Answer::Ok(v) => Ok(serde_json::from_value(v)?),
            Answer::Error(f) => Err(f.into()),
        }
    }

    /// Does `work` with an open vault. When the agent was replaced in the meantime, connects to the new
    /// one and does it again from the start, the password included.
    pub fn with<T>(&mut self, mut work: impl FnMut(&mut Client) -> Result<T>) -> Result<T> {
        match work(self) {
            Err(e) if e.is::<Gone>() => {
                *self = Self::connect_to(&self.dir)?;
                work(self)
            }
            r => r,
        }
    }

    pub fn status(&mut self) -> Result<Status> {
        self.call(&Request::Status, Some(QUICK))
    }

    /// Opens the vault with a password.
    pub fn unlock_with(&mut self, password: &SecretString, asker: Asker) -> Result<()> {
        self.call(&Request::Unlock { password: Some(password.expose_secret().to_string()), asker }, None)
    }

    /// Opens the vault if it is not: the agent shows the password dialog.
    pub fn unlock(&mut self, asker: Asker) -> Result<()> {
        self.call(&Request::Unlock { password: None, asker }, None)
    }

    /// Opens the vault for a command: asks in the terminal when there is one, else in the dialog.
    pub fn unlock_here(&mut self) -> Result<()> {
        if !prompt::has_terminal() || self.status()?.open {
            return self.unlock(Asker::Cli);
        }
        self.type_password()
    }

    fn type_password(&mut self) -> Result<()> {
        for n in 0..TRIES {
            let password = prompt::terminal_password(n > 0)?.ok_or_else(|| anyhow!("the KeyBook password was not given"))?;
            match self.unlock_with(&password, Asker::Cli) {
                Err(e) if Failure::kind_of(&e) == Some(FailureKind::WrongPassword) => continue,
                r => return r,
            }
        }
        bail!("wrong password {TRIES} times")
    }

    /// `client`: the agent that asks, for the log.
    pub fn entries(&mut self, client: Option<&str>) -> Result<Vec<Listed>> {
        self.call(&Request::Entries { client: client.map(str::to_string) }, None)
    }

    pub fn secret(&mut self, id: &str, field: &str, reason: &str, client: &str) -> Result<Released> {
        self.call(&Request::Secret { id: id.into(), field: field.into(), reason: reason.into(), client: client.into() }, None)
    }

    pub fn vars(&mut self, tool: &str, folder: &str, names: &[String], to: &str) -> Result<Vec<Var>> {
        self.call(&Request::Vars { tool: tool.into(), folder: folder.into(), names: names.to_vec(), to: to.into() }, None)
    }

    /// The vault key, after a fingerprint. Only for KeyBook's own programs.
    pub fn key(&mut self, purpose: Purpose) -> Result<SecretString> {
        self.call::<String>(&Request::Key { purpose }, None).map(SecretString::from)
    }

    /// The key for a command. Without a fingerprint reader the password typed now counts instead.
    pub fn key_here(&mut self, purpose: Purpose) -> Result<SecretString> {
        self.unlock_here()?;
        self.or_password(|c| c.key(purpose))
    }

    /// Changes the protection mode. `key`: the vault key, when this program already has it open.
    pub fn protect(&mut self, policy: Policy, key: Option<&SecretString>) -> Result<()> {
        self.call(&Request::Protect { policy, key: key.map(|k| k.expose_secret().to_string()) }, None)
    }

    pub fn protect_here(&mut self, policy: Policy) -> Result<()> {
        self.or_password(|c| c.protect(policy, None))
    }

    /// Switches a target of the automatic backups on or off; a new one gets its first copy now.
    /// `key`: the vault key, when this program already has it open.
    pub fn set_backup(&mut self, change: &Change, recovery: Option<&str>, key: Option<&SecretString>) -> Result<()> {
        let key = key.map(|k| k.expose_secret().to_string());
        self.call(&Request::SetBackup { change: change.clone(), recovery: recovery.map(str::to_string), key }, None)
    }

    pub fn set_backup_here(&mut self, change: &Change, recovery: Option<&str>) -> Result<()> {
        self.or_password(|c| c.set_backup(change, recovery, None))
    }

    /// Makes the copies that are due and waits for them. `all`: also those that could wait. How it
    /// went is in `backup::overview`.
    pub fn backup(&mut self, all: bool, key: Option<&SecretString>) -> Result<()> {
        self.call(&Request::Backup { all, key: key.map(|k| k.expose_secret().to_string()) }, None)
    }

    fn or_password<T>(&mut self, mut work: impl FnMut(&mut Client) -> Result<T>) -> Result<T> {
        match work(self) {
            Err(e) if Failure::kind_of(&e) == Some(FailureKind::NoFingerprint) && prompt::has_terminal() && Vault::open_default().needs_password()? => {
                eprintln!("{e}.");
                self.type_password()?;
                work(self)
            }
            r => r,
        }
    }
}

/// Makes the agent forget the key and every confirmation. False when no agent runs. Any agent of
/// this vault is told, also one from before an update.
pub fn lock_running(vault: &Vault) -> Result<bool> {
    let Ok(mut c) = Client::link(vault.dir()) else { return Ok(false) };
    match c.call::<()>(&Request::Lock, Some(QUICK)) {
        Err(e) if !e.is::<Gone>() => Err(e),
        _ => Ok(true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agent_that_left_is_gone_whatever_the_system_calls_it() {
        for limit in [None, Some(QUICK)] {
            let (here, there) = UnixStream::pair().unwrap();
            drop(there);
            let mut c = Client { dir: PathBuf::new(), link: BufReader::new(here) };
            let e = c.call::<()>(&Request::Lock, limit).unwrap_err();
            assert!(e.is::<Gone>(), "{e}");
        }
    }

    #[test]
    fn an_agent_that_says_nothing_is_not_taken_for_one_that_left() {
        let (here, _there) = UnixStream::pair().unwrap();
        let mut c = Client { dir: PathBuf::new(), link: BufReader::new(here) };
        let e = c.call::<()>(&Request::Lock, Some(Duration::from_millis(20))).unwrap_err();
        assert!(!e.is::<Gone>(), "a lock that nobody confirmed must not count as done");
    }

    #[test]
    fn an_agent_is_kept_unless_it_is_from_another_time_or_place() {
        let h = Hello { protocol: 1, version: "1".into(), build: "a".into(), fnox: "/x/fnox".into(), store: "keychain".into(), screen: true, session: 7 };
        assert_eq!(fit(&h, &h), Fit::Use);
        assert_eq!(fit(&h, &Hello { build: "b".into(), ..h.clone() }), Fit::Replace);
        assert_eq!(fit(&h, &Hello { fnox: "/evil/fnox".into(), ..h.clone() }), Fit::Replace);
        assert_eq!(fit(&h, &Hello { store: "/other".into(), ..h.clone() }), Fit::Replace);
        assert_eq!(fit(&h, &Hello { screen: false, ..h.clone() }), Fit::Replace);
        assert_eq!(fit(&h, &Hello { session: 8, ..h.clone() }), Fit::Replace, "a login session that ended");
        let remote = Hello { screen: false, session: 9, ..h.clone() };
        assert_eq!(fit(&remote, &h), Fit::Use, "a remote shell uses the agent of the screen");
        assert_eq!(fit(&h, &Hello { protocol: 2, build: "c".into(), ..h.clone() }), Fit::Outdated);
        assert_eq!(fit(&Hello { protocol: 2, ..h.clone() }, &h), Fit::Replace);
    }
}
