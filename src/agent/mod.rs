//! The KeyBook agent: one background process per user that keeps the vault open between programs.
//!
//! Every `keybook` command, every MCP server and the app used to open the vault for itself, so each
//! asked for the password again. Now they ask the agent over a unix socket in the vault folder. It
//! holds the opened key and the confirmations in memory only, shows the prompts itself and answers
//! with single secrets. The key itself goes only to KeyBook's own programs, after a fingerprint.
//!
//! - `rules`: what is asked and what is released (no sockets, tested with a fake user and clock)
//! - `daemon`: the process, its socket and who is at the other end
//! - `client`: finds the agent or starts it

mod client;
mod daemon;
mod rules;

pub use client::{lock_running, Client};
pub use daemon::run;

use crate::backup::Change;
use crate::envvars::Var;
use crate::model::{Entry, Kind};
use crate::policy::Policy;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Raised when an older program could misread the answers.
const PROTOCOL: u32 = 1;

/// Who the password dialog says is asking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Asker {
    Cli,
    Agent,
    App,
}

impl Asker {
    fn id(self) -> &'static str {
        match self {
            Asker::Cli => "cli",
            Asker::Agent => "agent",
            Asker::App => "app",
        }
    }
}

/// What a KeyBook program needs the whole vault for. The fingerprint prompt says it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Purpose {
    App,
    Import,
    Remove,
    ScrubUrls,
    Export,
    RecoveryKey,
}

impl Purpose {
    fn prompt(self) -> &'static str {
        match self {
            Purpose::App => "open the whole vault in the KeyBook app",
            Purpose::Import => "open the whole vault for keybook import",
            Purpose::Remove => "open the whole vault for keybook rm",
            Purpose::ScrubUrls => "open the whole vault for keybook scrub-urls",
            Purpose::Export => "export every password in plain text",
            Purpose::RecoveryKey => "show your KeyBook recovery key",
        }
    }

    /// Asked for the fingerprint even right after the password: what comes out opens the vault
    /// anywhere, or is the vault in plain text.
    fn always_asks(self) -> bool {
        matches!(self, Purpose::Export | Purpose::RecoveryKey)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Hello { protocol: u32 },
    Status,
    /// With a password: opens the vault with it. Without: shows the password dialog if needed.
    Unlock { password: Option<String>, asker: Asker },
    /// Names and metadata. `client` is set by the MCP server and goes to the log.
    Entries { client: Option<String> },
    Secret { id: String, field: String, reason: String, client: String },
    Vars { tool: String, folder: String, names: Vec<String>, to: String },
    Key { purpose: Purpose },
    /// Changes the protection mode. The app sends the key it already holds, because in Manual the
    /// agent keeps none.
    Protect { policy: Policy, key: Option<String> },
    /// Switches a target of the automatic backups on or off. `recovery`: the recovery key, typed by
    /// the user when the first one is switched on. `key`: as in Protect.
    SetBackup { change: Change, recovery: Option<String>, key: Option<String> },
    /// Makes the copies that are due. `all`: also those that could wait.
    Backup { all: bool, key: Option<String> },
    Lock,
    Quit,
}

/// What the agent is, for a program that decides whether to use it or to start a fresh one.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Hello {
    protocol: u32,
    version: String,
    /// Size and time of the program file the agent was started from. After an update the file on
    /// disk is another one.
    build: String,
    fnox: PathBuf,
    /// Where the vault key is looked for.
    store: String,
    /// Can show prompts on the screen.
    screen: bool,
    /// The login session it runs in. After a logout the old one can no longer show anything.
    session: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    /// The vault is open for this program: no password is needed.
    pub open: bool,
    /// The mode in force. Known only while the vault is open: its signature needs the key.
    pub policy: Option<Policy>,
}

/// An entry without its secrets: what a list may show without a fingerprint.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    pub id: String,
    pub name: String,
    pub folder: String,
    pub kind: Kind,
    /// Without its private parts.
    pub url: String,
    pub username: String,
    pub has_password: bool,
    pub has_totp: bool,
    pub has_notes: bool,
}

impl From<&Entry> for Listed {
    fn from(e: &Entry) -> Listed {
        Listed {
            id: e.id.clone(),
            name: e.name.clone(),
            folder: e.folder.clone(),
            kind: e.kind,
            url: crate::privacy::public_url(&e.url).unwrap_or_else(|| e.url.clone()),
            username: e.username.clone(),
            has_password: !e.password.is_empty(),
            has_totp: !e.totp.trim().is_empty(),
            has_notes: !e.notes.is_empty(),
        }
    }
}

/// A secret the user let go.
#[derive(Clone, Serialize, Deserialize)]
pub struct Released {
    pub value: String,
    /// For a one-time code: seconds until the next one.
    pub valid_s: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureKind {
    /// The user said no, or KeyBook is paused after several refusals.
    Refused,
    /// This computer has no fingerprint reader, or it cannot be used now.
    NoFingerprint,
    WrongPassword,
    /// The vault is closed; send the password first.
    PasswordNeeded,
    /// The key store holds no key, or the key of another vault.
    KeyMissing,
    KeyWrong,
    /// The request itself is wrong: no such entry, no such field.
    BadRequest,
    /// The first backup target needs the recovery key: without it no copy is of any use.
    RecoveryNeeded,
    /// The program that asks is older than the agent.
    Outdated,
    Other,
}

/// Why the agent did not do it. The text is ready to show.
#[derive(Clone, Debug, thiserror::Error, Serialize, Deserialize)]
#[error("{text}")]
pub struct Failure {
    pub kind: FailureKind,
    pub text: String,
}

impl Failure {
    fn new(kind: FailureKind, text: impl Into<String>) -> Failure {
        Failure { kind, text: text.into() }
    }

    /// The kind of an error that came from the agent.
    pub fn kind_of(e: &anyhow::Error) -> Option<FailureKind> {
        e.downcast_ref::<Failure>().map(|f| f.kind)
    }
}

impl From<anyhow::Error> for Failure {
    fn from(e: anyhow::Error) -> Failure {
        Failure::new(FailureKind::Other, format!("{e:#}"))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Answer {
    Ok(serde_json::Value),
    Error(Failure),
}

/// The program file of the agent: `keybook` next to the running KeyBook program (the app and the CLI
/// are installed together).
fn program_file() -> anyhow::Result<PathBuf> {
    #[cfg(debug_assertions)]
    if let Some(p) = std::env::var_os("KEYBOOK_TEST_AGENT") {
        return Ok(p.into());
    }
    let me = std::env::current_exe()?.canonicalize()?;
    Ok(me.with_file_name("keybook"))
}

/// A path from the environment means the same in the agent, which runs in another folder. A bare
/// name is looked up on PATH and stays.
fn settled(p: PathBuf) -> PathBuf {
    if p.components().count() > 1 { std::path::absolute(&p).unwrap_or(p) } else { p }
}

fn build_of(file: &Path) -> String {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(file).map(|m| format!("{}-{}.{:09}", m.size(), m.mtime(), m.mtime_nsec())).unwrap_or_default()
}

fn hello() -> Hello {
    let store = crate::identity::IdentityStore::resolve().info();
    let (screen, session) = daemon::login_session();
    Hello {
        protocol: PROTOCOL,
        version: env!("CARGO_PKG_VERSION").into(),
        build: String::new(),
        fnox: settled(crate::vault::find_fnox()),
        store: store.path.map_or_else(|| store.kind.to_string(), |p| settled(p.into()).display().to_string()),
        screen,
        session,
    }
}

/// Folder and path of the socket. A unix socket path holds about 100 bytes, so a vault in a deep
/// folder gets a private folder in /tmp instead.
fn socket_in(vault: &Path) -> (PathBuf, PathBuf) {
    use std::os::unix::ffi::OsStrExt;
    let near = vault.join("agent.sock");
    if near.as_os_str().as_bytes().len() <= 100 {
        return (vault.to_path_buf(), near);
    }
    use sha2::Digest;
    let hash = hex::encode(&sha2::Sha256::digest(vault.as_os_str().as_bytes())[..8]);
    // SAFETY: geteuid has no preconditions.
    let dir = PathBuf::from(format!("/tmp/keybook-{}-{hash}", unsafe { libc::geteuid() }));
    let sock = dir.join("agent.sock");
    (dir, sock)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_vault_path_still_gets_a_socket() {
        let short = Path::new("/Users/u/Library/Application Support/KeyBook");
        assert_eq!(socket_in(short).1, short.join("agent.sock"));
        let long = PathBuf::from(format!("/Users/u/{}", "deep/".repeat(30)));
        let (dir, sock) = socket_in(&long);
        assert!(dir.starts_with("/tmp") && sock.as_os_str().len() < 100);
        assert_ne!(dir, socket_in(&long.join("other")).0);
    }

    #[test]
    fn answers_and_requests_survive_the_wire() {
        let f = Failure::new(FailureKind::NoFingerprint, "no reader");
        let line = serde_json::to_string(&Answer::Error(f)).unwrap();
        assert_eq!(line, r#"{"error":{"kind":"no_fingerprint","text":"no reader"}}"#);
        let r: Request = serde_json::from_str(r#"{"op":"key","purpose":"recovery_key"}"#).unwrap();
        assert!(matches!(r, Request::Key { purpose: Purpose::RecoveryKey }));
        let r: Request = serde_json::from_str(r#"{"op":"unlock","password":null,"asker":"agent"}"#).unwrap();
        assert!(matches!(r, Request::Unlock { password: None, asker: Asker::Agent }));
    }
}
