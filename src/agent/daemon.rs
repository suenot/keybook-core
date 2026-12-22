//! The agent process: its socket, who is at the other end, and the real world behind the rules.
use super::rules::{key_text, Done, Rules, Session, World};
use super::{build_of, hello, socket_in, Answer, Asker, Failure, FailureKind, Hello, Request};
use crate::audit::{self, Event};
use crate::auth::{self, AuthError};
use crate::backup::{self, Change, Settings};
use crate::model::Entry;
use crate::policy::{self, Policy};
use crate::vault::{KeyState, Vault};
use crate::{caller, identity, prompt};
use age::secrecy::zeroize::Zeroize;
use age::secrecy::SecretString;
use anyhow::{bail, Context, Result};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

/// With nothing held and nobody connected, the agent goes away after this long.
const IDLE_US: u64 = 600_000_000;
const TIDY_EVERY: Duration = Duration::from_secs(20);

struct Live;

fn vault_failure(e: anyhow::Error) -> Failure {
    let kind = if identity::is_wrong_password(&e) {
        FailureKind::WrongPassword
    } else if identity::is_password_needed(&e) {
        FailureKind::PasswordNeeded
    } else {
        FailureKind::Other
    };
    Failure::new(kind, format!("{e:#}"))
}

/// A vault opened with a key the agent already holds.
fn with_key(key: &str) -> Done<Vault> {
    let v = Vault::open_default();
    v.adopt(key).map_err(vault_failure)?;
    Ok(v)
}

impl World for Live {
    fn now(&self) -> u64 {
        policy::uptime_us()
    }

    fn has_password(&self) -> Done<bool> {
        Vault::open_default().needs_password().map_err(vault_failure)
    }

    fn load_key(&self, password: Option<SecretString>) -> Done<SecretString> {
        let v = Vault::open_default();
        if !v.has_config() {
            return Err(Failure::new(FailureKind::Other, format!("there is no vault at {}", v.dir().display())));
        }
        if let Some(p) = password {
            v.unlock_with(p).map_err(vault_failure)?;
        }
        match v.key_state().map_err(vault_failure)? {
            KeyState::Ok => Ok(SecretString::from(v.recovery_key().map_err(vault_failure)?)),
            KeyState::Missing => Err(Failure::new(FailureKind::KeyMissing, "the vault key is not there; put it back with your recovery key")),
            KeyState::Wrong => Err(Failure::new(FailureKind::KeyWrong, "the stored key does not open this vault; put the right one back with your recovery key")),
        }
    }

    fn check_key(&self, key: &str) -> Done<SecretString> {
        with_key(key)?.recovery_key().map(SecretString::from).map_err(vault_failure)
    }

    fn entries(&self, key: &SecretString) -> Done<Vec<Entry>> {
        with_key(key_text(key))?.list().map_err(vault_failure)
    }

    fn policy(&self, key: &SecretString) -> Policy {
        policy::load(&crate::vault::default_dir(), key_text(key))
    }

    fn save_policy(&self, key: &SecretString, p: Policy) -> Done<()> {
        policy::save(&crate::vault::default_dir(), key_text(key), p).map_err(Failure::from)
    }

    fn recovery_fits(&self, text: &str) -> Done<()> {
        Vault::open_default().recovery_fits(text, None).map_err(|e| Failure::new(FailureKind::KeyWrong, format!("{e:#}")))
    }

    fn backup_settings(&self, key: &SecretString) -> Settings {
        backup::settings(&crate::vault::default_dir(), key_text(key))
    }

    fn change_backup(&self, key: &SecretString, change: &Change) -> Done<()> {
        backup::change(&Vault::open_default(), key_text(key), change).map_err(Failure::from)
    }

    fn fingerprint(&self, text: &str) -> Result<(), AuthError> {
        auth::confirm_fingerprint(text)
    }

    fn password_dialog(&self, asker: Asker, again: bool) -> Done<Option<SecretString>> {
        let reason = if asker == Asker::Agent { prompt::Reason::Agent } else { prompt::Reason::Cli };
        prompt::dialog_password(reason, again).map_err(Failure::from)
    }

    fn log(&self, e: Event) {
        audit::write(&crate::vault::default_dir(), e);
    }
}

/// Process and user at the other end of a socket, from the system.
pub(super) fn peer(s: &UnixStream) -> Option<(i32, u32)> {
    let fd = s.as_raw_fd();
    #[cfg(target_os = "macos")]
    // SAFETY: both calls write only the variables they are given, of the sizes they are told.
    unsafe {
        let (mut uid, mut gid) = (0, 0);
        let mut pid: libc::pid_t = 0;
        let mut len = size_of::<libc::pid_t>() as libc::socklen_t;
        let ok = libc::getpeereid(fd, &mut uid, &mut gid) == 0 && libc::getsockopt(fd, libc::SOL_LOCAL, libc::LOCAL_PEERPID, (&raw mut pid).cast(), &mut len) == 0;
        (ok && pid > 0).then_some((pid, uid))
    }
    #[cfg(target_os = "linux")]
    // SAFETY: the call writes at most the size of the ucred it is given.
    unsafe {
        let mut c: libc::ucred = std::mem::zeroed();
        let mut len = size_of::<libc::ucred>() as libc::socklen_t;
        let ok = libc::getsockopt(fd, libc::SOL_SOCKET, libc::SO_PEERCRED, (&raw mut c).cast(), &mut len) == 0;
        (ok && c.pid > 0).then_some((c.pid, c.uid))
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = fd;
        None
    }
}

/// Whether this process can show a prompt on the screen, and the login session it belongs to.
pub(super) fn login_session() -> (bool, i64) {
    #[cfg(target_os = "macos")]
    {
        #[link(name = "Security", kind = "framework")]
        unsafe extern "C" {
            fn SessionGetInfo(session: u32, id: *mut u32, attributes: *mut u32) -> i32;
        }
        const CALLER: u32 = u32::MAX;
        const HAS_GRAPHIC_ACCESS: u32 = 0x10;
        let (mut id, mut attributes) = (0u32, 0u32);
        // SAFETY: the call writes the two variables.
        let ok = unsafe { SessionGetInfo(CALLER, &mut id, &mut attributes) } == 0;
        (ok && attributes & HAS_GRAPHIC_ACCESS != 0, i64::from(id))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let set = |k: &str| std::env::var_os(k).is_some_and(|v| !v.is_empty());
        (set("DISPLAY") || set("WAYLAND_DISPLAY"), 0)
    }
}

/// The other end has not hung up.
fn waits(s: &UnixStream) -> bool {
    let mut p = libc::pollfd { fd: s.as_raw_fd(), events: 0, revents: 0 };
    // SAFETY: one pollfd, and the count says one.
    unsafe { libc::poll(&mut p, 1, 0) };
    p.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) == 0
}

/// KeyBook's own programs: the command and the app installed in the same folder as this agent.
fn own_program(path: &Path, home: &Path) -> bool {
    path.parent() == Some(home) && path.file_name().is_some_and(|n| n == "keybook" || n == "keybook-app")
}

/// Makes the backups that are due, beside whatever else the agent does.
fn copy_soon(key: Option<SecretString>) {
    if backup::busy() || !backup::due(&Vault::open_default(), key.is_some()) {
        return;
    }
    std::thread::spawn(move || {
        // How it went is in the log and in the overview.
        let _ = backup::run(&Vault::open_default(), key.as_ref().map(key_text), false);
    });
}

struct Agent {
    rules: Rules<Live>,
    /// The folder the agent was installed to.
    home: PathBuf,
    /// `build_of` the agent's file when it started.
    build: String,
    connected: AtomicUsize,
}

impl Agent {
    fn session(&self, stream: &UnixStream) -> Option<Session> {
        let (pid, uid) = peer(stream)?;
        // SAFETY: geteuid has no preconditions.
        if uid != unsafe { libc::geteuid() } {
            return None;
        }
        let own = caller::executable(pid).is_some_and(|p| own_program(&p, &self.home));
        let program = caller::program(pid, &|p| own_program(p, &self.home));
        let watched = stream.try_clone().ok()?;
        Some(Session::new(program, own, Box::new(move || waits(&watched))))
    }

    fn answer(&self, s: &mut Session, r: Request) -> Done<serde_json::Value> {
        fn json<T: serde::Serialize>(v: T) -> Done<serde_json::Value> {
            serde_json::to_value(v).map_err(|e| Failure::new(FailureKind::Other, e.to_string()))
        }
        let r_ = &self.rules;
        match r {
            Request::Hello { .. } => json(Hello { build: self.build.clone(), ..hello() }),
            Request::Status => json(r_.status(s)?),
            Request::Unlock { password, asker } => {
                r_.unlock(s, password.map(SecretString::from), asker)?;
                copy_soon(r_.open_key(Some(s)));
                json(())
            }
            Request::Entries { client } => json(r_.list(s, client.as_deref())?),
            Request::Secret { id, field, reason, client } => json(r_.secret(s, &id, &field, &reason, &client)?),
            Request::Vars { tool, folder, names, to } => json(r_.vars(s, &tool, &folder, &names, &to)?),
            Request::Key { purpose } => json(key_text(&r_.key(s, purpose)?)),
            Request::Protect { policy, key } => json(r_.protect(s, Policy::new(policy.mode, policy.password, policy.fingerprint), key.as_deref())?),
            Request::SetBackup { change, recovery, key } => json(r_.set_backup(s, &change, recovery.as_deref(), key.as_deref())?),
            Request::Backup { all, key } => {
                let key = r_.backup_key(s, key.as_deref())?;
                json(backup::run(&Vault::open_default(), key.as_ref().map(key_text), all)?)
            }
            Request::Lock => {
                r_.lock();
                json(())
            }
            Request::Quit => json(()),
        }
    }

    fn talk(&self, stream: UnixStream) -> Option<()> {
        let mut s = self.session(&stream)?;
        let mut out = stream.try_clone().ok()?;
        let mut lines = BufReader::new(stream);
        let mut line = String::new();
        while lines.read_line(&mut line).ok()? > 0 {
            let request = serde_json::from_str::<Request>(&line);
            line.zeroize();
            let quit = matches!(request, Ok(Request::Quit));
            let answer = match request {
                Ok(r) => self.answer(&mut s, r),
                Err(_) => Err(Failure::new(FailureKind::Outdated, "the KeyBook agent does not know this request; restart KeyBook")),
            };
            let mut text = serde_json::to_string(&answer.map_or_else(Answer::Error, Answer::Ok)).ok()?;
            text.push('\n');
            let sent = out.write_all(text.as_bytes());
            text.zeroize();
            if quit {
                std::process::exit(0);
            }
            sent.ok()?;
        }
        Some(())
    }
}

/// Runs the agent until it is told to quit or has nothing to do. Returns at once when another agent
/// already serves this vault.
pub fn run() -> Result<()> {
    let vault = crate::vault::default_dir();
    if !vault.is_dir() {
        bail!("there is no vault at {}", vault.display());
    }
    // A crash must not write the open vault key to disk. PR_SET_DUMPABLE would do more on Linux, but
    // it also hides /proc/<pid>/exe, by which clients check that this is the real agent before they
    // send it a password.
    // SAFETY: setrlimit reads the struct it is given.
    unsafe { libc::setrlimit(libc::RLIMIT_CORE, &libc::rlimit { rlim_cur: 0, rlim_max: 0 }) };
    let exe = std::env::current_exe()?.canonicalize()?;
    let build = build_of(&exe);
    let (dir, sock) = socket_in(&vault);
    if dir != vault {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir)?;
        let m = std::fs::symlink_metadata(&dir)?;
        // SAFETY: geteuid has no preconditions.
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.permissions().mode() & 0o077 != 0 {
            bail!("{} belongs to somebody else", dir.display());
        }
    }
    // Held until the process ends. The file stays: removing it would let two agents hold two locks.
    let lock = std::fs::OpenOptions::new().write(true).create(true).truncate(false).mode(0o600).open(dir.join("agent.lock")).context("agent lock file")?;
    // SAFETY: flock on an open descriptor.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Ok(());
    }
    // Whoever holds the lock owns the socket path; a socket left there belongs to a dead agent.
    let _ = std::fs::remove_file(&sock);
    // SAFETY: umask has no preconditions, and there are no other threads yet.
    let old = unsafe { libc::umask(0o177) };
    let listener = UnixListener::bind(&sock);
    unsafe { libc::umask(old) };
    let listener = listener.with_context(|| format!("cannot listen on {}", sock.display()))?;
    let inode = std::fs::metadata(&sock)?.ino();

    let agent = Arc::new(Agent {
        rules: Rules::new(Live),
        home: exe.parent().map(Path::to_path_buf).unwrap_or_default(),
        build,
        connected: AtomicUsize::new(0),
    });
    let keeper = agent.clone();
    std::thread::spawn(move || {
        let mut busy_at = policy::uptime_us();
        loop {
            std::thread::sleep(TIDY_EVERY);
            let now = policy::uptime_us();
            copy_soon(keeper.rules.open_key(None));
            let copying = backup::busy() || backup::folder_waits(&Vault::open_default());
            if !keeper.rules.tidy() || keeper.connected.load(Ordering::SeqCst) > 0 || copying {
                busy_at = now;
            }
            // The vault folder is gone, or something took the socket's place: nobody can reach this agent.
            let reachable = std::fs::metadata(&sock).is_ok_and(|m| m.ino() == inode);
            if !reachable || now - busy_at >= IDLE_US {
                if reachable {
                    let _ = std::fs::remove_file(&sock);
                }
                std::process::exit(0);
            }
        }
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else {
            std::thread::sleep(Duration::from_millis(100));
            continue;
        };
        let agent = agent.clone();
        agent.connected.fetch_add(1, Ordering::SeqCst);
        std::thread::spawn(move || {
            // A panic in one conversation must not keep the count up forever.
            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| agent.talk(stream)));
            agent.connected.fetch_sub(1, Ordering::SeqCst);
        });
    }
    Ok(())
}
