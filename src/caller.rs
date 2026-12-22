//! Which program is asking: the "same program" of the protection modes.
//!
//! KeyBook is almost never asked by the program the user has in mind. The process at the other end
//! of the socket is `keybook` itself, started by a shell, started by an agent or a terminal. So the
//! search goes up from that process, passes KeyBook, shells, interpreters and launchers, and stops
//! at the first real program.
//!
//! On macOS a program is known by its signature (team and identifier), which survives updates that
//! change its path. A program without a proper signature is known by its path and code hash,
//! together with the programs above it, so a small tool run by an agent is not the same thing as
//! that tool run by something else. On Linux every program is known the second way.
//!
//! When the program cannot be told (cron, launchd, a process of another user), there is no id and
//! nothing is remembered for it. This names programs, it does not stop malware: something that
//! already runs as the user can start a trusted program and ask through it.

use std::path::{Path, PathBuf};

/// How many processes up the search goes.
const MAX_STEPS: usize = 40;

/// The program behind a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Program {
    /// The same for every run of the same program. None when it cannot be told.
    pub id: Option<String>,
    /// For the prompt and the log: "Muxy", "claude-code".
    pub name: String,
}

/// What one process on the way up is.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Step {
    /// KeyBook itself (no name), a shell, an interpreter, a launcher: go on to the parent.
    Pass(String),
    /// Signed by a known developer: the search ends here.
    Signed { id: String, name: String },
    /// Known only by its file: it counts together with what is above it.
    File { id: String, name: String },
    /// Could not be read.
    Unknown(String),
}

/// Shells, interpreters and launchers, by file name without a version. The program that matters is
/// the one that started them.
const PASS: &[&str] = &[
    // shells
    "sh", "bash", "zsh", "fish", "dash", "ksh", "tcsh", "csh", "nu", "elvish", "xonsh", "pwsh", "busybox",
    // interpreters
    "python", "node", "nodejs", "bun", "bunx", "deno", "ruby", "perl", "php", "lua", "java", "osascript", "tsx", "ts-node",
    // launchers
    "make", "gmake", "ninja", "just", "task", "cargo", "rustup", "go", "npm", "npx", "pnpm", "yarn", "uv", "uvx", "pipx", "env", "sudo", "doas", "su", "xargs",
    "time", "timeout", "gtimeout", "nohup", "nice", "watch", "entr", "script", "expect", "direnv", "mise", "asdf", "rtk", "setsid", "login",
    // sessions and services: nothing above them is a program the user started
    "launchd", "systemd", "init", "cron", "crond", "atd", "anacron", "sshd", "sshd-session", "sshd-auth", "dbus-daemon", "dbus-broker",
];

/// The system's own command line tools on macOS. Apps are elsewhere (/System/Applications).
#[cfg(target_os = "macos")]
const SYSTEM_DIRS: &[&str] = &["/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/libexec"];

/// "python3.13" is python, "zsh-5.9" is zsh.
fn base_name(path: &Path) -> String {
    let name = path.file_name().map(|n| n.to_string_lossy().to_lowercase()).unwrap_or_default();
    name.trim_end_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | '-')).to_string()
}

fn passes(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    if path.parent().is_some_and(|d| SYSTEM_DIRS.iter().any(|s| d == Path::new(s))) {
        return true;
    }
    PASS.contains(&base_name(path).as_str())
}

/// The name of the outermost app the file belongs to, else the file name. A file named after its
/// version ("2.1.4") takes the last part of the signed identifier.
fn display_name(path: &Path, identifier: Option<&str>) -> String {
    let app = path.iter().filter_map(|c| c.to_str()).find_map(|c| c.strip_suffix(".app"));
    if let Some(a) = app {
        return a.to_string();
    }
    let file = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if file.is_empty() || file.starts_with(|c: char| c.is_ascii_digit()) {
        if let Some(last) = identifier.and_then(|i| i.rsplit('.').next()).filter(|l| !l.is_empty()) {
            return last.to_string();
        }
    }
    file
}

/// Puts the steps of the way up together.
fn conclude(steps: impl Iterator<Item = Step>) -> Program {
    let mut files: Vec<String> = Vec::new();
    let mut name: Option<String> = None;
    let mut passed: Option<String> = None;
    for s in steps {
        match s {
            Step::Pass(n) if n.is_empty() => {}
            Step::Pass(n) => passed = Some(n),
            Step::Signed { id, name: n } => {
                files.push(id);
                return Program { id: Some(files.join(" < ")), name: name.unwrap_or(n) };
            }
            Step::File { id, name: n } => {
                files.push(id);
                name = name.or(Some(n));
            }
            Step::Unknown(n) => {
                let n = Some(n).filter(|n| !n.is_empty());
                return Program { id: None, name: name.or(passed).or(n).unwrap_or_else(|| "unknown program".into()) };
            }
        }
    }
    let id = (!files.is_empty()).then(|| files.join(" < "));
    Program { id, name: name.or(passed).unwrap_or_else(|| "unknown program".into()) }
}

/// The program that started process `pid`, or that process itself when it is one. `keybook` says
/// which files are KeyBook's own.
pub fn program(pid: i32, keybook: &dyn Fn(&Path) -> bool) -> Program {
    let mut next = Some(pid);
    let mut left = MAX_STEPS;
    let steps = std::iter::from_fn(|| {
        let pid = next.take().filter(|p| *p > 1)?;
        if left == 0 {
            return Some(Step::Unknown(String::new()));
        }
        left -= 1;
        let (Some(parent), Some(path)) = (os::parent(pid), os::path(pid)) else {
            return Some(Step::Unknown(os::path(pid).map(|p| display_name(&p, None)).unwrap_or_default()));
        };
        let step = if keybook(&path) {
            Step::Pass(String::new())
        } else if passes(&path) {
            Step::Pass(display_name(&path, None))
        } else {
            os::identify(pid, &path)
        };
        // The number may have gone to a new process while the old one was looked at.
        if os::parent(pid) != Some(parent) || os::path(pid).as_ref() != Some(&path) {
            return Some(Step::Unknown(display_name(&path, None)));
        }
        next = Some(parent);
        Some(step)
    });
    conclude(steps)
}

/// The executable of a running process.
pub fn executable(pid: i32) -> Option<PathBuf> {
    os::path(pid)
}

/// SHA-256 of a program file, kept while the file does not change: some are hundreds of megabytes.
fn file_hash(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::os::unix::fs::MetadataExt;
    type Stamp = (u64, u64, u64, i64, i64);
    static SEEN: std::sync::Mutex<Vec<(Stamp, String)>> = std::sync::Mutex::new(Vec::new());
    let mut f = std::fs::File::open(path).ok()?;
    let m = f.metadata().ok()?;
    let stamp = (m.dev(), m.ino(), m.size(), m.ctime(), m.ctime_nsec());
    if let Some((_, h)) = SEEN.lock().ok()?.iter().find(|(s, _)| *s == stamp) {
        return Some(h.clone());
    }
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut HashWriter(&mut h)).ok()?;
    let hash = hex::encode(h.finalize());
    let mut seen = SEEN.lock().ok()?;
    if seen.len() >= 64 {
        seen.remove(0);
    }
    seen.push((stamp, hash.clone()));
    Some(hash)
}

struct HashWriter<'a>(&'a mut sha2::Sha256);

impl std::io::Write for HashWriter<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        sha2::Digest::update(self.0, b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod os {
    use super::{display_name, file_hash, Step};
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::data::CFData;
    use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
    use core_foundation::string::{CFString, CFStringRef};
    use security_framework::os::macos::code_signing::{Flags, GuestAttributes, SecCode, SecRequirement};
    use std::ffi::c_void;
    use std::os::unix::ffi::OsStringExt;
    use std::path::{Path, PathBuf};

    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecCodeCheckValidity(code: *const c_void, flags: u32, requirement: *const c_void) -> i32;
        fn SecCodeCopySigningInformation(code: *const c_void, flags: u32, information: *mut CFDictionaryRef) -> i32;
        static kSecCodeInfoIdentifier: CFStringRef;
        static kSecCodeInfoTeamIdentifier: CFStringRef;
        static kSecCodeInfoUnique: CFStringRef;
    }
    const SIGNING_INFORMATION: u32 = 1 << 1;
    const UNSIGNED: i32 = -67062;

    /// `struct proc_bsdshortinfo` of <sys/proc_info.h>. Unlike the long form it can be read for
    /// processes of other users, such as the root-owned `login` of a terminal tab.
    #[repr(C)]
    struct ShortInfo {
        pid: u32,
        ppid: u32,
        pgid: u32,
        status: u32,
        comm: [u8; 16],
        flags: u32,
        ids: [u32; 6],
        reserved: u32,
    }
    const PROC_PIDT_SHORTBSDINFO: i32 = 13;

    pub fn parent(pid: i32) -> Option<i32> {
        // SAFETY: all-zero is a valid ShortInfo, and the call writes at most the size it is given.
        let (info, n) = unsafe {
            let mut info: ShortInfo = std::mem::zeroed();
            let size = size_of::<ShortInfo>() as i32;
            let n = libc::proc_pidinfo(pid, PROC_PIDT_SHORTBSDINFO, 0, (&raw mut info).cast(), size);
            (info, n)
        };
        (n as usize == size_of::<ShortInfo>()).then_some(info.ppid as i32)
    }

    pub fn path(pid: i32) -> Option<PathBuf> {
        let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the call writes at most the size of the buffer and returns the length it wrote.
        let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        if n <= 0 {
            return None;
        }
        buf.truncate(n as usize);
        Some(std::ffi::OsString::from_vec(buf).into())
    }

    /// Letters that can go into a requirement string as they are.
    fn plain(s: &str) -> bool {
        !s.is_empty() && s.len() <= 200 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
    }

    pub fn identify(pid: i32, path: &Path) -> Step {
        let unknown = || Step::Unknown(display_name(path, None));
        let mut who = GuestAttributes::new();
        who.set_pid(pid);
        let Ok(code) = SecCode::copy_guest_with_attribues(None, &who, Flags::NONE) else { return unknown() };
        // The running code must be the code in the file, whatever it is signed with.
        // SAFETY: a valid code object and no requirement.
        let status = unsafe { SecCodeCheckValidity(code.as_CFTypeRef(), 0, std::ptr::null()) };
        if status == UNSIGNED {
            return match file_hash(path) {
                Some(h) => Step::File { id: format!("file {}#{h}", path.display()), name: display_name(path, None) },
                None => unknown(),
            };
        }
        if status != 0 {
            return unknown();
        }
        let mut raw: CFDictionaryRef = std::ptr::null();
        // SAFETY: on success the call hands over one reference to a dictionary, released on drop.
        let info: CFDictionary<CFString, CFType> = unsafe {
            if SecCodeCopySigningInformation(code.as_CFTypeRef(), SIGNING_INFORMATION, &mut raw) != 0 || raw.is_null() {
                return unknown();
            }
            CFDictionary::wrap_under_create_rule(raw)
        };
        // SAFETY: the keys are constants of the framework.
        let key = |k: CFStringRef| unsafe { CFString::wrap_under_get_rule(k) };
        let text = |k: CFStringRef| info.find(key(k)).and_then(|v| v.downcast::<CFString>()).map(|s| s.to_string());
        let (identifier, team) = unsafe { (text(kSecCodeInfoIdentifier), text(kSecCodeInfoTeamIdentifier)) };
        let name = display_name(path, identifier.as_deref());
        // Anyone can write any team into a signature made by hand, so a name counts only when the
        // certificates behind it say the same.
        let holds = |requirement: String| requirement.parse::<SecRequirement>().is_ok_and(|r| code.check_validity(Flags::NONE, &r).is_ok());
        if let Some(id) = identifier.as_deref().filter(|i| plain(i)) {
            if holds(format!("anchor apple and identifier \"{id}\"")) {
                return Step::Signed { id: format!("apple {id}"), name };
            }
            if let Some(t) = team.as_deref().filter(|t| plain(t)) {
                if holds(format!("anchor apple generic and certificate leaf[subject.OU] = \"{t}\" and identifier \"{id}\"")) {
                    return Step::Signed { id: format!("team {t} {id}"), name };
                }
            }
            if holds(format!("anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists and identifier \"{id}\"")) {
                return Step::Signed { id: format!("appstore {id}"), name };
            }
        }
        let hash = info.find(key(unsafe { kSecCodeInfoUnique })).and_then(|v| v.downcast::<CFData>()).map(|d| hex::encode(d.bytes()));
        match hash {
            Some(h) => Step::File { id: format!("code {}#{h}", path.display()), name },
            None => unknown(),
        }
    }
}

#[cfg(target_os = "linux")]
mod os {
    use super::{display_name, file_hash, Step};
    use std::path::{Path, PathBuf};

    pub fn parent(pid: i32) -> Option<i32> {
        // "pid (name) state ppid ...": the name can hold spaces and brackets, so read after the last one.
        let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
        stat.rsplit_once(')')?.1.split_whitespace().nth(1)?.parse().ok()
    }

    pub fn path(pid: i32) -> Option<PathBuf> {
        std::fs::read_link(format!("/proc/{pid}/exe")).ok()
    }

    pub fn identify(pid: i32, path: &Path) -> Step {
        let name = display_name(path, None);
        // Through /proc the file that runs is read, even when another one now has its path.
        match file_hash(Path::new(&format!("/proc/{pid}/exe"))) {
            Some(h) => Step::File { id: format!("file {}#{h}", path.display()), name },
            None => Step::Unknown(name),
        }
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
mod os {
    use super::Step;
    use std::path::{Path, PathBuf};
    pub fn parent(_: i32) -> Option<i32> {
        None
    }
    pub fn path(_: i32) -> Option<PathBuf> {
        None
    }
    pub fn identify(_: i32, _: &Path) -> Step {
        Step::Unknown(String::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(n: &str) -> Step {
        Step::Pass(n.into())
    }
    fn signed(n: &str) -> Step {
        Step::Signed { id: format!("team T {n}"), name: n.into() }
    }
    fn file(n: &str) -> Step {
        Step::File { id: format!("file {n}#1"), name: n.into() }
    }

    #[test]
    fn the_first_signed_program_is_the_answer() {
        let p = conclude([pass("keybook"), pass("zsh"), signed("claude-code"), signed("Muxy")].into_iter());
        assert_eq!(p, Program { id: Some("team T claude-code".into()), name: "claude-code".into() });
        let own = conclude([pass("keybook"), pass("zsh"), pass("login"), signed("Muxy")].into_iter());
        assert_eq!(own.id.as_deref(), Some("team T Muxy"));
    }

    #[test]
    fn an_unsigned_program_counts_with_what_started_it() {
        let by_claude = conclude([pass("keybook"), file("tool"), pass("zsh"), signed("claude-code")].into_iter());
        let by_terminal = conclude([pass("keybook"), file("tool"), pass("zsh"), signed("Terminal")].into_iter());
        let claude = conclude([pass("keybook"), signed("claude-code")].into_iter());
        assert_eq!(by_claude.name, "tool");
        assert!(by_claude.id != by_terminal.id && by_claude.id != claude.id);
        let alone = conclude([pass("keybook"), pass("zsh"), file("tmux")].into_iter());
        assert_eq!(alone.id.as_deref(), Some("file tmux#1"));
    }

    #[test]
    fn a_program_that_cannot_be_told_has_no_id() {
        let cron = conclude([pass(""), pass("sh"), pass("cron")].into_iter());
        assert_eq!(cron, Program { id: None, name: "cron".into() });
        let lost = conclude([pass("keybook"), file("tool"), Step::Unknown("x".into())].into_iter());
        assert_eq!(lost, Program { id: None, name: "tool".into() });
        assert_eq!(conclude(std::iter::empty()).id, None);
    }

    #[test]
    fn shells_interpreters_and_launchers_are_passed() {
        for p in ["/opt/homebrew/bin/python3.13", "/opt/homebrew/Cellar/python@3.13/3.13.1/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python", "/usr/local/bin/node", "/opt/homebrew/bin/zsh-5.9", "/x/cargo", "/lib/systemd/systemd"] {
            assert!(passes(Path::new(p)), "{p}");
        }
        for p in ["/Applications/Muxy.app/Contents/MacOS/muxy-server", "/Users/u/.local/share/claude/versions/2.1.4", "/opt/homebrew/bin/tmux", "/x/python-malware", "/x/nodeenv"] {
            assert!(!passes(Path::new(p)), "{p}");
        }
    }

    #[test]
    fn names_for_the_prompt() {
        assert_eq!(display_name(Path::new("/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper"), None), "Visual Studio Code");
        assert_eq!(display_name(Path::new("/Users/u/.local/share/claude/versions/2.1.4"), Some("com.anthropic.claude-code")), "claude-code");
        assert_eq!(display_name(Path::new("/opt/homebrew/bin/tmux"), Some("tmux-5555")), "tmux");
    }

    #[test]
    fn this_test_program_is_told_apart_and_stays_the_same() {
        let pid = std::process::id() as i32;
        let exe = executable(pid).unwrap();
        assert_eq!(exe.canonicalize().unwrap(), std::env::current_exe().unwrap().canonicalize().unwrap());
        assert_eq!(os::parent(pid), Some(std::os::unix::process::parent_id() as i32));
        let me = os::identify(pid, &exe);
        assert!(matches!(&me, Step::File { id, .. } if id.contains('#')), "{me:?}");
        assert_eq!(os::identify(pid, &exe), me);
        // whatever started the tests, the walk ends and gives a name
        assert!(!program(pid, &|_| false).name.is_empty());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn a_process_of_root_can_be_passed() {
        assert_eq!(os::parent(1), Some(0));
        assert_eq!(os::path(1), Some(PathBuf::from("/sbin/launchd")));
    }
}
