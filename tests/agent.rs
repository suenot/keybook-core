//! The agent as a whole: the real program, its socket and its log, in a throwaway vault. The finger is
//! pretended (`KEYBOOK_TEST_AUTH`, debug builds only) and so is fnox. A question for the password
//! goes unanswered here, so a command that would ask for it fails: that is how the tests see it.
#![cfg(all(unix, debug_assertions))]

use age::secrecy::SecretString;
use keybook_core::identity::IdentityStore;
use keybook_core::{model::KEY_PREFIX, Entry, Vault};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const PASSWORD: &str = "correct horse battery";
const NOT_GIVEN: &str = "the KeyBook password was not given";

struct Home {
    root: PathBuf,
    finger: &'static str,
}

impl Home {
    /// A vault with two variables. With `locked` its key file has a password.
    fn new(name: &str, locked: bool, finger: &'static str) -> Home {
        let root = std::env::temp_dir().join(format!("kb-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let h = Home { root, finger };
        std::fs::create_dir_all(h.root.join("bin")).unwrap();
        // A copy, so that a test can replace it like an update does.
        std::fs::copy(env!("CARGO_BIN_EXE_keybook"), h.keybook()).unwrap();
        let fnox = h.root.join("bin/fnox");
        std::fs::write(&fnox, "#!/bin/sh\n[ -n \"$FNOX_AGE_KEY\" ] || exit 1\ncase \"$3\" in\nexport) cat \"$(dirname \"$2\")/entries.json\" ;;\nremove) echo \"$4\" >> \"$(dirname \"$2\")/removed\" ;;\n*) exit 1 ;;\nesac\n").unwrap();
        std::fs::set_permissions(&fnox, std::fs::Permissions::from_mode(0o755)).unwrap();

        let vault = Vault::open(h.vault(), fnox, IdentityStore::File(h.key_file()));
        let key = vault.init().unwrap();
        if locked {
            let store = IdentityStore::File(h.key_file());
            store.delete().unwrap();
            store.save(&key, Some(&SecretString::from(PASSWORD.to_string()))).unwrap();
        }
        let entry = |id: &str, name: &str, value: &str| Entry { id: id.into(), name: name.into(), password: value.into(), folder: "env".into(), ..Default::default() };
        let secrets: serde_json::Map<String, Value> = [entry("a1", "TOKEN_A", "value-a"), entry("b2", "TOKEN_B", "value-b")]
            .iter()
            .map(|e| (format!("{KEY_PREFIX}{}", e.id.to_uppercase()), serde_json::to_string(e).unwrap().into()))
            .collect();
        std::fs::write(h.vault().join("entries.json"), json!({ "secrets": secrets }).to_string()).unwrap();
        h
    }

    fn vault(&self) -> PathBuf {
        self.root.join("vault")
    }
    fn key_file(&self) -> PathBuf {
        self.root.join("key.txt")
    }
    fn keybook(&self) -> PathBuf {
        self.root.join("bin/keybook")
    }

    /// A `keybook` command without a terminal, in the environment of this vault.
    fn command(&self, program: &Path) -> Command {
        let mut c = Command::new(program);
        c.env("KEYBOOK_HOME", self.vault())
            .env("KEYBOOK_IDENTITY_FILE", self.key_file())
            .env("KEYBOOK_TEST_AUTH", self.finger)
            .env_remove("KEYBOOK_FNOX")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        // SAFETY: setsid is safe to call between fork and exec.
        unsafe {
            c.pre_exec(|| {
                libc::setsid();
                Ok(())
            })
        };
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(&self.keybook()).args(args).output().unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(o.status.success(), "keybook {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    fn fails(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(!o.status.success(), "keybook {args:?} should fail: {}", String::from_utf8_lossy(&o.stdout));
        String::from_utf8(o.stderr).unwrap()
    }

    /// The value of a variable as a command run by `keybook exec` sees it.
    fn variable(&self, name: &str) -> String {
        self.ok(&["exec", name, "--", "/usr/bin/printenv", name]).trim().to_string()
    }

    fn socket(&self) -> Wire {
        Wire(BufReader::new(UnixStream::connect(self.vault().join("agent.sock")).expect("an agent runs")))
    }

    /// The log as "tool field result".
    fn log(&self) -> Vec<String> {
        let text = std::fs::read_to_string(self.vault().join("audit.log")).unwrap_or_default();
        let lines = text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap());
        lines.map(|l| [&l["tool"], &l["field"], &l["result"]].map(|v| v.as_str().unwrap_or("")).join(" ")).collect()
    }
}

impl Drop for Home {
    fn drop(&mut self) {
        if let Ok(s) = UnixStream::connect(self.vault().join("agent.sock")) {
            Wire(BufReader::new(s)).ask(json!({ "op": "quit" }));
        }
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The protocol by hand, as a program that is not KeyBook could speak it.
struct Wire(BufReader<UnixStream>);

impl Wire {
    /// None when the agent hung up.
    fn ask(&mut self, r: Value) -> Option<Value> {
        self.0.get_mut().write_all(format!("{r}\n").as_bytes()).ok()?;
        let mut line = String::new();
        (self.0.read_line(&mut line).ok()? > 0).then(|| serde_json::from_str(&line).unwrap())
    }
}

#[test]
fn programs_that_start_together_share_one_agent() {
    let h = Home::new("together", false, "allow");
    let all: Vec<_> = (0..6).map(|_| h.command(&h.keybook()).arg("list").spawn().unwrap()).collect();
    for c in all {
        let o = c.wait_with_output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        assert!(String::from_utf8_lossy(&o.stdout).contains("TOKEN_A"));
    }
    let mut w = h.socket();
    assert!(w.ask(json!({ "op": "status" })).is_some());
    h.ok(&["list"]);
    assert!(w.ask(json!({ "op": "status" })).is_some(), "the next command uses the same agent");
    let mode = std::fs::metadata(h.vault().join("agent.sock")).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
}

#[test]
fn a_new_vault_is_balanced_and_auto_remembers_one_secret_for_one_program() {
    let h = Home::new("auto", false, "allow");
    assert!(h.ok(&["protection"]).starts_with("balanced"));
    assert_eq!(h.variable("TOKEN_A"), "value-a");
    assert_eq!(h.variable("TOKEN_A"), "value-a");
    assert_eq!(h.log(), ["exec TOKEN_A granted", "exec TOKEN_A granted"], "balanced asks every time");

    assert!(h.ok(&["protection", "auto"]).starts_with("auto"));
    for _ in 0..2 {
        h.variable("TOKEN_A");
    }
    h.variable("TOKEN_B");
    assert_eq!(h.log()[3..], ["exec TOKEN_A granted", "exec TOKEN_A remembered", "exec TOKEN_B granted"]);

    // Another program: this test under another name and place.
    let other = h.root.join("another-program");
    std::fs::copy(std::env::current_exe().unwrap(), &other).unwrap();
    let o = h.command(&other).args(["--exact", "relay", "--nocapture"]).env("KB_RELAY", h.keybook()).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("value-a"), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(h.log().last().unwrap(), "exec TOKEN_A granted");

    h.ok(&["lock"]);
    h.variable("TOKEN_A");
    assert_eq!(h.log().last().unwrap(), "exec TOKEN_A granted", "a lock forgets the confirmations");
}

/// Not a test of its own: "another program" that runs `keybook exec`.
#[test]
fn relay() {
    if let Some(keybook) = std::env::var_os("KB_RELAY") {
        assert!(Command::new(keybook).args(["exec", "TOKEN_A", "--", "/usr/bin/printenv", "TOKEN_A"]).status().unwrap().success());
    }
}

#[test]
fn mcp_and_the_command_line_share_the_confirmations_of_a_program() {
    let h = Home::new("mcp", false, "allow");
    h.ok(&["protection", "auto"]);
    let mut server = h.command(&h.keybook()).arg("mcp").stdin(Stdio::piped()).spawn().unwrap();
    let mut to = server.stdin.take().unwrap();
    let mut from = BufReader::new(server.stdout.take().unwrap());
    let mut call = |method: &str, params: Value| {
        writeln!(to, "{}", json!({ "jsonrpc": "2.0", "id": 1, "method": method, "params": params })).unwrap();
        let mut line = String::new();
        from.read_line(&mut line).unwrap();
        serde_json::from_str::<Value>(&line).unwrap()["result"].clone()
    };
    call("initialize", json!({ "clientInfo": { "name": "tester" } }));
    let found = call("tools/call", json!({ "name": "find_entries", "arguments": { "query": "token_a" } }));
    let rows: Value = serde_json::from_str(found["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(rows[0]["id"], "a1");
    assert!(!found.to_string().contains("value-a"));
    let mut secret = |id: &str, field: &str| call("tools/call", json!({ "name": "get_secret", "arguments": { "id": id, "field": field, "reason": "to test" } }));
    assert_eq!(secret("a1", "password")["content"][0]["text"], "value-a");
    assert_eq!(secret("a1", "password")["content"][0]["text"], "value-a");
    assert_eq!(secret("zz", "password")["isError"], true);
    assert_eq!(h.log()[2..], ["get_secret password granted", "get_secret password remembered"], "after the mode change and the list");
    assert_eq!(h.variable("TOKEN_A"), "value-a");
    assert_eq!(h.log().last().unwrap(), "exec TOKEN_A remembered");

    // The agent goes away in the middle of the session: the server finds the next one.
    h.socket().ask(json!({ "op": "quit" }));
    assert_eq!(secret("a1", "password")["content"][0]["text"], "value-a");
    assert_eq!(h.log().last().unwrap(), "get_secret password granted");
    let _ = server.kill();
    let _ = server.wait();
}

#[test]
fn a_password_opens_the_vault_for_the_next_programs_too() {
    let h = Home::new("password", true, "allow");
    assert!(h.fails(&["list"]).contains(NOT_GIVEN));
    let mut w = h.socket();
    let wrong = w.ask(json!({ "op": "unlock", "password": "wrong horse battery", "asker": "cli" })).unwrap();
    assert_eq!(wrong["error"]["kind"], "wrong_password");
    assert!(h.fails(&["list"]).contains(NOT_GIVEN));
    let right = w.ask(json!({ "op": "unlock", "password": PASSWORD, "asker": "cli" })).unwrap();
    assert!(right.get("ok").is_some(), "{right}");
    drop(w);
    assert!(h.ok(&["list"]).contains("TOKEN_B"));
    assert_eq!(h.variable("TOKEN_A"), "value-a");
    assert!(h.ok(&["status"]).contains("entries: 2"));

    assert!(h.ok(&["lock"]).contains("locked"));
    assert!(h.fails(&["list"]).contains(NOT_GIVEN));
    assert!(h.ok(&["status"]).contains("entries: locked"));

    // Manual: the password counts only for the connection that gave it.
    let mut w = h.socket();
    w.ask(json!({ "op": "unlock", "password": PASSWORD, "asker": "cli" }));
    h.ok(&["protection", "manual"]);
    assert!(h.fails(&["list"]).contains(NOT_GIVEN));
}

#[test]
fn an_update_replaces_the_agent() {
    let h = Home::new("update", false, "allow");
    h.ok(&["protection", "auto"]);
    h.variable("TOKEN_A");
    let mut old = h.socket();
    assert!(old.ask(json!({ "op": "status" })).is_some());
    // An installer puts a new file in the place of the old one.
    let new = h.root.join("bin/new");
    std::fs::copy(env!("CARGO_BIN_EXE_keybook"), &new).unwrap();
    // On macOS the copy keeps the time of the original; a new build has its own.
    std::fs::File::options().write(true).open(&new).unwrap().set_modified(std::time::SystemTime::now()).unwrap();
    std::fs::rename(&new, h.keybook()).unwrap();
    assert_eq!(h.variable("TOKEN_A"), "value-a");
    assert!(old.ask(json!({ "op": "status" })).is_none(), "the old agent is gone");
    assert_eq!(h.log().last().unwrap(), "exec TOKEN_A granted", "and with it what it remembered");
}

#[test]
fn the_key_goes_only_to_keybook() {
    let h = Home::new("key", false, "allow");
    h.ok(&["list"]);
    for purpose in ["app", "export", "recovery_key"] {
        let a = h.socket().ask(json!({ "op": "key", "purpose": purpose })).unwrap();
        assert!(a.get("ok").is_none() && !a.to_string().contains("AGE-SECRET-KEY"), "{a}");
    }
    let key = h.ok(&["recovery-key"]);
    assert_eq!(key.trim(), std::fs::read_to_string(h.key_file()).unwrap().trim());
    h.ok(&["rm", "a1"]);
    assert_eq!(std::fs::read_to_string(h.vault().join("removed")).unwrap().trim(), "KB_A1");
}

#[test]
fn nothing_comes_out_without_the_finger() {
    let h = Home::new("deny", false, "deny");
    for args in [&["exec", "TOKEN_A", "--", "/usr/bin/printenv", "TOKEN_A"][..], &["env", "TOKEN_A"], &["recovery-key"], &["rm", "a1"], &["protection", "auto"]] {
        let o = h.run(args);
        assert!(!o.status.success() && o.stdout.is_empty(), "{args:?}");
    }
    assert!(!h.vault().join("removed").exists());
    assert!(h.ok(&["protection"]).starts_with("balanced"));
    assert!(h.ok(&["protection", "manual"]).starts_with("manual"), "stricter needs no finger");
}

#[test]
fn a_mode_written_by_somebody_else_does_not_count() {
    let h = Home::new("forged", false, "allow");
    h.ok(&["protection", "auto"]);
    h.ok(&["lock"]);
    let file = h.vault().join("protection.json");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.contains("24h"), "{text}");
    std::fs::write(&file, text.replace("24h", "restart")).unwrap();
    assert!(h.ok(&["protection"]).starts_with("manual"));
    std::fs::remove_file(&file).unwrap();
    h.ok(&["lock"]);
    assert!(h.ok(&["protection"]).starts_with("manual"));
}
