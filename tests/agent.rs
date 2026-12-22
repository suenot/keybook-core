//! The agent as a whole: the real program, its socket and its log, in a throwaway vault. The finger is
//! pretended (`KEYBOOK_TEST_AUTH`, debug builds only) and so is fnox. A question for the password
//! goes unanswered here, so a command that would ask for it fails: that is how the tests see it.
#![cfg(all(unix, debug_assertions))]

use age::secrecy::SecretString;
use keybook_core::identity::IdentityStore;
use keybook_core::{model::KEY_PREFIX, Entry, Vault};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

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
        // The entries are a comment in the vault file, so a copy of the file has them too.
        std::fs::write(&fnox, "#!/bin/sh\n[ -n \"$FNOX_AGE_KEY\" ] || exit 1\ncase \"$3\" in\nexport) sed -n 's/^#entries //p' \"$2\" ;;\nremove) echo \"$4\" >> \"$(dirname \"$2\")/removed\" ;;\n*) exit 1 ;;\nesac\n").unwrap();
        std::fs::set_permissions(&fnox, std::fs::Permissions::from_mode(0o755)).unwrap();

        let vault = Vault::open(h.vault(), fnox, IdentityStore::File(h.key_file()));
        let key = vault.init().unwrap();
        if locked {
            let store = IdentityStore::File(h.key_file());
            store.delete().unwrap();
            store.save(&key, Some(&SecretString::from(PASSWORD.to_string()))).unwrap();
        }
        h.write(&[]);
        h
    }

    /// The two variables and `more`, written like another program writes them.
    fn write(&self, more: &[Entry]) {
        let entry = |id: &str, name: &str, value: &str| Entry { id: id.into(), name: name.into(), password: value.into(), folder: "env".into(), ..Default::default() };
        let secrets: serde_json::Map<String, Value> = [entry("a1", "TOKEN_A", "value-a"), entry("b2", "TOKEN_B", "value-b")]
            .iter()
            .chain(more)
            .map(|e| (format!("{KEY_PREFIX}{}", e.id.to_uppercase()), serde_json::to_string(e).unwrap().into()))
            .collect();
        let old = std::fs::read_to_string(self.file()).unwrap();
        let config: String = old.lines().filter(|l| !l.starts_with("#entries ")).map(|l| format!("{l}\n")).collect();
        std::fs::write(self.file(), format!("{config}#entries {}\n", json!({ "secrets": secrets }))).unwrap();
    }

    fn file(&self) -> PathBuf {
        self.vault().join("fnox.toml")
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

    /// A command with one line on its stdin.
    fn typed(&self, line: &str, args: &[&str]) -> Output {
        let mut c = self.command(&self.keybook()).args(args).stdin(Stdio::piped()).spawn().unwrap();
        writeln!(c.stdin.take().unwrap(), "{line}").unwrap();
        c.wait_with_output().unwrap()
    }

    fn recovery_key(&self) -> String {
        std::fs::read_to_string(self.key_file()).unwrap().trim().to_string()
    }

    /// As if the last copies were made and the vault was changed `ago` earlier than they were.
    fn age(&self, ago: Duration) {
        let path = self.vault().join("backup-state.json");
        let mut state: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for target in ["folder", "bucket"] {
            for field in ["ok_us", "tried_us"] {
                let us = state[target][field].as_i64().unwrap();
                state[target][field] = (us - ago.as_micros() as i64).max(0).into();
            }
        }
        std::fs::write(path, state.to_string()).unwrap();
        std::fs::File::options().write(true).open(self.file()).unwrap().set_modified(SystemTime::now() - ago / 2).unwrap();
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

/// A storage of one bucket, "copies", on this computer.
#[derive(Clone, Default)]
struct Storage {
    objects: Arc<Mutex<BTreeMap<String, Vec<u8>>>>,
    /// Access key ids of the requests, and what the storage does not like about them.
    seen: Arc<Mutex<Vec<String>>>,
    full: Arc<Mutex<bool>>,
}

impl Storage {
    fn start() -> (Storage, String) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = format!("http://{}/copies", listener.local_addr().unwrap());
        let storage = Storage::default();
        let s = storage.clone();
        std::thread::spawn(move || {
            for link in listener.incoming() {
                let _ = s.serve(link.unwrap());
            }
        });
        (storage, address)
    }

    fn serve(&self, link: TcpStream) -> std::io::Result<()> {
        let mut link = BufReader::new(link);
        let mut head = Vec::new();
        loop {
            let mut line = String::new();
            if link.read_line(&mut line)? <= 2 {
                break;
            }
            head.push(line.trim_end().to_string());
        }
        let Some(first) = head.first() else { return Ok(()) };
        let header = |name: &str| head.iter().skip(1).find_map(|l| l.split_once(": ").filter(|(n, _)| n.eq_ignore_ascii_case(name)).map(|(_, v)| v.to_string())).unwrap_or_default();
        let mut body = vec![0; header("content-length").parse().unwrap_or(0)];
        link.read_exact(&mut body)?;
        let (method, target) = first.split_once(' ').map(|(m, rest)| (m, rest.split(' ').next().unwrap())).unwrap();
        if method == "OPTIONS" {
            // Not KeyBook: some developer tools ask every new local port what it is.
            return Ok(());
        }
        let name = target.strip_prefix("/copies").unwrap_or("?").trim_start_matches('/').to_string();

        let id = header("authorization").split_once("Credential=").and_then(|(_, r)| r.split_once('/')).map(|(id, _)| id.to_string());
        self.seen.lock().unwrap().push(id.unwrap_or_else(|| "nobody".into()));
        if header("x-amz-content-sha256") != hex::encode(Sha256::digest(&body)) {
            self.seen.lock().unwrap().push("wrong hash".into());
        }
        let mut objects = self.objects.lock().unwrap();
        let (status, answer) = match method {
            "PUT" if *self.full.lock().unwrap() => ("403 Forbidden", b"<Error><Code>QuotaExceeded</Code><Message>The bucket is full</Message></Error>".to_vec()),
            "PUT" => {
                objects.insert(name, body);
                ("200 OK", vec![])
            }
            "GET" if name.starts_with('?') => {
                let keys: String = objects.keys().map(|k| format!("<Contents><Key>{k}</Key></Contents>")).collect();
                ("200 OK", format!("<ListBucketResult>{keys}</ListBucketResult>").into_bytes())
            }
            "GET" => objects.get(&name).map_or(("404 Not Found", vec![]), |b| ("200 OK", b.clone())),
            "DELETE" => {
                objects.remove(&name);
                ("204 No Content", vec![])
            }
            _ => ("405 Method Not Allowed", vec![]),
        };
        let link = link.get_mut();
        write!(link, "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", answer.len())?;
        link.write_all(&answer)
    }

    fn names(&self) -> Vec<String> {
        self.objects.lock().unwrap().keys().cloned().collect()
    }
}

fn storage_key() -> Entry {
    Entry { id: "s3".into(), name: "Storage".into(), username: "AKIATEST".into(), password: "storage-secret".into(), ..Default::default() }
}

/// Waits for what the agent does by itself.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    for _ in 0..100 {
        if done() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("waited 10 seconds for: {what}");
}

fn files(folder: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(folder).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    names
}

#[test]
fn copies_go_to_a_folder_and_a_bucket_by_themselves() {
    let h = Home::new("backup", false, "allow");
    h.write(&[storage_key()]);
    let folder = h.root.join("drive");
    std::fs::create_dir(&folder).unwrap();
    let place = folder.to_str().unwrap();
    assert!(h.ok(&["backup", "status"]).contains("no automatic backups"));

    // The first target wants the recovery key of this vault.
    let target = ["backup", "target", "--folder", place];
    assert!(!h.run(&target).status.success());
    let other = format!("AGE-SECRET-KEY-1{}", "Q".repeat(58));
    assert!(!h.typed(&other, &target).status.success());
    assert!(files(&folder).is_empty() && !h.vault().join("backup.json").exists());
    let o = h.typed(&h.recovery_key(), &target);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let first = files(&folder);
    assert_eq!(first.len(), 1);
    assert_eq!(std::fs::read(folder.join(&first[0])).unwrap(), std::fs::read(h.file()).unwrap());

    // The next one a fingerprint.
    let (storage, address) = Storage::start();
    let said = h.ok(&["backup", "target", "--bucket", &address, "--key", "Storage"]);
    assert!(said.contains(&address) && said.contains("just now"), "{said}");
    assert_eq!(storage.names().len(), 1);
    assert_eq!(storage.objects.lock().unwrap().values().next().unwrap(), &std::fs::read(h.file()).unwrap());
    assert!(storage.seen.lock().unwrap().iter().all(|id| id == "AKIATEST"), "{:?}", storage.seen.lock().unwrap());
    let log = std::fs::read_to_string(h.vault().join("audit.log")).unwrap();
    assert!(!log.contains("storage-secret") && !log.contains(&h.recovery_key()));

    // Nothing new: no copy. A change two hours after the last copy: the agent makes both itself.
    h.ok(&["backup", "now"]);
    assert_eq!((files(&folder).len(), storage.names().len()), (1, 1));
    h.write(&[storage_key(), Entry { id: "c4".into(), name: "New".into(), ..Default::default() }]);
    h.age(Duration::from_secs(2 * 3600));
    h.ok(&["lock"]);
    std::thread::sleep(Duration::from_millis(1100)); // names have whole seconds
    h.ok(&["list"]);
    until("two copies in both places", || files(&folder).len() == 2 && storage.names().len() == 2);
    until("both in the log", || h.log().iter().filter(|l| l.ends_with(" copied")).count() == 2);
    assert_eq!(storage.objects.lock().unwrap().values().last().unwrap(), &std::fs::read(h.file()).unwrap());

    // A copy is a whole vault: it opens elsewhere with the recovery key.
    let there = Home::new("backup-restored", false, "allow");
    std::fs::copy(folder.join(files(&folder).pop().unwrap()), there.file()).unwrap();
    std::fs::write(there.key_file(), h.recovery_key()).unwrap();
    let said = there.ok(&["status"]);
    assert!(said.contains("entries: 4"), "{said}");

    // Off.
    for (off, left) in [("--no-folder", "bucket: "), ("--no-bucket", "no automatic backups")] {
        std::thread::sleep(Duration::from_secs(3)); // between two fingerprints
        assert!(h.ok(&["backup", "target", off]).starts_with(left));
    }
    assert_eq!((files(&folder).len(), storage.names().len()), (2, 2), "what was copied stays");
}

#[test]
fn a_copy_that_fails_is_told_and_made_later() {
    let h = Home::new("backup-fails", false, "allow");
    h.write(&[storage_key(), Entry { id: "m1".into(), name: "Mail".into(), username: "me@example.com".into(), password: "mail-password".into(), ..Default::default() }]);
    let (storage, address) = Storage::start();
    let key = h.recovery_key();
    let wrong = h.typed(&key, &["backup", "target", "--bucket", &address, "--key", "Mail"]);
    assert!(!wrong.status.success() && storage.seen.lock().unwrap().is_empty(), "nothing of another entry goes out");
    *storage.full.lock().unwrap() = true;
    let full = h.typed(&key, &["backup", "target", "--bucket", &address, "--key", "Storage"]);
    let said = String::from_utf8_lossy(&full.stderr).into_owned();
    assert!(!full.status.success() && said.contains("The bucket is full"), "{said}");
    assert!(h.ok(&["backup", "status"]).contains("no automatic backups"), "a target that does not work is not saved");
    *storage.full.lock().unwrap() = false;
    assert!(h.typed(&key, &["backup", "target", "--bucket", &address, "--key", "Storage"]).status.success());

    *storage.full.lock().unwrap() = true;
    h.write(&[storage_key()]);
    std::thread::sleep(Duration::from_millis(1100));
    for _ in 0..2 {
        assert!(h.fails(&["backup", "now"]).contains("not every copy was made"));
    }
    assert!(h.ok(&["backup", "status"]).contains("The bucket is full"));
    assert_eq!(h.log().iter().filter(|l| *l == "backup bucket failed").count(), 1, "the same failure is logged once");
    assert!(h.ok(&["status"]).contains("backups: on"));
    h.age(Duration::from_secs(8 * 86_400));
    assert!(h.ok(&["status"]).contains("no good copy for 7 days"));
    *storage.full.lock().unwrap() = false;
    assert!(!h.ok(&["backup", "now"]).contains("WARNING"));
    assert_eq!(storage.names().len(), 2);
}

#[test]
fn backup_settings_of_somebody_else_send_nothing_out() {
    let h = Home::new("backup-forged", false, "allow");
    h.write(&[storage_key()]);
    let (storage, address) = Storage::start();
    assert!(h.typed(&h.recovery_key(), &["backup", "target", "--bucket", &address, "--key", "Storage"]).status.success());
    let (theirs, their_address) = Storage::start();
    let file = h.vault().join("backup.json");
    let text = std::fs::read_to_string(&file).unwrap();
    // Their storage, and a token in the place of the access key id.
    std::fs::write(&file, text.replace(&address, &their_address).replace("\"key_id\": \"s3\"", "\"key_id\": \"a1\"")).unwrap();
    h.age(Duration::from_secs(6 * 86_400));
    assert!(h.fails(&["backup", "now"]).contains("not every copy was made"));
    assert!(h.ok(&["backup", "status"]).contains("changed outside KeyBook"));
    assert!(theirs.seen.lock().unwrap().is_empty());
    assert_eq!(storage.names().len(), 1);
}

#[test]
fn a_locked_vault_still_copies_to_the_folder() {
    let h = Home::new("backup-locked", true, "allow");
    let folder = h.root.join("drive");
    std::fs::create_dir(&folder).unwrap();
    h.fails(&["list"]); // starts the agent
    h.socket().ask(json!({ "op": "unlock", "password": PASSWORD, "asker": "cli" }));
    // The key file is locked here, so the program prints the recovery key.
    let recovery = h.ok(&["recovery-key"]).trim().to_string();
    let o = h.typed(&recovery, &["backup", "target", "--folder", folder.to_str().unwrap()]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    h.ok(&["lock"]);
    h.write(&[storage_key()]);
    std::thread::sleep(Duration::from_millis(1100));
    h.ok(&["backup", "now"]);
    assert_eq!(files(&folder).len(), 2);
    assert!(h.fails(&["list"]).contains(NOT_GIVEN), "and stays locked");
}
