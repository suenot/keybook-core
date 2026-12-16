//! MCP server (stdio, JSON-RPC 2.0) for agents. Names and metadata are listed freely;
//! every secret value needs a fingerprint confirmed on this Mac at that moment. New passwords
//! come from the generator without a fingerprint: they are not vault data.
use crate::auth::{self, AuthError};
use crate::generate::{self, Recipe};
use crate::seed;
use crate::model::{now_us, Entry, Kind};
use crate::totp;
use crate::vault::Vault;
use anyhow::Result;
use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::time::{Duration, Instant};

const PROTOCOL: &str = "2025-06-18";
const MAX_DENIALS: u32 = 3;
const LOCKOUT: Duration = Duration::from_secs(300);
const MIN_GAP: Duration = Duration::from_secs(2);

struct Guard {
    denials: u32,
    locked_until: Option<Instant>,
    last_prompt: Option<Instant>,
}

pub struct Server {
    vault: Vault,
    client: String,
    guard: Guard,
}

/// Text that came from the agent or the vault and goes into the fingerprint prompt or the log:
/// no control or invisible direction characters, and no double quotes, so it cannot close the
/// quotation marks around it and fake the shape of the prompt.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'))
        .map(|c| if c == '"' { '\'' } else { c })
        .take(max)
        .collect()
}

/// Name of the program that started this server, read from the system, not from the client's
/// own words. The client name in "initialize" is only a claim.
fn parent_program() -> String {
    let ppid = std::os::unix::process::parent_id();
    std::process::Command::new("ps")
        .args(["-o", "comm=", "-p", &ppid.to_string()])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().rsplit('/').next().unwrap_or("").to_string())
        .filter(|s| !s.is_empty())
        .map(|s| clean(&s, 40))
        .unwrap_or_else(|| "unknown program".into())
}

#[cfg(test)]
mod prompt_tests {
    use super::clean;
    #[test]
    fn quotes_and_hidden_characters_cannot_shape_the_prompt() {
        let s = clean("ok\" Reason: \"x\u{202E}\nyes", 100);
        assert!(!s.contains('"') && !s.contains('\n') && !s.contains('\u{202E}'));
    }
}

/// The recipe of a generate_password call. No algorithm means "random"; missing fields take the core defaults.
fn recipe_from(args: &Value) -> std::result::Result<Recipe, String> {
    let mut a = if args.is_object() { args.clone() } else { json!({}) };
    if let Some(o) = a.as_object_mut() {
        o.entry("algorithm").or_insert(json!("random"));
    }
    serde_json::from_value(a).map_err(|e| e.to_string())
}

#[cfg(test)]
mod generate_tests {
    use super::recipe_from;
    use crate::generate::{Encoding, PublicFormat, Recipe, DEFAULT_LENGTH};
    use crate::seed::Chain;
    use serde_json::json;
    #[test]
    fn empty_args_give_the_default_password() {
        assert!(matches!(recipe_from(&json!({})).unwrap(), Recipe::Random { length: DEFAULT_LENGTH, .. }));
        assert!(matches!(recipe_from(&json!(null)).unwrap(), Recipe::Random { .. }));
        assert_eq!(recipe_from(&json!({ "algorithm": "key", "encoding": "base64url" })).unwrap(), Recipe::Key { bytes: 32, encoding: Encoding::Base64url });
        assert!(recipe_from(&json!({ "algorithm": "dice" })).is_err());
        assert_eq!(recipe_from(&json!({ "algorithm": "rsa", "size": 8192, "public_format": "openssh" })).unwrap(), Recipe::Rsa { size: 8192, public_format: PublicFormat::Openssh });
        assert_eq!(recipe_from(&json!({ "algorithm": "seed", "chains": ["sol", "trx"] })).unwrap(), Recipe::Seed { words: 24, chains: vec![Chain::Sol, Chain::Trx] });
        assert!(recipe_from(&json!({ "algorithm": "seed", "chains": ["xyz"] })).is_err());
    }
}

/// Paging of find_entries: (offset, limit). No limit means every match; there is no cap.
fn window(args: &Value) -> (usize, usize) {
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
    let limit = args.get("limit").and_then(Value::as_u64).map_or(usize::MAX, |n| n.max(1) as usize);
    (offset, limit)
}

#[cfg(test)]
mod window_tests {
    use super::window;
    use serde_json::json;
    #[test]
    fn no_limit_means_all_and_no_cap() {
        assert_eq!(window(&json!({})), (0, usize::MAX));
        assert_eq!(window(&json!({ "limit": 5000 })), (0, 5000));
        assert_eq!(window(&json!({ "limit": 0, "offset": 200 })), (200, 1));
    }
}

fn text_result(text: String, is_error: bool) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": is_error })
}

fn tools() -> Value {
    json!([
        {
            "name": "find_entries",
            "description": "List vault entries (name, folder, kind, site, username, which secrets exist). Returns every match unless limit is set. Never returns secret values and needs no fingerprint.",
            "inputSchema": { "type": "object", "properties": {
                "query": { "type": "string", "description": "Match on name, site, username or folder" },
                "folder": { "type": "string" },
                "kind": { "type": "string", "enum": ["login", "note"] },
                "limit": { "type": "integer", "minimum": 1, "description": "Return at most this many entries; omit to get every match" },
                "offset": { "type": "integer", "minimum": 0, "default": 0, "description": "Skip this many matches first (paging)" }
            } }
        },
        {
            "name": "generate_password",
            "description": "Make a new random password, passphrase, PIN, key, RSA key pair or crypto wallet recovery phrase with the OS secure random generator. Touches no vault entry, needs no fingerprint and stores nothing. Returns JSON {value, bits}; bits is the entropy. For rsa, value is the private key (PKCS#8 PEM), public_key is the public key, and bits is the security strength (2048: 112, 4096: 152, 8192: 200); an 8192-bit key takes several seconds. For seed, value is a BIP39 recovery phrase (12 or 24 English words, 128 or 256 bits) and public_key lists the first address of that phrase on each chain in chains, one 'TICKER address' line each, at the paths wallet apps use by default (${paths}); no BIP39 passphrase. Every field is optional: with no arguments you get a ${len}-character password with upper and lower case letters, digits and symbols.".replace("${len}", &generate::DEFAULT_LENGTH.to_string()).replace("${paths}", &seed::CHAINS.iter().map(|c| format!("{} {}", c.ticker, c.path)).collect::<Vec<_>>().join(", ")),
            "inputSchema": { "type": "object", "properties": {
                "algorithm": { "type": "string", "enum": ["random", "passphrase", "pin", "key", "rsa", "seed"], "default": "random" },
                "length": { "type": "integer", "minimum": generate::RANDOM_LENGTH.start(), "maximum": generate::RANDOM_LENGTH.end(), "description": format!("random: characters ({}-{}, default {}); pin: digits ({}-{}, default {})", generate::RANDOM_LENGTH.start(), generate::RANDOM_LENGTH.end(), generate::DEFAULT_LENGTH, generate::PIN_LENGTH.start(), generate::PIN_LENGTH.end(), generate::DEFAULT_PIN) },
                "upper": { "type": "boolean", "default": true, "description": "random: A-Z" },
                "lower": { "type": "boolean", "default": true, "description": "random: a-z" },
                "digits": { "type": "boolean", "default": true, "description": "random: 0-9" },
                "symbols": { "type": "boolean", "default": true, "description": "random: symbols from symbol_set" },
                "symbol_set": { "type": "string", "default": generate::DEFAULT_SYMBOLS, "description": format!("random: symbols to draw from; ready sets: {}", generate::SYMBOL_PRESETS.iter().map(|p| format!("{} {}", p.id, p.symbols)).collect::<Vec<_>>().join(", ")) },
                "avoid_ambiguous": { "type": "boolean", "default": false, "description": format!("random: leave out {}", generate::AMBIGUOUS) },
                "words": { "type": "integer", "minimum": generate::PASSPHRASE_WORDS.start(), "maximum": generate::PASSPHRASE_WORDS.end(), "default": generate::DEFAULT_WORDS, "description": format!("passphrase: words from the EFF large wordlist ({}-{}, default {}); seed: {} (default {})", generate::PASSPHRASE_WORDS.start(), generate::PASSPHRASE_WORDS.end(), generate::DEFAULT_WORDS, seed::SEED_WORDS.map(|w| w.to_string()).join(" or "), seed::DEFAULT_SEED_WORDS) },
                "separator": { "type": "string", "maxLength": generate::SEPARATOR_MAX, "default": generate::DEFAULT_SEPARATOR, "description": "passphrase: between words" },
                "capitalize": { "type": "boolean", "default": true, "description": "passphrase: capital first letter of each word" },
                "digit": { "type": "boolean", "default": true, "description": "passphrase: add one digit to one word" },
                "bytes": { "type": "integer", "minimum": generate::KEY_BYTES.start(), "maximum": generate::KEY_BYTES.end(), "default": generate::DEFAULT_KEY_BYTES, "description": "key: random bytes" },
                "encoding": { "type": "string", "enum": ["hex", "base64url", "base32"], "default": "hex", "description": "key: text encoding" },
                "size": { "type": "integer", "enum": generate::RSA_SIZES, "default": generate::DEFAULT_RSA_SIZE, "description": "rsa: key size in bits" },
                "public_format": { "type": "string", "enum": ["pem", "openssh"], "default": "pem", "description": "rsa: public_key as PEM (BEGIN PUBLIC KEY) or one OpenSSH line (ssh-rsa ...)" },
                "chains": { "type": "array", "items": { "type": "string", "enum": seed::CHAINS.iter().map(|c| c.id).collect::<Vec<_>>() }, "default": seed::DEFAULT_CHAINS, "description": "seed: chains to list the first address on; [] gives the phrase alone. eth is also the address on BNB Chain, Polygon, Arbitrum, Base and other EVM networks" }
            } }
        },
        {
            "name": "get_secret",
            "description": "Get one secret value of an entry. The user must confirm with their fingerprint on the Mac each time; without it nothing is returned. Say why you need it in 'reason': the user sees it in the prompt.",
            "inputSchema": { "type": "object", "required": ["id", "field", "reason"], "properties": {
                "id": { "type": "string", "description": "Entry id from find_entries" },
                "field": { "type": "string", "enum": ["password", "totp_code", "totp_secret", "notes"] },
                "reason": { "type": "string", "maxLength": 140, "description": "Short, honest reason shown to the user" }
            } }
        }
    ])
}

impl Server {
    pub fn new(vault: Vault) -> Self {
        Server { vault, client: "an agent".into(), guard: Guard { denials: 0, locked_until: None, last_prompt: None } }
    }

    fn audit(&self, tool: &str, id: &str, field: &str, result: &str, reason: &str) {
        let line = json!({ "ts_us": now_us(), "client": self.client, "tool": tool, "id": id, "field": field, "result": result, "reason": reason });
        use std::os::unix::fs::OpenOptionsExt;
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(self.vault.dir().join("audit.log")) {
            let _ = writeln!(f, "{line}");
        }
    }

    /// Opens a locked key file once per session: the user types the KeyBook password into a
    /// system dialog. A cancel or three wrong passwords count as a refusal, so an agent cannot keep
    /// the dialog coming back. Some(result) is the answer to give the agent instead of the tool.
    fn open_vault(&mut self) -> Result<Option<Value>> {
        if !self.vault.needs_password()? {
            return Ok(None);
        }
        let now = Instant::now();
        if let Some(until) = self.guard.locked_until {
            if now < until {
                self.audit("unlock", "", "", "locked", "");
                return Ok(Some(text_result("Too many refused requests. The vault stays closed for a few minutes.".into(), true)));
            }
            self.guard.locked_until = None;
            self.guard.denials = 0;
        }
        if self.guard.last_prompt.is_some_and(|t| now.duration_since(t) < MIN_GAP) {
            return Ok(Some(text_result("Wait a moment before asking again.".into(), true)));
        }
        self.guard.last_prompt = Some(now);
        match crate::prompt::unlock(&self.vault, crate::prompt::Reason::Agent) {
            Ok(()) => {
                self.audit("unlock", "", "", "granted", "");
                Ok(None)
            }
            Err(e) => {
                self.audit("unlock", "", "", "denied", "");
                self.guard.denials += 1;
                if self.guard.denials >= MAX_DENIALS {
                    self.guard.locked_until = Some(Instant::now() + LOCKOUT);
                }
                Ok(Some(text_result(format!("The vault is locked with a password and was not opened: {}.", clean(&e.to_string(), 120)), true)))
            }
        }
    }

    fn find(&self, args: &Value) -> Result<Value> {
        let q = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
        let folder = args.get("folder").and_then(Value::as_str).map(str::to_lowercase);
        let kind = args.get("kind").and_then(Value::as_str);
        let (offset, limit) = window(args);
        let rows: Vec<Value> = self
            .vault
            .list()?
            .into_iter()
            .filter(|e| match kind { Some("login") => e.kind == Kind::Login, Some("note") => e.kind == Kind::Note, _ => true })
            .filter(|e| folder.as_ref().is_none_or(|f| e.folder.to_lowercase() == *f))
            .map(|mut e| {
                // The url leaves the server without its private parts, and queries match only what is shown.
                if let Some(u) = crate::privacy::public_url(&e.url) {
                    e.url = u;
                }
                e
            })
            .filter(|e| q.is_empty() || format!("{} {} {} {}", e.name, e.url, e.username, e.folder).to_lowercase().contains(&q))
            .skip(offset)
            .take(limit)
            .map(|e| json!({
                "id": e.id, "name": e.name, "folder": e.folder,
                "kind": if e.kind == Kind::Note { "note" } else { "login" },
                "url": e.url, "username": e.username,
                "has_password": !e.password.is_empty(), "has_totp": !e.totp.trim().is_empty(), "has_notes": !e.notes.is_empty(),
            }))
            .collect();
        self.audit("find_entries", "", "", "listed", "");
        Ok(text_result(serde_json::to_string(&rows)?, false))
    }

    /// A new password from the generator. The value goes only to the agent: it is not stored or logged.
    fn generate(&self, args: &Value) -> Result<Value> {
        let recipe = match recipe_from(args) {
            Ok(r) => r,
            Err(e) => return Ok(text_result(format!("Bad recipe: {}", clean(&e, 200)), true)),
        };
        let algorithm = serde_json::to_value(&recipe)?.get("algorithm").and_then(Value::as_str).unwrap_or("").to_string();
        match generate::generate(&recipe) {
            Ok(g) => {
                self.audit("generate_password", "", &algorithm, "generated", "");
                Ok(text_result(json!({ "value": g.value, "bits": g.bits }).to_string(), false))
            }
            Err(e) => Ok(text_result(clean(&e.to_string(), 200), true)),
        }
    }

    fn reveal(&mut self, args: &Value) -> Result<Value> {
        let id = args.get("id").and_then(Value::as_str).unwrap_or("").to_string();
        let field = args.get("field").and_then(Value::as_str).unwrap_or("").to_string();
        let reason = clean(args.get("reason").and_then(Value::as_str).unwrap_or(""), 140);
        if id.is_empty() || !["password", "totp_code", "totp_secret", "notes"].contains(&field.as_str()) {
            return Ok(text_result("Give an entry id and a field: password, totp_code, totp_secret or notes.".into(), true));
        }
        if reason.trim().is_empty() {
            return Ok(text_result("Give a short reason: the user sees it in the fingerprint prompt.".into(), true));
        }
        let now = Instant::now();
        if let Some(until) = self.guard.locked_until {
            if now < until {
                self.audit("get_secret", &id, &field, "locked", &reason);
                return Ok(text_result("Too many refused requests. Secret access is paused for a few minutes.".into(), true));
            }
            self.guard.locked_until = None;
            self.guard.denials = 0;
        }
        if self.guard.last_prompt.is_some_and(|t| now.duration_since(t) < MIN_GAP) {
            return Ok(text_result("Wait a moment before asking again.".into(), true));
        }
        let entry: Option<Entry> = self.vault.list()?.into_iter().find(|e| e.id == id);
        let Some(entry) = entry else {
            return Ok(text_result("No entry with that id. Use find_entries.".into(), true));
        };
        let value = match field.as_str() {
            "password" => entry.password.clone(),
            "notes" => entry.notes.clone(),
            "totp_secret" => entry.totp.clone(),
            _ => String::new(),
        };
        if field != "totp_code" && value.is_empty() {
            return Ok(text_result(format!("This entry has no {field}."), true));
        }
        if field == "totp_code" && entry.totp.trim().is_empty() {
            return Ok(text_result("This entry has no two-factor secret.".into(), true));
        }
        let label = match field.as_str() { "totp_code" => "one-time code", "totp_secret" => "one-time secret", f => f };
        // macOS puts "<program> is trying to" before this text, so it starts with a verb. The name and
        // the user come from the vault by the id, the program from the system; only the last part is
        // the agent's own words and it says so.
        let who = if entry.username.trim().is_empty() { String::new() } else { format!(" ({})", clean(&entry.username, 40)) };
        let prompt = format!(
            "reveal the {} of \"{}\"{} to {}. The agent says it is {} and gives this reason: \"{}\"",
            label, clean(&entry.name, 60), who, parent_program(), clean(&self.client, 40), reason
        );
        self.guard.last_prompt = Some(Instant::now());
        match auth::confirm_fingerprint(&prompt) {
            Ok(()) => {
                self.guard.denials = 0;
                self.audit("get_secret", &id, &field, "granted", &reason);
                if field == "totp_code" {
                    match totp::code_now(&entry.totp) {
                        Ok(c) => Ok(text_result(format!("{} (valid for {} more seconds)", c.code, c.remaining), false)),
                        Err(_) => Ok(text_result("The stored one-time secret cannot be read.".into(), true)),
                    }
                } else {
                    Ok(text_result(value, false))
                }
            }
            Err(e) => {
                let kind = match e { AuthError::Unavailable(_) => "unavailable", AuthError::Denied(_) => "denied" };
                if matches!(e, AuthError::Denied(_)) {
                    self.guard.denials += 1;
                    if self.guard.denials >= MAX_DENIALS {
                        self.guard.locked_until = Some(Instant::now() + LOCKOUT);
                    }
                }
                self.audit("get_secret", &id, &field, kind, &reason);
                Ok(text_result(format!("Access denied: {e}. No secret was released."), true))
            }
        }
    }

    fn handle(&mut self, req: &Value) -> Option<Value> {
        let method = req.get("method").and_then(Value::as_str)?;
        let id = req.get("id").cloned();
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        let result: Result<Value, (i64, String)> = match method {
            "initialize" => {
                if let Some(n) = params.pointer("/clientInfo/name").and_then(Value::as_str) {
                    self.client = clean(n, 40);
                }
                let proto = params.get("protocolVersion").and_then(Value::as_str).unwrap_or(PROTOCOL).to_string();
                Ok(json!({
                    "protocolVersion": proto,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "keybook", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "KeyBook vault. find_entries lists names; get_secret releases a value only after the user confirms with their fingerprint; generate_password makes a new random password, passphrase, PIN or key and stores nothing. When the vault key is in a file locked with a password, the first find_entries or get_secret shows the user a password dialog; wait for it."
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tools() })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let r = match name {
                    "find_entries" | "get_secret" => match self.open_vault() {
                        Ok(Some(refused)) => Ok(refused),
                        Err(e) => Err(e),
                        Ok(None) if name == "find_entries" => self.find(&args),
                        Ok(None) => self.reveal(&args),
                    },
                    "generate_password" => self.generate(&args),
                    _ => return id.map(|i| json!({ "jsonrpc": "2.0", "id": i, "error": { "code": -32602, "message": "unknown tool" } })),
                };
                match r {
                    Ok(v) => Ok(v),
                    Err(e) => Ok(text_result(format!("Vault error: {}", clean(&e.to_string(), 200)), true)),
                }
            }
            m if m.starts_with("notifications/") => return None,
            _ => Err((-32601, "method not found".into())),
        };
        let id = id?;
        Some(match result {
            Ok(v) => json!({ "jsonrpc": "2.0", "id": id, "result": v }),
            Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
        })
    }

    /// Runs until stdin closes. Logs go to stderr only; stdout carries protocol messages.
    pub fn serve(&mut self) -> Result<()> {
        let stdin = std::io::stdin();
        let mut out = std::io::stdout().lock();
        for line in stdin.lock().lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let Ok(req) = serde_json::from_str::<Value>(&line) else {
                writeln!(out, "{}", json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "parse error" } }))?;
                out.flush()?;
                continue;
            };
            if let Some(resp) = self.handle(&req) {
                writeln!(out, "{resp}")?;
                out.flush()?;
            }
        }
        Ok(())
    }
}
