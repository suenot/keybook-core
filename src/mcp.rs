//! MCP server (stdio, JSON-RPC 2.0) for agents. It holds no key: names and secrets come from the
//! KeyBook agent process (`crate::agent`), which asks the user for the password and the fingerprint
//! as often as the protection mode says. New passwords come from the generator without a
//! fingerprint: they are not vault data.
use crate::agent::{Asker, Client, Failure, FailureKind, Listed};
use crate::audit::{self, clean, Event};
use crate::generate::{self, Recipe};
use crate::model::Kind;
use crate::seed;
use crate::vault::Vault;
use anyhow::{Context, Result};
use serde_json::{json, Value};
use std::io::{BufRead, Write};

const PROTOCOL: &str = "2025-06-18";

pub struct Server {
    vault: Vault,
    /// What the agent calls itself in "initialize". Only a claim: the program name in the prompt
    /// comes from the system.
    client: String,
    /// One connection for the whole session: in the Manual mode the password counts for it.
    agent: Option<Client>,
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

/// The entries a find_entries call asks for. Queries match only what is shown.
fn matching(all: Vec<Listed>, args: &Value) -> Vec<Value> {
    let q = args.get("query").and_then(Value::as_str).unwrap_or("").to_lowercase();
    let folder = args.get("folder").and_then(Value::as_str).map(str::to_lowercase);
    let kind = args.get("kind").and_then(Value::as_str);
    let (offset, limit) = window(args);
    all.into_iter()
        .filter(|e| match kind { Some("login") => e.kind == Kind::Login, Some("note") => e.kind == Kind::Note, _ => true })
        .filter(|e| folder.as_ref().is_none_or(|f| e.folder.to_lowercase() == *f))
        .filter(|e| q.is_empty() || format!("{} {} {} {}", e.name, e.url, e.username, e.folder).to_lowercase().contains(&q))
        .skip(offset)
        .take(limit)
        .map(|e| json!({
            "id": e.id, "name": e.name, "folder": e.folder,
            "kind": if e.kind == Kind::Note { "note" } else { "login" },
            "url": e.url, "username": e.username,
            "has_password": e.has_password, "has_totp": e.has_totp, "has_notes": e.has_notes,
        }))
        .collect()
}

/// What an agent is told when it did not get what it asked for.
fn refusal(e: &anyhow::Error) -> String {
    match e.downcast_ref::<Failure>() {
        // The text says what to fix in the call.
        Some(f) if f.kind == FailureKind::BadRequest => f.text.clone(),
        Some(_) => format!("{}.", clean(&format!("{e:#}"), 240)),
        None => format!("Vault error: {}", clean(&format!("{e:#}"), 240)),
    }
}

#[cfg(test)]
mod answer_tests {
    use super::*;

    fn listed(name: &str, folder: &str, kind: Kind) -> Listed {
        Listed { id: name.into(), name: name.into(), folder: folder.into(), kind, url: "https://a.test".into(), username: "u".into(), has_password: true, has_totp: false, has_notes: false }
    }

    #[test]
    fn find_filters_by_kind_folder_and_text() {
        let all = || vec![listed("GitHub", "Work", Kind::Login), listed("Plan", "work", Kind::Note), listed("Mail", "Home", Kind::Login)];
        let names = |args: Value| matching(all(), &args).iter().map(|e| e["name"].as_str().unwrap().to_string()).collect::<Vec<_>>();
        assert_eq!(names(json!({})), ["GitHub", "Plan", "Mail"]);
        assert_eq!(names(json!({ "folder": "WORK" })), ["GitHub", "Plan"]);
        assert_eq!(names(json!({ "kind": "note" })), ["Plan"]);
        assert_eq!(names(json!({ "query": "github" })), ["GitHub"]);
        assert_eq!(names(json!({ "offset": 1, "limit": 1 })), ["Plan"]);
        assert_eq!(matching(all(), &json!({ "kind": "note" }))[0]["kind"], "note");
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
            "description": "Get one secret value of an entry. The user confirms with their fingerprint; depending on their protection mode, a secret they confirmed for this program earlier may come without a new question. Without a confirmation nothing is returned. Say why you need it in 'reason': the user sees it in the prompt and in the access log.",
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
        Server { vault, client: "an agent".into(), agent: None }
    }

    /// Does `work` with the vault open. A closed vault makes the agent process show the password
    /// dialog; how often that happens is up to the protection mode.
    fn with_vault<T>(&mut self, mut work: impl FnMut(&mut Client, &str) -> Result<T>) -> Result<T> {
        let mut agent = match self.agent.take() {
            Some(a) => a,
            None => Client::connect(&self.vault)?,
        };
        let client = self.client.as_str();
        let r = agent.with(|a| {
            a.unlock(Asker::Agent).context("The vault was not opened")?;
            work(a, client)
        });
        // After a refusal the connection is fine. After anything else the next call starts afresh.
        if r.as_ref().err().is_none_or(|e| Failure::kind_of(e).is_some()) {
            self.agent = Some(agent);
        }
        r
    }

    fn find(&mut self, args: &Value) -> Result<Value> {
        let all = self.with_vault(|a, client| a.entries(Some(client)))?;
        Ok(text_result(serde_json::to_string(&matching(all, args))?, false))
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
                audit::write(self.vault.dir(), Event { client: &self.client, tool: "generate_password", field: &algorithm, result: "generated", ..Default::default() });
                Ok(text_result(serde_json::to_string(&g)?, false))
            }
            Err(e) => Ok(text_result(clean(&e.to_string(), 200), true)),
        }
    }

    fn reveal(&mut self, args: &Value) -> Result<Value> {
        let arg = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").to_string();
        let (id, field, reason) = (arg("id"), arg("field"), arg("reason"));
        let r = self.with_vault(|a, client| a.secret(&id, &field, &reason, client).context("No secret was released"))?;
        Ok(text_result(
            match r.valid_s {
                Some(s) => format!("{} (valid for {s} more seconds)", r.value),
                None => r.value,
            },
            false,
        ))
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
                    "instructions": "KeyBook vault. find_entries lists names; get_secret releases a value the user confirms with their fingerprint (their protection mode says how often they are asked); generate_password makes a new random password, passphrase, PIN or key and stores nothing. A call may wait for the user: a password dialog when the vault is locked, a fingerprint for a secret."
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": tools() })),
            "tools/call" => {
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let r = match name {
                    "find_entries" => self.find(&args),
                    "get_secret" => self.reveal(&args),
                    "generate_password" => self.generate(&args),
                    _ => return id.map(|i| json!({ "jsonrpc": "2.0", "id": i, "error": { "code": -32602, "message": "unknown tool" } })),
                };
                Ok(r.unwrap_or_else(|e| text_result(refusal(&e), true)))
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
