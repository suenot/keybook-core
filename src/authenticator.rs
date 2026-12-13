//! Import of an Authenticator (Chrome extension) text export: one otpauth:// link per line.
use crate::model::{now_us, Entry, Kind};
use crate::totp;
use anyhow::{Context, Result};
use sha2::{Digest, Sha256};
use std::path::Path;

pub const FOLDER: &str = "2FA";

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ParseStats {
    pub lines: usize,
    pub parsed: usize,
    pub invalid: usize,
    pub duplicates: usize,
}

/// A parsed account. The link itself is kept, so digits, period and algorithm survive.
pub struct Account {
    pub issuer: String,
    pub account: String,
    pub link: String,
}

pub fn parse(path: &Path) -> Result<(Vec<Account>, ParseStats)> {
    let text = std::fs::read_to_string(path).context("cannot read file")?;
    let mut stats = ParseStats::default();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        stats.lines += 1;
        if !line.to_ascii_lowercase().starts_with("otpauth://") {
            stats.invalid += 1;
            continue;
        }
        match totp::parse(line) {
            Ok(o) => {
                let key = format!("{}|{}|{}", o.issuer, o.account, line);
                if !seen.insert(key) {
                    stats.duplicates += 1;
                    continue;
                }
                out.push(Account { issuer: o.issuer, account: o.account, link: line.to_string() });
            }
            Err(_) => stats.invalid += 1,
        }
    }
    stats.parsed = out.len();
    Ok((out, stats))
}

fn norm(s: &str) -> String {
    s.chars().filter(|c| c.is_alphanumeric()).collect::<String>().to_lowercase()
}

fn host(url: &str) -> String {
    let u = url.split("://").nth(1).unwrap_or(url);
    u.split('/').next().unwrap_or("").to_lowercase()
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MergeStats {
    pub added: usize,
    pub merged: usize,
    pub already_present: usize,
}

/// Attach each account to an existing login of the same user and service when that login has no
/// 2FA yet; otherwise add a new entry in the 2FA folder. Returns the entries to write.
pub fn plan(existing: &[Entry], accounts: &[Account]) -> (Vec<Entry>, MergeStats) {
    let mut stats = MergeStats::default();
    let mut to_write: Vec<Entry> = Vec::new();
    let mut claimed = std::collections::HashSet::new();
    let now = now_us();
    for a in accounts {
        if existing.iter().any(|e| e.totp.trim() == a.link) {
            stats.already_present += 1;
            continue;
        }
        let issuer = norm(&a.issuer);
        let acct = a.account.to_lowercase();
        let hit = if issuer.is_empty() || acct.is_empty() {
            None
        } else {
            existing.iter().find(|e| {
                e.kind == Kind::Login
                    && e.totp.trim().is_empty()
                    && !claimed.contains(&e.id)
                    && e.username.to_lowercase() == acct
                    && (norm(&e.name).contains(&issuer) || norm(&host(&e.url)).contains(&issuer))
            })
        };
        match hit {
            Some(e) => {
                claimed.insert(e.id.clone());
                let mut m = e.clone();
                m.totp = a.link.clone();
                m.updated_us = now;
                to_write.push(m);
                stats.merged += 1;
            }
            None => {
                let mut h = Sha256::new();
                for p in [&a.issuer, &a.account, &a.link] {
                    h.update(p.as_bytes());
                    h.update([0u8]);
                }
                let id = format!("a{}", hex::encode(&h.finalize()[..7]));
                let name = if a.issuer.is_empty() { a.account.clone() } else { a.issuer.clone() };
                to_write.push(Entry {
                    id,
                    kind: Kind::Login,
                    name,
                    username: a.account.clone(),
                    totp: a.link.clone(),
                    folder: FOLDER.to_string(),
                    created_us: now,
                    updated_us: now,
                    ..Default::default()
                });
                stats.added += 1;
            }
        }
    }
    (to_write, stats)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn acc(i: &str, a: &str) -> Account {
        Account { issuer: i.into(), account: a.into(), link: format!("otpauth://totp/{i}:{a}?secret=GEZDGNBVGY3TQOJQ&issuer={i}") }
    }

    fn login(id: &str, name: &str, user: &str, url: &str) -> Entry {
        Entry { id: id.into(), name: name.into(), username: user.into(), url: url.into(), ..Default::default() }
    }

    #[test]
    fn merges_into_matching_login_and_adds_rest() {
        let existing = vec![login("1", "Binance · main", "me@ex.test", "https://www.binance.com"), login("2", "Other", "x", "")];
        let (w, s) = plan(&existing, &[acc("Binance", "me@ex.test"), acc("Kraken", "me@ex.test")]);
        assert_eq!(s, MergeStats { added: 1, merged: 1, already_present: 0 });
        assert_eq!(w[0].id, "1");
        assert!(!w[0].totp.is_empty());
        assert_eq!(w[1].folder, FOLDER);
    }

    #[test]
    fn rerun_is_idempotent() {
        let a = acc("Kraken", "me@ex.test");
        let (w, _) = plan(&[], &[acc("Kraken", "me@ex.test")]);
        let (w2, s2) = plan(&w, &[a]);
        assert!(w2.is_empty());
        assert_eq!(s2.already_present, 1);
    }

    #[test]
    fn two_accounts_one_login_merge_once() {
        let existing = vec![login("1", "GitHub", "me", "https://github.com")];
        let (_, s) = plan(&existing, &[acc("GitHub", "me"), acc("GitHub", "me")]);
        assert_eq!(s.merged, 1);
        assert_eq!(s.added, 1);
    }
}
