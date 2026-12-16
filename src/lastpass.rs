use crate::model::{now_us, Entry, Kind};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::Path;

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ImportStats {
    pub rows: usize,
    pub imported: usize,
    pub duplicates: usize,
    pub skipped_empty: usize,
}

/// Deterministic id, so importing the same export twice changes nothing.
/// Covers every content field, so two entries that differ only in password or notes both survive.
pub fn entry_id(url: &str, username: &str, name: &str, folder: &str, password: &str, notes: &str, totp: &str) -> String {
    let mut h = Sha256::new();
    for part in [url, username, name, folder, password, notes, totp] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    hex::encode(&h.finalize()[..8])
}

/// Parse a LastPass CSV export. Reads the file locally; returns entries and counters only.
pub fn parse(path: &Path) -> Result<(Vec<Entry>, ImportStats)> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_path(path).context("cannot open csv")?;
    let headers = rdr.headers()?.clone();
    let col: HashMap<String, usize> = headers.iter().enumerate().map(|(i, h)| (h.trim().to_lowercase(), i)).collect();
    for need in ["url", "username", "password", "name"] {
        if !col.contains_key(need) {
            bail!("not a LastPass export: missing column '{need}'");
        }
    }
    let get = |rec: &csv::StringRecord, name: &str| -> String { col.get(name).and_then(|&i| rec.get(i)).unwrap_or("").to_string() };

    let mut stats = ImportStats::default();
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let now = now_us();
    for rec in rdr.records() {
        let rec = rec.context("csv row")?;
        stats.rows += 1;
        let (url, username, password) = (get(&rec, "url"), get(&rec, "username"), get(&rec, "password"));
        let (name, folder) = (get(&rec, "name"), get(&rec, "grouping"));
        let (notes, totp) = (get(&rec, "extra"), get(&rec, "totp"));
        if name.is_empty() && url.is_empty() && username.is_empty() && password.is_empty() && notes.is_empty() {
            stats.skipped_empty += 1;
            continue;
        }
        let is_note = url == "http://sn";
        let id = entry_id(&url, &username, &name, &folder, &password, &notes, &totp);
        if !seen.insert(id.clone()) {
            stats.duplicates += 1;
            continue;
        }
        out.push(Entry {
            id,
            kind: if is_note { Kind::Note } else { Kind::Login },
            name,
            url: if is_note { String::new() } else { url },
            username,
            password,
            totp,
            notes,
            public_key: String::new(),
            folder,
            favorite: get(&rec, "fav") == "1",
            created_us: now,
            updated_us: now,
        });
    }
    stats.imported = out.len();
    Ok((out, stats))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str, body: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("keybook-test-{}-{name}.csv", std::process::id()));
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn parses_fake_export_and_dedups() {
        let p = tmp("a", "url,username,password,extra,name,grouping,fav\nhttps://ex.test,bob,pw1,\"line1\nline2\",Ex,Work,1\nhttps://ex.test,bob,pw1,\"line1\nline2\",Ex,Work,0\nhttp://sn,,,secret note,My note,,0\n,,,,,,\n");
        let (e, s) = parse(&p).unwrap();
        std::fs::remove_file(p).ok();
        assert_eq!(s, ImportStats { rows: 4, imported: 2, duplicates: 1, skipped_empty: 1 });
        assert_eq!(e[0].notes, "line1\nline2");
        assert!(e[0].favorite);
        assert_eq!(e[1].kind, Kind::Note);
    }

    #[test]
    fn rejects_foreign_csv() {
        let p = tmp("b", "a,b\n1,2\n");
        assert!(parse(&p).is_err());
        std::fs::remove_file(p).ok();
    }

    #[test]
    fn id_is_stable() {
        assert_eq!(entry_id("u", "n", "x", "f", "p", "", ""), entry_id("u", "n", "x", "f", "p", "", ""));
        assert_ne!(entry_id("u", "n", "x", "f", "p", "", ""), entry_id("u", "n", "x", "g", "p", "", ""));
        assert_ne!(entry_id("u", "n", "x", "f", "p1", "", ""), entry_id("u", "n", "x", "f", "p2", "", ""));
    }
}
