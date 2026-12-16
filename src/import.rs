//! Import from other password managers and browsers. The file kind is detected from its content:
//! CSV (LastPass, Chrome, Edge, Brave, Firefox, Safari, 1Password, Bitwarden, KeePass, generic),
//! Bitwarden JSON, Aegis JSON, otpauth links (Authenticator extension) and Google Authenticator
//! export links. Everything is read locally; callers only get counters.
use crate::authenticator::{self, Account};
use crate::lastpass::entry_id;
use crate::model::{now_us, Entry, Kind};
use crate::vault::Vault;
use anyhow::{anyhow, bail, Context, Result};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Default, Clone, PartialEq, Eq, serde::Serialize)]
pub struct Report {
    pub source: String,
    pub rows: usize,
    pub imported: usize,
    pub merged_2fa: usize,
    pub duplicates: usize,
    pub already_in_vault: usize,
    pub skipped: usize,
}

fn host(url: &str) -> String {
    let u = url.split("://").nth(1).unwrap_or(url);
    let h = u.split(['/', '?', '#']).next().unwrap_or("").to_lowercase();
    h.strip_prefix("www.").unwrap_or(&h).to_string()
}

fn dup_key(e: &Entry) -> String {
    format!("{}|{}|{}", host(&e.url), e.username.to_lowercase(), e.password)
}

const SYN_NAME: &[&str] = &["name", "title"];
const SYN_URL: &[&str] = &["url", "website", "login_uri", "web site", "site", "origin"];
const SYN_USER: &[&str] = &["username", "login_username", "user name", "login", "user", "email"];
const SYN_PASS: &[&str] = &["password", "login_password", "pass"];
const SYN_NOTES: &[&str] = &["notes", "note", "extra", "comments", "comment"];
const SYN_TOTP: &[&str] = &["totp", "login_totp", "otpauth", "otp", "otp auth", "one-time password"];
const SYN_FOLDER: &[&str] = &["grouping", "folder", "group"];
const SYN_FAV: &[&str] = &["fav", "favorite"];
const SYN_TYPE: &[&str] = &["type"];

fn source_label(cols: &HashMap<String, usize>) -> &'static str {
    let has = |k: &str| cols.contains_key(k);
    if has("httprealm") || has("formsubmiturl") { "Firefox" }
    else if has("grouping") && has("extra") { "LastPass" }
    else if has("login_uri") { "Bitwarden" }
    else if has("otpauth") && has("title") && has("url") { "Safari / macOS Passwords" }
    else if has("title") && has("website") { "1Password" }
    else if has("title") && has("group") { "KeePass" }
    else if has("name") && has("url") && has("username") && has("password") { "Chrome / Edge / Brave" }
    else { "CSV" }
}

/// Parse any supported password CSV into entries.
pub fn parse_csv(path: &Path) -> Result<(Vec<Entry>, Report)> {
    let mut rdr = csv::ReaderBuilder::new().flexible(true).from_path(path).context("cannot open csv")?;
    let headers = rdr.headers()?.clone();
    let cols: HashMap<String, usize> = headers.iter().enumerate().map(|(i, h)| (h.trim().trim_start_matches('\u{feff}').to_lowercase(), i)).collect();
    let find = |syn: &[&str]| syn.iter().find_map(|s| cols.get(*s).copied());
    let (c_name, c_url, c_user, c_pass) = (find(SYN_NAME), find(SYN_URL), find(SYN_USER), find(SYN_PASS));
    let (c_notes, c_totp, c_folder, c_fav, c_type) = (find(SYN_NOTES), find(SYN_TOTP), find(SYN_FOLDER), find(SYN_FAV), find(SYN_TYPE));
    if c_pass.is_none() && c_totp.is_none() && c_notes.is_none() || (c_name.is_none() && c_url.is_none()) {
        bail!("this does not look like a password export (no name/url and password columns)");
    }
    let source = source_label(&cols);
    let is_firefox = source == "Firefox";
    let mut rep = Report { source: source.to_string(), ..Default::default() };
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let now = now_us();
    for rec in rdr.records() {
        let rec = rec.context("csv row")?;
        rep.rows += 1;
        let g = |c: Option<usize>| c.and_then(|i| rec.get(i)).unwrap_or("").to_string();
        let (url, username, password) = (g(c_url), g(c_user), g(c_pass));
        let (mut name, folder, notes, totp) = (g(c_name), g(c_folder), g(c_notes), g(c_totp));
        let typ = g(c_type).to_lowercase();
        if matches!(typ.as_str(), "card" | "identity" | "3" | "4") {
            rep.skipped += 1;
            continue;
        }
        if name.is_empty() && url.is_empty() && username.is_empty() && password.is_empty() && notes.is_empty() && totp.is_empty() {
            rep.skipped += 1;
            continue;
        }
        if name.is_empty() {
            name = if !url.is_empty() { host(&url) } else { username.clone() };
        }
        let is_note = url == "http://sn" || typ == "note" || typ == "securenote" || typ == "2";
        let _ = is_firefox;
        let id = entry_id(&url, &username, &name, &folder, &password, &notes, &totp);
        if !seen.insert(id.clone()) {
            rep.duplicates += 1;
            continue;
        }
        let fav = g(c_fav);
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
            favorite: fav == "1" || fav.eq_ignore_ascii_case("true"),
            created_us: now,
            updated_us: now,
        });
    }
    rep.imported = out.len();
    Ok((out, rep))
}

fn b32(bytes: &[u8]) -> String {
    data_encoding::BASE32_NOPAD.encode(bytes)
}

fn pct(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) { o.push(b as char) } else { o.push_str(&format!("%{b:02X}")) }
    }
    o
}

fn link(issuer: &str, account: &str, secret_b32: &str, algo: &str, digits: u32, period: u64) -> String {
    let label = if issuer.is_empty() { pct(account) } else { format!("{}:{}", pct(issuer), pct(account)) };
    format!("otpauth://totp/{label}?secret={secret_b32}&algorithm={algo}&digits={digits}&period={period}{}", if issuer.is_empty() { String::new() } else { format!("&issuer={}", pct(issuer)) })
}

fn account_from_link(l: String) -> Option<Account> {
    let o = crate::totp::parse(&l).ok()?;
    Some(Account { issuer: o.issuer, account: o.account, link: l })
}

/// Aegis plain JSON export.
fn parse_aegis(v: &Value) -> Result<Vec<Account>> {
    let db = v.get("db").ok_or_else(|| anyhow!("not an Aegis export"))?;
    let entries = db.get("entries").and_then(Value::as_array).ok_or_else(|| anyhow!("this Aegis backup is encrypted: export it as plain JSON"))?;
    let mut out = Vec::new();
    for e in entries {
        if e.get("type").and_then(Value::as_str) != Some("totp") { continue; }
        let info = e.get("info").cloned().unwrap_or(Value::Null);
        let secret = info.get("secret").and_then(Value::as_str).unwrap_or("");
        if secret.is_empty() { continue; }
        let algo = info.get("algo").and_then(Value::as_str).unwrap_or("SHA1");
        let digits = info.get("digits").and_then(Value::as_u64).unwrap_or(6) as u32;
        let period = info.get("period").and_then(Value::as_u64).unwrap_or(30);
        let issuer = e.get("issuer").and_then(Value::as_str).unwrap_or("");
        let name = e.get("name").and_then(Value::as_str).unwrap_or("");
        if let Some(a) = account_from_link(link(issuer, name, secret, algo, digits, period)) { out.push(a); }
    }
    Ok(out)
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let (mut v, mut shift) = (0u64, 0);
    while *i < b.len() {
        let c = b[*i];
        *i += 1;
        v |= ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 { return Some(v); }
        shift += 7;
        if shift > 63 { return None; }
    }
    None
}

/// (field number, wire type, bytes or value) of a protobuf message.
fn pb_fields(b: &[u8]) -> Option<Vec<(u64, Vec<u8>, u64)>> {
    let mut i = 0;
    let mut out = Vec::new();
    while i < b.len() {
        let key = varint(b, &mut i)?;
        let (field, wt) = (key >> 3, key & 7);
        match wt {
            0 => out.push((field, vec![], varint(b, &mut i)?)),
            2 => {
                let n = varint(b, &mut i)? as usize;
                if i + n > b.len() { return None; }
                out.push((field, b[i..i + n].to_vec(), 0));
                i += n;
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Google Authenticator "export accounts" links: otpauth-migration://offline?data=...
fn parse_google_migration(line: &str) -> Result<Vec<Account>> {
    let data = line.split("data=").nth(1).ok_or_else(|| anyhow!("no data in migration link"))?;
    let data = data.split('&').next().unwrap_or("");
    let mut bytes = Vec::new();
    let b = data.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() + 1 && i + 3 <= b.len() {
            if let Ok(v) = u8::from_str_radix(&data[i + 1..i + 3], 16) { bytes.push(v); i += 3; continue; }
        }
        bytes.push(match b[i] { b'-' => b'+', b'_' => b'/', c => c });
        i += 1;
    }
    while bytes.len() % 4 != 0 { bytes.push(b'='); }
    let raw = data_encoding::BASE64.decode(&bytes).map_err(|_| anyhow!("bad migration data"))?;
    let mut out = Vec::new();
    for (f, bytes, _) in pb_fields(&raw).ok_or_else(|| anyhow!("bad migration payload"))? {
        if f != 1 { continue; }
        let p = pb_fields(&bytes).ok_or_else(|| anyhow!("bad migration entry"))?;
        let (mut secret, mut name, mut issuer, mut algo, mut digits, mut typ) = (vec![], String::new(), String::new(), 1u64, 1u64, 2u64);
        for (pf, pb, pv) in p {
            match pf {
                1 => secret = pb,
                2 => name = String::from_utf8_lossy(&pb).into_owned(),
                3 => issuer = String::from_utf8_lossy(&pb).into_owned(),
                4 => algo = pv,
                5 => digits = pv,
                6 => typ = pv,
                _ => {}
            }
        }
        if typ != 2 || secret.is_empty() { continue; }
        let a = match algo { 2 => "SHA256", 3 => "SHA512", _ => "SHA1" };
        let (name, issuer) = match name.split_once(':') { Some((i, n)) if issuer.is_empty() => (n.trim().to_string(), i.trim().to_string()), _ => (name, issuer) };
        if let Some(acc) = account_from_link(link(&issuer, &name, &b32(&secret), a, if digits == 2 { 8 } else { 6 }, 30)) { out.push(acc); }
    }
    Ok(out)
}

fn parse_bitwarden(v: &Value) -> Result<(Vec<Entry>, usize)> {
    if v.get("encrypted").and_then(Value::as_bool) == Some(true) { bail!("this Bitwarden export is encrypted: export it as unencrypted JSON"); }
    let items = v.get("items").and_then(Value::as_array).ok_or_else(|| anyhow!("not a Bitwarden export"))?;
    let folders: HashMap<String, String> = v.get("folders").and_then(Value::as_array).map(|a| a.iter().filter_map(|f| Some((f.get("id")?.as_str()?.to_string(), f.get("name")?.as_str()?.to_string()))).collect()).unwrap_or_default();
    let now = now_us();
    let (mut out, mut skipped) = (Vec::new(), 0);
    for it in items {
        let t = it.get("type").and_then(Value::as_u64).unwrap_or(0);
        if t != 1 && t != 2 { skipped += 1; continue; }
        let s = |p: &str| it.pointer(p).and_then(Value::as_str).unwrap_or("").to_string();
        let name = s("/name");
        let folder = it.get("folderId").and_then(Value::as_str).and_then(|f| folders.get(f)).cloned().unwrap_or_default();
        let (url, username, password, totp) = (s("/login/uris/0/uri"), s("/login/username"), s("/login/password"), s("/login/totp"));
        let notes = s("/notes");
        let id = entry_id(&url, &username, &name, &folder, &password, &notes, &totp);
        out.push(Entry { id, kind: if t == 2 { Kind::Note } else { Kind::Login }, name, url, username, password, totp, notes, public_key: String::new(), folder, favorite: it.get("favorite").and_then(Value::as_bool).unwrap_or(false), created_us: now, updated_us: now });
    }
    Ok((out, skipped))
}

fn skip_existing(existing: &[Entry], cands: Vec<Entry>, rep: &mut Report) -> Vec<Entry> {
    let have: HashSet<String> = existing.iter().map(dup_key).collect();
    let ids: HashSet<&str> = existing.iter().map(|e| e.id.as_str()).collect();
    let mut keys = HashSet::new();
    let mut out = Vec::new();
    for e in cands {
        let k = dup_key(&e);
        let has_secret = !e.password.is_empty();
        if ids.contains(e.id.as_str()) || (has_secret && have.contains(&k)) { rep.already_in_vault += 1; continue; }
        if has_secret && !keys.insert(k) { rep.duplicates += 1; continue; }
        out.push(e);
    }
    out
}

/// Import one file into the vault. The kind of file is detected from its content.
pub fn import_file(vault: &Vault, path: &Path) -> Result<Report> {
    let text = std::fs::read_to_string(path).context("cannot read file")?;
    let t = text.trim_start_matches('\u{feff}').trim_start();
    let existing = vault.list()?;
    if t.starts_with('{') {
        let v: Value = serde_json::from_str(t).context("not valid JSON")?;
        if v.get("db").is_some() {
            return finish_2fa(vault, &existing, "Aegis".into(), parse_aegis(&v)?, 0);
        }
        if v.get("items").is_some() {
            let (cands, skipped) = parse_bitwarden(&v)?;
            let mut rep = Report { source: "Bitwarden JSON".into(), rows: cands.len() + skipped, skipped, ..Default::default() };
            let w = skip_existing(&existing, cands, &mut rep);
            rep.imported = w.len();
            if !w.is_empty() { vault.put_many(&w)?; }
            return Ok(rep);
        }
        bail!("unknown JSON export");
    }
    let lines: Vec<&str> = t.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if !lines.is_empty() && lines.iter().all(|l| l.to_ascii_lowercase().starts_with("otpauth")) {
        let (mut accounts, mut invalid) = (Vec::new(), 0usize);
        let mut source = "Authenticator links".to_string();
        for l in lines {
            if l.to_ascii_lowercase().starts_with("otpauth-migration://") {
                source = "Google Authenticator".into();
                match parse_google_migration(l) { Ok(mut a) => accounts.append(&mut a), Err(_) => invalid += 1 }
            } else if let Some(a) = account_from_link(l.to_string()) {
                accounts.push(a)
            } else {
                invalid += 1
            }
        }
        return finish_2fa(vault, &existing, source, accounts, invalid);
    }
    let (cands, mut rep) = parse_csv(path)?;
    let w = skip_existing(&existing, cands, &mut rep);
    rep.imported = w.len();
    if !w.is_empty() { vault.put_many(&w)?; }
    Ok(rep)
}

fn finish_2fa(vault: &Vault, existing: &[Entry], source: String, accounts: Vec<Account>, invalid: usize) -> Result<Report> {
    let (to_write, ms) = authenticator::plan(existing, &accounts);
    if !to_write.is_empty() { vault.put_many(&to_write)?; }
    Ok(Report { source, rows: accounts.len() + invalid, imported: ms.added, merged_2fa: ms.merged, already_in_vault: ms.already_present, skipped: invalid, ..Default::default() })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str, body: &str) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("kb-imp-{}-{}", std::process::id(), name));
        std::fs::write(&p, body).unwrap();
        p
    }

    #[test]
    fn chrome_csv() {
        let p = tmp("chrome.csv", "name,url,username,password,note\nGitHub,https://github.com/login,me,pw1,hello\n,https://x.org,u2,pw2,\n");
        let (e, r) = parse_csv(&p).unwrap();
        assert_eq!(r.source, "Chrome / Edge / Brave");
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].notes, "hello");
        assert_eq!(e[1].name, "x.org");
    }

    #[test]
    fn firefox_csv() {
        let p = tmp("ff.csv", "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://a.com,u,p,,https://a.com,{1},1,2,3\n");
        let (e, r) = parse_csv(&p).unwrap();
        assert_eq!(r.source, "Firefox");
        assert_eq!(e[0].name, "a.com");
        assert_eq!(e[0].password, "p");
    }

    #[test]
    fn bitwarden_csv_and_onepassword_columns() {
        let p = tmp("bw.csv", "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\nTrading,1,login,Bybit,,,0,https://bybit.com,me,pw,otpauth://totp/x?secret=JBSWY3DPEHPK3PXP\n");
        let (e, r) = parse_csv(&p).unwrap();
        assert_eq!(r.source, "Bitwarden");
        assert!(e[0].favorite);
        assert_eq!(e[0].folder, "Trading");
        assert!(e[0].totp.starts_with("otpauth://"));
        let p = tmp("op.csv", "Title,Website,Username,Password,Notes,Type\nKraken,https://kraken.com,me,pw,,Login\n");
        let (e, r) = parse_csv(&p).unwrap();
        assert_eq!(r.source, "1Password");
        assert_eq!(e[0].name, "Kraken");
    }

    #[test]
    fn rejects_garbage_csv() {
        let p = tmp("bad.csv", "a,b\n1,2\n");
        assert!(parse_csv(&p).is_err());
    }

    #[test]
    fn google_migration_roundtrip() {
        // one TOTP account: secret "12345678901234567890", name "Binance:me", issuer "Binance", SHA1, 6 digits, totp
        let mut entry = vec![0x0a, 20];
        entry.extend_from_slice(b"12345678901234567890");
        entry.extend_from_slice(&[0x12, 10]);
        entry.extend_from_slice(b"Binance:me");
        entry.extend_from_slice(&[0x1a, 7]);
        entry.extend_from_slice(b"Binance");
        entry.extend_from_slice(&[0x20, 1, 0x28, 1, 0x30, 2]);
        let mut payload = vec![0x0a, entry.len() as u8];
        payload.extend(entry);
        let b64 = data_encoding::BASE64.encode(&payload).replace('+', "%2B").replace('/', "%2F").replace('=', "%3D");
        let a = parse_google_migration(&format!("otpauth-migration://offline?data={b64}")).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].issuer, "Binance");
        let o = crate::totp::parse(&a[0].link).unwrap();
        assert_eq!(o.code_at(59), "287082");
    }

    #[test]
    fn aegis_json() {
        let v: Value = serde_json::from_str(r#"{"version":1,"db":{"entries":[{"type":"totp","name":"me","issuer":"Bybit","info":{"secret":"JBSWY3DPEHPK3PXP","algo":"SHA1","digits":6,"period":30}},{"type":"hotp","name":"x","issuer":"y","info":{"secret":"AAAA"}}]}}"#).unwrap();
        let a = parse_aegis(&v).unwrap();
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].issuer, "Bybit");
    }
}
