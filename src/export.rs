//! Export the vault to plaintext files other tools can import. The caller must confirm the
//! fingerprint first (CLI and app both do). Files are created with mode 0600.
use crate::model::{Entry, Kind};
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::Path;

pub const FORMATS: &[&str] = &["csv", "bitwarden-csv", "json", "otpauth"];

/// Notes with the public key at the end, for formats that have no field for it.
fn notes_of(e: &Entry) -> std::borrow::Cow<'_, str> {
    let key = e.public_key.trim();
    if key.is_empty() {
        e.notes.as_str().into()
    } else if e.notes.trim().is_empty() {
        format!("Public key:\n{key}").into()
    } else {
        format!("{}\n\nPublic key:\n{key}", e.notes.trim_end()).into()
    }
}

pub fn render(entries: &[Entry], format: &str) -> Result<Vec<u8>> {
    match format {
        // Chrome, Edge, Brave, Firefox and most others import this shape.
        "csv" => {
            let mut w = csv::Writer::from_writer(vec![]);
            w.write_record(["name", "url", "username", "password", "note"])?;
            for e in entries.iter().filter(|e| e.kind == Kind::Login) {
                w.write_record([e.name.as_str(), &e.url, &e.username, &e.password, &notes_of(e)])?;
            }
            Ok(w.into_inner().context("csv")?)
        }
        "bitwarden-csv" => {
            let mut w = csv::Writer::from_writer(vec![]);
            w.write_record(["folder", "favorite", "type", "name", "notes", "fields", "reprompt", "login_uri", "login_username", "login_password", "login_totp"])?;
            for e in entries {
                let note = e.kind == Kind::Note;
                w.write_record([
                    e.folder.as_str(),
                    if e.favorite { "1" } else { "" },
                    if note { "note" } else { "login" },
                    e.name.as_str(),
                    &notes_of(e),
                    "",
                    "0",
                    e.url.as_str(),
                    e.username.as_str(),
                    e.password.as_str(),
                    e.totp.as_str(),
                ])?;
            }
            Ok(w.into_inner().context("csv")?)
        }
        "json" => Ok(serde_json::to_vec_pretty(entries)?),
        "otpauth" => {
            let mut s = String::new();
            for e in entries {
                let t = e.totp.trim();
                if t.to_ascii_lowercase().starts_with("otpauth://") {
                    s.push_str(t);
                    s.push('\n');
                }
            }
            Ok(s.into_bytes())
        }
        other => bail!("unknown format {other}; use one of {}", FORMATS.join(", ")),
    }
}

/// Writes the export; returns how many entries went in.
pub fn write_file(entries: &[Entry], format: &str, path: &Path) -> Result<usize> {
    let bytes = render(entries, format)?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).context("cannot create the file")?;
    f.write_all(&bytes)?;
    Ok(match format {
        "csv" => entries.iter().filter(|e| e.kind == Kind::Login).count(),
        "otpauth" => entries.iter().filter(|e| e.totp.trim().to_ascii_lowercase().starts_with("otpauth://")).count(),
        _ => entries.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::now_us;

    fn e(name: &str, pw: &str, totp: &str) -> Entry {
        Entry { id: name.into(), kind: Kind::Login, name: name.into(), url: "https://a.com".into(), username: "u".into(), password: pw.into(), totp: totp.into(), notes: "line1\nline2, \"q\"".into(), public_key: String::new(), folder: "F".into(), favorite: true, created_us: now_us(), updated_us: now_us() }
    }

    #[test]
    fn csv_roundtrips_through_the_importer() {
        let items = vec![e("A", "p,w\"1", ""), e("B", "pw2", "")];
        let p = std::env::temp_dir().join(format!("kb-exp-{}.csv", std::process::id()));
        assert_eq!(write_file(&items, "csv", &p).unwrap(), 2);
        let (back, r) = crate::import::parse_csv(&p).unwrap();
        assert_eq!(r.source, "Chrome / Edge / Brave");
        assert_eq!(back.len(), 2);
        assert_eq!(back[0].password, "p,w\"1");
        assert_eq!(back[0].notes, "line1\nline2, \"q\"");
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn bitwarden_csv_roundtrips() {
        let items = vec![e("A", "pw", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP")];
        let p = std::env::temp_dir().join(format!("kb-exp-{}-bw.csv", std::process::id()));
        write_file(&items, "bitwarden-csv", &p).unwrap();
        let (back, r) = crate::import::parse_csv(&p).unwrap();
        assert_eq!(r.source, "Bitwarden");
        assert_eq!(back[0].folder, "F");
        assert!(back[0].favorite && back[0].totp.starts_with("otpauth://"));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn otpauth_lists_only_links_and_unknown_format_fails() {
        let items = vec![e("A", "p", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP"), e("B", "p", "JBSWY3DPEHPK3PXP"), e("C", "p", "")];
        let s = String::from_utf8(render(&items, "otpauth").unwrap()).unwrap();
        assert_eq!(s.lines().count(), 1);
        assert!(render(&items, "pdf").is_err());
    }

    #[test]
    fn public_key_goes_to_the_end_of_the_notes() {
        let mut a = e("A", "pw", "");
        a.public_key = "ssh-rsa AAAA".into();
        let mut b = e("B", "pw", "");
        b.notes.clear();
        b.public_key = "ssh-rsa BBBB\n".into();
        assert_eq!(notes_of(&a), "line1\nline2, \"q\"\n\nPublic key:\nssh-rsa AAAA");
        assert_eq!(notes_of(&b), "Public key:\nssh-rsa BBBB");
        assert_eq!(notes_of(&e("C", "pw", "")), "line1\nline2, \"q\"");
    }
}
