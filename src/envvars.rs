//! Vault entries as environment variables: `keybook exec` and `keybook env`.
//!
//! An entry is a variable when it sits in the chosen folder (`env` by default) and its name is a
//! shell variable name. The entry name is the variable name, the password is the value.

use crate::Entry;
use anyhow::{bail, Result};

/// Folder that holds variables unless the caller names another one.
pub const DEFAULT_FOLDER: &str = "env";

/// `[A-Za-z_][A-Za-z0-9_]*`: a name every shell accepts.
pub fn valid_name(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f == '_' || f.is_ascii_alphabetic()) && c.all(|x| x == '_' || x.is_ascii_alphanumeric())
}

/// The variables to hand out, sorted by name. Names given: each must exist in the folder with a
/// value, else an error that names the missing ones (names are not secret). No names: every entry
/// of the folder with a valid name and a value. When two entries share a name, the newer one wins.
pub fn select(entries: &[Entry], folder: &str, names: &[String]) -> Result<Vec<(String, String)>> {
    for n in names {
        if !valid_name(n) {
            bail!("{n:?} is not a variable name (letters, digits and _, not starting with a digit)");
        }
    }
    let mut found: std::collections::BTreeMap<&str, &Entry> = Default::default();
    for e in entries.iter().filter(|e| e.folder == folder && valid_name(&e.name) && !e.password.is_empty()) {
        if names.is_empty() || names.iter().any(|n| n == &e.name) {
            let newer = found.get(e.name.as_str()).is_none_or(|old| e.updated_us >= old.updated_us);
            if newer {
                found.insert(e.name.as_str(), e);
            }
        }
    }
    let missing: Vec<&str> = names.iter().map(String::as_str).filter(|n| !found.contains_key(n)).collect();
    if !missing.is_empty() {
        bail!("not in folder {folder:?} (or empty): {}", missing.join(", "));
    }
    if found.is_empty() {
        bail!("folder {folder:?} holds no variables");
    }
    Ok(found.into_iter().map(|(k, e)| (k.to_string(), e.password.clone())).collect())
}

/// Single-quoted for sh, bash and zsh: a quote inside becomes '\''.
pub fn shell_quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\\''"))
}

/// `export NAME='value'` lines for `eval`.
pub fn export_lines(vars: &[(String, String)]) -> String {
    vars.iter().map(|(k, v)| format!("export {k}={}\n", shell_quote(v))).collect()
}

/// Text for the fingerprint prompt. macOS puts "keybook is trying to" before it, so it starts with
/// a verb. Only names and the command reach it, never a value.
pub fn prompt_reason(vars: &[(String, String)], to: &str) -> String {
    let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).take(4).collect();
    let more = vars.len().saturating_sub(names.len());
    let list = if more > 0 { format!("{} and {more} more", names.join(", ")) } else { names.join(", ") };
    let what = if vars.len() == 1 { "the secret" } else { "the secrets" };
    format!("give {what} {list} to {}", clean(to, 80))
}

/// One line in the vault's audit.log, the shape the MCP server writes: variable names and the
/// command, never a value.
pub fn audit(dir: &std::path::Path, tool: &str, vars: &[(String, String)], to: &str, result: &str) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
    let line = serde_json::json!({ "ts_us": crate::model::now_us(), "client": "cli", "tool": tool, "id": "", "field": names.join(","), "result": result, "reason": clean(to, 80) });
    if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).mode(0o600).open(dir.join("audit.log")) {
        let _ = writeln!(f, "{line}");
    }
}

/// No control or invisible direction characters and no double quotes, so a command name cannot
/// reshape the prompt.
fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !matches!(*c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}'))
        .map(|c| if c == '"' { '\'' } else { c })
        .take(max)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn e(name: &str, folder: &str, value: &str, updated_us: i64) -> Entry {
        Entry { id: format!("{name}-{updated_us}"), name: name.into(), folder: folder.into(), password: value.into(), updated_us, ..Default::default() }
    }

    fn vault() -> Vec<Entry> {
        vec![
            e("API_TOKEN", "env", "old", 1),
            e("API_TOKEN", "env", "new", 2),
            e("OTHER", "env", "o", 1),
            e("EMPTY", "env", "", 1),
            e("not a name", "env", "x", 1),
            e("API_TOKEN", "work", "elsewhere", 9),
        ]
    }

    #[test]
    fn names() {
        assert!(valid_name("CF_API_TOKEN") && valid_name("_x1") && valid_name("a"));
        assert!(!valid_name("") && !valid_name("1A") && !valid_name("A-B") && !valid_name("A B") && !valid_name("Ä"));
    }

    #[test]
    fn named_variables_newest_wins_and_folder_counts() {
        let v = select(&vault(), "env", &["API_TOKEN".into()]).unwrap();
        assert_eq!(v, vec![("API_TOKEN".into(), "new".into())]);
        let w = select(&vault(), "work", &["API_TOKEN".into()]).unwrap();
        assert_eq!(w[0].1, "elsewhere");
    }

    #[test]
    fn no_names_means_every_valid_variable_of_the_folder() {
        let v = select(&vault(), "env", &[]).unwrap();
        let keys: Vec<&str> = v.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(keys, ["API_TOKEN", "OTHER"]);
    }

    #[test]
    fn missing_empty_and_bad_names_fail_without_values() {
        let err = select(&vault(), "env", &["OTHER".into(), "NOPE".into(), "EMPTY".into()]).unwrap_err().to_string();
        assert!(err.contains("NOPE") && err.contains("EMPTY") && !err.contains("OTHER"));
        assert!(select(&vault(), "env", &["A-B".into()]).is_err());
        assert!(select(&vault(), "none", &[]).is_err());
    }

    #[test]
    fn quoting_survives_a_real_shell() {
        let tricky = "a'b\"c $HOME `id` \\ \n end";
        let lines = export_lines(&[("X".into(), tricky.into())]);
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(format!("{lines}printf %s \"$X\"")).output().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), tricky);
    }

    #[test]
    fn prompt_names_variables_never_values() {
        let vars: Vec<(String, String)> = (1..=6).map(|i| (format!("V{i}"), format!("secret{i}"))).collect();
        let p = prompt_reason(&vars, "deploy.sh \"x\"\n");
        assert_eq!(p, "give the secrets V1, V2, V3, V4 and 2 more to deploy.sh 'x'");
        assert!(!p.contains("secret1"));
    }
}
