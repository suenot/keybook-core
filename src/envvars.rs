//! Vault entries as environment variables: `keybook exec` and `keybook env`.
//!
//! An entry is a variable when it sits in the chosen folder (`env` by default) and its name is a
//! shell variable name. The entry name is the variable name, the password is the value.

use crate::audit::clean;
use crate::Entry;
use anyhow::{bail, Result};

/// Folder that holds variables unless the caller names another one.
pub const DEFAULT_FOLDER: &str = "env";

/// One variable to hand out, and the entry it comes from. No Debug: the value must not end up in a
/// message by accident.
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Var {
    pub id: String,
    pub name: String,
    pub value: String,
}

/// `[A-Za-z_][A-Za-z0-9_]*`: a name every shell accepts.
pub fn valid_name(s: &str) -> bool {
    let mut c = s.chars();
    matches!(c.next(), Some(f) if f == '_' || f.is_ascii_alphabetic()) && c.all(|x| x == '_' || x.is_ascii_alphanumeric())
}

/// The variables to hand out, sorted by name. Names given: each must exist in the folder with a
/// value, else an error that names the missing ones (names are not secret). No names: every entry
/// of the folder with a valid name and a value. When two entries share a name, the newer one wins.
pub fn select(entries: &[Entry], folder: &str, names: &[String]) -> Result<Vec<Var>> {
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
    Ok(found.into_iter().map(|(k, e)| Var { id: e.id.clone(), name: k.to_string(), value: e.password.clone() }).collect())
}

/// Single-quoted for sh, bash and zsh: a quote inside becomes '\''.
pub fn shell_quote(v: &str) -> String {
    format!("'{}'", v.replace('\'', "'\\''"))
}

/// `export NAME='value'` lines for `eval`.
pub fn export_lines(vars: &[Var]) -> String {
    vars.iter().map(|v| format!("export {}={}\n", v.name, shell_quote(&v.value))).collect()
}

/// Text for the fingerprint prompt. macOS puts "keybook is trying to" before it, so it starts with
/// a verb. Only names and the command reach it, never a value.
pub fn prompt_reason(vars: &[&Var], to: &str) -> String {
    let names: Vec<&str> = vars.iter().map(|v| v.name.as_str()).take(4).collect();
    let more = vars.len().saturating_sub(names.len());
    let list = if more > 0 { format!("{} and {more} more", names.join(", ")) } else { names.join(", ") };
    let what = if vars.len() == 1 { "the secret" } else { "the secrets" };
    format!("give {what} {list} to {}", clean(to, 80))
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
        assert_eq!(v.len(), 1);
        assert_eq!((v[0].id.as_str(), v[0].name.as_str(), v[0].value.as_str()), ("API_TOKEN-2", "API_TOKEN", "new"));
        let w = select(&vault(), "work", &["API_TOKEN".into()]).unwrap();
        assert_eq!(w[0].value, "elsewhere");
    }

    #[test]
    fn no_names_means_every_valid_variable_of_the_folder() {
        let v = select(&vault(), "env", &[]).unwrap();
        let keys: Vec<&str> = v.iter().map(|v| v.name.as_str()).collect();
        assert_eq!(keys, ["API_TOKEN", "OTHER"]);
    }

    #[test]
    fn missing_empty_and_bad_names_fail_without_values() {
        let err = select(&vault(), "env", &["OTHER".into(), "NOPE".into(), "EMPTY".into()]).err().unwrap().to_string();
        assert!(err.contains("NOPE") && err.contains("EMPTY") && !err.contains("OTHER"));
        assert!(select(&vault(), "env", &["A-B".into()]).is_err());
        assert!(select(&vault(), "none", &[]).is_err());
    }

    #[test]
    fn quoting_survives_a_real_shell() {
        let tricky = "a'b\"c $HOME `id` \\ \n end";
        let lines = export_lines(&[Var { id: String::new(), name: "X".into(), value: tricky.into() }]);
        let out = std::process::Command::new("/bin/sh").arg("-c").arg(format!("{lines}printf %s \"$X\"")).output().unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), tricky);
    }

    #[test]
    fn prompt_names_variables_never_values() {
        let vars: Vec<Var> = (1..=6).map(|i| Var { id: String::new(), name: format!("V{i}"), value: format!("secret{i}") }).collect();
        let p = prompt_reason(&vars.iter().collect::<Vec<_>>(), "deploy.sh \"x\"\n");
        assert_eq!(p, "give the secrets V1, V2, V3, V4 and 2 more to deploy.sh 'x'");
        assert!(!p.contains("secret1"));
    }
}
