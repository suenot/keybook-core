//! Asks the user for the password of a locked key file: in the terminal when KeyBook runs in one,
//! else in a system dialog (the MCP server has no terminal). Every text shown here is fixed in
//! this file; nothing an agent sends reaches the dialog.
use crate::identity;
use crate::vault::Vault;
use age::secrecy::SecretString;
use anyhow::{bail, Context, Result};
use std::io::IsTerminal;

const TRIES: usize = 3;

/// Who asks for the vault, shown in the system dialog.
#[derive(Clone, Copy)]
pub enum Reason {
    Cli,
    Agent,
}

impl Reason {
    fn text(self) -> &'static str {
        match self {
            Reason::Cli => "Enter your KeyBook password to open the vault.",
            Reason::Agent => "An AI agent asks to use your KeyBook vault. Enter your KeyBook password to open it.",
        }
    }
}

const RETRY: &str = "Wrong password. Enter your KeyBook password again.";

pub fn has_terminal() -> bool {
    std::io::stdin().is_terminal()
}

fn terminal(label: &str) -> Result<Option<SecretString>> {
    let p = rpassword::prompt_password(label).context("password read failed")?;
    Ok((!p.is_empty()).then(|| SecretString::from(p)))
}

/// Asks once. None when the user cancels (or enters nothing in the terminal).
fn ask(text: &'static str) -> Result<Option<SecretString>> {
    if has_terminal() {
        return terminal_password(text == RETRY);
    }
    dialog(text)
}

#[cfg(target_os = "macos")]
fn dialog(text: &'static str) -> Result<Option<SecretString>> {
    debug_assert!(!text.contains(['"', '\\']), "dialog text goes into AppleScript as it is");
    const ICON: &str = "/Applications/KeyBook.app/Contents/Resources/icon.icns";
    let icon = if std::path::Path::new(ICON).is_file() { format!("with icon (POSIX file \"{ICON}\")") } else { "with icon caution".into() };
    let show = format!(
        "set r to display dialog \"{text}\" with title \"KeyBook\" default answer \"\" with hidden answer buttons {{\"Cancel\", \"Open\"}} default button \"Open\" cancel button \"Cancel\" {icon} giving up after 300"
    );
    let out = std::process::Command::new("/usr/bin/osascript")
        .args(["-e", &show, "-e", "if gave up of r then error number -128", "-e", "text returned of r"])
        .output()
        .context("the password dialog did not start")?;
    if !out.status.success() {
        if String::from_utf8_lossy(&out.stderr).contains("-128") {
            return Ok(None);
        }
        bail!("the password dialog failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    let mut p = String::from_utf8(out.stdout).context("password is not utf-8")?;
    if p.ends_with('\n') {
        p.pop();
    }
    Ok((!p.is_empty()).then(|| SecretString::from(p)))
}

#[cfg(target_os = "linux")]
fn dialog(text: &'static str) -> Result<Option<SecretString>> {
    let out = std::process::Command::new("zenity")
        .args(["--entry", "--hide-text", "--title=KeyBook", &format!("--text={text}")])
        .output()
        .context("no terminal and no zenity to ask for the KeyBook password")?;
    if !out.status.success() {
        return Ok(None);
    }
    let mut p = String::from_utf8(out.stdout).context("password is not utf-8")?;
    if p.ends_with('\n') {
        p.pop();
    }
    Ok((!p.is_empty()).then(|| SecretString::from(p)))
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn dialog(_: &'static str) -> Result<Option<SecretString>> {
    bail!("run KeyBook in a terminal: it needs the password of the key file")
}

/// The password from the system dialog, wherever this runs. None when the user cancels. `again`:
/// the one before was wrong.
pub fn dialog_password(reason: Reason, again: bool) -> Result<Option<SecretString>> {
    // Test hook, debug builds only, as in `auth`: with a pretended finger there is nobody to type.
    #[cfg(debug_assertions)]
    if std::env::var_os("KEYBOOK_TEST_AUTH").is_some() {
        return Ok(None);
    }
    dialog(if again { RETRY } else { reason.text() })
}

/// The password typed in the terminal. None when nothing was typed.
pub fn terminal_password(again: bool) -> Result<Option<SecretString>> {
    if again {
        eprintln!("Wrong password.");
    }
    terminal("KeyBook password: ")
}

/// Opens a locked key file, asking up to three times. Does nothing when the key is already open,
/// in the Keychain or in a file without a password.
pub fn unlock(vault: &Vault, reason: Reason) -> Result<()> {
    if !vault.needs_password()? {
        return Ok(());
    }
    for n in 0..TRIES {
        let Some(pw) = ask(if n == 0 { reason.text() } else { RETRY })? else {
            bail!("the KeyBook password was not given");
        };
        match vault.unlock_with(pw) {
            Ok(()) => return Ok(()),
            Err(e) if identity::is_wrong_password(&e) => continue,
            Err(e) => return Err(e),
        }
    }
    bail!("wrong password {TRIES} times")
}

/// The recovery key: hidden in a terminal, else the first line of stdin
/// (`pbpaste | keybook restore`). Spaces and line breaks inside it are fine.
pub fn recovery_key() -> Result<String> {
    let k = if has_terminal() {
        rpassword::prompt_password("Recovery key (AGE-SECRET-KEY-1...): ").context("recovery key read failed")?
    } else {
        let mut s = String::new();
        std::io::stdin().read_line(&mut s).context("recovery key read failed")?;
        s
    };
    if k.trim().is_empty() {
        bail!("no recovery key given");
    }
    Ok(k)
}

/// The current password, asked in the terminal.
pub fn current_password() -> Result<SecretString> {
    if !has_terminal() {
        bail!("run this in a terminal: it asks for the password");
    }
    terminal("Current KeyBook password: ")?.context("no password given")
}

/// A new password, asked twice in the terminal.
pub fn new_password() -> Result<SecretString> {
    if !has_terminal() {
        bail!("run this in a terminal: it asks for a new password");
    }
    for _ in 0..TRIES {
        let a = rpassword::prompt_password(format!("New KeyBook password, at least {} characters: ", identity::MIN_PASSWORD)).context("password read failed")?;
        if let Err(e) = identity::check_new_password(&a) {
            eprintln!("{e}.");
            continue;
        }
        if rpassword::prompt_password("Repeat it: ").context("password read failed")? != a {
            eprintln!("The two passwords differ.");
            continue;
        }
        return Ok(SecretString::from(a));
    }
    bail!("no new password set")
}
