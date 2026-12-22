use age::secrecy::ExposeSecret;
use anyhow::Result;
use clap::{Parser, Subcommand};
use keybook_core::agent::{self, Client, Failure, FailureKind, Listed, Purpose};
use keybook_core::backup::{self, BucketTarget, Change};
use keybook_core::generate::{self, Recipe};
use keybook_core::identity::{store_named, IdentityStore};
use keybook_core::policy::{Mode, Period, Policy};
use keybook_core::prompt::{self, Reason};
use keybook_core::{lastpass, seed, Vault};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "keybook", version, about = "KeyBook vault CLI (secrets are never printed unless asked)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the vault and its age identity.
    Init,
    /// Show where the vault lives and how many entries it holds.
    Status,
    /// Import a LastPass CSV export. Prints counters only.
    ImportLastpass { path: PathBuf },
    /// Import an Authenticator (Chrome extension) text export of otpauth links. Prints counters only.
    ImportAuthenticator { path: PathBuf },
    /// List entries as id, kind, folder, name (no secrets).
    List,
    /// Print the vault private key (recovery key). Needs a fingerprint. Run it yourself in a terminal;
    /// store the output offline.
    RecoveryKey,
    /// Save a copy of the vault file: every entry, still encrypted, without the key. It opens only
    /// with the recovery key, so it can go on any drive or into any cloud folder. A folder gets a
    /// file named "KeyBook backup <date>.toml". The commands below are about the copies KeyBook makes
    /// by itself, into a folder or an S3 bucket.
    #[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
    Backup {
        #[command(subcommand)]
        auto: Option<Auto>,
        #[arg(required = true)]
        path: Option<PathBuf>,
    },
    /// Put the vault key back from the recovery key: a new Mac, a wiped Keychain, a deleted key
    /// file or a forgotten password. With --from, first make this the vault from a backup copy
    /// (only where there is no vault yet). The key goes to the key file when one exists, else to
    /// the Keychain; --to picks. Old key copies are renamed, never deleted.
    Restore {
        /// A backup made with `keybook backup` or the app.
        #[arg(long)]
        from: Option<PathBuf>,
        #[arg(long, value_parser = ["keychain", "file"])]
        to: Option<String>,
    },
    /// Show where the vault key is kept (keychain, or file and its path). With an argument, move it
    /// there: `file` keeps it in ~/.config/keybook/identity.age, locked with a password you choose
    /// (no Keychain prompts; how often KeyBook asks for the password is set by keybook protection),
    /// `keychain` puts it back.
    KeyStore {
        #[arg(value_parser = ["keychain", "file"])]
        to: Option<String>,
    },
    /// Change the password of the key file.
    KeyPassword,
    /// Import a file from another password manager or browser (type is detected from the content).
    Import { path: std::path::PathBuf },
    /// Export the vault as plaintext (csv, bitwarden-csv, json, otpauth). Needs a fingerprint.
    Export { format: String, path: std::path::PathBuf },
    /// Show how often KeyBook asks for the password and the fingerprint, or change it.
    /// manual: the password in every session and command, the fingerprint for every secret.
    /// balanced: the password once in 24 hours, the fingerprint for every secret.
    /// auto: the password once in 24 hours, the fingerprint once in 24 hours for each secret and program.
    /// custom: your own periods. A restart of the computer always ends them. A mode that asks less
    /// needs a fingerprint.
    #[command(verbatim_doc_comment)]
    Protection {
        /// manual, balanced, auto or custom
        mode: Option<Mode>,
        /// custom: how long a password lasts: every, 1h, 8h, 24h or restart
        #[arg(long, value_name = "PERIOD")]
        password: Option<Period>,
        /// custom: how long a fingerprint lasts for one secret and one program
        #[arg(long, value_name = "PERIOD")]
        fingerprint: Option<Period>,
    },
    /// Lock KeyBook now: forget the open vault key and every confirmation, for all programs.
    Lock,
    /// The background process that keeps the vault open between programs. KeyBook starts it itself.
    #[command(hide = true)]
    Agent,
    /// Run the MCP server on stdio for agents (Claude Code and others). Secrets need a fingerprint, as
    /// often as the protection mode says.
    Mcp,
    /// Run a command with vault entries as environment variables: the entry name is the variable,
    /// the password is its value. Entries of the folder "env" unless --folder names another; no
    /// names means every variable of the folder. Needs a fingerprint (the protection mode says how
    /// often), prints nothing.
    /// Example: keybook exec CF_API_TOKEN -- wrangler deploy
    Exec {
        #[arg(long, default_value = keybook_core::envvars::DEFAULT_FOLDER)]
        folder: String,
        /// Variable names (entry names).
        names: Vec<String>,
        /// The command and its arguments, after --.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Print export lines for the current shell: eval "$(keybook env CF_API_TOKEN)". Same entries
    /// and fingerprint as exec. Refuses to print to a terminal.
    Env {
        #[arg(long, default_value = keybook_core::envvars::DEFAULT_FOLDER)]
        folder: String,
        /// Variable names (entry names).
        names: Vec<String>,
    },
    /// Show the access log: who got which secret, after a question ("granted") or without one
    /// ("remembered"), and what was refused. Secret values are never logged.
    Audit,
    /// Make a new password with the OS secure random generator. Prints only the value on stdout,
    /// its strength in bits on stderr. An RSA key pair prints the private key, then the public key.
    /// Needs no vault.
    Generate {
        #[command(subcommand)]
        algorithm: Option<Gen>,
    },
    /// Delete one entry by id.
    Rm { id: String },
    /// Move tokens and other private parts of urls into the notes, which need a fingerprint.
    /// Prints entry ids, names and counters only, never a url.
    ScrubUrls {
        /// Only show which entries would change; write nothing.
        #[arg(long)]
        dry_run: bool,
    },
}

#[derive(Subcommand)]
enum Auto {
    /// Show where the automatic copies go and how the last ones went. Asks nothing.
    Status,
    /// Copy the vault now to every place that has no copy of its current state.
    Now,
    /// Choose where the automatic copies go. A copy is made 10 minutes after the last change, at most
    /// once an hour, and at least once in 5 days. Every copy stays 31 days, then one for each month.
    /// The first place asks for the recovery key, the others for a fingerprint, and each gets its
    /// first copy at once, read back and opened to be sure.
    #[command(group = clap::ArgGroup::new("place").required(true).args(["folder", "no_folder", "bucket", "no_bucket"]))]
    Target {
        /// A folder that is there: an external drive, Dropbox, iCloud Drive.
        #[arg(long, value_name = "PATH")]
        folder: Option<PathBuf>,
        /// Stop the copies to the folder. The copies made so far stay.
        #[arg(long)]
        no_folder: bool,
        /// A bucket of an S3-compatible storage (Cloudflare R2, AWS, Backblaze B2, MinIO):
        /// https://<storage>/<bucket>
        #[arg(long, value_name = "URL", requires = "key")]
        bucket: Option<String>,
        /// The entry (name or id) with the key of the storage: the access key ID is its username, the
        /// secret access key its password.
        #[arg(long, value_name = "ENTRY", requires = "bucket")]
        key: Option<String>,
        /// When the two are in entries of their own: --key names the one with the access key ID as its
        /// password, --secret the one with the secret access key.
        #[arg(long, value_name = "ENTRY", requires = "bucket")]
        secret: Option<String>,
        /// Stop the copies to the bucket. The copies made so far stay.
        #[arg(long)]
        no_bucket: bool,
    },
}

#[derive(Subcommand)]
enum Gen {
    /// Random characters (the default). Every chosen set appears at least once.
    Random {
        #[arg(long, default_value_t = generate::DEFAULT_LENGTH)]
        length: usize,
        #[arg(long)]
        no_upper: bool,
        #[arg(long)]
        no_lower: bool,
        #[arg(long)]
        no_digits: bool,
        #[arg(long)]
        no_symbols: bool,
        /// Symbols to draw from.
        #[arg(long, default_value = generate::DEFAULT_SYMBOLS)]
        symbol_set: String,
        /// A ready symbol set instead of --symbol-set: all, standard, basic (!@#$%^&*) or url-safe (-_.~).
        #[arg(long, conflicts_with = "symbol_set", value_parser = clap::builder::PossibleValuesParser::new(generate::SYMBOL_PRESETS.iter().map(|p| p.id)))]
        symbol_preset: Option<String>,
        /// Leave out characters that are easy to misread: 0 O o 1 l I | and quotes.
        #[arg(long)]
        avoid_ambiguous: bool,
    },
    /// Words from the EFF large wordlist.
    Passphrase {
        #[arg(long, default_value_t = generate::DEFAULT_WORDS)]
        words: usize,
        #[arg(long, default_value = generate::DEFAULT_SEPARATOR)]
        separator: String,
        /// Keep words in lower case.
        #[arg(long)]
        lowercase: bool,
        /// Do not add a digit.
        #[arg(long)]
        no_digit: bool,
    },
    /// Digits only.
    Pin {
        #[arg(long, default_value_t = generate::DEFAULT_PIN)]
        length: usize,
    },
    /// Random bytes as text: API secrets, webhook tokens, keys.
    Key {
        #[arg(long, default_value_t = generate::DEFAULT_KEY_BYTES)]
        bytes: usize,
        /// hex, base64url or base32
        #[arg(long, default_value = "hex")]
        encoding: generate::Encoding,
    },
    /// RSA key pair (e = 65537): the private key in PKCS#8 PEM, then the public key.
    Rsa {
        /// Key size in bits: 2048, 4096 or 8192.
        #[arg(long, default_value_t = generate::DEFAULT_RSA_SIZE)]
        size: usize,
        /// Public key format: pem (BEGIN PUBLIC KEY) or openssh (ssh-rsa line).
        #[arg(long, default_value = "pem")]
        public: generate::PublicFormat,
    },
    /// Recovery phrase for a crypto wallet (BIP39), then the first address on each chain.
    Seed {
        /// 12 or 24 words.
        #[arg(long, default_value_t = seed::DEFAULT_SEED_WORDS)]
        words: usize,
        /// Chains to list an address for, comma-separated: btc, eth, sol, trx, ltc, doge.
        #[arg(long, value_delimiter = ',', default_values_t = seed::DEFAULT_CHAINS)]
        chains: Vec<seed::Chain>,
    },
}

impl From<Gen> for Recipe {
    fn from(g: Gen) -> Recipe {
        match g {
            Gen::Random { length, no_upper, no_lower, no_digits, no_symbols, symbol_set, symbol_preset, avoid_ambiguous } => Recipe::Random {
                length,
                upper: !no_upper,
                lower: !no_lower,
                digits: !no_digits,
                symbols: !no_symbols,
                symbol_set: symbol_preset.and_then(|id| generate::symbol_preset(&id)).map_or(symbol_set, |p| p.symbols.to_string()),
                avoid_ambiguous,
            },
            Gen::Passphrase { words, separator, lowercase, no_digit } => Recipe::Passphrase { words, separator, capitalize: !lowercase, digit: !no_digit },
            Gen::Pin { length } => Recipe::Pin { length },
            Gen::Key { bytes, encoding } => Recipe::Key { bytes, encoding },
            Gen::Rsa { size, public } => Recipe::Rsa { size, public_format: public },
            Gen::Seed { words, chains } => Recipe::Seed { words, chains },
        }
    }
}

/// Opens the whole vault for a command that reads or changes all of it. The key comes from the
/// agent process, after the password (when the vault is closed) and a fingerprint.
fn open(vault: &Vault, purpose: Purpose) -> Result<()> {
    let key = Client::connect(vault)?.with(|c| c.key_here(purpose))?;
    vault.adopt(key.expose_secret())
}

fn describe(p: &Policy) -> String {
    format!("{} (password: {}, fingerprint: {})", p.mode, p.password, p.fingerprint)
}

/// The id of the entry the user means: an id, or a name only one entry has.
fn entry_id(all: &[Listed], text: &str) -> Result<String> {
    if let Some(e) = all.iter().find(|e| e.id == text) {
        return Ok(e.id.clone());
    }
    match all.iter().filter(|e| e.name == text).collect::<Vec<_>>()[..] {
        [e] => Ok(e.id.clone()),
        [] => anyhow::bail!("no entry is named \"{text}\""),
        _ => anyhow::bail!("several entries are named \"{text}\"; give the id, keybook list shows it"),
    }
}

fn ago(then_us: i64) -> String {
    let minutes = (keybook_core::model::now_us() - then_us) / 60_000_000;
    let (n, unit) = match minutes {
        ..1 => return "just now".into(),
        1..60 => (minutes, "minute"),
        60..1440 => (minutes / 60, "hour"),
        _ => (minutes / 1440, "day"),
    };
    format!("{n} {unit}{} ago", if n == 1 { "" } else { "s" })
}

fn show_backups(vault: &Vault) {
    let all = backup::overview(vault);
    for (what, r) in all.targets() {
        println!("{what}: {}", r.place);
        match r.last.ok_us {
            0 => println!("  last copy: none yet"),
            at => println!("  last copy: {}, {} ({} bytes)", ago(at), r.last.name, r.last.bytes),
        }
        if r.waiting {
            println!("  the vault changed since then");
        }
        for text in [&r.last.error, &r.last.warning].into_iter().flatten() {
            println!("  {text}");
        }
        if r.late {
            println!("  WARNING: no good copy for 7 days");
        }
    }
    if all.targets().next().is_none() {
        println!("no automatic backups; keybook backup target --help shows how to set them up");
    }
}

fn automatic(vault: &Vault, cmd: Auto) -> Result<()> {
    match cmd {
        Auto::Status => show_backups(vault),
        Auto::Now => {
            let before = backup::overview(vault);
            Client::connect(vault)?.with(|c| {
                // The key of the bucket is in the vault; a folder needs nothing.
                if before.bucket.is_some() {
                    c.unlock_here()?;
                }
                c.backup(true, None)
            })?;
            show_backups(vault);
            if backup::overview(vault).targets().any(|(_, r)| r.last.error.is_some()) {
                anyhow::bail!("not every copy was made");
            }
        }
        Auto::Target { folder, no_folder, bucket, key, secret, .. } => {
            let mut c = Client::connect(vault)?;
            c.with(|c| c.unlock_here())?;
            let change = if let Some(f) = folder {
                // The agent runs in another folder, so it gets the whole path.
                Change::Folder(Some(f.canonicalize().map_err(|_| anyhow::anyhow!("there is no folder {}", f.display()))?))
            } else if let (Some(address), Some(key)) = (bucket, key) {
                let all = c.with(|c| c.entries(None))?;
                let key_id = entry_id(&all, &key)?;
                let secret = secret.map_or(Ok(key_id.clone()), |s| entry_id(&all, &s))?;
                Change::Bucket(Some(BucketTarget { address, key_id, secret }))
            } else if no_folder {
                Change::Folder(None)
            } else {
                Change::Bucket(None)
            };
            match c.with(|c| c.set_backup_here(&change, None)) {
                Err(e) if Failure::kind_of(&e) == Some(FailureKind::RecoveryNeeded) => {
                    eprintln!("The copies open only with your recovery key. Type it once to show that you have it.");
                    eprintln!("Keep it outside KeyBook, and for a bucket also the way into the storage account");
                    eprintln!("(password, 2FA backup codes): without them the copies are of no use when this computer is lost.");
                    let recovery = prompt::recovery_key()?;
                    c.with(|c| c.set_backup_here(&change, Some(&recovery)))?;
                }
                r => r?,
            }
            show_backups(vault);
        }
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::Generate { algorithm } = cli.cmd {
        let g = generate::generate(&algorithm.map(Recipe::from).unwrap_or_default())?;
        println!("{}", g.value.trim_end_matches('\n'));
        if let Some(public) = &g.public_key {
            println!("{}", public.trim_end_matches('\n'));
        }
        eprintln!("{} bits", g.bits);
        return Ok(());
    }
    if matches!(cli.cmd, Cmd::Env { .. }) && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
        anyhow::bail!("keybook env prints secrets, so it does not print to a terminal. Use eval \"$(keybook env NAME...)\" or keybook exec NAME... -- command");
    }
    let vault = Vault::open_default();
    match cli.cmd {
        Cmd::Init => {
            let recovery = vault.init()?;
            let _ = agent::lock_running(&vault);
            println!("Vault created at {}", vault.dir().display());
            println!("Recovery key (store it offline, it is shown only now):\n{recovery}");
        }
        Cmd::Status => {
            println!("dir: {}", vault.dir().display());
            let ks = vault.key_store()?;
            match &ks.path {
                Some(p) if ks.locked => println!("key: file {p}, locked with a password"),
                Some(p) => println!("key: file {p}, no password"),
                None => println!("key: keychain"),
            }
            println!("initialized: {}", vault.is_initialized());
            if vault.is_initialized() {
                // Looks only: starts no agent and asks nothing.
                let mut agent = Client::running(&vault);
                let state = agent.as_mut().and_then(|c| c.status().ok()).filter(|s| s.open);
                if let Some(p) = state.as_ref().and_then(|s| s.policy) {
                    println!("protection: {}", describe(&p));
                }
                match (agent, state) {
                    _ if !vault.needs_password()? => println!("entries: {}", vault.list()?.len()),
                    (Some(mut c), Some(_)) => println!("entries: {}", c.entries(None)?.len()),
                    _ => println!("entries: locked"),
                }
                let backups = backup::overview(&vault);
                if backups.targets().any(|(_, r)| r.late) {
                    println!("backups: no good copy for 7 days, see keybook backup status");
                } else if backups.targets().next().is_some() {
                    println!("backups: on");
                }
            }
        }
        Cmd::ImportLastpass { path } => {
            open(&vault, Purpose::Import)?;
            let (entries, stats) = lastpass::parse(&path)?;
            vault.put_many(&entries)?;
            println!("rows: {}\nimported: {}\nduplicates: {}\nskipped_empty: {}", stats.rows, stats.imported, stats.duplicates, stats.skipped_empty);
            println!("entries in vault: {}", vault.list()?.len());
        }
        Cmd::ImportAuthenticator { path } => {
            open(&vault, Purpose::Import)?;
            let (p, m) = vault.import_authenticator(&path)?;
            println!("lines: {}\nparsed: {}\ninvalid: {}\nduplicates: {}", p.lines, p.parsed, p.invalid, p.duplicates);
            println!("merged_into_existing_logins: {}\nadded_to_2fa_folder: {}\nalready_present: {}", m.merged, m.added, m.already_present);
            println!("entries with 2fa in vault: {}", vault.list()?.iter().filter(|e| !e.totp.trim().is_empty()).count());
        }
        Cmd::List => {
            let all = Client::connect(&vault)?.with(|c| {
                c.unlock_here()?;
                c.entries(None)
            })?;
            for e in all {
                println!("{}\t{:?}\t{}\t{}", e.id, e.kind, e.folder, e.name);
            }
        }
        Cmd::Import { path } => {
            open(&vault, Purpose::Import)?;
            let r = keybook_core::import::import_file(&vault, &path)?;
            println!("source: {}", r.source);
            println!("rows: {}", r.rows);
            println!("imported: {}", r.imported);
            println!("2fa_attached_to_logins: {}", r.merged_2fa);
            println!("duplicates_in_file: {}", r.duplicates);
            println!("already_in_vault: {}", r.already_in_vault);
            println!("skipped: {}", r.skipped);
        }
        Cmd::Export { format, path } => {
            open(&vault, Purpose::Export)?;
            let n = keybook_core::export::write_file(&vault.list()?, &format, &path)?;
            println!("exported: {n}");
            println!("warning: the file is plain text. Delete it when you are done.");
        }
        Cmd::Protection { mode, password, fingerprint } => {
            let custom = password.is_some() || fingerprint.is_some();
            if custom && mode.is_some_and(|m| m != Mode::Custom) {
                anyhow::bail!("--password and --fingerprint go with the custom mode");
            }
            let mut c = Client::connect(&vault)?;
            let now = c.with(|c| {
                c.unlock_here()?;
                let now = c.status()?.policy.unwrap_or(Policy::MANUAL);
                let Some(mode) = mode.or(custom.then_some(Mode::Custom)) else { return Ok(now) };
                // A period that is not given stays as it is.
                let next = Policy::new(mode, password.unwrap_or(now.password), fingerprint.unwrap_or(now.fingerprint));
                c.protect_here(next)?;
                Ok(next)
            })?;
            println!("{}", describe(&now));
        }
        Cmd::Lock => {
            let open = agent::lock_running(&vault)?;
            println!("{}", if open { "KeyBook is locked" } else { "KeyBook was not open" });
        }
        Cmd::Agent => agent::run()?,
        Cmd::Mcp => keybook_core::mcp::Server::new(vault).serve()?,
        Cmd::Exec { folder, names, command } => {
            use std::os::unix::process::CommandExt;
            let vars = Client::connect(&vault)?.with(|c| {
                c.unlock_here()?;
                c.vars("exec", &folder, &names, &command.join(" "))
            })?;
            let err = std::process::Command::new(&command[0]).args(&command[1..]).envs(vars.iter().map(|v| (&v.name, &v.value))).exec();
            anyhow::bail!("cannot run {}: {err}", command[0]);
        }
        Cmd::Env { folder, names } => {
            let vars = Client::connect(&vault)?.with(|c| {
                c.unlock_here()?;
                c.vars("env", &folder, &names, "the shell that ran keybook env")
            })?;
            print!("{}", keybook_core::envvars::export_lines(&vars));
        }
        Cmd::Audit => {
            let p = vault.dir().join("audit.log");
            print!("{}", std::fs::read_to_string(p).unwrap_or_default());
        }
        Cmd::RecoveryKey => {
            let key = Client::connect(&vault)?.with(|c| c.key_here(Purpose::RecoveryKey))?;
            println!("{}", key.expose_secret());
        }
        Cmd::Backup { auto: Some(cmd), .. } => automatic(&vault, cmd)?,
        Cmd::Backup { path, .. } => {
            let path = path.unwrap_or_default();
            let path = if path.is_dir() { path.join(keybook_core::vault::backup_name_today()) } else { path };
            let n = vault.backup_to(&path)?;
            println!("backup: {} ({n} bytes)", path.display());
            println!("It holds every entry, still encrypted, and not the key: it opens only with your recovery key.");
        }
        Cmd::Restore { from, to } => {
            let to = match to {
                Some(name) => store_named(&name)?,
                None if [IdentityStore::default_file(), IdentityStore::legacy_file()].iter().any(|f| f.is_file()) => IdentityStore::File(IdentityStore::default_file()),
                None => IdentityStore::Keychain,
            };
            let key = prompt::recovery_key()?;
            vault.recovery_fits(&key, from.as_deref())?;
            let password = match to {
                IdentityStore::File(_) => Some(prompt::new_password()?),
                IdentityStore::Keychain => None,
            };
            let r = match from {
                Some(b) => vault.restore_from(&b, &key, to, password)?,
                None => vault.restore_key(&key, to, password)?,
            };
            let _ = agent::lock_running(&vault);
            match r.store.path {
                Some(p) => println!("key: file {p}, locked with a password"),
                None => println!("key: keychain"),
            }
            for k in r.kept {
                println!("old key kept: {k}");
            }
            println!("entries: {}", vault.list()?.len());
        }
        Cmd::KeyStore { to } => {
            let info = match to {
                None => vault.key_store()?,
                Some(name) => {
                    if IdentityStore::env_fixed() {
                        anyhow::bail!("KEYBOOK_IDENTITY_FILE is set, so the key stays in that file; unset it to choose a store");
                    }
                    let to = store_named(&name)?;
                    let (now, next) = (vault.key_store()?, to.info());
                    if now.kind == next.kind && now.path == next.path {
                        now
                    } else {
                        prompt::unlock(&vault, Reason::Cli)?;
                        let password = match to {
                            IdentityStore::File(_) => Some(prompt::new_password()?),
                            IdentityStore::Keychain => None,
                        };
                        let moved = vault.move_key(to, password)?;
                        let _ = agent::lock_running(&vault);
                        moved
                    }
                }
            };
            match info.path {
                Some(p) if info.locked => println!("file {p}, locked with a password"),
                Some(p) => println!("file {p}, no password"),
                None => println!("keychain"),
            }
        }
        Cmd::KeyPassword => {
            if !vault.key_store()?.locked {
                anyhow::bail!("the key is not in a key file with a password; run keybook key-store file to put it there");
            }
            let current = prompt::current_password()?;
            vault.unlock_with(current.clone())?;
            let next = prompt::new_password()?;
            vault.change_password(current, next)?;
            let _ = agent::lock_running(&vault);
            println!("password changed");
        }
        Cmd::Generate { .. } => unreachable!("handled before the vault is opened"),
        Cmd::Rm { id } => {
            open(&vault, Purpose::Remove)?;
            vault.delete(&id)?;
        }
        Cmd::ScrubUrls { dry_run } => {
            open(&vault, Purpose::ScrubUrls)?;
            let all = vault.list()?;
            let total = all.len();
            let now = keybook_core::model::now_us();
            let changed: Vec<_> = all
                .into_iter()
                .filter_map(|mut e| keybook_core::privacy::scrub(&mut e).then(|| { e.updated_us = now; e }))
                .collect();
            for e in &changed {
                println!("{}\t{}", e.id, e.name);
            }
            println!("entries: {total}\nwith_private_url_parts: {}", changed.len());
            if dry_run {
                println!("dry run: nothing written");
            } else if !changed.is_empty() {
                vault.put_many(&changed)?;
                println!("moved_into_notes: {}", changed.len());
            }
        }
    }
    Ok(())
}
