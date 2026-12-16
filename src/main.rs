use anyhow::Result;
use clap::{Parser, Subcommand};
use keybook_core::generate::{self, Recipe};
use keybook_core::identity::{store_named, IdentityStore};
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
    /// Print the vault private key (recovery key). Run it yourself in a terminal; store the output offline.
    RecoveryKey,
    /// Save a copy of the vault file: every entry, still encrypted, without the key. It opens only
    /// with the recovery key, so it can go on any drive or into any cloud folder. A folder gets a
    /// file named "KeyBook backup <date>.toml".
    Backup { path: PathBuf },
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
    /// (no Keychain prompts; KeyBook asks for the password once per run), `keychain` puts it back.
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
    /// Run the MCP server on stdio for agents (Claude Code and others). Secrets need a fingerprint.
    Mcp,
    /// Run a command with vault entries as environment variables: the entry name is the variable,
    /// the password is its value. Entries of the folder "env" unless --folder names another; no
    /// names means every variable of the folder. Needs a fingerprint, prints nothing.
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
    /// Show the access log of the MCP server (no secret values are ever logged).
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

/// Asks for the fingerprint to hand out variables and writes the answer to the audit log.
fn grant(vault: &Vault, tool: &str, vars: &[(String, String)], to: &str) -> Result<()> {
    let r = keybook_core::auth::confirm_fingerprint(&keybook_core::envvars::prompt_reason(vars, to));
    keybook_core::envvars::audit(vault.dir(), tool, vars, to, if r.is_ok() { "granted" } else { "denied" });
    r.map_err(|e| anyhow::anyhow!("{e}"))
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
    // Commands that read the key open a locked key file first: the password is asked once, here.
    let needs_key = matches!(
        cli.cmd,
        Cmd::ImportLastpass { .. } | Cmd::ImportAuthenticator { .. } | Cmd::List | Cmd::Import { .. } | Cmd::Export { .. } | Cmd::RecoveryKey | Cmd::Rm { .. } | Cmd::ScrubUrls { .. } | Cmd::Exec { .. } | Cmd::Env { .. }
    );
    if needs_key {
        prompt::unlock(&vault, Reason::Cli)?;
    }
    match cli.cmd {
        Cmd::Init => {
            let recovery = vault.init()?;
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
                if vault.needs_password()? {
                    println!("entries: locked");
                } else {
                    println!("entries: {}", vault.list()?.len());
                }
            }
        }
        Cmd::ImportLastpass { path } => {
            let (entries, stats) = lastpass::parse(&path)?;
            vault.put_many(&entries)?;
            println!("rows: {}\nimported: {}\nduplicates: {}\nskipped_empty: {}", stats.rows, stats.imported, stats.duplicates, stats.skipped_empty);
            println!("entries in vault: {}", vault.list()?.len());
        }
        Cmd::ImportAuthenticator { path } => {
            let (p, m) = vault.import_authenticator(&path)?;
            println!("lines: {}\nparsed: {}\ninvalid: {}\nduplicates: {}", p.lines, p.parsed, p.invalid, p.duplicates);
            println!("merged_into_existing_logins: {}\nadded_to_2fa_folder: {}\nalready_present: {}", m.merged, m.added, m.already_present);
            println!("entries with 2fa in vault: {}", vault.list()?.iter().filter(|e| !e.totp.trim().is_empty()).count());
        }
        Cmd::List => {
            for e in vault.list()? {
                println!("{}\t{:?}\t{}\t{}", e.id, e.kind, e.folder, e.name);
            }
        }
        Cmd::Import { path } => {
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
            keybook_core::auth::confirm_fingerprint("export every password in plain text").map_err(|e| anyhow::anyhow!("{e}"))?;
            let n = keybook_core::export::write_file(&vault.list()?, &format, &path)?;
            println!("exported: {n}");
            println!("warning: the file is plain text. Delete it when you are done.");
        }
        Cmd::Mcp => keybook_core::mcp::Server::new(vault).serve()?,
        Cmd::Exec { folder, names, command } => {
            use std::os::unix::process::CommandExt;
            let vars = keybook_core::envvars::select(&vault.list()?, &folder, &names)?;
            grant(&vault, "exec", &vars, &command.join(" "))?;
            let err = std::process::Command::new(&command[0]).args(&command[1..]).envs(vars.iter().map(|(k, v)| (k, v))).exec();
            anyhow::bail!("cannot run {}: {err}", command[0]);
        }
        Cmd::Env { folder, names } => {
            let vars = keybook_core::envvars::select(&vault.list()?, &folder, &names)?;
            grant(&vault, "env", &vars, "the shell that ran keybook env")?;
            print!("{}", keybook_core::envvars::export_lines(&vars));
        }
        Cmd::Audit => {
            let p = vault.dir().join("audit.log");
            print!("{}", std::fs::read_to_string(p).unwrap_or_default());
        }
        Cmd::RecoveryKey => println!("{}", vault.recovery_key()?),
        Cmd::Backup { path } => {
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
                        vault.move_key(to, password)?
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
            println!("password changed");
        }
        Cmd::Generate { .. } => unreachable!("handled before the vault is opened"),
        Cmd::Rm { id } => vault.delete(&id)?,
        Cmd::ScrubUrls { dry_run } => {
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
