use anyhow::Result;
use clap::{Parser, Subcommand};
use keybook_core::{lastpass, Vault};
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
    /// Import a file from another password manager or browser (type is detected from the content).
    Import { path: std::path::PathBuf },
    /// Export the vault as plaintext (csv, bitwarden-csv, json, otpauth). Needs a fingerprint.
    Export { format: String, path: std::path::PathBuf },
    /// Run the MCP server on stdio for agents (Claude Code and others). Secrets need a fingerprint.
    Mcp,
    /// Show the access log of the MCP server (no secret values are ever logged).
    Audit,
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

fn main() -> Result<()> {
    let cli = Cli::parse();
    let vault = Vault::open_default();
    match cli.cmd {
        Cmd::Init => {
            let recovery = vault.init()?;
            println!("Vault created at {}", vault.dir().display());
            println!("Recovery key (store it offline, it is shown only now):\n{recovery}");
        }
        Cmd::Status => {
            println!("dir: {}", vault.dir().display());
            println!("initialized: {}", vault.is_initialized());
            if vault.is_initialized() {
                println!("entries: {}", vault.list()?.len());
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
        Cmd::Audit => {
            let p = vault.dir().join("audit.log");
            print!("{}", std::fs::read_to_string(p).unwrap_or_default());
        }
        Cmd::RecoveryKey => println!("{}", vault.recovery_key()?),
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
