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
    /// List entries as id, kind, folder, name (no secrets).
    List,
    /// Print the vault private key (recovery key). Run it yourself in a terminal; store the output offline.
    RecoveryKey,
    /// Delete one entry by id.
    Rm { id: String },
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
        Cmd::List => {
            for e in vault.list()? {
                println!("{}\t{:?}\t{}\t{}", e.id, e.kind, e.folder, e.name);
            }
        }
        Cmd::RecoveryKey => println!("{}", vault.recovery_key()?),
        Cmd::Rm { id } => vault.delete(&id)?,
    }
    Ok(())
}
