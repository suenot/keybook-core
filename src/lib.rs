//! KeyBook vault core: entries encrypted with age, stored through fnox.
pub mod auth;
pub mod authenticator;
pub mod identity;
pub mod envvars;
pub mod export;
pub mod generate;
pub mod import;
pub mod lastpass;
pub mod mcp;
pub mod model;
pub mod privacy;
pub mod prompt;
pub mod seed;
pub mod totp;
pub mod vault;

pub use model::{Entry, Kind};
pub use vault::Vault;
