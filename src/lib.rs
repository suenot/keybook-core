//! KeyBook vault core: entries encrypted with age, stored through fnox.
pub mod agent;
pub mod audit;
pub mod auth;
pub mod authenticator;
pub mod backup;
pub mod caller;
pub mod envvars;
pub mod export;
pub mod generate;
pub mod identity;
pub mod import;
pub mod lastpass;
pub mod mcp;
pub mod model;
pub mod policy;
pub mod privacy;
pub mod prompt;
pub mod s3;
pub mod seed;
pub mod totp;
pub mod vault;

pub use model::{Entry, Kind};
pub use vault::Vault;
