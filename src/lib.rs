//! KeyBook vault core: entries encrypted with age, stored through fnox.
pub mod identity;
pub mod lastpass;
pub mod model;
pub mod vault;

pub use model::{Entry, Kind};
pub use vault::Vault;
