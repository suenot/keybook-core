# Changelog

## [Unreleased]

## [0.1.0] - 2026-12-14

### Added
- Vault on fnox + age with the private key in the macOS Keychain.
- Entry model (login, note) encrypted as one blob, so names and URLs are not readable in the config.
- LastPass CSV import: idempotent ids, entries that differ in password, notes or TOTP are all kept, counters only in output.
- `keybook` CLI: init, status, import-lastpass, list, rm, recovery-key.
