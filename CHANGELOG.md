# Changelog

## [Unreleased]

## [0.3.0] - 2026-12-14

### Added
- `keybook mcp`: MCP server (stdio) for agents. `find_entries` lists metadata; `get_secret` releases a password, note or one-time code only after a Touch ID confirmation each time. Lockout after three refusals, audit log, `keybook audit`.
- Fingerprint module on LocalAuthentication, biometrics only (no password fallback).

### Fixed
- The bundled fnox is found when keybook is started through a symlink.

## [0.2.0] - 2026-12-14

### Added
- TOTP (RFC 6238) from an otpauth link or a bare base32 secret: SHA-1/256/512, 6 to 8 digits, any period. Tested against the RFC vectors.
- Import of an Authenticator (Chrome extension) text export: codes attach to a matching login (same user, same service, no 2FA yet) or go to a new entry in the 2FA folder. Re-running changes nothing. `keybook import-authenticator`, counters only.

## [0.1.0] - 2026-12-14

### Added
- Vault on fnox + age with the private key in the macOS Keychain.
- Entry model (login, note) encrypted as one blob, so names and URLs are not readable in the config.
- LastPass CSV import: idempotent ids, entries that differ in password, notes or TOTP are all kept, counters only in output.
- `keybook` CLI: init, status, import-lastpass, list, rm, recovery-key.
