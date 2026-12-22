# Changelog

## [Unreleased]

## [0.16.0] - 2026-12-22

### Added
- Automatic backups. KeyBook copies the vault file, encrypted as it is and without the key, to a folder, to a bucket of an S3-compatible storage (Cloudflare R2, AWS, Backblaze B2, MinIO), or to both: 10 minutes after the last change, at most once an hour, and once in 5 days even without changes. Every copy stays 31 days, then one for each month.
- `keybook backup target` chooses the places. The first one asks for the recovery key, because a copy opens only with it; the first copy is read back, decrypted and counted. `keybook backup status` shows the last copies and what went wrong, `keybook backup now` does not wait.
- `keybook status` says when there has been no good copy for 7 days.
- The access log records every automatic copy and every change of the places.
- Library: modules `backup` and `s3`; `Client::{set_backup, set_backup_here, backup}`.

## [0.15.0] - 2026-12-22

### Added
- Protection modes: you choose how often KeyBook asks. `keybook protection manual|balanced|auto|custom`. Balanced asks for the password once in 24 hours, Auto also asks for the fingerprint only once in 24 hours for each secret and program, Custom takes your own periods (every time, 1, 8 or 24 hours, until a restart). A vault you already have stays in Manual, which asks as before; a new vault starts in Balanced.
- One background process, `keybook agent`, keeps the opened vault for all KeyBook programs, so a password given once serves every agent session and every command. It starts by itself and keeps everything in memory only.
- `keybook lock` forgets the open key and every confirmation for all programs at once.
- The fingerprint prompt and the access log name the program that asks (by its signature on macOS). A secret released without a question is logged as `remembered`.
- Library: modules `agent`, `policy`, `caller`, `audit`; `Vault::adopt`.

### Changed
- `keybook recovery-key`, `import`, `rm` and `scrub-urls` need a fingerprint, because they open the whole vault. A password typed for the same command counts for import, rm and scrub-urls. Without a fingerprint reader the password is asked instead.
- The pause after three refused requests counts for all programs together. Before, each agent session had its own counter.
- `envvars::select` returns `Var { id, name, value }`; `envvars::audit` became `audit::write`.

### Fixed
- The MCP tool `generate_password` returns `public_key` for RSA key pairs and wallet phrases, as its description says.

## [0.14.0] - 2026-12-17

### Added
- `keybook exec [NAMES...] [--folder env] -- <command>` runs a command with vault entries as environment variables: the entry name is the variable, the password is the value. Tokens can leave `~/.zshrc` and scripts still get them. No names means every variable of the folder. The command replaces the CLI, so its exit code comes through.
- `keybook env [NAMES...]` prints `export NAME='value'` lines for `eval "$(keybook env NAME)"`, quoted for sh, bash and zsh. It refuses to print to a terminal.
- Both ask for a fingerprint that names the variables and the command, and log names and command (never values) to the audit log. A missing or empty name fails before the prompt.
- Library: module `envvars` (`select`, `export_lines`, `shell_quote`, `prompt_reason`, `audit`).

## [0.13.0] - 2026-12-17

### Added
- `keybook backup <path>` saves a copy of the vault file: every entry, still encrypted, without the key. A folder gets a file named "KeyBook backup <date>.toml" (local date). The copy opens only with the recovery key, so it can go on any drive or into any cloud folder.
- `keybook restore [--from <backup>] [--to keychain|file]` puts the vault key back from the recovery key: a new Mac, a wiped Keychain, a deleted key file or a forgotten password. The key is checked against the vault before anything is written, and before a new password is asked. A different key already in its place is renamed (`identity.age.old-<µs>`, Keychain account `vault-identity.old-<µs>`), never deleted. With `--from`, a backup copy first becomes the vault, only where there is no vault yet.
- Library: `Vault::key_state` (ok, missing, wrong), `recovery_fits`, `restore_key`, `restore_from`, `backup_to`, `forget`, `vault::backup_name_today`, `identity::keychain_set_aside`, `prompt::recovery_key`.

### Changed
- Wrong input gets plain errors: "This is not a recovery key. It starts with AGE-SECRET-KEY-1.", "This recovery key does not open this vault.", "This file is not a KeyBook backup."

## [0.12.1] - 2026-12-16

### Fixed
- A running MCP server (or app, or any long-lived process) follows the vault key when another process moves it. Before, `Vault::open_default` decided where the key is once at start: an agent session started before the key moved from the Keychain to the locked key file kept looking in the Keychain and failed every call with "vault identity not found in the identity store". Now the store is found again before each use (a file check, no Keychain dialog), and a moved key into a locked file brings up the usual password dialog. `Vault::open` with a fixed store is unchanged.
- The "not found" error names where it looked ("in the Keychain" or "in the file <path>").

### Added
- `Vault::following(dir, fnox, resolver)` for a vault whose key store is looked up by a function before each use.

## [0.12.0] - 2026-12-16

### Added
- Wallet recovery phrases: `keybook generate seed`, the `seed` recipe, and `algorithm: "seed"` in the MCP tool `generate_password`. A BIP39 phrase of 12 or 24 words (24 by default) with its checksum, from the OS secure random source, and the first address of each chosen coin: BTC, ETH, SOL, TRX, LTC, DOGE (BTC and ETH by default). The addresses use the standard paths and no extra passphrase, so any wallet app opens the same wallet from the phrase. Checked against the BIP39 test vectors and the bip_utils library. New module `seed` (the paths are in its docs) and dependencies bip39, bip32, k256, sha3, ripemd, bech32, bs58.
- `spec()` gains `seed_words` and `chains` (id, ticker, name, path, note) for clients.

### Changed
- The default password is 18 characters with the basic symbols `!@#$%^&*` (was 20 with the standard set): 110 bits, and the basic set passes the rules of almost every site.
- Passphrases go up to 64 words (was 16).

## [0.11.0] - 2026-12-16

### Changed
- The key file is encrypted with your password. `keybook key-store file` asks for a password (at least 12 characters, twice) and writes `~/.config/keybook/identity.age`: a standard age file with one scrypt recipient at work factor 18, the format `age -p` writes, so `age -d` and `rage -d` open it too. Version 0.10.0 wrote the key in the clear to `identity.txt`; that file still opens, and `keybook key-store file` encrypts it and removes the plain copy. KeyBook never writes its own key file in the clear any more; only a path set with `KEYBOOK_IDENTITY_FILE` (tests) stays plain.
- `IdentityStore::load` and `save` take an optional password; a locked file without one fails with `PasswordNeeded`, a wrong one with `WrongPassword`. `StoreInfo` gains `locked`.

### Added
- `keybook key-password` changes the password of the key file. The new file is written next to the old one, read back and compared before it replaces it.
- The CLI asks for the password in the terminal before commands that read the vault (three tries). `keybook status` says whether the key file is locked.
- The MCP server shows a system password dialog (`osascript` on macOS, `zenity` on Linux) at the first `find_entries` or `get_secret` of a session. Cancel, five minutes without an answer or three wrong passwords refuse the call; the refusal counts toward the lockout and the audit log records an `unlock` event.
- `Vault::needs_password`, `unlock_with`, `change_password`; `Vault::move_key` takes the password for a file target and refuses a target locked with another password.

## [0.10.0] - 2026-12-16

### Added
- The vault key can live in a file instead of the Keychain: `~/.config/keybook/identity.txt` (`$XDG_CONFIG_HOME/keybook` when set), mode 0600 in a 0700 folder, outside the vault folder so a copy of the vault does not carry its key. Builds without an Apple Team ID make the Keychain ask again after every update; the file stops those prompts, at the cost that any program running as the user can read it.
- `Vault::move_key` and `keybook key-store [keychain|file]`: copy the key, read it back and compare, then remove the old copy. A target that already holds a different key is never overwritten. `keybook status` shows where the key is.
- `Vault::key_store` and `StoreInfo` (kind, path, the default file, whether `KEYBOOK_IDENTITY_FILE` pins it) for the app.

### Changed
- `IdentityStore::from_env` is now `IdentityStore::resolve`: `KEYBOOK_IDENTITY_FILE` first, then the default key file when it exists, then the Keychain. The key's location is the setting, so the app, the CLI and the MCP server always agree.

## [0.9.0] - 2026-12-16

### Added
- Ready symbol sets for random passwords, because sites accept different special characters: `all` (all 32 ASCII special characters), `standard` (the default set: no quotes, backslash, backtick or pipe), `basic` (`!@#$%^&*`, accepted almost everywhere) and `url-safe` (`-_.~`, nothing to escape in URLs, connection strings and .env files). One list in the core (`SYMBOL_PRESETS`), served to the app in the generator spec.
- `keybook generate random --symbol-preset <all|standard|basic|url-safe>`; it cannot be combined with `--symbol-set`. The MCP `symbol_set` description lists the ready sets.

## [0.8.0] - 2026-12-16

### Added
- RSA key pairs in the generator: 2048, 4096 or 8192 bits, e = 65537, made by AWS-LC (aws-lc-rs) from a generator seeded by the OS. The private key is PKCS#8 PEM, the public key is PEM (SubjectPublicKeyInfo, what exchanges and OpenSSL take) or one OpenSSH `ssh-rsa` line. The strength is the security strength of the size (NIST SP 800-56B): 112, 152 and 200 bits. Checked against `openssl pkey` and `ssh-keygen -y`.
- `keybook generate rsa --size N [--public openssh]` prints the private key, then the public key. MCP `generate_password` takes `algorithm: "rsa"`, `size` and `public_format` and returns `public_key` next to `value`.
- `Entry.public_key`: the public half of a key pair whose private key is the password. It is not secret. CSV exports, which have no field for it, put it at the end of the notes; the JSON export keeps the field.

## [0.7.0] - 2026-12-16

### Added
- Password generator (`generate` module): random characters, EFF word passphrases, PINs and keys (hex, base64url, base32). It draws from the OS secure random source with rejection sampling, so every character is equally likely. The rule "each chosen set at least once" is counted exactly in the strength, which is given in bits. `spec()` gives every client the same limits and defaults.
- `keybook generate [random|passphrase|pin|key]`: prints the value on stdout and its strength on stderr. Needs no vault.
- MCP tool `generate_password`: the same generator for agents. It reads nothing from the vault, so it needs no fingerprint; the audit log records the call, never the value.
- The EFF Large Wordlist (7,776 words, CC BY 3.0 US) is built into the binary.

## [0.6.0] - 2026-12-15

### Changed
- MCP `find_entries` returns every matching entry. It used to stop at 50 by default and 200 at most, so an agent never saw most of a real vault. `limit` is now optional and has no cap; `offset` pages through the matches. The reply is compact JSON, a third smaller.

### Security
- MCP `find_entries` sends each url without its private parts: user info, query and fragment, `;` parameters and path segments that look like tokens (password reset links, router session ids, secret panel paths). The query matches only what is shown, so an agent cannot guess a hidden token through it.

### Added
- `keybook scrub-urls [--dry-run]`: moves those private url parts into the entry's notes, which need the fingerprint, and keeps the clean url in the open field. Prints entry ids, names and counters, never a url. Safe to run again.

## [0.5.3] - 2026-12-14

### Added
- `Vault::has_config()`: tells whether a vault exists without reading its key, so a program can show a lock screen before the Keychain is touched.

## [0.5.2] - 2026-12-14

### Fixed
- The vault key is read from the Keychain once per `Vault`, not on every call. A program that keeps working (the app) no longer reads the Keychain item again and again, and macOS no longer shows the Keychain password dialog repeatedly.

## [0.5.1] - 2026-12-14

### Fixed
- The fingerprint prompt of the MCP server read badly ("keybook is trying to Claude Code wants..."). It now starts with a verb and shows the secret kind, the entry name and its username, the program that really started the server (read from the system), and the agent's own reason in quotes.

### Security
- The prompt cannot be faked by the agent: the entry name and user come from the vault by the id the agent sent, never from the agent. Quotes, control characters and hidden direction marks are removed from everything the agent supplies, so it cannot close the quotation marks and fake the shape of the prompt. The client name it announces is labelled as its own claim.

## [0.5.0] - 2026-12-14

### Added
- Linux builds. The vault key goes to the Secret Service (GNOME Keyring, KWallet) and the agent fingerprint gate runs through fprintd; without either, secrets stay locked (fail closed). The Linux paths are built and unit-tested in CI but not tried on a real fingerprint reader yet.
- GitHub Actions CI: tests and release build on macOS and Linux.
- The vault folder on Linux is `$XDG_DATA_HOME/keybook` (default `~/.local/share/keybook`).

### Changed
- README with an animated header, links and the design notes grouped.

## [0.4.1] - 2026-12-14

### Changed
- Licensed under the Unlicense (public domain); the manifest said MIT by mistake. LICENSE added.

## [0.4.0] - 2026-12-14

### Added
- `keybook import <file>`: one importer that detects the file by content. Browsers (Chrome, Edge, Brave, Firefox, Safari, Yandex), 1Password, Bitwarden (CSV and JSON), LastPass, KeePass and any CSV with name/url/username/password columns. 2FA: otpauth links, Google Authenticator export links, Aegis JSON. Entries already in the vault (same site, user and password) are skipped, so re-importing is safe.
- `keybook export <csv|bitwarden-csv|json|otpauth> <file>`: plain-text export, confirmed with Touch ID, file created with mode 0600.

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
