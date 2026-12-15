<p align="center"><img src="docs/hero.svg" alt="KeyBook: passwords for people who trade." width="100%"></p>

# keybook-core: the vault behind KeyBook

[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/tag/suenot/keybook-core?label=version&color=b9f34c)](CHANGELOG.md)
[![Site](https://img.shields.io/badge/site-keybook.marketmaker.cc-black)](https://keybook.marketmaker.cc)

The Rust library and `keybook` command-line tool under [KeyBook](https://keybook.marketmaker.cc), a password and secrets manager for traders: encrypted entries, TOTP codes, importers for browsers and other managers, and an MCP server that releases secrets to agents only after Touch ID. The Mac app is [keybook-app](https://github.com/suenot/keybook-app).

**[Website](https://keybook.marketmaker.cc)** | **[Mac app](https://github.com/suenot/keybook-app)** | **[Changelog](CHANGELOG.md)** | **[Telegram](https://t.me/suenot)**

## Design

- Entries (logins and notes) are JSON blobs, age-encrypted and stored by [fnox](https://github.com/jdx/fnox) under keys `KB_<id>`. Nothing readable sits in `fnox.toml`: names, URLs and usernames are encrypted too.
- The age private key lives in the macOS Keychain (service `cc.marketmaker.keybook`), never next to the vault. `keybook recovery-key` prints it for an offline backup.
- fnox runs isolated (`FNOX_CONFIG_DIR` inside the vault, cleared environment), so the user's own fnox setup is untouched. Values reach fnox through stdin only.
- Timestamps are integer microseconds (`*_us`).

## CLI

```sh
keybook init                      # create vault + identity
keybook import export.csv          # any supported file, prints counters only
keybook list                      # id, kind, folder, name (no secrets)
keybook rm <id>
keybook scrub-urls [--dry-run]    # move tokens in urls into the notes; prints ids, names, counters
keybook status
keybook recovery-key
```

Env: `KEYBOOK_HOME` (vault dir, default `~/Library/Application Support/KeyBook`), `KEYBOOK_FNOX` (fnox binary), `KEYBOOK_IDENTITY_FILE` (file identity store, tests only).

## Import and export

```sh
keybook import <file>                     # type detected from the content; prints counters only
keybook export <csv|bitwarden-csv|json|otpauth> <file>   # Touch ID, plain-text file, mode 0600
```

Import reads Chrome/Edge/Brave/Firefox/Safari/Yandex CSV, 1Password, Bitwarden (CSV, JSON), LastPass, KeePass, generic CSV, otpauth links, Google Authenticator export links and Aegis plain JSON. Anything already in the vault (same site, user, password) is skipped.

## MCP server for agents

`keybook mcp` speaks MCP over stdio. Connect it to Claude Code:

```sh
claude mcp add --scope user keybook -- ~/.local/bin/keybook mcp
```

- `find_entries`: names, folders, sites, usernames and which secrets exist. No secret values, no fingerprint. Returns every match; `limit` and `offset` page through them. The url is sent without its private parts: user info, query, fragment, `;` parameters and token-like path segments (a password reset link, a session id, a secret panel path) are cut, and the query matches only what is shown.
- `keybook scrub-urls` moves those private parts out of the vault's open fields for good: the url keeps the clean part and the full url goes into the entry's notes (`Full URL: ...`), which need the fingerprint. `--dry-run` lists what would change. Running it twice changes nothing.
- `get_secret` (password, totp_code, totp_secret, notes): the user confirms with **Touch ID** on the Mac every time, the agent's stated reason is shown in the prompt. Biometrics only, no password fallback. No fingerprint, no value.
- Three refused requests in a row pause secret access for five minutes; prompts are at least two seconds apart.
- `keybook audit` shows the access log (`audit.log` in the vault folder: time in µs, client, entry id, field, result, reason; never a value).

Limits, plainly: the fingerprint gate protects the MCP interface. It does not make the Mac a sandbox: a program running as you can still ask the Keychain for the vault key, and macOS then asks you to allow it. The test hook `KEYBOOK_TEST_AUTH` exists in debug builds only.

## Linux

The same CLI and MCP server build on Linux (needs `libdbus-1-dev` and `pkg-config` to compile). The vault key is stored in the Secret Service (GNOME Keyring or KWallet), and the fingerprint gate calls `fprintd-verify`; if either is missing, secrets stay locked. This path is tested in CI but not yet on a real fingerprint reader. The vault lives in `$XDG_DATA_HOME/keybook`.

## Test

`cargo test`

## License

Public domain under the [Unlicense](LICENSE).
