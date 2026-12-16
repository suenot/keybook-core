<p align="center"><img src="docs/hero.svg" alt="KeyBook: passwords for people who trade." width="100%"></p>

# keybook-core: the vault behind KeyBook

[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/tag/suenot/keybook-core?label=version&color=b9f34c)](CHANGELOG.md)
[![Site](https://img.shields.io/badge/site-keybook.marketmaker.cc-black)](https://keybook.marketmaker.cc)

The Rust library and `keybook` command-line tool under [KeyBook](https://keybook.marketmaker.cc), a password and secrets manager for traders: encrypted entries, TOTP codes, importers for browsers and other managers, and an MCP server that releases secrets to agents only after Touch ID. The Mac app is [keybook-app](https://github.com/suenot/keybook-app).

**[Website](https://keybook.marketmaker.cc)** | **[Mac app](https://github.com/suenot/keybook-app)** | **[Changelog](CHANGELOG.md)** | **[Telegram](https://t.me/suenot)**

## Design

- Entries (logins and notes) are JSON blobs, age-encrypted and stored by [fnox](https://github.com/jdx/fnox) under keys `KB_<id>`. Nothing readable sits in `fnox.toml`: names, URLs and usernames are encrypted too.
- The age private key lives in the macOS Keychain (service `cc.marketmaker.keybook`) or, if you choose, in the file `~/.config/keybook/identity.age` locked with your password (mode 0600, folder 0700), never inside the vault folder. The file is a standard age file with a passphrase (scrypt, work factor 18), the format `age -p` writes, so `age -d` and `rage -d` open it too. The password needs at least 12 characters. `keybook key-store` shows where the key is; `keybook key-store file` and `keybook key-store keychain` move it (copy, read back and compare, then remove the old copy); `keybook key-password` changes the password. With the key in the file, the CLI asks for the password in the terminal and the MCP server shows a system password dialog once per session. The key file, when present, is what KeyBook uses, so the app, the CLI and the MCP server always agree. A key file that version 0.10.0 left unencrypted (`identity.txt`) still opens; `keybook key-store file` encrypts it and removes the plain copy. `keybook recovery-key` prints the key for an offline backup. `keybook backup` copies the vault file (entries stay encrypted) and `keybook restore` puts the key back from the recovery key; a key already in its place is renamed, never deleted.
- fnox runs isolated (`FNOX_CONFIG_DIR` inside the vault, cleared environment), so the user's own fnox setup is untouched. Values reach fnox through stdin only.
- Timestamps are integer microseconds (`*_us`).

## CLI

```sh
keybook init                      # create vault + identity
keybook import export.csv          # any supported file, prints counters only
keybook list                      # id, kind, folder, name (no secrets)
keybook rm <id>
keybook scrub-urls [--dry-run]    # move tokens in urls into the notes; prints ids, names, counters
keybook generate                  # a new password, see "Password generator"
keybook status
keybook recovery-key              # the key for a paper copy, keep it offline
keybook backup ~/Backups          # copy of the vault, still encrypted, no key inside
keybook restore                   # key back from the recovery key (forgotten password, new Keychain)
keybook restore --from <backup>   # new Mac: the vault from a backup copy, then its key
keybook exec CF_API_TOKEN -- wrangler deploy   # run a command with secrets as env vars (Touch ID)
eval "$(keybook env CF_API_TOKEN)"             # load them into the current shell (Touch ID)
```

Env: `KEYBOOK_HOME` (vault dir, default `~/Library/Application Support/KeyBook`), `KEYBOOK_FNOX` (fnox binary), `KEYBOOK_IDENTITY_FILE` (file identity store, tests only).

## Secrets as environment variables

Keep API tokens in KeyBook instead of `export` lines in `~/.zshrc`. An entry in the folder `env` whose name is a variable name (`CF_API_TOKEN`) is a variable; its password is the value.

```sh
keybook exec CF_API_TOKEN OTHER_TOKEN -- ./deploy.sh   # the command gets both, nothing is printed
keybook exec -- ./deploy.sh                           # every variable of the folder
keybook exec --folder work API_KEY -- make release    # another folder
eval "$(keybook env CF_API_TOKEN)"                    # into the current shell
```

Each run asks for a fingerprint that names the variables and the command, and writes a line to the audit log (`keybook audit`): names and command, never a value. A missing name fails before the prompt and names what is missing. When two entries in the folder share a name, the newer one wins. `keybook env` refuses to print to a terminal, so the values do not land in scrollback by accident. `exec` replaces itself with the command, so its exit code is the command's.

A script can ask for what it needs only when the caller did not pass it:

```sh
[ -n "${CF_API_TOKEN:-}" ] || exec keybook exec CF_API_TOKEN -- bash "$0" "$@"
```

## Password generator

`keybook generate` prints a new secret on stdout and its strength in bits on stderr. It draws from the operating system's secure random source with rejection sampling, so no character is more likely than another. It needs no vault.

An RSA key pair is made by AWS-LC, seeded from the same OS source. stdout gets the private key (PKCS#8 PEM, `BEGIN PRIVATE KEY`), then the public key; the strength is the security strength of the key size (NIST SP 800-56B): 112 bits for 2048, 152 for 4096, 200 for 8192. OpenSSL and `ssh-keygen -y` read the private key as it is.

A wallet recovery phrase (`seed`) is a BIP39 phrase of 12 or 24 words from the BIP39 English list, checksum included: 128 or 256 bits from the same OS source. stdout gets the phrase, then the first address of each chosen coin, one `TICKER address` line each, derived the way wallet apps do and with no extra passphrase: BTC `m/84'/0'/0'/0/0` (bc1q), ETH `m/44'/60'/0'/0/0` (the same address on BNB Chain, Polygon, Arbitrum, Base and other EVM networks), SOL `m/44'/501'/0'/0'` (Phantom, Solflare), TRX `m/44'/195'/0'/0/0`, LTC `m/84'/2'/0'/0/0` (ltc1q), DOGE `m/44'/3'/0'/0/0`. Any BIP39 wallet restores the same addresses from the phrase. The derivation is checked against the BIP39 test vectors and an independent library.

```sh
keybook generate                                        # 18 characters: A-Z, a-z, 0-9 and the basic symbols !@#$%^&*, each set at least once
keybook generate random --length 32 --no-symbols --avoid-ambiguous
keybook generate random --symbol-preset basic          # ready sets: all, standard, basic, url-safe
keybook generate random --symbol-set '!#%+'
keybook generate passphrase --words 6 --separator ' '   # EFF large list, 7,776 words; --lowercase, --no-digit
keybook generate pin --length 8
keybook generate key --bytes 32 --encoding base64url    # hex (default), base64url, base32
keybook generate rsa --size 4096                        # 2048, 4096 (default), 8192; public key as PEM
keybook generate rsa --size 2048 --public openssh       # public key as one ssh-rsa line
keybook generate seed                                   # 24-word wallet recovery phrase with its BTC and ETH addresses
keybook generate seed --words 12 --chains btc,eth,sol,trx,ltc,doge
```

Limits: 4 to 128 characters, 3 to 64 words, 4 to 16 digits, 16 to 128 bytes, RSA 2048, 4096 or 8192 bits (an 8192-bit key takes 2 to 15 seconds). The same generator answers the MCP tool `generate_password` and the Generate button of the app.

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
- Key in a password-locked file: the first `find_entries` or `get_secret` of a session opens a system password dialog (`osascript` on macOS, `zenity` on Linux). Cancel, five minutes without an answer or three wrong passwords refuse the call; the audit log records an `unlock` event, never the password.
- `generate_password`: a new password, passphrase, PIN, key, RSA key pair or wallet recovery phrase with its strength in bits (arguments as in `keybook generate`). It reads nothing from the vault, so no fingerprint; the audit log records the call, never the value.
- Three refused requests in a row pause secret access for five minutes; prompts are at least two seconds apart.
- `keybook audit` shows the access log (`audit.log` in the vault folder: time in µs, client, entry id, field, result, reason; never a value).

Limits, plainly: the fingerprint gate protects the MCP interface. It does not make the Mac a sandbox: a program running as you can still ask the Keychain for the vault key, and macOS then asks you to allow it. With the key in a file, macOS does not ask at all, and the file is encrypted with your password: a program that copies it gets nothing without the password, but can try to guess it offline. scrypt makes each guess slow; a long password, not the minimum 12 characters, is what makes guessing hopeless. While the vault is open the key sits in the memory of the KeyBook process, as in any password manager. The test hook `KEYBOOK_TEST_AUTH` exists in debug builds only.

## Linux

The same CLI and MCP server build on Linux (needs `libdbus-1-dev` and `pkg-config` to compile). The vault key is stored in the Secret Service (GNOME Keyring or KWallet), and the fingerprint gate calls `fprintd-verify`; if either is missing, secrets stay locked. This path is tested in CI but not yet on a real fingerprint reader. The vault lives in `$XDG_DATA_HOME/keybook`.

## Test

`cargo test`

## License

Public domain under the [Unlicense](LICENSE). The word list `assets/eff_large_wordlist.txt` is the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
