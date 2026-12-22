<p align="center"><img src="docs/hero.svg" alt="KeyBook: passwords for people who trade." width="100%"></p>

# keybook-core: the vault behind KeyBook

[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](LICENSE)
[![Version](https://img.shields.io/github/v/tag/suenot/keybook-core?label=version&color=b9f34c)](CHANGELOG.md)
[![Site](https://img.shields.io/badge/site-keybook.marketmaker.cc-black)](https://keybook.marketmaker.cc)

The Rust library and `keybook` command-line tool under [KeyBook](https://keybook.marketmaker.cc), a password and secrets manager for traders: encrypted entries, TOTP codes, importers for browsers and other managers, and an MCP server that releases secrets to agents only after Touch ID, asked as often as you choose. The Mac app is [keybook-app](https://github.com/suenot/keybook-app).

**[Website](https://keybook.marketmaker.cc)** | **[Mac app](https://github.com/suenot/keybook-app)** | **[Changelog](CHANGELOG.md)** | **[Telegram](https://t.me/suenot)**

## Design

- Entries (logins and notes) are JSON blobs, age-encrypted and stored by [fnox](https://github.com/jdx/fnox) under keys `KB_<id>`. Nothing readable sits in `fnox.toml`: names, URLs and usernames are encrypted too.
- The age private key lives in the macOS Keychain (service `cc.marketmaker.keybook`) or, if you choose, in the file `~/.config/keybook/identity.age` locked with your password (mode 0600, folder 0700), never inside the vault folder. The file is a standard age file with a passphrase (scrypt, work factor 18), the format `age -p` writes, so `age -d` and `rage -d` open it too. The password needs at least 12 characters. `keybook key-store` shows where the key is; `keybook key-store file` and `keybook key-store keychain` move it (copy, read back and compare, then remove the old copy); `keybook key-password` changes the password. With the key in the file, a command asks for the password in the terminal and an agent brings up a system password dialog; how often is up to the [protection mode](#how-often-it-asks). The key file, when present, is what KeyBook uses, so the app, the CLI and the MCP server always agree. A key file that version 0.10.0 left unencrypted (`identity.txt`) still opens; `keybook key-store file` encrypts it and removes the plain copy. `keybook recovery-key` prints the key for an offline backup, after a fingerprint. `keybook backup` copies the vault file (entries stay encrypted), by hand or [by itself](#backups), and `keybook restore` puts the key back from the recovery key; a key already in its place is renamed, never deleted.
- fnox runs isolated (`FNOX_CONFIG_DIR` inside the vault, cleared environment), so the user's own fnox setup is untouched. Values reach fnox through stdin only.
- Timestamps are integer microseconds (`*_us`).

## How often it asks

You choose the protection mode, in the app's Settings or with `keybook protection`:

| Mode | Password (key in a file) | Fingerprint |
|---|---|---|
| `manual` | every agent session and every command | every secret, every time |
| `balanced` | once in 24 hours | every secret, every time |
| `auto` | once in 24 hours | once in 24 hours for each secret and each program |
| `custom` | your own period | your own period |

```sh
keybook protection                                      # what is set now
keybook protection auto
keybook protection custom --password restart --fingerprint 1h   # every, 1h, 8h, 24h, restart
keybook lock                                            # forget the key and every confirmation now
```

- A new vault starts in `balanced`. A vault made before version 0.15.0 stays in `manual` until you choose.
- A period counts from the confirmation and is not extended by use. A restart of the computer ends every period.
- One secret is one field of one entry: a confirmed password does not open the one-time code next to it.
- One program is the first real program above the request; shells, interpreters and KeyBook itself are passed over. All sessions of Claude Code are one program, everything you run in your terminal is another. On macOS a program is known by its signature, without one (and on Linux) by its path and hash. When it cannot be told, for example under cron, nothing is remembered.
- With the key in the Keychain there is no password, so only the fingerprint column counts.
- Always asks for a fingerprint, in every mode: an export, the recovery key, a mode that asks less, another place for the backups.
- The mode is in `protection.json` in the vault folder, signed with the vault key. A missing or changed file means `manual`. Agents cannot change the mode.

Behind this is one background process per user, `keybook agent` (the idea of ssh-agent). It starts by itself, listens on a unix socket in the vault folder that only you can open (mode 0600), keeps the key and the confirmations in memory only and shows the prompts. Commands and MCP servers get single secrets from it, not the key; the key goes only to KeyBook's own app and to `import`, `export`, `rm`, `scrub-urls` and `recovery-key`. An update of KeyBook replaces it, so the password is asked once more. With nothing to keep it ends after ten minutes.

## Backups

KeyBook copies the vault by itself, to a folder (an external drive, Dropbox, iCloud Drive), to a bucket of an S3-compatible storage (Cloudflare R2, AWS, Backblaze B2, MinIO), or to both. Turn it on in the app under Settings, Backup, or here:

```sh
keybook backup target --folder ~/Dropbox/KeyBook
keybook backup target --bucket https://<account>.r2.cloudflarestorage.com/<bucket> --key "R2 backups"
keybook backup status                             # where the copies go and how the last ones went
keybook backup now                                # do not wait
keybook backup target --no-bucket                 # stop; the copies made so far stay
```

- A copy is the vault file as it is: every entry encrypted, no key inside. The storage sees only ciphertext. The copies go straight from your computer to the storage, no server of ours is in between.
- **The copies open only with the recovery key** (`keybook recovery-key`), so the first place asks you to type it once. Keep it outside KeyBook, and for a bucket keep the way into the storage account (password, 2FA backup codes) outside KeyBook too: when this computer is lost, a login that is only in the vault cannot open the storage that holds the vault.
- When: 10 minutes after the last change, at most once an hour, and once in 5 days even without changes. A failed copy is tried again after 15 minutes. After 7 days without a good copy `keybook status` says so.
- A copy needs the agent running, and a bucket needs the vault open, because its key is an entry of the vault. While the vault is locked, the copy to the bucket waits for the next time you open it; the copy to the folder does not wait.
- Names carry the date (`keybook-<vault>-20261222T021530Z.toml`) and nothing is written over. Every copy stays 31 days, then the newest one of each month. Old copies are removed only after a new one has arrived, and the newest is never removed. Files with other names are not touched.
- The first copy to a place is read back, compared, decrypted and its entries are counted.
- `--key` names the entry with the key of the storage: the access key ID is its username, the secret access key its password. If the two are entries of their own, add `--secret`. For Cloudflare R2 make an API token with "Object Read & Write" for this one bucket.
- The settings are in `backup.json` in the vault folder, signed with the vault key: a program that changes the file cannot send copies, or an entry of yours, to a bucket of its own. Agents cannot change them over MCP.
- To get the vault back: download a copy, then `keybook restore --from <copy>` with the recovery key, or the first screen of the app.

## CLI

```sh
keybook init                      # create vault + identity
keybook import export.csv          # any supported file, prints counters only
keybook list                      # id, kind, folder, name (no secrets)
keybook rm <id>
keybook scrub-urls [--dry-run]    # move tokens in urls into the notes; prints ids, names, counters
keybook generate                  # a new password, see "Password generator"
keybook status
keybook protection [mode]         # how often KeyBook asks, see above
keybook lock                      # forget the open key and every confirmation
keybook recovery-key              # the key for a paper copy, keep it offline (Touch ID)
keybook backup ~/Backups          # copy of the vault, still encrypted, no key inside
keybook backup status             # the automatic copies, also: now, target; see "Backups"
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

Each run asks for a fingerprint that names the variables and the command (in `auto`, only for variables this program did not get in the last 24 hours), and writes a line to the audit log (`keybook audit`): names and command, never a value. A missing name fails before the prompt and names what is missing. When two entries in the folder share a name, the newer one wins. `keybook env` refuses to print to a terminal, so the values do not land in scrollback by accident. `exec` replaces itself with the command, so its exit code is the command's.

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
- `get_secret` (password, totp_code, totp_secret, notes): the user confirms with **Touch ID** on the Mac; the prompt shows the program, the agent's stated reason and, when the answer will be remembered, for how long. In `manual` and `balanced` this happens every time, in `auto` once in 24 hours for each secret and program. Biometrics only, no password fallback. No fingerprint, no value.
- Key in a password-locked file: a `find_entries` or `get_secret` that finds the vault closed opens a system password dialog (`osascript` on macOS, `zenity` on Linux). Cancel, five minutes without an answer or three wrong passwords refuse the call; the audit log records an `unlock` event, never the password.
- `generate_password`: a new password, passphrase, PIN, key, RSA key pair or wallet recovery phrase with its strength in bits (arguments as in `keybook generate`). It reads nothing from the vault, so no fingerprint; the audit log records the call, never the value.
- Three refused requests in a row pause all questions for five minutes, for every program together; prompts are at least two seconds apart.
- `keybook audit` shows the access log (`audit.log` in the vault folder: time in µs, client, program, entry id, field, result, reason; never a value). A release after a question is `granted`, one without a question is `remembered`.

Limits, plainly: the fingerprint gate protects the MCP interface and the commands. It does not make the Mac a sandbox: a program running as you can still ask the Keychain for the vault key, and macOS then asks you to allow it. It can also start a program you have confirmed and ask through it, so in `auto` malware could read, without a question, the secrets that program got in the last 24 hours; `manual` and `balanced` ask each time. With the key in a file, macOS does not ask at all, and the file is encrypted with your password: a program that copies it gets nothing without the password, but can try to guess it offline. scrypt makes each guess slow; a long password, not the minimum 12 characters, is what makes guessing hopeless. While the vault is open the key sits in the memory of the KeyBook agent process, as in any password manager; `keybook lock` clears it. The test hook `KEYBOOK_TEST_AUTH` exists in debug builds only.

## Linux

The same CLI and MCP server build on Linux (needs `libdbus-1-dev` and `pkg-config` to compile). The vault key is stored in the Secret Service (GNOME Keyring or KWallet), and the fingerprint gate calls `fprintd-verify`; if either is missing, secrets stay locked. Without a reader, commands that need the whole vault take the password instead when the key is in a file. This path is tested in CI but not yet on a real fingerprint reader. The vault lives in `$XDG_DATA_HOME/keybook`.

## Test

`cargo test`: unit tests, and the real agent with its socket in a throwaway vault (a pretended finger, fnox and S3 storage, debug builds only). Your own vault is not touched.

## License

Public domain under the [Unlicense](LICENSE). The word list `assets/eff_large_wordlist.txt` is the [EFF Large Wordlist](https://www.eff.org/dice) by the Electronic Frontier Foundation, licensed under [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/).
