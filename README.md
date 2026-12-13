# keybook-core

Vault core of KeyBook (password and secrets manager for traders and algo traders).

- Entries (logins and notes) are JSON blobs, age-encrypted and stored by [fnox](https://github.com/jdx/fnox) under keys `KB_<id>`. Nothing readable sits in `fnox.toml`: names, URLs and usernames are encrypted too.
- The age private key lives in the macOS Keychain (service `cc.marketmaker.keybook`), never next to the vault. `keybook recovery-key` prints it for an offline backup.
- fnox runs isolated (`FNOX_CONFIG_DIR` inside the vault, cleared environment), so the user's own fnox setup is untouched. Values reach fnox through stdin only.
- Timestamps are integer microseconds (`*_us`).

## CLI

```sh
keybook init                      # create vault + identity
keybook import-lastpass export.csv # prints counters only
keybook list                      # id, kind, folder, name (no secrets)
keybook rm <id>
keybook status
keybook recovery-key
```

Env: `KEYBOOK_HOME` (vault dir, default `~/Library/Application Support/KeyBook`), `KEYBOOK_FNOX` (fnox binary), `KEYBOOK_IDENTITY_FILE` (file identity store, tests only).

## Test

`cargo test`
