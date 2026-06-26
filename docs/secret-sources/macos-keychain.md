# macOS Keychain backend for the `command` secret source

This documents how to run a macOS Hermes node with **no plaintext secrets and no
remote-vault dependency**, on top of the existing `secrets.provider: command` source.

It introduces **no new code** — it rides the audited `command` provider and adds a
documented unlock recipe. The keyfile of a key-file-only KeePassXC vault is sealed in
the macOS **login Keychain** (hardware-protected on Apple Silicon, FileVault-backed);
an unlock command releases it just-in-time, dumps the vault as `KEY=value`, and wipes
the released copy.

## Architecture

```
~/secrets/hermes.kdbx     key-file-only KeePassXC vault (a vault-specific keyfile,
                          NOT a copy of any other machine's master keyfile)
login Keychain            base64 of the keyfile, service=kpxc-hermes-keyfile
hermes-unlock-mac.sh      provider command: unseal keyfile -> 0600 temp -> dump -> shred
config.yaml secrets:      provider: command
                          command: bash ~/.hermes/scripts/hermes-unlock-mac.sh
```

The provider contract is unchanged: the command prints `KEY=value` lines on stdout
after `~/.hermes/.env` loads, and is **non-destructive** (only fills vars not already
set). See `agent/secret_sources/command.py`. A reference unlock script lives at
`docs/secret-sources/reference-unlock-mac.sh`.

Only the **read** path is wired. `command_write` / `command_delete` are intentionally
omitted on macOS: a write path would require a released keyfile on disk. Rotate keys
manually with `keepassxc-cli` when needed.

## ⚠ The macOS SSH/GUI boundary (read this first)

**macOS refuses Keychain reads and writes from an SSH session.** `security
add-generic-password` and `security find-generic-password` return *"User interaction
is not allowed"* even when the same user is logged into the GUI — Keychain items are
scoped to the aqua login session and are invisible to SSH. Therefore:

- **Seal the keyfile from `Terminal.app`**, not over SSH.
- When Hermes runs natively in the user's GUI session, the unlock command resolves the
  item fine. An SSH probe that reports *"could not be found"* is hitting the session
  boundary — it is **not** a failure of the seal.

## One-time setup

1. Install KeePassXC: `brew install --cask keepassxc`
   (CLI at `/opt/homebrew/bin/keepassxc-cli`).
2. Create a key-file-only vault and add entries (titles are the env-var names):
   ```bash
   head -c 128 /dev/urandom > keyfile.bin
   keepassxc-cli db-create vault.kdbx --set-key-file keyfile.bin   # NO --set-password
   keepassxc-cli mkdir  --no-password --key-file keyfile.bin vault.kdbx hermes
   printf '%s\n' "$VALUE" | keepassxc-cli add --no-password --key-file keyfile.bin \
       --password-prompt vault.kdbx hermes/MY_API_KEY
   keepassxc-cli ls -R --no-password --key-file keyfile.bin vault.kdbx   # verify (never -q)
   ```
3. **In Terminal.app**, seal the keyfile into the login Keychain and (after keeping an
   offline backup) remove the on-disk plaintext keyfile:
   ```bash
   security add-generic-password -a kpxc -s kpxc-hermes-keyfile \
       -w "$(base64 < keyfile.bin)" -T /opt/homebrew/bin/keepassxc-cli -U
   ```
   `-T <keepassxc-cli>` authorizes that binary for non-interactive reads. `-T ""` makes
   every read prompt and breaks the unlock command.
4. Point Hermes at the unlock command:
   ```yaml
   secrets:
     provider: command
     command: bash ~/.hermes/scripts/hermes-unlock-mac.sh
   ```

## CLI-flag gotchas

- `db-create` takes `--set-key-file` (omit `--set-password` for key-file-only). There
  is **no `--no-password` on `db-create`** — that flag exists only on read/add/show/ls.
- **`mkdir` the group before `add`** — `add grp/ENTRY` fails until the group exists.
- `add --password-prompt` reads the value from **stdin** (there is no `--password-stdin`).
- **Never `ls -q`** — it false-positives. Use `ls -R` and check the entries.
- The Linux snap `keepassxc.cli` is confined (can't see `/tmp`); prefer apt/brew
  `keepassxc-cli` for scratch paths.

## Recovery

The keyfile lives only in the Keychain after sealing. Keep **one offline copy** (e.g.
a USB drive) before removing the on-disk plaintext: if the Keychain item is lost (OS
reinstall, profile reset), that backup is the only way back into the vault. A reference
seal script must therefore **never remove the plaintext keyfile until a fresh-process
Keychain readback succeeds** — verifying in the same shell that wrote the item is a
false positive (cached authorization).
