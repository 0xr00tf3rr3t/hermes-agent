#!/bin/bash
# hermes-unlock-mac.sh — reference unlock command for secrets.provider=command on macOS.
#
# Unseals a KeePassXC keyfile from the login Keychain (hardware-protected on Apple
# Silicon), opens a key-file-only vault, and prints KEY=value lines on stdout for
# Hermes to ingest after ~/.hermes/.env. The cleartext keyfile exists only in a 0600
# temp for the duration of the read, then is wiped.
#
# Prereq: seal the keyfile into the Keychain ONCE from Terminal.app (not SSH):
#   security add-generic-password -a kpxc -s kpxc-hermes-keyfile \
#       -w "$(base64 < keyfile.bin)" -T /opt/homebrew/bin/keepassxc-cli -U
#
# This is a sanitized reference. Adjust DB path to your vault. No real secrets,
# tokens, hostnames, or environment-specific paths appear here.
set -uo pipefail
export PATH="/opt/homebrew/bin:/usr/bin:/bin:$PATH"

DB="$HOME/secrets/hermes.kdbx"          # key-file-only KeePassXC vault
SVC="kpxc-hermes-keyfile"               # Keychain service name used at seal time
ACCT="kpxc"                             # Keychain account name used at seal time
CLI="/opt/homebrew/bin/keepassxc-cli"

umask 077
TMPKEY="$(mktemp "${TMPDIR:-/tmp}/.hmk.XXXXXX")"
cleanup() { rm -P "$TMPKEY" 2>/dev/null || rm -f "$TMPKEY"; }
trap cleanup EXIT

# 1. Release the sealed keyfile from the Keychain to a transient 0600 temp file.
if ! security find-generic-password -a "$ACCT" -s "$SVC" -w 2>/dev/null \
        | base64 -D > "$TMPKEY" 2>/dev/null; then
  echo "hermes-unlock-mac: could not read sealed keyfile from Keychain (svc=$SVC)." >&2
  echo "  Seal it once from Terminal.app; Keychain is unreadable over SSH." >&2
  exit 1
fi
[ -s "$TMPKEY" ] || { echo "hermes-unlock-mac: released keyfile is empty" >&2; exit 1; }

# 2. Emit every entry under hermes/ as KEY=value (title = env var name, Password = value).
ENTRIES="$("$CLI" ls -R --no-password --key-file "$TMPKEY" "$DB" 2>/dev/null \
            | sed -n 's#^  \([A-Z0-9_]*\)$#\1#p')"
[ -n "$ENTRIES" ] || { echo "hermes-unlock-mac: no entries (vault/keyfile mismatch?)" >&2; exit 1; }

while IFS= read -r name; do
  [ -n "$name" ] || continue
  val="$("$CLI" show --no-password --key-file "$TMPKEY" -s -a Password "$DB" "hermes/$name" 2>/dev/null)"
  [ -n "$val" ] && printf '%s=%s\n' "$name" "$val"
done <<< "$ENTRIES"
