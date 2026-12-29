#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test suite for RenkuPasswords with per-case ✓/✗ reporting.

set -euo pipefail

# Use real non-symlink directory on Haiku (avoiding /tmp -> /boot/system/cache/tmp symlink)
WORK="/boot/system/cache/tmp/passwords_e2e"
rm -rf "$WORK" && mkdir -p "$WORK/vaults" "$WORK/ssh" "$WORK/state" "$WORK/agent"
chmod 0700 "$WORK" "$WORK/vaults" "$WORK/ssh" "$WORK/state" "$WORK/agent"

VAULT="$WORK/vaults/Personal.kdbx"
export PW_MASTER="RenkuOS-Master-E2E-Secret!2026"
export PW_WEAK="password123"
export PW_API="cf_live_e2e_token_9876543210"
export PW_TOTP="otpauth://totp/GitHub:alexdev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"

case_cli_generate_and_totp() {
  test -x /boot/system/apps/Passwords
  test -x /boot/system/bin/renku-passwords
  test -x /boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget
  test -x /boot/system/add-ons/RenkuSpotLight/renku-passwords-plugin

  /boot/system/bin/renku-passwords --help
  GEN_PW="$(/boot/system/bin/renku-passwords generate --length 24 --no-ambiguous)"
  test "${#GEN_PW}" -eq 24

  GEN_PHRASE="$(/boot/system/bin/renku-passwords generate --passphrase --words 5)"
  echo "$GEN_PHRASE" | grep -q "-"

  TOTP_OUT="$(/boot/system/bin/renku-passwords totp --uri-env PW_TOTP)"
  echo "$TOTP_OUT" | grep -qE "^[0-9]{6} \([0-9]+s\)$"

  # Raw --uri argv secret must be rejected
  ! /boot/system/bin/renku-passwords totp --uri "$PW_TOTP" >/dev/null 2>&1
}

case_kdbx4_vault_lifecycle_and_audit() {
  /boot/system/bin/renku-passwords init --vault "$VAULT" --password-env PW_MASTER --fast-kdf
  test -f "$VAULT"
  # Verify KDBX 4 magic signature bytes (03 d9 a2 9a 67 fb 4b b5)
  od -An -tx1 -N8 "$VAULT" | tr -d ' \n' | grep -qi "^03d9a29a67fb4bb5"

  # Second init without --force must fail
  ! /boot/system/bin/renku-passwords init --vault "$VAULT" --password-env PW_MASTER --fast-kdf >/dev/null 2>&1

  /boot/system/bin/renku-passwords add --vault "$VAULT" --password-env PW_MASTER \
    --title "GitHub" --user "alexdev" --url "https://github.com" --group "Personal" \
    --totp-env PW_TOTP --generate --notes "Primary RenkuOS maintainer account"

  /boot/system/bin/renku-passwords add --vault "$VAULT" --password-env PW_MASTER \
    --title "Cloudflare" --user "admin@renkuos.org" --url "https://dash.cloudflare.com" \
    --group "RenkuOS Infra" --entry-password-env PW_WEAK --api-token-env PW_API

  LIST_JSON="$(/boot/system/bin/renku-passwords list --vault "$VAULT" --password-env PW_MASTER --json)"
  echo "$LIST_JSON" | grep -q '"GitHub"'
  echo "$LIST_JSON" | grep -q '"Cloudflare"'

  GET_JSON="$(/boot/system/bin/renku-passwords get --vault "$VAULT" --title "GitHub" --password-env PW_MASTER --show-password --json)"
  echo "$GET_JSON" | grep -q '"alexdev"'
  echo "$GET_JSON" | grep -q '"totp"'
  echo "$GET_JSON" | grep -q '"Strong Password"'

  AUDIT_JSON="$(/boot/system/bin/renku-passwords audit --vault "$VAULT" --password-env PW_MASTER --json)"
  echo "$AUDIT_JSON" | grep -q '"weak_count": 1'

  # Wrong master password must be rejected
  export PW_WRONG="totally-wrong-master-password"
  ! /boot/system/bin/renku-passwords list --vault "$VAULT" --password-env PW_WRONG >/dev/null 2>&1
}

case_ed25519_ssh_keygen_export_and_agent() {
  /boot/system/bin/renku-passwords ssh-keygen --vault "$VAULT" --password-env PW_MASTER \
    --title "Build Server SSH" --comment "alex@renkuos" --key-name "id_ed25519_renku"

  /boot/system/bin/renku-passwords ssh-export --vault "$VAULT" --password-env PW_MASTER \
    --title "Build Server SSH" --ssh-dir "$WORK/ssh" --name "id_ed25519_renku"
  test -s "$WORK/ssh/id_ed25519_renku"
  test -s "$WORK/ssh/id_ed25519_renku.pub"
  grep -q "BEGIN OPENSSH PRIVATE KEY" "$WORK/ssh/id_ed25519_renku"
  grep -q "^ssh-ed25519 " "$WORK/ssh/id_ed25519_renku.pub"

  # Path traversal, reserved OpenSSH name, and unconfirmed overwrite must be rejected
  ! /boot/system/bin/renku-passwords ssh-export --vault "$VAULT" --password-env PW_MASTER \
    --title "Build Server SSH" --ssh-dir "$WORK/ssh" --name "../evil" >/dev/null 2>&1
  ! /boot/system/bin/renku-passwords ssh-export --vault "$VAULT" --password-env PW_MASTER \
    --title "Build Server SSH" --ssh-dir "$WORK/ssh" --name "config" >/dev/null 2>&1
  ! /boot/system/bin/renku-passwords ssh-export --vault "$VAULT" --password-env PW_MASTER \
    --title "Build Server SSH" --ssh-dir "$WORK/ssh" --name "id_ed25519_renku" >/dev/null 2>&1

  # Start pure-Rust ssh-agent on 0700 Unix socket, query SSH_AGENTC_REQUEST_IDENTITIES,
  # and verify quick-lock cleanly terminates the agent!
  AGENT_SOCK="$WORK/agent/agent.sock"
  /boot/system/bin/renku-passwords ssh-agent --vault "$VAULT" --password-env PW_MASTER \
    --socket "$AGENT_SOCK" --settings-dir "$WORK/state" < /dev/null > /tmp/pw_agent.log 2>&1 &
  AGENT_PID=$!
  for _ in $(seq 1 25); do
    [ -S "$AGENT_SOCK" ] && break
    sleep 0.2
  done
  test -S "$AGENT_SOCK"

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$AGENT_SOCK" <<'PY'
import socket, struct, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(3.0)
s.connect(sys.argv[1])
# SSH_AGENTC_REQUEST_IDENTITIES (11)
s.sendall(struct.pack(">IB", 1, 11))
hdr = s.recv(4)
assert len(hdr) == 4, "short header"
n = struct.unpack(">I", hdr)[0]
body = b""
while len(body) < n:
    chunk = s.recv(n - len(body))
    assert chunk, "unexpected EOF"
    body += chunk
assert body[0] == 12, f"expected SSH_AGENT_IDENTITIES_ANSWER (12), got {body[0]}"
count = struct.unpack(">I", body[1:5])[0]
assert count == 1, f"expected 1 identity, got {count}"
assert b"ssh-ed25519" in body
s.close()
PY
  fi

  # Quick-lock via CLI must stop the ssh-agent cleanly without kill -9
  /boot/system/bin/renku-passwords lock --settings-dir "$WORK/state"
  for _ in $(seq 1 25); do
    kill -0 "$AGENT_PID" 2>/dev/null || break
    sleep 0.2
  done
  ! kill -0 "$AGENT_PID" 2>/dev/null
  wait "$AGENT_PID" 2>/dev/null || true
}

case_control_center_widget_and_spotlight_plugin() {
  export RENKU_PASSWORDS_NO_LAUNCH=1
  W_LOCKED="$(/boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget --settings-dir "$WORK/state" --render)"
  echo "$W_LOCKED" | grep -q '"id":"renku-passwords"'
  echo "$W_LOCKED" | grep -q '"active":false'

  # Simulate unlocked state and verify Control Center --action toggle immediately locks it
  printf '{"unlocked":true,"active_vault":"Personal","item_count":2,"lock_requested_at":0,"lock_seq":1,"updated_at":1}\n' > "$WORK/state/lock_state.json"
  chmod 0600 "$WORK/state/lock_state.json"
  W_UNLOCKED="$(/boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget --settings-dir "$WORK/state" --render)"
  echo "$W_UNLOCKED" | grep -q '"active":true'
  W_TOGGLED="$(/boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget --settings-dir "$WORK/state" --action toggle)"
  echo "$W_TOGGLED" | grep -q '"active":false'

  # SpotLight plugin search + quick-lock action
  SL_OUT="$(/boot/system/add-ons/RenkuSpotLight/renku-passwords-plugin --settings-dir "$WORK/state" --query "lock passwords")"
  echo "$SL_OUT" | grep -q '"execute_action":"lock-vault"'
  echo "$SL_OUT" | grep -q '"copy_value":'
  EXEC_OUT="$(/boot/system/add-ons/RenkuSpotLight/renku-passwords-plugin --settings-dir "$WORK/state" --execute lock-vault)"
  echo "$EXEC_OUT" | grep -qi "locked"

  ST_JSON="$(/boot/system/bin/renku-passwords status --settings-dir "$WORK/state" --json)"
  echo "$ST_JSON" | grep -q '"unlocked": false'
}

case_headless_gpui_render() {
  /boot/system/apps/Passwords --demo --light --locale en --headless-frames 5
}

case_gui_light_dark_and_locked_screenshots() {
  /boot/system/apps/Passwords --demo --light --locale en < /dev/null > /tmp/pw_light.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15
  sleep 3
  e2e_screenshot passwords_demo_light_en
  kill -0 "$PID"
  e2e_kill_app "apps/Passwords"
  wait "$PID" 2>/dev/null || true

  /boot/system/apps/Passwords --demo --dark --locale fr < /dev/null > /tmp/pw_dark_fr.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15
  sleep 3
  e2e_screenshot passwords_demo_dark_fr
  kill -0 "$PID"
  e2e_kill_app "apps/Passwords"
  wait "$PID" 2>/dev/null || true

  /boot/system/apps/Passwords --locked --vault "$VAULT" --light --locale en < /dev/null > /tmp/pw_locked.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15
  sleep 3
  e2e_screenshot passwords_locked_light_en
  kill -0 "$PID"
  e2e_kill_app "apps/Passwords"
  wait "$PID" 2>/dev/null || true
}

e2e_run "Binaries, CLI --help, CSPRNG password/passphrase & TOTP" case_cli_generate_and_totp
e2e_run "KDBX 4 vault init, CRUD, TOTP, audit & wrong-password rejection" case_kdbx4_vault_lifecycle_and_audit
e2e_run "Ed25519 SSH keygen, 0600 ~/.ssh export & live ssh-agent + quick-lock" case_ed25519_ssh_keygen_export_and_agent
e2e_run "Control Center quick-lock toggle & SpotLight capability plugin" case_control_center_widget_and_spotlight_plugin
e2e_run "Headless GPUI software render (--headless-frames 5)" case_headless_gpui_render
e2e_run "GUI 3-pane Light EN, Dark FR & Locked unlock screen" case_gui_light_dark_and_locked_screenshots
