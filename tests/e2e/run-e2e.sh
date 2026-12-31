#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test suite for RenkuPasswords (10 cases) with per-case ✓/✗ reporting:
#   1. Binaries, CLI --help, CSPRNG password/passphrase & TOTP (+ raw-arg rejection)
#   2. KDBX 4 vault init, CRUD, TOTP, audit & wrong-password rejection
#   3. KeePassXC 2.7 KDBX 4 interop fixture (<History>, AES-256-CBC, CDATA, Recycle Bin)
#   4. Ed25519 SSH keygen, 0600 ~/.ssh export, live ssh-agent SIGN_REQUEST (RFC 8032) & quick-lock
#   5. Control Center quick-lock toggle & SpotLight capability plugin
#   6. Headless GPUI software render (--headless-frames 5)
#   7. GUI 3-pane Light EN, Dark FR & Locked unlock screen screenshots
#   8. Interactive GUI unlock (wrong-password error -> unlock), Generator/Audit modals & New Item CRUD
#   9. Live GUI hey COPY -> clipboard -> Control Center quick-lock -> GUI lock & clipboard wipe
#  10. Interactive GUI filters (2FA/SSH/API), Edit, Soft Delete -> Restore & ConfirmPurge KDBX persistence

set -euo pipefail

# Use real non-symlink directory on Haiku (avoiding /tmp -> /boot/system/cache/tmp symlink)
WORK="/boot/system/cache/tmp/passwords_e2e"
rm -rf "$WORK" && mkdir -p "$WORK/vaults" "$WORK/ssh" "$WORK/state" "$WORK/agent" "$WORK/markers"
chmod 0700 "$WORK" "$WORK/vaults" "$WORK/ssh" "$WORK/state" "$WORK/agent" "$WORK/markers"

VAULT="$WORK/vaults/Personal.kdbx"
INTEROP_VAULT="$WORK/vaults/keepassxc_interop.kdbx"
SIG="application/x-vnd.RenkuOS-Passwords"

export PW_MASTER="RenkuOS-Master-E2E-Secret!2026"
export PW_WRONG="totally-wrong-master-password"
export PW_WEAK="password123"
export PW_API="cf_live_e2e_token_9876543210"
export PW_TOTP="otpauth://totp/GitHub:alexdev?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
export PW_INTEROP="KeePassXC-Interop-Test!2026"

wait_marker() {
  local m="$1" timeout="${2:-20}"
  for _ in $(seq 1 "$((timeout * 5))"); do
    [ -s "$m" ] && return 0
    sleep 0.2
  done
  echo "Timed out waiting for marker: $m" >&2
  return 1
}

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
  ! /boot/system/bin/renku-passwords list --vault "$VAULT" --password-env PW_WRONG >/dev/null 2>&1
}

case_keepassxc_kdbx4_interop_fixture() {
  # Exact base64 of tests/fixtures/keepassxc_interop.kdbx (verified in CI against fixture file)
  base64 -d <<'KEEPASSXC_FIXTURE_B64' > "$INTEROP_VAULT"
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
KEEPASSXC_FIXTURE_B64
  chmod 0600 "$INTEROP_VAULT"

  LIST_JSON="$(/boot/system/bin/renku-passwords list --vault "$INTEROP_VAULT" --password-env PW_INTEROP --json)"
  echo "$LIST_JSON" | grep -q '"GitLab Enterprise"'
  echo "$LIST_JSON" | grep -q '"Production DB"'
  # Recycle Bin entry must not appear in active list
  ! echo "$LIST_JSON" | grep -q '"Archived CI Token"'

  GL_JSON="$(/boot/system/bin/renku-passwords get --vault "$INTEROP_VAULT" --title "GitLab Enterprise" --password-env PW_INTEROP --show-password --json)"
  echo "$GL_JSON" | grep -q 'alice+ops@example.org'
  echo "$GL_JSON" | grep -q 'GitLab&Pass<2026>'
  echo "$GL_JSON" | grep -q 'Team notes with <tags>'

  # Production DB follows 2 <History> Protected="True" entries -> proves ChaCha20 inner stream sync on Haiku
  DB_JSON="$(/boot/system/bin/renku-passwords get --vault "$INTEROP_VAULT" --title "Production DB" --password-env PW_INTEROP --show-password --json)"
  echo "$DB_JSON" | grep -q 'ProdDB#ChaCha-Sync-Verified!99'
  echo "$DB_JSON" | grep -q 'db_live_interop_token_771122'
  echo "$DB_JSON" | grep -q '"totp"'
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

  # Start pure-Rust ssh-agent on 0700 Unix socket, test REQUEST_IDENTITIES + SIGN_REQUEST
  # with independent RFC 8032 Ed25519 signature verification, plus ssh-add -L if present.
  AGENT_SOCK="$WORK/agent/agent.sock"
  /boot/system/bin/renku-passwords ssh-agent --vault "$VAULT" --password-env PW_MASTER \
    --socket "$AGENT_SOCK" --settings-dir "$WORK/state" < /dev/null > /tmp/pw_agent.log 2>&1 &
  AGENT_PID=$!
  for _ in $(seq 1 25); do
    [ -S "$AGENT_SOCK" ] && break
    sleep 0.2
  done
  test -S "$AGENT_SOCK"

  if command -v ssh-add >/dev/null 2>&1; then
    SSH_AUTH_SOCK="$AGENT_SOCK" ssh-add -L | grep -q "^ssh-ed25519 "
  fi

  # Verify REQUEST_IDENTITIES + SIGN_REQUEST + Ed25519 signature natively (zero Python dependency)
  /boot/system/bin/renku-passwords ssh-agent-verify --socket "$AGENT_SOCK"

  # Quick-lock via CLI must stop the ssh-agent cleanly without kill -9
  /boot/system/bin/renku-passwords lock --settings-dir "$WORK/state"
  for _ in $(seq 1 25); do
    kill -0 "$AGENT_PID" 2>/dev/null || break
    sleep 0.2
  done
  ! kill -0 "$AGENT_PID" 2>/dev/null
  wait "$AGENT_PID" 2>/dev/null || true
}

case_secret_store_daemon_and_lock() {
  local SEC_SOCK="$WORK/secrets.sock"
  rm -f "$SEC_SOCK"
  /boot/system/bin/renku-passwords secret-daemon \
    --vault "$VAULT" --socket "$SEC_SOCK" --settings-dir "$WORK/state" \
    --password-env PW_MASTER > /tmp/pw_secret_daemon.log 2>&1 &
  local DAEMON_PID=$!
  for _ in $(seq 1 30); do
    test -S "$SEC_SOCK" && break
    sleep 0.2
  done
  test -S "$SEC_SOCK"

  ST_OUT="$(/boot/system/bin/renku-passwords secret-status --socket "$SEC_SOCK" --json)"
  echo "$ST_OUT" | grep -q '"unlocked": true'

  # Quick-lock via CLI must stop the secret daemon cleanly and remove its socket
  /boot/system/bin/renku-passwords lock --settings-dir "$WORK/state"
  for _ in $(seq 1 25); do
    kill -0 "$DAEMON_PID" 2>/dev/null || break
    sleep 0.2
  done
  ! kill -0 "$DAEMON_PID" 2>/dev/null
  wait "$DAEMON_PID" 2>/dev/null || true
  test ! -e "$SEC_SOCK"
}

case_persistent_daemon_quick_pin_and_unlock_prompt() {
  export PW_PIN="246810"
  export PW_BAD_PIN="999999"
  /boot/system/bin/renku-passwords set-pin --fast-kdf \
    --vault "$VAULT" --password-env PW_MASTER --pin-env PW_PIN --settings-dir "$WORK/state"
  /boot/system/bin/renku-passwords app-allow --app "RenkuCalendar" --settings-dir "$WORK/state"

  local PERS_SOCK="$WORK/secrets_persistent.sock"
  rm -f "$PERS_SOCK"
  /boot/system/bin/renku-passwords secret-daemon --persistent \
    --vault "$VAULT" --socket "$PERS_SOCK" --settings-dir "$WORK/state" \
    < /dev/null > /tmp/pw_secret_persistent.log 2>&1 &
  local PERS_PID=$!
  for _ in $(seq 1 30); do
    test -S "$PERS_SOCK" && break
    sleep 0.2
  done
  test -S "$PERS_SOCK"

  # 1. Persistent daemon boots locked with Quick PIN enabled
  PST_LOCKED="$(/boot/system/bin/renku-passwords secret-status --socket "$PERS_SOCK" --json)"
  echo "$PST_LOCKED" | grep -q '"unlocked": false'
  echo "$PST_LOCKED" | grep -q '"pin_configured": true'

  # 2. Wrong Quick PIN is rejected; valid Quick PIN unlocks the daemon in RAM
  ! /boot/system/bin/renku-passwords secret-unlock --socket "$PERS_SOCK" --pin-env PW_BAD_PIN >/dev/null 2>&1
  /boot/system/bin/renku-passwords secret-unlock --socket "$PERS_SOCK" --pin-env PW_PIN
  PST_UNLOCKED="$(/boot/system/bin/renku-passwords secret-status --socket "$PERS_SOCK" --json)"
  echo "$PST_UNLOCKED" | grep -q '"unlocked": true'

  # 3. Lock in place -> daemon stays alive and transitions cleanly to locked
  /boot/system/bin/renku-passwords secret-lock --socket "$PERS_SOCK"
  kill -0 "$PERS_PID"
  PST_RELOCKED="$(/boot/system/bin/renku-passwords secret-status --socket "$PERS_SOCK" --json)"
  echo "$PST_RELOCKED" | grep -q '"unlocked": false'

  # 4. Compact on-demand Unlock & App-Approval prompt: headless + live screenshot
  RENKU_PASSWORDS_SOCKET="$PERS_SOCK" /boot/system/apps/Passwords \
    --unlock-prompt --for-app RenkuCalendar --vault "$VAULT" --settings-dir "$WORK/state" \
    --light --locale en --headless-frames 2 || true

  RENKU_PASSWORDS_SOCKET="$PERS_SOCK" /boot/system/apps/Passwords \
    --unlock-prompt --for-app RenkuCalendar --vault "$VAULT" --settings-dir "$WORK/state" \
    --light --locale en < /dev/null > /tmp/pw_unlock_prompt.log 2>&1 &
  local PROMPT_PID=$!
  e2e_wait_proc "apps/Passwords" 15
  sleep 2
  e2e_screenshot passwords_unlock_prompt_pin
  e2e_kill_app "apps/Passwords"
  wait "$PROMPT_PID" 2>/dev/null || true

  kill "$PERS_PID" 2>/dev/null || true
  wait "$PERS_PID" 2>/dev/null || true
  rm -f "$PERS_SOCK"

  /boot/system/bin/renku-passwords remove-pin --settings-dir "$WORK/state"
  /boot/system/bin/renku-passwords app-revoke --app "RenkuCalendar" --settings-dir "$WORK/state"
}

case_control_center_widget_and_spotlight_plugin() {
  export RENKU_PASSWORDS_NO_LAUNCH=1
  W_LOCKED="$(/boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget --settings-dir "$WORK/state" --render)"
  echo "$W_LOCKED" | grep -q '"id":"renku-passwords"'
  echo "$W_LOCKED" | grep -q '"active":false'

  # Simulate unlocked state and verify Control Center --action toggle immediately locks it
  printf '{"unlocked":true,"active_vault":"Personal","item_count":3,"lock_requested_at":0,"lock_seq":1,"updated_at":1}\n' > "$WORK/state/lock_state.json"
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
  /boot/system/apps/Passwords --demo --light --locale en --settings-dir "$WORK/state" < /dev/null > /tmp/pw_light.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15
  sleep 3
  e2e_screenshot passwords_demo_light_en
  kill -0 "$PID"
  e2e_kill_app "apps/Passwords"
  wait "$PID" 2>/dev/null || true

  /boot/system/apps/Passwords --demo --dark --locale fr --settings-dir "$WORK/state" < /dev/null > /tmp/pw_dark_fr.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15
  sleep 3
  e2e_screenshot passwords_demo_dark_fr
  kill -0 "$PID"
  e2e_kill_app "apps/Passwords"
  wait "$PID" 2>/dev/null || true

  /boot/system/apps/Passwords --locked --vault "$VAULT" --light --locale en --settings-dir "$WORK/state" < /dev/null > /tmp/pw_locked.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15
  sleep 3
  e2e_screenshot passwords_locked_light_en
  kill -0 "$PID"
  e2e_kill_app "apps/Passwords"
  wait "$PID" 2>/dev/null || true
}

case_interactive_gui_unlock_modals_and_crud() {
  local ACTIONS="$WORK/markers/gui_crud.actions"
  rm -f "$WORK/markers"/m_*.txt
  cat > "$ACTIONS" <<EOF
sleep 1200
type_env PW_WRONG
key enter
sleep 300
marker $WORK/markers/m_wrong.txt
sleep 1800
clear
type_env PW_MASTER
key enter
sleep 400
marker $WORK/markers/m_unlocked.txt
sleep 1800
cmd gen
sleep 300
marker $WORK/markers/m_gen.txt
sleep 1800
key escape
cmd audit
sleep 300
marker $WORK/markers/m_audit.txt
sleep 1800
key escape
cmd new
type Renku GUI E2E Entry
key tab
type gui-user@renkuos.org
key tab
key tab
type https://e2e.renkuos.org
sleep 300
marker $WORK/markers/m_new_open.txt
sleep 1800
key enter
sleep 500
marker $WORK/markers/m_saved.txt
sleep 500
cmd quit
EOF

  /boot/system/apps/Passwords --locked --vault "$VAULT" --light --locale en \
    --settings-dir "$WORK/state" --e2e-actions "$ACTIONS" \
    < /dev/null > /tmp/pw_gui_crud.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15

  # 1. Wrong password shows error banner on Unlock screen
  wait_marker "$WORK/markers/m_wrong.txt" 20
  grep -q "unlocked=false" "$WORK/markers/m_wrong.txt"
  grep -q "err=true" "$WORK/markers/m_wrong.txt"
  e2e_screenshot passwords_wrong_pass

  # 2. Correct master password unlocks real KDBX 4 vault (3 CLI-created entries)
  wait_marker "$WORK/markers/m_unlocked.txt" 20
  grep -q "unlocked=true" "$WORK/markers/m_unlocked.txt"
  grep -q "entries=3" "$WORK/markers/m_unlocked.txt"
  e2e_screenshot passwords_unlocked_real

  # 3. Password Generator modal
  wait_marker "$WORK/markers/m_gen.txt" 20
  grep -q "modal=generator" "$WORK/markers/m_gen.txt"
  e2e_screenshot passwords_modal_generator

  # 4. Security Audit modal
  wait_marker "$WORK/markers/m_audit.txt" 20
  grep -q "modal=audit" "$WORK/markers/m_audit.txt"
  e2e_screenshot passwords_modal_audit

  # 5. New Item modal filled & persisted to KDBX 4 on disk
  wait_marker "$WORK/markers/m_new_open.txt" 20
  grep -q "modal=edit_item" "$WORK/markers/m_new_open.txt"
  e2e_screenshot passwords_modal_new_item

  wait_marker "$WORK/markers/m_saved.txt" 20
  grep -q "entries=4" "$WORK/markers/m_saved.txt"
  grep -q "modal=none" "$WORK/markers/m_saved.txt"

  wait "$PID" 2>/dev/null || true

  # Verify GUI-created entry was persisted in KDBX 4 on disk!
  AFTER_JSON="$(/boot/system/bin/renku-passwords list --vault "$VAULT" --password-env PW_MASTER --json)"
  echo "$AFTER_JSON" | grep -q '"Renku GUI E2E Entry"'
  echo "$AFTER_JSON" | grep -q 'gui-user@renkuos.org'
}

case_live_gui_hey_copy_and_control_center_quick_lock_wipe() {
  export RENKU_PASSWORDS_NO_LAUNCH=1
  local ACTIONS="$WORK/markers/gui_lock.actions"
  rm -f "$WORK/markers"/m_lock_*.txt
  cat > "$ACTIONS" <<EOF
sleep 1200
type_env PW_MASTER
key enter
sleep 400
marker $WORK/markers/m_lock_unlocked.txt
wait_locked 12000
sleep 300
marker $WORK/markers/m_lock_locked.txt
sleep 1200
cmd quit
EOF

  clipboard -r >/dev/null 2>&1 || true
  /boot/system/apps/Passwords --locked --vault "$VAULT" --light --locale en \
    --settings-dir "$WORK/state" --e2e-actions "$ACTIONS" \
    < /dev/null > /tmp/pw_gui_lock.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15

  wait_marker "$WORK/markers/m_lock_unlocked.txt" 20
  grep -q "unlocked=true" "$WORK/markers/m_lock_unlocked.txt"

  # Expected first entry (GitHub) password from KDBX 4 vault (pure POSIX sed, zero python3)
  EXPECTED_PW="$(/boot/system/bin/renku-passwords get --vault "$VAULT" --title "GitHub" --password-env PW_MASTER --show-password | sed -n 's/^Password: //p')"
  if [ -z "$EXPECTED_PW" ]; then
    echo "Case 9 fail: EXPECTED_PW empty" >&2
    return 1
  fi

  # Ensure Passwords window is active, then send native Haiku B_COPY via hey.
  # Note: RenkuSurfaceView handles B_COPY without a scripting reply, so hey exits non-zero (|| true).
  hey "$SIG" set Active of Window 0 to true >/dev/null 2>&1 || true
  sleep 0.2
  hey "$SIG" let View 0 of Window 0 do COPY >/dev/null 2>&1 || true
  CLIP_BEFORE=""
  for _ in $(seq 1 15); do
    CLIP_BEFORE="$(clipboard -p 2>/dev/null || true)"
    [ -n "$CLIP_BEFORE" ] && break
    sleep 0.2
  done
  if [ "$CLIP_BEFORE" != "$EXPECTED_PW" ]; then
    echo "Case 9 fail: clipboard mismatch after hey COPY (clip_len=${#CLIP_BEFORE}, expected_len=${#EXPECTED_PW})" >&2
    return 1
  fi

  # Trigger Control Center quick-lock widget -> must lock live GUI AND wipe be_clipboard!
  W_OUT="$(/boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget --settings-dir "$WORK/state" --action toggle)"
  if ! echo "$W_OUT" | grep -q '"active":false'; then
    echo "Case 9 fail: widget toggle did not report active=false: $W_OUT" >&2
    return 1
  fi

  wait_marker "$WORK/markers/m_lock_locked.txt" 15
  if ! grep -q "unlocked=false" "$WORK/markers/m_lock_locked.txt"; then
    echo "Case 9 fail: GUI did not report unlocked=false: $(cat "$WORK/markers/m_lock_locked.txt")" >&2
    return 1
  fi

  CLIP_AFTER="$(clipboard -p 2>/dev/null || true)"
  if [ -n "$CLIP_AFTER" ]; then
    echo "Case 9 fail: clipboard was not cleared after quick-lock (remaining_len=${#CLIP_AFTER})" >&2
    return 1
  fi

  wait "$PID" 2>/dev/null || true
}

case_interactive_gui_edit_filters_restore_and_confirm_purge() {
  local ACTIONS="$WORK/markers/gui_lifecycle.actions"
  rm -f "$WORK/markers"/m10_*.txt
  cat > "$ACTIONS" <<EOF
sleep 1200
type_env PW_MASTER
key enter
sleep 400
marker $WORK/markers/m10_unlocked.txt
cmd filter-totp
sleep 200
marker $WORK/markers/m10_totp.txt
cmd filter-ssh
sleep 200
marker $WORK/markers/m10_ssh.txt
cmd filter-api
sleep 200
marker $WORK/markers/m10_api.txt
cmd filter-all
sleep 200
cmd new
type E2E Lifecycle Item
key enter
sleep 400
cmd edit
clear
type E2E Edited Item
key enter
sleep 400
marker $WORK/markers/m10_edited.txt
cmd delete
sleep 300
cmd filter-deleted
sleep 300
marker $WORK/markers/m10_in_trash.txt
cmd restore
sleep 400
marker $WORK/markers/m10_restored.txt
cmd filter-all
sleep 200
cmd new
type E2E Purge Target
key enter
sleep 400
cmd delete
sleep 300
cmd filter-deleted
sleep 300
cmd purge
sleep 300
marker $WORK/markers/m10_purge_modal.txt
sleep 1200
key escape
sleep 300
marker $WORK/markers/m10_purge_cancelled.txt
cmd purge
sleep 300
key enter
sleep 400
marker $WORK/markers/m10_purged.txt
cmd quit
EOF

  /boot/system/apps/Passwords --locked --vault "$VAULT" --light --locale en \
    --settings-dir "$WORK/state" --e2e-actions "$ACTIONS" \
    < /dev/null > /tmp/pw_gui_lifecycle.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15

  wait_marker "$WORK/markers/m10_unlocked.txt" 20
  grep -q "unlocked=true" "$WORK/markers/m10_unlocked.txt"
  grep -q "entries=4" "$WORK/markers/m10_unlocked.txt"

  wait_marker "$WORK/markers/m10_totp.txt" 20
  grep -q "visible=1" "$WORK/markers/m10_totp.txt"

  wait_marker "$WORK/markers/m10_ssh.txt" 20
  grep -q "visible=1" "$WORK/markers/m10_ssh.txt"

  wait_marker "$WORK/markers/m10_api.txt" 20
  grep -q "visible=1" "$WORK/markers/m10_api.txt"

  wait_marker "$WORK/markers/m10_edited.txt" 20
  grep -q "entries=5" "$WORK/markers/m10_edited.txt"
  grep -q "modal=none" "$WORK/markers/m10_edited.txt"

  wait_marker "$WORK/markers/m10_in_trash.txt" 20
  grep -q "entries=4" "$WORK/markers/m10_in_trash.txt"
  grep -q "deleted=1" "$WORK/markers/m10_in_trash.txt"
  grep -q "visible=1" "$WORK/markers/m10_in_trash.txt"

  wait_marker "$WORK/markers/m10_restored.txt" 20
  grep -q "entries=5" "$WORK/markers/m10_restored.txt"
  grep -q "deleted=0" "$WORK/markers/m10_restored.txt"

  wait_marker "$WORK/markers/m10_purge_modal.txt" 20
  grep -q "modal=confirm_purge" "$WORK/markers/m10_purge_modal.txt"
  grep -q "deleted=1" "$WORK/markers/m10_purge_modal.txt"
  e2e_screenshot passwords_modal_confirm_purge

  wait_marker "$WORK/markers/m10_purge_cancelled.txt" 20
  grep -q "modal=none" "$WORK/markers/m10_purge_cancelled.txt"
  grep -q "deleted=1" "$WORK/markers/m10_purge_cancelled.txt"

  wait_marker "$WORK/markers/m10_purged.txt" 20
  grep -q "modal=none" "$WORK/markers/m10_purged.txt"
  grep -q "deleted=0" "$WORK/markers/m10_purged.txt"
  grep -q "entries=5" "$WORK/markers/m10_purged.txt"

  wait "$PID" 2>/dev/null || true

  # Verify KDBX 4 disk persistence via renku-passwords list:
  # Edited & restored entry exists; old pre-edit title & purged target do not!
  FINAL_JSON="$(/boot/system/bin/renku-passwords list --vault "$VAULT" --password-env PW_MASTER --json)"
  echo "$FINAL_JSON" | grep -q '"E2E Edited Item"'
  ! echo "$FINAL_JSON" | grep -q '"E2E Lifecycle Item"'
  ! echo "$FINAL_JSON" | grep -q '"E2E Purge Target"'
}

e2e_run "Binaries, CLI --help, CSPRNG password/passphrase & TOTP" case_cli_generate_and_totp
e2e_run "KDBX 4 vault init, CRUD, TOTP, audit & wrong-password rejection" case_kdbx4_vault_lifecycle_and_audit
e2e_run "KeePassXC 2.7 KDBX 4 interop fixture (<History>, AES-256-CBC, CDATA, Recycle Bin)" case_keepassxc_kdbx4_interop_fixture
e2e_run "Ed25519 SSH keygen, 0600 export, live ssh-agent SIGN_REQUEST (RFC 8032) & quick-lock" case_ed25519_ssh_keygen_export_and_agent
e2e_run "System Secret Store KDBX 4 daemon (passwords-secrets.sock) & quick-lock" case_secret_store_daemon_and_lock
e2e_run "Persistent secret daemon, Quick PIN unlock, per-app Always Allow & --unlock-prompt" case_persistent_daemon_quick_pin_and_unlock_prompt
e2e_run "Control Center quick-lock toggle & SpotLight capability plugin" case_control_center_widget_and_spotlight_plugin
e2e_run "Headless GPUI software render (--headless-frames 5)" case_headless_gpui_render
e2e_run "GUI 3-pane Light EN, Dark FR & Locked unlock screen" case_gui_light_dark_and_locked_screenshots
e2e_run "Interactive GUI unlock (wrong pass -> unlock), Generator/Audit modals & New Item KDBX persistence" case_interactive_gui_unlock_modals_and_crud
e2e_run "Live GUI hey COPY -> clipboard -> Control Center quick-lock -> GUI lock & clipboard wipe" case_live_gui_hey_copy_and_control_center_quick_lock_wipe
e2e_run "Interactive GUI filters, Edit, Soft Delete -> Restore & ConfirmPurge KDBX persistence" case_interactive_gui_edit_filters_restore_and_confirm_purge
