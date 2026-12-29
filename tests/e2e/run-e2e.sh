#!/bin/bash
# Copyright 2026, RenkuOS Contributors.
# SPDX-License-Identifier: MIT
#
# Deep QEMU E2E test suite for RenkuPasswords (9 cases) with per-case ✓/✗ reporting:
#   1. Binaries, CLI --help, CSPRNG password/passphrase & TOTP (+ raw-arg rejection)
#   2. KDBX 4 vault init, CRUD, TOTP, audit & wrong-password rejection
#   3. KeePassXC 2.7 KDBX 4 interop fixture (<History>, AES-256-CBC, CDATA, Recycle Bin)
#   4. Ed25519 SSH keygen, 0600 ~/.ssh export, live ssh-agent SIGN_REQUEST (RFC 8032) & quick-lock
#   5. Control Center quick-lock toggle & SpotLight capability plugin
#   6. Headless GPUI software render (--headless-frames 5)
#   7. GUI 3-pane Light EN, Dark FR & Locked unlock screen screenshots
#   8. Interactive GUI unlock (wrong-password error -> unlock), Generator/Audit modals & New Item CRUD
#   9. Live GUI hey COPY -> clipboard -> Control Center quick-lock -> GUI lock & clipboard wipe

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

  python3 - "$AGENT_SOCK" <<'PY'
import hashlib, socket, struct, sys

def take_str(buf, off):
    n = struct.unpack(">I", buf[off:off + 4])[0]
    return buf[off + 4:off + 4 + n], off + 4 + n

def put_str(b):
    return struct.pack(">I", len(b)) + b

def ed25519_verify(pub, msg, sig):
    assert len(pub) == 32 and len(sig) == 64
    p = (1 << 255) - 19
    L = (1 << 252) + 27742317777372353535851937790883648493
    d = (-121665 * pow(121666, p - 2, p)) % p
    I = pow(2, (p - 1) // 4, p)
    def xrecover(y):
        xx = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
        x = pow(xx, (p + 3) // 8, p)
        if (x * x - xx) % p != 0:
            x = (x * I) % p
        return p - x if (x & 1) else x
    def decodepoint(b):
        y = int.from_bytes(b, "little") & ((1 << 255) - 1)
        x = xrecover(y)
        if (x & 1) != ((b[31] >> 7) & 1):
            x = p - x
        return (x, y, 1, (x * y) % p)
    def add(P, Q):
        X1, Y1, Z1, T1 = P
        X2, Y2, Z2, T2 = Q
        A = ((Y1 - X1) * (Y2 - X2)) % p
        B = ((Y1 + X1) * (Y2 + X2)) % p
        C = (2 * d * T1 * T2) % p
        D = (2 * Z1 * Z2) % p
        E, F, G, H = (B - A) % p, (D - C) % p, (D + C) % p, (B + A) % p
        return ((E * F) % p, (G * H) % p, (F * G) % p, (E * H) % p)
    def scalarmult(P, e):
        Q = (0, 1, 1, 0)
        while e > 0:
            if e & 1:
                Q = add(Q, P)
            P = add(P, P)
            e >>= 1
        return Q
    By = (4 * pow(5, p - 2, p)) % p
    Bx = xrecover(By)
    if Bx & 1:
        Bx = p - Bx
    B = (Bx, By, 1, (Bx * By) % p)
    A = decodepoint(pub)
    R = decodepoint(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % L
    lhs = scalarmult(B, S)
    rhs = add(R, scalarmult(A, h))
    return (lhs[0] * rhs[2] - rhs[0] * lhs[2]) % p == 0 and (lhs[1] * rhs[2] - rhs[1] * lhs[2]) % p == 0

def rpc(sock, payload):
    sock.sendall(struct.pack(">I", len(payload)) + payload)
    hdr = sock.recv(4)
    assert len(hdr) == 4, "short header"
    n = struct.unpack(">I", hdr)[0]
    body = b""
    while len(body) < n:
        chunk = sock.recv(n - len(body))
        assert chunk, "unexpected EOF"
        body += chunk
    return body

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5.0)
s.connect(sys.argv[1])

# 1. SSH_AGENTC_REQUEST_IDENTITIES (11) -> SSH_AGENT_IDENTITIES_ANSWER (12)
r1 = rpc(s, bytes([11]))
assert r1[0] == 12, f"expected 12, got {r1[0]}"
count = struct.unpack(">I", r1[1:5])[0]
assert count == 1, f"expected 1 identity, got {count}"
key_blob, off = take_str(r1, 5)
algo, koff = take_str(key_blob, 0)
pub_raw, _ = take_str(key_blob, koff)
assert algo == b"ssh-ed25519" and len(pub_raw) == 32

# 2. SSH_AGENTC_SIGN_REQUEST (13) -> SSH_AGENT_SIGN_RESPONSE (14) + RFC 8032 verify
challenge = b"renkuos-qemu-e2e-ssh-agent-challenge-2026"
r2 = rpc(s, bytes([13]) + put_str(key_blob) + put_str(challenge) + struct.pack(">I", 0))
assert r2[0] == 14, f"expected 14, got {r2[0]}"
sig_blob, _ = take_str(r2, 1)
sig_algo, soff = take_str(sig_blob, 0)
sig_raw, _ = take_str(sig_blob, soff)
assert sig_algo == b"ssh-ed25519" and len(sig_raw) == 64
assert ed25519_verify(pub_raw, challenge, sig_raw), "Ed25519 signature verification failed!"
assert not ed25519_verify(pub_raw, challenge + b"X", sig_raw), "Tampered message verified!"
s.close()
print("[OK] Verified live ssh-agent REQUEST_IDENTITIES & RFC 8032 SIGN_REQUEST on Haiku")
PY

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

  clipboard -c >/dev/null 2>&1 || true
  /boot/system/apps/Passwords --locked --vault "$VAULT" --light --locale en \
    --settings-dir "$WORK/state" --e2e-actions "$ACTIONS" \
    < /dev/null > /tmp/pw_gui_lock.log 2>&1 &
  PID=$!
  e2e_wait_proc "apps/Passwords" 15

  wait_marker "$WORK/markers/m_lock_unlocked.txt" 20
  grep -q "unlocked=true" "$WORK/markers/m_lock_unlocked.txt"

  # Expected first entry (GitHub) password from KDBX 4 vault
  EXPECTED_PW="$(/boot/system/bin/renku-passwords get --vault "$VAULT" --title "GitHub" --password-env PW_MASTER --show-password --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["password"])')"
  test -n "$EXPECTED_PW"

  # Send native Haiku B_COPY via hey -> copies selected entry password into be_clipboard
  hey "$SIG" let View 0 of Window 0 do COPY >/dev/null 2>&1
  sleep 0.6
  CLIP_BEFORE="$(clipboard -p 2>/dev/null || true)"
  test "$CLIP_BEFORE" = "$EXPECTED_PW"

  # Trigger Control Center quick-lock widget -> must lock live GUI AND wipe be_clipboard!
  W_OUT="$(/boot/system/add-ons/RenkuShell/ControlCenter/renku-passwords-widget --settings-dir "$WORK/state" --action toggle)"
  echo "$W_OUT" | grep -q '"active":false'

  wait_marker "$WORK/markers/m_lock_locked.txt" 15
  grep -q "unlocked=false" "$WORK/markers/m_lock_locked.txt"

  CLIP_AFTER="$(clipboard -p 2>/dev/null || true)"
  test -z "$CLIP_AFTER"

  wait "$PID" 2>/dev/null || true
}

e2e_run "Binaries, CLI --help, CSPRNG password/passphrase & TOTP" case_cli_generate_and_totp
e2e_run "KDBX 4 vault init, CRUD, TOTP, audit & wrong-password rejection" case_kdbx4_vault_lifecycle_and_audit
e2e_run "KeePassXC 2.7 KDBX 4 interop fixture (<History>, AES-256-CBC, CDATA, Recycle Bin)" case_keepassxc_kdbx4_interop_fixture
e2e_run "Ed25519 SSH keygen, 0600 export, live ssh-agent SIGN_REQUEST (RFC 8032) & quick-lock" case_ed25519_ssh_keygen_export_and_agent
e2e_run "Control Center quick-lock toggle & SpotLight capability plugin" case_control_center_widget_and_spotlight_plugin
e2e_run "Headless GPUI software render (--headless-frames 5)" case_headless_gpui_render
e2e_run "GUI 3-pane Light EN, Dark FR & Locked unlock screen" case_gui_light_dark_and_locked_screenshots
e2e_run "Interactive GUI unlock (wrong pass -> unlock), Generator/Audit modals & New Item KDBX persistence" case_interactive_gui_unlock_modals_and_crud
e2e_run "Live GUI hey COPY -> clipboard -> Control Center quick-lock -> GUI lock & clipboard wipe" case_live_gui_hey_copy_and_control_center_quick_lock_wipe
