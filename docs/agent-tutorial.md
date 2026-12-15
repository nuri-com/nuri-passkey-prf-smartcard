# Agent Runbook: Nuri Card Linux OpenSSH Setup

Deterministic, zero-fluff runbook for AI coding agents. Execute Steps 1–6 directly without asking the user questions. Stop at Step 7 only if the existing private SSH handle is not yet on disk.

References: [`AGENTS.md`](../AGENTS.md), [`skills/nuri-smartcard-ssh/SKILL.md`](../skills/nuri-smartcard-ssh/SKILL.md), [`docs/ssh-linux.md`](ssh-linux.md), [`docs/ssh-smartcard.md`](ssh-smartcard.md).

## 0. Invariants

- **DO NOT** enroll (`ssh-keygen -t ecdsa-sk`), reset, provision, reflash, install/delete applets, change PINs, or guess PINs during recovery.
- **DO NOT** run `scripts/install-ssh-card-host.sh` on Linux (uses macOS `-dynamiclib`).
- **DO NOT** run parallel card SSH/signing processes (`patch_fido2` has no reader lock).
- **DO NOT** commit or print private handles, private hostnames, PINs, or server transcripts.

## 1. Install Bundled Skill

```sh
mkdir -p "$HOME/.agents/skills"
ln -sfn "$PWD/skills/nuri-smartcard-ssh" "$HOME/.agents/skills/nuri-smartcard-ssh"
```

## 2. Inspect Host & Install PC/SC Dependencies

```sh
cat /etc/os-release && uname -a && ssh -V
lsusb | grep -i 076b:5422 || lsusb
ldd /usr/lib/openssh/ssh-sk-helper 2>/dev/null || ldd /usr/lib/ssh/ssh-sk-helper
```

**Arch / Omarchy (E2E verified 2026-12-14):**
```sh
sudo pacman -S --needed pcsclite ccid pcsc-tools libfido2
sudo systemctl enable --now pcscd.socket
```

**Debian 13 (trixie) / Ubuntu (host stack, inventory, provider build verified 2026-12-14):**
```sh
sudo apt-get update
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y \
  pcscd libccid pcsc-tools libpcsclite-dev libfido2-1 \
  python3-venv python3-pip python3-dev swig build-essential
sudo systemctl enable --now pcscd.socket
```

## 3. Sparse Clone (Recommended on Slow Links)

```sh
git -c http.version=HTTP/1.1 clone --depth 1 --filter=blob:none --no-checkout \
  https://github.com/nuri-com/nuri-passkey-prf-smartcard.git /opt/nuri-passkey-prf-smartcard
cd /opt/nuri-passkey-prf-smartcard
git sparse-checkout set --no-cone \
  '/scripts/**' '/requirements*' '/docs/ssh-smartcard.md' '/docs/ssh-linux.md' '/docs/agent-tutorial.md' '/skills/**' '/AGENTS.md'
git checkout
```

## 4. Build Pinned Python Environment

```sh
scripts/run-card-python.sh -c 'import fido2, smartcard; print("OK")'
```

**Debian slow-link fallback** (avoids downloading `swig` wheel inside pip build isolation):
```sh
python3 -m venv .build/card-v1-python
.build/card-v1-python/bin/pip install --no-index --find-links /usr/share/python-wheels setuptools
.build/card-v1-python/bin/pip install --no-build-isolation --resume-retries 10 --timeout 120 \
  --disable-pip-version-check -r requirements-card-v1.txt
sha256sum requirements-card-v1.txt | awk '{print $1}' > .build/card-v1-python/.nuri-card-requirements-sha256
scripts/run-card-python.sh -c 'import fido2, smartcard; print("OK")'
```

## 5. Read-Only Card & Reader Inventory

```sh
unset FIDO2_PCSC_INDEX FIDO2_DEVICE_INDEX
scripts/run-card-python.sh scripts/card-readers.py --json
```

**Pass condition:** A reader reports `"card": true` and `"FIDO2"` in `"applets"`.
If OMNIKEY 5422 contact slot reports `"error": "TRANSPORT"` while `OMNIKEY 5422CL` (NFC) passes, use NFC.

## 6. Build Linux OpenSSH SK Provider

```sh
mkdir -p dist
ROOT="$PWD"
PROVIDER="$ROOT/dist/nuri-pcsc-sk-provider.so"

cc -shared -fPIC -fvisibility=hidden -Wall -Wextra -O2 \
  "-DNURI_PCSC_SK_HELPER=\"$ROOT/scripts/ssh-pcsc-sk-helper.py\"" \
  "-DNURI_PCSC_SK_PYTHON=\"$ROOT/.build/card-v1-python/bin/python\"" \
  -o "$PROVIDER" "$ROOT/scripts/ssh-pcsc-sk-provider.c"

nm -D --defined-only "$PROVIDER"
```

**Pass condition:** Exports `sk_api_version`, `sk_enroll`, `sk_sign`, `sk_load_resident_keys`.
Absolute paths are embedded; rebuild if the repo or venv moves.

## 7. Handle Gate (STOP Condition)

`sk_load_resident_keys` returns empty (`scripts/ssh-pcsc-sk-provider.c`). Check `~/.ssh/` for the existing private handle (`0600`) and `.pub` (`0644`):
- **Missing:** **STOP.** Report completed steps (1–6), provider path, and request the user to copy their existing handle backup + target host/user. Do NOT enroll.
- **Present:** Run Steps 8–9.

## 8. Local Signature Proof

```sh
KEY="$HOME/.ssh/<handle>"
PROVIDER="$PWD/dist/nuri-pcsc-sk-provider.so"
TEST_DIR="$(mktemp -d)"
printf '%s\n' 'Nuri Card existing SSH credential test' > "$TEST_DIR/message"
ssh-keygen -w "$PROVIDER" -Y sign -f "$KEY" -n nuri-card-test "$TEST_DIR/message"
{ printf 'nuri-test '; cat "$KEY.pub"; } > "$TEST_DIR/allowed_signers"
ssh-keygen -Y verify -f "$TEST_DIR/allowed_signers" -I nuri-test -n nuri-card-test \
  -s "$TEST_DIR/message.sig" < "$TEST_DIR/message"
```

**Pass condition:** `Good "nuri-card-test" signature` and exit code `0`.

## 9. Non-Destructive Remote SSH Proof

```sh
ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none \
  -o ConnectTimeout=15 <host-alias> true
```

**Pass condition:** Exit code `0` with `publickey`.
