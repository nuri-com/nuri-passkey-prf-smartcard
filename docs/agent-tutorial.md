# Agent Tutorial: Setting Up Nuri Card SSH with an AI Coding Agent

This tutorial shows how an AI coding agent (Pi, Claude Code, Codex, or any
[Agent Skills](https://agentskills.io/specification)-compatible harness) can set up,
verify, and troubleshoot Nuri Card OpenSSH access on Linux without risking the
physical smartcard or leaking private credentials.

For the full technical specification and security boundary, see
[ssh-smartcard.md](ssh-smartcard.md) and [ssh-linux.md](ssh-linux.md).

## 1. Install the bundled agent skill

This repository ships an Agent Skill at `skills/nuri-smartcard-ssh/SKILL.md`.
Link it into `~/.agents/skills/` so your agent discovers it automatically:

```sh
mkdir -p "$HOME/.agents/skills"
ln -sfn "$PWD/skills/nuri-smartcard-ssh" "$HOME/.agents/skills/nuri-smartcard-ssh"
```

Restart your agent session (or run `/reload` in Pi). In Pi, invoke it explicitly with
`/skill:nuri-smartcard-ssh`.

## 2. Hard safety rules for agents

An agent working with a physical Nuri Card must obey these rules unconditionally:

1. **Recovery is never enrollment.** Never run `ssh-keygen -t ecdsa-sk`, reset,
   provision, reflash, install/delete applets, change PINs, or guess PINs to solve
   a host-side SSH issue or a missing credential handle.
2. **Card + handle are both required.** In the current non-resident FIDO2 SSH path,
   `sk_load_resident_keys` returns an empty list (`scripts/ssh-pcsc-sk-provider.c`).
   If the user's existing handle file (e.g. `id_nuri_pcsc_sk` + `.pub`) is not on the
   machine, **stop and ask the user to restore it from their private backup**.
3. **Read-only first.** Always start with `scripts/card-readers.py --json` (applet
   `SELECT` and `GET DATA` only) to verify the reader and `FIDO2` applet before any
   signing test.
4. **Card presence is not human approval.** The current bridge does not enforce a
   fresh physical touch or PIN per signature. Remind the user to remove the card
   when it should not sign, and serialize SSH/signing calls (do not run parallel
   helpers).
5. **No secrets in repos or logs.** Never commit or print private credential handles,
   private hostnames, PINs, or personal server transcripts.

## 3. Step-by-step agent runbook (Linux)

### Step 1: Install host dependencies and enable PC/SC

- **Arch / Omarchy (verified end-to-end 2026-12-14):**
  ```sh
  sudo pacman -S --needed pcsclite ccid pcsc-tools libfido2
  sudo systemctl enable --now pcscd.socket
  ```
- **Debian 13 (trixie) (host stack, inventory, and provider build verified 2026-12-14; handle sign/SSH unverified until tested with a handle):**
  ```sh
  sudo apt-get update
  sudo apt-get install -y pcscd libccid pcsc-tools libpcsclite-dev \
    libfido2-1 python3-venv python3-pip python3-dev swig build-essential
  sudo systemctl enable --now pcscd.socket
  ```

Verify `ssh-sk-helper` resolves `libfido2.so.1`:
```sh
ldd /usr/lib/openssh/ssh-sk-helper 2>/dev/null || ldd /usr/lib/ssh/ssh-sk-helper
```

### Step 2: Clone and prepare the Python environment

On slow or unreliable connections, use a sparse checkout for the SSH provider files:

```sh
git -c http.version=HTTP/1.1 clone --depth 1 --filter=blob:none --no-checkout \
  https://github.com/nuri-com/nuri-passkey-prf-smartcard.git /opt/nuri-passkey-prf-smartcard
cd /opt/nuri-passkey-prf-smartcard
git sparse-checkout set --no-cone '/scripts/**' '/requirements*' '/docs/ssh-smartcard.md' '/docs/ssh-linux.md' '/skills/**'
git checkout
```

Create the pinned virtual environment:

```sh
scripts/run-card-python.sh -c 'import fido2, smartcard; print("OK")'
```

On Debian 13 over slow links, if `pyscard` times out downloading a `swig` wheel inside
pip build isolation, use system `swig` with `--no-build-isolation`:

```sh
.build/card-v1-python/bin/pip install --no-index --find-links /usr/share/python-wheels setuptools
.build/card-v1-python/bin/pip install --no-build-isolation --resume-retries 10 \
  --timeout 120 --disable-pip-version-check -r requirements-card-v1.txt
sha256sum requirements-card-v1.txt | awk '{print $1}' > .build/card-v1-python/.nuri-card-requirements-sha256
```

### Step 3: Read-only card and reader inventory

```sh
unset FIDO2_PCSC_INDEX FIDO2_DEVICE_INDEX
scripts/run-card-python.sh scripts/card-readers.py --json
```

Confirm a reader reports `"card": true` and `"FIDO2"` in `"applets"`. On dual-interface
readers like HID OMNIKEY 5422, if the contact slot reports unresponsive while the
contactless/NFC reader (`OMNIKEY 5422CL`) passes inventory, leave the card on the NFC
pad and continue — do not reset or modify the card.

### Step 4: Build the Linux OpenSSH provider

`scripts/install-ssh-card-host.sh` uses macOS `-dynamiclib`. On Linux, compile
`scripts/ssh-pcsc-sk-provider.c` with `-shared -fPIC`:

```sh
mkdir -p dist
ROOT="$PWD"
VENV="$ROOT/.build/card-v1-python"
PROVIDER="$ROOT/dist/nuri-pcsc-sk-provider.so"

cc -shared -fPIC -fvisibility=hidden -Wall -Wextra -O2 \
  "-DNURI_PCSC_SK_HELPER=\"$ROOT/scripts/ssh-pcsc-sk-helper.py\"" \
  "-DNURI_PCSC_SK_PYTHON=\"$VENV/bin/python\"" \
  -o "$PROVIDER" "$ROOT/scripts/ssh-pcsc-sk-provider.c"

nm -D --defined-only "$PROVIDER"
```

Verify the 4 exported symbols: `sk_api_version`, `sk_enroll`, `sk_sign`, and
`sk_load_resident_keys`.

### Step 5: Restore existing handle, verify locally, and run one no-op SSH test

1. Confirm the user has placed their existing private handle (`0600`) and `.pub`
   (`0644`) in `~/.ssh/`. If missing, **stop here** and ask the user to restore it.
2. Point `SecurityKeyProvider` in `~/.ssh/config` to `$PROVIDER`.
3. Run the local signature test (`ssh-keygen -w "$PROVIDER" -Y sign` + `-Y verify`)
   and require `Good "nuri-card-test" signature`.
4. Run one serialized no-op remote check:
   ```sh
   ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none \
     -o ConnectTimeout=15 <host-alias> true
   ```

## 4. Example user prompt

```text
Follow docs/agent-tutorial.md and skills/nuri-smartcard-ssh/SKILL.md.
Set up PC/SC and build the Linux OpenSSH provider for my Nuri Card, verify the card
read-only, and stop if my existing SSH credential handle is not yet in ~/.ssh.
Do not enroll, reset, or modify the card.
```
