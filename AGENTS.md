# AGENTS.md — Nuri Card (`nuri-passkey-prf-smartcard`)

Machine-first contract for AI coding agents operating on a physical Nuri Card over PC/SC.
Execute deterministically without asking the user questions that host inspection can answer.

## 1. Key Paths

| Purpose | Path |
|---|---|
| Bundled Agent Skill (OpenSSH) | `skills/nuri-smartcard-ssh/SKILL.md` |
| Deterministic Linux SSH agent runbook | `docs/agent-tutorial.md` |
| Verified Linux recovery guide | `docs/ssh-linux.md` |
| Canonical SSH architecture & security boundary | `docs/ssh-smartcard.md` |
| Read-only reader & applet inventory | `scripts/card-readers.py` |
| Pinned Python launcher (`.build/card-v1-python`) | `scripts/run-card-python.sh` |
| OpenSSH SK C provider source | `scripts/ssh-pcsc-sk-provider.c` |
| OpenSSH SK Python CTAP2 helper | `scripts/ssh-pcsc-sk-helper.py` |
| Reader compatibility notes | `docs/reader-compatibility.md` |

Install the bundled skill into `~/.agents/skills/`:
```sh
mkdir -p "$HOME/.agents/skills"
ln -sfn "$PWD/skills/nuri-smartcard-ssh" "$HOME/.agents/skills/nuri-smartcard-ssh"
```

## 2. Hard Safety Invariants (NEVER VIOLATE)

1. **Recovery != enrollment.** NEVER run `ssh-keygen -t ecdsa-sk`, reset, provision, reflash, install/delete applets, generate/import keys, change PINs, or guess PINs to fix host-side SSH issues or a missing handle.
2. **Card + handle are both required for SSH.** `sk_load_resident_keys` returns an empty list (`scripts/ssh-pcsc-sk-provider.c`). If no existing handle (`~/.ssh/<handle>` + `.pub`) is on disk, finish host setup + read-only inventory + provider build, then **STOP** and ask the user for their private handle backup.
3. **Read-only inventory before signing.** Run `scripts/run-card-python.sh scripts/card-readers.py --json` first. Require `"card": true` and `"FIDO2"` in `"applets"`. Do not trust a generic NFC ATR as unique identity.
4. **Dual-interface readers (e.g. HID OMNIKEY 5422, `076b:5422`):** If contact slot reports `TRANSPORT`/unresponsive while NFC (`OMNIKEY 5422CL`) passes inventory, use NFC. Do not reset or reflash the card.
5. **Unset explicit FIDO2 indices** (`unset FIDO2_PCSC_INDEX FIDO2_DEVICE_INDEX`) unless targeting one specific device; explicit indices disable fallback.
6. **Serialize FIDO2/SSH sessions.** `patch_fido2` does not acquire the per-reader process lock. Never run parallel card SSH/signing workers.
7. **Security boundary:** The current SSH bridge does NOT enforce fresh physical touch or PIN per signature. `Confirm user presence` is not proof of physical action.
8. **macOS installer is NOT Linux-compatible:** `scripts/install-ssh-card-host.sh` uses `-dynamiclib`. On Linux, always compile manually with `-shared -fPIC`.
9. **No secrets in git/logs:** Never commit or print private handles, private hostnames, PINs, or server transcripts.

## 3. Linux OpenSSH Setup — Deterministic Sequence

1. **Install host deps + enable PC/SC:**
   - **Arch/Omarchy (E2E verified 2026-12-14):**
     `sudo pacman -S --needed pcsclite ccid pcsc-tools libfido2 && sudo systemctl enable --now pcscd.socket`
   - **Debian 13 (trixie) / Ubuntu (host stack, inventory, `.so` build verified 2026-12-14):**
     `sudo apt-get update && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y pcscd libccid pcsc-tools libpcsclite-dev libfido2-1 python3-venv python3-pip python3-dev swig build-essential && sudo systemctl enable --now pcscd.socket`
2. **Prepare Python venv:**
   - Standard: `scripts/run-card-python.sh -c 'import fido2, smartcard; print("OK")'`
   - Debian slow-link fallback (avoids downloading `swig` wheel inside pip build isolation):
     ```sh
     python3 -m venv .build/card-v1-python
     .build/card-v1-python/bin/pip install --no-index --find-links /usr/share/python-wheels setuptools
     .build/card-v1-python/bin/pip install --no-build-isolation --resume-retries 10 --timeout 120 \
       --disable-pip-version-check -r requirements-card-v1.txt
     sha256sum requirements-card-v1.txt | awk '{print $1}' > .build/card-v1-python/.nuri-card-requirements-sha256
     ```
3. **Read-only inventory:**
   ```sh
   unset FIDO2_PCSC_INDEX FIDO2_DEVICE_INDEX
   scripts/run-card-python.sh scripts/card-readers.py --json
   ```
4. **Build Linux SK provider:**
   ```sh
   mkdir -p dist
   ROOT="$PWD"
   cc -shared -fPIC -fvisibility=hidden -Wall -Wextra -O2 \
     "-DNURI_PCSC_SK_HELPER=\"$ROOT/scripts/ssh-pcsc-sk-helper.py\"" \
     "-DNURI_PCSC_SK_PYTHON=\"$ROOT/.build/card-v1-python/bin/python\"" \
     -o "$ROOT/dist/nuri-pcsc-sk-provider.so" "$ROOT/scripts/ssh-pcsc-sk-provider.c"
   nm -D --defined-only "$ROOT/dist/nuri-pcsc-sk-provider.so"
   ```
   Require exports: `sk_api_version`, `sk_enroll`, `sk_sign`, `sk_load_resident_keys`.
5. **Handle gate:** Check `~/.ssh/` for the existing private handle (`0600`) + `.pub` (`0644`). If missing, **STOP** and report provider path + missing handle. If present, run local `ssh-keygen -w "$PROVIDER" -Y sign` + `-Y verify` (require `Good "nuri-card-test" signature`), then one serialized no-op check: `ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none -o ConnectTimeout=15 <alias> true`.

## 4. Failure Map

| Symptom | Fix |
|---|---|
| `libfido2.so.1` missing | Install `libfido2` (Arch) / `libfido2-1` (Debian). |
| `-dynamiclib` rejected | Use manual `cc -shared -fPIC` build above. |
| `SecurityKeyProvider` under `/Users/...` | Point to new Linux `dist/nuri-pcsc-sk-provider.so`. |
| `pyscard` pip timeout | Use Debian `--no-build-isolation` + system `swig` fallback. |
| `NO_DEVICE` | Check `pcscd.socket`, run read-only inventory, unset FIDO2 indices, stop parallel sessions. |
| Contact unresponsive, NFC works | Use NFC reader (`OMNIKEY 5422CL`); do not touch card state. |
| Handle missing/rejected | STOP; never run `ssh-keygen -t ecdsa-sk` as a recovery shortcut. |
