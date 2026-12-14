---
name: nuri-smartcard-ssh
description: Restore and troubleshoot existing Nuri FIDO2 ECDSA-SK SSH credentials on native Linux, especially Omarchy or Arch with PC/SC and OMNIKEY readers. Use when moving card SSH to a new machine or for missing libfido2, macOS -dynamiclib build failures, NO_DEVICE, contact versus NFC reader problems, stale provider paths, local signature tests, and safe no-op SSH verification. Recovery never enrolls, resets, provisions, or generates a replacement credential.
metadata:
  created: "2026-12-14"
  verified: "2026-12-14; Omarchy x86_64; Linux 7.3.6-11-omarchy; OpenSSH 10.6p2"
---

# Nuri smartcard SSH recovery on native Linux

Use this skill to move or repair **existing** card-backed SSH access. The canonical
commands, evidence, and limits are in
[Native Linux SSH with an existing Nuri credential](../../docs/ssh-linux.md).
Read [the security boundary](../../docs/ssh-smartcard.md#security-boundary) before
requesting a signature.

For a first-ever credential, use the explicit enrollment flow in
[SSH with the Nuri smartcard](../../docs/ssh-smartcard.md). Do not use enrollment as
a diagnostic or migration shortcut.

## Non-negotiable safety

1. During recovery, **do not enroll, reset, provision, reflash, install/delete
   applets, generate/import keys, change PINs, or guess PINs**.
2. Do not run `ssh-keygen -t ecdsa-sk` to replace an existing handle. Restore that
   exact handle and its `.pub` file from the owner's authorized private backup.
3. The card alone is insufficient: the current non-resident FIDO2 path requires the
   wrapped credential handle too. Preserve private handles with mode `0600`; never
   publish them or put them in logs.
4. Start with the read-only card inventory and confirm the expected CPLC serial and
   `FIDO2` applet. Do not infer card identity from a generic NFC ATR alone.
5. A signature test is not enrollment, but it can advance the authenticator counter.
   Use the existing credential for the user's authorized SSH goal.
6. Keep private host aliases, addresses, handle files, PINs, and server transcripts
   out of public documentation and bug reports.
7. Card presence is not fresh human approval. This bridge does not guarantee a fresh
   touch or PIN for each signature. Remove the card when signing must stop.

## Recovery workflow

### 1. Establish the current host and reader state

Work from the public repository root. Check the host dependencies and PC/SC service:

```sh
uname -a
ssh -V
systemctl status pcscd.socket --no-pager
```

On Omarchy, the missing packages can be installed with:

```sh
omarchy pkg add pcsclite ccid pcsc-tools libfido2
```

For an interactive Arch terminal, use `sudo pacman -S --needed` with those packages.
Enable socket activation when needed:

```sh
sudo systemctl enable --now pcscd.socket
```

Do not treat `libfido2` as optional merely because this repository supplies a custom
provider: OpenSSH's own `ssh-sk-helper` needs `libfido2.so.1` before it can load the
provider.

### 2. Prepare Python and identify the card read-only

```sh
scripts/run-card-python.sh -c 'import fido2, smartcard'
scripts/run-card-python.sh scripts/card-readers.py --json
```

Confirm the expected card serial and `FIDO2` inventory. If a dual-interface reader
has an unresponsive contact slot but a working contactless interface, use the
contactless interface that passes inventory. Do not reset or reflash in response.
Reader numbering is OS-specific; do not assume slot `00`, `01`, contact, or NFC from
notes for another machine.

Leave these unset unless deliberately selecting one discovered device:

```sh
unset FIDO2_PCSC_INDEX FIDO2_DEVICE_INDEX
```

An explicit index disables the signing helper's fallback across discovered devices.

### 3. Build for Linux, not macOS

At the verified revision, `scripts/install-ssh-card-host.sh` invokes the compiler
with macOS `-dynamiclib`; its Linux installation path is **UNVERIFIED**. Build the
same provider source manually:

```sh
ROOT="$PWD"
VENV="$ROOT/.build/card-v1-python"
PROVIDER="$ROOT/dist/nuri-pcsc-sk-provider.so"

cc -shared -fPIC -fvisibility=hidden -Wall -Wextra -O2 \
  "-DNURI_PCSC_SK_HELPER=\"$ROOT/scripts/ssh-pcsc-sk-helper.py\"" \
  "-DNURI_PCSC_SK_PYTHON=\"$VENV/bin/python\"" \
  -o "$PROVIDER" "$ROOT/scripts/ssh-pcsc-sk-provider.c"

nm -D --defined-only "$PROVIDER"
```

Expected exports: `sk_api_version`, `sk_enroll`, `sk_sign`, and
`sk_load_resident_keys`. Building is a host-only operation. Rebuild after moving the
repository or virtual environment because absolute paths are embedded. Do not commit
the generated provider binary.

### 4. Restore and inspect, never regenerate

Substitute the existing basename if it differs:

```sh
install -d -m 700 "$HOME/.ssh"
install -m 600 /path/to/private-backup/id_nuri_pcsc_sk "$HOME/.ssh/"
install -m 644 /path/to/private-backup/id_nuri_pcsc_sk.pub "$HOME/.ssh/"
```

Preserve the existing SSH config and its identity selection. Change only the host
setup needed for this machine, including any stale macOS `SecurityKeyProvider` path.
The provider path in SSH config must point to the newly built Linux library.

Inspect without connecting:

```sh
ssh -G <existing-host-alias> | grep -E \
  '^(hostname|user|identityfile|securitykeyprovider|identitiesonly) '
```

Stop if the effective identity file is missing, the provider does not exist, or the
handle's provenance does not match the card. Do not create replacements to get past
these checks.

### 5. Test locally before contacting a server

```sh
KEY="$HOME/.ssh/id_nuri_pcsc_sk"
PROVIDER="$PWD/dist/nuri-pcsc-sk-provider.so"
TEST_DIR="$(mktemp -d)"
printf '%s\n' 'Nuri Card existing SSH credential test' > "$TEST_DIR/message"

ssh-keygen -w "$PROVIDER" -Y sign -f "$KEY" \
  -n nuri-card-test "$TEST_DIR/message"

{ printf 'nuri-test '; cat "$KEY.pub"; } > "$TEST_DIR/allowed_signers"
ssh-keygen -Y verify -f "$TEST_DIR/allowed_signers" \
  -I nuri-test -n nuri-card-test \
  -s "$TEST_DIR/message.sig" < "$TEST_DIR/message"
```

Accept success only when OpenSSH prints `Good "nuri-card-test" signature` and the
commands return zero. `Confirm user presence` is only a request message under this
bridge, not proof of physical touch.

### 6. Make one non-destructive remote check

Prefer an independently trusted host key. Use one serialized session and a no-op:

```sh
ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none \
  -o ConnectTimeout=15 <existing-host-alias> true
```

Do not deploy, edit remote configuration, or test deprecated hosts as part of
recovery. If `StrictHostKeyChecking=accept-new` is needed for a first connection,
record that it saved a first-seen key rather than independently verifying it.

Success means exit status zero and `publickey` authentication. A missing
`ssh-askpass` notification was non-fatal in the verified run when public-key
authentication otherwise succeeded.

## Operational precautions

- Avoid parallel card SSH/signing workers. At the verified revision, the generic
  `open_applet` path has a per-reader process lock, but the FIDO2 `patch_fido2`
  connection path does not acquire it.
- Use one fresh session for diagnosis. After it works, a deliberately managed
  `ControlMaster` can reduce repeated card sessions; do not launch competing masters.
- A missing `/usr/lib/ssh/ssh-askpass` message alone is not a signing failure.
- Keep the card flat on a working NFC pad when using contactless PC/SC.
- Distinguish a host provider/build problem from a card lifecycle issue. Never respond
  to host errors by provisioning the card.

## Failure map

| Observation | Next action |
|---|---|
| `libfido2.so.1: cannot open shared object file` | Install the host `libfido2` runtime and repeat the local test. |
| Linux compiler rejects `-dynamiclib` | Use the manual `-shared -fPIC` build above. |
| `SecurityKeyProvider` points under `/Users/` | Point it to the Linux `.so`; preserve the handle files. |
| `NO_DEVICE` / `device not found` | Check PC/SC, run inventory, unset FIDO2 indices, and serialize sessions. |
| Contact slot fails but NFC inventory succeeds | Use NFC and record the contact issue separately; do not modify the card. |
| Handle rejected | Verify card CPLC identity and backup provenance; stop rather than enroll. |
| No physical prompt after `Confirm user presence` | Expected; remove the card when signing must not be available. |

## Evidence boundary

On 2026-12-14, this workflow passed read-only inventory, local signature creation
and independent verification, and one operator-controlled `publickey` SSH login
running only `true`. The verified environment was Omarchy x86_64, Linux
`7.3.6-11-omarchy`, OpenSSH `10.6p2`, and an OMNIKEY 5422 contactless interface at
repository revision `d4fe787e0b5916f97eb89657d9d2a536d5b19a1c`.

No enrollment, reset, provisioning, applet change, PIN change, or key generation was
part of that migration. Other distributions, OpenSSH versions, readers, cards, and
aliases remain **UNVERIFIED** until independently tested.
