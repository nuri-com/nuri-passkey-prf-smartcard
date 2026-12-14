# Native Linux SSH with an existing Nuri credential

```mermaid
flowchart LR
  B["Authorized private backup<br/>existing credential handle + .pub"] --> K["Restore ~/.ssh files<br/>never re-enroll to migrate"]
  C["Provider C source"] --> L["Linux build<br/>cc -shared -fPIC"]
  R["PC/SC reader<br/>working contact or NFC interface"] --> S["Existing-credential signature"]
  K --> S
  L --> S
  S --> V["Independent OpenSSH verification"]
  V --> N["No-op SSH login<br/>publickey + true"]
```

This guide records a native Linux migration verified on **2026-12-14**. It is for
using credential-handle files that already exist on another machine. The card and
the handle are both required. Migrating access does not require creating a new
credential, changing the card, or authorizing a new public key.

For a first-ever credential, use the explicit enrollment flow in
[SSH with the Nuri smartcard](ssh-smartcard.md). Do not turn recovery or
troubleshooting into enrollment.

## Verified result and limits

| Item | Verified observation |
|---|---|
| Host | Omarchy on x86_64, Linux `7.3.6-11-omarchy` |
| OpenSSH | `10.6p2` |
| Repository revision | `d4fe787e0b5916f97eb89657d9d2a536d5b19a1c` |
| Reader | HID Global OMNIKEY 5422 (`076b:5422`) |
| Working interface | Contactless/NFC reader name containing `OMNIKEY 5422CL`; PC/SC protocol `default` |
| Read-only identification | Card CPLC and applet inventory, including `FIDO2` |
| Local proof | An existing ECDSA-SK handle signed a test file; `ssh-keygen -Y verify` accepted the signature |
| Live proof | An operator-controlled existing server authenticated with `publickey` and ran only `true` |
| Card lifecycle operations | No enrollment, reset, provisioning, applet change, PIN change, or key generation |

The remote alias, address, card serial, credential-handle contents, and server
transcript are deliberately omitted. The first-seen server host key was recorded
with `accept-new`, not checked against an independent trust source. Other Linux
distributions, OpenSSH versions, readers, cards, and remote aliases remain
**UNVERIFIED**. A signing test can advance the authenticator signature counter even
though it does not enroll or provision a credential.

The contact slot was unresponsive in this run while the same card worked through
NFC. That observation is not a diagnosis of every contact-slot failure. Use the
interface that passes the read-only inventory; do not reset or reflash the card in
response.

## Security boundary

Read the [SSH security boundary](ssh-smartcard.md#security-boundary) before testing.
In particular:

- Card availability is not fresh human approval. OpenSSH's `Confirm user presence`
  message is not proof of a touch sensor or a new physical action.
- This bridge does not guarantee PIN verification or UV for each signature.
- The non-resident credential handle contains wrapped credential material. Keep the
  private handle file confidential with mode `0600`; never publish it or treat it as
  a disposable pointer.
- Remove the card when it must not be available for signing. Use one card-signing
  session at a time.

## 1. Install host dependencies

You need a C compiler, Python 3.10 or newer, PC/SC, a CCID reader driver,
`pcsc-tools`, OpenSSH with `ecdsa-sk` support, and the `libfido2` runtime.

On Omarchy:

```sh
omarchy pkg add pcsclite ccid pcsc-tools libfido2
```

The equivalent interactive Arch package command is:

```sh
sudo pacman -S --needed pcsclite ccid pcsc-tools libfido2
```

Enable PC/SC socket activation so the reader service starts on demand and remains
available after reboot:

```sh
sudo systemctl enable --now pcscd.socket
systemctl status pcscd.socket --no-pager
```

Other distributions need their equivalent packages and service names; that package
mapping was not tested here.

**Why `libfido2` is required with a custom provider:** OpenSSH's
`ssh-sk-helper` is itself linked against `libfido2.so.1`. If it is absent, signing
fails before the Nuri provider runs:

```text
/usr/lib/ssh/ssh-sk-helper: error while loading shared libraries: libfido2.so.1: cannot open shared object file: No such file or directory
```

Install the host library and rerun the local signature test. Do not modify the card.

## 2. Prepare the pinned Python environment

From the repository root:

```sh
scripts/run-card-python.sh -c 'import fido2, smartcard'
```

The launcher creates `.build/card-v1-python` and installs the pinned requirements
when needed. On the verified host, PySCard built successfully with Python 3.14.
The launcher and version check are in
[scripts/run-card-python.sh](../scripts/run-card-python.sh).

## 3. Identify the card without changing it

```sh
scripts/run-card-python.sh scripts/card-readers.py --json
```

Confirm the expected card CPLC serial and `FIDO2` applet before using a handle.
This inventory uses applet SELECT and GET DATA probes; it does not enroll or sign.
See [read-only reader inventory](readers.md).

For basic PC/SC status:

```sh
timeout 10s pcsc_scan
```

A generic NFC ATR is not a unique card identity. Use the CPLC serial and applet
inventory rather than an ATR database's list of possible matches.

## 4. Build the provider with Linux shared-library flags

Do not blindly run `scripts/install-ssh-card-host.sh` on Linux. At the verified
revision, its compiler invocation uses macOS `-dynamiclib`, and the main SSH guide
marks that installer **UNVERIFIED** on Linux. Building the provider manually does
not contact the card:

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

Expected exports are `sk_api_version`, `sk_enroll`, `sk_sign`, and
`sk_load_resident_keys`. The provider embeds absolute helper and Python paths, so
rebuild it after moving the repository or Python environment. The generated `.so`
is intentionally gitignored; do not redistribute a binary containing your local
paths. Provider source:
[scripts/ssh-pcsc-sk-provider.c](../scripts/ssh-pcsc-sk-provider.c).

## 5. Restore the existing handle and public key

Obtain both files from your authorized private backup. In this example the existing
basename is `id_nuri_pcsc_sk`; substitute your actual existing basename without
changing its contents:

```sh
install -d -m 700 "$HOME/.ssh"
install -m 600 /path/to/private-backup/id_nuri_pcsc_sk "$HOME/.ssh/"
install -m 644 /path/to/private-backup/id_nuri_pcsc_sk.pub "$HOME/.ssh/"
```

Do not run `ssh-keygen -t ecdsa-sk` to replace a missing handle during migration.
Stop and locate the correct backup instead.

Configure the existing host alias with the matching `IdentityFile` and the new
provider's absolute path. For example:

```sshconfig
Host nuri-card-host
  HostName server.example.com
  User YOUR_SERVER_USER
  IdentityFile /home/YOUR_LINUX_USER/.ssh/id_nuri_pcsc_sk
  SecurityKeyProvider /absolute/path/to/nuri-passkey-prf-smartcard/dist/nuri-pcsc-sk-provider.so
  IdentitiesOnly yes
  ConnectTimeout 15
```

Preserve unrelated host blocks and existing identity selections. Replace any stale
macOS provider path under `/Users/...`; Linux cannot load that old binary or path.
Inspect the effective configuration without connecting:

```sh
ssh -G nuri-card-host | grep -E \
  '^(hostname|user|identityfile|securitykeyprovider|identitiesonly) '
```

## 6. Verify the existing credential locally

Set `KEY` to the restored private handle and `PROVIDER` to the newly built library.
This test creates no credential and performs no remote login, but it does request a
signature and can advance the authenticator counter:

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

Success ends with:

```text
Good "nuri-card-test" signature for nuri-test with ECDSA-SK key SHA256:...
```

The fingerprint identifies the existing public key; it is not a secret. Do not
publish the private handle, signature inputs from a real login, or server details.

## 7. Test one existing server with a no-op command

Prefer an already trusted host key. Disable multiplexing for the first isolated
check, use one session only, and run `true` so the remote configuration is unchanged:

```sh
ssh -o BatchMode=yes -o ControlMaster=no -o ControlPath=none \
  -o ConnectTimeout=15 nuri-card-host true
```

If the server is not yet in `known_hosts`, `StrictHostKeyChecking=accept-new` can
record a first-seen key, but it does not independently authenticate that key. Use an
existing trust source where one is available and record this limitation.

Success requires exit status zero and an OpenSSH authentication result using
`publickey`. A notification about missing `/usr/lib/ssh/ssh-askpass` was non-fatal
in the verified run; it did not prevent public-key authentication.

## Operational notes and failure map

Leave `FIDO2_PCSC_INDEX` and `FIDO2_DEVICE_INDEX` unset unless deliberately choosing
one discovered device. During signing, an explicit index disables the helper's
fallback across discovered devices:

```sh
unset FIDO2_PCSC_INDEX FIDO2_DEVICE_INDEX
```

Check which FIDO2 devices the helper discovers from the repository root:

```sh
.build/card-v1-python/bin/python -c "
import sys; sys.path.insert(0, 'scripts'); import nuri_pcsc; nuri_pcsc.patch_fido2()
from fido2.pcsc import CtapPcscDevice
print([str(device) for device in CtapPcscDevice.list_devices()])"
```

The generic `open_applet` path has a per-reader process lock, but the FIDO2
`patch_fido2` connection path does not acquire that lock at this revision. Until
that changes, avoid concurrent SSH/signing helpers. For repeated commands after the
isolated test succeeds, one deliberately managed OpenSSH `ControlMaster` can reduce
repeated card sessions; do not start competing masters.

| Error or observation | Response |
|---|---|
| `libfido2.so.1: cannot open shared object file` | Install the host `libfido2` runtime; rerun the local test. |
| Compiler rejects `-dynamiclib` on Linux | Build manually with `-shared -fPIC` as above. |
| Old provider path starts with `/Users/` | Restore the handle unchanged, but point `SecurityKeyProvider` to the Linux build. |
| `NO_DEVICE` or `device not found` | Check `pcscd.socket`, run the read-only inventory, unset explicit FIDO2 indices, and stop competing sessions. |
| Contact interface is unresponsive but NFC inventory works | Keep the card flat on the NFC/contactless pad and use that working interface; do not reset or provision it. |
| Existing handle is rejected | Verify card identity and handle provenance. Do not generate a replacement during recovery. |
| `Confirm user presence` appears without a physical prompt | Expected under this bridge; it is not evidence of fresh touch or PIN approval. |

The reusable agent workflow is in
[`skills/nuri-smartcard-ssh/SKILL.md`](../skills/nuri-smartcard-ssh/SKILL.md).
