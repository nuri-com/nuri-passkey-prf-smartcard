# Firefox on Debian: the card as a website security key (UNVERIFIED)

```mermaid
flowchart LR
  W["Website<br/>navigator.credentials"] --> F["Firefox<br/>WebAuthn, hidraw only"]
  F --> H["/dev/hidrawN<br/>virtual FIDO HID key"]
  H --> B["fido2-smartcard-bridge<br/>user service, /dev/uhid"]
  B --> P["pcscd<br/>OMNIKEY 5422 NFC"]
  P --> C["Card FIDO2 applet<br/>A0000006472F0001"]
  C --> R["PIN in Firefox<br/>user-entered only"]
```

Firefox on Linux reaches FIDO2 authenticators through USB HID only. A PC/SC
smartcard is not a browser transport on its own. The vendored applet README says
the same: "Firefox on Linux — Working, USBHID only"
([third_party/fido2-applet/README.md:169](../third_party/fido2-applet/README.md#L169)).

This guide records a host setup observed on **2026-12-17**. The bridge, the
virtual key and Firefox's read of the key were observed. **No passkey was
created, no PIN was entered in Firefox and no site login was performed.** Treat
every browser flow below as **UNVERIFIED** until someone completes it on their
own card and reports the result.

## What was built

Nothing in this repository runs the bridge. The bridge is third-party software
and is installed from its own upstream project. This guide adds:

| File | Purpose |
|---|---|
| `scripts/fido2-uhid/setup-root-prereqs.sh` | Root step, run once: load `uhid`, persist it, grant the seat user access to `/dev/uhid` |
| `scripts/fido2-uhid/fido2-smartcard-bridge.service` | Systemd **user** unit that runs the bridge |

The bridge itself is [nikstur/fido2-smartcard-bridge](https://github.com/nikstur/fido2-smartcard-bridge)
(MIT). It creates a virtual HID device through the kernel's
[UHID subsystem](https://docs.kernel.org/hid/uhid.html) and forwards the
browser's CTAPHID commands to the card over PC/SC. The repository already
contains a similar test-only wrapper
([third_party/fido2-applet/python_tests/ctap/ctap_hid_device.py](../third_party/fido2-applet/python_tests/ctap/ctap_hid_device.py));
this guide does not change the applet or the card.

## Observed host

| Item | Observed value |
|---|---|
| OS | Debian GNU/Linux 13 (trixie), x86_64 |
| Kernel | `6.12.121+deb13-amd64` |
| Browser | Mozilla Firefox 153.9.0esr |
| Python | 3.13.5 |
| Reader | HID Global OMNIKEY 5422, card on the contactless slot |
| Bridge | upstream commit `ce67428a75cbe9ebb7d46903b36f7d96825a7d0d` |
| Bridge dependencies | `fido2` 2.3.0, `pyscard` 2.3.2, `cryptography` 51.0.1 |
| systemd | 257 |

Other distributions, Firefox versions, readers and cards are **UNVERIFIED**.
The bridge's upstream README describes NixOS and Arch setups; those were not
used here.

## Install

The steps below are the ones that were run on the host above. `BRIDGE_DIR` is a
directory you own; it is not part of this repository.

```sh
export BRIDGE_DIR="$HOME/.local/share/fido2-smartcard-bridge"
git clone https://github.com/nikstur/fido2-smartcard-bridge "$BRIDGE_DIR"
python3 -m venv "$BRIDGE_DIR/.venv"
"$BRIDGE_DIR/.venv/bin/pip" install "$BRIDGE_DIR"
```

Run the root step once. It loads `uhid`, persists the module and installs a udev
rule that gives the active seat user access to `/dev/uhid`:

```sh
sudo bash scripts/fido2-uhid/setup-root-prereqs.sh
```

Install the user unit. The unit's `ExecStart` and `ReadWritePaths` use the
systemd `%h` specifier, so the path is your own home directory:

```sh
install -Dm644 scripts/fido2-uhid/fido2-smartcard-bridge.service \
  "$HOME/.config/systemd/user/fido2-smartcard-bridge.service"
systemctl --user daemon-reload
systemctl --user enable --now fido2-smartcard-bridge.service
```

The unit was run with `%h` in place on the observed host and the bridge started
normally.

Check that the virtual key exists and that your user may open it:

```sh
systemctl --user status fido2-smartcard-bridge.service
ls -l /dev/hidraw*
getfacl /dev/hidrawN   # the key created by the bridge
```

## Using it

1. Put the card on the reader's contactless slot.
2. On the site, choose the passkey or security-key option.
3. If a passkey browser extension intercepts the request, choose its **Use
   security key** action so Firefox's own WebAuthn code handles the request.
4. Enter the FIDO2 PIN in Firefox's prompt.

The bridge answers a new channel only if the card is on the reader. It polls
PC/SC for 10 seconds after the browser opens the key, then gives up until the
next request. The card therefore has to be present before the site asks.

`about:webauthn` is the read-only check: Firefox opens the key on page load and
lists its options and info without writing to the card. The Credentials tab
needs the PIN and can delete resident passkeys.

## Observed and unverified

| Item | Status |
|---|---|
| Service starts, virtual key appears as a hidraw device with a FIDO usage page | Observed |
| Firefox opens the key and sends `authenticatorGetInfo` (bridge log at `LOG_LEVEL=DEBUG`) | Observed |
| `getInfo`: FIDO 2.0/2.1, `rk`, `clientPin`, `credMgmt`, min PIN length 4, max message 1024, zero AAGUID | Observed |
| Registering a passkey on a site | **UNVERIFIED** |
| Signing in with a passkey | **UNVERIFIED** |
| Listing or deleting resident passkeys in `about:webauthn` | **UNVERIFIED** |
| Whether deleting a passkey frees memory for a new one | **UNVERIFIED** |
| Any site with an authenticator allowlist | **UNVERIFIED** |

## Capacity: what `remainingDiscoverableCredentials` means

The observed card reported `remainingDiscoverableCredentials: 0`. That number
is derived from free persistent memory, not from a count of free slots:

```java
short availableMem = JCSystem.getAvailableMemory(JCSystem.MEMORY_TYPE_PERSISTENT);
final short approx = (short)(availableMem / APPROXIMATE_STORAGE_PER_RESIDENT_KEY);
```

[third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java:5716-L5723](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L5716-L5723),
with `APPROXIMATE_STORAGE_PER_RESIDENT_KEY = 400`
([FIDO2Applet.java:176](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L176)).
A value of 0 therefore means less than 400 bytes of persistent memory are free.

Consequences, read from the applet source:

- **Resident (discoverable) credentials.** The slot array grows in batches of
  ten ([FIDO2Applet.java:93](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L93)).
  When it is full, `makeCredential` returns `CTAP2_ERR_KEY_STORE_FULL` (`0x28`)
  if memory is too low for another batch or for one more key
  ([FIDO2Applet.java:993-L1031](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L993-L1031)).
  On a card reporting 0, a registration that requires a resident key is
  expected to fail with that error. The expected failure was **not** observed;
  no registration was attempted.
- **Non-resident credentials.** The private scalar is wrapped into the
  credential ID ([FIDO2Applet.java:1120-L1127](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L1120-L1127)),
  so they do not occupy a slot and are effectively unlimited
  ([diy-card.md](diy-card.md)).
- **Deleting a resident credential** nulls its slot
  ([FIDO2Applet.java:4986-L5005](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L4986-L5005))
  and asks for object deletion
  ([FIDO2Applet.java:4869-L4872](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L4869-L4872)).
  Whether the card's garbage collection then returns enough memory is
  card-dependent and was not measured.

The "52 free at provisioning time" figure in [diy-card.md](diy-card.md) was
measured on a fresh reference card. A card that has carried other applets for
months can be at 0. Read the live value instead of assuming a capacity.

## Limits and safety

- **PIN.** The applet allows 8 tries ([FIDO2Applet.java:121](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L121)).
  Three wrong entries in a row need a power cycle before another try
  ([FIDO2Applet.java:130](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L130),
  [FIDO2Applet.java:6193-L6196](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L6193-L6196)).
  At 0 the applet re-randomises its wrapping keys, which permanently
  invalidates every credential it ever issued
  ([FIDO2Applet.java:6188-L6192](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L6188-L6192),
  [FIDO2Applet.java:5525-L5540](../third_party/fido2-applet/src/main/java/us/q3q/fido2/FIDO2Applet.java#L5525-L5540)).
  Never test the PIN path with a guessed value; a wrong PIN costs a try.
- **User presence is assumed.** The key advertises `up=true` without a touch
  check; see [fido2-user-presence.md](fido2-user-presence.md). A card left on the
  reader is available to the host.
- **One card session at a time.** Other PC/SC tools (`pkcs11-tool`,
  `opensc-tool`, a second probe) collide with the bridge and reset the card.
  This was observed once.
- **Virtual USB IDs.** The bridge publishes VID and PID `0x9999` and a zero
  AAGUID, so sites with an authenticator allowlist may refuse it.
- **Card rules are unchanged.** This setup installs no applet, changes no PIN
  and creates no credential. See [real-card-key-handling.md](real-card-key-handling.md)
  for what is destructive.
- **PKCS#11 is a different feature.** TLS client certificates use the card's PIV
  applet through OpenSC; see [hsm.md](hsm.md). Passkeys do not go through
  PKCS#11.

## Removing it

```sh
systemctl --user disable --now fido2-smartcard-bridge.service
rm "$HOME/.config/systemd/user/fido2-smartcard-bridge.service"
systemctl --user daemon-reload
rm -rf "$BRIDGE_DIR"
sudo rm /etc/udev/rules.d/70-uhid-uaccess.rules
```

The `uhid` module stays loaded until the next boot. `/etc/modules-load.d/uhid.conf`
can be removed with root if no other software needs it.
