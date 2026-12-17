# Changelog

```mermaid
flowchart LR
  S[Source changes] --> T[Software tests]
  T --> B[Artifact verification]
  B --> H[Separate physical-card acceptance]
```
## 2026-12-17 — Firefox on Debian through a UHID bridge (UNVERIFIED)

- Added `docs/firefox-uhid-bridge.md`: how to present the card to Firefox on Linux as a virtual USB HID security key using the third-party `fido2-smartcard-bridge`, with the root prerequisite script and systemd user unit in `scripts/fido2-uhid/`.
- Observed on 2026-12-17 on Debian 13 with Firefox 153.9.0esr: the service starts, the virtual key appears, and Firefox opens it and reads `getInfo`. **No passkey was created, no PIN was entered in Firefox and no site login was performed.** Passkey registration, sign-in, credential management and the effect of deleting a resident credential remain **UNVERIFIED**.
- Documented that `remainingDiscoverableCredentials` is free persistent memory divided by 400 bytes per key, so a card reporting 0 will answer `CTAP2_ERR_KEY_STORE_FULL` to a resident-key registration, and that non-resident credentials do not use a slot.
- Linked the guide from the README and the documentation index. The card, its applets and its PIN state were not changed by this setup.

## 2026-12-16 — Align the private NDA companion repository name

- Renamed `nuri-com/nuri-card-private-smartcard` to `nuri-com/nuri-passkey-prf-smartcard-private`; the repository ID, private visibility, history, issues, and pull requests are preserved, and the old URL redirects.
- Updated current README and documentation cross-links. Older changelog entries retain the historical repository name.

## 2026-12-14 — Native Linux SSH recovery with existing credentials

- Added `docs/ssh-linux.md`: verified manual `-shared -fPIC` provider build on Omarchy/Linux, pinned Python environment, `libfido2` runtime fix, read-only card identification, NFC/contactless reader selection, existing-handle restoration, local signature verification and a no-op `publickey` SSH check.
- Added `skills/nuri-smartcard-ssh/SKILL.md`: a sanitized, recovery-first agent workflow that preserves existing cards and credential handles and never treats enrollment as diagnosis.
- Linked the guide from the README, SSH setup, documentation index and reader compatibility evidence. The macOS-oriented installer remains **UNVERIFIED** on Linux; other distributions, OpenSSH versions, readers and aliases remain unverified.

## 2026-11-26 — Opt-in FIDO2/WebAuthn PC/SC Security Key for any HTTPS site in Brave/Chrome

- `host/webauthn_bridge.py`, `host/nuri_card_host.py`: added `fido2_create` and `fido2_get` alongside the `connect.nuri.com`-locked `webauthn_*` methods, validating clean HTTPS/localhost origins and suffix-matched non-TLD `rpId` values while redacting PINs on errors.
- `extension/background.js`, `extension/inpage.js`, `extension/content.js`, `extension/popup.html`, `extension/popup.js`, `extension/approve.js`: added a per-site **FIDO2 Security Key** opt-in toggle in the side panel (`chrome.storage.local.fidoOrigins`, off by default), `navigator.credentials.create`/`get` WebAuthn shim when enabled for that site (bypassing platform/Touch ID or unplugged-card requests), and popup PIN approval.
- Added unit tests in `host/test_webauthn_bridge.py` (`Fido2GenericTests`) and `extension/test/fido2.test.js`.

## 2026-11-26 — On-card 2FA (TOTP) in Chrome/Brave extension + native host

- `host/totp_commands.py`, `host/nuri_card_host.py`: added `totp_status`, `totp_code`, and `totp_put` supporting both TOTP applet v1.0 (raw PUT, no PIN) and v1.1 (PIN-authenticated PUT, 5 tries), Base32 / `otpauth://totp/` URI parsing, and zeroized secret/PIN buffers.
- `extension/popup.html`, `extension/popup.js`, `extension/background.js`, `extension/content.js`, `extension/ui.css`: added a side-panel **2FA Code (TOTP)** live countdown view, secret setup form, clipboard copy, and explicit user-clicked **Fill in Tab** autofill for OTP inputs (e.g. Hetzner 2FA), gated to `trustedToolbar` only.
- `host/install-macos.sh`, `scripts/package-chrome.py`, `scripts/card-totp.py`: bundled `host/totp_commands.py` into installer snapshots/SHA256SUMS and updated `scripts/card-totp.py put` to handle v1.0 applets + `otpauth://` URIs cleanly.
- Added unit tests in `host/test_totp_host.py` and `extension/test/totp.test.js`.

## 2026-11-25 — MuSig2 v1.18: transactional CHANGE_PIN (INS 0x23) for new cards

- `card/musig2/NuriMuSig2v019.java` (`1.18`, `0x0112`): added transactional `INS_CHANGE_PIN` (`0x23`, `Lo(1) || oldPIN || Ln(1) || newPIN` with `JCSystem.beginTransaction()`, APDU buffer wipe, session reset, and nonce burn) and updated `dist/nuri-musig2-v20-keygen{,-aid2,-aid3}.cap` + `dist/SHA256SUMS` + `dist/README.md` (`CARD_V1_RELEASE_VERIFIED`).
- `test/musig2-jcardsim/PinHardeningTest.java`, `NonceLifetimeTest.java`, `scripts/nuri_musig2_card.py`: added jCardSim `CHANGE_PIN` hardening coverage (`1245` checks) and `change-pin [--stdin]` CLI support.
- `docs/musig2-pin-and-hardening.md`, `README.md`: documented that `v1.18` is ready in `dist/` for all fresh blank cards while funded `v1.17` cards (such as `87E5470B`) intentionally stay untouched so no private key is wiped by reflashing.

## 2026-11-25 — Document per-applet PIN/PUK map, Apple NFC vs PIV boundary, and MuSig2 v1.3.0 CHANGE_PIN roadmap

- `README.md`: added one-glance `PINs, PUKs, and Apple flows` table under `Moving parts` (clarifying FIDO2 iPhone NFC vs PIV macOS login, isolated applet PINs, and backup-card provisioning without cloning) and added `CHANGE_PIN` for `v1.3.0` to the MuSig2 roadmap row.
- `docs/musig2-pin-and-hardening.md`: documented why `v1.2.0` MuSig2 (`SET_PIN` once-only, no `CHANGE_PIN`) stays frozen for live funded cards and scheduled transactional `CHANGE_PIN` (matching `ETH2`) for `v1.3.0`.

## 2026-11-24 — Nuri Card Setup.app: Nuri icon, FIDO2/PIV PIN verify & all-applet fix

- `mac/AppIcon.png` + `scripts/build-mac-piv-app.sh`: bundle the official 1024×1024 Nuri icon into `AppIcon.icns` (`CFBundleIconFile`) and refresh app metadata.
- `mac/NuriCardSetup.swift`: fix `InventoryCard` JSON decoding against `scripts/card-readers.py --json` (so `FIDO2`, `Feitian-FP`, `NuriAuth`, ATR, and chip metadata display again), add **FIDO2 PIN Verify / Change** (`8`-try counter + soft-lock hint) and **PIV PIN Verify**, and make the window scrollable.
- `scripts/manage-fido2-pin.py` (`--reader`, `--stdin`, `--json`) and `scripts/card-piv-setup.py` (`--verify-pin-stdin`): non-argv stdin/JSON PIN verification and status probes.

## 2026-11-24 — Moving-parts architecture docs, feature-status sync & docs-links fix

- `README.md`: added `Moving parts: how the repo fits together` diagram and build/run map covering `mac/NuriCardSetup.swift` (`Nuri Card Setup.app`), `bin/nuricard`, `extension/` + `host/`, `scripts/home-cosigner/`, and the `nuri-card-private-smartcard` NDA boundary; updated Feature Status and Repo Layout tables.
- `docs/README.md`, `docs/user-verification.md`, `docs/feature-status.md`: indexed missing `user-verification.md` and `87E5470B` Feitian/NuriAuth receipts, added required Mermaid diagram to `docs/user-verification.md`, and synced stale planned rows with 2026-11-18..24 hardware proofs (`test/docs-links.test.js` green).

## 2026-11-24 — Direct CLI Nuri Connect approver over PC/SC + USB-HID PRF (`nuricard connect`)

- Add `scripts/connect-approve.mjs` + `scripts/connect-card-webauthn.py` (`npm run connect:approve`, `bin/nuricard connect <approval_url>`) to approve `connect.nuri.com` sessions (`agent_grant`, `wallet_connect`, `ethereum_personal_sign`, `ethereum_typed_data`, `ethereum_transaction`, `nostr_event`) directly over PC/SC Nuri Smartcard or USB-HID FIDO2 security key via `host/webauthn_bridge.py` with zero browser or Chrome extension.
- Add read-only hardware probe (`nuricard connect --probe`) and native macOS hidden-input PIN + credential-chooser dialogs (`osascript`) for non-TTY AI agent shells so PINs go directly from macOS UI into card memory (zeroized in `finally`) without entering chat/LLM context.
- Align `credential_pubkey_b64u` submission with `connect.nuri.com` browser behavior (avoids `arkade_credential_pubkey_mismatch` on legacy/card credentials); verified live end-to-end on OMNIKEY 5422 (`HID Global OMNIKEY 5422 Smartcard Reader 01`) approving `wallet.nuri.com` `agent_grant` session `b90105da...` → `0x408Eae4b6A41e9205ccD35c0A38a8A439C34e495`.
- Zero new npm dependencies: implements RFC draft-irtf-cfrg-xchacha `HChaCha20` + `XChaCha20-Poly1305` over Node's native `chacha20-poly1305`, byte-identical Nuri wallet & Agent Grant derivation, and `scripts/run-card-python.sh` Python 3.10+ venv fast-path + Homebrew auto-discovery.
- Add `test/connect-approve.test.js` (5/5 passing: RFC XChaCha20-Poly1305 vectors, origin guard, wallet/agent round-trip, and mock end-to-end `agent_grant` approval; cross-verified byte-for-byte against `wallet-paymentrequired-com`).

## 2026-11-23 — Card WebAuthn multi-credential selection & inline creation PRF

- `host/webauthn_bridge.py`: return public credential descriptors (`id`, `name`,
  `displayName`, `userId`) on `AMBIGUOUS_CREDENTIAL` when a card holds multiple
  discoverable credentials for `nuri.com`, and resolve creation-time PRF with a
  second UV assertion inside the same `webauthn_create` request for cards lacking
  CTAP2.1 `hmac-secret-mc`.
- `extension/background.js`, `extension/approve.html`, `extension/approve.js`,
  `extension/ui.css`: keep the approval popup open on `AMBIGUOUS_CREDENTIAL`,
  present a dropdown of card-offered credentials (fail-closed against unoffered
  or site-disallowed IDs), and retry `webauthn_get` with `allowCredentials`.
- Added CTAP2 `0x08` (`authenticatorGetNextAssertion`) in `host/soft_ctap2.py`;
  12/12 `host/test_webauthn_bridge.py`, 86/86 `host/test_host.py`, and 61/61
  extension tests pass.

## 2026-11-20 — All-card discovery in native Mac app

- `Nuri Card Setup.app` now lists every PC/SC-detected physical card (Feitian,
  IDEX, NXP) from `scripts/card-readers.py --json` and merges PIV details from
  `scripts/card-piv-setup.py --list-piv`, instead of PIV-only discovery.
- Actions are gated per card: PIV PIN/pairing only on cards with a PIV applet,
  Feitian MATCH/ENROLL only on cards with `FPSVCApplet`, NuriAuth only on cards
  with the NuriAuth applet. IDEX fingerprint sensor presence is shown, but its
  vendor SDK is not yet wired into the app.
- `scripts/card-readers.py` now prefers contact readers and deduplicates
  dual-interface cards by CPLC serial, so a contactless duplicate no longer
  appears twice. Seven fake-reader tests pass, including the new dedupe case.

## 2026-11-20 — NuriAuth PIN / fingerprint policy bridge (experimental)

- Added vendor-neutral on-card `pin`, `or`, and `and` policies with transient
  sessions, five PIN tries, three fingerprint tries and a Shareable-Interface
  protected client. Initial registration chooses the Feitian policy; runtime
  switching/status on that OS is explicitly not claimed.
- Native Mac app adds first-time NuriAuth registration and one-connection PIN,
  fingerprint, and PIN+fingerprint authorization checks. Correct LIST decoding
  fixed: Feitian `03` is a two-template bitmap, not three templates.
- PC/SC now takes a reentrant per-reader process lock so app and CLI fingerprint
  operations cannot reset each other's ACR39U sessions (`0x80100016`). All 47
  PC/SC tests pass; two concurrent real-card LIST processes both succeed.
- 86 simulator checks pass. Real card `87E5470B`: OR+PIN returned protected
  `OK`; AND+PIN-alone was denied; no-touch fingerprint returned `63E9`.
  Successful MATCH/full AND and wallet signer binding remain unfinished.
  [Interface/limits](docs/user-verification.md), [receipt](docs/proofs/real-card-87E5470B-nuriauth.json).

## 2026-11-20 — Feitian fingerprint management in the native Mac app

- `scripts/card_fingerprint.py`: read-only LIST, on-card MATCH and additive
  12-touch ENROLL for Feitian `FPSVCApplet` on card `87E5470B`; no template or
  applet delete operation. JSON-lines progress keeps biometric images/templates
  off the host and reports sensor timeout/no-memory/no-match errors explicitly.
- `Nuri Card Setup.app`: detects Feitian capability in the existing deduplicated
  PIV scan, shows template count and adds Match / guided Enroll controls with
  live touch progress. The UI states that sensor matching does not unlock PIV,
  FIDO2, macOS or wallet signing.
- Hardware proof: ACS ACR39U `T=0`, SELECT and LIST passed, two pre-existing
  templates preserved ([receipt](docs/proofs/real-card-87E5470B-feitian-fingerprint.json)).
  No-touch MATCH timed out as designed; successful MATCH and new enrollment are
  not claimed yet. Six fake-card protocol tests pass.

## 2026-11-03 — fingerprint card and reader handling

```mermaid
flowchart LR
  T[Owner thumb] -->|MATCH 0.8-1.4 s| UV[MuSig2-UV / ETH2-UV]
  P[PIN] --> UV
  R[card-readers.py] -->|SELECT + GET DATA only| X[ATR, CPLC serial, applets]
```

- Fingerprint OR PIN on the IDEX TrustedBio card B2183751, real-card proof with
  the owner's thumb: 3 of 4 rounds MATCH, each match unlocked the applet, the
  fourth was a 4 s no-finger timeout. Interface and limits in
  `docs/fingerprint.md`; vendor NDA builds stay in the private repo.
- `scripts/card-readers.py`: read-only inventory of every PC/SC reader (ATR,
  CPLC serial, chip, Nuri applets), plus a measured reader matrix in
  `docs/readers.md` (OMNIKEY contact and contactless work, CASTLES EZCCID
  answers a pseudo ATR and fails every APDU on macOS 15.5).
- `card-setup.sh` no longer asks for a reader when exactly one card is present,
  and shows card serials when several are.
- Tests: `test/test_card_readers.py` (6), `test_card_setup.py` (17).

## Unreleased — 2026-10-30 — Home cosigner: the card as a permanent local service — Hermes Agent

- `scripts/home-cosigner/install-macos.sh` installs a LaunchAgent
  (`~/Library/LaunchAgents/com.nuri.home-cosigner.plist`, `RunAtLoad`,
  `KeepAlive` on unsuccessful exit, `ThrottleInterval` 30) that runs `run.sh`, so
  the card in the reader signs for a local agent across logins and crashes. Logs
  go to `~/.nuri-card/logs/home-cosigner.log` (0600 in a 0700 directory). The
  installer never asks for or prints the PIN; it prints the one-time
  `security add-generic-password` command.
- `scripts/home-cosigner/run.sh` reads the PIN via
  `security find-generic-password -w` (or a 0600 file, Linux source), loads
  `NURI_READER` from `~/.nuri-card-host/bitcoin.env`, requires Python 3.10+/Node
  22+, exports `NURI_CARD_PIN`/`NURI_FIDO_PIN` and execs the existing server in
  real-card mode. The value stays out of argv and out of every log line; a
  missing PIN exits 78 with the exact keychain command.
- `POST /api/send {to, amount, execute}` in
  `scripts/local-card-cosign-server.mjs` is the agent one-liner: it shells out to
  the proven `scripts/send/cli.mjs` path, derives the CLI's `NURI_SEND_CONFIRM`
  from the request, gives every request a unique receipt, and redacts the PIN in
  failure text only (a substring swap over successful JSON also rewrites
  addresses that contain it). No limits or allowlist: the calling agent owns
  policy.
- `scripts/home-cosigner/install-linux.sh`: `systemd --user` unit with the PIN in
  a 0600 file. Written against the macOS twin; UNVERIFIED on hardware.
- Tests: `test/home-cosigner.test.js` checks the plist (and `plutil -lint`), file
  modes, the no-PIN refusal, the 0600 file gate, and the endpoint's argument
  passthrough, confirmation binding, 503/502 paths and PIN redaction with a fake
  CLI. No reader, no card, no network.
- Docs: `docs/home-cosigner.md` (health check, dry run, one-liner, uninstall,
  troubleshooting, honest limits), linked from the README agent-tools table and
  `docs/diy-card.md`.

## Unreleased — 2026-10-30 — One command from blank card to working card — Hermes Agent

- `scripts/card-setup.sh`: eight numbered steps from a bought blank card to all
  seven applets installed and verified in about 10 minutes. Preflight, pinned
  GlobalPlatformPro, private Python environment, deny-list and the exact PC/SC
  reader picker are shared with `scripts/diy-key.sh` through the new
  `scripts/lib/card-common.sh`, so both scripts run the same code.
- ETH1 is no longer part of the standard set. `card-setup.sh` passes the new
  `PROVISION_SKIP_ETH1=YES` opt-out to `scripts/provision-card-v1.sh`, so a new
  card gets FIDO2, MuSig2 AID1, TOTP, ETH2, MuSig2 AID2, MuSig2 AID3 and the vault,
  and ETH2 (PIN, 5 tries + PUK) is the only Ethereum signer. The bundle installer
  keeps ETH1 by default, because the demo card still uses the PIN-less 1.5 applet;
  with the opt-out it also guards on ETH2 instead of ETH1. A card that already has
  ETH1 still verifies, and `--resume` never installs it.
- Safety: reads CPLC and ATR before anything else, refuses a deny-listed serial,
  checks the public default admin key with **one** auth attempt, refuses a
  non-blank card (exit 0, nothing written), and always requires the serial typed
  back (`--serial` for agents). The five proven install steps run unchanged.
  `--dry-run` writes nothing, `--resume` installs only what is missing,
  `MUSIG2_REINSTALL` is always unset so nothing is ever deleted.
- Ends with a read-only registry diff and a SELECT of every applet, then
  `CARD_SETUP_VERIFIED <serial>`, a private log under `~/.nuri-card/logs/` and
  the PIN, SSH, Chrome and seal steps.
- `scripts/card-setup-card.py`: CPLC/ATR read and applet SELECT over
  `scripts/nuri_pcsc.py`, so cheap T=0-only readers work.
- Tests: `test/test_card_setup.py` plus `test/fake_gp_setup.py` and a fake
  pyscard package, no hardware. Runs in CI next to `test_diy_key.py`.
- Docs: shopping list and the one command at the top of `docs/diy-card.md` and in
  the README DIY section; the by-hand steps stay below as "What the script does".

## Unreleased — 2026-10-30 — Chrome 0.3.0: Bitcoin account in the extension — Hermes Agent

- Side panel is now a Nuri account view: one Bitcoin total over Arkade VTXOs,
  boarding and the onchain MuSig2+CSV rail (each with its full address), then the
  unchanged Ethereum balance.
- **Proven on the real card** (demo card `87E5470B`, AID3 v1.17, OMNIKEY 5422 top
  slot) through the installed host exactly as Chrome calls it: `info`,
  `bitcoin_info`, `bitcoin_balance` all ok, total 10,465 sats = Arkade 4,458 +
  boarding 0 + onchain 6,007, username `arkade`, addresses equal the README money
  table.
- Addresses from the live `nuri_client_recovery_v1` contract (`deriveAddresses`,
  the same derivation `scripts/send` spends from), never the SDK default contract.
  Regression test on the live public values fails on the previous code.
- Fixed: host module loaded twice when run as a script, so every `bitcoin_*` call
  failed `INFO_REQUIRED` after a good `info` (`sys.modules` alias).
- Installer: Bitcoin settings in `~/.nuri-card-host/bitcoin.env`
  (template `host/bitcoin.env.example`), pinned npm dependencies via `npm ci
  --omit=dev`, card drivers on the host venv Python instead of Chrome's bare `PATH`.
- Receive: ark address, boarding address and a Lightning invoice (invoice not yet
  run live).
- Send from the panel is fail-closed (`SEND_UNSUPPORTED`) until it uses the
  proven `scripts/send` script-path signing; use `scripts/send/cli.mjs` to send.
- host: `bitcoin_info`, `bitcoin_balance`, `bitcoin_invoice`, `bitcoin_preview`,
  `bitcoin_sign_partial`, `bitcoin_cancel` (`host/bitcoin_commands.py`).
- Tests: host 86 (1 skipped), bitcoin host 13, webauthn 10, extension 58, bridge 9,
  `npm test` 131.


## Unreleased — 2026-10-30 — DIY card admin-key change, real-card proven — Hermes Agent

- `879eb79` card_lock: SCP02/DES3 keysets, exact dual-slot reader selection, CI step.
- `db5aea1` rotation via `--lock`; gp 24.10.15 NPEs on `--lock-enc/mac/dek` (GPTool.java L801).
- `09d66ff` `scripts/diy-key.sh`: one-command wizard, pinned gp.jar, reader picker, deny-list, encrypted escrow.
- `f842fab` docs/diy-key.md exact how-to + README section + LLM agent runbook.
- `f6807d1` real-card E2E on `57274221` (JCOP 2.4.1, SCP02 DES3): two lock/undo cycles through the wizard,
  `CARD_LOCK_VERIFIED` + `CARD_DEFAULT_KEYS_RESTORED_VERIFIED` both times, final default-key `gp -l` lists
  ISD + 8 applets. Fixed wizard escrow-path display (prompt-prefixed line). Reusing an existing escrow
  path refuses before any rotation. Receipt: `docs/proofs/real-card-57274221-gp-lock.json`.
  Not merged, not released. Card-specific GP retry limits stay UNVERIFIED.

## v1.2.0 — 2026-10-29 — Card-signed Bitcoin on mainnet, fast MuSig2 — Hermes Agent

Before: `v1.1.0` co-signed MuSig2 on the card only in an unfunded test, on the
software scalar path, which later measured 75.7 s per FINALIZE on hardware. Now: card
`87E5470B` co-signed a live mainnet Arkade send through the new AID3 applet 1.17,
and the operator reports about 2.0 s per FINALIZE. The 1 s target is not reached.

Applets (CAPs in `dist/`, sha256 in `dist/SHA256SUMS`, reproducible via
`npm run card:release:verify`), new or changed since `v1.1.0`:

| Applet | Package / applet AID | Version | CAP sha256 |
|---|---|---|---|
| MuSig2 AID3 (new) | `4E5552494D554733` / `4E5552494D55473301` | 1.17 | `d6f1cef2886166630132c6cc65b73580315686038e331bf3229f5058833ff7a9` |
| MuSig2 AID2 | `4E5552494D554732` / `4E5552494D55473201` | 1.17 | `972848969e3e58dc72d30b511247b7f4eb01f7b0350f58f78b5ee6c2c2ee889b` |
| MuSig2 original | `4E5552494D5547` / `4E5552494D554701` | 1.17 | `2eb4c417274c20bcc36cd0be6a5a61dc33c7b7bb7c22dc399d650ea72cee8741` |
| ETH signer v2 (PIN) | `4E55524945544832` / `4E5552494554483201` | 2.1.0 | `f1e7eef017a36a9218d095cabcb195b8283534c34081bd36828dc92aef5d8403` |
| ETH signer v1 (demo) | `4E555249455448` / `4E55524945544801` | 1.5 | `627649805d0fd7042ebefe08f5f2e50da8556bd109752904116ec1f86e07e470` |

FIDO2, FIDO2-up, OATH TOTP, vault and the PKCS#11 module are
byte-identical to `v1.1.0`. CI job `card-release` rebuilt every CAP from main
`f95d77ce9cffd776c866002a8b0fad3c2350fe3d` with identical components
(`CARD_V1_RELEASE_VERIFIED`, [run 40795980738](https://github.com/nuri-com/nuri-passkey-prf-smartcard/actions/runs/40795980738)).
ETH v1 1.5 (d4dbdd9, below) came after that run; the `card-release` job of
#42 rebuilt it with identical components.

Card and signing:

- AID3: `scripts/build-musig2-aid3.sh` builds package `4E5552494D554733`, applet
  `4E5552494D55473301` from the current MuSig2 sources in a temporary tree and
  normalizes CAP ZIP metadata. Release build, manifest, component verification
  and source inventory include it. Additive install; no existing instance deleted.
- Independently authored MIT RSA-square multiply: `2ab=(a+b)^2-a^2-b^2`,
  768-bit RSA NOPAD exponent two, fixed folding reduction modulo n and p.
  Unsupported providers fail installation closed. No GPL arithmetic was read or
  copied (a287784, ed73ea7).
- Applet 1.17: the full-width known-answer tests moved from INSTALL, where they
  returned `6985` on the real card, to the first multiply. A failure throws
  `6F31` and they run again on the next call; install still probes 3^2 = 9. The
  test buffer is transient (407691b, da94f7a).
- Regression disclosure: `00ce5b2` replaced inherited scalar multiplication
  with the MIT clean-room fixed-iteration software loop. Its hardware latency
  was not timed during that integration; simulator correctness did not establish
  acceptable physical-card performance. The software path later measured 75.7 s.
- Timing history on card `87E5470B`, OMNIKEY 5422. v1.16: five verified BIP340
  signatures, FINALIZE 5164.75 / 5194.75 / 5195.32 ms min/median/max, GET_NONCES
  290–294 ms; SSH checks passed before/after each card-write step; one wrong PIN
  returned 63C4, the correct PIN restored five tries
  ([receipt](docs/proofs/real-card-87E5470B-musig2-aid3-fast.json)). v1.17: about
  2.0 s, operator-reported, no timing receipt. Blinding, double computation and
  PIN/session/nonce protections are unchanged.
- ETH2: tear-safe transactional SET/CHANGE/UNBLOCK for PIN and PUK with
  simulator tests (#26). Version bytes stay 2.1.0; the CAP hash changes. The
  `v1.1.0` ETH2 hardware receipt covers the previous CAP.
- ETH1 1.5: set the secp256k1 cofactor (`setK(1)`) on both EC keys. On NXP
  JCOP 2.4.1 card `57274221` (CPLC fabricator `4790`, ATR `JCOPv241`), ETH1 1.4
  answered `6F00` to KEYGEN and then to GET_PUBKEY. KEYGEN marks the key as born
  before the EC operation, so that instance stays unusable: delete package
  `4E555249455448` and install 1.5. On the same card 1.5 returned KEYGEN `9000`,
  one-shot guard `6989` and two EIP-191 signatures, each recovered by
  python-ecdsa and ethers to `0xe08bDE52Fa83C6a7b96cbd8dE1437aF1036cC500`
  ([receipt](docs/proofs/real-card-57274221-eth1-cofactor.json), d4dbdd9;
  source comment 470c985, same CAP).
  ETH2 and MuSig2 already set the cofactor. The Infineon demo card (fabricator
  `4090`) has not run 1.5.

Bitcoin and Arkade:

- Live mainnet end-to-end receipt, 2026-10-28 19:12:58 UTC, card `87E5470B`:
  passkey + PRF, Nuri auth, card and Nuri MuSig2 partials, operator finalization.
  546-sat Arkade self-send, fee 0, 4/4 steps verified, transaction
  `13eba05423df9915bea4d13b1d6b488c9de7cf1ee24ac3defa24c23687b9a8a8`
  ([receipt](docs/proofs/e2e-proof.json), bbd291e). The receipt does not record
  the applet version or the installed CAP hash.
- Arkade bridge with public-only PRF proof; reusable card send CLI
  `npm run arkade:send` and guarded end-to-end proof `npm run arkade:proof`
  (e93fa31, bd1f85f, ecd051e). Receipt and log paths are repo-relative; dry runs
  write under `_launch/out/e2e-proof` and never overwrite the committed hardware
  receipt (0dafcc5).
- Add `scripts/send/board.mjs`: settle confirmed onchain boarding UTXOs into a
  card-owned Arkade VTXO. Dry run is GET-only and prints the boarding UTXOs,
  the operator-fee plan and the exact approval requests; `--execute` needs
  `NURI_SEND_CONFIRM=board-<sats>`. One passkey assertion, then card MuSig2 for
  the proof, the batch tree and the boarding input. Software-card tests cover
  the nested tree share end to end. Live mainnet fixes: two-round tree signing,
  per-input sighash, `/v4` paths, one reader reconnect for pubkey/nonces, never
  for FINALIZE (#39).
- Zero-funds live Arkade 2-of-2 harness with a pluggable card signer (#32).
- Android NFC demo: card MuSig2 PIN signature and a card wallet with derived
  onchain balance (#30).

Docs and CI:

- README and site: product-first README, comparisons, HSM + PKCS#11 guide,
  capability reference, live money table checked 2026-10-29 00:07 UTC
  (#33–#36, e49a811, b89a1f8).
- MuSig2 CAP triplet imported from a pinned cloud CI build and refreshed after
  the transient KAT buffer fix ([import record](dist/README.md)); CI retains
  rebuilt release artifacts and parses README and proof Mermaid diagrams
  (2f48a1c, 1037186, e0b72a5, 5e61e55).
- Repository package and lockfile version: `1.2.0`; Chrome stays `0.2.0`.

Open: the 1 s FINALIZE target, a v1.17 timing receipt, the installed CAP hash on
the card, the KAT pass-flag tear window (`card/musig2/RsaMultiply.java:23,104-111`),
hardware tear tests for ETH2, physical fault/side-channel qualification. Not
externally audited; not a certified hardware wallet.

## v1.1.0 — 2026-10-22 — Real-card PIN signers — Hermes Agent

Applets (CAPs in `dist/`, sha256 in `dist/SHA256SUMS`, reproducible via
`npm run card:release:verify`):

| Applet | Package / applet AID | Version | CAP sha256 |
|---|---|---|---|
| ETH signer v2 (PIN) | `4E55524945544832` / `4E5552494554483201` | 2.1.0 | `158088eec670eab578fc81d4621087c3752e4001f7afcf288e8ff48b01f9261e` |
| MuSig2 PIN2, AID2 | `4E5552494D554732` / `4E5552494D55473201` | v1.15 build, protocol pin-1.14 | `bb28841d923b4a709ac1c688d3c0926753b5abd46aefe8678e9d986dd6f81f8b` |

- Real card `87E5470B` (OMNIKEY 5422), additive installs, no DELETE; FIDO2
  `A0000006472F0001` and SSH access preserved (`ssh -o BatchMode=yes` checked
  before/after every step).
- ETH2: SET_PIN, VERIFY, on-card KEYGEN; SIGN without VERIFY returns `6982`;
  native host `sign_hash` returns `PIN_REQUIRED` without PIN.
  Receipt `docs/proofs/real-card-87E5470B-eth2-pin.json`.
- MuSig2 AID2: `scripts/build-musig2-aid2.sh` (now part of the release build);
  host scripts select it via `NURI_MUSIG2_AID=4E5552494D55473201`.
  `REAL_CARD_COSIGN_FLOW_OK`, both partials and BIP340 signature verified;
  KEYGEN/GET_NONCES without VERIFY return `6982`. Not broadcast, not funded.
  Receipt `docs/proofs/real-card-87E5470B-musig2-aid2-cosign.json`.
- Connect WebAuthn+PRF via native host on the real card (`8a8ebbc`).
- Fix: `scripts/package-chrome.py` now ships `host/webauthn_bridge.py`, which
  `host/install-macos.sh` requires.
- README audited claim by claim against code; per-feature evidence moved to
  `docs/feature-status.md`.
- Open: live connect.nuri.com browser E2E, on-chain spend from the new MuSig2
  key, CA attestation (`verified=false`).

## 1.0.2 launch-branch notes

### 2026-10-20 — Readable Nuri side panel — Hermes Agent

Version: 1.0.2 unreleased; Chrome extension 0.2.0.

- `ab6a413`: native side panel, 17px body/30px title, official production-app
  icons and collapsed technical/attestation details. Simulator remains labelled.
- `ab6a413`: preserve OKX's existing injected provider; 34 extension tests pass.
  Signing inside OKX is not implemented; PIN on/off is deferred, without card changes.
- `ab6a413`: register the simulator host in the isolated Chromium user-data
  profile; preserve signature-match DOM nodes when appending test logs.
  Local Chromium verifies a live SIDE_PANEL context, layout and three recovered
  signatures. Host suite: 86 tests run, one intentional skip. No physical card,
  installed host, personal browser profile or production changes.

### 2026-10-20 — Chrome installation package — Hermes Agent

Version: 1.0.2 unreleased; Chrome extension 0.2.0.

- `3639a7c`: create a clean folder with root `manifest.json`, ZIP, START HERE
  instructions and minimal host installer; refuse to overwrite existing paths.
- Add actual Chromium UI and Python native-messaging acceptance in explicit
  simulator mode, repeated three times in cloud CI with downloadable evidence.
  Physical-card signing, PIN, broadcast and release qualification remain separate.
- Existing working card, SSH keys, installed host and production remain unchanged.

### 2026-10-19 — ETH1 acceptance hardening — Hermes Agent

Version: 1.0.2 (unreleased launch changes). Updated: 2026-10-19 CEST.

- `7b394bcb914aa89bd0ad9757822cdb445d8a4470`: malformed, mismatched and
  unrecoverable ETH1 signatures close the connection and exit non-zero, preventing
  a false downstream card-acceptance success.
- `e7c98280b59a337d8c9e1f7c8919a6c10689b8c7`: fake-reader regressions exercise
  the actual script process and expose acceptance of invalid zero/order scalars.
- `7fb9cf83d715b36cd67b0c39a2d8d2c88e4889ea`: reject out-of-range ECDSA
  scalars and invalid secp256k1 recovery points before recovery arithmetic.
  [Cloud CI](https://github.com/nuri-com/nuri-passkey-prf-smartcard/actions/runs/39173633215)
  passed `node-tests`, `card-release` and `virtual-card`; 47 PC/SC fake tests and
  79 Node tests passed. No physical-card access, merge or deployment in this change.

- Minimal public documentation: consolidated user guides; deleted stale session,
  planning, incident and vendor-email/PDF material. Historical proof records are
  isolated under `docs/proofs/` and are not fresh launch acceptance.
- MuSig2 nonce lifetime and PC/SC transport handling are documented in
  [nonce handling](docs/musig2-nonce-lifetime-fix.md) and [readers](docs/reader-compatibility.md).
- ETH v2 is a separate applet with simulator coverage and optional PIN protection;
  fresh physical-card acceptance is UNVERIFIED. [ETH v2](docs/eth-applet-v2.md).
- TOTP has software HMAC-SHA1 fallback and PIN-protected secret replacement;
  code calculation remains ungated. [TOTP](docs/totp-applet.md).
- Local helper guards and extension/native-host trust boundaries are documented
  without claiming fresh browser or hardware acceptance. [Helpers](docs/helper-servers-security.md),
  [extension](docs/chrome-extension.md).

## 1.0.2 — public-core reproduction entrypoint

- Source, virtual tests and artifact comparison entrypoint:
  [scripts/reproduce-v1.sh:7–22](scripts/reproduce-v1.sh#L7-L22).
- Mobile verification still requires separate private design-system access;
  use `REPRODUCE_EXPO=NO` for the public-core path.
- Reproducibility is not hardware qualification. See [release](docs/release.md)
  and [acceptance](docs/acceptance.md).
