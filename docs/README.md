# Documentation index

```mermaid
flowchart LR
  I[This index] --> G[Setup and operations]
  I --> S[Security and protocol boundaries]
  I --> E[Bounded evidence and reproduction]
```

[Project README and feature status](../README.md) is the release summary.
[SECURITY.md](../SECURITY.md) is the disclosure policy. A simulator result is not
physical-card acceptance; historical evidence does not qualify new CAP revisions.

## Guides and protocols

- [acceptance.md](acceptance.md) — Blank-card and host acceptance procedure; the bundle remains an ETH1 demo installer.
- [arkade-card-e2e.md](arkade-card-e2e.md) — W35 zero-funds live registration/address/balance proof; spend-approval blocker and unexecuted card bridge.
- [proofs/w35-arkade-e2e.json](proofs/w35-arkade-e2e.json) — public live zero-funds receipt, distinct from local signature proof.
- [arkade-lightning.md](arkade-lightning.md) — Arkade signer interfaces and the boundary between signatures, broadcast and settlement.
- [attestation.md](attestation.md) — CA trust, per-applet identity/key binding, wire format and blank-spare personalization.
- [card-capability-summary.md](card-capability-summary.md) — Interface directory pointing to the canonical feature status and security model.
- [card-lock.md](card-lock.md) — Reversible GP management-key rotation with encrypted owner escrow; simulator only.
- [competitors.md](competitors.md) — Sourced comparison with Tangem, Keycard, Satochip, TAPSIGNER and Bitkey; public facts and documented attacks only.
- [diy-key.md](diy-key.md) — Exact home how-to for replacing the public default GP admin key with the DIY wizard: prompts, success tokens, undo and LLM agent runbook.
- [diy-card.md](diy-card.md) — Full at-home build: the reference card and reader, read-only preflight, install order, every PIN and feature, capacity, lost-card limits and the admin-key seal last.
- [card-secrets.md](card-secrets.md) — PRF-encrypted disk vault and trusted broker; separate on-card backend and agent limits.
- [card-vault-applet.md](card-vault-applet.md) — PIN-gated on-card HMAC/bearer slots and their different export boundaries.
- [chrome-extension.md](chrome-extension.md) — Chrome wallet installation, immutable approval, PIN/native protocol and demo steps.
- [e2e-proof.md](e2e-proof.md) — Generated end-to-end evidence, run with `node scripts/send/e2e-proof.mjs --dry-run`.
- [proofs/e2e-proof.json](proofs/e2e-proof.json) — Public stage-by-stage receipt, dry results do not claim physical execution.
- [eth-applet-v2.md](eth-applet-v2.md) — Current ETH2 mandatory-default PIN, commands, attestation and simulator coverage.
- [eth2-import-signer.md](eth2-import-signer.md) — Optional PIN-less NURIETH2 existing-key import, ACR39U/T=0 workflow and physical-card proof.
- [eth-signing-spec.md](eth-signing-spec.md) — ETH1 demo versus ETH2 digest-signing contract and host verification.
- [fail-closed-signers.md](fail-closed-signers.md) — Audit of every signer entry point: card absent is an error, simulators only with explicit flags, ETH1 behind `NURI_ALLOW_ETH1_DEMO=1`.
- [fingerprint.md](fingerprint.md) — Fingerprint OR PIN on the IDEX TrustedBio card: our VERIFY_FINGER interface, real-card results, honest limits; vendor NDA code stays private.
- [fido2-prf-baseline.md](fido2-prf-baseline.md) — Pinned FIDO2 build inputs, patches and simulator PRF mapping.
- [fido2-user-presence.md](fido2-user-presence.md) — UP is assumed, not a measured touch; PIN/UV and browser compatibility are separate.
- [firefox-uhid-bridge.md](firefox-uhid-bridge.md) — **UNVERIFIED** Firefox-on-Debian setup that presents the card as a USB HID security key through a third-party UHID bridge; install, use, observed `getInfo`, capacity semantics and removal.
- [gp-macos-troubleshooting.md](gp-macos-troubleshooting.md) — Classify GP/transport/install errors before attempting destructive changes.
- [hardware.md](hardware.md) — Exact CPLC observations, required algorithms and unqualified batch/model limits.
- [helper-servers-security.md](helper-servers-security.md) — Loopback-only HTTP/MCP pairing, scoped bearer files and resource/framing limits.
- [readers.md](readers.md) — Any CCID reader: read-only inventory tool, auto-selection, NURI_READER, measured reader matrix incl. the broken CASTLES EZCCID on macOS.
- [home-cosigner.md](home-cosigner.md) — Permanent local signing service: LaunchAgent/systemd user unit, PIN from the OS keystore, `POST /api/send` one-liner, no spending limits.
- [how-it-works.md](how-it-works.md) — Host transaction construction, PRF-derived secrets and card partial signing overview.
- [hsm.md](hsm.md) — secp256k1 PKCS#11/OpenSSL use: real card by default, labelled simulator only on request, ETH2 preferred, ETH1 only with the demo opt-in.
- [musig2-fast-mul.md](musig2-fast-mul.md) — RSA-coprocessor modular multiplication, reduction bounds and simulator/hardware evidence limits.
- [musig2-nonce-lifetime-fix.md](musig2-nonce-lifetime-fix.md) — Current 1.14 nonce reset/consumption and session-token boundary.
- [musig2-pin-and-hardening.md](musig2-pin-and-hardening.md) — Current MuSig2 PIN, token, blinding, point validation and one-shot keygen contract.
- [proofs/arkade-card-signer-proof.md](proofs/arkade-card-signer-proof.md) — Bounded source/simulator Arkade signer record, not live settlement.
- [proofs/hsm-openssl-sim.txt](proofs/hsm-openssl-sim.txt) — Path-normalized OpenSSL simulator transcript; not physical-card evidence.
- [proofs/real-card-signet-proof.md](proofs/real-card-signet-proof.md) — Retained historical Signet public values; no fresh chain/hardware attribution.
- [proofs/real-card-87E5470B-eth2-pin.json](proofs/real-card-87E5470B-eth2-pin.json) — 2026-10-22 real-card ETH2 v2.1.0 PIN gate + signing receipt.
- [proofs/real-card-87E5470B-musig2-aid2-cosign.json](proofs/real-card-87E5470B-musig2-aid2-cosign.json) — 2026-10-22 real-card MuSig2 PIN2 AID2 cosign receipt (not broadcast, not funded).
- [proofs/real-card-57274221-eth1-cofactor.json](proofs/real-card-57274221-eth1-cofactor.json) — 2026-10-29 JCOP 2.4.1 card: ETH1 1.4 `6F00`, ETH1 1.5 two verified signatures, other applets unchanged (not funded).
- [proofs/real-card-57274221-gp-lock.json](proofs/real-card-57274221-gp-lock.json) — 2026-10-30 real-card DIY GP key change: two lock/undo cycles verified, default key restored, existing-escrow refusal.
- [proofs/real-card-87E5470B-secure-channel.json](proofs/real-card-87E5470B-secure-channel.json) — 2026-11-18 live physical-card NURI-SC v1 secure-channel receipt (`4E55524953433031` on `87E5470B` via `ACS ACR39U` `T=0`).
- [proofs/real-card-57274221-piv.json](proofs/real-card-57274221-piv.json) / [proofs/real-card-87E5470B-piv.json](proofs/real-card-87E5470B-piv.json) — 2026-11-20 live physical-card NIST SP 800-73-4 PIV (`A000000308000010000100`, ECC P-256 `9A`+`9D`, macOS CryptoTokenKit `pivtoken`/`sc_auth`) receipts.
- [proofs/real-card-87E5470B-feitian-fingerprint.json](proofs/real-card-87E5470B-feitian-fingerprint.json) — 2026-11-20 Feitian BioCARD 87E5470B FPSVCApplet SELECT/LIST hardware receipt (two pre-existing templates preserved).
- [proofs/real-card-87E5470B-nuriauth.json](proofs/real-card-87E5470B-nuriauth.json) — 2026-11-20 Feitian BioCARD 87E5470B NuriAuth OR+PIN allow and AND+PIN-only deny hardware receipt.
- [user-verification.md](user-verification.md) — Experimental NuriAuth on-card PIN/OR/AND fingerprint policy bridge, 86 simulator checks, and Feitian 87E5470B proof limits.
- [reader-compatibility.md](reader-compatibility.md) — Shared PC/SC ladder, error handling and observed physical reader/card runs.
- [card-state-2026-12-12.md](card-state-2026-12-12.md) — Dated read-only snapshot of card `87E5470B` (applet inventory, keys, caps, PIN status), findings, decisions and tooling traps.
- [feature-status.md](feature-status.md) — Per-feature status with file:line evidence, receipts and open items.
- [real-card-key-handling.md](real-card-key-handling.md) — Separate GP/FIDO2/applet authorization and destructive identity lifecycle operations.
- [release.md](release.md) — Build/component/hash verification, source/binary correspondence and evaluation receipt.
- [reproducing.md](reproducing.md) — Public-core tests and toolchains; optional mobile dependency is restricted.
- [secure-channel.md](secure-channel.md) — NURI-SC v1 ECDH+ECDSA-SHA256+HKDF+AES-128-CBC+HMAC-SHA256-128 specification, Java Card class (`card/sc/`), Python host (`scripts/nuri_sc.py`) and physical-card proof.
- [private-access.md](private-access.md) — What is NDA-bound or a trust root, what is only on request, and how to ask for access.
- [scalar256.md](scalar256.md) — MIT independent scalar arithmetic, vectors, frozen build history and physical limits.
- [security-advisories.md](security-advisories.md) — Disclosure register, affected revisions, fixes and evidence limits.
- [security-model.md](security-model.md) — Canonical trust, authorization, host-secret and lost-card/recovery boundaries.
- [signing-architecture.md](signing-architecture.md) — Path-specific key locations and host versus card responsibilities.
- [ssh-smartcard.md](ssh-smartcard.md) — FIDO2 sk SSH setup, no fresh-touch/PIN guarantee and independent backup enrollment.
- [ssh-linux.md](ssh-linux.md) — Verified native Linux provider build and existing-handle recovery; `libfido2`, NFC reader selection, local signature proof, no-op login and agent skill.
- [agent-tutorial.md](agent-tutorial.md) — Step-by-step tutorial for AI coding agents setting up and verifying Nuri Card SSH on Linux (Arch/Omarchy and Debian) without modifying the card.
- [tear-safety.md](tear-safety.md) — ETH2 SET/CHANGE/UNBLOCK power-loss consistency: transaction structure, OwnerPIN semantics, simulator limits; hardware tear UNVERIFIED.
- [totp-applet.md](totp-applet.md) — TOTP APDUs and RFC vectors; admin PIN does not gate code calculation.

## MuSig2 release identities

| Identity | Package AID | Applet AID | Scope |
|---|---|---|---|
| Original | `4E5552494D5547` | `4E5552494D554701` | Historical release artifact |
| AID2 | `4E5552494D554732` | `4E5552494D55473201` | Historical PIN2 real-card cosign receipt |
| AID3 | `4E5552494D554733` | `4E5552494D55473301` | v1.16 timing receipt; v1.17 live mainnet cosign ([receipt](proofs/e2e-proof.json)) |

AID3 is additive, not an instruction to delete an installed identity. Hardware
timings and acceptance do not transfer between identities. See the
[scalar release boundary](scalar256.md#v120-aid3-release-boundary).

## Related repository documentation

- [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md) — MIT source and remaining ETH1 GPL obligations.
- [Artifact inventory](../dist/README.md) — current hashes and toolchain inputs, not installation approval.
- [Mobile source reference](../mobile/expo-nfc-prf-probe/README.md) — restricted UI dependency and NFC test limits.
- [Build tool](../tools/README.md) — pinned ant-javacard binary/source provenance.
- [Changes](../CHANGELOG.md) — historical changes, not fresh acceptance.

[AID3 v1.16 hardware signature and timing proof, 5.2 s](proofs/real-card-87E5470B-musig2-aid3-fast.json).
