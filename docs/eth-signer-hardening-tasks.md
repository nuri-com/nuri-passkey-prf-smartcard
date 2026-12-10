# Card wallet: feedback, findings and tasks (session 2026-12-10)

Written from a cloud Hermes session that signed and broadcast a real Base transaction with the card.
This file is the handoff for a separate project/session; the numbered tasks below are also filed as
GitHub issues.

## 1. What was proven today

Real on-chain EURe transfer, signed by the card's `eth-import` applet, broadcast once:

| field | value |
| --- | --- |
| chain | Base (`8453`) |
| tx hash | `0xa2b78d51b87b738d78957f7f566f7cce1d32c278bc307e9c25bd6112f450c172` |
| block | `68579441` |
| status | `1` (success) |
| gas used | `71493` |
| signer / source EOA | `0xd353663587c3eFbeF566cbA5527D755D624E0205` |
| recipient | `0x8a6652F330B79c3a31621114486E57AB3f41B410` (`emino.eth`) |
| token | EURe `0xbf6e2966A9C3D99C9E4D069E04f7Bdb9C8aa762C`, 18 decimals |
| amount | `0.1` EURe (`0x16345785d8a0000`) |
| nonce | `843` |
| maxFeePerGas | `0xa7d8c0` (`11000000`) |
| maxPriorityFeePerGas | `0xf4240` (`1000000`) |
| gas limit | `0x11aa8` (`72360`) |
| value | `0` |
| signing digest | `0xc7ce18b6135b98bf36706380bd22376a16d373256678f3c695a1fb82e62e1ce2` |
| signature | `r = 0xb54e0e1443f239ace7f677c51eb949c477f293b27c52ff9cae6f8702d9d46c39`, `s = 0x257818b537f15106b377c30adc6aa5fc83435b37e419ff5278276f427c11bbf8`, `yParity = 0` |
| card | Infineon `87E5470B` in `HID Global OMNIKEY 5422 Smartcard Reader` (contact slot) |
| applet | `eth-import`, AID `4E55524945544802`, version 1.4, pubkey `02e83e2052547f1c2f06d64825ec75f8e714a05445d3c386b8e4c9698904b26707` |
| sign command | `NURI_READER="HID Global OMNIKEY 5422 Smartcard Reader" ./scripts/run-card-python.sh scripts/nurisc-eth.py sign <32-byte-hex-digest>` (`CLA 0x00`, `INS 0x04`, returns `r32‖s32`, host recovers `v`) |

Verification before broadcast: recovered signer equals `0xd353663587c3eFbeF566cbA5527D755D624E0205`,
and `to`, `data`, `chainId`, `nonce`, `gas`, both fees and `value = 0` matched the frozen payload.
Balances after mining: recipient `0.1` EURe, source `103.9` EURe.

Earlier on-chain proof of the same key: `2026-11-15`, Base block `57768244`, `0.01 EURC`
(`docs/eth2-import-signer.md:34-41`).

## 2. Feedback from the session (what worked, what did not)

1. **Two independent paths to the same wallet exist and both are legitimate.** The wallet key is a
   passkey PRF key *and* an imported secp256k1 key on the card. The card can be used as a FIDO2/PRF
   authenticator or as a direct Ethereum signer. Direct on-card signing is the stronger model
   (the private key never leaves the card); with user verification it is the preferred path.
2. **The FIDO2 credentials on the card do not derive the wallet EOA.** The card holds 9 resident
   credentials, 3 of them for rp `nuri.com`, deriving
   `0x6175dFC0644f4013083e3bf910d5CC21CfCe1641`, `0x12999AF189780fC41C85e547FAe3168D70816b9B` and
   `0x4Cfe1dB86F39A3Ef52E76e1eCbFeF3f1628E0d36`. None is `0xd353663587c3eFbeF566cbA5527D755D624E0205`,
   so a passkey approval for that EOA is refused with `expected_eoa_mismatch`. That refusal is correct
   and must not be routed around.
3. **A session `cred_id_b64u` hint from another device makes the card answer `NO_CREDENTIAL` /
   `DEVICE_INELIGIBLE`** even though the card holds other credentials for the same rp. The hint is a
   credential id, not a device.
4. **The PRF path never signs on the card.** `deriveNuriWallet` derives `m/44'/60'/0'/0/0` and the host
   signs in memory (`scripts/connect-approve.mjs:209-256,483-514`). Only the ETH applets produce real
   on-card secp256k1 signatures.
5. **There are no key slots on the ETH applets.** One key per applet: ETH1 `4E55524945544801` →
   `0xd65B99cCc958E7b73899E9882762602F2664A34f`, ETH2 `4E5552494554483201` →
   `0x1BE88Aea6Fc63ccf30E2437433Bb55a33001c9F7`, `eth-import` `4E55524945544802` →
   `0xd353663587c3eFbeF566cbA5527D755D624E0205`. Vault slots 0-15 are HMAC secrets; PIV 9A/9D are
   P-256. "Slot 2" in conversation means the second ETH applet by AID, not a slot index.
6. **Remote access that works today:** the Mac's local Hermes as A2A peer `emino`
   (`de.emin.a2a-tunnel` forwards `127.0.0.1:9901` → Mac `9900`), which runs the card CLI in a terminal.
   The forwarded SSH agent (`cloud-card-daemon`) proves only an `sk-ecdsa` P-256 SSH credential and
   cannot sign EVM.
7. **A bridge is dead:** `de.emin.code.smartcard-bridge` (port `4199`) points at a pre-rename path and
   is not loaded.
8. **Pending approvals must be retired.** A still-pending approval link for a nonce that has been spent
   must not be tapped afterwards.

## 3. Security findings

- **F-1 (high): `eth-import` signs without PIN and without touch.** `docs/eth2-import-signer.md:44`
  states it: possession plus host access authorizes signatures. The key that holds the EURe balance is
  protected by card possession alone.
- **F-2 (medium): the wallet key was imported host-side** (one-shot raw private key import), so key
  material existed on a host at some point.
- **F-3 (medium): the host CLI accepts a digest and returns a signature with no policy gate** beyond
  the applet. A host that can talk to the reader can move funds.
- **F-4 (info): gated alternatives already exist on the card.** ETH2 `4E5552494554483201` requires a
  PIN (5 tries + PUK, `6982` without); ETH2-UV `4E5552494554483301` takes fingerprint or PIN
  (`docs/fingerprint.md:33,44-49,67`).

## 4. Tasks

### A. Hardening — every signature needs user verification

- **A1** Add a PIN/UV gate to the `eth-import` applet (or make UV mandatory in its policy) so that
  `INS_SIGN 0x04` returns a security status unless a verified PIN/UV session exists. Fail closed:
  no signature without UV.
  *Acceptance:* signing without UV returns `6982` (or equivalent) on a real card; a proof JSON is added
  under `docs/proofs/`.
- **A2** Audit every signing applet for the same gap (ETH1 `4E55524945544801`, ETH2, ETH2-UV, MuSig2
  AID2/AID3, vault secrets) and require UV on each. Produce a table: applet, AID, key, UV required yes/no.
  *Acceptance:* `docs/card-capability-summary.md` lists UV for every signer and no signer is ungated.
- **A3** Move the wallet key to a UV-gated home (ETH2-UV) or gate `eth-import` in place — decide and
  record the decision. Include a migration path that proves the new key controls the same EOA before
  funds move.
  *Acceptance:* decision documented; migration script exists; test transfer from the new home.
- **A4** Add a host-side policy gate to `scripts/nurisc-eth.py` (and the other signer CLIs): refuse to
  sign unless the caller passes an explicit approval reference, and log every signature request with
  digest, caller and timestamp.
  *Acceptance:* an unsigned/unapproved request is refused; the log contains no key material.
- **A5** Verify PIN retry behaviour end to end (counter decrement, lock, PUK unlock) for every gated
  signer, and document the recovery path.
  *Acceptance:* proof JSON per signer; recovery documented.

### B. Product path — card as the wallet signer

- **B1** Add a card-signer path to the agent surface (MCP/Connect): build the unsigned EIP-1559
  transaction from live chain state, compute the digest, have the card sign it, verify signer and all
  fields server-side, broadcast exactly once, then confirm receipt and balances.
  *Acceptance:* one approved transfer completes end to end with the card; exactly one broadcast; receipt
  and both balances reported.
- **B2** Make the approval session device-aware: no `cred_id_b64u` hint for card sessions, and
  `expected_eoa` taken from the card's public key. Keep `expected_eoa_mismatch` as a hard stop.
  *Acceptance:* a card session with a foreign credential hint no longer fails with `NO_CREDENTIAL`; a
  wrong key is still refused before signing.
- **B3** Persist the transaction hash before/after broadcast and reconcile unknown outcomes by hash;
  make retry advice depend on whether submission was attempted. A pending link for a spent nonce must
  be retired automatically.
  *Acceptance:* an unknown broadcast outcome can be reconciled; no advice suggests a duplicate transfer.
- **B4** Document both wallet paths (passkey PRF vs direct card signer) in one place, with the trust
  model of each: where the private key lives, what gates a signature, what the host can do alone.
  *Acceptance:* `docs/eth-signing-spec.md` covers both paths and names the preferred one.

### C. Transport

- **C1** Revive `de.emin.code.smartcard-bridge` (port `4199`): fix the stale path, load it, and add a
  health check.
  *Acceptance:* the bridge answers a health probe from the Mac and from the remote host.
- **C2** Decide whether a real PC/SC tunnel is needed. If yes: `AllowStreamLocalForwarding all` plus
  `PermitListen` in `/etc/ssh/sshd_config.d/00-nuri-smartcard-only.conf:22-23`, a `-R` in
  `cloud-card-daemon:69-77`, and a Mac-side APDU relay (macOS has no `pcscd` socket). CTAP2 RPC to
  `host/soft_ctap2.py` is the simpler variant.
  *Acceptance:* decision recorded; if implemented, a remote dry run derives the wallet address.
- **C3** Keep the loopback-only rule for the helper servers; document the A2A bridge as the supported
  remote route.

### D. Proofs and docs

- **D1** Add a proof JSON for today's transfer (`docs/proofs/real-card-87E5470B-eth-import-base-eure.json`)
  with tx hash, block, digest, r/s/yParity, card serial, applet AID and the command used.
- **D2** Update `docs/eth2-import-signer.md` with the no-PIN warning (F-1) and the UV migration plan (A3).
- **D3** Add the three `nuri.com` credential ids and their derived addresses to
  `docs/card-capability-summary.md`, so a future session does not have to re-enumerate.

### E. Hermes side

- **E1** Keep `hardware-wallet-signing` (skill) in step with this repo: applet inventory, UV policy,
  remote route, and the assemble/verify/broadcast template.
- **E2** Provide a Hermes smartcard plugin for the cloud Hermes as well (the Mac has one; the cloud
  profile has none), exposing read-only probe/inventory plus a card-sign tool that requires an explicit
  approval reference.

## 5. Session notes for the next operator

- Read-only first: probe, enumerate, derive addresses with a dry run. Never sign a digest to prove the
  card answers — on an EVM key a digest signature plus a broadcast is a transfer.
- Freeze the payload before signing; the digest is computed from exactly those fields.
- Resolve `yParity` by recovering the address and comparing it with the expected signer; normalize a
  high `s`. Never trust a `v` from the card.
- An `a2a_call` can time out on the caller side while the remote agent keeps working; recover with
  `a2a_history` or a short status question in the same context instead of re-sending the task.
- The A2A context has an anti-loop limit (5 turns); start a new context for a new topic.
