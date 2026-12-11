# Card state and decisions — read 2026-12-11, written 2026-12-12

Dated snapshot of one physical card, written so a later agent or operator can see where
things stand without re-deriving it. Companion to
[eth-signer-hardening-tasks.md](eth-signer-hardening-tasks.md) (session 2026-12-10), which
covers the signing path on the same card. Nothing in this document changed the card.

## 1. What was read

Read-only session on 2026-12-11 21:52 EAT. Only applet SELECT, `GET_VERSION`,
`GET_PUBKEY`, `GET_CAPS` and `PIN_STATUS` were sent. No PIN verification, no KEYGEN, no
import, no writes, no applet install or delete.

| field | value |
| --- | --- |
| card | Infineon, CPLC ICSerialNumber `87E5470B` |
| reader | `HID Global OMNIKEY 5422 Smartcard Reader 01`, contact slot |
| ATR | `3b8180018080`, protocol T=0 |
| OS | ICFabricator `4090`, OperatingSystemID `86AA` |
| host | macOS arm64, Java 17.0.17 (Zulu), GlobalPlatformPro 26.06.04 via `.build/gp-t0/gp-t0.jar` |

## 2. Applet inventory as read

| applet | AID | version / caps | key or address | state |
| --- | --- | --- | --- | --- |
| ETH1 legacy | `4E55524945544801` | 1.3, build `ETH1` | `0xd65B99cCc958E7b73899E9882762602F2664A34f` | PIN-less, key generated on card, address empty and never used |
| ETH2 import signer | `4E55524945544802` | 1.4, build `ETH1` | `0xd353663587c3eFbeF566cbA5527D755D624E0205` | PIN-less, one-shot imported key, no export path |
| ETH2 PIN-gated | `4E5552494554483201` | 2.1, build `ETH2`, caps `0x5f` | `0x1be88aea6fc63ccf30e2437433bb55a33001c9f7` | keyed, PIN set, PIN required, **no PUK** |
| MuSig2 AID1 | `4E5552494D554701` | 1.10, caps `0x03`, build `KGEN` | pubkey `03ee0b16…abdcd2` | sign + keygen, no PIN protocol (`PIN_STATUS` → `6D00`) |
| MuSig2 AID2 | `4E5552494D55473201` | 1.15, caps `0x0f`, build `PIN2` | pubkey `02a0d209…475e96` | PIN required and set, 5 tries remaining |
| MuSig2 AID3 | `4E5552494D55473301` | 1.17, caps `0x0f`, build `PIN2` | pubkey `02b935bf…62cae6` | PIN required and set, 5 tries remaining |
| Vault | `4E555249564C5401` | — | — | installed, not keyed (`6986`, no binding key generated) |
| TOTP | `4E555249544F5450` | — | — | installed, no secret (`CALC` → `6985`), `INS_STATUS` absent (`6D00`) |
| FIDO2 | `A0000006472F0001` | — | — | selectable, not probed further |
| PIV | `A000000308000010000100` | — | — | selectable, not probed further |
| NURI-SC | `4E55524953433031` | — | — | selectable, not probed further |

Address derivations were done host-side with keccak over the uncompressed secp256k1
point, not by the card.

## 3. Naming trap: three Ethereum applets, two of them PIN-less

`4E55524945544801` (ETH1) is the legacy PIN-less signer. `4E55524945544802` is the
optional **import** signer, also PIN-less, documented in
[eth2-import-signer.md](eth2-import-signer.md). The PIN-gated signer that the project
README calls the replacement for ETH1 is `4E5552494554483201`, and on this card it is
already installed and keyed.

Calling these "applet 1" and "applet 2" invites the wrong conclusion. The distinguishing
property is the AID suffix, not the ordinal.

## 4. Findings

1. **GlobalPlatform admin still answers to the factory default key.** The card is not
   sealed. Anyone holding it can install or delete applets. Recorded as observed state;
   no change was made. See [diy-key.md](diy-key.md) and [card-lock.md](card-lock.md) for
   the seal path.
2. **The PIN-gated ETH2 has no PUK.** Caps `0x5f` has bit `0x20` clear, so a lost PIN has
   no unblock path for `0x1be88aea…`.
3. **ETH1's key is empty.** `0xd65B99cC…` shows balance 0 and nonce 0 on Ethereum, Base,
   Optimism, Arbitrum, Polygon, BSC, Avalanche, Gnosis, Linea and Scroll. It has never
   sent a transaction. The key was generated on the card and cannot be exported, so
   deleting the applet would destroy it permanently.
4. **ETH1 reads are intermittent.** One `GET_PUBKEY` on `4E55524945544801` failed with
   PCSC `0x80100068` (card reset); two identical reads succeeded. 1 failure in 3 reads.
5. **Vault applet is installed but unkeyed.** `STATUS` returns `6986`, consistent with no
   binding key generated (`card/vault/NuriVault.java:167`).
6. **TOTP applet is an older build than the current source.** `INS_STATUS` (0x03) returns
   `6D00` and `INS_CALC` returns `6985`, so it holds no secret and does not implement the
   status command in `card/totp/NuriOathTotp.java:51`.

## 5. Decisions

| date | decision | rationale |
| --- | --- | --- |
| 2026-12-11 | **Keep the ETH1 legacy applet.** Considered and rejected deleting `4E55524945544801`. | Its key is on-card, non-exportable and unrecoverable once the applet is gone. The address is empty, so nothing is at risk today, but deletion is irreversible and the card is a shared demo card. Deleting the applet instance alone would leave the package loaded, so reinstall stays possible — still not done. |
| 2026-12-11 | **No hardening changes on this card.** GP seal left as is. | Operator decision: `87E5470B` is a test card. The unsealed-admin finding is documented, not fixed. |
| 2026-12-11 | **No PIN-gated ETH2 install needed.** | It is already present and keyed; an earlier reading of `6E00` as "not installed" was a class-byte error, see §6. |
| 2026-12-12 | **This document is the public record.** | Findings and decisions belong in the repo so later agents do not re-derive them. Local skill notes are a pointer, not the source of truth. |

## 6. Tooling traps that cost time

- **PIN-gated ETH2 needs `CLA 0x80`.** Probing `4E5552494554483201` with `CLA 0x00`
  returns `6E00`, which reads exactly like "applet not installed". It is a class-byte
  error. `card/eth2/NuriEthSignerV2.java:249` rejects any other CLA.
- **`scripts/doctor.sh` defaults to `NURI_READER=ACR39U`.** On this card it reports
  `NO_READER` for both Nuri applets, then falls through to the Status Keycard CLI, which
  reports the keycard applet as not installed. That is a reader-name mismatch, not a card
  problem. Set `NURI_READER=OMNIKEY`.
- **GlobalPlatformPro needs Java 17 or newer.** `zulu-8` fails with class file version 61.
- **MuSig2 AID1 has no `PIN_STATUS`.** v1.10 predates the PIN protocol; `6D00` there is
  expected, not a fault.

## 7. Reproduce this read

Read-only. No PIN, no keygen, no writes.

```bash
cd nuri-passkey-prf-smartcard
export JAVA_HOME=/Library/Java/JavaVirtualMachines/zulu-17.jdk/Contents/Home
export PATH="$JAVA_HOME/bin:$PATH"

# card identity and applet list
java -jar .build/gp-t0/gp-t0.jar -r OMNIKEY --info
java -jar .build/gp-t0/gp-t0.jar -r OMNIKEY --list

# per-applet version, key, caps, PIN status over T=0
NURI_READER=OMNIKEY NURI_PCSC_PROTOCOL=T0 \
  .build/card-v1-python/bin/python scripts/nuri-doctor.py
```

`scripts/nuri-doctor.py` only probes ETH1 and FIDO2. The remaining applets were read with
the same `nuri_pcsc.open_applet` helper and the CLA/INS pairs listed in §2; MuSig2 uses
`INS_GET_PUBKEY 0x03` and `INS_PIN_STATUS 0x22` (`scripts/nuri_musig2_card.py:48-56`).

## 8. Open questions

1. Should ETH1 be removed from cards where its address is provably empty and unused, or
   should it stay for the historical ETH1 receipts? Needs an owner decision.
2. The PIN-gated ETH2 has no PUK on this card. Should provisioning always set one?
3. Vault and TOTP applets are installed but unprovisioned. Are they intended to stay
   empty on this card, or is that leftover from an earlier build?
4. ETH1 read instability (1 in 3) is unexplained: applet, card or reader?

## 9. Related

- [eth-signer-hardening-tasks.md](eth-signer-hardening-tasks.md) — 2026-12-10 session on
  the same card: real Base EURe transfer signed by `4E55524945544802`.
- [feature-status.md](feature-status.md) — canonical evidence status per feature.
- [eth2-import-signer.md](eth2-import-signer.md) — the import signer in detail.
- [card-lock.md](card-lock.md), [diy-key.md](diy-key.md) — GP admin-key seal.
