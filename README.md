# ZeroLine v2.1 — Compliant Maker-Blind ZK-HTLC (Zcash Shielded Pool → BNB Chain)

> **BNB Chain Privacy Hackathon — Track Shielded Labs × NoirWallet (`Bringing ZEC to BNB Chain`)**  
> Non-custodial Zcash `OP_SHA256` P2SH Atomic Settlement + **Client-Side In-Browser BN254 Groth16 WASM Prover** + Dual-Root **Proof-of-Innocence** (`stateRoot + aspRoot`) + Unstoppable `ragequit()` + Official **`@rhea-finance/zcash-wallet-adapter@0.2.12`** integration live on **BNB Smart Chain Testnet (Chain ID 97)**.

[![CI](https://github.com/PhucPM89/zeroline-bnb/actions/workflows/ci.yml/badge.svg)](https://github.com/PhucPM89/zeroline-bnb/actions/workflows/ci.yml)

- **Live Web App (Vercel):** https://zeroline-bnb.vercel.app
  - **True Client-Side In-Browser Groth16 Prover:** Generates private `(nullifier, secret)` in browser RAM (`0 bytes` secret sent to server!) using `/zk/ZeroLineWithdraw.wasm` + `poseidon-lite`, verified locally AND live on BSC Testnet `ecPairing (0x08)`.
  - **1-Click Live BSC Testnet Cold-Start Gas Demo (`/api/live-zk-settle`):** Executes all 4 on-chain BSC Testnet TXs delivering `0.0019 tBNB` to a fresh 0-history BSC address.
  - **Live On-Chain Adversarial Lab (`/api/live-attack-proof`):** Fire a live MEV recipient-hijack attack against BSC `ecPairing (0x08)` (`verifyProof() == false`) AND execute a live censorship-resistant `ragequitDirect()` recovery TX on BSC Testnet!
- **ZeroLineVault v2.0 (BSC Testnet · Exact-Match Verified):** [`0x2b832e5F5e5483A902D026eF2fc38F34a8E91A01`](https://testnet.bscscan.com/address/0x2b832e5F5e5483A902D026eF2fc38F34a8E91A01) · [Sourcify Exact Match #62288858](https://repo.sourcify.dev/97/0x2b832e5F5e5483A902D026eF2fc38F34a8E91A01)
- **ZeroLineGroth16Verifier (BN254 `ecPairing 0x08` · Exact-Match Verified):** [`0x423AdD9B823bf2083D35b3d0131882f270D47ad8`](https://testnet.bscscan.com/address/0x423AdD9B823bf2083D35b3d0131882f270D47ad8) · [Sourcify Exact Match #62288857](https://repo.sourcify.dev/97/0x423AdD9B823bf2083D35b3d0131882f270D47ad8)
- **Live BN254 Groth16 Cold-Start Gas Withdrawal TX:** [`0xd9dd288b...7e7a17`](https://testnet.bscscan.com/tx/0xd9dd288b351e988f6da879d22c0aa2e6e833d8b92d37161d0dbb24654e7e7a17) (`339,337 gas`, delivered `0.0019 tBNB` to brand-new 0-history wallet `0x28C48613CFb3c208cEdEB2BE54D9dD33eE52F6cD`)

---

## The Problem & First-Principles Solution

Bringing Shielded ZEC (`u1...` Orchard/Sapling) into BNB Chain DeFi normally breaks on a **Privacy-Custody Trilemma**:
1. **Custodial Bridges / Relayers** can rug ZEC or log every user's ZEC → BNB address mapping.
2. **Standard Atomic HTLCs** remove custody risk, **yet the Liquidity Maker STILL learns your exact final BSC recipient address** the moment you claim on BSC!
3. **Unregulated Mixers** trigger institutional compliance red flags and freeze risk.

**ZeroLine v2.0** solves all three simultaneously without economic contradictions:
- **Mode 1 — Compliant Maker-Blind ZK-HTLC (Zero-KYC Cold-Start Gas & Unlinkable Settlement):**
  1. **Zcash Side (`packages/zcash-script` + `@rhea-finance/zcash-wallet-adapter@0.2.12`):** Compiles a real Zcash P2SH `OP_SHA256` + `OP_CHECKLOCKTIMEVERIFY` redeemScript (`t3...` mainnet / `t2...` testnet) funded directly from **NoirWallet's Shielded Balance (`fundingSource: 'shielded'`)**, embedding the blinded Poseidon leaf in Zcash's **512-byte encrypted ZIP-302 Memo** (ZERO plaintext BSC address!).
  2. **BSC Atomic Lock-to-Pool (`ZeroLineVault.sol`):** `settleAtomicToPool(lockId, preimage)` verifies `sha256(preimage) == hashlock` via EVM precompile `0x02` (handing the Maker the preimage to claim ZEC) and atomically inserts `Poseidon(nullifier, secret, denomination)` into an on-chain **Depth-10 Poseidon Incremental Merkle Tree**. **Not even the Maker learns the final BSC wallet!**
  3. **Dual-Root Compliant Groth16 ZK-SNARK (`ZeroLineWithdraw.circom`):** Generated using **Ethereum Foundation PSE Perpetual Powers of Tau (`pot14`)** (`11,526` constraints, `7` public inputs), proving membership in **BOTH `stateRoot` AND `aspRoot` (Vitalik Privacy Pools Proof-of-Innocence)** while binding `(recipient, relayer, fee, denomination)` inside the SNARK to prevent MEV front-running!
  4. **Unstoppable Censorship-Resistant `ragequit()` & `ragequitDirect()`:** Even if an ASP censors a commitment, depositors can ALWAYS exit directly on-chain via Poseidon preimage verification.
- **Mode 2 — Keep Your ZEC (Official NoirWallet × RHEA Cross-Chain Lending & Aggregation):** Cleanly separates non-selling ZEC collateral flows via `@rhea-finance/zcash-wallet-adapter/lending` (`createNoirCrossChainLendingBridge`) and `/aggregation` (`createNoirSwapClient`) paired with **Chainlink BNB/USD live on BSC Testnet**.

---

## Architecture

```mermaid
flowchart LR
    U["ZEC Holder<br/>NoirWallet (u1... Shielded)"] -->|"fundingSource: 'shielded'<br/>+ 512B ZIP-302 Memo"| Z["Zcash P2SH HTLC (t3.../t2...)<br/>OP_SHA256 + OP_CLTV (T_ZEC = 2*T_BNB)"]
    M["BNB Liquidity Maker"] -->|"createAtomicLock(hashlock, commitment)<br/>ZERO plaintext recipient"| V["ZeroLineVault v2.0<br/>(BSC Testnet · Chain ID 97)"]
    V -->|"settleAtomicToPool(preimage)<br/>EVM sha256 (0x02) -> Poseidon Tree"| T["On-Chain Depth-10<br/>Poseidon Merkle Tree (stateRoot)"]
    A["Association Set Provider"] -->|"publishAspRoot(aspRoot)<br/>Proof-of-Innocence"| V
    T -->|"Dual-Root BN254 Groth16<br/>ecPairing (0x08) · 339k gas"| G["Fresh 0-History BSC Wallet<br/>Zero-KYC Cold-Start Gas"]
    V -.->|"Unstoppable Escape Hatch"| R["ragequit() / ragequitDirect()"]
```

---

## Pre-Deployment Security Audit (6 Fixes · 8/8 Hardhat Groth16 Tests + 2/2 Zcash Script Tests PASS)

1. **`[CRITICAL #1]` Merkle Slot Reservation (`activeLockCount`):** Enforces `nextLeafIndex + activeLockCount < MAX_LEAVES` up front so `settleAtomicToPool` can NEVER revert with `TreeFull` after preimage reveal.
2. **`[CRITICAL #2]` Non-Freezing Denomination Retirement:** Separates `depositDenominationEnabled` from `everSupportedDenomination` so retiring a tranche never traps existing users' ZK withdrawals.
3. **`[HIGH #3]` Universal Censorship-Resistant Ragequit:** Added `ragequitDirect()` alongside HTLC `ragequit()` so 100% of depositors can exit without ASP permission.
4. **`[HIGH #4]` Expired Lock Commitment Release:** `refundExpiredLock()` clears `commitmentExists[lk.commitment]` so users can retry cleanly after expiry.
5. **`[MEDIUM #5]` Global SHA-256 Hashlock Uniqueness:** Blocks cross-lock preimage leakage via `hashlockUsed`.
6. **`[MEDIUM #6]` Designated Relayer Caller Binding:** Enforces `msg.sender == relayer` when `fee > 0`.

---

## Quickstart & Independent Verification

```bash
# 1. Run Zcash P2SH OP_SHA256 + 512B Shielded Memo tests (2/2 PASS)
cd packages/zcash-script && npm test

# 2. Run all 8 Adversarial Hardhat BN254 Groth16 + HTLC + Ragequit tests (8/8 PASS)
cd ../../contracts && npm install && npx hardhat test

# 3. Independently audit live BSC Testnet state & 10/10 TX receipts (Zero Keys Needed)
cd .. && node scripts/verify-live-bsc.mjs

# 4. Run Web App locally
cd web && npm install && npm run dev
```
