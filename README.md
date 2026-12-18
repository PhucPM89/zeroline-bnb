# ZeroLine v3.5 — Red-Team Hardened Compliant Maker-Blind ZK-HTLC (Zcash Shielded Pool → BNB Chain)

> **BNB Chain Privacy Hackathon — Track Shielded Labs × NoirWallet (`Bringing ZEC to BNB Chain`)**  
> Non-custodial Zcash `OP_SHA256` P2SH Atomic Settlement + **Client-Side In-Browser Depth-12 BN254 Groth16 WASM Prover** + On-Chain Leaf Binding + Dual-Root **Proof-of-Innocence** (`stateRoot + aspRoot`) + Zero-Knowledge Unstoppable **`ragequitShielded()`** (`requireAsp = 0`) + Official **`@rhea-finance/zcash-wallet-adapter@0.2.12`** live on **BNB Smart Chain Testnet (Chain ID 97)**.

[![CI](https://github.com/PhucPM89/zeroline-bnb/actions/workflows/ci.yml/badge.svg)](https://github.com/PhucPM89/zeroline-bnb/actions/workflows/ci.yml)

- **Live Web App (Vercel):** https://zeroline-bnb.vercel.app
- **YouTube Live Demo (ZeroLine v3.4 Demo (1080p, 2m56s)):** https://youtu.be/jnRdd7kCYIw
  - **True Client-Side In-Browser Depth-12 Groth16 Prover:** Generates private `(nullifier, secret)` in browser RAM (`0 bytes` secret sent to server!) using `/zk/ZeroLineWithdraw.wasm` (`14,125` constraints, `9` public signals, `50` private signals) + `poseidon-lite`, verified locally AND live on BSC Testnet `ecPairing (0x08)`.
  - **1-Click Live BSC Testnet Cold-Start Gas Demo (`/api/live-zk-settle`):** Executes full on-chain BSC Testnet Maker-Blind HTLC + Groth16 withdrawal delivering `0.0019 tBNB` to a fresh 0-history BSC address.
  - **Live On-Chain Adversarial Lab (`/api/live-attack-proof`):** Fire a live MEV recipient-hijack attack against BSC `ecPairing (0x08)` (`verifyProof() == false`) AND verify zero-knowledge `ragequitShielded` (`requireAsp = 0`, zero plaintext secrets) via BSC `ecPairing` staticcall!
- **ZeroLineVault v3.3 (BSC Testnet · Exact-Match Verified):** [`0x3925f7Cc5Ea24ecb05945Bc33C210856420db8fa`](https://testnet.bscscan.com/address/0x3925f7Cc5Ea24ecb05945Bc33C210856420db8fa) · [Sourcify Exact Match](https://repo.sourcify.dev/97/0x3925f7Cc5Ea24ecb05945Bc33C210856420db8fa)
- **ZeroLineGroth16Verifier v3.3 (BN254 `ecPairing 0x08` · Exact-Match Verified):** [`0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D`](https://testnet.bscscan.com/address/0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D) · [Sourcify Exact Match](https://repo.sourcify.dev/97/0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D)
- **Live BN254 Groth16 Cold-Start Gas Withdrawal TX:** [`0x16b78ab9...837b5b`](https://testnet.bscscan.com/tx/0x16b78ab98b8fe67639adf4e5cb0fd510a521fb7a6fef5615f5a444366b837b5b) (`352,876 gas`, `1,140ms` prove, delivered `0.0019 tBNB` to brand-new 0-history wallet `0x45b23f971745F1dE4E059CeED0fddfD59ba391dd`)

---

## The Problem & First-Principles Solution

Bringing Shielded ZEC (`u1...` Orchard/Sapling) into BNB Chain DeFi normally breaks on a **Privacy-Custody Trilemma**:
1. **Custodial Bridges / Relayers** can rug ZEC or log every user's ZEC → BNB address mapping.
2. **Standard Atomic HTLCs** remove custody risk, **yet the Liquidity Maker STILL learns your exact final BSC recipient address** the moment you claim on BSC!
3. **Unregulated Mixers** trigger institutional compliance red flags and freeze risk.

**ZeroLine v3.5** solves all three simultaneously without economic contradictions:
- **Mode 1 — Compliant Maker-Blind ZK-HTLC (Zero-KYC Cold-Start Gas & Unlinkable Settlement):**
  1. **Zcash Side (`packages/zcash-script` + `@rhea-finance/zcash-wallet-adapter@0.2.12`):** Compiles a real Zcash P2SH `OP_SIZE 32 OP_EQUALVERIFY OP_SHA256` + `OP_CHECKLOCKTIMEVERIFY` redeemScript (`t3...` mainnet / `t2...` testnet, strict 32-bit `locktimeUnix ∈ [500_000_000, 0xFFFFFFFF]`). Uses a **ZIP-302-compliant Two-Output Zcash Transaction**: Output 1 funds the transparent P2SH HTLC directly from **NoirWallet's Shielded Balance (`fundingSource: 'shielded'`)**, while Output 2 sends a companion shielded Sapling/Orchard dust/change output to the Maker's (or user's) `u1...` Unified Shielded Address carrying the **512-byte encrypted ZIP-302 Memo** (ZERO plaintext BSC address; transparent P2SH outputs never carry ZIP-302 memos).
  2. **BSC Atomic Lock-to-Pool (`ZeroLineVault v3.3`):** `createAtomicLock` computes `leaf = Poseidon3(preCommitment, msg.value, domain)` **ON-CHAIN** (making Tranche Escalation impossible); `settleAtomicToPool(lockId, preimage)` verifies `sha256(preimage) == hashlock` via EVM precompile `0x02` and atomically inserts `leaf` into an on-chain **Depth-12 Poseidon Incremental Merkle Tree (4,096 notes, 256-root history)**. **Not even the Maker learns the final BSC wallet!**
  3. **Dual-Root Compliant Groth16 ZK-SNARK (`ZeroLineWithdraw.circom`):** Generated using **Ethereum Foundation PSE Perpetual Powers of Tau (`pot14`)** (`14,125` constraints, `9` public inputs, `50` private inputs), proving membership in **BOTH `stateRoot` AND `aspRoot`** (`requireAsp = 1`) while binding `(recipient, relayer, fee, denomination, domain, requireAsp)` inside the SNARK to emit an on-chain **Proof-of-Innocence** receipt (`ShieldedWithdrawal`).
  4. **Censorship-Resistant `ragequitShielded()` (`requireAsp = 0`):** If an ASP censors or goes offline, depositors can exit via `ragequitShielded()` with **zero plaintext secrets** in the mempool and a 2% anti-spam bond. Crucially, `ragequitShielded()` emits a distinct **unattested/non-compliant `ShieldedZkRagequit`** event (no Proof-of-Innocence claim; v4 roadmap binds origin-only refund for strict Vitalik Privacy Pools compliance).
- **Mode 2 — Keep Your ZEC (NoirWallet × RHEA Cross-Chain Lending Preview & LTV Estimator):** Live ZEC/USD + Chainlink BNB/USD 65% LTV estimator demonstrating how non-selling ZEC collateral flows pair with `@rhea-finance/zcash-wallet-adapter/lending` (`createNoirCrossChainLendingBridge`) and `/aggregation` (`createNoirSwapClient`) on Mainnet.

---

## Architecture

```mermaid
flowchart LR
    U["ZEC Holder<br/>NoirWallet (u1... Shielded)"] -->|"Output 1: shielded -> P2SH HTLC<br/>Output 2: u1... 512B ZIP-302 Memo"| Z["Zcash P2SH HTLC (t3.../t2...)<br/>OP_SIZE 32 + OP_SHA256 + OP_CLTV"]
    M["BNB Liquidity Maker"] -->|"createAtomicLock(hashlock, preCommitment)<br/>On-Chain Poseidon3(pre, msg.value, domain)"| V["ZeroLineVault v3.3<br/>(BSC Testnet · Chain ID 97)"]
    V -->|"settleAtomicToPool(preimage)<br/>EVM sha256 (0x02) -> Depth-12 Tree"| T["On-Chain Depth-12<br/>Poseidon Merkle Tree (4,096 leaves)"]
    A["Association Set Provider"] -->|"publishAspRoot / revokeAspRoot<br/>Proof-of-Innocence"| V
    T -->|"Dual-Root BN254 Groth16 (requireAsp=1)<br/>ecPairing (0x08) · 352k gas"| G["Fresh 0-History BSC Wallet<br/>Zero-KYC Cold-Start Gas"]
    V -.->|"ZK Escape Hatch (requireAsp=0)"| R["ragequitShielded() (0 plaintext secrets)"]
```

---

## Red-Team Security Audit (Round 1..4 · 10/10 Hardhat Groth16 Tests PASS)

1. **`[CRITICAL #1]` On-Chain Denomination & Domain Leaf Binding:** Computes `leaf = Poseidon3(preCommitment, msg.value, domain)` on-chain, killing Tranche Escalation (`0.002 -> 0.01 BNB` drain).
2. **`[CRITICAL #2]` Atomic Swap Preimage Front-Run Immunity:** `hashlockUsed` blocks new locks from reusing revealed hashlocks, never bricks pre-existing legitimate locks if a rival Sybil settles first; `leafExists` reserved only at settlement.
3. **`[CRITICAL #3]` Zero-Knowledge `ragequitShielded()` (`requireAsp = 0`):** Deleted plaintext `ragequit()`/`ragequitDirect()` and Maker `ragequitTo`; 2% anti-spam bond prevents slot exhaustion.
4. **`[HIGH #4]` Depth-12 Tree (4,096 Leaves), 256-Root History, Per-Maker Cap (32) & 1% Expiry Bond:** Defeats zero-capital 7-day bridge freezes and root-eviction DoS.
5. **`[HIGH #5]` Revocable ASP Roots (`revokeAspRoot`) & 32-Bit Zcash CLTV Bounds (`<= 0xFFFFFFFF`):** Prevents stale ASP bypasses and unspendable 6-byte BIP-65 refund scripts.
6. **`[MEDIUM #6]` Cross-Chain Domain Separation & Designated Relayer Binding:** Binds `domain = Poseidon2(chainId, vaultAddress)` and enforces `msg.sender == relayer` when `fee > 0`.
7. **`[HIGH #7]` Pull-Over-Push Expired Lock Refunds (`claimableRefunds` + `claimRefund()`):** Makes permissionless expired-lock eviction unconditionally un-blockable even by reverting EIP-1167 maker clones.
8. **`[HIGH #8]` ZIP-302 `preCommitment` Exact Binding & Cross-Tranche `preCommitmentUsed` Guard:** Prevents double-hashing in ZIP-302 memos and cross-denomination nullifier lockup on new locks/deposits; uses `isKnownStateRoot()` in relayer settlement.
9. **`[CRITICAL #9]` Atomic Settlement Cross-Tranche Front-Run Immunity (v3.3):** `settleAtomicToPool()` checks only `leafExists[lk.leaf]` so a malicious Maker cannot front-run a 0.01 BNB lock with a cheap 0.002 BNB `depositShieldedDirect` to brick settlement and harvest the Zcash preimage.
10. **`[HIGH #10]` Sponsor-Judge Hardening (v3.5):** Enforced `OP_SIZE 32 OP_EQUALVERIFY` preimage length check in Zcash P2SH script, clarified ZIP-302 two-output companion shielded memo architecture, added `AtomicLockCreated` maker ASP screening, cryptographically consistent exported compliance receipts, 6/6 HTTP Security Headers (with `'wasm-unsafe-eval'` CSP for in-browser Groth16), and portable relative script paths.

---

## Quickstart & Independent Verification

```bash
# 1. Run Zcash P2SH OP_SHA256 + 512B Shielded Memo tests (2/2 PASS)
cd packages/zcash-script && npm test

# 2. Run all 10 Adversarial Hardhat BN254 Groth16 + HTLC + Ragequit tests (10/10 PASS)
cd ../../contracts && npm install && npx hardhat test

# 3. Independently audit live BSC Testnet state & 10/10 TX receipts (Zero Keys Needed)
cd .. && node scripts/verify-live-bsc.mjs

# 4. Run Web App locally
cd web && npm install && npm run dev
```
