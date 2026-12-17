# ZeroLine v3.1 — Red-Team Hardened Compliant Maker-Blind ZK-HTLC (Zcash Shielded Pool → BNB Chain)

> **BNB Chain Privacy Hackathon — Track Shielded Labs × NoirWallet (`Bringing ZEC to BNB Chain`)**  
> Non-custodial Zcash `OP_SHA256` P2SH Atomic Settlement + **Client-Side In-Browser Depth-12 BN254 Groth16 WASM Prover** + On-Chain Leaf Binding + Dual-Root **Proof-of-Innocence** (`stateRoot + aspRoot`) + Zero-Knowledge Unstoppable **`ragequitShielded()`** (`requireAsp = 0`) + Official **`@rhea-finance/zcash-wallet-adapter@0.2.12`** live on **BNB Smart Chain Testnet (Chain ID 97)**.

[![CI](https://github.com/PhucPM89/zeroline-bnb/actions/workflows/ci.yml/badge.svg)](https://github.com/PhucPM89/zeroline-bnb/actions/workflows/ci.yml)

- **Live Web App (Vercel):** https://zeroline-bnb.vercel.app
  - **True Client-Side In-Browser Depth-12 Groth16 Prover:** Generates private `(nullifier, secret)` in browser RAM (`0 bytes` secret sent to server!) using `/zk/ZeroLineWithdraw.wasm` (`14,125` constraints, `9` public signals, `50` private signals) + `poseidon-lite`, verified locally AND live on BSC Testnet `ecPairing (0x08)`.
  - **1-Click Live BSC Testnet Cold-Start Gas Demo (`/api/live-zk-settle`):** Executes full on-chain BSC Testnet Maker-Blind HTLC + Groth16 withdrawal delivering `0.0019 tBNB` to a fresh 0-history BSC address.
  - **Live On-Chain Adversarial Lab (`/api/live-attack-proof`):** Fire a live MEV recipient-hijack attack against BSC `ecPairing (0x08)` (`verifyProof() == false`) AND verify zero-knowledge `ragequitShielded` (`requireAsp = 0`, zero plaintext secrets) via BSC `ecPairing` staticcall!
- **ZeroLineVault v3.1 (BSC Testnet · Exact-Match Verified):** [`0x8097F0b55f73d4bd9Ed9145A80719f709E16403C`](https://testnet.bscscan.com/address/0x8097F0b55f73d4bd9Ed9145A80719f709E16403C) · [Sourcify Exact Match](https://repo.sourcify.dev/97/0x8097F0b55f73d4bd9Ed9145A80719f709E16403C)
- **ZeroLineGroth16Verifier v3.1 (BN254 `ecPairing 0x08` · Exact-Match Verified):** [`0x5BB3422744F6272CbaF41391850f3CB682322A53`](https://testnet.bscscan.com/address/0x5BB3422744F6272CbaF41391850f3CB682322A53) · [Sourcify Exact Match](https://repo.sourcify.dev/97/0x5BB3422744F6272CbaF41391850f3CB682322A53)
- **Live BN254 Groth16 Cold-Start Gas Withdrawal TX:** [`0xa2f61bc7...15d0298`](https://testnet.bscscan.com/tx/0xa2f61bc7e694dbab606894f232e00d47b8be3468f7723ac3e72aea02315d0298) (`352,874 gas`, `962ms` prove, delivered `0.0019 tBNB` to brand-new 0-history wallet `0x49089970FC1473fb8398301666441b368ED9311F`)

---

## The Problem & First-Principles Solution

Bringing Shielded ZEC (`u1...` Orchard/Sapling) into BNB Chain DeFi normally breaks on a **Privacy-Custody Trilemma**:
1. **Custodial Bridges / Relayers** can rug ZEC or log every user's ZEC → BNB address mapping.
2. **Standard Atomic HTLCs** remove custody risk, **yet the Liquidity Maker STILL learns your exact final BSC recipient address** the moment you claim on BSC!
3. **Unregulated Mixers** trigger institutional compliance red flags and freeze risk.

**ZeroLine v3.1** solves all three simultaneously without economic contradictions:
- **Mode 1 — Compliant Maker-Blind ZK-HTLC (Zero-KYC Cold-Start Gas & Unlinkable Settlement):**
  1. **Zcash Side (`packages/zcash-script` + `@rhea-finance/zcash-wallet-adapter@0.2.12`):** Compiles a real Zcash P2SH `OP_SHA256` + `OP_CHECKLOCKTIMEVERIFY` redeemScript (`t3...` mainnet / `t2...` testnet, strict 32-bit `locktimeUnix ∈ [500_000_000, 0xFFFFFFFF]`) funded directly from **NoirWallet's Shielded Balance (`fundingSource: 'shielded'`)**, embedding the blinded preCommitment in Zcash's **512-byte encrypted ZIP-302 Memo** (ZERO plaintext BSC address!).
  2. **BSC Atomic Lock-to-Pool (`ZeroLineVault v3.1`):** `createAtomicLock` computes `leaf = Poseidon3(preCommitment, msg.value, domain)` **ON-CHAIN** (making Tranche Escalation impossible); `settleAtomicToPool(lockId, preimage)` verifies `sha256(preimage) == hashlock` via EVM precompile `0x02` and atomically inserts `leaf` into an on-chain **Depth-12 Poseidon Incremental Merkle Tree (4,096 notes, 256-root history)**. **Not even the Maker learns the final BSC wallet!**
  3. **Dual-Root Compliant Groth16 ZK-SNARK (`ZeroLineWithdraw.circom`):** Generated using **Ethereum Foundation PSE Perpetual Powers of Tau (`pot14`)** (`14,125` constraints, `9` public inputs, `50` private inputs), proving membership in **BOTH `stateRoot` AND `aspRoot`** (`requireAsp = 1`) while binding `(recipient, relayer, fee, denomination, domain, requireAsp)` inside the SNARK!
  4. **Zero-Knowledge Censorship-Resistant `ragequitShielded()` (`requireAsp = 0`):** Even if an ASP censors a note, depositors exit anonymously in ZK with **zero plaintext secrets** in the mempool and a 2% anti-spam bond.
- **Mode 2 — Keep Your ZEC (Official NoirWallet × RHEA Cross-Chain Lending & Aggregation):** Cleanly separates non-selling ZEC collateral flows via `@rhea-finance/zcash-wallet-adapter/lending` (`createNoirCrossChainLendingBridge`) and `/aggregation` (`createNoirSwapClient`) paired with **Chainlink BNB/USD live on BSC Testnet**.

---

## Architecture

```mermaid
flowchart LR
    U["ZEC Holder<br/>NoirWallet (u1... Shielded)"] -->|"fundingSource: 'shielded'<br/>+ 512B ZIP-302 Memo"| Z["Zcash P2SH HTLC (t3.../t2...)<br/>OP_SHA256 + OP_CLTV (32-bit Unix)"]
    M["BNB Liquidity Maker"] -->|"createAtomicLock(hashlock, preCommitment)<br/>On-Chain Poseidon3(pre, msg.value, domain)"| V["ZeroLineVault v3.1<br/>(BSC Testnet · Chain ID 97)"]
    V -->|"settleAtomicToPool(preimage)<br/>EVM sha256 (0x02) -> Depth-12 Tree"| T["On-Chain Depth-12<br/>Poseidon Merkle Tree (4,096 leaves)"]
    A["Association Set Provider"] -->|"publishAspRoot / revokeAspRoot<br/>Proof-of-Innocence"| V
    T -->|"Dual-Root BN254 Groth16 (requireAsp=1)<br/>ecPairing (0x08) · 352k gas"| G["Fresh 0-History BSC Wallet<br/>Zero-KYC Cold-Start Gas"]
    V -.->|"ZK Escape Hatch (requireAsp=0)"| R["ragequitShielded() (0 plaintext secrets)"]
```

---

## Red-Team Security Audit (Round 1 + Round 2 · 7/7 Hardhat Groth16 Tests PASS)

1. **`[CRITICAL #1]` On-Chain Denomination & Domain Leaf Binding:** Computes `leaf = Poseidon3(preCommitment, msg.value, domain)` on-chain, killing Tranche Escalation (`0.002 -> 0.01 BNB` drain).
2. **`[CRITICAL #2]` Atomic Swap Preimage Front-Run Immunity:** `hashlockUsed` blocks new locks from reusing revealed hashlocks, never bricks pre-existing legitimate locks if a rival Sybil settles first; `leafExists` reserved only at settlement.
3. **`[CRITICAL #3]` Zero-Knowledge `ragequitShielded()` (`requireAsp = 0`):** Deleted plaintext `ragequit()`/`ragequitDirect()` and Maker `ragequitTo`; 2% anti-spam bond prevents slot exhaustion.
4. **`[HIGH #4]` Depth-12 Tree (4,096 Leaves), 256-Root History, Per-Maker Cap (32) & 1% Expiry Bond:** Defeats zero-capital 7-day bridge freezes and root-eviction DoS.
5. **`[HIGH #5]` Revocable ASP Roots (`revokeAspRoot`) & 32-Bit Zcash CLTV Bounds (`<= 0xFFFFFFFF`):** Prevents stale ASP bypasses and unspendable 6-byte BIP-65 refund scripts.
6. **`[MEDIUM #6]` Cross-Chain Domain Separation & Designated Relayer Binding:** Binds `domain = Poseidon2(chainId, vaultAddress)` and enforces `msg.sender == relayer` when `fee > 0`.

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
