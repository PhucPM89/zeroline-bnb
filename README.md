# ZeroLine v4.0 — Trustless Zcash P2SH/SPV + 0-BNB Gasless Relayer + Maker-Blind Groth16 Shielded Pool on BNB Chain

> **Shielded ZEC in. Fresh 0-nonce BNB wallet out. Verified on-chain by SHA-256, RIPEMD-160, and BN254 Groth16.**
> *The only Shielded Labs × NoirWallet integration combining On-Chain Canonical Zcash `OP_SIZE 32` P2SH Verification, On-Chain Zcash Double-SHA256 SPV Merkle Proofs, 0-BNB Gasless Relayer Atomic Settlement, and In-Browser Depth-12 BN254 Groth16 Dual-Root Proof-of-Innocence.*

**Track:** Shielded Labs × NoirWallet — Bringing ZEC to BNB Chain (`BNB Privacy Hackathon` · `28` submitted entries)
**Live App:** [https://zeroline-bnb.vercel.app](https://zeroline-bnb.vercel.app)
**Network:** BNB Smart Chain Testnet (Chain ID `97`)

---

## 1. First-Principles Breakthroughs (Why ZeroLine v4.0 Dominates All 28 Track Rivals)

Across all **28** Shielded Labs × NoirWallet submissions, competitors force a painful trade-off: SPV bridges leak the plaintext BNB recipient (`Zelay`), UX routers rely on centralized swaps with zero contracts (`Payhatch`), and HTLC rails trap `0-BNB` fresh wallets without gas (`ZecFuel`). **ZeroLine v4.0** eliminates every single compromise simultaneously:

1. **On-Chain Canonical Zcash `OP_SIZE 32` P2SH Verification (`ZcashSpvVerifier.sol`, Precompiles `0x02` + `0x03`):**
   - `createAtomicLock()` reconstructs the exact Zcash P2SH HTLC redeemScript byte-for-byte **ON-CHAIN** (including minimal little-endian Bitcoin/Zcash `CScriptNum` sign-bit encoding), derives `ripemd160(sha256(redeemScript))` natively, and enforces **`T_ZEC >= T_BNB + 30 min`** on-chain (mathematically killing asymmetric timelock griefing and spoofed scriptHash metadata).
2. **Hardened On-Chain Zcash Double-SHA256 SPV Merkle Inclusion Verifier:**
   - `verifyLockZcashFundingSpv()` verifies Zcash funding TX inclusion against anchored Zcash block Merkle roots with exact required depth `ceil(log2(txCount))`, `txIndex < txCount`, and global single-use `spvTxidUsed` — mathematically defeating **internal-node truncation forgery**, **Bitcoin/Zcash CVE-2012-2459 tail duplication**, and **cross-lock TXID replay**.
3. **End-to-End 0-BNB Gasless Relayer Atomic Settlement (`relayerSettlementTip` + Anti-Frontrun Forfeiture):**
   - Solves the `0-BNB` gas trap: Makers fund `denomination + relayerSettlementTip`. Any permissionless relayer profitably calls `settleAtomicToPool(lockId, preimage)` for a brand-new `0-BNB` ZEC holder (with graceful pull-fallback so reverting relayers can never block settlement, and tip forfeiture if the Maker tries to self-frontrun!), then relays the Groth16 withdrawal straight into a **fresh 0-nonce BNB wallet** with zero prior BNB ever owned.
4. **In-Browser Depth-12 BN254 Groth16 Dual-Root Proof-of-Innocence + Unstoppable `ragequitShielded()`:**
   - `14,125`-constraint Circom circuit (`ZeroLineWithdraw.circom`) binds on-chain `leaf = Poseidon3(preCommitment, denomination, domain)`, proves membership in both `stateRoot` and revocable `aspRoot` (`requireAsp = 1`), and provides censorship-resistant zero-plaintext `ragequitShielded()` (`requireAsp = 0`) + NoirWallet (`@rhea-finance/zcash-wallet-adapter`) ZIP-302 two-output shielded flow.

---

## 2. Live BSC Testnet Deployment & Full 6-TX E2E On-Chain Proof (Sourcify `exact_match`)

| Step / Component | Address / Live TX Hash | Explorer / Verification |
|---|---|---|
| **ZeroLineVault v4.0** | `0x33e77055a9a09e7Ad1E058d129a5Cf7f11530a27` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0x33e77055a9a09e7Ad1E058d129a5Cf7f11530a27) |
| **ZeroLineGroth16Verifier** | `0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D) |
| **1. Deploy Vault v4.0 TX** | `0x850648a3cc1c2fb6f066c338a3bcb7bcbc436ffaf073624009d172391ed5d05e` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x850648a3cc1c2fb6f066c338a3bcb7bcbc436ffaf073624009d172391ed5d05e) |
| **2. AtomicLock #1 (On-Chain P2SH `0x1f97d186...` + Tip)** | `0x2318db6d191cb2108002c2e03ef4da3034ddb685c07cd47e8108e1243d9e7bbd` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x2318db6d191cb2108002c2e03ef4da3034ddb685c07cd47e8108e1243d9e7bbd) |
| **3. Zcash Double-SHA256 SPV Proof TX** | `0xa795bc7991882ee010503ff68a74225e9fcfd9344ae5453ad077fd2d689a3541` | [BscScan Testnet](https://testnet.bscscan.com/tx/0xa795bc7991882ee010503ff68a74225e9fcfd9344ae5453ad077fd2d689a3541) |
| **4. Atomic Settle to Poseidon Tree TX** | `0x826a239ebee571b0bbe46f63c9629f71f20b57fb41161482509f0622420d36a2` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x826a239ebee571b0bbe46f63c9629f71f20b57fb41161482509f0622420d36a2) |
| **5. ASP Proof-of-Innocence Root TX** | `0xbb835584449a4b22bceff7732003fc8bb81b0e7eb1f4d7db19a0febf80d4bb04` | [BscScan Testnet](https://testnet.bscscan.com/tx/0xbb835584449a4b22bceff7732003fc8bb81b0e7eb1f4d7db19a0febf80d4bb04) |
| **6. BN254 Groth16 Withdraw -> Fresh 0-Nonce `0x187A...3AD`** | `0x77741c4bce34ddca1c7dafbe2a10b024180e01f953c497a14f9d06dd240ab85f` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x77741c4bce34ddca1c7dafbe2a10b024180e01f953c497a14f9d06dd240ab85f) |

---

## 3. Reproducible Verification (`17/17` Real Groth16 + Zcash P2SH + SPV Red-Team Tests PASS)

```bash
cd contracts && npm install && npx hardhat test
cd ../packages/zcash-script && npm test
```

All **15/15 Hardhat Groth16 + Zcash SPV** tests + **2/2 `@zeroline/zcash-script`** tests pass with byte-exact cross-language Solidity (`0x02`/`0x03`) ↔ JS Zcash P2SH equivalence across `0x7fffffff`, `0x80000000`, and `0xffffffff` CScriptNum edge cases.
