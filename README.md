# ZeroLine v5.0 — Permissionless On-Chain Zcash Equihash (200,9) PoW Light Client + Maker-Blind BN254 Groth16 Shielded Pool on BNB Chain

> **Real Zcash Mainnet Equihash (200,9) PoW verified on-chain via EIP-152 `blake2f`. Shielded ZEC in. Fresh 0-nonce BNB wallet out.**
> *The only Shielded Labs × NoirWallet integration combining a 0-Admin Permissionless Zcash Mainnet Equihash (200,9) PoW Light Client (`0x09 blake2f` + `0x02 sha256`), Raw Zcash TX P2SH `0xa914<scriptHash>87` Output Verification, On-Chain Canonical `OP_SIZE 32` P2SH Derivation, 0-BNB Gasless Relayer Atomic Settlement, and In-Browser Depth-12 BN254 Groth16 Dual-Root Proof-of-Innocence.*

**Track:** Shielded Labs × NoirWallet — Bringing ZEC to BNB Chain (`BNB Privacy Hackathon` · `28` submitted entries)
**Live App:** [https://zeroline-bnb.vercel.app](https://zeroline-bnb.vercel.app)
**Network:** BNB Smart Chain Testnet (Chain ID `97`)

---

## 1. First-Principles Breakthroughs (Why ZeroLine v5.0 Dominates All 28 Track Rivals)

Across all **28** Shielded Labs × NoirWallet submissions, even the strongest light-client competitors (`Zeckout`, `Zelay`) leak the plaintext BNB recipient address on-chain and trap `0-BNB` wallets without gas, while UX routers (`Payhatch`) rely on centralized swaps with zero PoW verification. **ZeroLine v5.0** unites **full trustless Zcash PoW verification** AND **full Maker-blind BNB shielded privacy** in one protocol:

1. **0-Admin Permissionless On-Chain Zcash Mainnet Equihash (200,9) PoW Light Client (`ZcashEquihashLightClient.sol`):**
   - ZERO owner/admin privileges — advances strictly by verifying real Zcash Equihash `(200,9)` solutions on BSC using EVM precompile **`0x09` (EIP-152 `blake2f`)** with midstate caching + **`0x02` (`sha256`)** at **`~1.35M gas/header`**.
   - Verifies full 9-level Wagner canonical XOR-collision tree, global uniqueness across all 512 indices via a 1,024-slot Knuth open-addressing memory hash table, bounded Digishield v3 `nBits` difficulty guard (`target <= parentTarget * 135 / 100`), and heaviest-chain reorg walk.
   - **LIVE-VERIFIED ON BSC TESTNET** with **3 consecutive real Zcash Mainnet blocks (`#2,800,001`–`#2,800,003`)**!
2. **Permissionless Raw Zcash TX P2SH Output Binding (`verifyLockZcashFundingViaLightClient`) + On-Chain `OP_SIZE 32` P2SH (`ZcashSpvVerifier.sol`):**
   - Reconstructs canonical `OP_SIZE 32 OP_EQUALVERIFY OP_SHA256` Zcash P2SH scriptHash byte-for-byte on-chain (`0x02` + `0x03`), enforces `T_ZEC >= T_BNB + 30 min`, and verifies that a real `>64`-byte Zcash transaction embeds `0xa9 0x14 <scriptHash> 0x87` AND double-SHA256 hashes into the PoW-verified `ZcashEquihashLightClient` Merkle root (zero trusted block relayer, immune to internal-node forgery & CVE-2012-2459).
3. **End-to-End 0-BNB Gasless Relayer Atomic Settlement (`relayerSettlementTip` + Anti-Frontrun Forfeiture):**
   - Makers escrow `denomination + relayerSettlementTip`. Any permissionless relayer profitably settles the HTLC into the shielded pool and relays the Groth16 withdrawal straight into a **fresh 0-nonce BNB wallet**.
4. **In-Browser Depth-12 BN254 Groth16 Dual-Root Proof-of-Innocence + Unstoppable `ragequitShielded()` + NoirWallet ZIP-302:**
   - `14,125`-constraint Circom circuit binds `leaf = Poseidon3(preCommitment, denomination, domain)`, proves membership in both `stateRoot` and revocable `aspRoot`, and offers zero-plaintext censorship-resistant `ragequitShielded()`.

---

## 2. Live BSC Testnet Deployment & On-Chain Proof (BOTH Contracts Sourcify `exact_match`)

| Step / Component | Address / Live TX Hash | Explorer / Live Result |
|---|---|---|
| **ZcashEquihashLightClient (0-Admin)** | `0x94a35a16b9FED011990031DE80B30e67A9eb96D3` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0x94a35a16b9FED011990031DE80B30e67A9eb96D3) |
| **ZeroLineVault v5.0** | `0xce6Bf878DF7eDE616F84797897F5B71655C3378D` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0xce6Bf878DF7eDE616F84797897F5B71655C3378D) |
| **ZeroLineGroth16Verifier** | `0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D` | [Sourcify Exact Match](https://repo.sourcify.dev/97/0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D) |
| **Live Zcash Mainnet `#2,800,001` PoW TX** | `0x60a0ca577cd5a0664aab95fa9e203ad497551617574cb7e06a0518b1e96e2bb0` | `1,357,550 gas` via `0x09 blake2f` |
| **Live Zcash Mainnet `#2,800,002` PoW TX** | `0x0ffe88490a29a1ce32fec2c3fb428470c732483934fefae07c3cfcd2296854a2` | `1,355,420 gas` via `0x09 blake2f` |
| **Live Zcash Mainnet `#2,800,003` PoW TX** | `0x6db42273a3b05225d2c052813efc6c09d7f4f02158f1798d4a776c36ba41b2b1` | `1,354,504 gas` via `0x09 blake2f` |
| **Vault <-> LightClient Bind TX** | `0x4b6ab84a3acd3052aaa3f0ae5e96604e9a8e89a0593b68bb2836a2ff47860d8a` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x4b6ab84a3acd3052aaa3f0ae5e96604e9a8e89a0593b68bb2836a2ff47860d8a) |
| **AtomicLock #1 (On-Chain P2SH `0xb9e175d6...`)** | `0x19b031873044d0f86e7b40181cce3326ce41a0eeafd1c62038d2a71ed70231c3` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x19b031873044d0f86e7b40181cce3326ce41a0eeafd1c62038d2a71ed70231c3) |
| **Zcash Double-SHA256 SPV Proof TX** | `0x3e7dc9f2a63bd2cb3155f40b0bceb60ad018de706d0e5327f1062c2ad3b0bd34` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x3e7dc9f2a63bd2cb3155f40b0bceb60ad018de706d0e5327f1062c2ad3b0bd34) |
| **Atomic Settle to Poseidon Tree TX** | `0x8b7c6eb9fc4000a79a72f937653ad566f3d40bb142d3769691817936e359c5f9` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x8b7c6eb9fc4000a79a72f937653ad566f3d40bb142d3769691817936e359c5f9) |
| **ASP Proof-of-Innocence Root TX** | `0x7517c89de1c0c6c4b7a75b1454efbeffc36cd002498dc5ac5a8097f2bc076ee2` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x7517c89de1c0c6c4b7a75b1454efbeffc36cd002498dc5ac5a8097f2bc076ee2) |
| **BN254 Groth16 Withdraw -> 0-Nonce `0xbD3d...a97B`** | `0x69a3ab19bb5809bcfff56b0fd3323e1a1f3d5b4f904157094b98c0ed27b2f73e` | [BscScan Testnet](https://testnet.bscscan.com/tx/0x69a3ab19bb5809bcfff56b0fd3323e1a1f3d5b4f904157094b98c0ed27b2f73e) |

---

## 3. Reproducible Verification (`20/20` Real Equihash + Groth16 + P2SH + SPV Tests PASS)

```bash
cd contracts && npm install && npx hardhat test
cd ../packages/zcash-script && node --test test/*.test.mjs
```
