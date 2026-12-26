# ZeroLine v7.0 — Verify Zcash PoW & Full 3-Pool NU5 on BNB Chain

> **Verify Zcash PoW & NU5 on BNB. Exit shielded into a 0-nonce wallet.**

- **Track:** Shielded Labs × NoirWallet — Bringing ZEC to BNB Chain (BNB Privacy Hackathon)
- **Live App:** https://zeroline-bnb.vercel.app
- **Repository:** https://github.com/PhucPM89/zeroline-bnb

## Era-Defining Cryptographic Breakthroughs (v7.0)
1. **World's First Full 3-Pool Zcash NU5 (`v5` / ZIP-244) Verifier on EVM (`ZcashZip244Verifier v7.0`):**
   - Computes all 17 ZIP-244 `BLAKE2b-256` personalization tags (Transparent + 100%-Shielded Sapling + 100%-Shielded Orchard) directly on BNB Chain via EIP-152 `0x09` (`blake2f`).
   - **Live Real 100%-Shielded Zcash Mainnet TX Verified Bit-for-Bit on BSC Testnet:**
     - Real Zcash Mainnet Block `#3,678,252` (`000000000005e2fddd69...b403`) verified via Equihash (200,9) PoW: [`0x0b6db80f...0f53`](https://testnet.bscscan.com/tx/0x0b6db80fa1c602f52307fb10fb58dd3b2c0ee1baa4d41eea82dd58c6e02d0f53) (`1,358,170 gas`)
     - Real **100%-Shielded Zero-Transparent** TX `f5063276c6500c3eb89800819f54a71f9aae0ff009823d1aeb224d217ce5319f` (`2,377 B`, `nIn=0, nOut=0, 1 Sapling Spend + 2 Outputs`) verified on-chain: [`0x0777df12...40e6`](https://testnet.bscscan.com/tx/0x0777df122c74fe99a1665aef5d1bbd42ce5f16c0f68b06010d9e3ab140b940e6) (`456,388 gas`, extracted real Sapling nullifier `0x61971992...debf`).
2. **Zero-Admin Permissionless Equihash (200,9) PoW Light Client (`ZcashEquihashLightClient`):**
   - 5 real Zcash Mainnet PoW headers (`#2,800,001..#2,800,003`, `#3,678,252`, `#3,717,122`) verified permissionlessly on BSC Testnet using `0x09 blake2f` + `0x02 sha256`.
3. **Maker-Blind Dual-Root BN254 Groth16 + Unstoppable ZK Ragequit (`ZeroLineVault v5.0`):**
   - Canonical Zcash `OP_SIZE 32` P2SH (`@zeroline/zcash-script` === Solidity byte-exact) + Gasless Relayer exit into fresh 0-nonce wallet `0xbD3d...a97B` (`352,876 gas`, [`0x69a3ab19...f73e`](https://testnet.bscscan.com/tx/0x69a3ab19bb5809bcfff56b0fd3323e1a1f3d5b4f904157094b98c0ed27b2f73e)).
   - ASP Proof-of-Innocence compliance paired with unstoppable `ragequitShielded()` (`requireAsp=0`, zero plaintext secrets).

## Live BSC Testnet Contracts (All Sourcify `exact_match`)
| Contract | Address | Verification |
|---|---|---|
| `ZcashZip244Verifier v7.0` (Full 3-Pool) | `0x73cB0c33e3cd5A7E633d7C0B4bDBE5E5bd3a710D` | Sourcify `exact_match` |
| `ZcashEquihashLightClient` (`#3,678,251`) | `0xc58F8B63e2112Ba22B97bcccb612BD3A486B827A` | Sourcify `exact_match` |
| `ZeroLineVault v5.0` | `0xce6Bf878DF7eDE616F84797897F5B71655C3378D` | Sourcify `exact_match` |
| `ZeroLineGroth16Verifier` | `0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D` | Sourcify `exact_match` |

## Verification Suite
- **21/21 Hardhat Solidity + ZK Tests PASS** (`npx hardhat test`) + **2/2 `@zeroline/zcash-script` Tests PASS** = **23/23 PASS**.
