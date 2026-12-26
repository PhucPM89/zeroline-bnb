# AGENTS.md — ZeroLine v4.0

- **Contracts:** `contracts/contracts/ZeroLineVault.sol` + `contracts/contracts/ZcashSpvVerifier.sol` (`solc 0.8.27`, `viaIR: true`), `circuits/ZeroLineWithdraw.circom` (Depth-12 BN254 Groth16, 14,125 constraints).
- **Live BSC Testnet (Chain 97):** `0x33e77055a9a09e7Ad1E058d129a5Cf7f11530a27` (Sourcify `exact_match`).
- **Test Gate:** `cd contracts && npx hardhat test` (15/15 PASS) + `cd packages/zcash-script && npm test` (2/2 PASS).
- **Invariants:** Keep `ZcashSpvVerifier.computeCanonicalHtlcScriptHash` byte-exact with `packages/zcash-script/src/index.mjs`; always enforce `txCount`-bounded `requiredMerkleDepth`, `txIndex < txCount`, `spvTxidUsed`, and `T_ZEC >= T_BNB + 30 min` on-chain; never revert `settleAtomicToPool` on `preCommitmentUsed` or `hashlockUsed`.
