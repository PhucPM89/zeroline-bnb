export const ZEROLINE_CONFIG = {
  chainId: 97,
  networkName: "BNB Smart Chain Testnet",
  rpcUrl: process.env.BSC_TESTNET_RPC || "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  explorerUrl: "https://testnet.bscscan.com",
  treeLevels: 12,
  domain: "10423906675767031401158636137239501829054757367377210800505976434662506205177",
  contracts: {
    poseidon2: "0xC88F3641F94CDc9F208c9EFECaE9388aC58a0de3",
    poseidon3: "0xE09e9abB40f3e146a894b90676D3D8178B450fde",
    groth16Verifier: "0x5BB3422744F6272CbaF41391850f3CB682322A53",
    zeroLineVault: "0x8097F0b55f73d4bd9Ed9145A80719f709E16403C",
    chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
  },
  verifiedE2E: {
    zcashP2shAddress: "t3eTF3VY7Bkhokd6TBpe7csP6BFu5xErrc8",
    zcashScriptHash: "0xda2dc01bdec76259fd240d9eebf14dfe364a146c",
    zcashRedeemScriptAsm:
      "OP_IF OP_SHA256 adbcd74795807abf897a6242de93340e5a39fa2c7abdb79ac669ea097530c661 OP_EQUALVERIFY OP_DUP OP_HASH160 4555ff32e7ca3f82f3d20cfbe1605ad023bba44d OP_ELSE 1797530007 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 72ee874ee667e2137b0493145522ae50e8214e26 OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG",
    hashlock: "0xadbcd74795807abf897a6242de93340e5a39fa2c7abdb79ac669ea097530c661",
    freshRecipient: "0x49089970FC1473fb8398301666441b368ED9311F",
    groth16ProveMs: 962,
    withdrawGasUsed: "352874",
    txs: {
      deployVerifier: "0x19d3e031e1dc4144083f04f029ab27669e4166daf780e7fb3ccf2523d85a50c3",
      deployVault: "0xbc76c9e188fef1551531f506b6448d04c1d8786c74c09ee25834978c01b9a77b",
      seedDecoy1: "0x402eb59409adfb82bbcd075ddc9405672e3a88cfe9f1f204368d8a19cdaf9463",
      seedDecoy2: "0x4581729d5950f52e196aa173493f816557392ecb23af4e2f16f7a330dfa764c6",
      createAtomicLock: "0xc164899324a87166b19fcf92ffe9c0a48a1069ab08a2f7618771f846f5c2ebf7",
      settleAtomicToPool: "0xf164b41516a0f4e505eb58bd53cdced81f7b27dcb12c98cd60c99afb4e593db6",
      publishAspRoot: "0x9195d0e60a78295ce73bd3b108c67c3f04bec04e8f6ba6046eca8fca5d5ecb15",
      withdrawShielded: "0xa2f61bc7e694dbab606894f232e00d47b8be3468f7723ac3e72aea02315d0298",
    },
  },
} as const;

export const VAULT_ABI = [
  "function domain() view returns (uint256)",
  "function nextLockId() view returns (uint256)",
  "function nextLeafIndex() view returns (uint32)",
  "function activeLockCount() view returns (uint32)",
  "function getAvailableTreeSlots() view returns (uint32)",
  "function getLatestStateRoot() view returns (uint256)",
  "function latestAspRoot() view returns (uint256)",
  "function aspOperator() view returns (address)",
  "function nullifierUsed(uint256) view returns (bool)",
  "function createAtomicLock(bytes32 hashlock, uint256 preCommitment, uint64 durationSeconds, bytes32 zcashScriptHash) payable returns (uint256)",
  "function settleAtomicToPool(uint256 lockId, bytes32 preimage) returns (uint32)",
  "function depositShieldedDirect(uint256 preCommitment) payable returns (uint32)",
  "function publishAspRoot(uint256 newAspRoot, string metadataUri)",
  "function revokeAspRoot(uint256 aspRootToRevoke)",
  "function withdrawShielded(uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256 stateRoot, uint256 aspRoot, uint256 nullifierHash, address recipient, address relayer, uint256 fee, uint256 denomination)",
  "function ragequitShielded(uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256 stateRoot, uint256 nullifierHash, address recipient, uint256 denomination)",
  "event AtomicLockCreated(uint256 indexed lockId, address indexed maker, bytes32 indexed hashlock, uint256 preCommitment, uint256 leaf, uint256 denomination, uint64 expiresAt, bytes32 zcashScriptHash)",
  "event AtomicSettledToPool(uint256 indexed lockId, bytes32 indexed hashlock, bytes32 preimage, uint256 leaf, uint32 leafIndex, uint256 newStateRoot)",
  "event DirectShieldedDeposit(address indexed depositor, uint256 indexed leaf, uint256 preCommitment, uint256 denomination, uint32 leafIndex, uint256 newStateRoot)",
  "event ShieldedWithdrawal(address indexed recipient, address indexed relayer, uint256 indexed nullifierHash, uint256 denomination, uint256 fee)",
  "event ShieldedZkRagequit(address indexed recipient, uint256 indexed nullifierHash, uint256 denomination, uint256 antiSpamFee)",
] as const;

export function shortHex(s: string, left = 8, right = 6): string {
  if (!s || s.length <= left + right + 2) return s;
  return `${s.slice(0, left)}…${s.slice(-right)}`;
}

export function bscTxUrl(hash: string): string {
  return `${ZEROLINE_CONFIG.explorerUrl}/tx/${hash}`;
}

export function bscAddrUrl(addr: string): string {
  return `${ZEROLINE_CONFIG.explorerUrl}/address/${addr}`;
}
