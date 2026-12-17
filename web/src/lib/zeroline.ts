export const ZEROLINE_CONFIG = {
  chainId: 97,
  networkName: "BNB Smart Chain Testnet",
  rpcUrl: process.env.BSC_TESTNET_RPC || "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  explorerUrl: "https://testnet.bscscan.com",
  treeLevels: 12,
  domain: "17924080460603281856626026563431463999774235922203531688546255483230986145998",
  contracts: {
    poseidon2: "0x873b6284a05dD1fdabe2F89c94489e297179c8BD",
    poseidon3: "0x2c5477FA2E6E43FEA139C70D755Ab124d8bfe3ef",
    groth16Verifier: "0xd9d97F6a5100d2932c803639f7D3010D8b68D731",
    zeroLineVault: "0xFcd0b1AC30Af9fc91c0a9679a4c560088c3b3Ef9",
    chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
  },
  verifiedE2E: {
    zcashP2shAddress: "t3PctmQY7PCZ2rNQcYrwYkFKWifHkxbCm2d",
    zcashScriptHash: "0x377718bb558332e1a57745ea966989d7c36ca952",
    zcashRedeemScriptAsm:
      "OP_IF OP_SHA256 14911491c4d753292a5ef94d66183f945a900566b45184a50b860b730e37d304 OP_EQUALVERIFY OP_DUP OP_HASH160 4555ff32e7ca3f82f3d20cfbe1605ad023bba44d OP_ELSE 1797544360 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 72ee874ee667e2137b0493145522ae50e8214e26 OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG",
    hashlock: "0x14911491c4d753292a5ef94d66183f945a900566b45184a50b860b730e37d304",
    freshRecipient: "0x0064a22D01457DbfD4feCBf1aec4EdF6BECeE359",
    groth16ProveMs: 1463,
    withdrawGasUsed: "352876",
    txs: {
      deployVerifier: "0x92e4c34090ecdc183997e33b59afe1e848ab5cf8dc387280f241f94790458216",
      deployVault: "0x2974c8ceef30295ba43ad99532b935c51b2aa52903fe9a2947896de436bc2147",
      seedDecoy1: "0xb09edd53f358df208d8bc1ec59c37e9b15810b5d8851f8a33ad3603664c0baa8",
      seedDecoy2: "0x35996503451a3d70d8f6167178ee04fe5057b35b286e8470a204ef4c62ff248b",
      createAtomicLock: "0x9b9df003152092116c218c30a911490d4999005a6ff902a13715e95b615d3662",
      settleAtomicToPool: "0xcbf2a5285ecd6d48e6754373e4b28e38a6b3e771c546bfd439c005060700283e",
      publishAspRoot: "0xa2787ffd61ba848c854b5e75c4b5a119083edd54a7835c2e633a63d79c92942a",
      withdrawShielded: "0xd8f42bab4744fe3c7ae33283131796646ba5e8c691d7c4d580a508daf9b6d0d6",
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
  "function isKnownStateRoot(uint256 root) view returns (bool)",
  "function latestAspRoot() view returns (uint256)",
  "function aspOperator() view returns (address)",
  "function nullifierUsed(uint256) view returns (bool)",
  "function preCommitmentUsed(uint256) view returns (bool)",
  "function claimableRefunds(address) view returns (uint256)",
  "function claimRefund()",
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
