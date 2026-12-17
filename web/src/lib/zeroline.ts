export const ZEROLINE_CONFIG = {
  chainId: 97,
  networkName: "BNB Smart Chain Testnet",
  rpcUrl: process.env.BSC_TESTNET_RPC || "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  explorerUrl: "https://testnet.bscscan.com",
  treeLevels: 12,
  domain: "9685050782369853103557707768329133307845327358606769713581144424703798590282",
  contracts: {
    poseidon2: "0xb02A569b0e4d5EA950Fa2451d7D88fbc0fdE1702",
    poseidon3: "0x0ce2840F0EFcf0C8230883F3CF95D1750Dc60823",
    groth16Verifier: "0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D",
    zeroLineVault: "0x3925f7Cc5Ea24ecb05945Bc33C210856420db8fa",
    chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
  },
  verifiedE2E: {
    zcashP2shAddress: "t3KUpjfGC5ronZaqFVcrvqkkzr5Di82MxwF",
    zcashScriptHash: "0x0a0fe6d0571f69fc3d0d522cc9f2d80df31b59be",
    zcashRedeemScriptAsm:
      "OP_IF OP_SHA256 4b7af9bd0edf93eeabb44ebced1412bdc11da88cfb49a260e4906a5a236497ca OP_EQUALVERIFY OP_DUP OP_HASH160 4555ff32e7ca3f82f3d20cfbe1605ad023bba44d OP_ELSE 1797546017 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 72ee874ee667e2137b0493145522ae50e8214e26 OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG",
    hashlock: "0x4b7af9bd0edf93eeabb44ebced1412bdc11da88cfb49a260e4906a5a236497ca",
    freshRecipient: "0x45b23f971745F1dE4E059CeED0fddfD59ba391dd",
    groth16ProveMs: 1140,
    withdrawGasUsed: "352876",
    txs: {
      deployVerifier: "0x18d474313917d02651da3ddc344140e7fce543fffccac1b01e79ec05e4df6aae",
      deployVault: "0xfc1e8e5d5fc5584b552a4fc57bdab52f761be38312206f1dbdbaf6e2513ae726",
      seedDecoy1: "0x0fd47a9e77c2289c81f9c0f0b69cc67fe2ccb70a78a973482134bc284be5be14",
      seedDecoy2: "0xdbac1207d2fb96513d93f1bb8fc5ec3db3895669cd9144b91483ca5de29dc761",
      createAtomicLock: "0x254e35c72e9a700be91c6a538b52de717cb1290b1aa68f1b525ec5e8338756b7",
      settleAtomicToPool: "0x3ec37bb4c9fa0e71de6b9c592d1d9b28d1ba624c70964a84951bddab7d2df958",
      publishAspRoot: "0x628a64d828209ee391a756adfd3169d9a2483e9ea9445f47f9ba0a9a33c0ec1c",
      withdrawShielded: "0x16b78ab98b8fe67639adf4e5cb0fd510a521fb7a6fef5615f5a444366b837b5b",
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
