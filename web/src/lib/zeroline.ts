export const ZEROLINE_CONFIG = {
  chainId: 97,
  networkName: "BNB Smart Chain Testnet",
  rpcUrl: process.env.BSC_TESTNET_RPC || "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  explorerUrl: "https://testnet.bscscan.com",
  treeLevels: 12,
  domain: "14559293196404308058042598422035265199372320942657957491303070233453159930679",
  contracts: {
    poseidon2: "0x3c489bc11Bf602c9F2D76BC3760BD2E1319562F2",
    poseidon3: "0xDB4Af732E4865a8ddBAa92bD12c186Cf158922BE",
    groth16Verifier: "0x1EB3FFC19b5FacB8D4673A6D0C3e8a8201738673",
    zeroLineVault: "0x3F9E145D15E4306A6753a45bb27DdEE816222a75",
    chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
  },
  verifiedE2E: {
    zcashP2shAddress: "t3P5jhb8Rcxf5PJTFMuTpoiiL8AUPE4ePGc",
    zcashScriptHash: "0x3192a24fcc0785246674f32e6b6b84d8496a3f24",
    zcashRedeemScriptAsm:
      "OP_IF OP_SHA256 114fd60764576b7f77d57bf9a19e74eb3524fb94857b9229adf02c2594d30f03 OP_EQUALVERIFY OP_DUP OP_HASH160 4555ff32e7ca3f82f3d20cfbe1605ad023bba44d OP_ELSE 1797526611 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 72ee874ee667e2137b0493145522ae50e8214e26 OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG",
    hashlock: "0x114fd60764576b7f77d57bf9a19e74eb3524fb94857b9229adf02c2594d30f03",
    freshRecipient: "0x18E84922f693e51207280eE351788dD2264CFCc7",
    groth16ProveMs: 1153,
    withdrawGasUsed: "352888",
    txs: {
      deployVerifier: "0xf37e87b31601362d744d9c06049e55bf382536c188a5c19d52315ad9b33580fe",
      deployVault: "0x002078483c454b7e779dde5c34d4300137aa7b871f2a5b93dc6e440117d84057",
      seedDecoy1: "0x0fb92b9641eeac9c62613e02573b06766503ea948630747c08a26cbb3ad94b56",
      seedDecoy2: "0xf2721e3cb190c338cdfe49744d7deda9e70138eea72c413ff5b82d6e8b356194",
      createAtomicLock: "0xd190cc4ece78d6cdbf017267eb393dfbc361d3f51f7b8a9e7b8f3f82802cd325",
      settleAtomicToPool: "0x86254f89ef4a93d9102482d930fb33aa6d4ba788b22d4cbfa4fe2141ef094832",
      publishAspRoot: "0x60944743efc02fe3a7e4dfce1d6b6aab4ef099090d5dd2b01b8a8fdadeba8ab9",
      withdrawShielded: "0xc7e7737f49f6a2b24daa435c9dfa0bb0a03c64353474551b9d3075cf7f43603f",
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
