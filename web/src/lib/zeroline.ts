export const ZEROLINE_CONFIG = {
  chainId: 97,
  networkName: "BNB Smart Chain Testnet",
  rpcUrl: process.env.BSC_TESTNET_RPC || "https://bsc-testnet-rpc.publicnode.com",
  explorerUrl: "https://testnet.bscscan.com",
  treeLevels: 12,
  domain: "2131074728521648571414239106590333333210411948327938078692853306745302364275",
  contracts: {
    poseidon2: "0xb02A569b0e4d5EA950Fa2451d7D88fbc0fdE1702",
    poseidon3: "0x0ce2840F0EFcf0C8230883F3CF95D1750Dc60823",
    groth16Verifier: "0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D",
    zeroLineVault: "0x33e77055a9a09e7Ad1E058d129a5Cf7f11530a27",
    chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
  },
  verifiedE2E: {
    zcashP2shAddress: "t3MSfkMf6BowCMEYRBupX4Ck5zqzuRigRkh",
    zcashScriptHash: "0x1f97d186c398fdf81d85ef6b380edb3b9eef9033",
    zcashRedeemScriptAsm:
      "OP_IF OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 9afe7517cd88c1736cd706f1d5bb412c80098660d6c999ba734246f776b8762e OP_EQUALVERIFY OP_DUP OP_HASH160 4555ff32e7ca3f82f3d20cfbe1605ad023bba44d OP_ELSE 1798284414 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 72ee874ee667e2137b0493145522ae50e8214e26 OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG",
    hashlock: "0x9afe7517cd88c1736cd706f1d5bb412c80098660d6c999ba734246f776b8762e",
    freshRecipient: "0x187A7b452594Ca2Fc16011F5e911e3B2866603AD",
    groth16ProveMs: 1140,
    withdrawGasUsed: "352876",
    txs: {
      deployVerifier: "0x18d474313917d02651da3ddc344140e7fce543fffccac1b01e79ec05e4df6aae",
      deployVault: "0x850648a3cc1c2fb6f066c338a3bcb7bcbc436ffaf073624009d172391ed5d05e",
      createAtomicLock: "0x2318db6d191cb2108002c2e03ef4da3034ddb685c07cd47e8108e1243d9e7bbd",
      zcashSpvVerify: "0xa795bc7991882ee010503ff68a74225e9fcfd9344ae5453ad077fd2d689a3541",
      settleAtomicToPool: "0x826a239ebee571b0bbe46f63c9629f71f20b57fb41161482509f0622420d36a2",
      publishAspRoot: "0xbb835584449a4b22bceff7732003fc8bb81b0e7eb1f4d7db19a0febf80d4bb04",
      withdrawShielded: "0x77741c4bce34ddca1c7dafbe2a10b024180e01f953c497a14f9d06dd240ab85f",
    },
  },
} as const;

export const VAULT_ABI = [
  "function domain() view returns (uint256)",
  "function nextLockId() view returns (uint256)",
  "function nextLeafIndex() view returns (uint32)",
  "function activeLockCount() view returns (uint32)",
  "function latestAnchoredZcashHeight() view returns (uint32)",
  "function getAvailableTreeSlots() view returns (uint32)",
  "function getLatestStateRoot() view returns (uint256)",
  "function isKnownStateRoot(uint256 root) view returns (bool)",
  "function latestAspRoot() view returns (uint256)",
  "function aspOperator() view returns (address)",
  "function nullifierUsed(uint256) view returns (bool)",
  "function preCommitmentUsed(uint256) view returns (bool)",
  "function claimableRefunds(address) view returns (uint256)",
  "function claimRefund()",
  "function createAtomicLock(bytes32 hashlock, uint256 preCommitment, uint64 durationSeconds, bytes20 makerZecPkh, bytes20 refundZecPkh, uint32 zcashLocktime, uint256 relayerSettlementTip) payable returns (uint256)",
  "function settleAtomicToPool(uint256 lockId, bytes32 preimage) returns (uint32)",
  "function anchorZcashBlock(uint32 zcashHeight, bytes32 blockHash, bytes32 merkleRootInternal, uint32 txCount)",
  "function verifyLockZcashFundingSpv(uint256 lockId, uint32 zcashHeight, bytes32 zcashTxidInternal, bytes32[] merkleBranch, uint256 txIndex)",
  "function previewCanonicalZcashScriptHash(bytes32 hashlock, bytes20 makerZecPkh, bytes20 refundZecPkh, uint32 zcashLocktime) view returns (bytes20 scriptHash, bytes redeemScript)",
  "function depositShieldedDirect(uint256 preCommitment) payable returns (uint32)",
  "function publishAspRoot(uint256 newAspRoot, string metadataUri)",
  "function revokeAspRoot(uint256 aspRootToRevoke)",
  "function withdrawShielded(uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256 stateRoot, uint256 aspRoot, uint256 nullifierHash, address recipient, address relayer, uint256 fee, uint256 denomination)",
  "function ragequitShielded(uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256 stateRoot, uint256 nullifierHash, address recipient, uint256 denomination)",
  "event AtomicLockCreated(uint256 indexed lockId, address indexed maker, bytes32 indexed hashlock, uint256 preCommitment, uint256 leaf, uint256 denomination, uint256 relayerSettlementTip, uint64 expiresAt, uint32 zcashLocktime, bytes20 zcashScriptHash)",
  "event AtomicSettledToPool(uint256 indexed lockId, bytes32 indexed hashlock, bytes32 preimage, address indexed relayer, uint256 relayerTipPaid, uint256 leaf, uint32 leafIndex, uint256 newStateRoot)",
  "event LockZcashSpvVerified(uint256 indexed lockId, uint32 indexed zcashHeight, bytes32 indexed zcashTxid, uint256 txIndex)",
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
