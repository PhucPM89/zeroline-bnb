export const ZEROLINE_CONFIG = {
  chainId: 97,
  networkName: "BNB Smart Chain Testnet",
  rpcUrl: process.env.BSC_TESTNET_RPC || "https://bsc-testnet-rpc.publicnode.com",
  explorerUrl: "https://testnet.bscscan.com",
  treeLevels: 12,
  domain: "1725563357199157018131500663638115044307231322914563578945314631273022323971",
  contracts: {
    poseidon2: "0xb02A569b0e4d5EA950Fa2451d7D88fbc0fdE1702",
    poseidon3: "0x0ce2840F0EFcf0C8230883F3CF95D1750Dc60823",
    groth16Verifier: "0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D",
    zcashEquihashLightClient: "0x94a35a16b9FED011990031DE80B30e67A9eb96D3",
    zcashNu5LightClient: "0xf3c5DFfed43Ed7a5cd4d492975B6916a553739bB",
    zcashShieldedLightClient: "0xc58F8B63e2112Ba22B97bcccb612BD3A486B827A",
    zcashZip244Verifier: "0x73cB0c33e3cd5A7E633d7C0B4bDBE5E5bd3a710D",
    zeroLineVault: "0xce6Bf878DF7eDE616F84797897F5B71655C3378D",
    chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
  },
  zcashShieldedNu5Proof: {
    genesisHeight: 3678251,
    verifiedHeight: 3678252,
    verifiedBlockHashBE: "000000000005e2fddd69e189f4cc4f4724e4198ff3ef7f4e9f5656dfcb02b403",
    equihashVerifyTxHash: "0x0b6db80fa1c602f52307fb10fb58dd3b2c0ee1baa4d41eea82dd58c6e02d0f53",
    equihashGasUsed: "1,358,170",
    realShieldedTxidBE: "f5063276c6500c3eb89800819f54a71f9aae0ff009823d1aeb224d217ce5319f",
    rawTxBytes: 2377,
    saplingSpends: 1,
    saplingOutputs: 2,
    extractedNullifier: "0x61971992d78cf30b77c0bc2745fc92ffa5560aebbe3234c2a64fea62f22adebf",
    zip244VerifyTxHash: "0x0777df122c74fe99a1665aef5d1bbd42ce5f16c0f68b06010d9e3ab140b940e6",
    zip244GasUsed: "456,388",
  },
  zcashNu5Zip244Proof: {
    genesisHeight: 3717121,
    verifiedHeight: 3717122,
    verifiedBlockHashBE: "0000000000b13a82f575032128812d78cb9b33df7f128fb5a469e7a2b52df2ab",
    equihashVerifyTxHash: "0x19551256721763463efb0e9ee95ddb64b811afbf17a6433ec8eaa41b9b519575",
    equihashGasUsed: "1,353,016",
    realNu5TxidBE: "c869d9238ec41884c7cdf5bb2bf65018ab71069267e5585231decd3c1d3b3ac5",
    zip244VerifyTxHash: "0xb24f760035da21161f43697d81e12f439025511bf25071cecbb1c1bbec58ae16",
    zip244GasUsed: "197,236",
  },
  zcashLightClientProof: {
    deployTxHash: "0xb00404643d4cfc3e1232af748ac812c84cc74c4f40b16c68ecd5909f19b5aed4",
    bindTxHash: "0x4b6ab84a3acd3052aaa3f0ae5e96604e9a8e89a0593b68bb2836a2ff47860d8a",
    genesisCheckpointHeight: 2800000,
    verifiedRealMainnetHeaders: [
      {
        height: 2800001,
        blockHashBE: "0000000000807e291103114ab8d3e2c873c5b81ca60df34033100f6708c146c4",
        txHash: "0x60a0ca577cd5a0664aab95fa9e203ad497551617574cb7e06a0518b1e96e2bb0",
        gasUsed: "1357550",
      },
      {
        height: 2800002,
        blockHashBE: "000000000176bc5db8a7b21e1db7a5d54a9462f45287fdc17fc4307ddd12d0a6",
        txHash: "0x0ffe88490a29a1ce32fec2c3fb428470c732483934fefae07c3cfcd2296854a2",
        gasUsed: "1355420",
      },
      {
        height: 2800003,
        blockHashBE: "0000000000c2d6dc9cd02ebeda9b832a62ec678137678afddb85ba6e4d80778e",
        txHash: "0x6db42273a3b05225d2c052813efc6c09d7f4f02158f1798d4a776c36ba41b2b1",
        gasUsed: "1354504",
      },
    ],
  },
  verifiedE2E: {
    zcashP2shAddress: "t3bWU2d8ZkDmTcfQsBCKR9ECRdByDEkdRhS",
    zcashScriptHash: "0xb9e175d68a14c0047328f51323d898008e5115e9",
    zcashRedeemScriptAsm:
      "OP_IF OP_SIZE 32 OP_EQUALVERIFY OP_SHA256 5c83f23bb21b56dbca8fb60fc06c746e221e32303b6461e5fc49d1e6521d39b4 OP_EQUALVERIFY OP_DUP OP_HASH160 4555ff32e7ca3f82f3d20cfbe1605ad023bba44d OP_ELSE 1798286637 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 72ee874ee667e2137b0493145522ae50e8214e26 OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG",
    hashlock: "0x5c83f23bb21b56dbca8fb60fc06c746e221e32303b6461e5fc49d1e6521d39b4",
    freshRecipient: "0xbD3dC5D1F0827f060B650E8645FBC536DC82a97B",
    groth16ProveMs: 1140,
    withdrawGasUsed: "352876",
    txs: {
      deployVerifier: "0x18d474313917d02651da3ddc344140e7fce543fffccac1b01e79ec05e4df6aae",
      deployLightClient: "0xb00404643d4cfc3e1232af748ac812c84cc74c4f40b16c68ecd5909f19b5aed4",
      deployVault: "0x7d48fa5adfac4825fecc4132cd7d37559f386dfc5cb9646f6d9c8fa9ca9ee6c4",
      createAtomicLock: "0x19b031873044d0f86e7b40181cce3326ce41a0eeafd1c62038d2a71ed70231c3",
      zcashSpvVerify: "0x3e7dc9f2a63bd2cb3155f40b0bceb60ad018de706d0e5327f1062c2ad3b0bd34",
      settleAtomicToPool: "0x8b7c6eb9fc4000a79a72f937653ad566f3d40bb142d3769691817936e359c5f9",
      publishAspRoot: "0x7517c89de1c0c6c4b7a75b1454efbeffc36cd002498dc5ac5a8097f2bc076ee2",
      withdrawShielded: "0x69a3ab19bb5809bcfff56b0fd3323e1a1f3d5b4f904157094b98c0ed27b2f73e",
    },
  },
} as const;

export const VAULT_ABI = [
  "function domain() view returns (uint256)",
  "function nextLockId() view returns (uint256)",
  "function nextLeafIndex() view returns (uint32)",
  "function activeLockCount() view returns (uint32)",
  "function latestAnchoredZcashHeight() view returns (uint32)",
  "function zcashLightClient() view returns (address)",
  "function setZcashLightClient(address lightClient)",
  "function verifyLockZcashFundingViaLightClient(uint256 lockId, uint32 zcashHeight, bytes rawZcashTx, uint256 p2shScriptOffset, bytes32[] merkleBranch, uint256 txIndex)",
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
