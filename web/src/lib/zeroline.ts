export const ZEROLINE_CONFIG = {
  chainId: 97,
  networkName: "BNB Smart Chain Testnet",
  rpcUrl: process.env.BSC_TESTNET_RPC || "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
  explorerUrl: "https://testnet.bscscan.com",
  contracts: {
    poseidon2: "0x374B7543515e9c0a337b504B468Bbc69Bc023582",
    poseidon3: "0x8E7791a06B62705610690bA85f07CAfBc28290Ce",
    groth16Verifier: "0x423AdD9B823bf2083D35b3d0131882f270D47ad8",
    zeroLineVault: "0x2b832e5F5e5483A902D026eF2fc38F34a8E91A01",
    chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
  },
  verifiedE2E: {
    zcashP2shAddress: "t3M5XicqC9vvK5pELiGguaETH5tVe3g8214",
    zcashScriptHash: "0x1b9861539ab11edd52afd50b2b3f6da861838059",
    zcashRedeemScriptAsm:
      "OP_IF OP_SHA256 f43c0b649032d1f875a80433b020ca0165fc6deefa38c758d2d404cf52ce4897 OP_EQUALVERIFY OP_DUP OP_HASH160 4555ff32e7ca3f82f3d20cfbe1605ad023bba44d OP_ELSE 1797460351 OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 72ee874ee667e2137b0493145522ae50e8214e26 OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG",
    hashlock: "0xf43c0b649032d1f875a80433b020ca0165fc6deefa38c758d2d404cf52ce4897",
    freshRecipient: "0x28C48613CFb3c208cEdEB2BE54D9dD33eE52F6cD",
    groth16ProveMs: 2615,
    withdrawGasUsed: "339337",
    txs: {
      deployVerifier: "0x1fe238125925ce03e63fe69e2ca056aa1d453b867d6d6d589aad370ae29d68ab",
      deployVault: "0xd2f73ab0ea71cc5a75b199cec06fafa6b80ab37e3721076ade07ad8ca3028552",
      seedDecoy1: "0xf70578bfe49cbe834ea011b6856eebc21d262fbe2c310c2f2ada2648249127ac",
      seedDecoy2: "0xbcc0774e205219d1a4ed16174c95cdf81fed5807e61f8658f03daadb36e690f9",
      createAtomicLock: "0x57da6ca5abd8094e1622c8030e04f016c24e44bdcb0cb75c5a9d1e24a109c404",
      settleAtomicToPool: "0xb536878ee3f221c21acdcbd5aab1f16c7fc8e85ec0105123fad072d67df7549d",
      publishAspRoot: "0x998635b97a043be4a7cd59cea896062622bfb89b1dd1caa7d55604c384834d10",
      withdrawShielded: "0xd9dd288b351e988f6da879d22c0aa2e6e833d8b92d37161d0dbb24654e7e7a17",
    },
  },
} as const;

export const VAULT_ABI = [
  "function nextLockId() view returns (uint256)",
  "function nextLeafIndex() view returns (uint32)",
  "function activeLockCount() view returns (uint32)",
  "function getAvailableTreeSlots() view returns (uint32)",
  "function getLatestStateRoot() view returns (uint256)",
  "function latestAspRoot() view returns (uint256)",
  "function aspOperator() view returns (address)",
  "function nullifierUsed(uint256) view returns (bool)",
  "function createAtomicLock(bytes32 hashlock, uint256 commitment, uint64 durationSeconds, address ragequitTo, bytes32 zcashScriptHash) payable returns (uint256)",
  "function settleAtomicToPool(uint256 lockId, bytes32 preimage) returns (uint32)",
  "function publishAspRoot(uint256 newAspRoot, string metadataUri)",
  "function withdrawShielded(uint256[2] pA, uint256[2][2] pB, uint256[2] pC, uint256 stateRoot, uint256 aspRoot, uint256 nullifierHash, address recipient, address relayer, uint256 fee, uint256 denomination)",
  "event AtomicSettledToPool(uint256 indexed lockId, bytes32 indexed hashlock, bytes32 preimage, uint256 commitment, uint32 leafIndex, uint256 newStateRoot)",
  "event DirectShieldedDeposit(address indexed depositor, uint256 indexed commitment, uint256 denomination, uint32 leafIndex, uint256 newStateRoot)",
  "event ShieldedWithdrawal(address indexed recipient, address indexed relayer, uint256 indexed nullifierHash, uint256 denomination, uint256 fee)",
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
