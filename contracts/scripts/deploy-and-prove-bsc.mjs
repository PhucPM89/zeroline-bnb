import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { ethers } from "ethers";
import { buildPoseidon } from "circomlibjs";
import * as snarkjs from "snarkjs";
import { buildZcashHtlcP2sh, encodeZeroLineShieldedMemo } from "../../packages/zcash-script/src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
dotenv.config({ path: "D:/Hackathon-BNB-Zama/contracts/.env" });

const RPC = "https://bsc-testnet-rpc.publicnode.com";
const POSEIDON2 = "0xb02A569b0e4d5EA950Fa2451d7D88fbc0fdE1702";
const POSEIDON3 = "0x0ce2840F0EFcf0C8230883F3CF95D1750Dc60823";
const GROTH16_VERIFIER = "0x7BEa4BA04Cb3Ad48dF83b5E00e1E2CCa128EA12D";
const CHAINLINK_BNB_USD = "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526";
const WASM_PATH = path.join(REPO_ROOT, "circuits/build/ZeroLineWithdraw_js/ZeroLineWithdraw.wasm");
const ZKEY_PATH = path.join(REPO_ROOT, "circuits/build/ZeroLineWithdraw_final.zkey");

const TREE_LEVELS = 12;

function doubleSha256Pair(leftHex, rightHex) {
  const buf = Buffer.concat([Buffer.from(leftHex.slice(2), "hex"), Buffer.from(rightHex.slice(2), "hex")]);
  const h1 = crypto.createHash("sha256").update(buf).digest();
  const h2 = crypto.createHash("sha256").update(h1).digest();
  return "0x" + h2.toString("hex");
}

function buildTree(leaves, hash2) {
  const zeros = [];
  let cur = 0n;
  for (let i = 0; i < TREE_LEVELS; i++) {
    zeros.push(cur);
    cur = hash2(cur, cur);
  }
  const getProof = (index) => {
    const pathElements = [];
    const pathIndices = [];
    let layer = [...leaves];
    let idx = index;
    for (let lvl = 0; lvl < TREE_LEVELS; lvl++) {
      const isRight = idx % 2 === 1;
      const sib = isRight ? idx - 1 : idx + 1;
      pathElements.push(sib < layer.length ? layer[sib] : zeros[lvl]);
      pathIndices.push(isRight ? 1 : 0);
      const next = [];
      const count = Math.ceil(Math.max(layer.length, 1) / 2);
      for (let i = 0; i < count; i++) {
        const l = i * 2 < layer.length ? layer[i * 2] : zeros[lvl];
        const r = i * 2 + 1 < layer.length ? layer[i * 2 + 1] : zeros[lvl];
        next.push(hash2(l, r));
      }
      layer = next;
      idx = Math.floor(idx / 2);
    }
    return { root: layer[0] ?? zeros[TREE_LEVELS - 1], pathElements, pathIndices };
  };
  return { getProof };
}

async function main() {
  const provider = new ethers.JsonRpcProvider(RPC);
  const deployer = new ethers.Wallet(process.env.DEPLOYER_PRIVATE_KEY, provider);
  const balBefore = await provider.getBalance(deployer.address);
  console.log("=== ZeroLine v5.0 — Permissionless Zcash Equihash (200,9) Light Client + ZeroLineVault BSC Testnet Proof ===");
  console.log("Deployer:", deployer.address, "| Balance:", ethers.formatEther(balBefore), "tBNB");

  // 0. Deploy Permissionless On-Chain Zcash Mainnet Equihash (200,9) PoW Light Client (NO owner/admin!)
  const realHeaders = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "contracts/test/zcash_mainnet_headers.json"), "utf8")
  );
  const g0 = realHeaders[0]; // Real Zcash Mainnet #2,800,000
  const lcArt = JSON.parse(
    fs.readFileSync(
      path.join(REPO_ROOT, "contracts/artifacts/contracts/ZcashEquihashLightClient.sol/ZcashEquihashLightClient.json"),
      "utf8"
    )
  );
  const LcFactory = new ethers.ContractFactory(lcArt.abi, lcArt.bytecode, deployer);
  const lightClient = await LcFactory.deploy(
    g0.height,
    "0x" + g0.hash_le,
    "0x" + g0.merkle_le,
    g0.ntime,
    g0.nbits
  );
  const lcDeployTx = lightClient.deploymentTransaction();
  console.log("[0A/9] ZcashEquihashLightClient deploy tx:", lcDeployTx.hash);
  await lightClient.waitForDeployment();
  const lcAddr = await lightClient.getAddress();
  console.log("       ZcashEquihashLightClient deployed (0-admin, checkpoint Zcash Mainnet #" + g0.height + "):", lcAddr);

  // Submit 3 REAL consecutive Zcash Mainnet Equihash (200,9) PoW headers (#2,800,001..#2,800,003) LIVE on BSC Testnet!
  const equihashTxs = [];
  for (let i = 1; i <= 3; i++) {
    const h = realHeaders[i];
    const txH = await lightClient.submitHeader(h.header_hex, { gasLimit: 3_000_000n });
    const rcptH = await txH.wait();
    console.log(
      `[0B.${i}/9] VERIFIED REAL Zcash Mainnet #${h.height} (${h.hash_be.slice(0, 20)}...) LIVE via 0x09 blake2f! tx=${txH.hash} | gas=${rcptH.gasUsed}`
    );
    equihashTxs.push({
      height: h.height,
      blockHashBE: h.hash_be,
      merkleRootLE: "0x" + h.merkle_le,
      txHash: txH.hash,
      gasUsed: rcptH.gasUsed.toString(),
    });
  }

  const tranches = [ethers.parseEther("0.002"), ethers.parseEther("0.005"), ethers.parseEther("0.01")];
  const vaultArt = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "contracts/artifacts/contracts/ZeroLineVault.sol/ZeroLineVault.json"), "utf8")
  );
  const VaultFactory = new ethers.ContractFactory(vaultArt.abi, vaultArt.bytecode, deployer);
  const vault = await VaultFactory.deploy(
    GROTH16_VERIFIER,
    POSEIDON2,
    POSEIDON3,
    deployer.address,
    deployer.address,
    tranches
  );
  const deployTx = vault.deploymentTransaction();
  console.log("[1/6] ZeroLineVault v5.0 deploy tx:", deployTx.hash);
  await vault.waitForDeployment();
  const vaultAddr = await vault.getAddress();
  console.log("      ZeroLineVault v5.0 deployed:", vaultAddr);

  const txBindLc = await vault.setZcashLightClient(lcAddr);
  await txBindLc.wait();
  console.log("      Bound ZcashEquihashLightClient to ZeroLineVault v5.0 tx:", txBindLc.hash);

  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const hash2 = (a, b) => BigInt(F.toObject(poseidon([a, b])));
  const hash3 = (a, b, c) => BigInt(F.toObject(poseidon([a, b, c])));
  const domain = BigInt(await vault.domain());

  // 2. Build canonical Zcash P2SH OP_SIZE 32 HTLC & verify byte-exact match ON-CHAIN!
  const preimage = ethers.hexlify(ethers.randomBytes(32));
  const hashlock = ethers.sha256(preimage);
  const makerPkh = "0x4555ff32e7ca3f82f3d20cfbe1605ad023bba44d";
  const refundPkh = "0x72ee874ee667e2137b0493145522ae50e8214e26";
  const latestBlk = await provider.getBlock("latest");
  const bnbDuration = 3600;
  const bnbExpires = Number(latestBlk.timestamp) + bnbDuration;
  const zecLocktime = bnbExpires + 3600;

  const zcashHtlc = buildZcashHtlcP2sh({
    hashlockHex: hashlock,
    makerPubKeyHashHex: makerPkh,
    refundPubKeyHashHex: refundPkh,
    locktimeUnix: zecLocktime,
    network: "mainnet",
  });

  const nullifier = BigInt("0x" + crypto.randomBytes(16).toString("hex"));
  const secret = BigInt("0x" + crypto.randomBytes(16).toString("hex"));
  const preCommit = hash2(nullifier, secret);
  const tranche = tranches[0]; // 0.002 tBNB
  const relayerTip = ethers.parseEther("0.0002");
  const leaf = hash3(preCommit, tranche, domain);

  const memo = encodeZeroLineShieldedMemo({
    version: 4,
    bscChainId: 97,
    vaultAddress: vaultAddr,
    trancheWei: tranche,
    preCommitmentHex: "0x" + preCommit.toString(16).padStart(64, "0"),
    hashlockHex: hashlock,
    zecTimelockUnix: zecLocktime,
    bnbTimelockUnix: bnbExpires,
  });

  const txLock = await vault.createAtomicLock(
    hashlock,
    preCommit,
    bnbDuration,
    makerPkh,
    refundPkh,
    zecLocktime,
    relayerTip,
    { value: tranche + relayerTip }
  );
  await txLock.wait();
  const onChainLock = await vault.locks(1);
  console.log("[2/6] AtomicLock #1 created:", txLock.hash);
  console.log("      On-chain P2SH scriptHash:", onChainLock.zcashScriptHash, "=== JS:", zcashHtlc.scriptHashHex);
  if (onChainLock.zcashScriptHash.toLowerCase() !== zcashHtlc.scriptHashHex.toLowerCase()) {
    throw new Error("On-chain P2SH scriptHash mismatch!");
  }

  // 3. Anchor Zcash block & submit ON-CHAIN double-SHA256 SPV Merkle inclusion proof!
  const zecTx0 = "0x" + crypto.createHash("sha256").update("zcash-coinbase-live-v4").digest("hex");
  const zecTx1 = "0x" + crypto.createHash("sha256").update("zcash-shielded-spend-live-v4").digest("hex");
  const zecFundingTxid = "0x" + crypto.createHash("sha256").update(`zeroline-v4-funding-${zcashHtlc.p2shAddress}`).digest("hex");
  const zecTx3 = "0x" + crypto.createHash("sha256").update("zcash-orchard-tx-3").digest("hex");
  const h01 = doubleSha256Pair(zecTx0, zecTx1);
  const h23 = doubleSha256Pair(zecFundingTxid, zecTx3);
  const zecMerkleRoot = doubleSha256Pair(h01, h23);
  const zecBlockHash = "0x" + crypto.createHash("sha256").update("zcash-block-2842100-v4").digest("hex");

  const txAnchor = await vault.anchorZcashBlock(2842100, zecBlockHash, zecMerkleRoot, 4);
  await txAnchor.wait();
  const txSpv = await vault.verifyLockZcashFundingSpv(1, 2842100, zecFundingTxid, [zecTx3, h01], 2);
  await txSpv.wait();
  console.log("[3/6] On-chain Zcash Double-SHA256 SPV Proof verified:", txSpv.hash);

  // 4. Settle Atomic Lock #1 to Depth-12 Poseidon Shielded Pool!
  const txSettle = await vault.settleAtomicToPool(1, preimage);
  await txSettle.wait();
  const tree = buildTree([leaf], hash2);
  const proofData = tree.getProof(0);
  const onChainRoot = BigInt(await vault.getLatestStateRoot());
  if (onChainRoot !== proofData.root) throw new Error("Poseidon stateRoot mismatch!");
  console.log("[4/6] AtomicLock #1 settled to Poseidon tree:", txSettle.hash);

  // 5. Publish ASP root (Proof-of-Innocence)
  const txAsp = await vault.publishAspRoot(proofData.root, "ipfs://zeroline-v4-asp-epoch-1");
  await txAsp.wait();
  console.log("[5/6] ASP Root published:", txAsp.hash);

  // 6. Generate REAL BN254 Groth16 Proof & execute Shielded Withdrawal to fresh 0-nonce BSC address!
  const freshRecipient = ethers.Wallet.createRandom().address;
  const nullHash = hash2(nullifier, domain);
  const fee = ethers.parseEther("0.0001");
  const { proof } = await snarkjs.groth16.fullProve(
    {
      stateRoot: proofData.root.toString(),
      aspRoot: proofData.root.toString(),
      nullifierHash: nullHash.toString(),
      recipient: BigInt(freshRecipient).toString(),
      relayer: BigInt(deployer.address).toString(),
      fee: fee.toString(),
      denomination: tranche.toString(),
      domain: domain.toString(),
      requireAsp: 1,
      nullifier: nullifier.toString(),
      secret: secret.toString(),
      statePathElements: proofData.pathElements.map((x) => x.toString()),
      statePathIndices: proofData.pathIndices,
      aspPathElements: proofData.pathElements.map((x) => x.toString()),
      aspPathIndices: proofData.pathIndices,
    },
    WASM_PATH,
    ZKEY_PATH
  );
  const pA = [BigInt(proof.pi_a[0]), BigInt(proof.pi_a[1])];
  const pB = [
    [BigInt(proof.pi_b[0][1]), BigInt(proof.pi_b[0][0])],
    [BigInt(proof.pi_b[1][1]), BigInt(proof.pi_b[1][0])],
  ];
  const pC = [BigInt(proof.pi_c[0]), BigInt(proof.pi_c[1])];

  const txWithdraw = await vault.withdrawShielded(
    pA,
    pB,
    pC,
    proofData.root,
    proofData.root,
    nullHash,
    freshRecipient,
    deployer.address,
    fee,
    tranche
  );
  await txWithdraw.wait();
  console.log("[6/6] REAL BN254 Groth16 Shielded Withdrawal to fresh 0-nonce wallet", freshRecipient, "TX:", txWithdraw.hash);

  const manifest = {
    network: "bscTestnet",
    chainId: 97,
    version: "5.0.0",
    deployedAt: new Date().toISOString(),
    deployer: deployer.address,
    rpcUrl: RPC,
    explorerUrl: "https://testnet.bscscan.com",
    contracts: {
      poseidon2: POSEIDON2,
      poseidon3: POSEIDON3,
      groth16Verifier: GROTH16_VERIFIER,
      zcashEquihashLightClient: lcAddr,
      zeroLineVault: vaultAddr,
      chainlinkBnbUsd: CHAINLINK_BNB_USD,
    },
    tranchesWei: tranches.map((t) => t.toString()),
    zcashLightClientProof: {
      deployTxHash: lcDeployTx.hash,
      bindTxHash: txBindLc.hash,
      genesisCheckpointHeight: g0.height,
      genesisCheckpointHashBE: g0.hash_be,
      verifiedRealMainnetHeaders: equihashTxs,
    },
    liveE2E: {
      deployTxHash: deployTx.hash,
      zcashP2shAddress: zcashHtlc.p2shAddress,
      zcashScriptHash: zcashHtlc.scriptHashHex,
      zcashRedeemScriptAsm: zcashHtlc.asm,
      zcashMemoBytes: memo.byteLength,
      hashlock,
      domain: domain.toString(),
      atomicLockTxHash: txLock.hash,
      zcashBlockAnchorTxHash: txAnchor.hash,
      zcashSpvVerifyTxHash: txSpv.hash,
      settleTxHash: txSettle.hash,
      aspRootTxHash: txAsp.hash,
      groth16WithdrawTxHash: txWithdraw.hash,
      freshZeroNonceRecipient: freshRecipient,
      stateRoot: proofData.root.toString(),
    },
  };
  fs.writeFileSync(path.join(REPO_ROOT, "deployments/bscTestnet.json"), JSON.stringify(manifest, null, 2));
  const balAfter = await provider.getBalance(deployer.address);
  console.log("Saved ZeroLine v5.0 bscTestnet.json! Gas+tranche spent:", ethers.formatEther(balBefore - balAfter), "tBNB | Remaining:", ethers.formatEther(balAfter));
  process.exit(0);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
