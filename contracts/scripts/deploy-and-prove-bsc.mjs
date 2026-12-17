import fs from "node:fs";
import path from "node:path";
import dotenv from "dotenv";
import { ethers } from "ethers";
import { buildPoseidon, poseidonContract } from "circomlibjs";
import * as snarkjs from "snarkjs";
import { buildZcashHtlcP2sh, encodeZeroLineShieldedMemo, sha256Bytes, toHex } from "../../packages/zcash-script/src/index.mjs";

// Reuse the funded BSC Testnet deployer key safely from .env (local gitignored)
dotenv.config({ path: path.resolve("d:/Hackathon-BNB-Zec/contracts/.env") });
if (!process.env.DEPLOYER_PRIVATE_KEY) {
  dotenv.config({ path: path.resolve("d:/Hackathon-BNB-Zama/contracts/.env") });
}

const RPC_URL = process.env.BSC_TESTNET_RPC || "https://data-seed-prebsc-1-s1.bnbchain.org:8545";
const TREE_LEVELS = 12;
const WASM_PATH = path.resolve("d:/Hackathon-BNB-Zec/circuits/build/ZeroLineWithdraw_js/ZeroLineWithdraw.wasm");
const ZKEY_PATH = path.resolve("d:/Hackathon-BNB-Zec/circuits/build/ZeroLineWithdraw_final.zkey");

const TRANCHES = [
  ethers.parseEther("0.002"), // Cold-Start Gas Tranche (0.1 ZEC equivalent)
  ethers.parseEther("0.005"), // Standard Shielded Tranche (0.5 ZEC equivalent)
  ethers.parseEther("0.01"),  // Pro Shielded Tranche (1.0 ZEC equivalent)
];

function loadArtifact(file, name) {
  return JSON.parse(
    fs.readFileSync(path.resolve(`d:/Hackathon-BNB-Zec/contracts/artifacts/contracts/${file}/${name}.json`), "utf8")
  );
}

class PoseidonMerkleTree {
  constructor(levels, hash2) {
    this.levels = levels;
    this.leaves = [];
    this.zeros = [];
    this.hash2 = hash2;
    let cur = 0n;
    for (let i = 0; i < levels; i++) {
      this.zeros.push(cur);
      cur = this.hash2(cur, cur);
    }
  }
  insert(leaf) {
    this.leaves.push(leaf);
  }
  getProof(index) {
    const pathElements = [];
    const pathIndices = [];
    let layer = [...this.leaves];
    let idx = index;
    for (let lvl = 0; lvl < this.levels; lvl++) {
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      pathElements.push(siblingIdx < layer.length ? layer[siblingIdx] : this.zeros[lvl]);
      pathIndices.push(isRight ? 1 : 0);
      const nextLayer = [];
      const count = Math.ceil(Math.max(layer.length, 1) / 2);
      for (let i = 0; i < count; i++) {
        const l = i * 2 < layer.length ? layer[i * 2] : this.zeros[lvl];
        const r = i * 2 + 1 < layer.length ? layer[i * 2 + 1] : this.zeros[lvl];
        nextLayer.push(this.hash2(l, r));
      }
      layer = nextLayer;
      idx = Math.floor(idx / 2);
    }
    return { root: layer[0] ?? this.zeros[this.levels - 1], pathElements, pathIndices };
  }
  getRoot() {
    return this.getProof(0).root;
  }
}

async function waitTx(txPromise, label) {
  const tx = await txPromise;
  console.log(`  [TX] ${label}: ${tx.hash}`);
  const rcpt = await tx.wait();
  if (!rcpt || rcpt.status !== 1) throw new Error(`${label} failed!`);
  return rcpt;
}

async function verifySourcify(address, contractIdentifier, contractName) {
  const dir = path.resolve("d:/Hackathon-BNB-Zec/contracts/artifacts/build-info");
  const files = fs.readdirSync(dir).filter((f) => f.endsWith(".json"));
  for (const f of files) {
    const bi = JSON.parse(fs.readFileSync(path.join(dir, f), "utf8"));
    const srcFile = contractIdentifier.split(":")[0];
    if (!bi.output?.contracts?.[srcFile]?.[contractName]) continue;
    const res = await fetch(`https://sourcify.dev/server/v2/verify/97/${address}`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        stdJsonInput: bi.input,
        compilerVersion: bi.solcLongVersion,
        contractIdentifier,
      }),
    });
    const d = await res.json();
    console.log(`  [Sourcify] ${contractName} submitted:`, res.status, d.verificationId || d);
    return d.verificationId || null;
  }
  return null;
}

async function main() {
  if (!process.env.DEPLOYER_PRIVATE_KEY) throw new Error("Missing DEPLOYER_PRIVATE_KEY");
  const provider = new ethers.JsonRpcProvider(RPC_URL);
  const deployer = new ethers.Wallet(process.env.DEPLOYER_PRIVATE_KEY, provider);
  const net = await provider.getNetwork();
  const bal = await provider.getBalance(deployer.address);

  console.log("=== ZeroLine v3.0 (Red-Team Hardened) — BSC Testnet Deploy + Live BN254 Groth16 E2E Proof ===");
  console.log("Chain ID:", net.chainId.toString());
  console.log("Deployer:", deployer.address);
  console.log("Balance: ", ethers.formatEther(bal), "tBNB");
  if (net.chainId !== 97n) throw new Error("Expected BSC Testnet (97)");

  const poseidon = await buildPoseidon();
  const F = poseidon.F;
  const hash2 = (a, b) => BigInt(F.toObject(poseidon([a, b])));
  const hash3 = (a, b, c) => BigInt(F.toObject(poseidon([a, b, c])));

  // 1. Deploy Poseidon2 & Poseidon3 (exact circomlibjs bytecode)
  console.log("\n[1/4] Deploying Poseidon2 & Poseidon3 EVM contracts...");
  const p2Rcpt = await waitTx(deployer.sendTransaction({ data: poseidonContract.createCode(2) }), "Deploy Poseidon2");
  const p2Addr = p2Rcpt.contractAddress;
  const p3Rcpt = await waitTx(deployer.sendTransaction({ data: poseidonContract.createCode(3) }), "Deploy Poseidon3");
  const p3Addr = p3Rcpt.contractAddress;
  console.log("  Poseidon2:", p2Addr);
  console.log("  Poseidon3:", p3Addr);

  // 2. Deploy ZeroLineGroth16Verifier (BN254 ecPairing 0x08)
  console.log("\n[2/4] Deploying ZeroLineGroth16Verifier (BN254 ecPairing 0x08)...");
  const verArt = loadArtifact("ZeroLineGroth16Verifier.sol", "ZeroLineGroth16Verifier");
  const verFactory = new ethers.ContractFactory(verArt.abi, verArt.bytecode, deployer);
  const verifier = await verFactory.deploy();
  const verTx = verifier.deploymentTransaction();
  await verifier.waitForDeployment();
  const verAddr = await verifier.getAddress();
  console.log("  ZeroLineGroth16Verifier:", verAddr, "tx:", verTx.hash);

  // 3. Deploy ZeroLineVault v2.0 (Hardened with 6 Audit Fixes)
  console.log("\n[3/4] Deploying ZeroLineVault v2.0...");
  const vaultArt = loadArtifact("ZeroLineVault.sol", "ZeroLineVault");
  const vaultFactory = new ethers.ContractFactory(vaultArt.abi, vaultArt.bytecode, deployer);
  const vault = await vaultFactory.deploy(
    verAddr,
    p2Addr,
    p3Addr,
    deployer.address, // aspOperator
    deployer.address, // owner
    TRANCHES
  );
  const vaultTx = vault.deploymentTransaction();
  await vault.waitForDeployment();
  const vaultAddr = await vault.getAddress();
  const domain = BigInt(await vault.domain());
  console.log("  ZeroLineVault v3.0:", vaultAddr, "tx:", vaultTx.hash, "domain:", domain.toString());

  // 4. Execute Live Maker-Blind Compliant ZK-HTLC E2E Proof on BSC Testnet!
  console.log("\n[4/4] Running LIVE Maker-Blind Compliant ZK-HTLC + BN254 Groth16 Withdrawal on BSC Testnet...");
  const txs = {
    deployPoseidon2: p2Rcpt.hash,
    deployPoseidon3: p3Rcpt.hash,
    deployVerifier: verTx.hash,
    deployVault: vaultTx.hash,
  };

  const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
  const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
  const tranche = TRANCHES[0]; // 0.002 tBNB

  // Pre-seed 2 clean decoy preCommitments — ZeroLineVault v3.0 binds msg.value + domain ON-CHAIN!
  const decoyPre1 = hash2(1010101n, 2020202n);
  const decoyPre2 = hash2(3030303n, 4040404n);
  const decoyLeaf1 = hash3(decoyPre1, tranche, domain);
  const decoyLeaf2 = hash3(decoyPre2, tranche, domain);
  txs.seedDecoy1 = (await waitTx(vault.depositShieldedDirect(decoyPre1, { value: tranche }), "Seed Anonymity Decoy #1")).hash;
  txs.seedDecoy2 = (await waitTx(vault.depositShieldedDirect(decoyPre2, { value: tranche }), "Seed Anonymity Decoy #2")).hash;
  stateTree.insert(decoyLeaf1);
  stateTree.insert(decoyLeaf2);
  aspTree.insert(decoyLeaf1);
  aspTree.insert(decoyLeaf2);

  // Compile REAL Zcash P2SH OP_SHA256 + CLTV HTLC Script & 512B Shielded Memo
  const preimage = ethers.hexlify(ethers.randomBytes(32));
  const hashlock = ethers.sha256(preimage);
  const nowSec = Math.floor(Date.now() / 1000);
  const bnbTimelock = nowSec + 3600;
  const zecTimelock = nowSec + 7200; // T_ZEC = 2 * T_BNB asymmetric safety!

  const zcashHtlc = buildZcashHtlcP2sh({
    hashlockHex: hashlock,
    makerPubKeyHashHex: "0x" + toHex(sha256Bytes(Buffer.from("zeroline-maker-zec-key"))).slice(0, 40),
    refundPubKeyHashHex: "0x" + toHex(sha256Bytes(Buffer.from("zeroline-user-refund-key"))).slice(0, 40),
    locktimeUnix: zecTimelock,
    network: "mainnet",
  });

  // Full 248-bit (31-byte) BN254 scalar field entropy
  const nullifier = BigInt("0x" + toHex(ethers.randomBytes(31)));
  const secret = BigInt("0x" + toHex(ethers.randomBytes(31)));
  const preCommitment = hash2(nullifier, secret);
  const leaf = hash3(preCommitment, tranche, domain);
  const zcashMemo = encodeZeroLineShieldedMemo({
    bscChainId: 97,
    vaultAddress: vaultAddr,
    trancheWei: tranche.toString(),
    preCommitmentHex: "0x" + preCommitment.toString(16).padStart(64, "0"),
    hashlockHex: hashlock,
    zecTimelockUnix: zecTimelock,
    bnbTimelockUnix: bnbTimelock,
  });

  // Step A: Maker creates atomic HTLC lock against Zcash OP_SHA256 hashlock & preCommitment (ZERO Maker ragequitTo!)
  const zcashScriptHashBytes32 = ethers.zeroPadValue(zcashHtlc.scriptHashHex, 32);
  txs.createAtomicLock = (
    await waitTx(
      vault.createAtomicLock(hashlock, preCommitment, 3600, zcashScriptHashBytes32, { value: tranche }),
      "Maker createAtomicLock v3.0 (0.002 tBNB, On-Chain Leaf Binding)"
    )
  ).hash;

  // Step B: Settle atomic preimage -> EVM sha256(0x02) verifies & inserts on-chain-bound leaf into Depth-12 tree!
  txs.settleAtomicToPool = (
    await waitTx(vault.settleAtomicToPool(1, preimage), "settleAtomicToPool (EVM sha256 0x02 -> Depth-12 Merkle Tree)")
  ).hash;
  stateTree.insert(leaf);
  aspTree.insert(leaf);

  const onChainRoot = await vault.getLatestStateRoot();
  if (onChainRoot !== stateTree.getRoot()) {
    throw new Error(`Merkle root mismatch! chain=${onChainRoot} local=${stateTree.getRoot()}`);
  }
  console.log("  On-chain Poseidon stateRoot verified bit-for-bit:", onChainRoot.toString());

  // Step C: Publish Clean Association Set Root (`aspRoot` — Vitalik Privacy Pools Proof-of-Innocence)
  txs.publishAspRoot = (
    await waitTx(vault.publishAspRoot(aspTree.getRoot(), "ipfs://zeroline-asp-bsc-testnet-epoch-1"), "ASP publishAspRoot")
  ).hash;

  // Step D: Generate REAL Dual-Root Groth16 ZK-SNARK Proof & deliver Zero-KYC Cold-Start Gas to brand-new 0-history BSC address!
  const freshWallet = ethers.Wallet.createRandom();
  const relayerFee = ethers.parseEther("0.0001");
  const stateProof = stateTree.getProof(2);
  const aspProof = aspTree.getProof(2);
  const nullifierHash = hash2(nullifier, domain);

  const tProve0 = Date.now();
  const { proof } = await snarkjs.groth16.fullProve(
    {
      stateRoot: stateProof.root.toString(),
      aspRoot: aspProof.root.toString(),
      nullifierHash: nullifierHash.toString(),
      recipient: BigInt(freshWallet.address).toString(),
      relayer: BigInt(deployer.address).toString(),
      fee: relayerFee.toString(),
      denomination: tranche.toString(),
      domain: domain.toString(),
      requireAsp: 1,
      nullifier: nullifier.toString(),
      secret: secret.toString(),
      statePathElements: stateProof.pathElements.map((x) => x.toString()),
      statePathIndices: stateProof.pathIndices,
      aspPathElements: aspProof.pathElements.map((x) => x.toString()),
      aspPathIndices: aspProof.pathIndices,
    },
    WASM_PATH,
    ZKEY_PATH
  );
  const proveMs = Date.now() - tProve0;
  console.log(`  Generated REAL BN254 Groth16 ZK-SNARK proof in ${proveMs}ms!`);

  const pA = [BigInt(proof.pi_a[0]), BigInt(proof.pi_a[1])];
  const pB = [
    [BigInt(proof.pi_b[0][1]), BigInt(proof.pi_b[0][0])],
    [BigInt(proof.pi_b[1][1]), BigInt(proof.pi_b[1][0])],
  ];
  const pC = [BigInt(proof.pi_c[0]), BigInt(proof.pi_c[1])];

  const withdrawRcpt = await waitTx(
    vault.withdrawShielded(
      pA,
      pB,
      pC,
      stateProof.root,
      aspProof.root,
      nullifierHash,
      freshWallet.address,
      deployer.address,
      relayerFee,
      tranche
    ),
    `withdrawShielded (BN254 ecPairing 0x08 -> Fresh 0-History Wallet ${freshWallet.address})`
  );
  txs.withdrawShielded = withdrawRcpt.hash;

  const freshBal = await provider.getBalance(freshWallet.address);
  console.log("  Fresh 0-history BSC wallet received:", ethers.formatEther(freshBal), "tBNB (Cold-Start Gas!)");

  // Submit Sourcify Exact-Match Verification for BOTH contracts
  console.log("\nSubmitting Exact-Match Source Verification to Sourcify (Chain ID 97)...");
  const verSourcifyId = await verifySourcify(
    verAddr,
    "contracts/ZeroLineGroth16Verifier.sol:ZeroLineGroth16Verifier",
    "ZeroLineGroth16Verifier"
  );
  const vaultSourcifyId = await verifySourcify(
    vaultAddr,
    "contracts/ZeroLineVault.sol:ZeroLineVault",
    "ZeroLineVault"
  );

  const outDir = path.resolve("d:/Hackathon-BNB-Zec/deployments");
  fs.mkdirSync(outDir, { recursive: true });
  const manifest = {
    network: "bscTestnet",
    chainId: 97,
    deployedAt: new Date().toISOString(),
    deployer: deployer.address,
    rpcUrl: RPC_URL,
    explorerUrl: "https://testnet.bscscan.com",
    contracts: {
      poseidon2: p2Addr,
      poseidon3: p3Addr,
      groth16Verifier: verAddr,
      zeroLineVault: vaultAddr,
      chainlinkBnbUsd: "0x2514895c72f50D8bd4B4F9b1110F0D6bD2c97526",
    },
    sourcifyVerificationIds: {
      groth16Verifier: verSourcifyId,
      zeroLineVault: vaultSourcifyId,
    },
    tranchesWei: TRANCHES.map((t) => t.toString()),
    liveE2E: {
      zcashP2shAddress: zcashHtlc.p2shAddress,
      zcashScriptHash: zcashHtlc.scriptHashHex,
      zcashRedeemScriptAsm: zcashHtlc.asm,
      zcashMemoBytes: zcashMemo.usedBytes,
      hashlock,
      domain: domain.toString(),
      preCommitment: preCommitment.toString(),
      commitment: leaf.toString(),
      nullifierHash: nullifierHash.toString(),
      stateRoot: stateProof.root.toString(),
      aspRoot: aspProof.root.toString(),
      freshZeroHistoryRecipient: freshWallet.address,
      coldStartGasReceivedWei: freshBal.toString(),
      groth16ProveMs: proveMs,
      withdrawGasUsed: withdrawRcpt.gasUsed.toString(),
      leavesInTree: stateTree.leaves.map((l) => l.toString()),
      txs,
    },
  };

  const outPath = path.join(outDir, "bscTestnet.json");
  fs.writeFileSync(outPath, JSON.stringify(manifest, null, 2));
  console.log("\n=== ZEROLINE v3.1 LIVE BSC TESTNET + BN254 GROTH16 E2E COMPLETE! ===");
  console.log("Manifest saved:", outPath);
  process.exit(0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
