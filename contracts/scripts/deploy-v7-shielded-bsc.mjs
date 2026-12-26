import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import dotenv from "dotenv";
import { ethers } from "ethers";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../..");
dotenv.config({ path: "D:/Hackathon-BNB-Zama/contracts/.env" });

const RPC = "https://bsc-testnet-rpc.publicnode.com";

async function main() {
  const provider = new ethers.JsonRpcProvider(RPC);
  const deployer = new ethers.Wallet(process.env.DEPLOYER_PRIVATE_KEY, provider);
  const fixture = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, "contracts/test/zcash_shielded_3678252_proof.json"), "utf8")
  );
  const g = fixture.genesis3678251;
  const b = fixture.block3678252;
  const tx = fixture.shieldedTx;

  console.log("=== ZeroLine v7.0 — LIVE BSC Testnet 100%-SHIELDED Zcash Mainnet NU5 (ZIP-244) + Equihash PoW Proof ===");
  const lcArt = JSON.parse(
    fs.readFileSync(
      path.join(REPO_ROOT, "contracts/artifacts/contracts/ZcashEquihashLightClient.sol/ZcashEquihashLightClient.json"),
      "utf8"
    )
  );
  const z244Art = JSON.parse(
    fs.readFileSync(
      path.join(REPO_ROOT, "contracts/artifacts/contracts/ZcashZip244Verifier.sol/ZcashZip244Verifier.json"),
      "utf8"
    )
  );

  // 1. Deploy 0-admin ZcashEquihashLightClient checkpointed at real Zcash Mainnet #3,678,251
  const lc = await new ethers.ContractFactory(lcArt.abi, lcArt.bytecode, deployer).deploy(
    g.height,
    "0x" + g.hash_le,
    "0x" + g.merkle_le,
    g.ntime,
    g.nbits
  );
  const lcDeployTx = lc.deploymentTransaction();
  await lc.waitForDeployment();
  const lcAddr = await lc.getAddress();
  console.log("[1/4] ZcashEquihashLightClient (#3,678,251) deployed:", lcAddr, "tx:", lcDeployTx.hash);

  // 2. Verify REAL Zcash Mainnet Block #3,678,252 Equihash (200,9) PoW LIVE on BSC Testnet!
  const txHdr = await lc.submitHeader(b.header_hex, { gasLimit: 3_000_000n });
  const rcptHdr = await txHdr.wait();
  console.log("[2/4] VERIFIED REAL Zcash Mainnet #3,678,252 Equihash PoW LIVE! tx:", txHdr.hash, "| gas:", rcptHdr.gasUsed.toString());

  // 3. Deploy Full 3-Pool ZcashZip244Verifier v7.0
  const z244 = await new ethers.ContractFactory(z244Art.abi, z244Art.bytecode, deployer).deploy();
  const z244DeployTx = z244.deploymentTransaction();
  await z244.waitForDeployment();
  const z244Addr = await z244.getAddress();
  console.log("[3/4] ZcashZip244Verifier v7.0 (Full 3-Pool Transparent+Sapling+Orchard) deployed:", z244Addr, "tx:", z244DeployTx.hash);

  // 4. Verify REAL 100%-SHIELDED Zcash Mainnet TX f5063276...319f (nIn=0, nOut=0, 1 Sapling Spend + 2 Outputs) LIVE ON BSC TESTNET!
  const txShielded = await z244.verifyFullNu5TxInLightClient(
    lcAddr,
    3678252,
    tx.rawHex,
    tx.merkleBranch,
    tx.txIndex,
    { gasLimit: 900_000n }
  );
  const rcptS = await txShielded.wait();
  const nf = await z244.verifiedShieldedNullifier(tx.txidLE);
  console.log("[4/4] VERIFIED REAL 100%-SHIELDED ZCASH MAINNET TX f5063276...319f LIVE ON BSC TESTNET! tx:", txShielded.hash, "| nf:", nf, "| gas:", rcptS.gasUsed.toString());

  const manifestPath = path.join(REPO_ROOT, "deployments/bscTestnet.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  manifest.version = "7.0.0";
  manifest.contracts.zcashShieldedLightClient = lcAddr;
  manifest.contracts.zcashZip244VerifierV7 = z244Addr;
  manifest.zcashShieldedNu5Proof = {
    lightClientAddress: lcAddr,
    lightClientDeployTxHash: lcDeployTx.hash,
    zip244VerifierV7Address: z244Addr,
    zip244V7DeployTxHash: z244DeployTx.hash,
    genesisHeight: g.height,
    verifiedHeight: b.height,
    verifiedBlockHashBE: b.hash_be,
    equihashVerifyTxHash: txHdr.hash,
    equihashGasUsed: rcptHdr.gasUsed.toString(),
    realShieldedTxidBE: tx.txidBE,
    realShieldedTxidLE: tx.txidLE,
    transparentInputs: 0,
    transparentOutputs: 0,
    saplingSpends: 1,
    saplingOutputs: 2,
    extractedSaplingNullifier: nf,
    zip244ShieldedVerifyTxHash: txShielded.hash,
    zip244ShieldedGasUsed: rcptS.gasUsed.toString(),
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  console.log("Updated ZeroLine v7.0 manifest cleanly!");
  process.exit(0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
