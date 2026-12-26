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
    fs.readFileSync(path.join(REPO_ROOT, "contracts/test/zcash_nu5_real_proof.json"), "utf8")
  );
  const g = fixture.genesis3717121;
  const b = fixture.block3717122;
  const tx = fixture.nu5Tx;

  console.log("=== ZeroLine v6.0 — LIVE BSC Testnet Zcash NU5 (ZIP-244) + Equihash (200,9) PoW Deployment ===");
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

  // 1. Deploy 0-admin ZcashEquihashLightClient checkpointed at real Zcash Mainnet #3,717,121 (live Dec 2026!)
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
  console.log("[1/4] ZcashEquihashLightClient (#3,717,121 checkpoint) deployed:", lcAddr, "tx:", lcDeployTx.hash);

  // 2. Submit REAL Zcash Mainnet Block #3,717,122 Equihash (200,9) PoW header LIVE on BSC Testnet!
  const txHdr = await lc.submitHeader(b.header_hex, { gasLimit: 3_000_000n });
  const rcptHdr = await txHdr.wait();
  console.log("[2/4] VERIFIED REAL Zcash Mainnet #3,717,122 Equihash PoW LIVE! tx:", txHdr.hash, "| gas:", rcptHdr.gasUsed.toString());

  // 3. Deploy ZcashZip244Verifier (0x09 blake2f NU5 v5 structured TXID verifier!)
  const z244 = await new ethers.ContractFactory(z244Art.abi, z244Art.bytecode, deployer).deploy();
  const z244DeployTx = z244.deploymentTransaction();
  await z244.waitForDeployment();
  const z244Addr = await z244.getAddress();
  console.log("[3/4] ZcashZip244Verifier deployed:", z244Addr, "tx:", z244DeployTx.hash);

  // 4. Verify REAL Zcash Mainnet NU5 v5 TX c869d923...3ac5 ON-CHAIN via 0x09 blake2f against PoW #3,717,122!
  const txNu5 = await z244.verifyNu5TxInclusionInLightClient(
    lcAddr,
    3717122,
    tx.rawHex,
    ethers.ZeroHash,
    ethers.ZeroHash,
    tx.merkleBranch,
    tx.txIndex,
    { gasLimit: 500_000n }
  );
  const rcptNu5 = await txNu5.wait();
  console.log("[4/4] VERIFIED REAL Zcash Mainnet NU5 v5 (ZIP-244) TX c869d923...3ac5 LIVE ON BSC TESTNET! tx:", txNu5.hash, "| gas:", rcptNu5.gasUsed.toString());

  // Update ZeroLineVault v5.0 to point to live NU5 light client too
  const manifestPath = path.join(REPO_ROOT, "deployments/bscTestnet.json");
  const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  manifest.version = "6.0.0";
  manifest.contracts.zcashNu5LightClient = lcAddr;
  manifest.contracts.zcashZip244Verifier = z244Addr;
  manifest.zcashNu5Zip244Proof = {
    lightClientAddress: lcAddr,
    lightClientDeployTxHash: lcDeployTx.hash,
    zip244VerifierAddress: z244Addr,
    zip244DeployTxHash: z244DeployTx.hash,
    genesisHeight: g.height,
    verifiedHeight: b.height,
    verifiedBlockHashBE: b.hash_be,
    equihashVerifyTxHash: txHdr.hash,
    equihashGasUsed: rcptHdr.gasUsed.toString(),
    realNu5TxidBE: tx.txidBE,
    realNu5TxidLE: tx.txidLE,
    realNu5TxIndex: tx.txIndex,
    realNu5TxCount: tx.txCount,
    zip244VerifyTxHash: txNu5.hash,
    zip244GasUsed: rcptNu5.gasUsed.toString(),
  };
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
  console.log("Updated ZeroLine v6.0 manifest cleanly!");
  process.exit(0);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
