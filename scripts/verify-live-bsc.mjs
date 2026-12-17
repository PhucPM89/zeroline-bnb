import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const require = createRequire(new URL("../contracts/package.json", import.meta.url));
const { ethers } = require("ethers");

const manifest = JSON.parse(fs.readFileSync(path.resolve("deployments/bscTestnet.json"), "utf8"));
const provider = new ethers.JsonRpcProvider(manifest.rpcUrl);

const VAULT_ABI = [
  "function nextLeafIndex() view returns (uint32)",
  "function activeLockCount() view returns (uint32)",
  "function getAvailableTreeSlots() view returns (uint32)",
  "function getLatestStateRoot() view returns (uint256)",
  "function latestAspRoot() view returns (uint256)",
  "function nullifierUsed(uint256) view returns (bool)",
  "function verifier() view returns (address)",
];

async function main() {
  console.log("=== ZeroLine v3.3 — Independent Zero-Key BSC Testnet Auditor ===");
  const net = await provider.getNetwork();
  console.log("Chain ID:", net.chainId.toString());

  const vaultAddr = manifest.contracts.zeroLineVault;
  const code = await provider.getCode(vaultAddr);
  if (code === "0x") throw new Error("ZeroLineVault bytecode missing!");
  console.log("ZeroLineVault Bytecode:", (code.length - 2) / 2, "bytes at", vaultAddr);

  const vault = new ethers.Contract(vaultAddr, VAULT_ABI, provider);
  const [leaves, activeLocks, availSlots, stateRoot, aspRoot, verifierAddr, spent] = await Promise.all([
    vault.nextLeafIndex(),
    vault.activeLockCount(),
    vault.getAvailableTreeSlots(),
    vault.getLatestStateRoot(),
    vault.latestAspRoot(),
    vault.verifier(),
    vault.nullifierUsed(BigInt(manifest.liveE2E.nullifierHash)),
  ]);

  console.log("Groth16Verifier:", verifierAddr);
  console.log("nextLeafIndex:  ", leaves.toString(), "(anonymity set size)");
  console.log("activeLockCount:", activeLocks.toString(), "| availableSlots:", availSlots.toString());
  console.log("stateRoot:      ", stateRoot.toString().slice(0, 24) + "...");
  console.log("aspRoot:        ", aspRoot.toString().slice(0, 24) + "...");
  console.log("Live E2E Nullifier Spent:", spent);

  if (!spent) throw new Error("Expected live E2E nullifier to be marked spent!");

  const freshBal = await provider.getBalance(manifest.liveE2E.freshZeroHistoryRecipient);
  console.log(
    "Fresh 0-History Recipient Balance:",
    ethers.formatEther(freshBal),
    "tBNB at",
    manifest.liveE2E.freshZeroHistoryRecipient
  );
  if (freshBal < BigInt(manifest.liveE2E.coldStartGasReceivedWei)) {
    throw new Error("Fresh recipient did not receive Cold-Start Gas!");
  }

  console.log("\nVerifying All Live BSC Testnet E2E Transaction Receipts:");
  for (const [k, hash] of Object.entries(manifest.liveE2E.txs)) {
    const rcpt = await provider.getTransactionReceipt(String(hash));
    if (!rcpt || rcpt.status !== 1) throw new Error(`TX ${k} (${hash}) failed!`);
    console.log(`  [PASS] ${k}: block=${rcpt.blockNumber} gasUsed=${rcpt.gasUsed} tx=${hash}`);
  }

  console.log("\nALL ZERO-KEY BSC TESTNET + GROTH16 AUDIT CHECKS PASSED!");
}

main().catch((e) => {
  console.error("AUDIT FAILED:", e);
  process.exit(1);
});
