import { execSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const ROOT = path.resolve(".");
const BUILD_DIR = path.join(ROOT, "build");
const CONTRACTS_DIR = path.resolve(ROOT, "../contracts/contracts");
const CIRCOM_BIN = path.join(ROOT, "node_modules", ".bin", process.platform === "win32" ? "circom2.cmd" : "circom2");
const SNARKJS_BIN = path.join(ROOT, "node_modules", ".bin", process.platform === "win32" ? "snarkjs.cmd" : "snarkjs");
const PSE_PTAU_URL = "https://pse-trusted-setup-ppot.s3.eu-central-1.amazonaws.com/pot28_0080/ppot_0080_14.ptau";

fs.mkdirSync(BUILD_DIR, { recursive: true });
fs.mkdirSync(CONTRACTS_DIR, { recursive: true });

function run(cmd) {
  execSync(cmd, { cwd: ROOT, stdio: "inherit" });
}

async function ensurePtau(dest) {
  if (fs.existsSync(dest) && fs.statSync(dest).size > 10_000_000) {
    console.log("  Using cached Hermez Perpetual Powers of Tau (power=14):", dest);
    return;
  }
  console.log("  Downloading PSE Perpetual Powers of Tau (power=14, ~18MB)...");
  const res = await fetch(PSE_PTAU_URL);
  if (!res.ok) throw new Error(`Failed to download PSE ptau: HTTP ${res.status}`);
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(dest, buf);
  console.log(`  Downloaded ${(buf.length / (1024 * 1024)).toFixed(2)} MB.`);
}

async function main() {
  console.log("=== [1/4] Compiling ZeroLineWithdraw.circom v3.0 (Depth 12 Dual-Root + ZK Ragequit Groth16) ===");
  fs.rmSync(path.join(BUILD_DIR, "ZeroLineWithdraw_js"), { recursive: true, force: true });
  run(`"${CIRCOM_BIN}" ZeroLineWithdraw.circom --r1cs --wasm --sym -o build`);

  const r1csPath = path.join(BUILD_DIR, "ZeroLineWithdraw.r1cs");
  const ptauFinal = path.join(BUILD_DIR, "powersOfTau28_hez_final_14.ptau");

  console.log("\n=== [2/4] Fetching Canonical BN254 Powers of Tau (Hermez Ceremony) ===");
  await ensurePtau(ptauFinal);

  console.log("\n=== [3/4] Running Groth16 Phase 2 Setup & Contribution ===");
  const zkey0 = path.join(BUILD_DIR, "ZeroLineWithdraw_0000.zkey");
  const zkeyFinal = path.join(BUILD_DIR, "ZeroLineWithdraw_final.zkey");
  const vkeyPath = path.join(BUILD_DIR, "verification_key.json");

  run(`"${SNARKJS_BIN}" groth16 setup "${r1csPath}" "${ptauFinal}" "${zkey0}"`);
  run(`"${SNARKJS_BIN}" zkey contribute "${zkey0}" "${zkeyFinal}" --name="ZeroLine Phase2" -e="zeroline-groth16-maker-blind-2026"`);
  run(`"${SNARKJS_BIN}" zkey export verificationkey "${zkeyFinal}" "${vkeyPath}"`);

  console.log("\n=== [4/4] Exporting Solidity ZeroLineGroth16Verifier.sol (BN254 ecPairing 0x08) ===");
  const verifierOut = path.join(CONTRACTS_DIR, "ZeroLineGroth16Verifier.sol");
  run(`"${SNARKJS_BIN}" zkey export solidityverifier "${zkeyFinal}" "${verifierOut}"`);

  let sol = fs.readFileSync(verifierOut, "utf8");
  sol = sol.replace(/pragma solidity >=0\.7\.0 <0\.9\.0;/, "pragma solidity ^0.8.27;");
  sol = sol.replace(/contract Groth16Verifier/, "contract ZeroLineGroth16Verifier");
  fs.writeFileSync(verifierOut, sol);

  console.log("\n=== CIRCUIT ARTIFACTS READY ===");
  console.log("  Verifier:", verifierOut);
  console.log("  WASM:    ", path.join(BUILD_DIR, "ZeroLineWithdraw_js", "ZeroLineWithdraw.wasm"));
  console.log("  ZKEY:    ", zkeyFinal, `(${(fs.statSync(zkeyFinal).size / 1024).toFixed(1)} KB)`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
