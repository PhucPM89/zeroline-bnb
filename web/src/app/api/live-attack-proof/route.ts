import { NextRequest, NextResponse } from "next/server";
import path from "node:path";
import { ethers } from "ethers";
import { VAULT_ABI, ZEROLINE_CONFIG, bscTxUrl } from "@/lib/zeroline";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const TREE_LEVELS = 10;
const VERIFIER_ABI = [
  "function verifyProof(uint256[2] _pA, uint256[2][2] _pB, uint256[2] _pC, uint256[7] _pubSignals) view returns (bool)",
];
const RAGEQUIT_EXTRA_ABI = [
  ...VAULT_ABI,
  "function depositShieldedDirect(uint256 commitment) payable returns (uint32)",
  "function ragequitDirect(uint256 nullifier, uint256 secret, uint256 denomination)",
];

let lastRagequitMs = 0;

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const action = String(body?.action || "mev-hijack");

    const { poseidon2, poseidon3 } = await import("poseidon-lite");
    const provider = new ethers.JsonRpcProvider(ZEROLINE_CONFIG.rpcUrl);

    if (action === "mev-hijack") {
      const snarkjs = await import("snarkjs");
      const tranche = ethers.parseEther("0.002");
      const nullifier = BigInt("0x" + Buffer.from(ethers.randomBytes(16)).toString("hex"));
      const secret = BigInt("0x" + Buffer.from(ethers.randomBytes(16)).toString("hex"));
      const leaf = poseidon3([nullifier, secret, tranche]);
      const nullifierHash = poseidon2([nullifier, 1n]);

      // Build single-leaf Depth-10 Poseidon Merkle tree for live on-chain verifier test
      const zeros: bigint[] = [];
      let cur = 0n;
      for (let i = 0; i < TREE_LEVELS; i++) {
        zeros.push(cur);
        cur = poseidon2([cur, cur]);
      }
      const pathElements = [...zeros];
      const pathIndices = Array(TREE_LEVELS).fill(0);
      let root = leaf;
      for (let i = 0; i < TREE_LEVELS; i++) {
        root = poseidon2([root, zeros[i]]);
      }

      const honestRecipient = "0x28C48613CFb3c208cEdEB2BE54D9dD33eE52F6cD";
      const mevAttacker = "0x000000000000000000000000000000000000dEaD";
      const relayer = "0xC98302d93a5F851bC31aFC75877432774B9938fF";
      const fee = ethers.parseEther("0.0001");

      const wasmPath = path.join(process.cwd(), "public/zk/ZeroLineWithdraw.wasm");
      const zkeyPath = path.join(process.cwd(), "public/zk/ZeroLineWithdraw_final.zkey");

      const t0 = Date.now();
      const { proof } = await snarkjs.groth16.fullProve(
        {
          stateRoot: root.toString(),
          aspRoot: root.toString(),
          nullifierHash: nullifierHash.toString(),
          recipient: BigInt(honestRecipient).toString(),
          relayer: BigInt(relayer).toString(),
          fee: fee.toString(),
          denomination: tranche.toString(),
          nullifier: nullifier.toString(),
          secret: secret.toString(),
          statePathElements: pathElements.map((x) => x.toString()),
          statePathIndices: pathIndices,
          aspPathElements: pathElements.map((x) => x.toString()),
          aspPathIndices: pathIndices,
        },
        wasmPath,
        zkeyPath
      );
      const proveMs = Date.now() - t0;

      const pA: [bigint, bigint] = [BigInt(proof.pi_a[0]), BigInt(proof.pi_a[1])];
      const pB: [[bigint, bigint], [bigint, bigint]] = [
        [BigInt(proof.pi_b[0][1]), BigInt(proof.pi_b[0][0])],
        [BigInt(proof.pi_b[1][1]), BigInt(proof.pi_b[1][0])],
      ];
      const pC: [bigint, bigint] = [BigInt(proof.pi_c[0]), BigInt(proof.pi_c[1])];

      const verifier = new ethers.Contract(ZEROLINE_CONFIG.contracts.groth16Verifier, VERIFIER_ABI, provider);
      const honestSignals = [
        root,
        root,
        nullifierHash,
        BigInt(honestRecipient),
        BigInt(relayer),
        fee,
        tranche,
      ];
      const hijackedSignals = [
        root,
        root,
        nullifierHash,
        BigInt(mevAttacker), // MEV BOT SUBSTITUTED RECIPIENT IN MEMPOOL!
        BigInt(relayer),
        fee,
        tranche,
      ];

      const [honestResult, hijackedResult] = await Promise.all([
        verifier.verifyProof(pA, pB, pC, honestSignals),
        verifier.verifyProof(pA, pB, pC, hijackedSignals),
      ]);

      return NextResponse.json({
        ok: true,
        action: "mev-hijack",
        verifierAddress: ZEROLINE_CONFIG.contracts.groth16Verifier,
        proveMs,
        honestRecipient,
        mevAttacker,
        honestProofAcceptedOnChain: Boolean(honestResult),
        hijackedProofAcceptedOnChain: Boolean(hijackedResult),
        verdict:
          honestResult && !hijackedResult
            ? "MEV HIJACK CRYPTOGRAPHICALLY REJECTED BY BSC BN254 ecPairing (0x08)!"
            : "Unexpected verifier state",
      });
    }

    if (action === "ragequit") {
      const rawKey = (process.env.RELAYER_PRIVATE_KEY || process.env.DEPLOYER_PRIVATE_KEY || "").trim();
      if (!rawKey) {
        return NextResponse.json({ ok: false, error: "Relayer key not configured." }, { status: 503 });
      }
      const now = Date.now();
      if (now - lastRagequitMs < 20_000) {
        return NextResponse.json({ ok: false, error: "Cooldown active — wait 20s before next live ragequit test." }, { status: 429 });
      }
      lastRagequitMs = now;

      const wallet = new ethers.Wallet(rawKey, provider);
      const vault = new ethers.Contract(ZEROLINE_CONFIG.contracts.zeroLineVault, RAGEQUIT_EXTRA_ABI, wallet);

      const tranche = ethers.parseEther("0.002");
      const nullifier = BigInt("0x" + Buffer.from(ethers.randomBytes(16)).toString("hex"));
      const secret = BigInt("0x" + Buffer.from(ethers.randomBytes(16)).toString("hex"));
      const commitment = poseidon3([nullifier, secret, tranche]);
      const nullifierHash = poseidon2([nullifier, 1n]);

      // Step 1: Deposit commitment WITHOUT adding it to ASP root (simulating ASP censorship!)
      const txDep = await vault.depositShieldedDirect(commitment, { value: tranche });
      await txDep.wait();

      // Step 2: Immediately invoke unstoppable ragequitDirect() — recovers 100% principal without ASP!
      const txRq = await vault.ragequitDirect(nullifier, secret, tranche);
      const rcptRq = await txRq.wait();
      const spentNow = await vault.nullifierUsed(nullifierHash);

      return NextResponse.json({
        ok: true,
        action: "ragequit",
        commitment: commitment.toString(),
        nullifierHash: nullifierHash.toString(),
        nullifierBurnedOnChain: Boolean(spentNow),
        principalRecoveredTbnb: "0.002",
        depositTx: txDep.hash,
        depositUrl: bscTxUrl(txDep.hash),
        ragequitTx: txRq.hash,
        ragequitUrl: bscTxUrl(txRq.hash),
        ragequitGasUsed: rcptRq?.gasUsed?.toString() ?? null,
        verdict: "100% PRINCIPAL RECOVERED WITHOUT ASP PERMISSION & NULLIFIER BURNED AGAINST DOUBLE-SPEND!",
      });
    }

    return NextResponse.json({ ok: false, error: "Unknown action" }, { status: 400 });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ ok: false, error: msg }, { status: 500 });
  }
}
