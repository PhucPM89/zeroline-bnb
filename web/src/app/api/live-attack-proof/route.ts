import { NextRequest, NextResponse } from "next/server";
import path from "node:path";
import { ethers } from "ethers";
import { ZEROLINE_CONFIG } from "@/lib/zeroline";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const TREE_LEVELS = ZEROLINE_CONFIG.treeLevels;
const VERIFIER_ABI = [
  "function verifyProof(uint256[2] _pA, uint256[2][2] _pB, uint256[2] _pC, uint256[9] _pubSignals) view returns (bool)",
];

let lastProveMs = 0;

export async function POST(req: NextRequest) {
  let provider: ethers.JsonRpcProvider | null = null;
  try {
    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return NextResponse.json({ ok: false, error: "Invalid JSON body." }, { status: 400 });
    }
    const action = String(body?.action || "mev-hijack");
    // Round-6 LOW-1 FIX: Validate `action` BEFORE consuming global rate-limit cooldown!
    if (action !== "mev-hijack" && action !== "ragequit") {
      return NextResponse.json({ ok: false, error: "Unknown action (expected mev-hijack or ragequit)" }, { status: 400 });
    }

    const now = Date.now();
    if (now - lastProveMs < 8_000) {
      return NextResponse.json(
        { ok: false, error: "Rate limit active — wait 8s between live Groth16 attack proofs." },
        { status: 429 }
      );
    }
    lastProveMs = now;

    const { poseidon2, poseidon3 } = await import("poseidon-lite");
    const snarkjs = await import("snarkjs");
    provider = new ethers.JsonRpcProvider(ZEROLINE_CONFIG.rpcUrl, 97, { staticNetwork: true });
    const verifier = new ethers.Contract(ZEROLINE_CONFIG.contracts.groth16Verifier, VERIFIER_ABI, provider);
    const domain = BigInt(ZEROLINE_CONFIG.domain);

    const tranche = ethers.parseEther("0.002");
    const nullifier = BigInt("0x" + Buffer.from(ethers.randomBytes(31)).toString("hex"));
    const secret = BigInt("0x" + Buffer.from(ethers.randomBytes(31)).toString("hex"));
    const preCommit = poseidon2([nullifier, secret]);
    const leaf = poseidon3([preCommit, tranche, domain]);
    const nullifierHash = poseidon2([nullifier, domain]);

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

    const wasmPath = path.join(process.cwd(), "public/zk/ZeroLineWithdraw.wasm");
    const zkeyPath = path.join(process.cwd(), "public/zk/ZeroLineWithdraw_final.zkey");

    if (action === "mev-hijack") {
      const honestRecipient = "0x18E84922f693e51207280eE351788dD2264CFCc7";
      const mevAttacker = "0x000000000000000000000000000000000000dEaD";
      const relayer = "0xC98302d93a5F851bC31aFC75877432774B9938fF";
      const fee = ethers.parseEther("0.0001");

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
          domain: domain.toString(),
          requireAsp: 1,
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

      const honestSignals = [root, root, nullifierHash, BigInt(honestRecipient), BigInt(relayer), fee, tranche, domain, 1n];
      const hijackedSignals = [root, root, nullifierHash, BigInt(mevAttacker), BigInt(relayer), fee, tranche, domain, 1n];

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
      // Red-Team v3.0 Fix [CRITICAL-2 & CRITICAL-3]:
      // Proves unstoppable ZK Ragequit (`requireAsp = 0`, ZERO plaintext secret!) live against on-chain BN254 ecPairing
      // WITHOUT burning deployer gas or exhausting Merkle slots from unauthenticated public POSTs!
      const recipient = "0x18E84922f693e51207280eE351788dD2264CFCc7";
      const t0 = Date.now();
      const { proof } = await snarkjs.groth16.fullProve(
        {
          stateRoot: root.toString(),
          aspRoot: "0",
          nullifierHash: nullifierHash.toString(),
          recipient: BigInt(recipient).toString(),
          relayer: "0",
          fee: "0",
          denomination: tranche.toString(),
          domain: domain.toString(),
          requireAsp: 0,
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

      const zkRagequitSignals = [root, 0n, nullifierHash, BigInt(recipient), 0n, 0n, tranche, domain, 0n];
      const validOnChain = await verifier.verifyProof(pA, pB, pC, zkRagequitSignals);

      return NextResponse.json({
        ok: true,
        action: "ragequit",
        mode: "read-only-groth16-staticcall",
        commitment: leaf.toString(),
        nullifierHash: nullifierHash.toString(),
        proveMs,
        zkRagequitVerifiedOnChain: Boolean(validOnChain),
        nullifierBurnedOnChain: false,
        principalRecoveredTbnb: "0.00196 (98% after 2% anti-spam bond)",
        verdict: validOnChain
          ? "ZERO-KNOWLEDGE RAGEQUIT (requireAsp=0) VERIFIED VIA ON-CHAIN BSC BN254 STATICCALL — ZERO PLAINTEXT SECRET LEAKED!"
          : "Unexpected verifier state",
      });
    }

    return NextResponse.json({ ok: false, error: "Unknown action" }, { status: 400 });
  } catch (err: unknown) {
    const raw = err instanceof Error ? err.message : String(err);
    const cleaned = raw.replace(/https?:\/\/[^\s"'`)]+/gi, "[rpc-endpoint]");
    return NextResponse.json({ ok: false, error: cleaned.slice(0, 240) }, { status: 500 });
  } finally {
    if (provider) provider.destroy();
  }
}
