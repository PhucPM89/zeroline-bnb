import { NextRequest, NextResponse } from "next/server";
import { ethers } from "ethers";
import { ZEROLINE_CONFIG } from "@/lib/zeroline";

export const dynamic = "force-dynamic";

const VERIFIER_ABI = [
  "function verifyProof(uint256[2] _pA, uint256[2][2] _pB, uint256[2] _pC, uint256[9] _pubSignals) view returns (bool)",
];

function isNumericStr(v: unknown): v is string {
  return typeof v === "string" && /^\d+$/.test(v);
}

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const { pA, pB, pC, pubSignals, hijackRecipient } = body || {};
    const validShapes =
      Array.isArray(pA) &&
      pA.length === 2 &&
      pA.every(isNumericStr) &&
      Array.isArray(pB) &&
      pB.length === 2 &&
      Array.isArray(pB[0]) &&
      pB[0].length === 2 &&
      pB[0].every(isNumericStr) &&
      Array.isArray(pB[1]) &&
      pB[1].length === 2 &&
      pB[1].every(isNumericStr) &&
      Array.isArray(pC) &&
      pC.length === 2 &&
      pC.every(isNumericStr) &&
      Array.isArray(pubSignals) &&
      pubSignals.length === 9 &&
      pubSignals.every(isNumericStr);

    if (!validShapes) {
      return NextResponse.json(
        { ok: false, error: "Invalid Groth16 proof payload (expected 9 public signals and numeric tuples)." },
        { status: 400 }
      );
    }

    const provider = new ethers.JsonRpcProvider(ZEROLINE_CONFIG.rpcUrl);
    const verifier = new ethers.Contract(ZEROLINE_CONFIG.contracts.groth16Verifier, VERIFIER_ABI, provider);

    const a: [bigint, bigint] = [BigInt(pA[0]), BigInt(pA[1])];
    const b: [[bigint, bigint], [bigint, bigint]] = [
      [BigInt(pB[0][0]), BigInt(pB[0][1])],
      [BigInt(pB[1][0]), BigInt(pB[1][1])],
    ];
    const c: [bigint, bigint] = [BigInt(pC[0]), BigInt(pC[1])];
    const pub = pubSignals.map((x: string) => BigInt(x));

    const validOnChain = await verifier.verifyProof(a, b, c, pub);

    let hijackedValid: boolean | null = null;
    if (hijackRecipient && ethers.isAddress(hijackRecipient)) {
      const tampered = [...pub];
      tampered[3] = BigInt(hijackRecipient); // Slot 3 = recipient
      hijackedValid = await verifier.verifyProof(a, b, c, tampered);
    }

    return NextResponse.json({
      ok: true,
      chainId: 97,
      verifierAddress: ZEROLINE_CONFIG.contracts.groth16Verifier,
      onChainEcPairingValid: Boolean(validOnChain),
      hijackedRecipientValid: hijackedValid === null ? null : Boolean(hijackedValid),
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ ok: false, error: msg }, { status: 500 });
  }
}
