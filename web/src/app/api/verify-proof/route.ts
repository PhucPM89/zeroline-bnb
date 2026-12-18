import { NextRequest, NextResponse } from "next/server";
import { ethers } from "ethers";
import { ZEROLINE_CONFIG } from "@/lib/zeroline";

export const dynamic = "force-dynamic";

const VERIFIER_ABI = [
  "function verifyProof(uint256[2] _pA, uint256[2][2] _pB, uint256[2] _pC, uint256[9] _pubSignals) view returns (bool)",
];

const MAX_UINT256 = (1n << 256n) - 1n;
const SNARK_SCALAR_FIELD =
  21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function isNumericStr(v: unknown): v is string {
  return typeof v === "string" && v.length > 0 && v.length <= 78 && /^\d+$/.test(v);
}

function isFieldElementStr(v: unknown): v is string {
  return isNumericStr(v) && BigInt(v) < SNARK_SCALAR_FIELD;
}

function isUint256Str(v: unknown): v is string {
  return isNumericStr(v) && BigInt(v) <= MAX_UINT256;
}

export async function POST(req: NextRequest) {
  try {
    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return NextResponse.json({ ok: false, error: "Invalid JSON body." }, { status: 400 });
    }
    const { pA, pB, pC, pubSignals, hijackRecipient } = body || {};
    const validShapes =
      Array.isArray(pA) &&
      pA.length === 2 &&
      pA.every(isUint256Str) &&
      Array.isArray(pB) &&
      pB.length === 2 &&
      Array.isArray(pB[0]) &&
      pB[0].length === 2 &&
      pB[0].every(isUint256Str) &&
      Array.isArray(pB[1]) &&
      pB[1].length === 2 &&
      pB[1].every(isUint256Str) &&
      Array.isArray(pC) &&
      pC.length === 2 &&
      pC.every(isUint256Str) &&
      Array.isArray(pubSignals) &&
      pubSignals.length === 9 &&
      pubSignals.every(isFieldElementStr);

    if (!validShapes) {
      return NextResponse.json(
        { ok: false, error: "Invalid Groth16 proof payload (expected bounded uint256 tuples and 9 BN254 scalar public signals)." },
        { status: 400 }
      );
    }

    const provider = new ethers.JsonRpcProvider(ZEROLINE_CONFIG.rpcUrl, 97, { staticNetwork: true });
    try {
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
    } finally {
      provider.destroy();
    }
  } catch (err: unknown) {
    const raw = err instanceof Error ? err.message : String(err);
    const cleaned = raw.replace(/https?:\/\/[^\s"'`)]+/gi, "[rpc-endpoint]");
    return NextResponse.json({ ok: false, error: cleaned.slice(0, 240) }, { status: 500 });
  }
}
