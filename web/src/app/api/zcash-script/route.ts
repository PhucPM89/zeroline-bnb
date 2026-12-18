import { NextRequest, NextResponse } from "next/server";
import { ethers } from "ethers";
import { buildZcashHtlcP2sh, encodeZeroLineShieldedMemo, sha256Bytes, toHex } from "@/lib/zcashScript";
import { ZEROLINE_CONFIG } from "@/lib/zeroline";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const network: "mainnet" | "testnet" = body?.network === "testnet" ? "testnet" : "mainnet";
    const SUPPORTED_TRANCHES = new Set(["2000000000000000", "5000000000000000", "10000000000000000"]);
    const trancheWei = body?.trancheWei !== undefined && body?.trancheWei !== "" ? String(body.trancheWei) : "2000000000000000";
    if (!/^\d+$/.test(trancheWei) || !SUPPORTED_TRANCHES.has(trancheWei)) {
      return NextResponse.json(
        { ok: false, error: "trancheWei must be a supported ZeroLine tranche (2000000000000000, 5000000000000000, or 10000000000000000)" },
        { status: 400 }
      );
    }

    // Round-6 MED-3 FIX: Strictly reject malformed or all-zero client inputs with HTTP 400
    // (NEVER silently substitute unspendable dummy keys when a client supplies an invalid parameter!)
    const isPresent = (v: unknown) => v !== undefined && v !== null && v !== "";
    const ZERO_32 = "0x" + "00".repeat(32);
    const ZERO_20 = "0x" + "00".repeat(20);

    const hasHashlock = isPresent(body?.hashlockHex);
    if (hasHashlock && (typeof body.hashlockHex !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(body.hashlockHex) || body.hashlockHex.toLowerCase() === ZERO_32)) {
      return NextResponse.json({ ok: false, error: "hashlockHex must be a non-zero 32-byte 0x-prefixed hex string" }, { status: 400 });
    }
    const hasMakerPkh = isPresent(body?.makerPubKeyHashHex);
    if (hasMakerPkh && (typeof body.makerPubKeyHashHex !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(body.makerPubKeyHashHex) || body.makerPubKeyHashHex.toLowerCase() === ZERO_20)) {
      return NextResponse.json({ ok: false, error: "makerPubKeyHashHex must be a non-zero 20-byte 0x-prefixed hex string" }, { status: 400 });
    }
    const hasRefundPkh = isPresent(body?.refundPubKeyHashHex);
    if (hasRefundPkh && (typeof body.refundPubKeyHashHex !== "string" || !/^0x[0-9a-fA-F]{40}$/.test(body.refundPubKeyHashHex) || body.refundPubKeyHashHex.toLowerCase() === ZERO_20)) {
      return NextResponse.json({ ok: false, error: "refundPubKeyHashHex must be a non-zero 20-byte 0x-prefixed hex string" }, { status: 400 });
    }
    const hasPreCommField = isPresent(body?.preCommitmentHex);
    if (hasPreCommField && (typeof body.preCommitmentHex !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(body.preCommitmentHex))) {
      return NextResponse.json({ ok: false, error: "preCommitmentHex must be a 32-byte 0x-prefixed hex string" }, { status: 400 });
    }

    const suppliedHashlock = hasHashlock;
    const suppliedMakerPkh = hasMakerPkh;
    const suppliedRefundPkh = hasRefundPkh;
    const suppliedPreComm = hasPreCommField;

    const previewOnly = !(suppliedHashlock && suppliedMakerPkh && suppliedRefundPkh && suppliedPreComm);
    const hashlockHex = suppliedHashlock
      ? body.hashlockHex
      : ethers.sha256(ethers.hexlify(ethers.randomBytes(32)));

    const nowSec = Math.floor(Date.now() / 1000);
    const bnbTimelockUnix = nowSec + 3600;
    const zecTimelockUnix = nowSec + 7200; // T_ZEC = 2 * T_BNB asymmetric safety!

    const makerPkh = suppliedMakerPkh
      ? body.makerPubKeyHashHex
      : "0x" + toHex(sha256Bytes(Buffer.from("zeroline-preview-maker-pkh-" + network))).slice(0, 40);
    const refundPkh = suppliedRefundPkh
      ? body.refundPubKeyHashHex
      : "0x" + toHex(sha256Bytes(Buffer.from("zeroline-preview-refund-pkh-" + network))).slice(0, 40);

    // Sample 31 bytes (< BN254 SNARK_SCALAR_FIELD guaranteed!) & validate client-supplied preCommitment strictly < SNARK_SCALAR_FIELD
    const SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
    let preCommitmentHex = "0x00" + toHex(ethers.randomBytes(31));
    if (suppliedPreComm) {
      const val = BigInt(body.preCommitmentHex);
      if (val === 0n || val >= SNARK_SCALAR_FIELD) {
        return NextResponse.json(
          { ok: false, error: "preCommitmentHex must be in (0, BN254_SNARK_SCALAR_FIELD)" },
          { status: 400 }
        );
      }
      preCommitmentHex = body.preCommitmentHex;
    }

    const htlc = buildZcashHtlcP2sh({
      hashlockHex,
      makerPubKeyHashHex: makerPkh,
      refundPubKeyHashHex: refundPkh,
      locktimeUnix: zecTimelockUnix,
      network,
    });

    const memo = encodeZeroLineShieldedMemo({
      bscChainId: 97,
      vaultAddress: ZEROLINE_CONFIG.contracts.zeroLineVault,
      trancheWei,
      preCommitmentHex,
      hashlockHex,
      zecTimelockUnix,
      bnbTimelockUnix,
    });

    return NextResponse.json({
      ok: true,
      previewOnly,
      fundingWarning: previewOnly
        ? "PREVIEW SCRIPT ONLY — supply real client-generated hashlockHex, preCommitmentHex & NoirWallet pubKeyHashes before funding ZEC!"
        : "Client-owned hashlock, preCommitment & wallet pubKeyHashes bound cleanly.",
      preimagePreview: previewOnly
        ? "N/A (preview hashlock only — supply client hashlockHex for live swaps)"
        : "Client-held secret (never sent to server)",
      hashlockHex,
      bnbTimelockUnix,
      zecTimelockUnix,
      asymmetricSafetyRatio: "T_ZEC (2h) = 2 × T_BNB (1h)",
      htlc,
      memo,
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ ok: false, error: msg }, { status: 400 });
  }
}
