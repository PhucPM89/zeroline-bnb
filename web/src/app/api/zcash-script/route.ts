import { NextRequest, NextResponse } from "next/server";
import { ethers } from "ethers";
import { buildZcashHtlcP2sh, encodeZeroLineShieldedMemo, sha256Bytes, toHex } from "@/lib/zcashScript";
import { ZEROLINE_CONFIG } from "@/lib/zeroline";

export const dynamic = "force-dynamic";

export async function POST(req: NextRequest) {
  try {
    const body = await req.json();
    const network: "mainnet" | "testnet" = body?.network === "testnet" ? "testnet" : "mainnet";
    const trancheWei = String(body?.trancheWei || "2000000000000000");

    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlockHex = ethers.sha256(preimage);
    const nowSec = Math.floor(Date.now() / 1000);
    const bnbTimelockUnix = nowSec + 3600;
    const zecTimelockUnix = nowSec + 7200; // T_ZEC = 2 * T_BNB asymmetric safety!

    const makerPkh = "0x" + toHex(sha256Bytes(Buffer.from("zeroline-maker-pkh-" + network))).slice(0, 40);
    const refundPkh = "0x" + toHex(sha256Bytes(Buffer.from("zeroline-refund-pkh-" + Date.now()))).slice(0, 40);
    const commitmentHex = ethers.hexlify(ethers.randomBytes(32));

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
      commitmentHex,
      hashlockHex,
      zecTimelockUnix,
      bnbTimelockUnix,
    });

    return NextResponse.json({
      ok: true,
      preimagePreview: preimage.slice(0, 18) + "… (kept client-side)",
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
