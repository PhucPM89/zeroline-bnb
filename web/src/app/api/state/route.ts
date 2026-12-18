import { NextResponse } from "next/server";
import { ethers } from "ethers";
import { VAULT_ABI, ZEROLINE_CONFIG } from "@/lib/zeroline";

export const dynamic = "force-dynamic";

const CHAINLINK_ABI = [
  "function latestRoundData() view returns (uint80,int256,uint256,uint256,uint80)",
  "function decimals() view returns (uint8)",
];

async function fetchZecStats() {
  try {
    const r = await fetch("https://api.blockchair.com/zcash/stats", {
      signal: AbortSignal.timeout(4500),
      cache: "no-store",
    });
    if (r.ok) {
      const j = await r.json();
      if (j?.data) {
        return {
          source: "Blockchair Zcash Mainnet Live",
          blocks: Number(j.data.blocks || 0),
          zecPriceUsd: Number(j.data.market_price_usd || 0),
          mempoolTxs: Number(j.data.mempool_transactions || 0),
        };
      }
    }
  } catch {
    // Fallback below
  }
  try {
    const r = await fetch("https://api.coingecko.com/api/v3/simple/price?ids=zcash&vs_currencies=usd", {
      signal: AbortSignal.timeout(3500),
      cache: "no-store",
    });
    if (r.ok) {
      const j = await r.json();
      if (j?.zcash?.usd) {
        return {
          source: "CoinGecko ZEC/USD Live",
          blocks: 0,
          zecPriceUsd: Number(j.zcash.usd),
          mempoolTxs: 0,
        };
      }
    }
  } catch {
    // Fallback below
  }
  return { source: "Reference ZEC Parity", blocks: 0, zecPriceUsd: 42.5, mempoolTxs: 0 };
}

export async function GET() {
  const provider = new ethers.JsonRpcProvider(ZEROLINE_CONFIG.rpcUrl, 97, { staticNetwork: true });
  try {
    const vault = new ethers.Contract(ZEROLINE_CONFIG.contracts.zeroLineVault, VAULT_ABI, provider);
    const cl = new ethers.Contract(ZEROLINE_CONFIG.contracts.chainlinkBnbUsd, CHAINLINK_ABI, provider);

    const [
      blockNumber,
      vaultBal,
      nextLockId,
      nextLeafIndex,
      activeLockCount,
      availableSlots,
      stateRoot,
      aspRoot,
      clRound,
      clDec,
      zecStats,
    ] = await Promise.all([
      provider.getBlockNumber(),
      provider.getBalance(ZEROLINE_CONFIG.contracts.zeroLineVault),
      vault.nextLockId(),
      vault.nextLeafIndex(),
      vault.activeLockCount(),
      vault.getAvailableTreeSlots(),
      vault.getLatestStateRoot(),
      vault.latestAspRoot(),
      cl.latestRoundData(),
      cl.decimals(),
      fetchZecStats(),
    ]);

    const bnbPriceUsd = Number((Number(clRound[1]) / 10 ** Number(clDec)).toFixed(2));
    const zecPerBnb = zecStats.zecPriceUsd > 0 ? Number((bnbPriceUsd / zecStats.zecPriceUsd).toFixed(2)) : 10;

    return NextResponse.json({
      ok: true,
      chainId: 97,
      blockNumber,
      fetchedAt: new Date().toISOString(),
      vaultAddress: ZEROLINE_CONFIG.contracts.zeroLineVault,
      verifierAddress: ZEROLINE_CONFIG.contracts.groth16Verifier,
      vaultBalanceTbnb: Number(ethers.formatEther(vaultBal)).toFixed(4),
      totalAtomicLocks: Math.max(0, Number(nextLockId) - 1),
      anonymitySetLeaves: Number(nextLeafIndex),
      activeLockCount: Number(activeLockCount),
      availableTreeSlots: Number(availableSlots),
      stateRoot: stateRoot.toString(),
      aspRoot: aspRoot.toString(),
      chainlinkBnbUsd: bnbPriceUsd,
      zcash: {
        ...zecStats,
        zecPerBnb,
      },
    });
  } catch (err: unknown) {
    const msg = err instanceof Error ? err.message : String(err);
    return NextResponse.json({ ok: false, error: msg }, { status: 500 });
  } finally {
    provider.destroy();
  }
}
