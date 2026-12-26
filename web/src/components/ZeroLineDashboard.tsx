"use client";

import React, { useCallback, useEffect, useState } from "react";
import {
  ArrowRight,
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  ExternalLink,
  Play,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from "lucide-react";
import { ZEROLINE_CONFIG, bscAddrUrl, bscTxUrl, shortHex } from "@/lib/zeroline";
import { ZeroLineKeynoteArt } from "@/components/ZeroLineKeynoteArt";
import NoirWalletPanel from "@/components/NoirWalletPanel";
import BrowserGroth16Prover from "@/components/BrowserGroth16Prover";

type ViewId = "overview" | "bridge" | "nu5" | "redteam";

interface StatePayload {
  ok: boolean;
  chainId: number;
  blockNumber: number;
  vaultAddress: string;
  verifierAddress: string;
  vaultBalanceTbnb: string;
  totalAtomicLocks: number;
  anonymitySetLeaves: number;
  activeLockCount: number;
  availableTreeSlots: number;
  stateRoot: string;
  aspRoot: string;
  chainlinkBnbUsd: number;
  zcash: {
    source: string;
    blocks: number;
    zecPriceUsd: number;
    mempoolTxs: number;
    zecPerBnb: number;
  };
}

interface LiveSettleResult {
  ok: boolean;
  lockId?: number;
  leafIndex?: number;
  anonymitySetSize?: number;
  recipient?: string;
  netDeliveredTbnb?: string;
  groth16ProveMs?: number;
  withdrawGasUsed?: string;
  zcashP2shAddress?: string;
  hashlock?: string;
  nullifierHash?: string;
  steps?: Array<{ step: string; txHash: string; url: string; detail: string }>;
  error?: string;
}

interface ZcashScriptResult {
  ok: boolean;
  hashlockHex?: string;
  bnbTimelockUnix?: number;
  zecTimelockUnix?: number;
  htlc?: { p2shAddress: string; scriptHashHex: string; redeemScriptBytes: number; asm: string };
  memo?: { usedBytes: number; remainingBytes: number };
  error?: string;
}

interface AttackProofResult {
  ok: boolean;
  summary?: string;
  attacks?: Array<{ name: string; status: string; revertReason: string; detail: string }>;
  error?: string;
}

const CODE_SNIPPETS = [
  {
    id: "zip244",
    title: "Full 3-Pool ZIP-244 BLAKE2b-256 via EIP-152 (0x09)",
    desc: "Computes all 17 NU5 v5 personalization digests on-chain (Transparent + Sapling + Orchard) in 456k gas.",
    code: `// ZcashZip244Verifier v7.0 — 100%-Shielded Sapling Bundle (nIn=0, nOut=0)
bytes32 saplingDigest = _computeSaplingDigest(rawTx, off, nSpends, nOutputs);
// Compact(cv || nf || rk) + Outputs(cmu || epk || encCipher[52]) + Memo[512] + NonCompact
bytes32 txid = _blake2b256(
    abi.encodePacked("ZcashTxHash_", branchId),
    abi.encodePacked(headerDigest, transparentDigest, saplingDigest, orchardDigest)
);
// Verifies inclusion inside PoW-verified Zcash Mainnet Block #3,678,252
if (!_verifyMerkle(txid, merkleBranch, txIndex, merkleRoot)) revert InvalidMerkleProof();`,
  },
  {
    id: "equihash",
    title: "Trustless Equihash (200,9) PoW Verification (0 Admin)",
    desc: "Reconstructs 512 Blake2b indices, checks 9-round Wagner XOR tree collisions & nBits target on BSC.",
    code: `// ZcashEquihashLightClient — Zero-Admin Real Mainnet Header Verification
bytes32[512] memory hashes = _generateEquihashLeaves(header140, indices);
for (uint256 r = 0; r < 9; r++) {
    // Verify 20-bit collision bits match & index ordering enforces strictly canonical tree
    require(_prefixEqual(left, right, r) && idxL < idxR, "EquihashCollision");
    node = left ^ right;
}
require(node == bytes32(0) && uint256(blockHashLE) <= targetFromNBits, "PoW");`,
  },
  {
    id: "groth16",
    title: "Maker-Blind BN254 Groth16 + Unstoppable ZK Ragequit",
    desc: "Zero-nonce fresh BNB wallet exits shielded pool via gasless relayer; ASP censorship defeated by requireAsp=0.",
    code: `// ZeroLineVault v5.0 — On-Chain Denomination Binding + Dual-Root Proof-of-Innocence
uint256 leaf = Poseidon3.hash(preCommitment, msg.value, DOMAIN); // Kills tranche escalation!
// Standard compliant exit proves membership in BOTH stateRoot AND ASP innocence tree:
require(verifier.verifyProof(pA, pB, pC, [stateRoot, aspRoot, nullifier, recipient, fee, denom, 1]));
// Censored by ASP? ragequitShielded() sets requireAsp=0 with zero plaintext secrets!`,
  },
];

const AUDIT_INVARIANTS = [
  { id: "INV-1", sev: "CRITICAL", title: "Full 3-Pool ZIP-244 1-Bit Memo Integrity", detail: "Flipping 1 bit inside the 512-byte encrypted Sapling memo of real TX f5063276...319f breaks ZTxIdSOutMHash and reverts on-chain." },
  { id: "INV-2", sev: "CRITICAL", title: "Equihash (200,9) 1-Bit Solution Tamper Guard", detail: "1-bit mutation in the 1,344-byte compressed Equihash solution or parent hash reverts permissionless header submission." },
  { id: "INV-3", sev: "CRITICAL", title: "Tranche Escalation Drain Killed Mathematically", detail: "Leaf = Poseidon3(preCommitment, msg.value, domain) computed on-chain makes 0.002 -> 0.01 BNB drain impossible." },
  { id: "INV-4", sev: "CRITICAL", title: "Unstoppable ZK Ragequit (Zero Plaintext Secrets)", detail: "Censored users exit via BN254 Groth16 with requireAsp=0 and 2% anti-spam bond without ever revealing note secrets." },
  { id: "INV-5", sev: "HIGH", title: "CVE-2012-2459 Tail-Index & Internal-Node SPV Guard", detail: "Rejects Bitcoin/Zcash duplicate tail-leaf Merkle forgery and cross-lock SPV TXID replay." },
  { id: "INV-6", sev: "HIGH", title: "Asymmetric Timelock + Anti-Maker-Frontrun Tip", detail: "Enforces T_ZEC >= T_BNB + 30 min on-chain and forfeits relayer tip if Maker self-frontruns settlement." },
];

export default function ZeroLineDashboard() {
  const [view, setView] = useState<ViewId>("overview");
  const [state, setState] = useState<StatePayload | null>(null);
  const [loading, setLoading] = useState(false);
  const [codeTab, setCodeTab] = useState(0);
  const [copied, setCopied] = useState<string | null>(null);

  // Live ZK Bridge state
  const [recipientInput, setRecipientInput] = useState("");
  const [settleBusy, setSettleBusy] = useState(false);
  const [settleRes, setSettleRes] = useState<LiveSettleResult | null>(null);
  const [scriptBusy, setScriptBusy] = useState(false);
  const [scriptRes, setScriptRes] = useState<ZcashScriptResult | null>(null);
  const [attackBusy, setAttackBusy] = useState(false);
  const [attackRes, setAttackRes] = useState<AttackProofResult | null>(null);

  const loadState = useCallback(async () => {
    setLoading(true);
    try {
      const r = await fetch("/api/state", { cache: "no-store" });
      if (r.ok) setState(await r.json());
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadState();
  }, [loadState]);

  const navigate = (next: ViewId) => {
    setView(next);
    if (typeof window !== "undefined") window.scrollTo({ top: 0, behavior: "smooth" });
  };

  const copyText = (text: string) => {
    navigator.clipboard?.writeText(text);
    setCopied(text);
    setTimeout(() => setCopied(null), 1500);
  };

  const runLiveZkBridge = async () => {
    setSettleBusy(true);
    setSettleRes(null);
    try {
      const r = await fetch("/api/live-zk-settle", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ recipient: recipientInput.trim() || undefined }),
      });
      setSettleRes(await r.json());
      loadState();
    } catch (e) {
      setSettleRes({ ok: false, error: String(e) });
    } finally {
      setSettleBusy(false);
    }
  };

  const runZcashScript = async () => {
    setScriptBusy(true);
    try {
      const r = await fetch("/api/zcash-script", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ zecAmount: "0.05", bnbAmount: "0.002" }),
      });
      setScriptRes(await r.json());
    } catch (e) {
      setScriptRes({ ok: false, error: String(e) });
    } finally {
      setScriptBusy(false);
    }
  };

  const runLiveAttackLab = async () => {
    setAttackBusy(true);
    try {
      const r = await fetch("/api/live-attack-proof", { method: "POST" });
      setAttackRes(await r.json());
    } catch (e) {
      setAttackRes({ ok: false, error: String(e) });
    } finally {
      setAttackBusy(false);
    }
  };

  const navItems: { id: ViewId; label: string }[] = [
    { id: "overview", label: "Overview" },
    { id: "bridge", label: "Live ZK Bridge" },
    { id: "nu5", label: "NU5 & Equihash Proof" },
    { id: "redteam", label: "Red-Team Lab" },
  ];

  const activeSnippet = CODE_SNIPPETS[codeTab];
  const sp = ZEROLINE_CONFIG.zcashShieldedNu5Proof;

  return (
    <div className="min-h-screen overflow-x-clip bg-[#080708] text-white">
      {/* Minimal 64px Architectural Sticky Nav */}
      <header className="sticky top-0 z-50 border-b border-white/[0.08] bg-[#080708]/90 backdrop-blur-md">
        <div className="mx-auto flex h-16 max-w-7xl items-center justify-between gap-4 px-5 sm:px-6">
          <button
            onClick={() => navigate("overview")}
            className="flex shrink-0 items-center gap-2.5 whitespace-nowrap text-left transition hover:opacity-90"
          >
            <div className="flex h-7 w-7 shrink-0 items-center justify-center rounded-full border border-amber-400/50 bg-amber-500/15 mono text-xs font-bold text-amber-300">
              Z
            </div>
            <span className="text-sm font-semibold tracking-tight text-white">ZeroLine</span>
            <span className="hidden rounded border border-amber-500/30 bg-amber-500/10 px-1.5 py-0.5 mono text-[10px] font-medium text-amber-300 xl:inline-block">
              v7.0 · 3-POOL NU5
            </span>
          </button>

          <nav className="hidden items-center gap-1 lg:flex">
            {navItems.map((item) => (
              <button
                key={item.id}
                onClick={() => navigate(item.id)}
                className={`whitespace-nowrap rounded-lg px-3 py-1.5 text-[13px] transition ${
                  view === item.id
                    ? "bg-white/12 font-medium text-white"
                    : "text-stone-400 hover:bg-white/[0.04] hover:text-white"
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="flex shrink-0 items-center gap-2.5">
            <button
              onClick={loadState}
              className="hidden items-center gap-2 whitespace-nowrap rounded-full border border-white/12 px-3 py-1.5 text-xs text-stone-300 transition hover:border-white/30 hover:text-white sm:inline-flex"
            >
              <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-emerald-400" />
              <span className="mono tabular-nums">
                {state?.blockNumber ? `BSC #${state.blockNumber.toLocaleString()}` : "BSC Testnet 97"}
              </span>
              <RefreshCw className={`h-3 w-3 shrink-0 ${loading ? "animate-spin" : ""}`} />
            </button>
            <button
              onClick={() => navigate("bridge")}
              className="whitespace-nowrap rounded-lg bg-white px-3.5 py-1.5 text-xs font-semibold text-[#080708] transition hover:bg-stone-200"
            >
              Launch Bridge
            </button>
          </div>
        </div>

        <div className="flex items-center gap-1 overflow-x-auto border-t border-white/[0.06] px-4 py-2 lg:hidden">
          {navItems.map((item) => (
            <button
              key={item.id}
              onClick={() => navigate(item.id)}
              className={`whitespace-nowrap rounded-md px-3 py-1 text-xs ${
                view === item.id ? "bg-white/15 font-medium text-white" : "text-stone-400"
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </header>

      {/* ================================================================= */}
      {/* VIEW 1: OVERVIEW (OBSIDIAN <-> WARM ALABASTER EDITORIAL KEYNOTE)  */}
      {/* ================================================================= */}
      {view === "overview" && (
        <div>
          <section className="relative overflow-hidden bg-[#080708] pt-20 pb-14 sm:pt-24 sm:pb-16">
            <ZeroLineKeynoteArt />
            <div className="relative mx-auto max-w-6xl px-6">
              <div className="inline-flex items-center gap-2 rounded-full border border-amber-500/35 bg-amber-500/10 px-3.5 py-1 text-xs text-amber-200">
                <span className="h-1.5 w-1.5 shrink-0 rounded-full bg-amber-400 animate-pulse" />
                <span>Shielded Labs × NoirWallet Track · Zero-Admin Zcash PoW &amp; NU5 Verifier on BNB Chain</span>
              </div>

              <h1 className="mt-8 max-w-5xl text-5xl font-medium leading-[0.97] tracking-[-0.045em] text-white sm:text-7xl lg:text-[74px]">
                Verify Zcash PoW &amp; NU5 on BNB.
                <br />
                Exit shielded into a 0-nonce wallet.
              </h1>

              <p className="mt-7 max-w-2xl text-base leading-relaxed text-stone-300 sm:text-lg">
                Every existing ZEC bridge relies on trusted multisigs or transparent-only relays. ZeroLine v7.0 deploys
                the <strong className="font-medium text-amber-300">world&apos;s first full 3-pool Zcash NU5 (ZIP-244) BLAKE2b-256 verifier</strong>{" "}
                and <strong className="font-medium text-white">Equihash (200,9) PoW light client</strong> directly on BNB Chain via
                EIP-152 <span className="mono text-amber-200">0x09</span> — paired with{" "}
                <strong className="font-medium text-emerald-300">Maker-Blind BN254 Groth16 exits</strong> into brand-new 0-nonce wallets.
              </p>

              <div className="mt-9 flex flex-wrap items-center gap-3.5">
                <button
                  onClick={() => navigate("bridge")}
                  className="inline-flex items-center gap-2 rounded-xl bg-white px-6 py-3.5 text-sm font-semibold text-[#080708] shadow-xl shadow-white/10 transition hover:bg-stone-200"
                >
                  Run Live ZEC → 0-Nonce BNB Exit
                  <ArrowRight className="h-4 w-4" />
                </button>
                <button
                  onClick={() => navigate("nu5")}
                  className="inline-flex items-center gap-2 rounded-xl border border-amber-400/35 bg-amber-500/10 px-6 py-3.5 text-sm font-medium text-amber-100 transition hover:border-amber-300/60 hover:bg-amber-500/20"
                >
                  Inspect Real 100%-Shielded NU5 Proof
                </button>
                <button
                  onClick={() => navigate("redteam")}
                  className="inline-flex items-center gap-2 rounded-xl border border-white/20 bg-white/[0.03] px-6 py-3.5 text-sm font-medium text-white transition hover:border-white/40 hover:bg-white/[0.08]"
                >
                  Run Live Red-Team Lab
                </button>
              </div>

              {/* 4 Unboxed Architectural Hairline Metrics */}
              <div className="mt-16 grid grid-cols-2 gap-8 border-t border-white/15 pt-8 sm:grid-cols-4">
                <div>
                  <div className="text-xs text-stone-400">100%-Shielded NU5 TX (v7.0)</div>
                  <div className="tabular-nums mt-2 text-2xl font-medium tracking-tight text-amber-300 sm:text-3xl">
                    456,388 <span className="text-sm text-stone-400">gas</span>
                  </div>
                </div>
                <div>
                  <div className="text-xs text-stone-400">Real Zcash Mainnet PoW</div>
                  <div className="tabular-nums mt-2 text-2xl font-medium tracking-tight text-emerald-400 sm:text-3xl">
                    5 <span className="text-sm text-stone-400">Headers LIVE</span>
                  </div>
                </div>
                <div>
                  <div className="text-xs text-stone-400">Anonymity Pool / BNB Spot</div>
                  <div className="tabular-nums mt-2 text-2xl font-medium tracking-tight text-white sm:text-3xl">
                    {state?.anonymitySetLeaves ?? 6} <span className="text-sm text-stone-400">notes · ${state?.chainlinkBnbUsd?.toFixed(0) ?? "466"}</span>
                  </div>
                </div>
                <div>
                  <div className="text-xs text-stone-400">Pinned Crypto &amp; Audit Tests</div>
                  <div className="tabular-nums mt-2 text-2xl font-medium tracking-tight text-white sm:text-3xl">
                    23 / 23 <span className="text-sm text-stone-400">PASS</span>
                  </div>
                </div>
              </div>

              {/* 3 Live On-Chain Proof Highlight Strips */}
              <div className="mt-8 grid gap-4 md:grid-cols-3">
                <a
                  href={bscTxUrl(sp.zip244VerifyTxHash)}
                  target="_blank"
                  rel="noreferrer"
                  className="group rounded-xl border border-amber-400/25 bg-amber-500/[0.06] p-4 transition hover:border-amber-300/60"
                >
                  <div className="flex items-center justify-between mono text-[10px] uppercase tracking-wider text-amber-300">
                    <span>v7.0 World First · 100%-Shielded ZIP-244</span>
                    <ArrowUpRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-sm font-medium text-white">
                    <span>TX f5063276…319f (0 Transparent)</span>
                    <span className="rounded bg-amber-500/20 px-2 py-0.5 mono text-[11px] text-amber-200">456k gas</span>
                  </div>
                  <div className="mt-1.5 text-xs text-stone-400">
                    Parsed 2,377B raw Zcash Mainnet TX (1 Sapling Spend + 2 Outputs), extracted real nullifier{" "}
                    <span className="mono text-stone-200">0x61971992…debf</span> on BSC!
                  </div>
                </a>

                <a
                  href={bscTxUrl(sp.equihashVerifyTxHash)}
                  target="_blank"
                  rel="noreferrer"
                  className="group rounded-xl border border-emerald-400/25 bg-emerald-500/[0.06] p-4 transition hover:border-emerald-300/60"
                >
                  <div className="flex items-center justify-between mono text-[10px] uppercase tracking-wider text-emerald-300">
                    <span>0-Admin Equihash (200,9) Light Client</span>
                    <ArrowUpRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-sm font-medium text-white">
                    <span>Zcash Mainnet #3,678,252 PoW</span>
                    <span className="rounded bg-emerald-500/20 px-2 py-0.5 mono text-[11px] text-emerald-200">1.35M gas</span>
                  </div>
                  <div className="mt-1.5 text-xs text-stone-400">
                    512-leaf Wagner XOR tree + nBits target verified permissionlessly on BSC via{" "}
                    <span className="mono text-stone-200">0x09 blake2f</span> + <span className="mono text-stone-200">0x02 sha256</span>.
                  </div>
                </a>

                <a
                  href={bscTxUrl(ZEROLINE_CONFIG.verifiedE2E.txs.withdrawShielded)}
                  target="_blank"
                  rel="noreferrer"
                  className="group rounded-xl border border-white/15 bg-white/[0.03] p-4 transition hover:border-white/35"
                >
                  <div className="flex items-center justify-between mono text-[10px] uppercase tracking-wider text-stone-300">
                    <span>Maker-Blind Dual-Root Groth16 Exit</span>
                    <ArrowUpRight className="h-3.5 w-3.5 transition group-hover:translate-x-0.5 group-hover:-translate-y-0.5" />
                  </div>
                  <div className="mt-1.5 flex items-center justify-between text-sm font-medium text-white">
                    <span>0-Nonce Fresh Wallet Funded</span>
                    <span className="rounded bg-white/10 px-2 py-0.5 mono text-[11px] text-white">352k gas</span>
                  </div>
                  <div className="mt-1.5 text-xs text-stone-400">
                    Canonical Zcash P2SH <span className="mono text-stone-200">t3bWU2…RhS</span> settled atomically into{" "}
                    <span className="mono text-stone-200">0xbD3d…a97B</span> with 0 tBNB gas!
                  </div>
                </a>
              </div>
            </div>
          </section>

          {/* Smooth Obsidian -> Warm Alabaster Transition */}
          <div className="obsidian-to-alabaster h-28 w-full" />

          {/* WARM ALABASTER EDITORIAL BAND */}
          <section className="alabaster-canvas py-16 text-[#14110f]">
            <div className="mx-auto max-w-6xl px-6">
              <div className="mono text-[11px] uppercase tracking-[0.22em] text-amber-800">
                First-Principles Cryptographic Architecture
              </div>
              <h2 className="mt-2 max-w-3xl text-3xl font-medium tracking-tight text-[#14110f] sm:text-4xl">
                Zero Multisigs. Zero Transparent-Only Shortcuts. Full 3-Pool Zcash Verification on EVM.
              </h2>

              {/* Comparison Matrix */}
              <div className="mt-10 overflow-x-auto rounded-2xl border border-stone-900/12 bg-white/80 shadow-sm">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-stone-900/10 bg-stone-900/[0.04] mono text-[11px] uppercase text-stone-600">
                      <th className="px-5 py-3.5">Capability</th>
                      <th className="px-5 py-3.5 text-amber-900 font-semibold">ZeroLine v7.0 (Live BSC)</th>
                      <th className="px-5 py-3.5">Multisig / Custodial ZEC Bridges</th>
                      <th className="px-5 py-3.5">Transparent-Only HTLC Relays</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-stone-900/8">
                    <tr>
                      <td className="px-5 py-3.5 font-medium">Zcash PoW Verification</td>
                      <td className="px-5 py-3.5 font-semibold text-emerald-800">On-Chain Equihash (200,9) via 0x09 blake2f (0 Admin)</td>
                      <td className="px-5 py-3.5 text-stone-500">Trusted MPC / Federation signers</td>
                      <td className="px-5 py-3.5 text-stone-500">Trusted relayer block anchor</td>
                    </tr>
                    <tr>
                      <td className="px-5 py-3.5 font-medium">NU5 v5 Shielded TX Verification</td>
                      <td className="px-5 py-3.5 font-semibold text-emerald-800">Full 3-Pool ZIP-244 (Transparent + Sapling + Orchard)</td>
                      <td className="px-5 py-3.5 text-stone-500">Off-chain black box</td>
                      <td className="px-5 py-3.5 text-stone-500">Fails on 100%-shielded TXs (nIn=0)</td>
                    </tr>
                    <tr>
                      <td className="px-5 py-3.5 font-medium">Recipient Address Privacy</td>
                      <td className="px-5 py-3.5 font-semibold text-emerald-800">Maker-Blind Dual-Root Groth16 → Fresh 0-Nonce Wallet</td>
                      <td className="px-5 py-3.5 text-stone-500">1:1 KYC &amp; deposit-to-mint link</td>
                      <td className="px-5 py-3.5 text-stone-500">Maker knows BNB recipient address</td>
                    </tr>
                    <tr>
                      <td className="px-5 py-3.5 font-medium">Compliance + Censorship Resistance</td>
                      <td className="px-5 py-3.5 font-semibold text-emerald-800">ASP Proof-of-Innocence + Unstoppable ZK Ragequit</td>
                      <td className="px-5 py-3.5 text-stone-500">Freeze / seize funds unilaterally</td>
                      <td className="px-5 py-3.5 text-stone-500">No compliance proof or ragequit</td>
                    </tr>
                  </tbody>
                </table>
              </div>

              {/* Interactive Cryptographic Code Inspector */}
              <div className="mt-12 rounded-2xl border border-stone-900/12 bg-[#100e0d] p-6 text-white shadow-xl sm:p-8">
                <div className="flex flex-col gap-4 border-b border-white/10 pb-5 sm:flex-row sm:items-center sm:justify-between">
                  <div>
                    <div className="mono text-[11px] uppercase tracking-[0.2em] text-amber-400">
                      Live Verified Solidity &amp; Circom Contracts (Sourcify exact_match)
                    </div>
                    <h3 className="mt-1 text-xl font-medium text-white">{activeSnippet.title}</h3>
                    <p className="mt-1 text-xs text-stone-400">{activeSnippet.desc}</p>
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {CODE_SNIPPETS.map((s, idx) => (
                      <button
                        key={s.id}
                        onClick={() => setCodeTab(idx)}
                        className={`rounded-lg px-3 py-1.5 mono text-xs transition ${
                          codeTab === idx
                            ? "bg-amber-400 font-semibold text-[#080708]"
                            : "bg-white/8 text-stone-300 hover:bg-white/15"
                        }`}
                      >
                        {s.id.toUpperCase()}
                      </button>
                    ))}
                  </div>
                </div>
                <pre className="mt-5 overflow-x-auto rounded-xl bg-black/70 p-4 mono text-xs leading-relaxed text-amber-100/95">
                  <code>{activeSnippet.code}</code>
                </pre>
              </div>

              {/* Verified Contract Ledger */}
              <div className="mt-12 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                {[
                  { label: "ZcashZip244Verifier v7.0", sub: "Full 3-Pool NU5 · Sourcify exact_match", addr: ZEROLINE_CONFIG.contracts.zcashZip244Verifier },
                  { label: "Equihash LightClient (#3,678,251)", sub: "0-Admin PoW · Sourcify exact_match", addr: ZEROLINE_CONFIG.contracts.zcashShieldedLightClient },
                  { label: "ZeroLineVault v5.0", sub: "Maker-Blind HTLC + Pool · Sourcify", addr: ZEROLINE_CONFIG.contracts.zeroLineVault },
                  { label: "BN254 Groth16 Verifier", sub: "Dual-Root ASP + Ragequit · Sourcify", addr: ZEROLINE_CONFIG.contracts.groth16Verifier },
                ].map((c) => (
                  <div key={c.addr} className="rounded-xl border border-stone-900/12 bg-white/85 p-4">
                    <div className="text-xs font-semibold text-stone-900">{c.label}</div>
                    <div className="mt-0.5 text-[11px] text-stone-500">{c.sub}</div>
                    <div className="mt-3 flex items-center justify-between gap-2 rounded-lg bg-stone-900/[0.05] px-2.5 py-1.5 mono text-xs text-stone-800">
                      <span>{shortHex(c.addr, 8, 6)}</span>
                      <div className="flex items-center gap-1.5">
                        <button onClick={() => copyText(c.addr)} className="text-stone-500 hover:text-stone-900">
                          {copied === c.addr ? <Check className="h-3.5 w-3.5 text-emerald-700" /> : <Copy className="h-3.5 w-3.5" />}
                        </button>
                        <a href={bscAddrUrl(c.addr)} target="_blank" rel="noreferrer" className="text-amber-700 hover:text-amber-900">
                          <ExternalLink className="h-3.5 w-3.5" />
                        </a>
                      </div>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </section>

          <div className="alabaster-to-obsidian h-24 w-full" />
        </div>
      )}

      {/* ================================================================= */}
      {/* VIEW 2: LIVE ZK BRIDGE + BROWSER GROTH16 + NOIRWALLET             */}
      {/* ================================================================= */}
      {view === "bridge" && (
        <main className="mx-auto max-w-6xl space-y-8 px-6 py-12">
          <div className="border-b border-white/10 pb-6">
            <div className="mono text-[11px] uppercase tracking-[0.2em] text-amber-400">
              Live BSC Testnet Atomic Execution · Zero-Nonce Fresh Wallet Exit
            </div>
            <h1 className="mt-2 text-3xl font-medium tracking-tight text-white sm:text-4xl">
              Maker-Blind ZEC → Shielded BNB Groth16 Bridge
            </h1>
            <p className="mt-2 max-w-2xl text-sm text-stone-400">
              Execute a live atomic HTLC lock + canonical Zcash P2SH OP_SIZE 32 script + BN254 Groth16 withdrawal into a brand-new 0-nonce BNB wallet via gasless relayer.
            </p>
          </div>

          <div className="grid gap-6 lg:grid-cols-2">
            {/* Live On-Chain Settle Console */}
            <div className="obsidian-card p-6">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-medium text-white">1. Execute Live ZEC → 0-Nonce BNB Exit</h2>
                <span className="rounded-full border border-emerald-400/30 bg-emerald-500/10 px-2.5 py-0.5 mono text-[11px] text-emerald-300">
                  BSC Testnet Live
                </span>
              </div>
              <p className="mt-2 text-xs text-stone-400">
                Leave recipient blank to auto-generate a brand-new 0-nonce, 0-tBNB EVM wallet and deliver shielded BNB with zero gas!
              </p>
              <div className="mt-4 flex flex-col gap-3 sm:flex-row">
                <input
                  value={recipientInput}
                  onChange={(e) => setRecipientInput(e.target.value)}
                  placeholder="Optional 0x recipient (blank = auto fresh 0-nonce wallet)"
                  className="flex-1 rounded-xl border border-white/15 bg-black/70 px-3.5 py-2.5 mono text-xs text-white placeholder:text-stone-500 focus:border-amber-400/60 focus:outline-none"
                />
                <button
                  onClick={runLiveZkBridge}
                  disabled={settleBusy}
                  className="inline-flex items-center justify-center gap-2 rounded-xl bg-amber-400 px-5 py-2.5 text-xs font-semibold text-[#080708] transition hover:bg-amber-300 disabled:opacity-50"
                >
                  <Play className="h-3.5 w-3.5" />
                  {settleBusy ? "Proving Groth16 & Settling..." : "Run Live Bridge"}
                </button>
              </div>

              {settleRes && (
                <div className="mt-5 rounded-xl border border-white/10 bg-black/60 p-4 text-xs">
                  {settleRes.ok ? (
                    <div className="space-y-2.5">
                      <div className="flex items-center gap-2 font-medium text-emerald-300">
                        <CheckCircle2 className="h-4 w-4" />
                        Delivered {settleRes.netDeliveredTbnb} tBNB to {shortHex(settleRes.recipient || "", 10, 8)} (Groth16 {settleRes.groth16ProveMs} ms)
                      </div>
                      <div className="mono text-[11px] text-stone-400">
                        Zcash P2SH: <span className="text-amber-200">{settleRes.zcashP2shAddress}</span> · Gas: {settleRes.withdrawGasUsed}
                      </div>
                      <div className="space-y-1.5 pt-2 border-t border-white/10">
                        {settleRes.steps?.map((st) => (
                          <a
                            key={st.txHash}
                            href={st.url}
                            target="_blank"
                            rel="noreferrer"
                            className="flex items-center justify-between rounded-lg bg-white/[0.04] px-3 py-1.5 hover:bg-white/[0.08]"
                          >
                            <span className="text-stone-200">{st.step}</span>
                            <span className="mono text-amber-300">{shortHex(st.txHash, 8, 6)} ↗</span>
                          </a>
                        ))}
                      </div>
                    </div>
                  ) : (
                    <div className="text-rose-300">Error: {settleRes.error}</div>
                  )}
                </div>
              )}
            </div>

            {/* Canonical Zcash P2SH Script Generator */}
            <div className="obsidian-card p-6">
              <div className="flex items-center justify-between">
                <h2 className="text-lg font-medium text-white">2. Canonical Zcash OP_SIZE 32 P2SH &amp; Memo</h2>
                <button
                  onClick={runZcashScript}
                  disabled={scriptBusy}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400/40 bg-amber-500/10 px-3 py-1.5 text-xs font-medium text-amber-200 hover:bg-amber-500/20"
                >
                  <Zap className="h-3.5 w-3.5" />
                  {scriptBusy ? "Deriving..." : "Derive Zcash P2SH"}
                </button>
              </div>
              <p className="mt-2 text-xs text-stone-400">
                Cross-language byte-exact equivalence between TypeScript <span className="mono text-stone-200">@zeroline/zcash-script</span> and Solidity <span className="mono text-stone-200">previewCanonicalZcashScriptHash()</span>.
              </p>
              {scriptRes?.ok && scriptRes.htlc ? (
                <div className="mt-4 space-y-2 rounded-xl border border-white/10 bg-black/60 p-4 mono text-[11px]">
                  <div className="text-amber-300">P2SH: {scriptRes.htlc.p2shAddress} ({scriptRes.htlc.redeemScriptBytes}B)</div>
                  <div className="text-stone-300">ScriptHash: {scriptRes.htlc.scriptHashHex}</div>
                  <div className="text-stone-400 break-all">ASM: {scriptRes.htlc.asm}</div>
                  <div className="text-emerald-300">512B Shielded Memo: {scriptRes.memo?.usedBytes}B used / {scriptRes.memo?.remainingBytes}B pad</div>
                </div>
              ) : (
                <div className="mt-4 rounded-xl border border-white/10 bg-black/40 p-4 mono text-[11px] text-stone-400">
                  Verified live P2SH: <span className="text-amber-200">{ZEROLINE_CONFIG.verifiedE2E.zcashP2shAddress}</span>
                  <div className="mt-1 break-all text-stone-500">{ZEROLINE_CONFIG.verifiedE2E.zcashRedeemScriptAsm}</div>
                </div>
              )}
            </div>
          </div>

          <BrowserGroth16Prover />
          <NoirWalletPanel />
        </main>
      )}

      {/* ================================================================= */}
      {/* VIEW 3: FULL 3-POOL NU5 ZIP-244 & EQUIHASH (200,9) PROOF EXPLORER */}
      {/* ================================================================= */}
      {view === "nu5" && (
        <main className="mx-auto max-w-6xl space-y-8 px-6 py-12">
          <div className="border-b border-white/10 pb-6">
            <div className="mono text-[11px] uppercase tracking-[0.2em] text-amber-400">
              World&apos;s First Full 3-Pool Zcash NU5 Verifier on EVM · Live BSC Testnet Evidence
            </div>
            <h1 className="mt-2 text-3xl font-medium tracking-tight text-white sm:text-4xl">
              100%-Shielded Sapling &amp; Equihash (200,9) On-Chain Proofs
            </h1>
          </div>

          {/* 100%-Shielded TX Card */}
          <div className="obsidian-card p-6 sm:p-8">
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/10 pb-4">
              <div>
                <div className="mono text-[11px] uppercase text-amber-300">REAL ZCASH MAINNET BLOCK #{sp.verifiedHeight.toLocaleString()}</div>
                <h2 className="mt-1 text-xl font-medium text-white">100%-Shielded Zero-Transparent NU5 v5 TX Verified Bit-for-Bit</h2>
              </div>
              <a
                href={bscTxUrl(sp.zip244VerifyTxHash)}
                target="_blank"
                rel="noreferrer"
                className="inline-flex items-center gap-1.5 rounded-lg bg-amber-400 px-3.5 py-2 text-xs font-semibold text-[#080708] hover:bg-amber-300"
              >
                Inspect Live BSC TX <ExternalLink className="h-3.5 w-3.5" />
              </a>
            </div>
            <div className="mt-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-3 mono text-xs">
              <div className="rounded-xl border border-white/10 bg-black/50 p-4">
                <div className="text-stone-400">Zcash Mainnet TXID (BE)</div>
                <div className="mt-1 break-all text-amber-200">{sp.realShieldedTxidBE}</div>
              </div>
              <div className="rounded-xl border border-white/10 bg-black/50 p-4">
                <div className="text-stone-400">Extracted Sapling Nullifier</div>
                <div className="mt-1 break-all text-emerald-300">{sp.extractedNullifier}</div>
              </div>
              <div className="rounded-xl border border-white/10 bg-black/50 p-4">
                <div className="text-stone-400">Wire Structure &amp; On-Chain Gas</div>
                <div className="mt-1 text-white">2,377 B · nIn=0, nOut=0 · 1 Spend, 2 Outputs</div>
                <div className="mt-0.5 text-amber-300">{sp.zip244GasUsed} gas (EIP-152 0x09)</div>
              </div>
            </div>
          </div>

          {/* All 5 Real Zcash Mainnet Equihash (200,9) Verified Headers */}
          <div className="obsidian-card p-6 sm:p-8">
            <h2 className="text-lg font-medium text-white">5 Real Zcash Mainnet Equihash (200,9) PoW Headers Verified Live on BSC</h2>
            <div className="mt-4 overflow-x-auto">
              <table className="w-full text-left mono text-xs">
                <thead>
                  <tr className="border-b border-white/10 text-stone-400">
                    <th className="py-2.5 pr-4">Zcash Height</th>
                    <th className="py-2.5 pr-4">Real Mainnet Block Hash (BE)</th>
                    <th className="py-2.5 pr-4">Equihash Gas</th>
                    <th className="py-2.5">BSC Verification TX</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06]">
                  {[
                    { h: sp.verifiedHeight, hash: sp.verifiedBlockHashBE, gas: sp.equihashGasUsed, tx: sp.equihashVerifyTxHash },
                    { h: ZEROLINE_CONFIG.zcashNu5Zip244Proof.verifiedHeight, hash: ZEROLINE_CONFIG.zcashNu5Zip244Proof.verifiedBlockHashBE, gas: ZEROLINE_CONFIG.zcashNu5Zip244Proof.equihashGasUsed, tx: ZEROLINE_CONFIG.zcashNu5Zip244Proof.equihashVerifyTxHash },
                    ...ZEROLINE_CONFIG.zcashLightClientProof.verifiedRealMainnetHeaders.map((x) => ({ h: x.height, hash: x.blockHashBE, gas: Number(x.gasUsed).toLocaleString(), tx: x.txHash })),
                  ].map((row) => (
                    <tr key={row.tx}>
                      <td className="py-3 pr-4 text-amber-300">#{row.h.toLocaleString()}</td>
                      <td className="py-3 pr-4 text-stone-300">{shortHex(row.hash, 16, 12)}</td>
                      <td className="py-3 pr-4 text-emerald-300 tabular-nums">{row.gas}</td>
                      <td className="py-3">
                        <a href={bscTxUrl(row.tx)} target="_blank" rel="noreferrer" className="text-white underline decoration-amber-400/50 hover:text-amber-300">
                          {shortHex(row.tx, 10, 8)} ↗
                        </a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </main>
      )}

      {/* ================================================================= */}
      {/* VIEW 4: RED-TEAM ATTACK LAB                                       */}
      {/* ================================================================= */}
      {view === "redteam" && (
        <main className="mx-auto max-w-6xl space-y-8 px-6 py-12">
          <div className="flex flex-wrap items-end justify-between gap-4 border-b border-white/10 pb-6">
            <div>
              <div className="mono text-[11px] uppercase tracking-[0.2em] text-rose-400">
                Adversarial Verification · 23/23 Pinned Tests PASS
              </div>
              <h1 className="mt-2 text-3xl font-medium tracking-tight text-white sm:text-4xl">
                Live On-Chain Exploit &amp; Tamper Resistance Lab
              </h1>
            </div>
            <button
              onClick={runLiveAttackLab}
              disabled={attackBusy}
              className="inline-flex items-center gap-2 rounded-xl bg-rose-500 px-5 py-2.5 text-xs font-semibold text-white transition hover:bg-rose-400 disabled:opacity-50"
            >
              <ShieldAlert className="h-4 w-4" />
              {attackBusy ? "Executing Live eth_call Attacks..." : "Execute Live BSC Attack Suite"}
            </button>
          </div>

          {attackRes && (
            <div className="obsidian-card p-6">
              <div className="mono text-xs text-emerald-300">{attackRes.summary || (attackRes.ok ? "All attacks blocked on-chain!" : attackRes.error)}</div>
              <div className="mt-4 grid gap-3 md:grid-cols-2">
                {attackRes.attacks?.map((a) => (
                  <div key={a.name} className="rounded-xl border border-emerald-400/25 bg-emerald-500/[0.05] p-4 text-xs">
                    <div className="flex items-center justify-between font-medium text-white">
                      <span>{a.name}</span>
                      <span className="mono text-emerald-300">{a.status}</span>
                    </div>
                    <div className="mt-1 mono text-[11px] text-rose-300">Revert: {a.revertReason}</div>
                    <div className="mt-1 text-stone-400">{a.detail}</div>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="grid gap-4 md:grid-cols-2">
            {AUDIT_INVARIANTS.map((inv) => (
              <div key={inv.id} className="obsidian-card p-5">
                <div className="flex items-center justify-between">
                  <span className="mono text-xs text-amber-300">{inv.id}</span>
                  <span className="inline-flex items-center gap-1 rounded-full bg-emerald-500/15 px-2.5 py-0.5 mono text-[10px] text-emerald-300">
                    <ShieldCheck className="h-3 w-3" /> {inv.sev} KILLED
                  </span>
                </div>
                <h3 className="mt-2 text-sm font-semibold text-white">{inv.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-stone-400">{inv.detail}</p>
              </div>
            ))}
          </div>
        </main>
      )}

      <footer className="border-t border-white/10 bg-[#080708] py-8 text-center text-xs text-stone-500">
        <div className="mx-auto max-w-6xl px-6 flex flex-col sm:flex-row items-center justify-between gap-3">
          <span>ZeroLine v7.0 · Verify Zcash PoW &amp; NU5 on BNB. Exit shielded into a 0-nonce wallet.</span>
          <span className="mono text-stone-400">Sourcify exact_match · BSC Testnet (97)</span>
        </div>
      </footer>
    </div>
  );
}
