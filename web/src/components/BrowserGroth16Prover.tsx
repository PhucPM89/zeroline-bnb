"use client";

import React, { useState } from "react";
import { CheckCircle2, Cpu, Lock, RefreshCw, ShieldCheck } from "lucide-react";
import { ZEROLINE_CONFIG, shortHex } from "@/lib/zeroline";

interface ProverResult {
  ok: boolean;
  proveMs?: number;
  localVerifyOk?: boolean;
  onChainEcPairingValid?: boolean;
  hijackedRecipientValid?: boolean | null;
  nullifierHash?: string;
  stateRoot?: string;
  pAPreview?: string;
  error?: string;
}

export default function BrowserGroth16Prover() {
  const [busy, setBusy] = useState<boolean>(false);
  const [stage, setStage] = useState<string>("");
  const [res, setRes] = useState<ProverResult | null>(null);

  const runLocalBrowserProve = async () => {
    setBusy(true);
    setRes(null);
    setStage("Generating private (nullifier, secret) in browser RAM (never leaves device)…");

    try {
      const [{ poseidon2, poseidon3 }, snarkjs] = await Promise.all([
        import("poseidon-lite"),
        import("snarkjs"),
      ]);

      const rand248 = () => {
        const b = new Uint8Array(31);
        crypto.getRandomValues(b);
        return BigInt("0x" + Array.from(b, (x) => x.toString(16).padStart(2, "0")).join(""));
      };

      const nullifier = rand248();
      const secret = rand248();
      const tranche = 2_000_000_000_000_000n; // 0.002 tBNB
      const fee = 100_000_000_000_000n;
      const recipient = "0x18E84922f693e51207280eE351788dD2264CFCc7";
      const relayer = "0xC98302d93a5F851bC31aFC75877432774B9938fF";
      const domain = BigInt(ZEROLINE_CONFIG.domain);

      // ZeroLine v3.0 On-Chain Leaf Binding: leaf = Poseidon3(Poseidon2(nullifier, secret), tranche, domain)
      const preCommitment = poseidon2([nullifier, secret]);
      const leaf = poseidon3([preCommitment, tranche, domain]);
      const nullifierHash = poseidon2([nullifier, domain]);

      const levels = ZEROLINE_CONFIG.treeLevels;
      const zeros: bigint[] = [];
      let cur = 0n;
      for (let i = 0; i < levels; i++) {
        zeros.push(cur);
        cur = poseidon2([cur, cur]);
      }
      let root = leaf;
      for (let i = 0; i < levels; i++) {
        root = poseidon2([root, zeros[i]]);
      }

      setStage("Running real BN254 Groth16 Depth-12 WASM prover locally in your browser (~2s)…");
      const t0 = performance.now();
      const { proof, publicSignals } = await snarkjs.groth16.fullProve(
        {
          stateRoot: root.toString(),
          aspRoot: root.toString(),
          nullifierHash: nullifierHash.toString(),
          recipient: BigInt(recipient).toString(),
          relayer: BigInt(relayer).toString(),
          fee: fee.toString(),
          denomination: tranche.toString(),
          domain: domain.toString(),
          requireAsp: 1,
          nullifier: nullifier.toString(),
          secret: secret.toString(),
          statePathElements: zeros.map((x) => x.toString()),
          statePathIndices: Array(levels).fill(0),
          aspPathElements: zeros.map((x) => x.toString()),
          aspPathIndices: Array(levels).fill(0),
        },
        "/zk/ZeroLineWithdraw.wasm",
        "/zk/ZeroLineWithdraw_final.zkey"
      );
      const proveMs = Math.round(performance.now() - t0);

      setStage("Verifying locally against verification_key.json & live on BSC Testnet ecPairing (0x08)…");
      const vkey = await fetch("/zk/verification_key.json").then((r) => r.json());
      const localVerifyOk = await (
        snarkjs.groth16 as unknown as {
          verify: (vk: unknown, pub: string[], prf: unknown) => Promise<boolean>;
        }
      ).verify(vkey, publicSignals, proof);

      // Send ONLY public proof (pA, pB, pC, pubSignals) — ZERO private witness leaves the browser!
      const pA = [proof.pi_a[0], proof.pi_a[1]];
      const pB = [
        [proof.pi_b[0][1], proof.pi_b[0][0]],
        [proof.pi_b[1][1], proof.pi_b[1][0]],
      ];
      const pC = [proof.pi_c[0], proof.pi_c[1]];

      const verifyResp = await fetch("/api/verify-proof", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          pA,
          pB,
          pC,
          pubSignals: publicSignals,
          hijackRecipient: "0x000000000000000000000000000000000000dEaD",
        }),
      });
      const verifyRes = await verifyResp.json();
      if (!verifyResp.ok || !verifyRes.ok) {
        throw new Error(verifyRes?.error || `On-chain verifier HTTP ${verifyResp.status}`);
      }

      setRes({
        ok: true,
        proveMs,
        localVerifyOk: Boolean(localVerifyOk),
        onChainEcPairingValid: Boolean(verifyRes.onChainEcPairingValid),
        hijackedRecipientValid: verifyRes.hijackedRecipientValid,
        nullifierHash: nullifierHash.toString(),
        stateRoot: root.toString(),
        pAPreview: `${proof.pi_a[0].slice(0, 16)}…`,
      });
    } catch (e: unknown) {
      setRes({ ok: false, error: e instanceof Error ? e.message : String(e) });
    } finally {
      setBusy(false);
      setStage("");
    }
  };

  return (
    <div className="rounded-2xl border border-cyan-500/35 bg-[#0e121b] p-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl border border-cyan-400/35 bg-cyan-500/15">
            <Cpu className="h-5 w-5 text-cyan-300" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-white">
                True Client-Side In-Browser BN254 Groth16 WASM Prover
              </h3>
              <span className="rounded-full border border-emerald-400/35 bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-emerald-300">
                0 Bytes Private Witness Sent To Server
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Generates private <code className="text-amber-300">(nullifier, secret)</code> inside your browser RAM, computes
              a real <code className="text-cyan-300">14,125-constraint Depth-12</code> Groth16 proof via{" "}
              <code className="text-white">/zk/ZeroLineWithdraw.wasm</code>, and checks ONLY public{" "}
              <code className="text-emerald-300">(pA, pB, pC)</code> live on BSC Testnet{" "}
              <code className="text-cyan-200">{shortHex(ZEROLINE_CONFIG.contracts.groth16Verifier, 6, 4)}</code>!
            </p>
          </div>
        </div>

        <button
          type="button"
          onClick={runLocalBrowserProve}
          disabled={busy}
          className="inline-flex items-center gap-2 rounded-xl bg-cyan-400 px-4 py-2.5 text-xs font-bold text-slate-950 transition hover:bg-cyan-300 disabled:opacity-60"
        >
          {busy ? (
            <>
              <RefreshCw className="h-3.5 w-3.5 animate-spin" />
              Proving in Browser WASM…
            </>
          ) : (
            <>
              <Lock className="h-3.5 w-3.5" />
              Prove Locally in Browser &amp; Verify On-Chain
            </>
          )}
        </button>
      </div>

      {stage && <div className="mt-3 font-mono text-xs text-cyan-300">{stage}</div>}

      {res && (
        <div
          className={`mt-4 rounded-xl border p-4 font-mono text-xs ${
            res.ok
              ? "border-emerald-500/40 bg-emerald-950/20 text-emerald-100"
              : "border-rose-500/40 bg-rose-950/20 text-rose-200"
          }`}
        >
          {res.ok ? (
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 font-sans">
                <span className="flex items-center gap-1.5 font-bold text-emerald-300">
                  <ShieldCheck className="h-4 w-4" /> Client-Side Browser Groth16 Proof Verified On BSC Testnet!
                </span>
                <span className="rounded bg-cyan-500/20 px-2 py-0.5 font-mono text-[11px] text-cyan-200">
                  Browser WASM Time: {res.proveMs} ms
                </span>
              </div>
              <div className="grid gap-2 sm:grid-cols-3 text-[11px]">
                <div className="rounded-lg bg-[#07090e]/90 p-2.5">
                  <div className="text-slate-400">Local WASM vKey Check</div>
                  <div className="mt-0.5 font-bold text-emerald-400">
                    {res.localVerifyOk ? "PASS (true)" : "FAIL"}
                  </div>
                </div>
                <div className="rounded-lg bg-[#07090e]/90 p-2.5">
                  <div className="text-slate-400">BSC ecPairing (0x08) Honest</div>
                  <div className="mt-0.5 font-bold text-emerald-400">
                    {res.onChainEcPairingValid ? "VALID (true)" : "INVALID"}
                  </div>
                </div>
                <div className="rounded-lg bg-[#07090e]/90 p-2.5">
                  <div className="text-slate-400">MEV Hijacked Recipient</div>
                  <div className="mt-0.5 font-bold text-rose-400">
                    {res.hijackedRecipientValid === false ? "BLOCKED (false)" : String(res.hijackedRecipientValid)}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1.5 text-[11px] text-slate-300">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" />
                Proof pA[0]: <span className="text-amber-300">{res.pAPreview}</span> · Private witness stayed 100% in browser RAM!
              </div>
            </div>
          ) : (
            <div>Error: {res.error}</div>
          )}
        </div>
      )}
    </div>
  );
}
