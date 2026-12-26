import { NextRequest, NextResponse } from "next/server";
import path from "node:path";
import { ethers } from "ethers";
import { VAULT_ABI, ZEROLINE_CONFIG, bscTxUrl } from "@/lib/zeroline";
import { buildZcashHtlcP2sh, encodeZeroLineShieldedMemo, sha256Bytes, toHex } from "@/lib/zcashScript";

export const dynamic = "force-dynamic";
export const maxDuration = 60;

const TREE_LEVELS = ZEROLINE_CONFIG.treeLevels;
const DEPLOY_BLOCK = 150702000; // Updated on v4.0 deploy (ZeroLineVault v4.0)

let lastRunMs = 0;
let inFlightSettle = false;

class PoseidonMerkleTree {
  levels: number;
  leaves: bigint[] = [];
  zeros: bigint[] = [];
  hash2: (a: bigint, b: bigint) => bigint;

  constructor(levels: number, hash2: (a: bigint, b: bigint) => bigint) {
    this.levels = levels;
    this.hash2 = hash2;
    let cur = 0n;
    for (let i = 0; i < levels; i++) {
      this.zeros.push(cur);
      cur = this.hash2(cur, cur);
    }
  }
  insert(leaf: bigint) {
    this.leaves.push(leaf);
  }
  getProof(index: number) {
    const pathElements: bigint[] = [];
    const pathIndices: number[] = [];
    let layer = [...this.leaves];
    let idx = index;
    for (let lvl = 0; lvl < this.levels; lvl++) {
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      pathElements.push(siblingIdx < layer.length ? layer[siblingIdx] : this.zeros[lvl]);
      pathIndices.push(isRight ? 1 : 0);
      const nextLayer: bigint[] = [];
      const count = Math.ceil(Math.max(layer.length, 1) / 2);
      for (let i = 0; i < count; i++) {
        const l = i * 2 < layer.length ? layer[i * 2] : this.zeros[lvl];
        const r = i * 2 + 1 < layer.length ? layer[i * 2 + 1] : this.zeros[lvl];
        nextLayer.push(this.hash2(l, r));
      }
      layer = nextLayer;
      idx = Math.floor(idx / 2);
    }
    return { root: layer[0] ?? this.zeros[this.levels - 1], pathElements, pathIndices };
  }
  getRoot() {
    return this.getProof(0).root;
  }
}

const LOG_RPCS = [
  "https://bsc-testnet-rpc.publicnode.com",
  "https://data-seed-prebsc-2-s1.bnbchain.org:8545",
  "https://data-seed-prebsc-1-s1.bnbchain.org:8545",
];

// Round-6 HIGH-1 FIX: Explicit ASP Screening Policy — NEVER blindly re-whitelist denied/sanctioned leaves or addresses!
function getAspDenylists(): { deniedLeaves: Set<string>; deniedAddresses: Set<string> } {
  const deniedLeaves = new Set(
    (process.env.ZEROLINE_DENIED_LEAVES || "")
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean)
  );
  const deniedAddresses = new Set(
    (process.env.ZEROLINE_DENIED_ADDRESSES || "0x000000000000000000000000000000000000dead")
      .split(",")
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean)
  );
  return { deniedLeaves, deniedAddresses };
}

interface SyncedLeafRecord {
  leaf: bigint;
  originAddress: string;
}

function sanitizeApiError(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  const cleaned = raw
    .replace(/https?:\/\/[^\s"'`)]+/gi, "[rpc-endpoint]")
    .replace(/[a-fA-F0-9]{64}/g, "[hex-redacted]");
  return cleaned.length > 260 ? cleaned.slice(0, 260) + "…" : cleaned;
}

function isAllowedPostOrigin(req: NextRequest): boolean {
  const origin = req.headers.get("origin");
  if (!origin) return true;
  const host = req.headers.get("host") || "";
  try {
    const parsed = new URL(origin);
    if (parsed.host === host) return true;
    if (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1") return true;
    if (parsed.hostname === "zeroline-bnb.vercel.app" || parsed.hostname.endsWith(".vercel.app")) return true;
    return false;
  } catch {
    return false;
  }
}

async function fetchOrderedLeaves(vault: ethers.Contract): Promise<SyncedLeafRecord[]> {
  const count = Number(await vault.nextLeafIndex());
  if (count === 0) return [];
  const iface = new ethers.Interface(VAULT_ABI);
  const tDirect = iface.getEvent("DirectShieldedDeposit")!.topicHash;
  const tAtomic = iface.getEvent("AtomicSettledToPool")!.topicHash;
  const tLockCreated = iface.getEvent("AtomicLockCreated")!.topicHash;

  for (const rpc of LOG_RPCS) {
    const logProvider = new ethers.JsonRpcProvider(rpc, 97, { staticNetwork: true });
    try {
      // Round-6 MED-2 + Round-7 MED-4 FIX: Scan backwards including AtomicLockCreated so ASP screening
      // checks BOTH direct depositors AND atomic lock makers!
      const latest = await logProvider.getBlockNumber();
      const dedup = new Map<number, { leaf: bigint; originAddress: string; lockId?: string }>();
      const lockMakerById = new Map<string, string>();
      const ranges: Array<[number, number]> = [];
      for (let to = latest; to >= DEPLOY_BLOCK; to -= 4000) {
        ranges.push([Math.max(DEPLOY_BLOCK, to - 3999), to]);
      }
      for (let i = 0; i < ranges.length; i += 4) {
        const batch = ranges.slice(i, i + 4);
        const batchLogs = await Promise.all(
          batch.map(([fromBlock, toBlock]) =>
            logProvider.getLogs({
              address: ZEROLINE_CONFIG.contracts.zeroLineVault,
              fromBlock,
              toBlock,
              topics: [[tDirect, tAtomic, tLockCreated]],
            })
          )
        );
        for (const logs of batchLogs) {
          for (const log of logs) {
            const parsed = iface.parseLog(log);
            if (!parsed) continue;
            if (parsed.name === "AtomicLockCreated") {
              lockMakerById.set(String(parsed.args.lockId), String(parsed.args.maker || "").toLowerCase());
              continue;
            }
            if (parsed.name === "DirectShieldedDeposit") {
              dedup.set(Number(parsed.args.leafIndex), {
                leaf: BigInt(parsed.args.leaf),
                originAddress: String(parsed.args.depositor || "").toLowerCase(),
              });
            } else if (parsed.name === "AtomicSettledToPool") {
              const lid = String(parsed.args.lockId);
              dedup.set(Number(parsed.args.leafIndex), {
                leaf: BigInt(parsed.args.leaf),
                originAddress: lockMakerById.get(lid) || "",
                lockId: lid,
              });
            }
          }
        }
        const allMakersResolved = Array.from(dedup.values()).every(
          (r) => !r.lockId || lockMakerById.has(r.lockId)
        );
        if (dedup.size >= count && allMakersResolved) break;
      }
      if (dedup.size === count) {
        const ordered: SyncedLeafRecord[] = [];
        let contiguous = true;
        for (let idx = 0; idx < count; idx++) {
          const lv = dedup.get(idx);
          if (lv === undefined) {
            contiguous = false;
            break;
          }
          const resolvedOrigin = lv.originAddress || (lv.lockId ? lockMakerById.get(lv.lockId) || "" : "");
          ordered.push({ leaf: lv.leaf, originAddress: resolvedOrigin });
        }
        if (contiguous) return ordered;
      }
    } catch {
      // Try next BSC Testnet RPC endpoint
    } finally {
      logProvider.destroy();
    }
  }
  throw new Error("Unable to sync Merkle leaves from BSC Testnet RPCs (rate-limited).");
}

export async function POST(req: NextRequest) {
  let acquiredLock = false;
  let provider: ethers.JsonRpcProvider | null = null;
  try {
    if (!isAllowedPostOrigin(req)) {
      return NextResponse.json({ ok: false, error: "Forbidden cross-origin request." }, { status: 403 });
    }
    const rawKey = (process.env.RELAYER_PRIVATE_KEY || process.env.DEPLOYER_PRIVATE_KEY || "").trim();
    if (!rawKey) {
      return NextResponse.json({ ok: false, error: "Relayer key not configured on deployment." }, { status: 503 });
    }
    if (inFlightSettle) {
      return NextResponse.json(
        { ok: false, error: "A live Groth16 settlement is currently in flight — please retry in 10s." },
        { status: 429 }
      );
    }
    const now = Date.now();
    if (now - lastRunMs < 35_000) {
      const waitSec = Math.ceil((35_000 - (now - lastRunMs)) / 1000);
      return NextResponse.json(
        { ok: false, error: `Cooldown active — please wait ${waitSec}s before next live Groth16 settlement.` },
        { status: 429 }
      );
    }

    let body: Record<string, unknown>;
    try {
      body = (await req.json()) as Record<string, unknown>;
    } catch {
      return NextResponse.json({ ok: false, error: "Invalid JSON request body." }, { status: 400 });
    }
    const recipientInput = String(body?.recipientAddress || "").trim();
    let freshWallet: { address: string; wasAutoGenerated: boolean } = { address: "", wasAutoGenerated: false };
    if (recipientInput) {
      if (!ethers.isAddress(recipientInput) || recipientInput === ethers.ZeroAddress) {
        return NextResponse.json({ ok: false, error: "Invalid BSC recipient address (0x...)." }, { status: 400 });
      }
      freshWallet = { address: ethers.getAddress(recipientInput), wasAutoGenerated: false };
    } else {
      const w = ethers.Wallet.createRandom();
      freshWallet = { address: w.address, wasAutoGenerated: true };
    }

    acquiredLock = true;
    inFlightSettle = true;
    lastRunMs = now;

    provider = new ethers.JsonRpcProvider(ZEROLINE_CONFIG.rpcUrl, 97, { staticNetwork: true });
    const relayerWallet = new ethers.Wallet(rawKey, provider);
    const vault = new ethers.Contract(ZEROLINE_CONFIG.contracts.zeroLineVault, VAULT_ABI, relayerWallet);

    const { buildPoseidon } = await import("circomlibjs");
    const snarkjs = await import("snarkjs");
    const poseidon = await buildPoseidon();
    const F = poseidon.F;
    const hash2 = (a: bigint, b: bigint) => BigInt(F.toObject(poseidon([a, b])));
    const hash3 = (a: bigint, b: bigint, c: bigint) => BigInt(F.toObject(poseidon([a, b, c])));

    // Sync live on-chain Merkle tree leaves & screen ASP tree against explicit compliance denylist!
    const existingRecords = await fetchOrderedLeaves(vault);
    const { deniedLeaves, deniedAddresses } = getAspDenylists();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    for (const rec of existingRecords) {
      stateTree.insert(rec.leaf);
      const isDenied =
        deniedLeaves.has(rec.leaf.toString()) ||
        (rec.originAddress !== "" && deniedAddresses.has(rec.originAddress));
      if (!isDenied) {
        aspTree.insert(rec.leaf);
      }
    }

    const tranche = ethers.parseEther("0.002");
    const relayerFee = ethers.parseEther("0.0001");
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const nowSec = Math.floor(Date.now() / 1000);
    const zecTimelock = nowSec + 7200;
    const bnbTimelock = nowSec + 3600;

    const makerPkh = "0x" + toHex(sha256Bytes(Buffer.from("zeroline-live-maker"))).slice(0, 40);
    const refundPkh = "0x" + toHex(sha256Bytes(Buffer.from("zeroline-live-refund-" + nowSec))).slice(0, 40);
    const zcashHtlc = buildZcashHtlcP2sh({
      hashlockHex: hashlock,
      makerPubKeyHashHex: makerPkh,
      refundPubKeyHashHex: refundPkh,
      locktimeUnix: zecTimelock,
      network: "mainnet",
    });

    const domain = BigInt(await vault.domain());
    const nullifier = BigInt("0x" + toHex(ethers.randomBytes(31)));
    const secret = BigInt("0x" + toHex(ethers.randomBytes(31)));
    const preCommitment = hash2(nullifier, secret);
    const leaf = hash3(preCommitment, tranche, domain);
    const zcashMemo = encodeZeroLineShieldedMemo({
      bscChainId: 97,
      vaultAddress: ZEROLINE_CONFIG.contracts.zeroLineVault,
      trancheWei: tranche.toString(),
      preCommitmentHex: "0x" + preCommitment.toString(16).padStart(64, "0"),
      hashlockHex: hashlock,
      zecTimelockUnix: zecTimelock,
      bnbTimelockUnix: bnbTimelock,
    });

    const iface = new ethers.Interface(VAULT_ABI);
    const relayerSettlementTip = ethers.parseEther("0.0002");

    // 1. Maker creates v4.0 Atomic Lock (ON-CHAIN canonical OP_SIZE 32 P2SH + asymmetric timelock + 0-BNB relayer tip!)
    const txLock = await vault.createAtomicLock(
      hashlock,
      preCommitment,
      3600,
      makerPkh,
      refundPkh,
      zecTimelock,
      relayerSettlementTip,
      { value: tranche + relayerSettlementTip }
    );
    const rcptLock = await txLock.wait();
    let lockId = 0;
    for (const log of rcptLock?.logs ?? []) {
      try {
        const p = iface.parseLog(log);
        if (p?.name === "AtomicLockCreated") {
          lockId = Number(p.args.lockId);
          break;
        }
      } catch {}
    }
    if (!lockId) throw new Error("Failed to parse lockId from AtomicLockCreated receipt");

    // 2. Settle preimage via EVM sha256(0x02) -> inserts on-chain-bound leaf into Depth-12 tree
    const txSettle = await vault.settleAtomicToPool(lockId, preimage);
    const rcptSettle = await txSettle.wait();
    let newLeafIndex = -1;
    for (const log of rcptSettle?.logs ?? []) {
      try {
        const p = iface.parseLog(log);
        if (p?.name === "AtomicSettledToPool") {
          newLeafIndex = Number(p.args.leafIndex);
          break;
        }
      } catch {}
    }
    if (newLeafIndex < 0) throw new Error("Failed to parse leafIndex from AtomicSettledToPool receipt");

    // Round-3 HIGH-3 FIX: Verify via `isKnownStateRoot` (256-root ring buffer!) instead of strict equality
    // with `getLatestStateRoot()`, so concurrent deposits NEVER abort and strand ephemeral 0.002 tBNB!
    const rebuildTrees = (records: SyncedLeafRecord[]) => {
      stateTree.leaves.length = 0;
      aspTree.leaves.length = 0;
      for (const rec of records) {
        stateTree.insert(rec.leaf);
        const isDenied =
          deniedLeaves.has(rec.leaf.toString()) ||
          (rec.originAddress !== "" && deniedAddresses.has(rec.originAddress));
        if (!isDenied) aspTree.insert(rec.leaf);
      }
    };
    if (newLeafIndex !== stateTree.leaves.length) {
      rebuildTrees(await fetchOrderedLeaves(vault));
    } else {
      stateTree.insert(leaf);
      aspTree.insert(leaf);
    }
    const rootKnown = Boolean(await vault.isKnownStateRoot(stateTree.getRoot()));
    if (!rootKnown) {
      rebuildTrees(await fetchOrderedLeaves(vault));
    }

    // 3. ASP publishes updated clean Association Set root
    const txAsp = await vault.publishAspRoot(aspTree.getRoot(), `ipfs://zeroline-asp-v3-leaf-${newLeafIndex}`);
    await txAsp.wait();

    // 4. Generate REAL Dual-Root Groth16 ZK-SNARK proof (Depth-12, 9 public signals)
    // Round-8 FIX: Look up `leaf` index INSIDE `aspTree` explicitly (not `stateTree`'s `newLeafIndex`)
    // so excluding a denied leaf from `aspTree` NEVER shifts or corrupts clean users' ASP Merkle proofs!
    const stateProof = stateTree.getProof(newLeafIndex);
    const aspLeafIndex = aspTree.leaves.indexOf(leaf);
    if (aspLeafIndex < 0) {
      throw new Error("Settled leaf is excluded by ASP compliance policy");
    }
    const aspProof = aspTree.getProof(aspLeafIndex);
    const nullifierHash = hash2(nullifier, domain);

    const wasmPath = path.join(process.cwd(), "public/zk/ZeroLineWithdraw.wasm");
    const zkeyPath = path.join(process.cwd(), "public/zk/ZeroLineWithdraw_final.zkey");

    const tProve0 = Date.now();
    const { proof } = await snarkjs.groth16.fullProve(
      {
        stateRoot: stateProof.root.toString(),
        aspRoot: aspProof.root.toString(),
        nullifierHash: nullifierHash.toString(),
        recipient: BigInt(freshWallet.address).toString(),
        relayer: BigInt(relayerWallet.address).toString(),
        fee: relayerFee.toString(),
        denomination: tranche.toString(),
        domain: domain.toString(),
        requireAsp: 1,
        nullifier: nullifier.toString(),
        secret: secret.toString(),
        statePathElements: stateProof.pathElements.map((x) => x.toString()),
        statePathIndices: stateProof.pathIndices,
        aspPathElements: aspProof.pathElements.map((x) => x.toString()),
        aspPathIndices: aspProof.pathIndices,
      },
      wasmPath,
      zkeyPath
    );
    const proveMs = Date.now() - tProve0;

    const pA: [bigint, bigint] = [BigInt(proof.pi_a[0]), BigInt(proof.pi_a[1])];
    const pB: [[bigint, bigint], [bigint, bigint]] = [
      [BigInt(proof.pi_b[0][1]), BigInt(proof.pi_b[0][0])],
      [BigInt(proof.pi_b[1][1]), BigInt(proof.pi_b[1][0])],
    ];
    const pC: [bigint, bigint] = [BigInt(proof.pi_c[0]), BigInt(proof.pi_c[1])];

    // 5. Verify Groth16 proof on-chain via BN254 ecPairing (0x08) & deliver Cold-Start Gas!
    const txWithdraw = await vault.withdrawShielded(
      pA,
      pB,
      pC,
      stateProof.root,
      aspProof.root,
      nullifierHash,
      freshWallet.address,
      relayerWallet.address,
      relayerFee,
      tranche
    );
    const rcptW = await txWithdraw.wait();

    return NextResponse.json({
      ok: true,
      lockId,
      leafIndex: newLeafIndex,
      anonymitySetSize: newLeafIndex + 1,
      recipient: freshWallet.address,
      wasAutoGeneratedWallet: freshWallet.wasAutoGenerated,
      netDeliveredTbnb: "0.0019",
      groth16ProveMs: proveMs,
      withdrawGasUsed: rcptW?.gasUsed?.toString() ?? null,
      zcashP2shAddress: zcashHtlc.p2shAddress,
      zcashRedeemScriptAsm: zcashHtlc.asm,
      zcashMemoBytes: zcashMemo.usedBytes,
      hashlock,
      nullifierHash: nullifierHash.toString(),
      steps: [
        {
          step: `1. Maker-Blind Atomic Lock #${lockId} (0.002 tBNB)`,
          txHash: txLock.hash,
          url: bscTxUrl(txLock.hash),
          detail: `Bound to Zcash OP_SHA256 P2SH ${zcashHtlc.p2shAddress} (0 plaintext recipient)`,
        },
        {
          step: `2. Atomic Preimage Settlement -> Leaf #${newLeafIndex}`,
          txHash: txSettle.hash,
          url: bscTxUrl(txSettle.hash),
          detail: "EVM sha256(0x02) verified & inserted Poseidon leaf into on-chain Merkle tree",
        },
        {
          step: "3. Privacy Pools ASP Root Published",
          txHash: txAsp.hash,
          url: bscTxUrl(txAsp.hash),
          detail: `Updated clean Association Set (anonymity set = ${newLeafIndex + 1} leaves)`,
        },
        {
          step: `4. BN254 Groth16 ZK Withdrawal (${proveMs}ms prove · ${rcptW?.gasUsed} gas)`,
          txHash: txWithdraw.hash,
          url: bscTxUrl(txWithdraw.hash),
          detail: `Delivered 0.0019 tBNB Cold-Start Gas to ${freshWallet.address} via ecPairing (0x08)`,
        },
      ],
    });
  } catch (err: unknown) {
    return NextResponse.json({ ok: false, error: sanitizeApiError(err) }, { status: 500 });
  } finally {
    if (provider) provider.destroy();
    if (acquiredLock) inFlightSettle = false;
  }
}
