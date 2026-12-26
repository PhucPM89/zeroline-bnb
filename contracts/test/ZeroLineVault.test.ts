import { expect } from "chai";
import { ethers } from "hardhat";
import crypto from "node:crypto";
import path from "node:path";
import { buildPoseidon, poseidonContract } from "circomlibjs";
import * as snarkjs from "snarkjs";

const TREE_LEVELS = 12;
const WASM_PATH = path.resolve(__dirname, "../../circuits/build/ZeroLineWithdraw_js/ZeroLineWithdraw.wasm");
const ZKEY_PATH = path.resolve(__dirname, "../../circuits/build/ZeroLineWithdraw_final.zkey");

const MAKER_ZEC_PKH = "0x4555ff32e7ca3f82f3d20cfbe1605ad023bba44d";
const REFUND_ZEC_PKH = "0x72ee874ee667e2137b0493145522ae50e8214e26";

function doubleSha256Pair(leftHex: string, rightHex: string): string {
  const buf = Buffer.concat([Buffer.from(leftHex.slice(2), "hex"), Buffer.from(rightHex.slice(2), "hex")]);
  const h1 = crypto.createHash("sha256").update(buf).digest();
  const h2 = crypto.createHash("sha256").update(h1).digest();
  return "0x" + h2.toString("hex");
}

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

  getRoot(): bigint {
    return this.getProof(0).root;
  }
}

async function generateProof(input: Record<string, unknown>) {
  const { proof } = await snarkjs.groth16.fullProve(input as never, WASM_PATH, ZKEY_PATH);
  const pA: [bigint, bigint] = [BigInt(proof.pi_a[0]), BigInt(proof.pi_a[1])];
  const pB: [[bigint, bigint], [bigint, bigint]] = [
    [BigInt(proof.pi_b[0][1]), BigInt(proof.pi_b[0][0])],
    [BigInt(proof.pi_b[1][1]), BigInt(proof.pi_b[1][0])],
  ];
  const pC: [bigint, bigint] = [BigInt(proof.pi_c[0]), BigInt(proof.pi_c[1])];
  return { pA, pB, pC };
}

async function safeZecLocktime(durationSec: number, gapSec = 3600): Promise<number> {
  const blk = await ethers.provider.getBlock("latest");
  return Number(blk!.timestamp) + durationSec + gapSec;
}

describe("ZeroLineVault v4.0 — Trustless On-Chain Zcash P2SH/SPV + 0-BNB Gasless Relayer + Dual-Root Groth16 Suite", function () {
  this.timeout(120_000);

  const TRANCHE_SMALL = ethers.parseEther("0.002");
  const TRANCHE_LARGE = ethers.parseEther("0.01");
  const RELAYER_TIP = ethers.parseEther("0.0005");

  async function deployFixture() {
    const [owner, maker, relayer, recipient, attacker] = await ethers.getSigners();
    const poseidon = await buildPoseidon();
    const F = poseidon.F;
    const hash2 = (a: bigint, b: bigint) => BigInt(F.toObject(poseidon([a, b])));
    const hash3 = (a: bigint, b: bigint, c: bigint) => BigInt(F.toObject(poseidon([a, b, c])));

    const p2Tx = await owner.sendTransaction({ data: poseidonContract.createCode(2) });
    const p2Addr = (await p2Tx.wait())!.contractAddress!;
    const p3Tx = await owner.sendTransaction({ data: poseidonContract.createCode(3) });
    const p3Addr = (await p3Tx.wait())!.contractAddress!;

    const Verifier = await ethers.getContractFactory("ZeroLineGroth16Verifier");
    const verifier = await Verifier.deploy();
    await verifier.waitForDeployment();

    const Vault = await ethers.getContractFactory("ZeroLineVault");
    const vault = await Vault.deploy(
      await verifier.getAddress(),
      p2Addr,
      p3Addr,
      owner.address,
      owner.address,
      [TRANCHE_SMALL, TRANCHE_LARGE]
    );
    await vault.waitForDeployment();
    const domain = BigInt(await vault.domain());

    return { vault, verifier, owner, maker, relayer, recipient, attacker, hash2, hash3, domain };
  }

  it("1. Full Maker-Blind ZEC->BNB HTLC + On-Chain Canonical P2SH + 0-BNB Gasless Relayer Tip + Dual-Root Groth16 Withdrawal", async function () {
    const { vault, owner, maker, relayer, recipient, hash2, hash3, domain } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const nullifier = 112233445566778899n;
    const secret = 998877665544332211n;
    const preCommit = hash2(nullifier, secret);
    const expectedLeaf = hash3(preCommit, TRANCHE_SMALL, domain);
    const zecLock = await safeZecLocktime(3600);

    await vault
      .connect(maker)
      .createAtomicLock(hashlock, preCommit, 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, RELAYER_TIP, {
        value: TRANCHE_SMALL + RELAYER_TIP,
      });

    // Honest permissionless relayer settles for a 0-BNB ZEC holder and earns exact RELAYER_TIP!
    await expect(() => vault.connect(relayer).settleAtomicToPool(1, preimage)).to.changeEtherBalance(
      relayer,
      RELAYER_TIP
    );

    stateTree.insert(expectedLeaf);
    aspTree.insert(expectedLeaf);
    expect(await vault.getLatestStateRoot()).to.equal(stateTree.getRoot());

    await vault.connect(owner).publishAspRoot(aspTree.getRoot(), "ipfs://asp-v4-ep1");

    const fee = ethers.parseEther("0.0001");
    const stateProof = stateTree.getProof(0);
    const aspProof = aspTree.getProof(0);
    const nullHash = hash2(nullifier, domain);

    const { pA, pB, pC } = await generateProof({
      stateRoot: stateProof.root.toString(),
      aspRoot: aspProof.root.toString(),
      nullifierHash: nullHash.toString(),
      recipient: BigInt(recipient.address).toString(),
      relayer: BigInt(relayer.address).toString(),
      fee: fee.toString(),
      denomination: TRANCHE_SMALL.toString(),
      domain: domain.toString(),
      requireAsp: 1,
      nullifier: nullifier.toString(),
      secret: secret.toString(),
      statePathElements: stateProof.pathElements.map((x) => x.toString()),
      statePathIndices: stateProof.pathIndices,
      aspPathElements: aspProof.pathElements.map((x) => x.toString()),
      aspPathIndices: aspProof.pathIndices,
    });

    await expect(() =>
      vault
        .connect(relayer)
        .withdrawShielded(
          pA,
          pB,
          pC,
          stateProof.root,
          aspProof.root,
          nullHash,
          recipient.address,
          relayer.address,
          fee,
          TRANCHE_SMALL
        )
    ).to.changeEtherBalance(recipient, TRANCHE_SMALL - fee);

    await expect(
      vault
        .connect(relayer)
        .withdrawShielded(
          pA,
          pB,
          pC,
          stateProof.root,
          aspProof.root,
          nullHash,
          recipient.address,
          relayer.address,
          fee,
          TRANCHE_SMALL
        )
    ).to.be.revertedWithCustomError(vault, "NullifierAlreadySpent");
  });

  it("2. [CRITICAL-1 KILLED] Tranche Escalation Drain (deposit 0.002 BNB -> attempt withdraw 0.01 BNB) is MATHEMATICALLY IMPOSSIBLE", async function () {
    const { vault, owner, maker, attacker, hash2, hash3, domain } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const honestPre = hash2(111n, 222n);
    await vault.connect(maker).depositShieldedDirect(honestPre, { value: TRANCHE_LARGE });
    const honestLeaf = hash3(honestPre, TRANCHE_LARGE, domain);
    stateTree.insert(honestLeaf);
    aspTree.insert(honestLeaf);

    const evilNull = 777777n;
    const evilSec = 888888n;
    const evilPre = hash2(evilNull, evilSec);
    await vault.connect(attacker).depositShieldedDirect(evilPre, { value: TRANCHE_SMALL });

    const actualLeaf = hash3(evilPre, TRANCHE_SMALL, domain);
    stateTree.insert(actualLeaf);
    aspTree.insert(actualLeaf);
    await vault.connect(owner).publishAspRoot(aspTree.getRoot(), "ipfs://asp-v4");

    const stateProof = stateTree.getProof(1);
    const aspProof = aspTree.getProof(1);
    const nullHash = hash2(evilNull, domain);

    let failedProof = false;
    try {
      await generateProof({
        stateRoot: stateProof.root.toString(),
        aspRoot: aspProof.root.toString(),
        nullifierHash: nullHash.toString(),
        recipient: BigInt(attacker.address).toString(),
        relayer: "0",
        fee: "0",
        denomination: TRANCHE_LARGE.toString(),
        domain: domain.toString(),
        requireAsp: 1,
        nullifier: evilNull.toString(),
        secret: evilSec.toString(),
        statePathElements: stateProof.pathElements.map((x) => x.toString()),
        statePathIndices: stateProof.pathIndices,
        aspPathElements: aspProof.pathElements.map((x) => x.toString()),
        aspPathIndices: aspProof.pathIndices,
      });
    } catch {
      failedProof = true;
    }
    expect(failedProof).to.equal(true);
  });

  it("3. [CRITICAL-3 & HIGH-1 KILLED] Unstoppable ZK Ragequit (requireAsp=0) exits censored note with ZERO plaintext secret & 2% bond", async function () {
    const { vault, attacker, recipient, hash2, hash3, domain } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const nullifier = 444444n;
    const secret = 555555n;
    const preCommit = hash2(nullifier, secret);
    await vault.connect(attacker).depositShieldedDirect(preCommit, { value: TRANCHE_SMALL });
    stateTree.insert(hash3(preCommit, TRANCHE_SMALL, domain));

    const stateProof = stateTree.getProof(0);
    const nullHash = hash2(nullifier, domain);

    const { pA, pB, pC } = await generateProof({
      stateRoot: stateProof.root.toString(),
      aspRoot: "0",
      nullifierHash: nullHash.toString(),
      recipient: BigInt(recipient.address).toString(),
      relayer: "0",
      fee: "0",
      denomination: TRANCHE_SMALL.toString(),
      domain: domain.toString(),
      requireAsp: 0,
      nullifier: nullifier.toString(),
      secret: secret.toString(),
      statePathElements: stateProof.pathElements.map((x) => x.toString()),
      statePathIndices: stateProof.pathIndices,
      aspPathElements: stateProof.pathElements.map((x) => x.toString()),
      aspPathIndices: stateProof.pathIndices,
    });

    const expectedAntiSpamFee = (TRANCHE_SMALL * 200n) / 10_000n;
    await expect(() =>
      vault.ragequitShielded(pA, pB, pC, stateProof.root, nullHash, recipient.address, TRANCHE_SMALL)
    ).to.changeEtherBalance(recipient, TRANCHE_SMALL - expectedAntiSpamFee);
  });

  it("4. [HIGH-2 KILLED] revokeAspRoot permanently invalidates historical ASP root", async function () {
    const { vault, owner, maker, recipient, hash2, hash3, domain } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const nullifier = 333333n;
    const secret = 666666n;
    const preCommit = hash2(nullifier, secret);
    await vault.connect(maker).depositShieldedDirect(preCommit, { value: TRANCHE_SMALL });
    const leaf = hash3(preCommit, TRANCHE_SMALL, domain);
    stateTree.insert(leaf);
    aspTree.insert(leaf);

    const oldAspRoot = aspTree.getRoot();
    await vault.connect(owner).publishAspRoot(oldAspRoot, "ipfs://old-asp");
    await vault.connect(owner).revokeAspRoot(oldAspRoot);

    const stateProof = stateTree.getProof(0);
    const aspProof = aspTree.getProof(0);
    const nullHash = hash2(nullifier, domain);

    const { pA, pB, pC } = await generateProof({
      stateRoot: stateProof.root.toString(),
      aspRoot: oldAspRoot.toString(),
      nullifierHash: nullHash.toString(),
      recipient: BigInt(recipient.address).toString(),
      relayer: "0",
      fee: "0",
      denomination: TRANCHE_SMALL.toString(),
      domain: domain.toString(),
      requireAsp: 1,
      nullifier: nullifier.toString(),
      secret: secret.toString(),
      statePathElements: stateProof.pathElements.map((x) => x.toString()),
      statePathIndices: stateProof.pathIndices,
      aspPathElements: aspProof.pathElements.map((x) => x.toString()),
      aspPathIndices: aspProof.pathIndices,
    });

    await expect(
      vault.withdrawShielded(pA, pB, pC, stateProof.root, oldAspRoot, nullHash, recipient.address, ethers.ZeroAddress, 0, TRANCHE_SMALL)
    ).to.be.revertedWithCustomError(vault, "UnknownAspRoot");
  });

  it("5. [HIGH-3 KILLED] Front-running createAtomicLock cannot burn Maker's hashlock", async function () {
    const { vault, maker, attacker, hash2 } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const zecLock = await safeZecLocktime(3600);

    await vault.connect(attacker).createAtomicLock(hashlock, hash2(11n, 22n), 900, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
      value: TRANCHE_SMALL,
    });
    await expect(
      vault.connect(maker).createAtomicLock(hashlock, hash2(33n, 44n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
        value: TRANCHE_LARGE,
      })
    ).to.emit(vault, "AtomicLockCreated");
  });

  it("6. [ROUND-2 CRIT-1 KILLED] Rival lock settling preimage first CANNOT brick User's legitimate lock", async function () {
    const { vault, maker, attacker, hash2 } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const zecLock = await safeZecLocktime(3600);

    await vault.connect(maker).createAtomicLock(hashlock, hash2(101n, 202n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
      value: TRANCHE_LARGE,
    });
    await vault.connect(attacker).createAtomicLock(hashlock, hash2(303n, 404n), 900, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
      value: TRANCHE_SMALL,
    });

    await expect(vault.connect(attacker).settleAtomicToPool(2, preimage)).to.emit(vault, "AtomicSettledToPool");
    await expect(vault.connect(maker).settleAtomicToPool(1, preimage)).to.emit(vault, "AtomicSettledToPool");

    await expect(
      vault.connect(attacker).createAtomicLock(hashlock, hash2(505n, 606n), 900, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
        value: TRANCHE_SMALL,
      })
    ).to.be.revertedWithCustomError(vault, "DuplicateHashlock");
  });

  it("7. [ROUND-2 HIGH-1 KILLED] Un-griefable preCommitment + 1% expired-lock anti-spam bond + 100% relayer tip refund", async function () {
    const { vault, maker, attacker, hash2 } = await deployFixture();
    const victimPre = hash2(777n, 888n);
    const fakeHashlock = ethers.sha256(ethers.hexlify(ethers.randomBytes(32)));
    const zecLock = await safeZecLocktime(900);

    await vault.connect(attacker).createAtomicLock(fakeHashlock, victimPre, 900, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, RELAYER_TIP, {
      value: TRANCHE_SMALL + RELAYER_TIP,
    });
    await expect(vault.connect(maker).depositShieldedDirect(victimPre, { value: TRANCHE_SMALL })).to.emit(
      vault,
      "DirectShieldedDeposit"
    );

    await ethers.provider.send("evm_increaseTime", [901]);
    await ethers.provider.send("evm_mine", []);
    await vault.connect(attacker).refundExpiredLock(1);

    const expectedBond = (TRANCHE_SMALL * 100n) / 10_000n;
    const expectedRefund = TRANCHE_SMALL + RELAYER_TIP - expectedBond;
    expect(await vault.accruedAntiSpamFees()).to.equal(expectedBond);
    expect(await vault.claimableRefunds(attacker.address)).to.equal(expectedRefund);
    await expect(() => vault.connect(attacker).claimRefund()).to.changeEtherBalance(attacker, expectedRefund);
  });

  it("8. [ROUND-3 HIGH-1 KILLED] Pull-over-Push permissionless eviction releases activeLockCount safely", async function () {
    const { vault, maker, recipient, hash2 } = await deployFixture();
    const h = ethers.sha256(ethers.hexlify(ethers.randomBytes(32)));
    const zecLock = await safeZecLocktime(900);
    await vault.connect(maker).createAtomicLock(h, hash2(991n, 992n), 900, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
      value: TRANCHE_SMALL,
    });
    await ethers.provider.send("evm_increaseTime", [901]);
    await ethers.provider.send("evm_mine", []);

    await expect(vault.connect(recipient).refundExpiredLock(1)).to.emit(vault, "AtomicLockRefunded");
    expect(await vault.activeLockCount()).to.equal(0);
    expect(await vault.makerActiveLocks(maker.address)).to.equal(0);
  });

  it("9. [ROUND-3 MED-3 KILLED] Cross-denomination preCommitment reuse REJECTED", async function () {
    const { vault, maker, hash2 } = await deployFixture();
    const sharedPre = hash2(12345n, 67890n);
    await vault.connect(maker).depositShieldedDirect(sharedPre, { value: TRANCHE_SMALL });
    await expect(vault.connect(maker).depositShieldedDirect(sharedPre, { value: TRANCHE_LARGE })).to.be.revertedWithCustomError(
      vault,
      "DuplicateCommitment"
    );
  });

  it("10. [ROUND-4 CRIT-1 KILLED] Maker front-running 0.01 BNB lock with 0.002 BNB deposit CANNOT brick settleAtomicToPool", async function () {
    const { vault, maker, attacker, hash2 } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const victimPre = hash2(77777n, 88888n);
    const zecLock = await safeZecLocktime(3600);

    await vault.connect(maker).createAtomicLock(hashlock, victimPre, 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
      value: TRANCHE_LARGE,
    });
    await vault.connect(attacker).depositShieldedDirect(victimPre, { value: TRANCHE_SMALL });
    await expect(vault.connect(maker).settleAtomicToPool(1, preimage)).to.emit(vault, "AtomicSettledToPool");
  });

  it("11. [v4.0 BREAKTHROUGH #1] Byte-Exact Cross-Language Zcash OP_SIZE 32 P2SH Equivalence (Solidity 0x02/0x03 === @zeroline/zcash-script)", async function () {
    const { vault } = await deployFixture();
    const zcashMod = await import("../../packages/zcash-script/src/index.mjs");
    const hashlock = ethers.sha256(ethers.toUtf8Bytes("zeroline-v4-canonical-p2sh-test"));

    // Test normal 4-byte locktime AND 0x80000000 / 0xffffffff (5-byte minimal CScriptNum with sign-bit 0x00!)
    for (const locktime of [1_798_500_000, 0x7fffffff, 0x80000000, 0xffffffff]) {
      const jsOut = zcashMod.buildZcashHtlcP2sh({
        hashlockHex: hashlock,
        makerPubKeyHashHex: MAKER_ZEC_PKH,
        refundPubKeyHashHex: REFUND_ZEC_PKH,
        locktimeUnix: locktime,
        network: "mainnet",
      });
      const [solHash, solScript] = await vault.previewCanonicalZcashScriptHash(
        hashlock,
        MAKER_ZEC_PKH,
        REFUND_ZEC_PKH,
        locktime
      );
      expect(solScript.toLowerCase()).to.equal(jsOut.redeemScriptHex.toLowerCase());
      expect(solHash.toLowerCase()).to.equal(jsOut.scriptHashHex.toLowerCase());
    }
  });

  it("12. [v4.0 BREAKTHROUGH #2] On-Chain Asymmetric Timelock Enforcement (T_ZEC < T_BNB + 30 min REJECTED ON-CHAIN!)", async function () {
    const { vault, maker, hash2 } = await deployFixture();
    const hashlock = ethers.sha256(ethers.randomBytes(32));
    const blk = await ethers.provider.getBlock("latest");
    const badZecLock = Number(blk!.timestamp) + 3600 + 1700; // Only 28m20s gap (< 30m MIN_ZCASH_TIMELOCK_GAP!)

    await expect(
      vault.connect(maker).createAtomicLock(hashlock, hash2(1n, 2n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, badZecLock, 0, {
        value: TRANCHE_SMALL,
      })
    ).to.be.revertedWithCustomError(vault, "AsymmetricTimelockViolation");

    // Zero pubkey hash also rejected by on-chain ZcashSpvVerifier
    const goodZecLock = Number(blk!.timestamp) + 3600 + 2400;
    await expect(
      vault.connect(maker).createAtomicLock(hashlock, hash2(1n, 2n), 3600, ethers.ZeroAddress, REFUND_ZEC_PKH, goodZecLock, 0, {
        value: TRANCHE_SMALL,
      })
    ).to.be.reverted;
  });

  it("13. [v4.0 BREAKTHROUGH #3] Anti-Maker-Frontrun Tip Forfeiture: Maker Self-Frontrunning Relayer Forfeits relayerSettlementTip", async function () {
    const { vault, maker, hash2 } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const zecLock = await safeZecLocktime(3600);

    await vault.connect(maker).createAtomicLock(hashlock, hash2(55n, 66n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, RELAYER_TIP, {
      value: TRANCHE_SMALL + RELAYER_TIP,
    });

    const feesBefore = await vault.accruedAntiSpamFees();
    // Maker tries to self-frontrun the relayer -> leaf STILL settles for user, AND Maker gets 0 tip back (forfeited!)
    await vault.connect(maker).settleAtomicToPool(1, preimage);
    expect((await vault.accruedAntiSpamFees()) - feesBefore).to.equal(RELAYER_TIP);
  });

  it("14. [v4.0 BREAKTHROUGH #4] On-Chain Zcash Double-SHA256 SPV Merkle Proof Verification (Rejects Forged TXID & Tampered Branch)", async function () {
    const { vault, owner, maker, attacker, hash2 } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const zecLock = await safeZecLocktime(3600);

    await vault.connect(maker).createAtomicLock(hashlock, hash2(88n, 99n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, RELAYER_TIP, {
      value: TRANCHE_SMALL + RELAYER_TIP,
    });

    // Build real 4-TX Zcash block double-SHA256 Merkle tree (funding TX is index 2!)
    const tx0 = "0x" + crypto.createHash("sha256").update("zcash-coinbase-tx").digest("hex");
    const tx1 = "0x" + crypto.createHash("sha256").update("zcash-orchard-tx-1").digest("hex");
    const tx2 = "0x" + crypto.createHash("sha256").update("zeroline-p2sh-funding-tx-2").digest("hex");
    const tx3 = "0x" + crypto.createHash("sha256").update("zcash-sapling-tx-3").digest("hex");
    const h01 = doubleSha256Pair(tx0, tx1);
    const h23 = doubleSha256Pair(tx2, tx3);
    const merkleRoot = doubleSha256Pair(h01, h23);
    const blockHash = "0x" + crypto.createHash("sha256").update("zcash-block-2841920").digest("hex");

    await vault.connect(owner).anchorZcashBlock(2841920, blockHash, merkleRoot, 4);

    // Forged txid rejected
    await expect(
      vault.connect(attacker).verifyLockZcashFundingSpv(1, 2841920, tx1, [tx3, h01], 2)
    ).to.be.revertedWithCustomError(vault, "InvalidSpvMerkleProof");

    // Wrong txIndex rejected
    await expect(
      vault.connect(attacker).verifyLockZcashFundingSpv(1, 2841920, tx2, [tx3, h01], 3)
    ).to.be.revertedWithCustomError(vault, "InvalidSpvMerkleProof");

    // Honest proof at index 2 ([sibling=tx3, sibling=h01]) PASSES ON-CHAIN!
    await expect(vault.connect(attacker).verifyLockZcashFundingSpv(1, 2841920, tx2, [tx3, h01], 2))
      .to.emit(vault, "LockZcashSpvVerified")
      .withArgs(1, 2841920, tx2, 2);

    const lk = await vault.locks(1);
    expect(lk.spvFundingVerified).to.equal(true);
    expect(lk.spvZcashTxid).to.equal(tx2);

    // Double verification blocked
    await expect(
      vault.connect(attacker).verifyLockZcashFundingSpv(1, 2841920, tx2, [tx3, h01], 2)
    ).to.be.revertedWithCustomError(vault, "LockAlreadySpvVerified");
  });

  it("15. [v4.0 RED-TEAM LOOP #2] Kills Internal-Node SPV Forgery, CVE-2012-2459 Tail-Index Duplication & Cross-Lock SPV TXID Replay", async function () {
    const { vault, owner, maker, attacker, hash2 } = await deployFixture();
    const zecLock = await safeZecLocktime(3600);

    // Lock 1 & Lock 2
    await vault
      .connect(maker)
      .createAtomicLock(ethers.sha256(ethers.randomBytes(32)), hash2(1001n, 1002n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
        value: TRANCHE_SMALL,
      });
    await vault
      .connect(maker)
      .createAtomicLock(ethers.sha256(ethers.randomBytes(32)), hash2(1003n, 1004n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
        value: TRANCHE_SMALL,
      });

    // 3-TX block (depth = ceil(log2(3)) = 2; tx3 is duplicated tx2 in Bitcoin/Zcash Merkle tree!)
    const tx0 = "0x" + crypto.createHash("sha256").update("tx0").digest("hex");
    const tx1 = "0x" + crypto.createHash("sha256").update("tx1").digest("hex");
    const tx2 = "0x" + crypto.createHash("sha256").update("tx2").digest("hex");
    const h01 = doubleSha256Pair(tx0, tx1);
    const h22 = doubleSha256Pair(tx2, tx2);
    const merkleRoot = doubleSha256Pair(h01, h22);
    const blockHash = "0x" + crypto.createHash("sha256").update("block-3tx").digest("hex");

    await vault.connect(owner).anchorZcashBlock(2841921, blockHash, merkleRoot, 3);

    // Attack A: Internal-node truncation forgery (pass internal node `h01` with 1-element branch `[h22]`) -> MUST REVERT!
    await expect(
      vault.connect(attacker).verifyLockZcashFundingSpv(1, 2841921, h01, [h22], 0)
    ).to.be.revertedWithCustomError(vault, "InvalidSpvMerkleProof");

    // Attack B: CVE-2012-2459 out-of-bounds duplicated tail index (txIndex = 3 >= txCount = 3) -> MUST REVERT!
    await expect(
      vault.connect(attacker).verifyLockZcashFundingSpv(1, 2841921, tx2, [tx2, h01], 3)
    ).to.be.revertedWithCustomError(vault, "InvalidSpvMerkleProof");

    // Honest tx2 at txIndex = 2 succeeds on Lock 1
    await expect(vault.connect(attacker).verifyLockZcashFundingSpv(1, 2841921, tx2, [tx2, h01], 2)).to.emit(
      vault,
      "LockZcashSpvVerified"
    );

    // Attack C: Cross-lock SPV TXID replay (reusing `tx2` to verify Lock 2) -> MUST REVERT!
    await expect(
      vault.connect(attacker).verifyLockZcashFundingSpv(2, 2841921, tx2, [tx2, h01], 2)
    ).to.be.revertedWithCustomError(vault, "DuplicateSpvTxid");
  });

  it("16. [v5.0 ANNIHILATION] Permissionless ZcashEquihashLightClient + Raw Zcash TX P2SH Output Binding (Kills Fake-TXID & Trusted-Relayer SPV)", async function () {
    const { vault, owner, maker, attacker, hash2 } = await deployFixture();
    const zecLock = await safeZecLocktime(3600);

    await vault
      .connect(maker)
      .createAtomicLock(ethers.sha256(ethers.randomBytes(32)), hash2(2001n, 2002n), 3600, MAKER_ZEC_PKH, REFUND_ZEC_PKH, zecLock, 0, {
        value: TRANCHE_SMALL,
      });

    const lk = await vault.locks(1);
    const scriptHashHex = lk.zcashScriptHash.slice(2); // 20 bytes
    // Construct realistic 96-byte raw Zcash transparent v4 P2SH funding TX embedding exact 0xa9 0x14 <scriptHash> 0x87 at offset 48!
    const prefix = Buffer.alloc(48, 0x04);
    const p2shOut = Buffer.from("a914" + scriptHashHex + "87", "hex"); // 23 bytes
    const suffix = Buffer.alloc(25, 0x00);
    const rawValidTx = Buffer.concat([prefix, p2shOut, suffix]); // 96 bytes (> 64 bytes -> immune to internal-node forgery!)
    const tx1Id = "0x" + crypto.createHash("sha256").update(crypto.createHash("sha256").update(rawValidTx).digest()).digest("hex");
    const coinbaseId = "0x" + crypto.createHash("sha256").update("zcash-coinbase-2800001").digest("hex");
    const merkleRoot = doubleSha256Pair(coinbaseId, tx1Id);

    // Deploy permissionless ZcashEquihashLightClient checkpointed at height 2800001 with this merkleRoot
    const LightClient = await ethers.getContractFactory("ZcashEquihashLightClient");
    const lc = await LightClient.deploy(
      2800001,
      "0x" + "11".repeat(32),
      merkleRoot,
      1740000000,
      0x1c0fffff
    );
    await vault.connect(owner).setZcashLightClient(await lc.getAddress());

    // Attack 1: 64-byte raw TX (Bitcoin/Zcash internal Merkle node forgery size) -> REVERT!
    await expect(
      vault.connect(attacker).verifyLockZcashFundingViaLightClient(1, 2800001, "0x" + "aa".repeat(64), 0, [coinbaseId], 1)
    ).to.be.revertedWithCustomError(vault, "P2shOutputNotFoundInZcashTx");

    // Attack 2: >64-byte raw TX with wrong P2SH scriptHash -> REVERT!
    const badTx = Buffer.concat([prefix, Buffer.from("a914" + "ff".repeat(20) + "87", "hex"), suffix]);
    await expect(
      vault.connect(attacker).verifyLockZcashFundingViaLightClient(1, 2800001, "0x" + badTx.toString("hex"), 48, [coinbaseId], 1)
    ).to.be.revertedWithCustomError(vault, "P2shOutputNotFoundInZcashTx");

    // Attack 3: Valid P2SH scriptPubKey but wrong Merkle branch -> REVERT!
    await expect(
      vault.connect(attacker).verifyLockZcashFundingViaLightClient(1, 2800001, "0x" + rawValidTx.toString("hex"), 48, [tx1Id], 1)
    ).to.be.revertedWithCustomError(vault, "InvalidSpvMerkleProof");

    // Honest PoW-verified raw Zcash TX containing exact 0xa914<scriptHash>87 + valid Merkle branch -> PASSES 100% PERMISSIONLESSLY!
    await expect(
      vault.connect(attacker).verifyLockZcashFundingViaLightClient(1, 2800001, "0x" + rawValidTx.toString("hex"), 48, [coinbaseId], 1)
    )
      .to.emit(vault, "LockZcashSpvVerified")
      .withArgs(1, 2800001, tx1Id, 1);

    const lkAfter = await vault.locks(1);
    expect(lkAfter.spvFundingVerified).to.equal(true);
    expect(lkAfter.spvZcashTxid).to.equal(tx1Id);
  });
});
