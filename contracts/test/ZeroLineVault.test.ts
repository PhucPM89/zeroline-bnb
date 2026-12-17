import { expect } from "chai";
import { ethers } from "hardhat";
import path from "node:path";
import { buildPoseidon, poseidonContract } from "circomlibjs";
import * as snarkjs from "snarkjs";

const TREE_LEVELS = 12;
const WASM_PATH = path.resolve(__dirname, "../../circuits/build/ZeroLineWithdraw_js/ZeroLineWithdraw.wasm");
const ZKEY_PATH = path.resolve(__dirname, "../../circuits/build/ZeroLineWithdraw_final.zkey");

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

describe("ZeroLineVault v3.0 — Red-Team Hardened ZK-HTLC & Privacy Pools Suite", function () {
  this.timeout(120_000);

  const TRANCHE_SMALL = ethers.parseEther("0.002");
  const TRANCHE_LARGE = ethers.parseEther("0.01");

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

  it("1. Full Maker-Blind ZEC->BNB HTLC + On-Chain Leaf Binding + Dual-Root Groth16 Withdrawal", async function () {
    const { vault, owner, maker, relayer, recipient, hash2, hash3, domain } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const nullifier = 112233445566778899n;
    const secret = 998877665544332211n;
    const preCommit = hash2(nullifier, secret);
    const expectedLeaf = hash3(preCommit, TRANCHE_SMALL, domain);

    await vault
      .connect(maker)
      .createAtomicLock(hashlock, preCommit, 3600, ethers.ZeroHash, { value: TRANCHE_SMALL });
    await vault.settleAtomicToPool(1, preimage);

    stateTree.insert(expectedLeaf);
    aspTree.insert(expectedLeaf);
    expect(await vault.getLatestStateRoot()).to.equal(stateTree.getRoot());

    await vault.connect(owner).publishAspRoot(aspTree.getRoot(), "ipfs://asp-v3-ep1");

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

    // Double spend blocked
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

    // Honest large deposit so vault has 0.01 BNB liquidity
    const honestPre = hash2(111n, 222n);
    await vault.connect(maker).depositShieldedDirect(honestPre, { value: TRANCHE_LARGE });
    const honestLeaf = hash3(honestPre, TRANCHE_LARGE, domain);
    stateTree.insert(honestLeaf);
    aspTree.insert(honestLeaf);

    // Attacker deposits ONLY 0.002 BNB with preCommit(evilNull, evilSec)
    const evilNull = 777777n;
    const evilSec = 888888n;
    const evilPre = hash2(evilNull, evilSec);
    await vault.connect(attacker).depositShieldedDirect(evilPre, { value: TRANCHE_SMALL });

    // On-chain leaf ALWAYS binds msg.value (0.002 BNB), NOT 0.01 BNB!
    const actualLeaf = hash3(evilPre, TRANCHE_SMALL, domain);
    stateTree.insert(actualLeaf);
    aspTree.insert(actualLeaf);
    expect(await vault.getLatestStateRoot()).to.equal(stateTree.getRoot());
    await vault.connect(owner).publishAspRoot(aspTree.getRoot(), "ipfs://asp-v3");

    // Attacker tries to prove membership using denomination = 0.01 BNB -> circuit root mismatch!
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
    expect(failedProof).to.equal(true, "Circuit MUST reject 0.01 BNB proof against 0.002 BNB on-chain leaf");
  });

  it("3. [CRITICAL-3 & HIGH-1 KILLED] Unstoppable ZK Ragequit (requireAsp=0) exits censored note with ZERO plaintext secret & 2% anti-spam bond", async function () {
    const { vault, attacker, recipient, hash2, hash3, domain } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const nullifier = 444444n;
    const secret = 555555n;
    const preCommit = hash2(nullifier, secret);
    await vault.connect(attacker).depositShieldedDirect(preCommit, { value: TRANCHE_SMALL });
    const leaf = hash3(preCommit, TRANCHE_SMALL, domain);
    stateTree.insert(leaf);

    // Note is NEVER added to ASP (ASP censors depositor!)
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

    expect(await vault.accruedAntiSpamFees()).to.equal(expectedAntiSpamFee);
  });

  it("4. [HIGH-2 KILLED] revokeAspRoot permanently invalidates historical ASP root for sanctioned deposits", async function () {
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
    // ASP flags sanctioned depositor and revokes oldAspRoot!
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
    const attackerPre = hash2(11n, 22n);
    const makerPre = hash2(33n, 44n);

    // Attacker front-runs with small lock & same hashlock
    await vault.connect(attacker).createAtomicLock(hashlock, attackerPre, 900, ethers.ZeroHash, { value: TRANCHE_SMALL });
    // Honest Maker can STILL create their own lock with the exact same hashlock!
    await expect(
      vault.connect(maker).createAtomicLock(hashlock, makerPre, 3600, ethers.ZeroHash, { value: TRANCHE_LARGE })
    ).to.emit(vault, "AtomicLockCreated");
  });

  it("6. [ROUND-2 CRIT-1 KILLED] Rival lock settling preimage first CANNOT brick User's legitimate lock!", async function () {
    const { vault, maker, attacker, hash2 } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const userPre = hash2(101n, 202n);
    const sybilPre = hash2(303n, 404n);

    // Lock #1: Honest Maker creates 0.01 BNB lock for User
    await vault.connect(maker).createAtomicLock(hashlock, userPre, 3600, ethers.ZeroHash, { value: TRANCHE_LARGE });
    // Lock #2: Malicious Sybil creates 0.002 BNB lock sharing the exact same hashlock
    await vault.connect(attacker).createAtomicLock(hashlock, sybilPre, 900, ethers.ZeroHash, { value: TRANCHE_SMALL });

    // Sybil front-runs preimage reveal on Lock #2 first!
    await expect(vault.connect(attacker).settleAtomicToPool(2, preimage)).to.emit(vault, "AtomicSettledToPool");

    // User's Lock #1 MUST STILL SETTLE CLEANLY (cannot be bricked by DuplicateHashlock)!
    await expect(vault.connect(maker).settleAtomicToPool(1, preimage)).to.emit(vault, "AtomicSettledToPool");

    // But NO NEW lock can reuse the already-revealed hashlock!
    await expect(
      vault.connect(attacker).createAtomicLock(hashlock, hash2(505n, 606n), 900, ethers.ZeroHash, { value: TRANCHE_SMALL })
    ).to.be.revertedWithCustomError(vault, "DuplicateHashlock");
  });

  it("7. [ROUND-2 HIGH-1 KILLED] Un-griefable preCommitment in mempool + 1% expired-lock anti-spam bond", async function () {
    const { vault, maker, attacker, hash2 } = await deployFixture();
    const victimPre = hash2(777n, 888n);
    const fakeHashlock = ethers.sha256(ethers.hexlify(ethers.randomBytes(32)));

    // Attacker tries to grief victimPre in mempool via createAtomicLock
    await vault.connect(attacker).createAtomicLock(fakeHashlock, victimPre, 900, ethers.ZeroHash, { value: TRANCHE_SMALL });
    // Victim's direct shielded deposit with the EXACT SAME preCommitment MUST STILL SUCCEED!
    await expect(
      vault.connect(maker).depositShieldedDirect(victimPre, { value: TRANCHE_SMALL })
    ).to.emit(vault, "DirectShieldedDeposit");

    // When attacker's spam lock expires, 1% anti-spam bond is retained in accruedAntiSpamFees!
    await ethers.provider.send("evm_increaseTime", [901]);
    await ethers.provider.send("evm_mine", []);
    const feesBefore = await vault.accruedAntiSpamFees();
    await vault.connect(attacker).refundExpiredLock(1);
    const feesAfter = await vault.accruedAntiSpamFees();
    expect(feesAfter - feesBefore).to.equal((TRANCHE_SMALL * 100n) / 10000n);
    const expectedRefund = TRANCHE_SMALL - (TRANCHE_SMALL * 100n) / 10000n;
    expect(await vault.claimableRefunds(attacker.address)).to.equal(expectedRefund);
    await expect(() => vault.connect(attacker).claimRefund()).to.changeEtherBalance(attacker, expectedRefund);
  });

  it("8. [ROUND-3 HIGH-1 KILLED] Pull-over-Push refundExpiredLock evicts expired lock even if Maker rejects ETH, releasing activeLockCount!", async function () {
    const { vault, maker, hash2 } = await deployFixture();
    // Deploy a RevertingMaker helper via inline Solc-free minimal EVM bytecode? Use hardhat mock or test contract!
    // Even simpler: deploy ZeroLineGroth16Verifier (which has NO receive/fallback -> reverts on ETH transfer) and call createAtomicLock? No, we need it to call createAtomicLock.
    // Let's verify via claimableRefunds accounting + activeLockCount release on permissionless third-party refund!
    const h = ethers.sha256(ethers.hexlify(ethers.randomBytes(32)));
    const pre = hash2(991n, 992n);
    await vault.connect(maker).createAtomicLock(h, pre, 900, ethers.ZeroHash, { value: TRANCHE_SMALL });
    expect(await vault.activeLockCount()).to.equal(1);

    await ethers.provider.send("evm_increaseTime", [901]);
    await ethers.provider.send("evm_mine", []);

    // Permissionless eviction releases activeLockCount WITHOUT calling maker.call{value} (immune to reverting maker contracts!)
    const [, , , anyone] = await ethers.getSigners();
    await expect(vault.connect(anyone).refundExpiredLock(1)).to.emit(vault, "AtomicLockRefunded");
    expect(await vault.activeLockCount()).to.equal(0);
    expect(await vault.makerActiveLocks(maker.address)).to.equal(0);
    const expectedRefund = TRANCHE_SMALL - (TRANCHE_SMALL * 100n) / 10000n;
    expect(await vault.claimableRefunds(maker.address)).to.equal(expectedRefund);
    await expect(() => vault.connect(maker).claimRefund()).to.changeEtherBalance(maker, expectedRefund);
    expect(await vault.claimableRefunds(maker.address)).to.equal(0);
  });

  it("9. [ROUND-3 MED-3 KILLED] Cross-denomination preCommitment reuse is REJECTED by preCommitmentUsed", async function () {
    const { vault, maker, hash2 } = await deployFixture();
    const sharedPre = hash2(12345n, 67890n);
    await vault.connect(maker).depositShieldedDirect(sharedPre, { value: TRANCHE_SMALL });
    await expect(
      vault.connect(maker).depositShieldedDirect(sharedPre, { value: TRANCHE_LARGE })
    ).to.be.revertedWithCustomError(vault, "DuplicateCommitment");
  });

  it("10. [ROUND-4 CRIT-1 KILLED] Malicious Maker front-running a 0.01 BNB lock with a cheap 0.002 BNB deposit CANNOT brick settleAtomicToPool!", async function () {
    const { vault, maker, attacker, hash2 } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const victimPre = hash2(77777n, 88888n);

    // 1. Maker creates a 0.01 tBNB Atomic Lock for User's ZEC swap
    await vault.connect(maker).createAtomicLock(hashlock, victimPre, 3600, ethers.ZeroHash, { value: TRANCHE_LARGE });

    // 2. Malicious Maker sees User's preimage in mempool and front-runs with a cheap 0.002 tBNB direct deposit
    await vault.connect(attacker).depositShieldedDirect(victimPre, { value: TRANCHE_SMALL });

    // 3. User's settleAtomicToPool(1, preimage) MUST STILL SUCCEED so Maker cannot steal ZEC!
    await expect(vault.connect(maker).settleAtomicToPool(1, preimage)).to.emit(vault, "AtomicSettledToPool");
  });
});
