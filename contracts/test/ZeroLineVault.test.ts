import { expect } from "chai";
import { ethers } from "hardhat";
import * as path from "node:path";
// @ts-ignore
import { buildPoseidon, poseidonContract } from "circomlibjs";
// @ts-ignore
import * as snarkjs from "snarkjs";

const TREE_LEVELS = 10;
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

  getRoot(): bigint {
    return this.getProof(0).root;
  }

  getProof(index: number): { root: bigint; pathElements: bigint[]; pathIndices: number[] } {
    const pathElements: bigint[] = [];
    const pathIndices: number[] = [];
    let layer = [...this.leaves];
    let idx = index;

    for (let lvl = 0; lvl < this.levels; lvl++) {
      const isRight = idx % 2 === 1;
      const siblingIdx = isRight ? idx - 1 : idx + 1;
      const sibling = siblingIdx < layer.length ? layer[siblingIdx] : this.zeros[lvl];
      pathElements.push(sibling);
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
}

function formatGroth16Calldata(proof: any) {
  return {
    pA: [BigInt(proof.pi_a[0]), BigInt(proof.pi_a[1])] as [bigint, bigint],
    pB: [
      [BigInt(proof.pi_b[0][1]), BigInt(proof.pi_b[0][0])],
      [BigInt(proof.pi_b[1][1]), BigInt(proof.pi_b[1][0])],
    ] as [[bigint, bigint], [bigint, bigint]],
    pC: [BigInt(proof.pi_c[0]), BigInt(proof.pi_c[1])] as [bigint, bigint],
  };
}

describe("ZeroLineVault — Compliant Maker-Blind ZK-HTLC (Zcash OP_SHA256 + BN254 Groth16 + ASP Proof-of-Innocence)", function () {
  this.timeout(120_000);

  let poseidon: any;
  let F: any;
  let hash2: (a: bigint, b: bigint) => bigint;
  let hash3: (a: bigint, b: bigint, c: bigint) => bigint;

  const TRANCHE_SMALL = ethers.parseEther("0.01");
  const TRANCHE_MEDIUM = ethers.parseEther("0.05");

  before(async function () {
    poseidon = await buildPoseidon();
    F = poseidon.F;
    hash2 = (a, b) => BigInt(F.toObject(poseidon([a, b])));
    hash3 = (a, b, c) => BigInt(F.toObject(poseidon([a, b, c])));
  });

  async function deployFixture() {
    const [owner, aspOp, maker, relayer, freshRecipient, attacker, ragequitAddr] = await ethers.getSigners();

    // Deploy exact circomlibjs Poseidon2 and Poseidon3 contracts
    const p2Tx = await owner.sendTransaction({ data: poseidonContract.createCode(2) });
    const p2Addr = (await p2Tx.wait())!.contractAddress!;
    const p3Tx = await owner.sendTransaction({ data: poseidonContract.createCode(3) });
    const p3Addr = (await p3Tx.wait())!.contractAddress!;

    const VerifierFactory = await ethers.getContractFactory("ZeroLineGroth16Verifier");
    const verifier = await VerifierFactory.deploy();
    await verifier.waitForDeployment();

    const VaultFactory = await ethers.getContractFactory("ZeroLineVault");
    const vault = await VaultFactory.deploy(
      await verifier.getAddress(),
      p2Addr,
      p3Addr,
      aspOp.address,
      owner.address,
      [TRANCHE_SMALL, TRANCHE_MEDIUM]
    );
    await vault.waitForDeployment();

    return { owner, aspOp, maker, relayer, freshRecipient, attacker, ragequitAddr, vault, verifier };
  }

  async function generateWithdrawalProof(params: {
    stateTree: PoseidonMerkleTree;
    aspTree: PoseidonMerkleTree;
    stateIndex: number;
    aspIndex: number;
    nullifier: bigint;
    secret: bigint;
    recipient: string;
    relayer: string;
    fee: bigint;
    denomination: bigint;
  }) {
    const stateProof = params.stateTree.getProof(params.stateIndex);
    const aspProof = params.aspTree.getProof(params.aspIndex);
    const nullifierHash = hash2(params.nullifier, 1n);

    const input = {
      stateRoot: stateProof.root.toString(),
      aspRoot: aspProof.root.toString(),
      nullifierHash: nullifierHash.toString(),
      recipient: BigInt(params.recipient).toString(),
      relayer: BigInt(params.relayer).toString(),
      fee: params.fee.toString(),
      denomination: params.denomination.toString(),
      nullifier: params.nullifier.toString(),
      secret: params.secret.toString(),
      statePathElements: stateProof.pathElements.map((x) => x.toString()),
      statePathIndices: stateProof.pathIndices,
      aspPathElements: aspProof.pathElements.map((x) => x.toString()),
      aspPathIndices: aspProof.pathIndices,
    };

    const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM_PATH, ZKEY_PATH);
    return {
      calldata: formatGroth16Calldata(proof),
      stateRoot: stateProof.root,
      aspRoot: aspProof.root,
      nullifierHash,
      publicSignals,
    };
  }

  it("1. Full E2E Maker-Blind Compliant ZK-HTLC: ZEC OP_SHA256 Preimage -> Poseidon Tree -> Real BN254 Groth16 Gasless Cold-Start BNB", async function () {
    const { aspOp, maker, relayer, freshRecipient, ragequitAddr, vault } = await deployFixture();

    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    // Pre-seed 2 clean anonymity-set deposits so anonymity set > 1 immediately
    const decoy1 = hash3(101n, 202n, TRANCHE_SMALL);
    const decoy2 = hash3(303n, 404n, TRANCHE_SMALL);
    await vault.connect(maker).depositShieldedDirect(decoy1, { value: TRANCHE_SMALL });
    await vault.connect(maker).depositShieldedDirect(decoy2, { value: TRANCHE_SMALL });
    stateTree.insert(decoy1);
    stateTree.insert(decoy2);
    aspTree.insert(decoy1);
    aspTree.insert(decoy2);

    // User generates secret HTLC preimage (matching Zcash P2SH OP_SHA256) + blinded Poseidon commitment
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const hashlock = ethers.sha256(preimage);
    const nullifier = 9876543210123456789n;
    const secret = 1234567890987654321n;
    const commitment = hash3(nullifier, secret, TRANCHE_SMALL);
    const zcashScriptHash = ethers.keccak256(ethers.toUtf8Bytes("zcash-p2sh-demo"));

    // Step A: Maker locks fixed 0.01 BNB tranche against hashlock & blinded commitment (NO recipient!)
    await vault
      .connect(maker)
      .createAtomicLock(hashlock, commitment, 3600, ragequitAddr.address, zcashScriptHash, {
        value: TRANCHE_SMALL,
      });

    // Step B: Gasless relayer reveals preimage -> EVM sha256(0x02) verifies & atomically inserts leaf into Merkle tree
    await vault.connect(relayer).settleAtomicToPool(1, preimage);
    stateTree.insert(commitment);
    aspTree.insert(commitment);

    // Confirm on-chain Poseidon Merkle root matches off-chain Poseidon Merkle tree bit-for-bit!
    expect(await vault.getLatestStateRoot()).to.equal(stateTree.getRoot());

    // Step C: ASP publishes clean Association Set root
    await vault.connect(aspOp).publishAspRoot(aspTree.getRoot(), "ipfs://zeroline-asp-epoch-1");

    // Step D: Generate REAL Dual-Root Groth16 ZK-SNARK proof & withdraw gaslessly to fresh 0-history recipient!
    const relayerFee = ethers.parseEther("0.0005");
    const zk = await generateWithdrawalProof({
      stateTree,
      aspTree,
      stateIndex: 2,
      aspIndex: 2,
      nullifier,
      secret,
      recipient: freshRecipient.address,
      relayer: relayer.address,
      fee: relayerFee,
      denomination: TRANCHE_SMALL,
    });

    const balBefore = await ethers.provider.getBalance(freshRecipient.address);
    await vault
      .connect(relayer)
      .withdrawShielded(
        zk.calldata.pA,
        zk.calldata.pB,
        zk.calldata.pC,
        zk.stateRoot,
        zk.aspRoot,
        zk.nullifierHash,
        freshRecipient.address,
        relayer.address,
        relayerFee,
        TRANCHE_SMALL
      );
    const balAfter = await ethers.provider.getBalance(freshRecipient.address);

    expect(balAfter - balBefore).to.equal(TRANCHE_SMALL - relayerFee);
    expect(await vault.nullifierUsed(zk.nullifierHash)).to.equal(true);
  });

  it("2. [Adversarial MEV Front-Run] Blocks attacker substituting recipient or fee in mempool", async function () {
    const { aspOp, maker, relayer, freshRecipient, attacker, ragequitAddr, vault } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const nullifier = 555555555n;
    const secret = 666666666n;
    const commitment = hash3(nullifier, secret, TRANCHE_SMALL);

    await vault
      .connect(maker)
      .createAtomicLock(ethers.sha256(preimage), commitment, 3600, ragequitAddr.address, ethers.ZeroHash, {
        value: TRANCHE_SMALL,
      });
    await vault.connect(relayer).settleAtomicToPool(1, preimage);
    stateTree.insert(commitment);
    aspTree.insert(commitment);
    await vault.connect(aspOp).publishAspRoot(aspTree.getRoot(), "ipfs://asp");

    const zk = await generateWithdrawalProof({
      stateTree,
      aspTree,
      stateIndex: 0,
      aspIndex: 0,
      nullifier,
      secret,
      recipient: freshRecipient.address,
      relayer: relayer.address,
      fee: ethers.parseEther("0.0005"),
      denomination: TRANCHE_SMALL,
    });

    // Attacker tries to hijack proof by replacing recipient -> attacker.address
    // (Test #2 also verifies Audit Fix #6: non-designated relayer cannot collect fee; and even if designated relayer calls with hijacked recipient, ZK fails!)
    await expect(
      vault
        .connect(attacker)
        .withdrawShielded(
          zk.calldata.pA,
          zk.calldata.pB,
          zk.calldata.pC,
          zk.stateRoot,
          zk.aspRoot,
          zk.nullifierHash,
          attacker.address, // HIJACKED!
          relayer.address,
          ethers.parseEther("0.0005"),
          TRANCHE_SMALL
        )
    ).to.be.revertedWithCustomError(vault, "UnauthorizedRelayer");

    await expect(
      vault
        .connect(relayer)
        .withdrawShielded(
          zk.calldata.pA,
          zk.calldata.pB,
          zk.calldata.pC,
          zk.stateRoot,
          zk.aspRoot,
          zk.nullifierHash,
          attacker.address, // HIJACKED even by designated relayer!
          relayer.address,
          ethers.parseEther("0.0005"),
          TRANCHE_SMALL
        )
    ).to.be.revertedWithCustomError(vault, "InvalidZkProof");
  });

  it("3. [Adversarial Double-Spend & Tranche Confusion] Blocks nullifier replay and denomination escalation", async function () {
    const { aspOp, maker, relayer, freshRecipient, ragequitAddr, vault } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    // Fund extra vault balance so tranche escalation attack would actually have ETH available if unchecked
    await vault.connect(maker).depositShieldedDirect(hash3(1n, 2n, TRANCHE_MEDIUM), { value: TRANCHE_MEDIUM });
    stateTree.insert(hash3(1n, 2n, TRANCHE_MEDIUM));
    aspTree.insert(hash3(1n, 2n, TRANCHE_MEDIUM));

    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const nullifier = 777777n;
    const secret = 888888n;
    const commitment = hash3(nullifier, secret, TRANCHE_SMALL);

    await vault
      .connect(maker)
      .createAtomicLock(ethers.sha256(preimage), commitment, 3600, ragequitAddr.address, ethers.ZeroHash, {
        value: TRANCHE_SMALL,
      });
    await vault.connect(relayer).settleAtomicToPool(1, preimage);
    stateTree.insert(commitment);
    aspTree.insert(commitment);
    await vault.connect(aspOp).publishAspRoot(aspTree.getRoot(), "ipfs://asp");

    const zk = await generateWithdrawalProof({
      stateTree,
      aspTree,
      stateIndex: 1,
      aspIndex: 1,
      nullifier,
      secret,
      recipient: freshRecipient.address,
      relayer: relayer.address,
      fee: 0n,
      denomination: TRANCHE_SMALL,
    });

    // Try escalating 0.01 BNB commitment into 0.05 BNB withdrawal -> REVERTS InvalidZkProof!
    await expect(
      vault.withdrawShielded(
        zk.calldata.pA,
        zk.calldata.pB,
        zk.calldata.pC,
        zk.stateRoot,
        zk.aspRoot,
        zk.nullifierHash,
        freshRecipient.address,
        relayer.address,
        0n,
        TRANCHE_MEDIUM
      )
    ).to.be.revertedWithCustomError(vault, "InvalidZkProof");

    // Legitimate withdrawal succeeds once
    await vault.withdrawShielded(
      zk.calldata.pA,
      zk.calldata.pB,
      zk.calldata.pC,
      zk.stateRoot,
      zk.aspRoot,
      zk.nullifierHash,
      freshRecipient.address,
      relayer.address,
      0n,
      TRANCHE_SMALL
    );

    // Replay must fail with NullifierAlreadySpent!
    await expect(
      vault.withdrawShielded(
        zk.calldata.pA,
        zk.calldata.pB,
        zk.calldata.pC,
        zk.stateRoot,
        zk.aspRoot,
        zk.nullifierHash,
        freshRecipient.address,
        relayer.address,
        0n,
        TRANCHE_SMALL
      )
    ).to.be.revertedWithCustomError(vault, "NullifierAlreadySpent");
  });

  it("4. [Vitalik Privacy Pools Ragequit] Censored user exits without ASP permission & cannot double-spend via ZK", async function () {
    const { aspOp, maker, relayer, freshRecipient, ragequitAddr, vault } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const decoy = hash3(99n, 100n, TRANCHE_SMALL);
    await vault.connect(maker).depositShieldedDirect(decoy, { value: TRANCHE_SMALL });
    stateTree.insert(decoy);
    aspTree.insert(decoy);

    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const nullifier = 44444444n;
    const secret = 33333333n;
    const commitment = hash3(nullifier, secret, TRANCHE_SMALL);

    await vault
      .connect(maker)
      .createAtomicLock(ethers.sha256(preimage), commitment, 3600, ragequitAddr.address, ethers.ZeroHash, {
        value: TRANCHE_SMALL,
      });
    await vault.connect(relayer).settleAtomicToPool(1, preimage);
    stateTree.insert(commitment);

    // ASP intentionally EXCLUDES the user's commitment from aspRoot!
    await vault.connect(aspOp).publishAspRoot(aspTree.getRoot(), "ipfs://asp-excluding-user");

    // User executes unstoppable ragequit() -> recovers 100% of BNB immediately!
    const balBefore = await ethers.provider.getBalance(ragequitAddr.address);
    await vault.connect(freshRecipient).ragequit(1, nullifier, secret);
    const balAfter = await ethers.provider.getBalance(ragequitAddr.address);
    expect(balAfter - balBefore).to.equal(TRANCHE_SMALL);

    // Even if ASP later adds the leaf, ZK withdrawal MUST revert NullifierAlreadySpent!
    aspTree.insert(commitment);
    await vault.connect(aspOp).publishAspRoot(aspTree.getRoot(), "ipfs://asp-later");
    const zk = await generateWithdrawalProof({
      stateTree,
      aspTree,
      stateIndex: 1,
      aspIndex: 1,
      nullifier,
      secret,
      recipient: freshRecipient.address,
      relayer: relayer.address,
      fee: 0n,
      denomination: TRANCHE_SMALL,
    });
    await expect(
      vault.withdrawShielded(
        zk.calldata.pA,
        zk.calldata.pB,
        zk.calldata.pC,
        zk.stateRoot,
        zk.aspRoot,
        zk.nullifierHash,
        freshRecipient.address,
        relayer.address,
        0n,
        TRANCHE_SMALL
      )
    ).to.be.revertedWithCustomError(vault, "NullifierAlreadySpent");
  });

  it("5. [Adversarial HTLC Security] Blocks wrong preimage, early refund, expired claim, and refunds expired Maker cleanly", async function () {
    const { maker, attacker, ragequitAddr, vault } = await deployFixture();
    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const wrongPreimage = ethers.hexlify(ethers.randomBytes(32));
    const commitment = hash3(123n, 456n, TRANCHE_SMALL);

    await vault
      .connect(maker)
      .createAtomicLock(ethers.sha256(preimage), commitment, 1800, ragequitAddr.address, ethers.ZeroHash, {
        value: TRANCHE_SMALL,
      });

    await expect(vault.connect(attacker).settleAtomicToPool(1, wrongPreimage)).to.be.revertedWithCustomError(
      vault,
      "InvalidPreimage"
    );
    await expect(vault.connect(maker).refundExpiredLock(1)).to.be.revertedWithCustomError(vault, "LockNotExpired");

    // Advance past T_BNB expiry -> settlement blocked, Maker reclaims 100% of locked BNB!
    await ethers.provider.send("evm_increaseTime", [1805]);
    await ethers.provider.send("evm_mine", []);

    await expect(vault.settleAtomicToPool(1, preimage)).to.be.revertedWithCustomError(vault, "LockExpired");
    const balBefore = await ethers.provider.getBalance(maker.address);
    await vault.connect(attacker).refundExpiredLock(1); // permissionless refund sends ONLY to lock.maker!
    const balAfter = await ethers.provider.getBalance(maker.address);
    expect(balAfter - balBefore).to.equal(TRANCHE_SMALL);
  });

  it("6. [Audit Fix #1, #4, #5] Slot reservation tracking, commitment release on expiry & duplicate hashlock rejection", async function () {
    const { maker, ragequitAddr, vault } = await deployFixture();
    const pre1 = ethers.hexlify(ethers.randomBytes(32));
    const h1 = ethers.sha256(pre1);
    const c1 = hash3(1111n, 2222n, TRANCHE_SMALL);

    expect(await vault.getAvailableTreeSlots()).to.equal(1024n);

    await vault.connect(maker).createAtomicLock(h1, c1, 1800, ragequitAddr.address, ethers.ZeroHash, {
      value: TRANCHE_SMALL,
    });
    expect(await vault.activeLockCount()).to.equal(1n);
    expect(await vault.getAvailableTreeSlots()).to.equal(1023n);

    // Audit Fix #5: Duplicate hashlock rejected!
    await expect(
      vault.connect(maker).createAtomicLock(h1, hash3(3333n, 4444n, TRANCHE_SMALL), 1800, ragequitAddr.address, ethers.ZeroHash, {
        value: TRANCHE_SMALL,
      })
    ).to.be.revertedWithCustomError(vault, "DuplicateHashlock");

    // Expire & refund -> Audit Fix #1 frees reserved slot, Audit Fix #4 releases commitment `c1` for retry!
    await ethers.provider.send("evm_increaseTime", [1805]);
    await ethers.provider.send("evm_mine", []);
    await vault.refundExpiredLock(1);

    expect(await vault.activeLockCount()).to.equal(0n);
    expect(await vault.getAvailableTreeSlots()).to.equal(1024n);
    expect(await vault.commitmentExists(c1)).to.equal(false);

    // User retries cleanly with same commitment `c1` under a fresh hashlock `h2`!
    const h2 = ethers.sha256(ethers.hexlify(ethers.randomBytes(32)));
    await vault.connect(maker).createAtomicLock(h2, c1, 1800, ragequitAddr.address, ethers.ZeroHash, {
      value: TRANCHE_SMALL,
    });
    expect(await vault.activeLockCount()).to.equal(1n);
  });

  it("7. [Audit Fix #2 CRITICAL] Retiring a denomination blocks new deposits WITHOUT trapping existing ZK withdrawals", async function () {
    const { owner, aspOp, maker, relayer, freshRecipient, ragequitAddr, vault } = await deployFixture();
    const stateTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);
    const aspTree = new PoseidonMerkleTree(TREE_LEVELS, hash2);

    const preimage = ethers.hexlify(ethers.randomBytes(32));
    const nullifier = 999111n;
    const secret = 888222n;
    const commitment = hash3(nullifier, secret, TRANCHE_SMALL);

    await vault.connect(maker).createAtomicLock(ethers.sha256(preimage), commitment, 3600, ragequitAddr.address, ethers.ZeroHash, {
      value: TRANCHE_SMALL,
    });
    await vault.connect(relayer).settleAtomicToPool(1, preimage);
    stateTree.insert(commitment);
    aspTree.insert(commitment);
    await vault.connect(aspOp).publishAspRoot(aspTree.getRoot(), "ipfs://asp-retire");

    // Owner retires TRANCHE_SMALL from new deposits
    await vault.connect(owner).setDenomination(TRANCHE_SMALL, false);
    await expect(
      vault.connect(maker).depositShieldedDirect(hash3(1n, 2n, TRANCHE_SMALL), { value: TRANCHE_SMALL })
    ).to.be.revertedWithCustomError(vault, "UnsupportedDenomination");

    // Existing user STILL withdraws 100% cleanly via Groth16 ZK proof!
    const zk = await generateWithdrawalProof({
      stateTree,
      aspTree,
      stateIndex: 0,
      aspIndex: 0,
      nullifier,
      secret,
      recipient: freshRecipient.address,
      relayer: relayer.address,
      fee: 0n,
      denomination: TRANCHE_SMALL,
    });
    const balBefore = await ethers.provider.getBalance(freshRecipient.address);
    await vault.withdrawShielded(
      zk.calldata.pA,
      zk.calldata.pB,
      zk.calldata.pC,
      zk.stateRoot,
      zk.aspRoot,
      zk.nullifierHash,
      freshRecipient.address,
      relayer.address,
      0n,
      TRANCHE_SMALL
    );
    expect((await ethers.provider.getBalance(freshRecipient.address)) - balBefore).to.equal(TRANCHE_SMALL);
  });

  it("8. [Audit Fix #3 HIGH] Direct shielded depositor exits via ragequitDirect() without ASP & prevents double-spend", async function () {
    const { maker, vault } = await deployFixture();
    const nullifier = 771122n;
    const secret = 334455n;
    const commitment = hash3(nullifier, secret, TRANCHE_SMALL);

    await vault.connect(maker).depositShieldedDirect(commitment, { value: TRANCHE_SMALL });
    const balBefore = await ethers.provider.getBalance(maker.address);

    // Even a third party can trigger ragequitDirect if given witness, yet funds go ONLY to original depositor (`maker`)!
    const tx = await vault.connect(maker).ragequitDirect(nullifier, secret, TRANCHE_SMALL);
    const rcpt = await tx.wait();
    const gasCost = rcpt!.gasUsed * rcpt!.gasPrice;
    const balAfter = await ethers.provider.getBalance(maker.address);
    expect(balAfter - balBefore + gasCost).to.equal(TRANCHE_SMALL);

    // Second ragequitDirect must fail with NullifierAlreadySpent!
    await expect(vault.connect(maker).ragequitDirect(nullifier, secret, TRANCHE_SMALL)).to.be.revertedWithCustomError(
      vault,
      "NullifierAlreadySpent"
    );
  });
});
