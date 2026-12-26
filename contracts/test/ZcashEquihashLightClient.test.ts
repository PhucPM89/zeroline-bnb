import { expect } from "chai";
import { ethers } from "hardhat";
import fs from "node:fs";
import path from "node:path";

describe("ZcashEquihashLightClient — REAL Zcash Mainnet Equihash (200,9) PoW Verification via EIP-152 blake2f (0x09)", function () {
  this.timeout(60_000);

  const headersPath = path.resolve(__dirname, "./zcash_mainnet_headers.json");
  const realBlocks = JSON.parse(fs.readFileSync(headersPath, "utf8")) as Array<{
    height: number;
    hash_le: string;
    hash_be: string;
    prev_le: string;
    merkle_le: string;
    ntime: number;
    nbits: number;
    header_hex: string;
  }>;

  async function deployLightClient() {
    const g = realBlocks[0]; // Zcash Mainnet #2,800,000 checkpoint
    const Factory = await ethers.getContractFactory("ZcashEquihashLightClient");
    const lc = await Factory.deploy(
      g.height,
      "0x" + g.hash_le,
      "0x" + g.merkle_le,
      g.ntime,
      g.nbits
    );
    await lc.waitForDeployment();
    return { lc, genesis: g };
  }

  it("1. Verifies 3 REAL Consecutive Zcash Mainnet Equihash (200,9) Headers (#2,800,001..#2,800,003) Permissionlessly via 0x09 blake2f + 0x02 sha256", async function () {
    const { lc } = await deployLightClient();
    const [, anyone] = await ethers.getSigners();

    for (let i = 1; i < realBlocks.length; i++) {
      const blk = realBlocks[i];
      const tx = await lc.connect(anyone).submitHeader(blk.header_hex);
      const rcpt = await tx.wait();
      console.log(`      [LIVE CRYPTO] Verified REAL Zcash Mainnet #${blk.height} (${blk.hash_be.slice(0, 20)}...) | gasUsed = ${rcpt!.gasUsed.toString()}`);

      expect(await lc.bestHeight()).to.equal(blk.height);
      expect((await lc.bestBlockHash()).toLowerCase()).to.equal("0x" + blk.hash_le);
      const [merkle, exists] = await lc.getCanonicalMerkleRoot(blk.height);
      expect(exists).to.equal(true);
      expect(merkle.toLowerCase()).to.equal("0x" + blk.merkle_le);
    }
  });

  it("2. [RED-TEAM CRITICAL] Rejects 1-Bit Tampered Equihash (200,9) Solution, Forged Parent, Duplicate Header & Invalid Length", async function () {
    const { lc } = await deployLightClient();
    const blk1 = realBlocks[1];

    // Tamper 1 single bit inside the 1,344-byte Equihash solution
    const raw = Buffer.from(blk1.header_hex.slice(2), "hex");
    raw[200] ^= 0x01;
    await expect(lc.verifyEquihash200_9("0x" + raw.toString("hex"))).to.be.reverted;

    // Submitting #2,800,002 before #2,800,001 reverts with UnknownParentHeader
    await expect(lc.submitHeader(realBlocks[2].header_hex)).to.be.revertedWithCustomError(
      lc,
      "UnknownParentHeader"
    );

    // Honest #2,800,001 passes, duplicate reverts!
    await lc.submitHeader(blk1.header_hex);
    await expect(lc.submitHeader(blk1.header_hex)).to.be.revertedWithCustomError(lc, "DuplicateHeader");

    // Truncated header rejected
    await expect(lc.submitHeader("0x" + raw.subarray(0, 140).toString("hex"))).to.be.revertedWithCustomError(
      lc,
      "InvalidHeaderLength"
    );

    // Trivial-difficulty nBits fake-fork attack rejected by Digishield v3 bound!
    const easyRaw = Buffer.from(realBlocks[2].header_hex.slice(2), "hex");
    // Set nBits (offset 104..108 LE) to trivial 0x1f00ffff (0xff, 0xff, 0x00, 0x1f)
    easyRaw[104] = 0xff;
    easyRaw[105] = 0xff;
    easyRaw[106] = 0x00;
    easyRaw[107] = 0x1f;
    await expect(lc.submitHeader("0x" + easyRaw.toString("hex"))).to.be.revertedWithCustomError(
      lc,
      "DifficultyTargetOutOfDigishieldBounds"
    );
  });
});
