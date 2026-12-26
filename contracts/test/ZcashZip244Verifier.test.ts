import { expect } from "chai";
import { ethers } from "hardhat";
import fs from "node:fs";
import path from "node:path";

describe("ZcashZip244Verifier — World's First On-Chain EVM Zcash NU5 (v5 / ZIP-244) BLAKE2b-256 + Equihash (200,9) PoW Verification", function () {
  const fixture = JSON.parse(
    fs.readFileSync(path.join(__dirname, "zcash_nu5_real_proof.json"), "utf8")
  );

  it("1. [ERA-DEFINING FIRST] Verifies REAL Zcash Mainnet #3,717,122 Equihash PoW + REAL NU5 v5 (ZIP-244) TX c869d923...3ac5 Bit-for-Bit On-Chain via 0x09 blake2f", async function () {
    const g = fixture.genesis3717121;
    const b = fixture.block3717122;
    const tx = fixture.nu5Tx;

    const LightClient = await ethers.getContractFactory("ZcashEquihashLightClient");
    const lc = await LightClient.deploy(g.height, "0x" + g.hash_le, "0x" + g.merkle_le, g.ntime, g.nbits);

    const Zip244 = await ethers.getContractFactory("ZcashZip244Verifier");
    const z244 = await Zip244.deploy();

    // Step 1: Verify REAL Zcash Mainnet Block #3,717,122 Equihash (200,9) PoW header on-chain!
    const txHdr = await lc.submitHeader(b.header_hex);
    const rcptHdr = await txHdr.wait();
    expect(await lc.bestHeight()).to.equal(3717122);
    console.log(`      [LIVE NU5 POW] Verified REAL Zcash Mainnet #3,717,122 (${b.hash_be.slice(0, 20)}...) | gasUsed = ${rcptHdr!.gasUsed}`);

    // Step 2: Compute exact ZIP-244 BLAKE2b-256 TXID on-chain via 0x09 blake2f & verify against real Zcash Mainnet txid!
    const [txidLE, branchId, nIn, nOut] = await z244.computeZip244Txid(
      tx.rawHex,
      ethers.ZeroHash,
      ethers.ZeroHash
    );
    expect(txidLE.toLowerCase()).to.equal(tx.txidLE.toLowerCase());
    expect(nIn).to.equal(1);
    expect(nOut).to.equal(2);

    // Step 3: Verify Merkle inclusion of REAL NU5 v5 TX inside PoW-verified #3,717,122 hashMerkleRoot!
    const txVerify = await z244.verifyNu5TxInclusionInLightClient(
      await lc.getAddress(),
      3717122,
      tx.rawHex,
      ethers.ZeroHash,
      ethers.ZeroHash,
      tx.merkleBranch,
      tx.txIndex
    );
    const rcptV = await txVerify.wait();
    expect(await z244.verifiedNu5TxHeight(tx.txidLE)).to.equal(3717122);
    console.log(`      [LIVE ZIP-244] Verified REAL Zcash Mainnet NU5 v5 TX ${tx.txidBE.slice(0, 20)}... (branch=${branchId}) | gasUsed = ${rcptV!.gasUsed}`);
  });

  it("2. [RED-TEAM CRITICAL] Rejects 1-Bit Tampered Real NU5 v5 TX, Legacy v4 TX, and Forged Merkle Index", async function () {
    const g = fixture.genesis3717121;
    const b = fixture.block3717122;
    const tx = fixture.nu5Tx;

    const LightClient = await ethers.getContractFactory("ZcashEquihashLightClient");
    const lc = await LightClient.deploy(g.height, "0x" + g.hash_le, "0x" + g.merkle_le, g.ntime, g.nbits);
    await lc.submitHeader(b.header_hex);

    const Zip244 = await ethers.getContractFactory("ZcashZip244Verifier");
    const z244 = await Zip244.deploy();

    // Attack A: Flip 1 bit in real NU5 v5 TX value/output byte -> ZIP-244 BLAKE2b-256 txid changes -> Merkle proof REVERTS!
    const buf = Buffer.from(tx.rawHex.slice(2), "hex");
    buf[buf.length - 10] ^= 0x01;
    await expect(
      z244.verifyNu5TxInclusionInLightClient(
        await lc.getAddress(),
        3717122,
        "0x" + buf.toString("hex"),
        ethers.ZeroHash,
        ethers.ZeroHash,
        tx.merkleBranch,
        tx.txIndex
      )
    ).to.be.revertedWithCustomError(z244, "InvalidNu5MerkleProof");

    // Attack B: Legacy v4 transaction prefix (04000080) rejected as NotNu5Version5Tx
    const v4Buf = Buffer.from(tx.rawHex.slice(2), "hex");
    v4Buf[0] = 0x04;
    await expect(
      z244.computeZip244Txid("0x" + v4Buf.toString("hex"), ethers.ZeroHash, ethers.ZeroHash)
    ).to.be.revertedWithCustomError(z244, "NotNu5Version5Tx");

    // Attack C: Wrong txIndex rejected
    await expect(
      z244.verifyNu5TxInclusionInLightClient(
        await lc.getAddress(),
        3717122,
        tx.rawHex,
        ethers.ZeroHash,
        ethers.ZeroHash,
        tx.merkleBranch,
        tx.txIndex + 1
      )
    ).to.be.revertedWithCustomError(z244, "InvalidNu5MerkleProof");
  });
});
