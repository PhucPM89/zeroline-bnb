import test from "node:test";
import assert from "node:assert/strict";
import {
  base58CheckDecode,
  buildZcashHtlcP2sh,
  decodeZeroLineShieldedMemo,
  encodeZeroLineShieldedMemo,
  sha256Bytes,
  toHex,
} from "../src/index.mjs";

test("Compiles valid Zcash mainnet (t3) & testnet (t2) P2SH OP_SHA256 + CLTV HTLC scripts", () => {
  const preimage = Buffer.from("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "hex");
  const hashlockHex = "0x" + toHex(sha256Bytes(preimage));
  const makerPkh = "0x1111111111111111111111111111111111111111";
  const refundPkh = "0x2222222222222222222222222222222222222222";
  const locktime = 1800000000;

  const mainRes = buildZcashHtlcP2sh({
    hashlockHex,
    makerPubKeyHashHex: makerPkh,
    refundPubKeyHashHex: refundPkh,
    locktimeUnix: locktime,
    network: "mainnet",
  });
  assert.ok(mainRes.p2shAddress.startsWith("t3"), `Expected t3..., got ${mainRes.p2shAddress}`);
  assert.equal(base58CheckDecode(mainRes.p2shAddress).length, 22);
  assert.ok(mainRes.asm.includes("OP_SHA256") && mainRes.asm.includes("OP_CHECKLOCKTIMEVERIFY"));

  const testRes = buildZcashHtlcP2sh({
    hashlockHex,
    makerPubKeyHashHex: makerPkh,
    refundPubKeyHashHex: refundPkh,
    locktimeUnix: locktime,
    network: "testnet",
  });
  assert.ok(testRes.p2shAddress.startsWith("t2"), `Expected t2..., got ${testRes.p2shAddress}`);
  assert.equal(mainRes.scriptHashHex, testRes.scriptHashHex);
});

test("Encodes & decodes ZeroLine 512-byte Zcash Shielded Memo and enforces asymmetric timelock + BN254 scalar bounds", () => {
  const validPreComm = "0x00" + "ab".repeat(31);
  const memo = encodeZeroLineShieldedMemo({
    bscChainId: 97,
    vaultAddress: "0x3925f7Cc5Ea24ecb05945Bc33C210856420db8fa",
    trancheWei: "10000000000000000",
    preCommitmentHex: validPreComm,
    hashlockHex: "0x" + "cd".repeat(32),
    zecTimelockUnix: 1800007200,
    bnbTimelockUnix: 1800003600,
  });
  assert.ok(memo.usedBytes <= 512);
  assert.equal((memo.paddedHex.length - 2) / 2, 512);
  const decoded = decodeZeroLineShieldedMemo(memo.paddedHex);
  assert.equal(decoded.cid, 97);
  assert.equal(decoded.p, "zeroline");
  assert.equal(decoded.preCommitment, validPreComm);

  // Asymmetric timelock violation must throw!
  assert.throws(() =>
    encodeZeroLineShieldedMemo({
      bscChainId: 97,
      vaultAddress: "0x3925f7Cc5Ea24ecb05945Bc33C210856420db8fa",
      trancheWei: "10000000000000000",
      preCommitmentHex: validPreComm,
      hashlockHex: "0x" + "cd".repeat(32),
      zecTimelockUnix: 1800003700,
      bnbTimelockUnix: 1800003600,
    })
  );

  // Out-of-range preCommitmentHex (>= BN254_SNARK_SCALAR_FIELD) must throw!
  assert.throws(() =>
    encodeZeroLineShieldedMemo({
      bscChainId: 97,
      vaultAddress: "0x3925f7Cc5Ea24ecb05945Bc33C210856420db8fa",
      trancheWei: "10000000000000000",
      preCommitmentHex: "0x" + "ab".repeat(32),
      hashlockHex: "0x" + "cd".repeat(32),
      zecTimelockUnix: 1800007200,
      bnbTimelockUnix: 1800003600,
    })
  );
});
