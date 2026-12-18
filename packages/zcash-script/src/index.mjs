import crypto from "node:crypto";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// Zcash transparent P2SH 2-byte version prefixes (ZIP / Zcash Protocol Spec §5.6.1.1)
export const ZCASH_P2SH_PREFIX = {
  mainnet: Uint8Array.from([0x1c, 0xbd]), // produces `t3...`
  testnet: Uint8Array.from([0x1c, 0xba]), // produces `t2...`
};

// Bitcoin / Zcash Script opcodes
export const OP = {
  OP_IF: 0x63,
  OP_ELSE: 0x67,
  OP_ENDIF: 0x68,
  OP_DROP: 0x75,
  OP_DUP: 0x76,
  OP_SIZE: 0x82,
  OP_EQUAL: 0x87,
  OP_EQUALVERIFY: 0x88,
  OP_SHA256: 0xa8,
  OP_HASH160: 0xa9,
  OP_CHECKSIG: 0xac,
  OP_CHECKLOCKTIMEVERIFY: 0xb1,
};

export function sha256Bytes(data) {
  return new Uint8Array(crypto.createHash("sha256").update(data).digest());
}

export function hash160Bytes(data) {
  const s = crypto.createHash("sha256").update(data).digest();
  return new Uint8Array(crypto.createHash("ripemd160").update(s).digest());
}

export function toHex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

export function fromHex(hex) {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  return new Uint8Array(Buffer.from(clean, "hex"));
}

/**
 * Encodes a non-negative integer in Bitcoin/Zcash minimal CScriptNum little-endian format.
 */
export function encodeScriptNum(n) {
  if (!Number.isInteger(n) || n < 0) {
    throw new Error("locktime must be a non-negative integer");
  }
  if (n === 0) return new Uint8Array([]);
  const out = [];
  let v = BigInt(n);
  while (v > 0n) {
    out.push(Number(v & 0xffn));
    v >>= 8n;
  }
  if (out[out.length - 1] & 0x80) {
    out.push(0x00);
  }
  return new Uint8Array(out);
}

export function base58CheckEncode(payload) {
  const checksum = sha256Bytes(sha256Bytes(payload)).slice(0, 4);
  const full = new Uint8Array(payload.length + 4);
  full.set(payload, 0);
  full.set(checksum, payload.length);

  let x = BigInt("0x" + toHex(full));
  const chars = [];
  while (x > 0n) {
    const rem = Number(x % 58n);
    chars.push(BASE58_ALPHABET[rem]);
    x /= 58n;
  }
  for (let i = 0; i < full.length && full[i] === 0; i++) {
    chars.push("1");
  }
  return chars.reverse().join("");
}

export function base58CheckDecode(addr) {
  let x = 0n;
  for (const ch of addr) {
    const idx = BASE58_ALPHABET.indexOf(ch);
    if (idx < 0) throw new Error(`Invalid Base58 character: ${ch}`);
    x = x * 58n + BigInt(idx);
  }
  let hex = x.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const raw = fromHex(hex);
  let leadingZeros = 0;
  for (let i = 0; i < addr.length && addr[i] === "1"; i++) leadingZeros++;
  const full = new Uint8Array(leadingZeros + raw.length);
  full.set(raw, leadingZeros);

  if (full.length < 5) throw new Error("Base58Check payload too short");
  const payload = full.slice(0, full.length - 4);
  const checksum = full.slice(full.length - 4);
  const expected = sha256Bytes(sha256Bytes(payload)).slice(0, 4);
  for (let i = 0; i < 4; i++) {
    if (checksum[i] !== expected[i]) throw new Error("Invalid Base58Check checksum");
  }
  return payload;
}

/**
 * Compiles a real Zcash P2SH Atomic HTLC RedeemScript (compatible with EVM sha256 0x02 precompile):
 *
 *   OP_IF
 *     OP_SIZE 32 OP_EQUALVERIFY
 *     OP_SHA256 <32-byte hashlock> OP_EQUALVERIFY
 *     OP_DUP OP_HASH160 <20-byte makerPubKeyHash>
 *   OP_ELSE
 *     <locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP
 *     OP_DUP OP_HASH160 <20-byte refundPubKeyHash>
 *   OP_ENDIF
 *   OP_EQUALVERIFY OP_CHECKSIG
 *
 * Two-Output Shielded Zcash Transaction Pattern (ZIP-302 Compliant):
 *   - Output 1 (Principal): Shielded spend (`fundingSource: 'shielded'`) -> transparent `t3...`/`t2...` P2SH HTLC
 *     (sender's Zcash Orchard/Sapling address stays 100% shielded).
 *   - Output 2 (ZIP-302 Memo): Companion shielded Sapling/Orchard output to Maker's/user's `u1...` Unified Shielded
 *     Address carrying the 512-byte encrypted ZIP-302 memo (transparent P2SH outputs cannot carry ZIP-302 memos).
 */
export function buildZcashHtlcP2sh({
  hashlockHex,
  makerPubKeyHashHex,
  refundPubKeyHashHex,
  locktimeUnix,
  network = "mainnet",
}) {
  const hashlock = fromHex(hashlockHex);
  const makerPkh = fromHex(makerPubKeyHashHex);
  const refundPkh = fromHex(refundPubKeyHashHex);

  if (hashlock.length !== 32) throw new Error("hashlock must be exactly 32 bytes (SHA-256)");
  if (makerPkh.length !== 20) throw new Error("makerPubKeyHash must be exactly 20 bytes (HASH160)");
  if (refundPkh.length !== 20) throw new Error("refundPubKeyHash must be exactly 20 bytes (HASH160)");
  if (!Number.isInteger(locktimeUnix) || locktimeUnix < 500_000_000 || locktimeUnix > 0xffffffff) throw new Error("locktimeUnix must be a valid 32-bit Unix timestamp in [500_000_000, 0xFFFFFFFF]");

  const lockBytes = encodeScriptNum(locktimeUnix);

  const script = new Uint8Array([
    OP.OP_IF,
    OP.OP_SIZE,
    0x01,
    0x20,
    OP.OP_EQUALVERIFY,
    OP.OP_SHA256,
    0x20,
    ...hashlock,
    OP.OP_EQUALVERIFY,
    OP.OP_DUP,
    OP.OP_HASH160,
    0x14,
    ...makerPkh,
    OP.OP_ELSE,
    lockBytes.length,
    ...lockBytes,
    OP.OP_CHECKLOCKTIMEVERIFY,
    OP.OP_DROP,
    OP.OP_DUP,
    OP.OP_HASH160,
    0x14,
    ...refundPkh,
    OP.OP_ENDIF,
    OP.OP_EQUALVERIFY,
    OP.OP_CHECKSIG,
  ]);

  const scriptHash = hash160Bytes(script);
  const prefix = ZCASH_P2SH_PREFIX[network];
  if (!prefix) throw new Error(`Unsupported Zcash network: ${network}`);

  const addrPayload = new Uint8Array(2 + 20);
  addrPayload.set(prefix, 0);
  addrPayload.set(scriptHash, 2);
  const p2shAddress = base58CheckEncode(addrPayload);

  const asm = [
    "OP_IF",
    "OP_SIZE 32 OP_EQUALVERIFY",
    `OP_SHA256 ${toHex(hashlock)} OP_EQUALVERIFY`,
    `OP_DUP OP_HASH160 ${toHex(makerPkh)}`,
    "OP_ELSE",
    `${locktimeUnix} OP_CHECKLOCKTIMEVERIFY OP_DROP`,
    `OP_DUP OP_HASH160 ${toHex(refundPkh)}`,
    "OP_ENDIF",
    "OP_EQUALVERIFY OP_CHECKSIG",
  ].join(" ");

  return {
    network,
    p2shAddress,
    scriptHashHex: "0x" + toHex(scriptHash),
    redeemScriptHex: "0x" + toHex(script),
    redeemScriptBytes: script.length,
    asm,
  };
}

/**
 * Encodes a ZeroLine commitment binding payload into Zcash's native 512-byte encrypted Shielded Memo
 * field (ZIP-302). Contains ZERO plaintext BSC recipient address — only the Poseidon commitment leaf!
 */
export function encodeZeroLineShieldedMemo({
  version = 3,
  bscChainId = 97,
  vaultAddress,
  trancheWei,
  commitmentHex,
  preCommitmentHex,
  hashlockHex,
  zecTimelockUnix,
  bnbTimelockUnix,
}) {
  if (
    !Number.isInteger(zecTimelockUnix) ||
    !Number.isInteger(bnbTimelockUnix) ||
    zecTimelockUnix < 500_000_000 ||
    zecTimelockUnix > 0xffffffff ||
    bnbTimelockUnix < 500_000_000 ||
    bnbTimelockUnix > 0xffffffff
  ) {
    throw new Error("Timelocks must be integer UNIX timestamps in [500_000_000, 0xFFFFFFFF]");
  }
  if (zecTimelockUnix < bnbTimelockUnix + 1800) {
    throw new Error("Asymmetric timelock safety violated: T_ZEC must exceed T_BNB by at least 30 minutes");
  }
  const preComm = preCommitmentHex || commitmentHex;
  if (typeof preComm !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(preComm)) {
    throw new Error("preCommitmentHex must be a 32-byte 0x-prefixed hex field element");
  }
  const SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const val = BigInt(preComm);
  if (val === 0n || val >= SNARK_SCALAR_FIELD) {
    throw new Error("preCommitmentHex must be in (0, BN254_SNARK_SCALAR_FIELD)");
  }
  const payload = JSON.stringify({
    p: "zeroline",
    v: version,
    cid: bscChainId,
    vault: vaultAddress,
    tranche: String(trancheWei),
    preCommitment: preComm,
    h: hashlockHex,
    tz: zecTimelockUnix,
    tb: bnbTimelockUnix,
  });
  const utf8 = Buffer.from(payload, "utf8");
  if (utf8.length > 512) {
    throw new Error(`Memo exceeds Zcash 512-byte ZIP-302 limit (${utf8.length} bytes)`);
  }
  const padded = Buffer.alloc(512, 0x00);
  utf8.copy(padded, 0);
  return {
    memoText: payload,
    usedBytes: utf8.length,
    remainingBytes: 512 - utf8.length,
    paddedHex: "0x" + padded.toString("hex"),
  };
}

export function decodeZeroLineShieldedMemo(memoTextOrHex) {
  let text = memoTextOrHex;
  if (memoTextOrHex.startsWith("0x")) {
    const raw = Buffer.from(memoTextOrHex.slice(2), "hex");
    const end = raw.indexOf(0x00);
    text = raw.subarray(0, end === -1 ? raw.length : end).toString("utf8");
  }
  const obj = JSON.parse(text);
  if (obj.p !== "zeroline") throw new Error("Not a ZeroLine Zcash memo");
  return obj;
}
