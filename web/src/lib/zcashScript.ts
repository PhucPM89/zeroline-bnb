import crypto from "node:crypto";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

const ZCASH_P2SH_PREFIX = {
  mainnet: Uint8Array.from([0x1c, 0xbd]), // t3...
  testnet: Uint8Array.from([0x1c, 0xba]), // t2...
} as const;

const OP = {
  OP_IF: 0x63,
  OP_ELSE: 0x67,
  OP_ENDIF: 0x68,
  OP_DROP: 0x75,
  OP_DUP: 0x76,
  OP_SIZE: 0x82,
  OP_EQUALVERIFY: 0x88,
  OP_SHA256: 0xa8,
  OP_HASH160: 0xa9,
  OP_CHECKSIG: 0xac,
  OP_CHECKLOCKTIMEVERIFY: 0xb1,
};

export function sha256Bytes(data: Uint8Array | Buffer): Uint8Array {
  return new Uint8Array(crypto.createHash("sha256").update(data).digest());
}

export function hash160Bytes(data: Uint8Array | Buffer): Uint8Array {
  const s = crypto.createHash("sha256").update(data).digest();
  return new Uint8Array(crypto.createHash("ripemd160").update(s).digest());
}

export function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function fromHex(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  return new Uint8Array(Buffer.from(clean, "hex"));
}

function encodeScriptNum(n: number): Uint8Array {
  if (!Number.isInteger(n) || n < 0) throw new Error("Invalid script number");
  if (n === 0) return new Uint8Array([]);
  const out: number[] = [];
  let v = BigInt(n);
  while (v > 0n) {
    out.push(Number(v & 0xffn));
    v >>= 8n;
  }
  if (out[out.length - 1] & 0x80) out.push(0x00);
  return new Uint8Array(out);
}

function base58CheckEncode(payload: Uint8Array): string {
  const checksum = sha256Bytes(sha256Bytes(payload)).slice(0, 4);
  const full = new Uint8Array(payload.length + 4);
  full.set(payload, 0);
  full.set(checksum, payload.length);

  let x = BigInt("0x" + toHex(full));
  const chars: string[] = [];
  while (x > 0n) {
    chars.push(BASE58_ALPHABET[Number(x % 58n)]);
    x /= 58n;
  }
  for (let i = 0; i < full.length && full[i] === 0; i++) chars.push("1");
  return chars.reverse().join("");
}

export function buildZcashHtlcP2sh(params: {
  hashlockHex: string;
  makerPubKeyHashHex: string;
  refundPubKeyHashHex: string;
  locktimeUnix: number;
  network?: "mainnet" | "testnet";
}) {
  const network = params.network ?? "mainnet";
  const hashlock = fromHex(params.hashlockHex);
  const makerPkh = fromHex(params.makerPubKeyHashHex);
  const refundPkh = fromHex(params.refundPubKeyHashHex);
  if (hashlock.length !== 32) throw new Error("hashlock must be 32 bytes");
  if (makerPkh.length !== 20 || refundPkh.length !== 20) throw new Error("pubKeyHash must be 20 bytes");
  if (!Number.isInteger(params.locktimeUnix) || params.locktimeUnix < 500_000_000 || params.locktimeUnix > 0xffffffff) {
    throw new Error("locktimeUnix must be a valid 32-bit Unix timestamp in [500_000_000, 0xFFFFFFFF]");
  }

  const lockBytes = encodeScriptNum(params.locktimeUnix);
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
  const addrPayload = new Uint8Array(22);
  addrPayload.set(ZCASH_P2SH_PREFIX[network], 0);
  addrPayload.set(scriptHash, 2);

  return {
    network,
    p2shAddress: base58CheckEncode(addrPayload),
    scriptHashHex: "0x" + toHex(scriptHash),
    redeemScriptHex: "0x" + toHex(script),
    redeemScriptBytes: script.length,
    asm: [
      "OP_IF",
      "OP_SIZE 32 OP_EQUALVERIFY",
      `OP_SHA256 ${toHex(hashlock)} OP_EQUALVERIFY`,
      `OP_DUP OP_HASH160 ${toHex(makerPkh)}`,
      "OP_ELSE",
      `${params.locktimeUnix} OP_CHECKLOCKTIMEVERIFY OP_DROP`,
      `OP_DUP OP_HASH160 ${toHex(refundPkh)}`,
      "OP_ENDIF",
      "OP_EQUALVERIFY OP_CHECKSIG",
    ].join(" "),
  };
}

export function encodeZeroLineShieldedMemo(params: {
  bscChainId: number;
  vaultAddress: string;
  trancheWei: string;
  commitmentHex?: string;
  preCommitmentHex?: string;
  hashlockHex: string;
  zecTimelockUnix: number;
  bnbTimelockUnix: number;
}) {
  if (
    !Number.isInteger(params.zecTimelockUnix) ||
    !Number.isInteger(params.bnbTimelockUnix) ||
    params.zecTimelockUnix < 500_000_000 ||
    params.zecTimelockUnix > 0xffffffff ||
    params.bnbTimelockUnix < 500_000_000 ||
    params.bnbTimelockUnix > 0xffffffff
  ) {
    throw new Error("Timelocks must be integer UNIX timestamps in [500_000_000, 0xFFFFFFFF]");
  }
  if (params.zecTimelockUnix < params.bnbTimelockUnix + 1800) {
    throw new Error("T_ZEC must exceed T_BNB by at least 30 minutes");
  }
  const preComm = params.preCommitmentHex || params.commitmentHex;
  if (typeof preComm !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(preComm)) {
    throw new Error("preCommitmentHex must be a 32-byte 0x-prefixed hex field element");
  }
  const SNARK_SCALAR_FIELD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
  const val = BigInt(preComm);
  if (val === 0n || val >= SNARK_SCALAR_FIELD) {
    throw new Error("preCommitmentHex must be in (0, BN254_SNARK_SCALAR_FIELD)");
  }
  const memoText = JSON.stringify({
    p: "zeroline",
    v: 3,
    cid: params.bscChainId,
    vault: params.vaultAddress,
    tranche: params.trancheWei,
    preCommitment: preComm,
    h: params.hashlockHex,
    tz: params.zecTimelockUnix,
    tb: params.bnbTimelockUnix,
  });
  const utf8 = Buffer.from(memoText, "utf8");
  if (utf8.length > 512) throw new Error("Memo exceeds 512-byte ZIP-302 limit");
  const padded = Buffer.alloc(512, 0x00);
  utf8.copy(padded, 0);
  return {
    memoText,
    usedBytes: utf8.length,
    remainingBytes: 512 - utf8.length,
    paddedHex: "0x" + padded.toString("hex"),
  };
}
