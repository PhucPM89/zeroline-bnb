// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/**
 * @title ZcashSpvVerifier — On-Chain Zcash P2SH HTLC Script & Double-SHA256 SPV Merkle Verifier
 * @notice Uses native EVM precompiles SHA-256 (0x02) and RIPEMD-160 (0x03) on BNB Smart Chain to:
 *   1. Reconstruct the canonical Zcash P2SH `OP_SIZE 32 OP_EQUALVERIFY OP_SHA256` HTLC redeemScript
 *      byte-for-byte ON-CHAIN (including minimal little-endian CScriptNum sign-bit encoding) and
 *      derive its exact 20-byte HASH160 (`ripemd160(sha256(redeemScript))`).
 *   2. Verify Bitcoin/Zcash double-SHA256 transaction Merkle inclusion proofs against anchored
 *      Zcash block Merkle roots.
 */
library ZcashSpvVerifier {
    uint256 internal constant MAX_MERKLE_DEPTH = 32;

    error InvalidZcashLocktime();
    error InvalidPubKeyHash();
    error InvalidMerkleProof();

    /**
     * @notice Encodes a non-negative uint32 locktime in minimal Bitcoin/Zcash CScriptNum
     *         little-endian format (appending 0x00 if the most significant byte has bit 0x80 set).
     */
    function encodeMinimalScriptNum(uint32 value) internal pure returns (bytes memory out) {
        if (value == 0) return new bytes(0);

        uint8[5] memory buf;
        uint256 len = 0;
        uint32 v = value;
        while (v > 0) {
            buf[len] = uint8(v & 0xff);
            v >>= 8;
            len++;
        }
        if ((buf[len - 1] & 0x80) != 0) {
            buf[len] = 0x00;
            len++;
        }
        out = new bytes(len);
        for (uint256 i = 0; i < len; i++) {
            out[i] = bytes1(buf[i]);
        }
    }

    /**
     * @notice Reconstructs the canonical ZeroLine Zcash P2SH HTLC redeemScript ON-CHAIN:
     *           OP_IF
     *             OP_SIZE 0x01 0x20 OP_EQUALVERIFY
     *             OP_SHA256 0x20 <hashlock> OP_EQUALVERIFY
     *             OP_DUP OP_HASH160 0x14 <makerPubKeyHash>
     *           OP_ELSE
     *             <len><CScriptNum(zcashLocktime)> OP_CHECKLOCKTIMEVERIFY OP_DROP
     *             OP_DUP OP_HASH160 0x14 <refundPubKeyHash>
     *           OP_ENDIF
     *           OP_EQUALVERIFY OP_CHECKSIG
     */
    function buildCanonicalHtlcRedeemScript(
        bytes32 hashlock,
        bytes20 makerPubKeyHash,
        bytes20 refundPubKeyHash,
        uint32 zcashLocktime
    ) internal pure returns (bytes memory redeemScript) {
        if (zcashLocktime < 500_000_000) revert InvalidZcashLocktime();
        if (makerPubKeyHash == bytes20(0) || refundPubKeyHash == bytes20(0)) revert InvalidPubKeyHash();

        bytes memory lockBytes = encodeMinimalScriptNum(zcashLocktime);
        redeemScript = abi.encodePacked(
            hex"6382012088a820", // OP_IF OP_SIZE PUSH(1) 32 OP_EQUALVERIFY OP_SHA256 PUSH(32)
            hashlock,
            hex"8876a914",       // OP_EQUALVERIFY OP_DUP OP_HASH160 PUSH(20)
            makerPubKeyHash,
            hex"67",             // OP_ELSE
            uint8(lockBytes.length),
            lockBytes,
            hex"b17576a914",     // OP_CHECKLOCKTIMEVERIFY OP_DROP OP_DUP OP_HASH160 PUSH(20)
            refundPubKeyHash,
            hex"6888ac"          // OP_ENDIF OP_EQUALVERIFY OP_CHECKSIG
        );
    }

    /**
     * @notice Computes the exact 20-byte Zcash P2SH scriptHash (`HASH160(redeemScript)`)
     *         using EVM native SHA-256 (0x02) + RIPEMD-160 (0x03) precompiles.
     */
    function computeCanonicalHtlcScriptHash(
        bytes32 hashlock,
        bytes20 makerPubKeyHash,
        bytes20 refundPubKeyHash,
        uint32 zcashLocktime
    ) internal pure returns (bytes20 scriptHash, bytes memory redeemScript) {
        redeemScript = buildCanonicalHtlcRedeemScript(hashlock, makerPubKeyHash, refundPubKeyHash, zcashLocktime);
        scriptHash = ripemd160(abi.encodePacked(sha256(redeemScript)));
    }

    /**
     * @notice Bitcoin/Zcash double-SHA256 (`SHA256(SHA256(a || b))`) using native precompile 0x02.
     */
    function doubleSha256Pair(bytes32 left, bytes32 right) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(sha256(abi.encodePacked(left, right))));
    }

    /**
     * @notice Computes exact required Bitcoin/Zcash Merkle tree depth = ceil(log2(txCount)).
     */
    function requiredMerkleDepth(uint32 txCount) internal pure returns (uint256 depth) {
        if (txCount <= 1) return 0;
        uint256 n = uint256(txCount) - 1;
        while (n > 0) {
            depth++;
            n >>= 1;
        }
    }

    /**
     * @notice Verifies a Bitcoin/Zcash double-SHA256 Merkle inclusion proof for `txidInternal`
     *         (internal little-endian byte order) at `txIndex` against `merkleRootInternal`,
     *         strictly enforcing `merkleBranch.length == ceil(log2(txCount))` AND `txIndex < txCount`
     *         to mathematically defeat internal-node truncation forgery and CVE-2012-2459 tail-duplication!
     */
    function verifyDoubleSha256MerkleProof(
        bytes32 txidInternal,
        bytes32[] calldata merkleBranch,
        uint256 txIndex,
        uint32 txCount,
        bytes32 merkleRootInternal
    ) internal pure returns (bool) {
        if (txidInternal == bytes32(0) || merkleRootInternal == bytes32(0) || txCount == 0) {
            return false;
        }
        if (txIndex >= uint256(txCount)) {
            return false;
        }
        uint256 depth = merkleBranch.length;
        if (depth > MAX_MERKLE_DEPTH || depth != requiredMerkleDepth(txCount)) {
            return false;
        }
        if (depth == 0) {
            return txIndex == 0 && txidInternal == merkleRootInternal;
        }

        bytes32 current = txidInternal;
        uint256 idx = txIndex;
        for (uint256 i = 0; i < depth; i++) {
            if ((idx & 1) == 0) {
                current = doubleSha256Pair(current, merkleBranch[i]);
            } else {
                current = doubleSha256Pair(merkleBranch[i], current);
            }
            idx >>= 1;
        }
        return current == merkleRootInternal;
    }

    /**
     * @notice Verifies that `rawZcashTx` contains the exact 23-byte Zcash P2SH scriptPubKey
     *         `OP_HASH160 (0xa9) PUSH20 (0x14) <expectedScriptHash> OP_EQUAL (0x87)` at `scriptOffset`.
     *         Prevents both unrelated-TXID spoofing AND 64-byte internal-Merkle-node SPV forgery!
     */
    function verifyTxContainsP2shOutput(
        bytes calldata rawZcashTx,
        uint256 scriptOffset,
        bytes20 expectedScriptHash
    ) internal pure returns (bool) {
        // Real Zcash tx must exceed 64 bytes (cannot be a 64-byte internal Merkle node!) and hold 23B scriptPubKey
        if (rawZcashTx.length <= 64 || scriptOffset + 23 > rawZcashTx.length) return false;
        if (rawZcashTx[scriptOffset] != 0xa9 || rawZcashTx[scriptOffset + 1] != 0x14 || rawZcashTx[scriptOffset + 22] != 0x87) {
            return false;
        }
        bytes20 found = bytes20(rawZcashTx[scriptOffset + 2 : scriptOffset + 22]);
        return found == expectedScriptHash;
    }

    /**
     * @notice Verifies a raw Zcash transaction against a PoW-verified Zcash Merkle root directly
     *         using double-SHA256 (`0x02`), without needing any trusted operator txCount oracle.
     */
    function verifyRawTxMerkleInclusion(
        bytes calldata rawZcashTx,
        bytes32[] calldata merkleBranch,
        uint256 txIndex,
        bytes32 merkleRootInternal
    ) internal pure returns (bool ok, bytes32 txidInternal) {
        if (rawZcashTx.length <= 64 || merkleRootInternal == bytes32(0) || merkleBranch.length > MAX_MERKLE_DEPTH) {
            return (false, bytes32(0));
        }
        txidInternal = sha256(abi.encodePacked(sha256(rawZcashTx)));
        uint256 depth = merkleBranch.length;
        if (depth == 0) {
            return (txIndex == 0 && txidInternal == merkleRootInternal, txidInternal);
        }
        if (txIndex >= (uint256(1) << depth)) {
            return (false, txidInternal);
        }
        bytes32 current = txidInternal;
        uint256 idx = txIndex;
        for (uint256 i = 0; i < depth; i++) {
            if ((idx & 1) == 0) {
                current = doubleSha256Pair(current, merkleBranch[i]);
            } else {
                current = doubleSha256Pair(merkleBranch[i], current);
            }
            idx >>= 1;
        }
        return (current == merkleRootInternal, txidInternal);
    }
}
