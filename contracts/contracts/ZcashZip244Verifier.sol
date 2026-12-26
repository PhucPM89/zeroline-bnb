// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {ZcashSpvVerifier} from "./ZcashSpvVerifier.sol";

interface IZcashEquihashLightClientV7 {
    function getCanonicalMerkleRoot(uint32 height) external view returns (bytes32 merkleRootLE, bool exists);
}

/**
 * @title ZcashZip244Verifier v7.0 — World's First Full 3-Pool (Transparent + 100%-Shielded Sapling +
 *        100%-Shielded Orchard Halo 2) Zcash NU5 (v5 / ZIP-244) BLAKE2b-256 Verifier on BNB Smart Chain
 *
 * @notice Uses EVM precompile `0x09` (EIP-152 `blake2f`) to compute bit-exact ZIP-244 structured TXIDs
 *         for ANY Zcash Mainnet NU5 v5 (`0x80000005`) transaction across ALL 3 Zcash value pools:
 *           1. Transparent Bundle (`ZTxIdPrevoutHash`, `ZTxIdSequencHash`, `ZTxIdOutputsHash`, `ZTxIdTranspaHash`)
 *           2. Sapling Shielded Bundle (`ZTxIdSSpendCHash`, `ZTxIdSSpendNHash`, `ZTxIdSSpendsHash`,
 *              `ZTxIdSOutC__Hash`, `ZTxIdSOutM__Hash`, `ZTxIdSOutN__Hash`, `ZTxIdSOutputHash`, `ZTxIdSaplingHash`)
 *              — extracts real Sapling nullifier (`nf`), output note commitment (`cmu`), shared anchor & valueBalance!
 *           3. Orchard Halo 2 Shielded Bundle (`ZTxIdOrcActCHash`, `ZTxIdOrcActMHash`, `ZTxIdOrcActNHash`,
 *              `ZTxIdOrchardHash`) — extracts real Orchard nullifier (`nf`), commitment (`cmx`), anchor & valueBalance!
 */
contract ZcashZip244Verifier {
    uint256 private constant IV0 = 0x6a09e667f3bcc908;
    uint256 private constant IV1 = 0xbb67ae8584caa73b;
    uint256 private constant IV2 = 0x3c6ef372fe94f82b;
    uint256 private constant IV3 = 0xa54ff53a5f1d36f1;
    uint256 private constant IV4 = 0x510e527fade682d1;
    uint256 private constant IV5 = 0x9b05688c2b3e6c1f;
    uint256 private constant IV6 = 0x1f83d9abfb41bd6b;
    uint256 private constant IV7 = 0x5be0cd19137e2179;

    bytes16 private constant PERS_HEADERS = bytes16("ZTxIdHeadersHash");
    bytes16 private constant PERS_PREVOUT = bytes16("ZTxIdPrevoutHash");
    bytes16 private constant PERS_SEQUENC = bytes16("ZTxIdSequencHash");
    bytes16 private constant PERS_OUTPUTS = bytes16("ZTxIdOutputsHash");
    bytes16 private constant PERS_TRANSPA = bytes16("ZTxIdTranspaHash");
    bytes16 private constant PERS_SAPLING = bytes16("ZTxIdSaplingHash");
    bytes16 private constant PERS_SSPENDC = bytes16("ZTxIdSSpendCHash");
    bytes16 private constant PERS_SSPENDN = bytes16("ZTxIdSSpendNHash");
    bytes16 private constant PERS_SSPENDS = bytes16("ZTxIdSSpendsHash");
    bytes16 private constant PERS_SOUTC = bytes16("ZTxIdSOutC__Hash");
    bytes16 private constant PERS_SOUTM = bytes16("ZTxIdSOutM__Hash");
    bytes16 private constant PERS_SOUTN = bytes16("ZTxIdSOutN__Hash");
    bytes16 private constant PERS_SOUTPUT = bytes16("ZTxIdSOutputHash");
    bytes16 private constant PERS_ORCHARD = bytes16("ZTxIdOrchardHash");
    bytes16 private constant PERS_ORCACTC = bytes16("ZTxIdOrcActCHash");
    bytes16 private constant PERS_ORCACTM = bytes16("ZTxIdOrcActMHash");
    bytes16 private constant PERS_ORCACTN = bytes16("ZTxIdOrcActNHash");

    struct ParsedNu5Tx {
        bytes32 txidLE;
        bytes4 consensusBranchId;
        uint32 transparentInputs;
        uint32 transparentOutputs;
        uint32 saplingSpends;
        uint32 saplingOutputs;
        uint32 orchardActions;
        bytes32 saplingDigest;
        bytes32 orchardDigest;
        bytes32 firstShieldedNullifier;
        bytes32 firstShieldedCommitment;
        bytes32 shieldedAnchor;
    }

    error NotNu5Version5Tx();
    error MalformedNu5Tx();
    error UnknownZcashBlock();
    error InvalidNu5MerkleProof();

    event RealNu5TxVerified(
        uint32 indexed zcashHeight,
        bytes32 indexed txidLE,
        bytes4 consensusBranchId,
        uint256 txIndex,
        uint32 transparentInputs,
        uint32 transparentOutputs,
        uint32 saplingSpends,
        uint32 saplingOutputs,
        uint32 orchardActions,
        bytes32 firstShieldedNullifier,
        bytes32 shieldedAnchor
    );

    mapping(bytes32 => uint32) public verifiedNu5TxHeight;
    mapping(bytes32 => bytes32) public verifiedShieldedNullifier;

    function blake2b256(bytes memory data, bytes16 pers16) public view returns (bytes32 out) {
        bytes memory state = new bytes(64);
        uint64 h0 = uint64(IV0 ^ 0x01010020);
        uint64 h1 = uint64(IV1);
        uint64 h2 = uint64(IV2);
        uint64 h3 = uint64(IV3);
        uint64 h4 = uint64(IV4);
        uint64 h5 = uint64(IV5);

        uint64 p0;
        uint64 p1;
        assembly {
            let rawP := pers16
            for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                p0 := or(p0, shl(mul(i, 8), byte(i, rawP)))
                p1 := or(p1, shl(mul(i, 8), byte(add(i, 8), rawP)))
            }
        }
        uint64 h6 = uint64(IV6) ^ p0;
        uint64 h7 = uint64(IV7) ^ p1;

        assembly {
            let s := add(state, 32)
            function storeLE64(ptr, val) {
                for { let i := 0 } lt(i, 8) { i := add(i, 1) } {
                    mstore8(add(ptr, i), and(shr(mul(i, 8), val), 0xff))
                }
            }
            storeLE64(s, h0)
            storeLE64(add(s, 8), h1)
            storeLE64(add(s, 16), h2)
            storeLE64(add(s, 24), h3)
            storeLE64(add(s, 32), h4)
            storeLE64(add(s, 40), h5)
            storeLE64(add(s, 48), h6)
            storeLE64(add(s, 56), h7)
        }

        uint256 len = data.length;
        uint256 blocks = len == 0 ? 1 : (len + 127) / 128;
        bytes memory fInput = new bytes(213);

        for (uint256 b = 0; b < blocks; b++) {
            uint256 start = b * 128;
            uint256 end = start + 128;
            bool isFinal = (b == blocks - 1);
            if (end > len) end = len;
            uint64 t = uint64(isFinal ? len : end);

            assembly {
                let inp := add(fInput, 32)
                let st := add(state, 32)
                mstore(inp, shl(224, 12))
                mstore(add(inp, 4), mload(st))
                mstore(add(inp, 36), mload(add(st, 32)))
                mstore(add(inp, 68), 0)
                mstore(add(inp, 100), 0)
                mstore(add(inp, 132), 0)
                mstore(add(inp, 164), 0)
                let dSrc := add(add(data, 32), start)
                let sliceLen := sub(end, start)
                for { let j := 0 } lt(j, sliceLen) { j := add(j, 1) } {
                    mstore8(add(add(inp, 68), j), byte(0, mload(add(dSrc, j))))
                }
                mstore(add(inp, 196), 0)
                for { let j := 0 } lt(j, 8) { j := add(j, 1) } {
                    mstore8(add(add(inp, 196), j), and(shr(mul(j, 8), t), 0xff))
                }
                mstore8(add(inp, 212), isFinal)

                let ok := staticcall(gas(), 0x09, inp, 213, st, 64)
                if iszero(ok) {
                    revert(0, 0)
                }
            }
        }

        assembly {
            out := mload(add(state, 32))
        }
    }

    /**
     * @notice Full 3-Pool ZIP-225 + ZIP-244 Parser & BLAKE2b-256 TXID Computer (Transparent + Sapling + Orchard).
     *         Verifies the entire serialized raw Zcash Mainnet NU5 v5 transaction byte-for-byte with 0 trusted digests!
     */
    function computeFullZip244Txid(bytes calldata rawV5Tx) public view returns (ParsedNu5Tx memory res) {
        if (rawV5Tx.length < 25) revert MalformedNu5Tx();
        if (
            rawV5Tx[0] != 0x05 ||
            rawV5Tx[1] != 0x00 ||
            rawV5Tx[2] != 0x00 ||
            rawV5Tx[3] != 0x80 ||
            rawV5Tx[4] != 0x0a ||
            rawV5Tx[5] != 0x27 ||
            rawV5Tx[6] != 0xa7 ||
            rawV5Tx[7] != 0x26
        ) {
            revert NotNu5Version5Tx();
        }

        res.consensusBranchId = bytes4(rawV5Tx[8:12]);
        bytes32 headerDigest = blake2b256(rawV5Tx[0:20], PERS_HEADERS);

        uint256 off = 20;
        bytes32 transparentDigest;
        (transparentDigest, res.transparentInputs, res.transparentOutputs, off) = _parseTransparent(rawV5Tx, off);

        (
            res.saplingDigest,
            res.saplingSpends,
            res.saplingOutputs,
            res.firstShieldedNullifier,
            res.firstShieldedCommitment,
            res.shieldedAnchor,
            off
        ) = _parseSapling(rawV5Tx, off);

        bytes32 orchNf;
        bytes32 orchCmx;
        bytes32 orchAnchor;
        (res.orchardDigest, res.orchardActions, orchNf, orchCmx, orchAnchor, off) = _parseOrchard(rawV5Tx, off);
        if (off != rawV5Tx.length) revert MalformedNu5Tx();

        if (res.firstShieldedNullifier == bytes32(0) && orchNf != bytes32(0)) {
            res.firstShieldedNullifier = orchNf;
            res.firstShieldedCommitment = orchCmx;
            res.shieldedAnchor = orchAnchor;
        }

        bytes16 txPers = bytes16(abi.encodePacked(bytes12("ZcashTxHash_"), res.consensusBranchId));
        res.txidLE = blake2b256(
            abi.encodePacked(headerDigest, transparentDigest, res.saplingDigest, res.orchardDigest),
            txPers
        );
    }

    /**
     * @notice Permissionlessly verifies ANY real Zcash Mainnet NU5 v5 transaction (Transparent, 100%-Shielded Sapling,
     *         or 100%-Shielded Orchard Halo 2) directly against `ZcashEquihashLightClient`'s PoW-verified Merkle root!
     */
    function verifyFullNu5TxInLightClient(
        address lightClient,
        uint32 zcashHeight,
        bytes calldata rawV5Tx,
        bytes32[] calldata merkleBranch,
        uint256 txIndex
    ) external returns (ParsedNu5Tx memory res) {
        (bytes32 merkleRootLE, bool exists) = IZcashEquihashLightClientV7(lightClient).getCanonicalMerkleRoot(
            zcashHeight
        );
        if (!exists || merkleRootLE == bytes32(0)) revert UnknownZcashBlock();

        res = computeFullZip244Txid(rawV5Tx);
        if (!_verifyMerkleLeaf(res.txidLE, merkleBranch, txIndex, merkleRootLE)) {
            revert InvalidNu5MerkleProof();
        }

        verifiedNu5TxHeight[res.txidLE] = zcashHeight;
        if (res.firstShieldedNullifier != bytes32(0)) {
            verifiedShieldedNullifier[res.txidLE] = res.firstShieldedNullifier;
        }

        emit RealNu5TxVerified(
            zcashHeight,
            res.txidLE,
            res.consensusBranchId,
            txIndex,
            res.transparentInputs,
            res.transparentOutputs,
            res.saplingSpends,
            res.saplingOutputs,
            res.orchardActions,
            res.firstShieldedNullifier,
            res.shieldedAnchor
        );
    }

    function _parseTransparent(bytes calldata raw, uint256 off)
        internal
        view
        returns (bytes32 digest, uint32 nIn32, uint32 nOut32, uint256 nextOff)
    {
        uint256 nIn;
        (nIn, off) = _readCompactSize(raw, off);
        bytes memory prevouts = new bytes(nIn * 36);
        bytes memory sequences = new bytes(nIn * 4);
        for (uint256 i = 0; i < nIn; i++) {
            if (off + 36 > raw.length) revert MalformedNu5Tx();
            _copyCalldata(raw, off, prevouts, i * 36, 36);
            off += 36;
            uint256 sLen;
            (sLen, off) = _readCompactSize(raw, off);
            if (off + sLen + 4 > raw.length) revert MalformedNu5Tx();
            off += sLen;
            _copyCalldata(raw, off, sequences, i * 4, 4);
            off += 4;
        }

        uint256 nOut;
        (nOut, off) = _readCompactSize(raw, off);
        uint256 outStart = off;
        for (uint256 i = 0; i < nOut; i++) {
            if (off + 8 > raw.length) revert MalformedNu5Tx();
            off += 8;
            uint256 pkLen;
            (pkLen, off) = _readCompactSize(raw, off);
            if (off + pkLen > raw.length) revert MalformedNu5Tx();
            off += pkLen;
        }
        bytes memory outBytes = raw[outStart:off];
        if (nIn == 0 && nOut == 0) {
            digest = blake2b256(new bytes(0), PERS_TRANSPA);
        } else {
            digest = blake2b256(
                abi.encodePacked(
                    blake2b256(prevouts, PERS_PREVOUT),
                    blake2b256(sequences, PERS_SEQUENC),
                    blake2b256(outBytes, PERS_OUTPUTS)
                ),
                PERS_TRANSPA
            );
        }
        return (digest, uint32(nIn), uint32(nOut), off);
    }

    function _parseSapling(bytes calldata raw, uint256 off)
        internal
        view
        returns (
            bytes32 sapDigest,
            uint32 nSpends32,
            uint32 nOut32,
            bytes32 firstNf,
            bytes32 firstCmu,
            bytes32 sharedAnchor,
            uint256 nextOff
        )
    {
        uint256 nSpends;
        (nSpends, off) = _readCompactSize(raw, off);
        uint256 spendsStart = off;
        if (off + nSpends * 96 > raw.length) revert MalformedNu5Tx();
        off += nSpends * 96;

        uint256 nOut;
        (nOut, off) = _readCompactSize(raw, off);
        uint256 outsStart = off;
        if (off + nOut * 756 > raw.length) revert MalformedNu5Tx();
        off += nOut * 756;

        if (nSpends == 0 && nOut == 0) {
            return (blake2b256(new bytes(0), PERS_SAPLING), 0, 0, bytes32(0), bytes32(0), bytes32(0), off);
        }

        if (off + 8 > raw.length) revert MalformedNu5Tx();
        bytes8 valBal = bytes8(raw[off:off + 8]);
        off += 8;

        if (nSpends > 0) {
            if (off + 32 > raw.length) revert MalformedNu5Tx();
            sharedAnchor = bytes32(raw[off:off + 32]);
            off += 32;
        }

        // Skip Groth16 proofs (192B*nSpends), spendAuthSigs (64B*nSpends), output proofs (192B*nOut), bindingSig (64B)
        uint256 tailLen = nSpends * 256 + nOut * 192 + 64;
        if (off + tailLen > raw.length) revert MalformedNu5Tx();
        off += tailLen;

        bytes32 spDigest;
        if (nSpends == 0) {
            spDigest = blake2b256(new bytes(0), PERS_SSPENDS);
        } else {
            bytes memory spC = new bytes(nSpends * 32);
            bytes memory spN = new bytes(nSpends * 96);
            firstNf = bytes32(raw[spendsStart + 32:spendsStart + 64]);
            for (uint256 i = 0; i < nSpends; i++) {
                uint256 sOff = spendsStart + i * 96;
                _copyCalldata(raw, sOff + 32, spC, i * 32, 32); // nf
                _copyCalldata(raw, sOff, spN, i * 96, 32); // cv
                _writeBytes32(spN, i * 96 + 32, sharedAnchor); // shared anchor
                _copyCalldata(raw, sOff + 64, spN, i * 96 + 64, 32); // rk
            }
            spDigest = blake2b256(
                abi.encodePacked(blake2b256(spC, PERS_SSPENDC), blake2b256(spN, PERS_SSPENDN)),
                PERS_SSPENDS
            );
        }

        bytes32 soDigest;
        if (nOut == 0) {
            soDigest = blake2b256(new bytes(0), PERS_SOUTPUT);
        } else {
            bytes memory outC = new bytes(nOut * 116);
            bytes memory outM = new bytes(nOut * 512);
            bytes memory outN = new bytes(nOut * 128);
            firstCmu = bytes32(raw[outsStart + 32:outsStart + 64]);
            for (uint256 i = 0; i < nOut; i++) {
                uint256 oOff = outsStart + i * 756;
                // compact: cmu(32) || epk(32) || enc[0..52]
                _copyCalldata(raw, oOff + 32, outC, i * 116, 116);
                // memos: enc[52..564] (512B)
                _copyCalldata(raw, oOff + 148, outM, i * 512, 512);
                // noncompact: cv(32) || enc[564..580](16) || outCiphertext(80)
                _copyCalldata(raw, oOff, outN, i * 128, 32);
                _copyCalldata(raw, oOff + 660, outN, i * 128 + 32, 96);
            }
            soDigest = blake2b256(
                abi.encodePacked(
                    blake2b256(outC, PERS_SOUTC),
                    blake2b256(outM, PERS_SOUTM),
                    blake2b256(outN, PERS_SOUTN)
                ),
                PERS_SOUTPUT
            );
        }

        sapDigest = blake2b256(abi.encodePacked(spDigest, soDigest, valBal), PERS_SAPLING);
        return (sapDigest, uint32(nSpends), uint32(nOut), firstNf, firstCmu, sharedAnchor, off);
    }

    function _parseOrchard(bytes calldata raw, uint256 off)
        internal
        view
        returns (
            bytes32 orchDigest,
            uint32 nAct32,
            bytes32 firstNf,
            bytes32 firstCmx,
            bytes32 anchor,
            uint256 nextOff
        )
    {
        uint256 nAct;
        (nAct, off) = _readCompactSize(raw, off);
        if (nAct == 0) {
            return (blake2b256(new bytes(0), PERS_ORCHARD), 0, bytes32(0), bytes32(0), bytes32(0), off);
        }
        uint256 actStart = off;
        if (off + nAct * 820 + 41 > raw.length) revert MalformedNu5Tx();
        off += nAct * 820;

        bytes1 flags = raw[off];
        bytes8 valBal = bytes8(raw[off + 1:off + 9]);
        anchor = bytes32(raw[off + 9:off + 41]);
        off += 41;

        uint256 proofLen;
        (proofLen, off) = _readCompactSize(raw, off);
        uint256 tailLen = proofLen + nAct * 64 + 64;
        if (off + tailLen > raw.length) revert MalformedNu5Tx();
        off += tailLen;

        bytes memory oC = new bytes(nAct * 148);
        bytes memory oM = new bytes(nAct * 512);
        bytes memory oN = new bytes(nAct * 160);
        firstNf = bytes32(raw[actStart + 32:actStart + 64]);
        firstCmx = bytes32(raw[actStart + 96:actStart + 128]);
        for (uint256 i = 0; i < nAct; i++) {
            uint256 aOff = actStart + i * 820;
            // compact: nf(32) || cmx(32) || epk(32) || enc[0..52]
            _copyCalldata(raw, aOff + 32, oC, i * 148, 32);
            _copyCalldata(raw, aOff + 96, oC, i * 148 + 32, 116);
            // memos: enc[52..564] (512B)
            _copyCalldata(raw, aOff + 212, oM, i * 512, 512);
            // noncompact: cv(32) || rk(32) || enc[564..580](16) || outCiphertext(80)
            _copyCalldata(raw, aOff, oN, i * 160, 32);
            _copyCalldata(raw, aOff + 64, oN, i * 160 + 32, 32);
            _copyCalldata(raw, aOff + 724, oN, i * 160 + 64, 96);
        }

        orchDigest = blake2b256(
            abi.encodePacked(
                blake2b256(oC, PERS_ORCACTC),
                blake2b256(oM, PERS_ORCACTM),
                blake2b256(oN, PERS_ORCACTN),
                flags,
                valBal,
                anchor
            ),
            PERS_ORCHARD
        );
        return (orchDigest, uint32(nAct), firstNf, firstCmx, anchor, off);
    }

    function _copyCalldata(
        bytes calldata src,
        uint256 srcOff,
        bytes memory dst,
        uint256 dstOff,
        uint256 len
    ) internal pure {
        assembly {
            calldatacopy(add(add(dst, 32), dstOff), add(src.offset, srcOff), len)
        }
    }

    function _writeBytes32(bytes memory dst, uint256 dstOff, bytes32 val) internal pure {
        assembly {
            mstore(add(add(dst, 32), dstOff), val)
        }
    }

    function _verifyMerkleLeaf(
        bytes32 leafLE,
        bytes32[] calldata branch,
        uint256 txIndex,
        bytes32 expectedRootLE
    ) internal pure returns (bool) {
        uint256 depth = branch.length;
        if (depth == 0) return txIndex == 0 && leafLE == expectedRootLE;
        if (depth > 32 || txIndex >= (uint256(1) << depth)) return false;
        bytes32 cur = leafLE;
        uint256 idx = txIndex;
        for (uint256 i = 0; i < depth; i++) {
            if ((idx & 1) == 0) {
                cur = ZcashSpvVerifier.doubleSha256Pair(cur, branch[i]);
            } else {
                cur = ZcashSpvVerifier.doubleSha256Pair(branch[i], cur);
            }
            idx >>= 1;
        }
        return cur == expectedRootLE;
    }

    function _readCompactSize(bytes calldata data, uint256 off) internal pure returns (uint256 val, uint256 nextOff) {
        if (off >= data.length) revert MalformedNu5Tx();
        uint8 first = uint8(data[off]);
        if (first < 253) return (first, off + 1);
        if (first == 253) {
            if (off + 3 > data.length) revert MalformedNu5Tx();
            return (uint256(uint8(data[off + 1])) | (uint256(uint8(data[off + 2])) << 8), off + 3);
        }
        if (first == 254) {
            if (off + 5 > data.length) revert MalformedNu5Tx();
            val =
                uint256(uint8(data[off + 1])) |
                (uint256(uint8(data[off + 2])) << 8) |
                (uint256(uint8(data[off + 3])) << 16) |
                (uint256(uint8(data[off + 4])) << 24);
            return (val, off + 5);
        }
        revert MalformedNu5Tx();
    }
}
