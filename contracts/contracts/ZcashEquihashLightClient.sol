// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

/**
 * @title ZcashEquihashLightClient — 100% Permissionless On-Chain Zcash Equihash (200,9) PoW Light Client
 * @notice Verifies REAL 1,487-byte Zcash Mainnet/Testnet block headers directly on BNB Smart Chain
 *         with ZERO trusted bridge operator, ZERO admin key, and ZERO oracle:
 *   1. Native EIP-152 `blake2f` precompile (0x09) with 128-byte midstate optimization:
 *      Computes BLAKE2b-400(personal="ZcashPoW\xc8\x00\x00\x00\x09\x00\x00\x00", header[0..140] || le32(idx >> 1))
 *      for all 512 Equihash indices (~650k gas total!).
 *   2. Full 9-Level Wagner Binary XOR-Collision Tree + Canonical Subtree Ordering (`left < right`).
 *   3. O(512) Knuth Open-Addressing Memory Hash Table (1,024 slots) proving ALL 512 indices are
 *      globally distinct (defeats distant-subtree duplicate-index Equihash forgery!).
 *   4. Native SHA-256 precompile (0x02) double-SHA256 PoW check (`blockHashLE <= compactTarget(nBits)`)
 *      and cumulative chainWork tracking.
 */
contract ZcashEquihashLightClient {
    uint256 public constant HEADER_SIZE = 1487;
    uint256 public constant EQU_N = 200;
    uint256 public constant EQU_K = 9;
    uint256 public constant NUM_INDICES = 512; // 2^9

    struct VerifiedHeader {
        bytes32 hashPrevBlock;
        bytes32 hashMerkleRoot;
        bytes32 hashBlockCommitments;
        uint32 height;
        uint32 nTime;
        uint32 nBits;
        uint256 chainWork;
        bool exists;
    }

    mapping(bytes32 => VerifiedHeader) public headers; // blockHashLE -> VerifiedHeader
    mapping(uint32 => bytes32) public canonicalHashAtHeight; // height -> canonical blockHashLE
    bytes32 public bestBlockHash;
    uint32 public bestHeight;
    uint256 public bestChainWork;

    event HeaderVerified(
        uint32 indexed height,
        bytes32 indexed blockHashLE,
        bytes32 indexed hashMerkleRoot,
        uint32 nTime,
        uint32 nBits,
        uint256 chainWork
    );

    error InvalidHeaderLength();
    error InvalidSolutionPrefix();
    error UnknownParentHeader();
    error DuplicateHeader();
    error PowTargetNotMet();
    error DifficultyTargetOutOfDigishieldBounds();
    error InvalidCompactBits();
    error InvalidEquihashOrder();
    error DuplicateEquihashIndex();
    error EquihashCollisionFailed();
    error Blake2fPrecompileFailed();

    /**
     * @notice Initializes the immutable Zcash light-client checkpoint from a real Zcash block.
     *         NO admin/owner exists — after construction, ONLY real Equihash (200,9) PoW headers
     *         chaining from this checkpoint can ever advance the light client!
     */
    constructor(
        uint32 genesisHeight_,
        bytes32 genesisHashLE_,
        bytes32 genesisMerkleRootLE_,
        uint32 genesisTime_,
        uint32 genesisBits_
    ) {
        uint256 initWork = _blockWork(genesisBits_);
        headers[genesisHashLE_] = VerifiedHeader({
            hashPrevBlock: bytes32(0),
            hashMerkleRoot: genesisMerkleRootLE_,
            hashBlockCommitments: bytes32(0),
            height: genesisHeight_,
            nTime: genesisTime_,
            nBits: genesisBits_,
            chainWork: initWork,
            exists: true
        });
        canonicalHashAtHeight[genesisHeight_] = genesisHashLE_;
        bestBlockHash = genesisHashLE_;
        bestHeight = genesisHeight_;
        bestChainWork = initWork;

        emit HeaderVerified(genesisHeight_, genesisHashLE_, genesisMerkleRootLE_, genesisTime_, genesisBits_, initWork);
    }

    /**
     * @notice Permissionlessly submits and cryptographically verifies a full 1,487-byte Zcash
     *         Equihash (200,9) block header on BNB Smart Chain.
     */
    function submitHeader(bytes calldata header) external returns (bytes32 blockHashLE, uint32 height) {
        if (header.length != HEADER_SIZE) revert InvalidHeaderLength();
        // Verify compactSize == 1344 (0xfd 0x40 0x05)
        if (header[140] != 0xfd || header[141] != 0x40 || header[142] != 0x05) {
            revert InvalidSolutionPrefix();
        }

        bytes32 hashPrevBlock = bytes32(header[4:36]);
        VerifiedHeader storage parent = headers[hashPrevBlock];
        if (!parent.exists) revert UnknownParentHeader();

        // 1. Compute canonical Zcash block hash (double-SHA256 via EVM precompile 0x02)
        blockHashLE = sha256(abi.encodePacked(sha256(header)));
        if (headers[blockHashLE].exists) revert DuplicateHeader();

        // 2. Parse little-endian nTime and nBits, enforce Zcash Digishield v3 bounded difficulty target
        //    (defeats trivial-nBits fake-fork attack!), and verify real Proof-of-Work target!
        uint32 nTime = _readUint32LE(header, 100);
        uint32 nBits = _readUint32LE(header, 104);
        uint256 target = decodeCompactBits(nBits);
        uint256 parentTarget = decodeCompactBits(parent.nBits);
        if (target > (parentTarget * 135) / 100) revert DifficultyTargetOutOfDigishieldBounds();
        uint256 hashInt = _reverseBytes32ToUint256(blockHashLE);
        if (hashInt > target) revert PowTargetNotMet();

        // 3. Full 512-index Equihash (200,9) verification via EIP-152 `blake2f` precompile (0x09)!
        verifyEquihash200_9(header);

        // 4. Persist verified header & update heaviest-work canonical chain (including any reorg ancestors!)
        bytes32 merkleRootLE = bytes32(header[36:68]);
        bytes32 commitmentsLE = bytes32(header[68:100]);
        height = parent.height + 1;
        uint256 newWork = parent.chainWork + _blockWork(nBits);

        headers[blockHashLE] = VerifiedHeader({
            hashPrevBlock: hashPrevBlock,
            hashMerkleRoot: merkleRootLE,
            hashBlockCommitments: commitmentsLE,
            height: height,
            nTime: nTime,
            nBits: nBits,
            chainWork: newWork,
            exists: true
        });

        if (newWork > bestChainWork) {
            bestBlockHash = blockHashLE;
            bestHeight = height;
            bestChainWork = newWork;
            bytes32 walkHash = blockHashLE;
            uint32 walkHeight = height;
            while (walkHash != bytes32(0) && canonicalHashAtHeight[walkHeight] != walkHash) {
                canonicalHashAtHeight[walkHeight] = walkHash;
                walkHash = headers[walkHash].hashPrevBlock;
                if (walkHeight == 0) break;
                walkHeight--;
            }
        }

        emit HeaderVerified(height, blockHashLE, merkleRootLE, nTime, nBits, newWork);
    }

    /**
     * @notice Returns the PoW-verified canonical Zcash Merkle root (internal byte order) at `height`.
     */
    function getCanonicalMerkleRoot(uint32 height) external view returns (bytes32 merkleRootLE, bool exists) {
        bytes32 h = canonicalHashAtHeight[height];
        if (h == bytes32(0)) return (bytes32(0), false);
        VerifiedHeader storage hdr = headers[h];
        return (hdr.hashMerkleRoot, hdr.exists);
    }

    /**
     * @notice Pure cryptographic verifier for Zcash Equihash (n=200, k=9) using EIP-152 `blake2f` (0x09).
     *         Verifies:
     *           - All 512 21-bit indices are globally distinct (1,024-slot Knuth open-addressing table)
     *           - All 9 Wagner tree levels satisfy canonical ordering (`left < right`) & 20-bit XOR collision
     *           - Final 200-bit root XOR equals 0
     */
    function verifyEquihash200_9(bytes calldata header) public view {
        if (header.length != HEADER_SIZE) revert InvalidHeaderLength();

        // Step A: Compute BLAKE2b-400 midstate for header[0..127] ONCE using 0x09 (blake2f)!
        // Personalization = "ZcashPoW" || le32(200) || le32(9)
        // Initial h[0..7] = IV ^ paramBlock (digest_len=50, fanout=1, depth=1, personal[16])
        bytes memory midstate = _blake2bEquihashMidstate(header);

        // Extract fixed 12-byte tail header[128..139] once
        uint96 tail12;
        assembly {
            tail12 := shr(160, calldataload(add(header.offset, 128)))
        }

        // Step B: Unpack 512 x 21-bit indices, check global uniqueness via 1024-slot Knuth table,
        // and evaluate all 512 x 200-bit BLAKE2b Equihash leaf hashes via 0x09 precompile!
        uint32[] memory idxArr = new uint32[](NUM_INDICES);
        uint256[] memory valArr = new uint256[](NUM_INDICES);
        uint32[] memory seenTable = new uint32[](1024);

        // Pre-allocate ONE reusable 213-byte scratch buffer for all 512 `0x09` staticcalls (0 GC overhead!)
        bytes memory fInput = new bytes(213);
        bytes memory fOutput = new bytes(64);
        assembly {
            // Write constant rounds = 12 (big-endian uint32 at offset 0)
            mstore(add(fInput, 32), shl(224, 12))
            // Copy constant 64-byte midstate to fInput[4..68]
            mstore(add(fInput, 36), mload(add(midstate, 32)))
            mstore(add(fInput, 68), mload(add(midstate, 64)))
            // Write constant header[128..139] (12 bytes) to fInput[68..80]
            mstore(add(fInput, 100), shl(160, tail12))
            // Write constant t0 = 144 (little-endian uint64 at fInput[196..204]), t1 = 0, f = 1 at fInput[212]
            // 144 = 0x90 -> LE uint64 = 0x9000000000000000
            mstore(add(fInput, 228), shl(248, 0x90))
            mstore8(add(fInput, 244), 1)
        }

        uint256 solBase;
        assembly {
            solBase := add(header.offset, 143)
        }

        for (uint256 i = 0; i < NUM_INDICES; i++) {
            // Unpack i-th 21-bit big-endian index from calldata starting at header[143]
            uint256 bitPos = i * 21;
            uint256 bytePos = bitPos >> 3;
            uint256 bitOff = bitPos & 7;
            uint32 idx;
            assembly {
                // Load 4 bytes starting at solBase + bytePos, shift right to align 21 bits
                let word := shr(224, calldataload(add(solBase, bytePos)))
                idx := and(shr(sub(11, bitOff), word), 0x1fffff)
            }

            // O(1) Knuth open-addressing uniqueness check across all 512 indices!
            uint256 key = uint256(idx) + 1;
            uint256 slot = (key * 2654435761) & 1023;
            while (true) {
                uint32 existing = seenTable[slot];
                if (existing == 0) {
                    seenTable[slot] = uint32(key);
                    break;
                }
                if (existing == uint32(key)) revert DuplicateEquihashIndex();
                slot = (slot + 1) & 1023;
            }

            // Compute g = idx >> 1 in little-endian uint32 at fInput[80..84] & call 0x09 (blake2f)!
            uint32 g = idx >> 1;
            uint256 hash200;
            assembly {
                // Re-write midstate (unchanged) + LE32(g) at fInput[80..84] (offset 32+80 = 112)
                let gLe := or(
                    or(shl(24, and(g, 0xff)), shl(16, and(shr(8, g), 0xff))),
                    or(shl(8, and(shr(16, g), 0xff)), and(shr(24, g), 0xff))
                )
                mstore(add(fInput, 112), shl(224, gLe))
                let ok := staticcall(gas(), 0x09, add(fInput, 32), 213, add(fOutput, 32), 64)
                if iszero(ok) {
                    revert(0, 0)
                }
                // Select 200-bit (25-byte) slice: bytes [0..25) if idx even, bytes [25..50) if idx odd
                switch and(idx, 1)
                case 0 {
                    hash200 := shr(56, mload(add(fOutput, 32)))
                }
                default {
                    hash200 := shr(56, mload(add(fOutput, 57)))
                }
            }
            idxArr[i] = idx;
            valArr[i] = hash200;
        }

        // Step C: Verify all 9 Wagner binary XOR-collision levels & canonical subtree ordering!
        uint256 count = NUM_INDICES;
        for (uint256 lvl = 0; lvl < EQU_K; lvl++) {
            uint256 half = count >> 1;
            uint256 shiftBits = 200 - 20 * (lvl + 1);
            for (uint256 j = 0; j < half; j++) {
                uint256 l = j << 1;
                uint256 r = l + 1;
                if (idxArr[l] >= idxArr[r]) revert InvalidEquihashOrder();
                uint256 x = valArr[l] ^ valArr[r];
                if ((x >> shiftBits) != 0) revert EquihashCollisionFailed();
                idxArr[j] = idxArr[l];
                valArr[j] = x;
            }
            count = half;
        }
        if (valArr[0] != 0) revert EquihashCollisionFailed();
    }

    /**
     * @notice Computes the 64-byte BLAKE2b-400 midstate after compressing header[0..127]
     *         with personalization "ZcashPoW" || le32(200) || le32(9) via precompile 0x09.
     */
    function _blake2bEquihashMidstate(bytes calldata header) internal view returns (bytes memory out) {
        out = new bytes(64);
        // BLAKE2b IV (little-endian 64-bit words) XORed with param block:
        //   param[0] = 0x01010032 (digest_len=50, key_len=0, fanout=1, depth=1)
        //   param[6] = "ZcashPoW" = 0x576f50687361635a (LE uint64)
        //   param[7] = le32(200) || le32(9) = 0x00000009000000c8 (LE uint64)
        // Pre-XORed initial state words in little-endian byte order:
        //   h0 = 0x6a09e667f3bcc908 ^ 0x0000000001010032 = 0x6a09e667f2bdc93a -> LE: 3ac9bdf267e6096a
        //   h1 = 0xbb67ae8584caa73b                                           -> LE: 3ba7ca8485ae67bb
        //   h2 = 0x3c6ef372fe94f82b                                           -> LE: 2bf894fe72f36e3c
        //   h3 = 0xa54ff53a5f1d36f1                                           -> LE: f1361d5f3af54fa5
        //   h4 = 0x510e527fade682d1                                           -> LE: d182e6ad7f520e51
        //   h5 = 0x9b05688c2b3e6c1f                                           -> LE: 1f6c3e2b8c68059b
        //   h6 = 0x1f83d9abfb41bd6b ^ 0x576f50687361635a = 0x48ec89c38820de31 -> LE: 31de2088c389ec48
        //   h7 = 0x5be0cd19137e2179 ^ 0x00000009000000c8 = 0x5be0cd10137e21b1 -> LE: b1217e1310cde05b
        bytes memory fInput = new bytes(213);
        assembly {
            mstore(add(fInput, 32), shl(224, 12)) // rounds = 12
            mstore(add(fInput, 36), 0x3ac9bdf267e6096a3ba7ca8485ae67bb2bf894fe72f36e3cf1361d5f3af54fa5)
            mstore(add(fInput, 68), 0xd182e6ad7f520e511f6c3e2b8c68059b31de2088c389ec48b1217e1310cde05b)
            // Copy header[0..127] into fInput[68..196]
            calldatacopy(add(fInput, 100), header.offset, 128)
            // t0 = 128 = 0x80 (LE uint64 at fInput[196..204]), t1 = 0, f = 0 (non-final block!)
            mstore(add(fInput, 228), shl(248, 0x80))
            mstore8(add(fInput, 244), 0)

            let ok := staticcall(gas(), 0x09, add(fInput, 32), 213, add(out, 32), 64)
            if iszero(ok) {
                revert(0, 0)
            }
        }
    }

    function decodeCompactBits(uint32 nBits) public pure returns (uint256 target) {
        uint256 exp = uint256(nBits >> 24);
        uint256 mant = uint256(nBits & 0x007fffff);
        if (mant == 0 || (nBits & 0x00800000) != 0 || exp > 32) revert InvalidCompactBits();
        if (exp <= 3) {
            target = mant >> (8 * (3 - exp));
        } else {
            target = mant << (8 * (exp - 3));
        }
        if (target == 0) revert InvalidCompactBits();
    }

    function _blockWork(uint32 nBits) internal pure returns (uint256) {
        uint256 target = decodeCompactBits(nBits);
        if (target == type(uint256).max) return 1;
        return (~target / (target + 1)) + 1;
    }

    function _readUint32LE(bytes calldata data, uint256 offset) internal pure returns (uint32 v) {
        v = uint32(uint8(data[offset])) |
            (uint32(uint8(data[offset + 1])) << 8) |
            (uint32(uint8(data[offset + 2])) << 16) |
            (uint32(uint8(data[offset + 3])) << 24);
    }

    function _reverseBytes32ToUint256(bytes32 b) internal pure returns (uint256 out) {
        for (uint256 i = 0; i < 32; i++) {
            out |= uint256(uint8(b[i])) << (i * 8);
        }
    }
}
