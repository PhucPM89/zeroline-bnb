// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ZcashSpvVerifier} from "./ZcashSpvVerifier.sol";

interface IZeroLineGroth16Verifier {
    function verifyProof(
        uint256[2] calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2] calldata _pC,
        uint256[9] calldata _pubSignals
    ) external view returns (bool);
}

interface IPoseidon2 {
    function poseidon(uint256[2] calldata input) external pure returns (uint256);
}

interface IPoseidon3 {
    function poseidon(uint256[3] calldata input) external pure returns (uint256);
}

interface IZcashEquihashLightClient {
    function bestHeight() external view returns (uint32);
    function getCanonicalMerkleRoot(uint32 height) external view returns (bytes32 merkleRootLE, bool exists);
}

/**
 * @title ZeroLineVault v4.0 — Trustless On-Chain Zcash P2SH/SPV + 0-BNB Gasless Relayer Atomic
 *        Settlement + Compliant Maker-Blind Dual-Root Groth16 Shielded Pool on BNB Smart Chain
 *
 * @notice v4.0 First-Principles Breakthroughs (Combining Trustless Zcash Verification + ZK Privacy):
 *   1. On-Chain Canonical Zcash `OP_SIZE 32` P2SH Bytecode Verification (`0x02` SHA-256 + `0x03` RIPEMD-160):
 *      `createAtomicLock` reconstructs the exact Zcash P2SH HTLC redeemScript ON-CHAIN from
 *      `(hashlock, makerZecPkh, refundZecPkh, zcashLocktime)`, derives its canonical 20-byte
 *      `zcashScriptHash` mathematically, and enforces `zcashLocktime >= bscExpiresAt + 30 min`
 *      on-chain (killing asymmetric-timelock griefing and spoofed scriptHash metadata!).
 *   2. End-to-End 0-BNB Gasless Relayer Atomic Settlement (`relayerSettlementTip` + Anti-Frontrun Burn):
 *      A brand-new ZEC holder with 0 BNB NEVER needs pre-existing BNB gas to call `settleAtomicToPool`!
 *      Makers fund `denomination + relayerSettlementTip`; any permissionless relayer who submits the
 *      revealed `preimage` collects the tip cleanly (while a Maker attempting to self-frontrun the
 *      relayer has the tip forfeited to `accruedAntiSpamFees`), then relays the Groth16 withdrawal
 *      straight into a fresh 0-nonce BNB wallet!
 *   3. On-Chain Zcash Double-SHA256 SPV Merkle Inclusion Verification (`anchorZcashBlock` +
 *      `verifyLockZcashFundingSpv`): verifies real Zcash TX inclusion against anchored Zcash block
 *      Merkle roots using native SHA-256 (0x02) precompiles.
 *   4. All v3.3–v3.5 Red-Team Invariants Preserved:
 *      On-chain `leaf = Poseidon3(preCommitment, denomination, domain)`, Depth-12 Poseidon tree
 *      (4,096 leaves, 256-root history), revocable ASP Proof-of-Innocence, unstoppable zero-plaintext
 *      `ragequitShielded()`, pull-over-push `claimableRefunds`, preimage-frontrun immunity.
 */
contract ZeroLineVault is Ownable, ReentrancyGuard {
    uint32 public constant TREE_LEVELS = 12; // 2^12 = 4,096 shielded leaves
    uint32 public constant MAX_LEAVES = uint32(1) << TREE_LEVELS;
    uint32 public constant ROOT_HISTORY_SIZE = 256;
    uint32 public constant MAX_ACTIVE_LOCKS_PER_MAKER = 32;
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint64 public constant MIN_TIMELOCK = 15 minutes;
    uint64 public constant MAX_TIMELOCK = 7 days;
    uint64 public constant MIN_ZCASH_TIMELOCK_GAP = 30 minutes; // Enforced ON-CHAIN: T_ZEC >= T_BNB + 30m!
    uint256 public constant MAX_RELAYER_SETTLEMENT_TIP = 0.005 ether;
    uint256 public constant RAGEQUIT_ANTI_SPAM_FEE_BPS = 200; // 2% on ragequit only (0% normal withdraw)
    uint256 public constant EXPIRED_LOCK_FEE_BPS = 100; // 1% anti-spam bond on expired locks
    uint256 public constant BPS_DENOMINATOR = 10_000;

    enum LockState {
        None,
        Active,
        SettledToPool,
        Refunded
    }

    struct AtomicLock {
        address maker;
        bytes32 hashlock;             // sha256(preimage) — matches Zcash OP_SHA256
        uint256 preCommitment;        // Poseidon2(nullifier, secret) supplied by user
        uint256 leaf;                 // Poseidon3(preCommitment, denomination, domain) computed ON-CHAIN!
        uint256 denomination;         // Exact shielded tranche in wei
        uint256 relayerSettlementTip; // Gasless relayer tip paid on settleAtomicToPool!
        uint64 expiresAt;             // T_BNB
        uint32 zcashLocktime;         // T_ZEC (on-chain verified >= expiresAt + 30 min!)
        bytes20 makerZecPkh;          // 20-byte Zcash HASH160(makerPubKey)
        bytes20 refundZecPkh;         // 20-byte Zcash HASH160(userRefundPubKey)
        bytes20 zcashScriptHash;      // ON-CHAIN derived HASH160(canonical OP_SIZE 32 P2SH redeemScript)!
        bool spvFundingVerified;      // True once Zcash TX double-SHA256 Merkle proof is verified on-chain
        bytes32 spvZcashTxid;         // Verified Zcash funding TXID (internal byte order)
        LockState state;
    }

    struct ZcashBlockAnchor {
        bytes32 blockHash;
        bytes32 merkleRoot; // Internal byte order (Bitcoin/Zcash double-SHA256 Merkle root)
        uint32 txCount;     // Exact block TX count -> defeats internal-node forgery & CVE-2012-2459!
        uint64 anchoredAt;
        bool exists;
    }

    IZeroLineGroth16Verifier public immutable verifier;
    IPoseidon2 public immutable poseidon2;
    IPoseidon3 public immutable poseidon3;
    uint256 public immutable domain; // Poseidon2(block.chainid, uint256(uint160(address(this))))

    address public aspOperator;
    uint256 public nextLockId = 1;
    uint256 public accruedAntiSpamFees;

    mapping(uint256 => bool) public depositDenominationEnabled;
    mapping(uint256 => bool) public everSupportedDenomination;

    mapping(uint256 => AtomicLock) public locks;
    mapping(uint256 => bool) public leafExists;
    mapping(uint256 => bool) public preCommitmentUsed;
    mapping(bytes32 => bool) public hashlockUsed;
    mapping(address => mapping(bytes32 => bool)) public activeMakerHashlock;
    mapping(address => uint32) public makerActiveLocks;
    mapping(address => uint256) public claimableRefunds; // Pull-over-push for maker refunds & fallback relayer tips
    uint32 public activeLockCount;

    // Anchored Zcash Block Headers & Permissionless PoW Zcash Equihash (200,9) Light Client
    IZcashEquihashLightClient public zcashLightClient;
    mapping(uint32 => ZcashBlockAnchor) public zcashBlocks;
    mapping(bytes32 => bool) public spvTxidUsed; // Kills cross-lock Zcash TXID replay!
    uint32 public latestAnchoredZcashHeight;

    // On-chain Depth-12 Poseidon Incremental Merkle Tree (`stateRoot`)
    uint32 public nextLeafIndex;
    uint256[TREE_LEVELS] public zeros;
    uint256[TREE_LEVELS] public filledSubtrees;
    uint256[ROOT_HISTORY_SIZE] public stateRoots;
    uint32 public currentRootIndex;

    // Revocable Association Set Provider (`aspRoot`) history
    uint256 public latestAspRoot;
    mapping(uint256 => bool) public knownAspRoots;

    // Spent domain-separated nullifier registry
    mapping(uint256 => bool) public nullifierUsed;

    event DenominationUpdated(uint256 indexed denominationWei, bool depositEnabled);
    event ZcashBlockAnchored(uint32 indexed zcashHeight, bytes32 blockHash, bytes32 merkleRoot, address indexed operator);
    event LockZcashSpvVerified(uint256 indexed lockId, uint32 indexed zcashHeight, bytes32 indexed zcashTxid, uint256 txIndex);
    event AtomicLockCreated(
        uint256 indexed lockId,
        address indexed maker,
        bytes32 indexed hashlock,
        uint256 preCommitment,
        uint256 leaf,
        uint256 denomination,
        uint256 relayerSettlementTip,
        uint64 expiresAt,
        uint32 zcashLocktime,
        bytes20 zcashScriptHash
    );
    event AtomicSettledToPool(
        uint256 indexed lockId,
        bytes32 indexed hashlock,
        bytes32 preimage,
        address indexed relayer,
        uint256 relayerTipPaid,
        uint256 leaf,
        uint32 leafIndex,
        uint256 newStateRoot
    );
    event AtomicLockRefunded(uint256 indexed lockId, address indexed maker, uint256 refundAmount);
    event RefundClaimed(address indexed account, uint256 amount);
    event DirectShieldedDeposit(
        address indexed depositor,
        uint256 indexed leaf,
        uint256 preCommitment,
        uint256 denomination,
        uint32 leafIndex,
        uint256 newStateRoot
    );
    event AspRootUpdated(uint256 indexed newAspRoot, address indexed operator, string metadataUri);
    event AspRootRevoked(uint256 indexed revokedAspRoot, address indexed operator);
    event ShieldedWithdrawal(
        address indexed recipient,
        address indexed relayer,
        uint256 indexed nullifierHash,
        uint256 denomination,
        uint256 fee
    );
    event ShieldedZkRagequit(
        address indexed recipient,
        uint256 indexed nullifierHash,
        uint256 denomination,
        uint256 antiSpamFee
    );

    error UnsupportedDenomination();
    error InvalidCommitment();
    error DuplicateCommitment();
    error InvalidHashlock();
    error DuplicateHashlock();
    error InvalidTimelock();
    error AsymmetricTimelockViolation();
    error InvalidRelayerTip();
    error InvalidAddress();
    error LockNotActive();
    error LockExpired();
    error LockNotExpired();
    error InvalidPreimage();
    error TreeFull();
    error MakerLockCapExceeded();
    error UnknownStateRoot();
    error UnknownAspRoot();
    error NullifierAlreadySpent();
    error FeeExceedsDenomination();
    error UnauthorizedRelayer();
    error InvalidZkProof();
    error NotAspOperator();
    error TransferFailed();
    error UnknownZcashBlock();
    error InvalidSpvMerkleProof();
    error LockAlreadySpvVerified();
    error DuplicateSpvTxid();
    error P2shOutputNotFoundInZcashTx();
    error LightClientNotConfigured();

    modifier onlyAspOperator() {
        if (msg.sender != aspOperator && msg.sender != owner()) revert NotAspOperator();
        _;
    }

    constructor(
        address verifier_,
        address poseidon2_,
        address poseidon3_,
        address aspOperator_,
        address initialOwner,
        uint256[] memory initialDenominations
    ) Ownable(initialOwner) {
        if (
            verifier_ == address(0) ||
            poseidon2_ == address(0) ||
            poseidon3_ == address(0) ||
            aspOperator_ == address(0) ||
            initialOwner == address(0)
        ) {
            revert InvalidAddress();
        }

        verifier = IZeroLineGroth16Verifier(verifier_);
        poseidon2 = IPoseidon2(poseidon2_);
        poseidon3 = IPoseidon3(poseidon3_);
        aspOperator = aspOperator_;

        domain = poseidon2.poseidon([block.chainid % SNARK_SCALAR_FIELD, uint256(uint160(address(this)))]);

        uint256 currentZero = 0;
        for (uint32 i = 0; i < TREE_LEVELS; i++) {
            zeros[i] = currentZero;
            filledSubtrees[i] = currentZero;
            currentZero = poseidon2.poseidon([currentZero, currentZero]);
        }
        stateRoots[0] = currentZero;

        for (uint256 i = 0; i < initialDenominations.length; i++) {
            uint256 d = initialDenominations[i];
            if (d == 0 || d >= SNARK_SCALAR_FIELD) revert UnsupportedDenomination();
            depositDenominationEnabled[d] = true;
            everSupportedDenomination[d] = true;
            emit DenominationUpdated(d, true);
        }
    }

    // -------------------------------------------------------------------------
    // 1. Canonical Zcash P2SH-Verified & Relayer-Incentivized Maker-Blind HTLC
    // -------------------------------------------------------------------------

    /**
     * @notice Creates a Maker-Blind ZEC->BNB Atomic Lock with ON-CHAIN Zcash P2SH script verification
     *         and an optional gasless `relayerSettlementTip` so a 0-BNB ZEC holder can settle without
     *         owning any prior BNB!
     * @dev `msg.value` MUST equal `denomination + relayerSettlementTip`.
     *      Enforces ON-CHAIN: `zcashLocktime >= block.timestamp + durationSeconds + 30 minutes`.
     */
    function createAtomicLock(
        bytes32 hashlock,
        uint256 preCommitment,
        uint64 durationSeconds,
        bytes20 makerZecPkh,
        bytes20 refundZecPkh,
        uint32 zcashLocktime,
        uint256 relayerSettlementTip
    ) external payable nonReentrant returns (uint256 lockId) {
        if (relayerSettlementTip > MAX_RELAYER_SETTLEMENT_TIP || msg.value <= relayerSettlementTip) {
            revert InvalidRelayerTip();
        }
        uint256 denomination = msg.value - relayerSettlementTip;
        if (!depositDenominationEnabled[denomination]) revert UnsupportedDenomination();
        if (hashlock == bytes32(0)) revert InvalidHashlock();
        if (hashlockUsed[hashlock] || activeMakerHashlock[msg.sender][hashlock]) revert DuplicateHashlock();
        if (preCommitment == 0 || preCommitment >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        if (durationSeconds < MIN_TIMELOCK || durationSeconds > MAX_TIMELOCK) revert InvalidTimelock();
        if (makerActiveLocks[msg.sender] >= MAX_ACTIVE_LOCKS_PER_MAKER) revert MakerLockCapExceeded();
        if (uint256(nextLeafIndex) + uint256(activeLockCount) >= uint256(MAX_LEAVES)) revert TreeFull();

        uint64 expiresAt = uint64(block.timestamp) + durationSeconds;
        // ON-CHAIN ASYMMETRIC TIMELOCK INVARIANT: T_ZEC must exceed T_BNB by >= 30 min!
        if (uint256(zcashLocktime) < uint256(expiresAt) + uint256(MIN_ZCASH_TIMELOCK_GAP)) {
            revert AsymmetricTimelockViolation();
        }

        uint256 leaf = poseidon3.poseidon([preCommitment, denomination, domain]);
        if (leafExists[leaf] || preCommitmentUsed[preCommitment]) revert DuplicateCommitment();

        activeMakerHashlock[msg.sender][hashlock] = true;
        makerActiveLocks[msg.sender] += 1;
        activeLockCount += 1;
        lockId = nextLockId++;

        AtomicLock storage lk = locks[lockId];
        lk.maker = msg.sender;
        lk.hashlock = hashlock;
        lk.preCommitment = preCommitment;
        lk.leaf = leaf;
        lk.denomination = denomination;
        lk.relayerSettlementTip = relayerSettlementTip;
        lk.expiresAt = expiresAt;
        lk.zcashLocktime = zcashLocktime;
        lk.makerZecPkh = makerZecPkh;
        lk.refundZecPkh = refundZecPkh;
        lk.state = LockState.Active;

        // ON-CHAIN CANONICAL ZCASH OP_SIZE 32 P2SH SCRIPT DERIVATION (precompiles 0x02 + 0x03)!
        (bytes20 verifiedScriptHash, ) = ZcashSpvVerifier.computeCanonicalHtlcScriptHash(
            hashlock,
            makerZecPkh,
            refundZecPkh,
            zcashLocktime
        );
        lk.zcashScriptHash = verifiedScriptHash;

        emit AtomicLockCreated(
            lockId,
            msg.sender,
            lk.hashlock,
            lk.preCommitment,
            lk.leaf,
            lk.denomination,
            lk.relayerSettlementTip,
            lk.expiresAt,
            lk.zcashLocktime,
            lk.zcashScriptHash
        );
    }

    /**
     * @notice Permissionless 0-BNB Gasless Atomic Settlement: ANY relayer submitting `preimage`
     *         (matching `sha256(preimage) == hashlock`) inserts `leaf` into the Depth-12 shielded pool
     *         and collects `relayerSettlementTip`! If the Maker attempts to front-run an honest relayer
     *         to claw back their own tip, the tip is forfeited to `accruedAntiSpamFees`.
     */
    function settleAtomicToPool(uint256 lockId, bytes32 preimage) external nonReentrant returns (uint32 leafIndex) {
        AtomicLock storage lk = locks[lockId];
        if (lk.state != LockState.Active) revert LockNotActive();
        if (block.timestamp > lk.expiresAt) revert LockExpired();
        if (sha256(abi.encodePacked(preimage)) != lk.hashlock) revert InvalidPreimage();
        if (leafExists[lk.leaf]) revert DuplicateCommitment();

        lk.state = LockState.SettledToPool;
        leafExists[lk.leaf] = true;
        preCommitmentUsed[lk.preCommitment] = true;
        hashlockUsed[lk.hashlock] = true;
        activeMakerHashlock[lk.maker][lk.hashlock] = false;
        makerActiveLocks[lk.maker] -= 1;
        activeLockCount -= 1;
        leafIndex = _insertLeaf(lk.leaf);

        uint256 tipPaid = 0;
        uint256 tip = lk.relayerSettlementTip;
        if (tip > 0) {
            if (msg.sender == lk.maker) {
                // Kill Maker self-frontrunning incentive: forfeit tip to protocol anti-spam treasury
                accruedAntiSpamFees += tip;
            } else {
                tipPaid = tip;
                // Push with graceful pull fallback so a reverting relayer can NEVER block settlement!
                (bool ok, ) = payable(msg.sender).call{value: tip, gas: 30_000}("");
                if (!ok) {
                    claimableRefunds[msg.sender] += tip;
                }
            }
        }

        emit AtomicSettledToPool(
            lockId,
            lk.hashlock,
            preimage,
            msg.sender,
            tipPaid,
            lk.leaf,
            leafIndex,
            stateRoots[currentRootIndex]
        );
    }

    function refundExpiredLock(uint256 lockId) external nonReentrant {
        AtomicLock storage lk = locks[lockId];
        if (lk.state != LockState.Active) revert LockNotActive();
        if (block.timestamp <= lk.expiresAt) revert LockNotExpired();

        lk.state = LockState.Refunded;
        activeMakerHashlock[lk.maker][lk.hashlock] = false;
        makerActiveLocks[lk.maker] -= 1;
        activeLockCount -= 1;

        uint256 antiSpamFee = (lk.denomination * EXPIRED_LOCK_FEE_BPS) / BPS_DENOMINATOR;
        uint256 refundAmount = (lk.denomination + lk.relayerSettlementTip) - antiSpamFee;
        accruedAntiSpamFees += antiSpamFee;
        claimableRefunds[lk.maker] += refundAmount;

        emit AtomicLockRefunded(lockId, lk.maker, refundAmount);
    }

    function claimRefund() external nonReentrant {
        uint256 amount = claimableRefunds[msg.sender];
        if (amount == 0) revert TransferFailed();
        claimableRefunds[msg.sender] = 0;
        (bool ok, ) = payable(msg.sender).call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit RefundClaimed(msg.sender, amount);
    }

    // -------------------------------------------------------------------------
    // 2. On-Chain Zcash Double-SHA256 SPV Block Anchoring & TX Inclusion Proof
    // -------------------------------------------------------------------------

    function anchorZcashBlock(
        uint32 zcashHeight,
        bytes32 blockHash,
        bytes32 merkleRootInternal,
        uint32 txCount
    ) external onlyAspOperator {
        if (zcashHeight == 0 || blockHash == bytes32(0) || merkleRootInternal == bytes32(0) || txCount == 0) {
            revert InvalidSpvMerkleProof();
        }
        zcashBlocks[zcashHeight] = ZcashBlockAnchor({
            blockHash: blockHash,
            merkleRoot: merkleRootInternal,
            txCount: txCount,
            anchoredAt: uint64(block.timestamp),
            exists: true
        });
        if (zcashHeight > latestAnchoredZcashHeight) {
            latestAnchoredZcashHeight = zcashHeight;
        }
        emit ZcashBlockAnchored(zcashHeight, blockHash, merkleRootInternal, msg.sender);
    }

    /**
     * @notice Permissionlessly proves ON-CHAIN (via native SHA-256 precompile 0x02) that a Zcash
     *         funding transaction `zcashTxidInternal` is included in anchored Zcash block `zcashHeight`.
     *         Strictly enforces exact tree depth `ceil(log2(txCount))`, `txIndex < txCount`, and
     *         global single-use `spvTxidUsed` (kills internal-node forgery, CVE-2012-2459, and replay!).
     */
    function verifyLockZcashFundingSpv(
        uint256 lockId,
        uint32 zcashHeight,
        bytes32 zcashTxidInternal,
        bytes32[] calldata merkleBranch,
        uint256 txIndex
    ) external nonReentrant {
        AtomicLock storage lk = locks[lockId];
        if (lk.state == LockState.None) revert LockNotActive();
        if (lk.spvFundingVerified) revert LockAlreadySpvVerified();
        if (spvTxidUsed[zcashTxidInternal]) revert DuplicateSpvTxid();
        ZcashBlockAnchor storage blk = zcashBlocks[zcashHeight];
        if (!blk.exists) revert UnknownZcashBlock();

        bool ok = ZcashSpvVerifier.verifyDoubleSha256MerkleProof(
            zcashTxidInternal,
            merkleBranch,
            txIndex,
            blk.txCount,
            blk.merkleRoot
        );
        if (!ok) revert InvalidSpvMerkleProof();

        spvTxidUsed[zcashTxidInternal] = true;
        lk.spvFundingVerified = true;
        lk.spvZcashTxid = zcashTxidInternal;
        emit LockZcashSpvVerified(lockId, zcashHeight, zcashTxidInternal, txIndex);
    }

    function setZcashLightClient(address lightClient_) external onlyOwner {
        if (lightClient_ == address(0)) revert InvalidAddress();
        zcashLightClient = IZcashEquihashLightClient(lightClient_);
    }

    /**
     * @notice v5.0 100% PERMISSIONLESS PoW ZCASH SPV VERIFICATION (ZERO TRUSTED OPERATOR!):
     *         Verifies directly against the permissionless on-chain `ZcashEquihashLightClient`
     *         (EIP-152 0x09 blake2f Equihash 200,9 PoW) that:
     *           1. `rawZcashTx` (> 64 bytes -> immune to internal-node forgery!) contains the exact
     *              23-byte Zcash P2SH scriptPubKey `OP_HASH160 <lk.zcashScriptHash> OP_EQUAL`
     *              matching the lock's ON-CHAIN-derived `OP_SIZE 32` HTLC scriptHash.
     *           2. `doubleSha256(rawZcashTx)` is included in the PoW-verified Zcash block's Merkle root.
     *           3. `spvTxidUsed[txid]` prevents cross-lock TXID replay.
     */
    function verifyLockZcashFundingViaLightClient(
        uint256 lockId,
        uint32 zcashHeight,
        bytes calldata rawZcashTx,
        uint256 p2shScriptOffset,
        bytes32[] calldata merkleBranch,
        uint256 txIndex
    ) external nonReentrant {
        if (address(zcashLightClient) == address(0)) revert LightClientNotConfigured();
        AtomicLock storage lk = locks[lockId];
        if (lk.state == LockState.None) revert LockNotActive();
        if (lk.spvFundingVerified) revert LockAlreadySpvVerified();

        (bytes32 powMerkleRoot, bool exists) = zcashLightClient.getCanonicalMerkleRoot(zcashHeight);
        if (!exists) revert UnknownZcashBlock();

        if (!ZcashSpvVerifier.verifyTxContainsP2shOutput(rawZcashTx, p2shScriptOffset, lk.zcashScriptHash)) {
            revert P2shOutputNotFoundInZcashTx();
        }

        (bool ok, bytes32 txidInternal) = ZcashSpvVerifier.verifyRawTxMerkleInclusion(
            rawZcashTx,
            merkleBranch,
            txIndex,
            powMerkleRoot
        );
        if (!ok) revert InvalidSpvMerkleProof();
        if (spvTxidUsed[txidInternal]) revert DuplicateSpvTxid();

        spvTxidUsed[txidInternal] = true;
        lk.spvFundingVerified = true;
        lk.spvZcashTxid = txidInternal;
        emit LockZcashSpvVerified(lockId, zcashHeight, txidInternal, txIndex);
    }

    function previewCanonicalZcashScriptHash(
        bytes32 hashlock,
        bytes20 makerZecPkh,
        bytes20 refundZecPkh,
        uint32 zcashLocktime
    ) external pure returns (bytes20 scriptHash, bytes memory redeemScript) {
        return ZcashSpvVerifier.computeCanonicalHtlcScriptHash(
            hashlock,
            makerZecPkh,
            refundZecPkh,
            zcashLocktime
        );
    }

    // -------------------------------------------------------------------------
    // 3. Direct Shielded Deposit & Compliant Dual-Root Groth16 Withdrawal
    // -------------------------------------------------------------------------

    function depositShieldedDirect(uint256 preCommitment) external payable nonReentrant returns (uint32 leafIndex) {
        if (!depositDenominationEnabled[msg.value]) revert UnsupportedDenomination();
        if (preCommitment == 0 || preCommitment >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        if (uint256(nextLeafIndex) + uint256(activeLockCount) >= uint256(MAX_LEAVES)) revert TreeFull();

        uint256 leaf = poseidon3.poseidon([preCommitment, msg.value, domain]);
        if (leafExists[leaf] || preCommitmentUsed[preCommitment]) revert DuplicateCommitment();

        leafExists[leaf] = true;
        preCommitmentUsed[preCommitment] = true;
        leafIndex = _insertLeaf(leaf);
        emit DirectShieldedDeposit(msg.sender, leaf, preCommitment, msg.value, leafIndex, stateRoots[currentRootIndex]);
    }

    function withdrawShielded(
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC,
        uint256 stateRoot,
        uint256 aspRoot,
        uint256 nullifierHash,
        address payable recipient,
        address payable relayer,
        uint256 fee,
        uint256 denomination
    ) external nonReentrant {
        if (!everSupportedDenomination[denomination]) revert UnsupportedDenomination();
        if (recipient == address(0)) revert InvalidAddress();
        if (fee > denomination) revert FeeExceedsDenomination();
        if (fee > 0) {
            if (relayer == address(0)) revert InvalidAddress();
            if (msg.sender != relayer) revert UnauthorizedRelayer();
        }
        if (!isKnownStateRoot(stateRoot)) revert UnknownStateRoot();
        if (!knownAspRoots[aspRoot]) revert UnknownAspRoot();
        if (nullifierUsed[nullifierHash]) revert NullifierAlreadySpent();

        uint256[9] memory pubSignals = [
            stateRoot,
            aspRoot,
            nullifierHash,
            uint256(uint160(address(recipient))),
            uint256(uint160(address(relayer))),
            fee,
            denomination,
            domain,
            1
        ];

        if (!verifier.verifyProof(pA, pB, pC, pubSignals)) revert InvalidZkProof();

        nullifierUsed[nullifierHash] = true;

        uint256 netPayout = denomination - fee;
        if (netPayout > 0) {
            (bool ok1, ) = recipient.call{value: netPayout}("");
            if (!ok1) revert TransferFailed();
        }
        if (fee > 0) {
            (bool ok2, ) = relayer.call{value: fee}("");
            if (!ok2) revert TransferFailed();
        }

        emit ShieldedWithdrawal(recipient, relayer, nullifierHash, denomination, fee);
    }

    function ragequitShielded(
        uint256[2] calldata pA,
        uint256[2][2] calldata pB,
        uint256[2] calldata pC,
        uint256 stateRoot,
        uint256 nullifierHash,
        address payable recipient,
        uint256 denomination
    ) external nonReentrant {
        if (!everSupportedDenomination[denomination]) revert UnsupportedDenomination();
        if (recipient == address(0)) revert InvalidAddress();
        if (!isKnownStateRoot(stateRoot)) revert UnknownStateRoot();
        if (nullifierUsed[nullifierHash]) revert NullifierAlreadySpent();

        uint256[9] memory pubSignals = [
            stateRoot,
            0,
            nullifierHash,
            uint256(uint160(address(recipient))),
            0,
            0,
            denomination,
            domain,
            0
        ];

        if (!verifier.verifyProof(pA, pB, pC, pubSignals)) revert InvalidZkProof();

        nullifierUsed[nullifierHash] = true;

        uint256 antiSpamFee = (denomination * RAGEQUIT_ANTI_SPAM_FEE_BPS) / BPS_DENOMINATOR;
        uint256 payout = denomination - antiSpamFee;
        accruedAntiSpamFees += antiSpamFee;

        if (payout > 0) {
            (bool ok, ) = recipient.call{value: payout}("");
            if (!ok) revert TransferFailed();
        }

        emit ShieldedZkRagequit(recipient, nullifierHash, denomination, antiSpamFee);
    }

    function withdrawAntiSpamFees(address payable to) external onlyOwner nonReentrant {
        if (to == address(0)) revert InvalidAddress();
        uint256 amt = accruedAntiSpamFees;
        accruedAntiSpamFees = 0;
        if (amt > 0) {
            (bool ok, ) = to.call{value: amt}("");
            if (!ok) revert TransferFailed();
        }
    }

    // -------------------------------------------------------------------------
    // 4. Revocable Association Set Provider (ASP) Management & Read Helpers
    // -------------------------------------------------------------------------

    function publishAspRoot(uint256 newAspRoot, string calldata metadataUri) external onlyAspOperator {
        if (newAspRoot == 0 || newAspRoot >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        latestAspRoot = newAspRoot;
        knownAspRoots[newAspRoot] = true;
        emit AspRootUpdated(newAspRoot, msg.sender, metadataUri);
    }

    function revokeAspRoot(uint256 aspRootToRevoke) external onlyAspOperator {
        if (!knownAspRoots[aspRootToRevoke]) revert UnknownAspRoot();
        knownAspRoots[aspRootToRevoke] = false;
        if (latestAspRoot == aspRootToRevoke) latestAspRoot = 0;
        emit AspRootRevoked(aspRootToRevoke, msg.sender);
    }

    function setAspOperator(address newOperator) external onlyOwner {
        if (newOperator == address(0)) revert InvalidAddress();
        aspOperator = newOperator;
    }

    function setDenomination(uint256 denominationWei, bool enabled) external onlyOwner {
        if (denominationWei == 0 || denominationWei >= SNARK_SCALAR_FIELD) revert UnsupportedDenomination();
        depositDenominationEnabled[denominationWei] = enabled;
        if (enabled) everSupportedDenomination[denominationWei] = true;
        emit DenominationUpdated(denominationWei, enabled);
    }

    function getLatestStateRoot() external view returns (uint256) {
        return stateRoots[currentRootIndex];
    }

    function getAvailableTreeSlots() external view returns (uint32) {
        uint256 used = uint256(nextLeafIndex) + uint256(activeLockCount);
        if (used >= uint256(MAX_LEAVES)) return 0;
        return uint32(uint256(MAX_LEAVES) - used);
    }

    function isKnownStateRoot(uint256 root) public view returns (bool) {
        if (root == 0) return false;
        uint32 i = currentRootIndex;
        do {
            if (stateRoots[i] == root) return true;
            if (i == 0) {
                i = ROOT_HISTORY_SIZE - 1;
            } else {
                i--;
            }
        } while (i != currentRootIndex);
        return false;
    }

    function _insertLeaf(uint256 leaf) internal returns (uint32 index) {
        if (nextLeafIndex >= MAX_LEAVES) revert TreeFull();
        index = nextLeafIndex;
        uint32 currentIndex = index;
        uint256 currentLevelHash = leaf;
        uint256 left;
        uint256 right;

        for (uint32 i = 0; i < TREE_LEVELS; i++) {
            if (currentIndex % 2 == 0) {
                left = currentLevelHash;
                right = zeros[i];
                filledSubtrees[i] = currentLevelHash;
            } else {
                left = filledSubtrees[i];
                right = currentLevelHash;
            }
            currentLevelHash = poseidon2.poseidon([left, right]);
            currentIndex /= 2;
        }

        uint32 newRootIndex = (currentRootIndex + 1) % ROOT_HISTORY_SIZE;
        currentRootIndex = newRootIndex;
        stateRoots[newRootIndex] = currentLevelHash;
        nextLeafIndex = index + 1;
    }
}
