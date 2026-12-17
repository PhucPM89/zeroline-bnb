// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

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

/**
 * @title ZeroLineVault v3.3 (Round-4 Red-Team Hardened) — Compliant Maker-Blind ZK-HTLC Engine
 * @notice Connects Zcash Shielded Notes (`u1...` funded into Zcash P2SH `OP_SHA256` + `OP_CLTV` HTLCs
 *         via NoirWallet `zcash-wallet-adapter`) to BNB Smart Chain.
 *
 * Red-Team Security Hardening (v3.3 — Kills Every Round-1..4 CRITICAL/HIGH Exploit):
 *   1. [CRITICAL-1 FIXED] On-Chain Denomination & Domain Leaf Binding:
 *      `leaf = Poseidon3(preCommitment, msg.value, domain)` is computed ON-CHAIN at deposit/lock time.
 *   2. [CRITICAL-2 FIXED] Depth-12 Tree (4,096 leaves) + 256-Root History + 2% Ragequit Anti-Spam Bond
 *      + Per-Maker Active Lock Cap (32) + 1% Expired-Lock Anti-Spam Bond (kills zero-loss 7-day freeze).
 *   3. [CRITICAL-3 & HIGH-1 FIXED] Zero-Knowledge State-Root-Only `ragequitShielded` (`requireAsp = 0`).
 *   4. [ROUND-2 CRIT-1 FIXED] Atomic Swap Preimage Front-Run Immunity:
 *      `hashlockUsed` blocks NEW locks from reusing a revealed hashlock, NEVER bricks pre-existing
 *      active locks when a rival lock reveals the preimage first! `leafExists` is reserved ONLY at
 *      settlement/deposit time (defeating mempool `preCommitment` 7-day griefing).
 *   5. [HIGH-2 FIXED] Revocable ASP Roots (`revokeAspRoot`).
 *   6. [MEDIUM-2 & LOW-1 FIXED] Cross-chain & cross-vault `domain = Poseidon2(chainId, vaultAddress)`.
 */
contract ZeroLineVault is Ownable, ReentrancyGuard {
    uint32 public constant TREE_LEVELS = 12; // 2^12 = 4,096 shielded leaves (4x v2.0 + 256-root history)
    uint32 public constant MAX_LEAVES = uint32(1) << TREE_LEVELS;
    uint32 public constant ROOT_HISTORY_SIZE = 256;
    uint32 public constant MAX_ACTIVE_LOCKS_PER_MAKER = 32;
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint64 public constant MIN_TIMELOCK = 15 minutes;
    uint64 public constant MAX_TIMELOCK = 7 days;
    uint256 public constant RAGEQUIT_ANTI_SPAM_FEE_BPS = 200; // 2% anti-spam bond on ragequit only (0% on normal withdraw)
    uint256 public constant EXPIRED_LOCK_FEE_BPS = 100; // 1% anti-spam bond on expired un-settled lock refunds
    uint256 public constant BPS_DENOMINATOR = 10_000;

    enum LockState {
        None,
        Active,
        SettledToPool,
        Refunded
    }

    struct AtomicLock {
        address maker;
        bytes32 hashlock;        // sha256(preimage) — matches Zcash P2SH OP_SHA256
        uint256 preCommitment;   // Poseidon2(nullifier, secret) supplied by user
        uint256 leaf;            // Poseidon3(preCommitment, denomination, domain) computed ON-CHAIN!
        uint256 denomination;    // Exact locked msg.value in wei
        uint64 expiresAt;        // T_BNB (must be < T_ZEC / 2 off-chain)
        bytes32 zcashScriptHash; // Zcash P2SH HASH160 for cross-chain auditability
        LockState state;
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
    mapping(uint256 => bool) public preCommitmentUsed; // Round-3 MED-3: blocks cross-denomination preCommitment reuse
    mapping(bytes32 => bool) public hashlockUsed; // Marked ONLY on preimage reveal in settleAtomicToPool!
    mapping(address => mapping(bytes32 => bool)) public activeMakerHashlock;
    mapping(address => uint32) public makerActiveLocks;
    mapping(address => uint256) public claimableRefunds; // Round-3 HIGH-1: pull-over-push defeats reverting-maker DoS!
    uint32 public activeLockCount;

    // On-chain Depth-12 Poseidon Incremental Merkle Tree (`stateRoot`)
    uint32 public nextLeafIndex;
    uint256[TREE_LEVELS] public zeros;
    uint256[TREE_LEVELS] public filledSubtrees;
    uint256[ROOT_HISTORY_SIZE] public stateRoots;
    uint32 public currentRootIndex;

    // Revocable Association Set Provider (`aspRoot`) history
    uint256 public latestAspRoot;
    mapping(uint256 => bool) public knownAspRoots;

    // Spent domain-separated nullifier registry (shared across withdrawShielded & ragequitShielded)
    mapping(uint256 => bool) public nullifierUsed;

    event DenominationUpdated(uint256 indexed denominationWei, bool depositEnabled);
    event AtomicLockCreated(
        uint256 indexed lockId,
        address indexed maker,
        bytes32 indexed hashlock,
        uint256 preCommitment,
        uint256 leaf,
        uint256 denomination,
        uint64 expiresAt,
        bytes32 zcashScriptHash
    );
    event AtomicSettledToPool(
        uint256 indexed lockId,
        bytes32 indexed hashlock,
        bytes32 preimage,
        uint256 leaf,
        uint32 leafIndex,
        uint256 newStateRoot
    );
    event AtomicLockRefunded(uint256 indexed lockId, address indexed maker, uint256 denomination);
    event RefundClaimed(address indexed maker, uint256 amount);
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

        // Cross-chain & cross-vault domain separator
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
    // 1. Maker-Blind Non-Custodial ZEC -> BNB Atomic HTLC (On-Chain Leaf Binding!)
    // -------------------------------------------------------------------------

    function createAtomicLock(
        bytes32 hashlock,
        uint256 preCommitment,
        uint64 durationSeconds,
        bytes32 zcashScriptHash
    ) external payable nonReentrant returns (uint256 lockId) {
        if (!depositDenominationEnabled[msg.value]) revert UnsupportedDenomination();
        if (hashlock == bytes32(0)) revert InvalidHashlock();
        if (hashlockUsed[hashlock] || activeMakerHashlock[msg.sender][hashlock]) revert DuplicateHashlock();
        if (preCommitment == 0 || preCommitment >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        if (durationSeconds < MIN_TIMELOCK || durationSeconds > MAX_TIMELOCK) revert InvalidTimelock();
        if (makerActiveLocks[msg.sender] >= MAX_ACTIVE_LOCKS_PER_MAKER) revert MakerLockCapExceeded();
        if (uint256(nextLeafIndex) + uint256(activeLockCount) >= uint256(MAX_LEAVES)) revert TreeFull();

        // CRITICAL-1 FIX: Compute Merkle leaf ON-CHAIN binding exact `msg.value` + `domain`!
        uint256 leaf = poseidon3.poseidon([preCommitment, msg.value, domain]);
        if (leafExists[leaf] || preCommitmentUsed[preCommitment]) revert DuplicateCommitment();

        // Round-2 HIGH-1 FIX: Do NOT occupy `leafExists[leaf]` before settlement so mempool attackers
        // cannot lock out a victim's `preCommitment` for 7 days! Uniqueness is enforced atomically at settlement.
        activeMakerHashlock[msg.sender][hashlock] = true;
        makerActiveLocks[msg.sender] += 1;
        activeLockCount += 1;
        lockId = nextLockId++;
        uint64 expiresAt = uint64(block.timestamp) + durationSeconds;

        locks[lockId] = AtomicLock({
            maker: msg.sender,
            hashlock: hashlock,
            preCommitment: preCommitment,
            leaf: leaf,
            denomination: msg.value,
            expiresAt: expiresAt,
            zcashScriptHash: zcashScriptHash,
            state: LockState.Active
        });

        emit AtomicLockCreated(
            lockId,
            msg.sender,
            hashlock,
            preCommitment,
            leaf,
            msg.value,
            expiresAt,
            zcashScriptHash
        );
    }

    function settleAtomicToPool(uint256 lockId, bytes32 preimage) external nonReentrant returns (uint32 leafIndex) {
        AtomicLock storage lk = locks[lockId];
        if (lk.state != LockState.Active) revert LockNotActive();
        if (block.timestamp > lk.expiresAt) revert LockExpired();
        if (sha256(abi.encodePacked(preimage)) != lk.hashlock) revert InvalidPreimage();
        // Round-4 CRIT-1 FIX: Check ONLY `leafExists[lk.leaf]` here (NOT `preCommitmentUsed[lk.preCommitment]`)!
        // A malicious Maker front-running a 0.01 BNB lock with a cheap 0.002 BNB `depositShieldedDirect(preCommitment)`
        // produces a different `leaf = Poseidon3(preCommitment, 0.002, domain)` and MUST NEVER brick settling
        // the pre-existing 0.01 BNB lock (which would leak `preimage` and steal the User's ZEC).
        if (leafExists[lk.leaf]) revert DuplicateCommitment();

        // Round-2 CRIT-1 FIX: NEVER revert on `hashlockUsed[lk.hashlock]` inside `settleAtomicToPool`!
        // `lk.state != LockState.Active` prevents double-settling this lock, while keeping any pre-existing
        // legitimate lock unconditionally settleable even if a rival Sybil lock revealed `preimage` first!
        lk.state = LockState.SettledToPool;
        leafExists[lk.leaf] = true;
        preCommitmentUsed[lk.preCommitment] = true;
        hashlockUsed[lk.hashlock] = true;
        activeMakerHashlock[lk.maker][lk.hashlock] = false;
        makerActiveLocks[lk.maker] -= 1;
        activeLockCount -= 1;
        leafIndex = _insertLeaf(lk.leaf);

        emit AtomicSettledToPool(
            lockId,
            lk.hashlock,
            preimage,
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

        // Round-2 HIGH-1 + Round-3 HIGH-1 FIX:
        // 1% anti-spam bond + pull-over-push `claimableRefunds` so malicious reverting maker clones
        // can NEVER block permissionless eviction of expired locks or freeze `activeLockCount`!
        uint256 antiSpamFee = (lk.denomination * EXPIRED_LOCK_FEE_BPS) / BPS_DENOMINATOR;
        uint256 refundAmount = lk.denomination - antiSpamFee;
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

    function depositShieldedDirect(uint256 preCommitment) external payable nonReentrant returns (uint32 leafIndex) {
        if (!depositDenominationEnabled[msg.value]) revert UnsupportedDenomination();
        if (preCommitment == 0 || preCommitment >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        if (uint256(nextLeafIndex) + uint256(activeLockCount) >= uint256(MAX_LEAVES)) revert TreeFull();

        // CRITICAL-1 FIX: Bind exact msg.value + domain into Merkle leaf ON-CHAIN!
        uint256 leaf = poseidon3.poseidon([preCommitment, msg.value, domain]);
        if (leafExists[leaf] || preCommitmentUsed[preCommitment]) revert DuplicateCommitment();

        leafExists[leaf] = true;
        preCommitmentUsed[preCommitment] = true;
        leafIndex = _insertLeaf(leaf);
        emit DirectShieldedDeposit(msg.sender, leaf, preCommitment, msg.value, leafIndex, stateRoots[currentRootIndex]);
    }

    // -------------------------------------------------------------------------
    // 2. Compliant Dual-Root Groth16 Withdrawal (`requireAsp = 1`, 0% Protocol Fee)
    // -------------------------------------------------------------------------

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
            1 // requireAsp == 1 (strict Proof-of-Innocence)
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

    // -------------------------------------------------------------------------
    // 3. Unstoppable Zero-Knowledge Ragequit (`requireAsp = 0`, Zero Plaintext Leak!)
    // -------------------------------------------------------------------------

    /**
     * @notice Censorship-resistant ZK ragequit: proves `leaf in stateRoot` in Groth16 WITHOUT
     *         needing `aspRoot`, WITHOUT revealing plaintext `(nullifier, secret)` in the mempool,
     *         and WITHOUT any Maker-controlled `ragequitTo`.
     *         Applies a 2% anti-spam bond to defeat zero-capital Merkle slot exhaustion DoS.
     */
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
            0, // aspRoot ignored when requireAsp == 0
            nullifierHash,
            uint256(uint160(address(recipient))),
            0,
            0,
            denomination,
            domain,
            0 // requireAsp == 0 (unstoppable state-root-only ZK exit)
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
        if (latestAspRoot == aspRootToRevoke) {
            latestAspRoot = 0;
        }
        emit AspRootRevoked(aspRootToRevoke, msg.sender);
    }

    function setAspOperator(address newOperator) external onlyOwner {
        if (newOperator == address(0)) revert InvalidAddress();
        aspOperator = newOperator;
    }

    function setDenomination(uint256 denominationWei, bool enabled) external onlyOwner {
        if (denominationWei == 0 || denominationWei >= SNARK_SCALAR_FIELD) revert UnsupportedDenomination();
        depositDenominationEnabled[denominationWei] = enabled;
        if (enabled) {
            everSupportedDenomination[denominationWei] = true;
        }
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
