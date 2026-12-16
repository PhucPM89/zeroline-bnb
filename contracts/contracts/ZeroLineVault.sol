// SPDX-License-Identifier: MIT
pragma solidity ^0.8.27;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

interface IZeroLineGroth16Verifier {
    function verifyProof(
        uint256[2] calldata _pA,
        uint256[2][2] calldata _pB,
        uint256[2] calldata _pC,
        uint256[7] calldata _pubSignals
    ) external view returns (bool);
}

interface IPoseidon2 {
    function poseidon(uint256[2] calldata input) external pure returns (uint256);
}

interface IPoseidon3 {
    function poseidon(uint256[3] calldata input) external pure returns (uint256);
}

/**
 * @title ZeroLineVault v2.0 (Security Hardened) — Compliant Maker-Blind ZK-HTLC Engine
 * @notice Connects Zcash Shielded Notes (`u1...` funded into Zcash P2SH `OP_SHA256` + `OP_CLTV` HTLCs
 *         via NoirWallet `zcash-wallet-adapter`) to BNB Smart Chain.
 *
 * Security Hardening (Pre-Deploy Audit Round 1 — 6 Fixes Applied):
 *   1. [CRITICAL] Merkle Slot Reservation (`activeLockCount`): enforces `nextLeafIndex + activeLockCount < MAX_LEAVES`
 *      at lock creation & direct deposit so `settleAtomicToPool` can NEVER revert with `TreeFull` after preimage reveal.
 *   2. [CRITICAL] Non-Freezing Denomination Retirement: separates `depositDenominationEnabled` (new deposits) from
 *      `everSupportedDenomination` (withdrawals & ragequits ALWAYS remain open for previously funded tranches).
 *   3. [HIGH] Universal Censorship-Resistant Ragequit: adds `ragequitDirect(nullifier, secret)` alongside HTLC `ragequit`
 *      so 100% of depositors can ALWAYS exit without ASP permission.
 *   4. [HIGH] Expired Lock Commitment Release: `refundExpiredLock` clears `commitmentExists[lk.commitment] = false`
 *      so expired attempts never permanently block retrying with a commitment.
 *   5. [MEDIUM] Global Hashlock Uniqueness (`hashlockUsed`): prevents cross-lock preimage leakage across HTLCs.
 *   6. [MEDIUM] Relayer Fee Caller Binding: when `fee > 0`, enforces `msg.sender == relayer` to prevent unauthorized
 *      relayer griefing / spoofing.
 */
contract ZeroLineVault is Ownable, ReentrancyGuard {
    uint32 public constant TREE_LEVELS = 10; // 2^10 = 1,024 shielded leaves
    uint32 public constant MAX_LEAVES = uint32(1) << TREE_LEVELS;
    uint32 public constant ROOT_HISTORY_SIZE = 64;
    uint256 public constant SNARK_SCALAR_FIELD =
        21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint64 public constant MIN_TIMELOCK = 15 minutes;
    uint64 public constant MAX_TIMELOCK = 7 days;

    enum LockState {
        None,
        Active,
        SettledToPool,
        Refunded
    }

    struct AtomicLock {
        address maker;
        address ragequitTo;
        bytes32 hashlock;        // sha256(preimage) — matches Zcash P2SH OP_SHA256!
        uint256 commitment;      // Poseidon(nullifier, secret, denomination)
        uint256 denomination;    // Fixed tranche size in wei
        uint64 expiresAt;        // T_BNB (must be < T_ZEC / 2 off-chain)
        bytes32 zcashScriptHash; // Zcash P2SH HASH160 for cross-chain auditability
        LockState state;
    }

    IZeroLineGroth16Verifier public immutable verifier;
    IPoseidon2 public immutable poseidon2;
    IPoseidon3 public immutable poseidon3;

    address public aspOperator;
    uint256 public nextLockId = 1;

    // Audit Fix #2: Separate active deposit tranches from permanently-withdrawable retired tranches
    mapping(uint256 => bool) public depositDenominationEnabled;
    mapping(uint256 => bool) public everSupportedDenomination;

    // Atomic HTLC locks & Audit Fix #1/#5 registries
    mapping(uint256 => AtomicLock) public locks;
    mapping(uint256 => bool) public commitmentExists;
    mapping(bytes32 => bool) public hashlockUsed;
    uint32 public activeLockCount;

    // Audit Fix #3: Direct deposit ragequit registry
    mapping(uint256 => address) public directDepositor;
    mapping(uint256 => uint256) public directDenomination;

    // On-chain Depth-10 Poseidon Incremental Merkle Tree (`stateRoot`)
    uint32 public nextLeafIndex;
    uint256[TREE_LEVELS] public zeros;
    uint256[TREE_LEVELS] public filledSubtrees;
    uint256[ROOT_HISTORY_SIZE] public stateRoots;
    uint32 public currentRootIndex;

    // Association Set Provider (`aspRoot`) history (Vitalik Privacy Pools Proof-of-Innocence)
    uint256 public latestAspRoot;
    mapping(uint256 => bool) public knownAspRoots;

    // Spent nullifier registry (shared across withdrawShielded, ragequit, and ragequitDirect)
    mapping(uint256 => bool) public nullifierUsed;

    event DenominationUpdated(uint256 indexed denominationWei, bool depositEnabled);
    event AtomicLockCreated(
        uint256 indexed lockId,
        address indexed maker,
        bytes32 indexed hashlock,
        uint256 commitment,
        uint256 denomination,
        uint64 expiresAt,
        bytes32 zcashScriptHash
    );
    event AtomicSettledToPool(
        uint256 indexed lockId,
        bytes32 indexed hashlock,
        bytes32 preimage,
        uint256 commitment,
        uint32 leafIndex,
        uint256 newStateRoot
    );
    event AtomicLockRefunded(uint256 indexed lockId, address indexed maker, uint256 denomination);
    event DirectShieldedDeposit(
        address indexed depositor,
        uint256 indexed commitment,
        uint256 denomination,
        uint32 leafIndex,
        uint256 newStateRoot
    );
    event AspRootUpdated(uint256 indexed newAspRoot, address indexed operator, string metadataUri);
    event ShieldedWithdrawal(
        address indexed recipient,
        address indexed relayer,
        uint256 indexed nullifierHash,
        uint256 denomination,
        uint256 fee
    );
    event UnstoppableRagequit(
        uint256 indexed lockId,
        address indexed exitRecipient,
        uint256 indexed nullifierHash,
        uint256 denomination
    );
    event UnstoppableDirectRagequit(
        address indexed exitRecipient,
        uint256 indexed commitment,
        uint256 indexed nullifierHash,
        uint256 denomination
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
    error UnknownStateRoot();
    error UnknownAspRoot();
    error NullifierAlreadySpent();
    error FeeExceedsDenomination();
    error UnauthorizedRelayer();
    error InvalidZkProof();
    error NotAspOperator();
    error NotRagequitEligible();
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

        uint256 currentZero = 0;
        for (uint32 i = 0; i < TREE_LEVELS; i++) {
            zeros[i] = currentZero;
            filledSubtrees[i] = currentZero;
            currentZero = poseidon2.poseidon([currentZero, currentZero]);
        }
        stateRoots[0] = currentZero;

        for (uint256 i = 0; i < initialDenominations.length; i++) {
            uint256 d = initialDenominations[i];
            if (d == 0) revert UnsupportedDenomination();
            depositDenominationEnabled[d] = true;
            everSupportedDenomination[d] = true;
            emit DenominationUpdated(d, true);
        }
    }

    // -------------------------------------------------------------------------
    // 1. Maker-Blind Non-Custodial ZEC -> BNB Atomic HTLC (SHA-256 Precompile 0x02)
    // -------------------------------------------------------------------------

    function createAtomicLock(
        bytes32 hashlock,
        uint256 commitment,
        uint64 durationSeconds,
        address ragequitTo,
        bytes32 zcashScriptHash
    ) external payable nonReentrant returns (uint256 lockId) {
        if (!depositDenominationEnabled[msg.value]) revert UnsupportedDenomination();
        if (hashlock == bytes32(0)) revert InvalidHashlock();
        if (hashlockUsed[hashlock]) revert DuplicateHashlock(); // Audit Fix #5
        if (commitment == 0 || commitment >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        if (commitmentExists[commitment]) revert DuplicateCommitment();
        if (durationSeconds < MIN_TIMELOCK || durationSeconds > MAX_TIMELOCK) revert InvalidTimelock();
        if (ragequitTo == address(0)) revert InvalidAddress();
        // Audit Fix #1: Reserve Merkle slot up front so settlement can NEVER hit TreeFull after preimage reveal!
        if (uint256(nextLeafIndex) + uint256(activeLockCount) >= uint256(MAX_LEAVES)) revert TreeFull();

        hashlockUsed[hashlock] = true;
        commitmentExists[commitment] = true;
        activeLockCount += 1;
        lockId = nextLockId++;
        uint64 expiresAt = uint64(block.timestamp) + durationSeconds;

        locks[lockId] = AtomicLock({
            maker: msg.sender,
            ragequitTo: ragequitTo,
            hashlock: hashlock,
            commitment: commitment,
            denomination: msg.value,
            expiresAt: expiresAt,
            zcashScriptHash: zcashScriptHash,
            state: LockState.Active
        });

        emit AtomicLockCreated(
            lockId,
            msg.sender,
            hashlock,
            commitment,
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

        lk.state = LockState.SettledToPool;
        activeLockCount -= 1; // Consumes its reserved Merkle slot cleanly
        leafIndex = _insertLeaf(lk.commitment);

        emit AtomicSettledToPool(
            lockId,
            lk.hashlock,
            preimage,
            lk.commitment,
            leafIndex,
            stateRoots[currentRootIndex]
        );
    }

    function refundExpiredLock(uint256 lockId) external nonReentrant {
        AtomicLock storage lk = locks[lockId];
        if (lk.state != LockState.Active) revert LockNotActive();
        if (block.timestamp <= lk.expiresAt) revert LockNotExpired();

        lk.state = LockState.Refunded;
        activeLockCount -= 1;
        commitmentExists[lk.commitment] = false; // Audit Fix #4: release unused commitment on expiry

        (bool ok, ) = lk.maker.call{value: lk.denomination}("");
        if (!ok) revert TransferFailed();

        emit AtomicLockRefunded(lockId, lk.maker, lk.denomination);
    }

    function depositShieldedDirect(uint256 commitment) external payable nonReentrant returns (uint32 leafIndex) {
        if (!depositDenominationEnabled[msg.value]) revert UnsupportedDenomination();
        if (commitment == 0 || commitment >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        if (commitmentExists[commitment]) revert DuplicateCommitment();
        // Audit Fix #1: Respect active reserved HTLC slots!
        if (uint256(nextLeafIndex) + uint256(activeLockCount) >= uint256(MAX_LEAVES)) revert TreeFull();

        commitmentExists[commitment] = true;
        directDepositor[commitment] = msg.sender; // Audit Fix #3: enable censorship-resistant direct ragequit
        directDenomination[commitment] = msg.value;

        leafIndex = _insertLeaf(commitment);
        emit DirectShieldedDeposit(msg.sender, commitment, msg.value, leafIndex, stateRoots[currentRootIndex]);
    }

    // -------------------------------------------------------------------------
    // 2. Compliant Dual-Root Groth16 ZK-SNARK Withdrawal (BN254 ecPairing 0x08)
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
        // Audit Fix #2: Always allow withdrawals for ANY denomination ever funded (never traps funds!)
        if (!everSupportedDenomination[denomination]) revert UnsupportedDenomination();
        if (recipient == address(0)) revert InvalidAddress();
        if (fee > denomination) revert FeeExceedsDenomination();
        if (fee > 0) {
            if (relayer == address(0)) revert InvalidAddress();
            // Audit Fix #6: Only the designated relayer may collect a non-zero relayer fee
            if (msg.sender != relayer) revert UnauthorizedRelayer();
        }
        if (!isKnownStateRoot(stateRoot)) revert UnknownStateRoot();
        if (!knownAspRoots[aspRoot]) revert UnknownAspRoot();
        if (nullifierUsed[nullifierHash]) revert NullifierAlreadySpent();

        uint256[7] memory pubSignals = [
            stateRoot,
            aspRoot,
            nullifierHash,
            uint256(uint160(address(recipient))),
            uint256(uint160(address(relayer))),
            fee,
            denomination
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
    // 3. Unstoppable Censorship-Resistant Ragequit (HTLC + Direct Deposits)
    // -------------------------------------------------------------------------

    function ragequit(uint256 lockId, uint256 nullifier, uint256 secret) external nonReentrant {
        AtomicLock storage lk = locks[lockId];
        if (lk.state != LockState.SettledToPool) revert NotRagequitEligible();
        if (nullifier >= SNARK_SCALAR_FIELD || secret >= SNARK_SCALAR_FIELD) revert InvalidCommitment();

        uint256 computedCommit = poseidon3.poseidon([nullifier, secret, lk.denomination]);
        if (computedCommit != lk.commitment) revert InvalidCommitment();

        uint256 nullHash = poseidon2.poseidon([nullifier, 1]);
        if (nullifierUsed[nullHash]) revert NullifierAlreadySpent();
        nullifierUsed[nullHash] = true;

        (bool ok, ) = lk.ragequitTo.call{value: lk.denomination}("");
        if (!ok) revert TransferFailed();

        emit UnstoppableRagequit(lockId, lk.ragequitTo, nullHash, lk.denomination);
    }

    /// @notice Audit Fix #3: Censorship-resistant ragequit for direct shielded pool depositors.
    function ragequitDirect(uint256 nullifier, uint256 secret, uint256 denomination) external nonReentrant {
        if (!everSupportedDenomination[denomination]) revert UnsupportedDenomination();
        if (nullifier >= SNARK_SCALAR_FIELD || secret >= SNARK_SCALAR_FIELD) revert InvalidCommitment();

        uint256 computedCommit = poseidon3.poseidon([nullifier, secret, denomination]);
        address depositor = directDepositor[computedCommit];
        if (depositor == address(0) || directDenomination[computedCommit] != denomination) {
            revert NotRagequitEligible();
        }

        uint256 nullHash = poseidon2.poseidon([nullifier, 1]);
        if (nullifierUsed[nullHash]) revert NullifierAlreadySpent();
        nullifierUsed[nullHash] = true;

        (bool ok, ) = depositor.call{value: denomination}("");
        if (!ok) revert TransferFailed();

        emit UnstoppableDirectRagequit(depositor, computedCommit, nullHash, denomination);
    }

    // -------------------------------------------------------------------------
    // 4. Association Set Provider (ASP) Management & Read Helpers
    // -------------------------------------------------------------------------

    function publishAspRoot(uint256 newAspRoot, string calldata metadataUri) external onlyAspOperator {
        if (newAspRoot == 0 || newAspRoot >= SNARK_SCALAR_FIELD) revert InvalidCommitment();
        latestAspRoot = newAspRoot;
        knownAspRoots[newAspRoot] = true;
        emit AspRootUpdated(newAspRoot, msg.sender, metadataUri);
    }

    function setAspOperator(address newOperator) external onlyOwner {
        if (newOperator == address(0)) revert InvalidAddress();
        aspOperator = newOperator;
    }

    function setDenomination(uint256 denominationWei, bool enabled) external onlyOwner {
        if (denominationWei == 0) revert UnsupportedDenomination();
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
