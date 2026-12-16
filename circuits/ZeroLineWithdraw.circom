pragma circom 2.1.6;

include "../node_modules/circomlib/circuits/poseidon.circom";

/**
 * @title DualMux
 * @notice Selects (left, right) inputs for a Merkle node based on binary selector `s`.
 *         Explicitly enforces boolean constraint `s * (1 - s) === 0` to prevent forged paths.
 */
template DualMux() {
    signal input in[2];
    signal input s;
    signal output out[2];

    s * (1 - s) === 0;
    out[0] <== (in[1] - in[0]) * s + in[0];
    out[1] <== (in[0] - in[1]) * s + in[1];
}

/**
 * @title MerkleTreeChecker
 * @notice Verifies Poseidon(left, right) Merkle inclusion proof of depth `levels`.
 */
template MerkleTreeChecker(levels) {
    signal input leaf;
    signal input root;
    signal input pathElements[levels];
    signal input pathIndices[levels];

    component selectors[levels];
    component hashers[levels];

    for (var i = 0; i < levels; i++) {
        selectors[i] = DualMux();
        selectors[i].in[0] <== i == 0 ? leaf : hashers[i - 1].out;
        selectors[i].in[1] <== pathElements[i];
        selectors[i].s <== pathIndices[i];

        hashers[i] = Poseidon(2);
        hashers[i].inputs[0] <== selectors[i].out[0];
        hashers[i].inputs[1] <== selectors[i].out[1];
    }

    root === hashers[levels - 1].out;
}

/**
 * @title ZeroLineWithdraw (Compliant Maker-Blind Dual-Root Groth16 Circuit)
 * @notice Proves simultaneously inside ONE BN254 Groth16 proof:
 *   1. Commitment leaf L = Poseidon(nullifier, secret, denomination) exists in `stateRoot`
 *      (ZeroLineVault on-chain ZEC->BNB settlement tree — even the Maker cannot link ZEC to BNB!)
 *   2. The EXACT SAME commitment leaf L exists in `aspRoot`
 *      (Privacy Pools Association Set Provider clean-deposit root — Proof-of-Innocence!)
 *   3. `nullifierHash == Poseidon(nullifier, 1)` (prevents double-spends without revealing secret)
 *   4. Proof is cryptographically bound to `(recipient, relayer, fee)` to block MEV front-running!
 */
template ZeroLineWithdraw(levels) {
    // Public inputs (7 signals verified on BSC BN254 ecPairing 0x08)
    signal input stateRoot;
    signal input aspRoot;
    signal input nullifierHash;
    signal input recipient;
    signal input relayer;
    signal input fee;
    signal input denomination;

    // Private witness
    signal input nullifier;
    signal input secret;
    signal input statePathElements[levels];
    signal input statePathIndices[levels];
    signal input aspPathElements[levels];
    signal input aspPathIndices[levels];

    // 1. Compute commitment leaf = Poseidon(nullifier, secret, denomination)
    component commitHasher = Poseidon(3);
    commitHasher.inputs[0] <== nullifier;
    commitHasher.inputs[1] <== secret;
    commitHasher.inputs[2] <== denomination;
    signal leaf <== commitHasher.out;

    // 2. Compute & constrain nullifierHash = Poseidon(nullifier, 1)
    component nullHasher = Poseidon(2);
    nullHasher.inputs[0] <== nullifier;
    nullHasher.inputs[1] <== 1;
    nullifierHash === nullHasher.out;

    // 3. Prove membership in on-chain ZeroLineVault Settlement Tree (`stateRoot`)
    component stateTree = MerkleTreeChecker(levels);
    stateTree.leaf <== leaf;
    stateTree.root <== stateRoot;
    for (var i = 0; i < levels; i++) {
        stateTree.pathElements[i] <== statePathElements[i];
        stateTree.pathIndices[i] <== statePathIndices[i];
    }

    // 4. Prove membership in Clean Association Set Tree (`aspRoot` — Proof-of-Innocence)
    component aspTree = MerkleTreeChecker(levels);
    aspTree.leaf <== leaf;
    aspTree.root <== aspRoot;
    for (var i = 0; i < levels; i++) {
        aspTree.pathElements[i] <== aspPathElements[i];
        aspTree.pathIndices[i] <== aspPathIndices[i];
    }

    // 5. Anti-frontrun cryptographic binding (prevents mempool tampering with recipient/relayer/fee)
    signal recipientSquare <== recipient * recipient;
    signal relayerSquare <== relayer * relayer;
    signal feeSquare <== fee * fee;
    signal bindCheck <== recipientSquare + relayerSquare + feeSquare;
}

component main { public [stateRoot, aspRoot, nullifierHash, recipient, relayer, fee, denomination] } = ZeroLineWithdraw(10);
