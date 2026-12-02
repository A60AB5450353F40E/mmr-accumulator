# Merkle Mountain Range Accumulator

A Merkle Mountain Range (MMR) accumulator for Simplified Header Verification (SHV) clients on Bitcoin Cash.

## Overview

This library implements an append-only cryptographic accumulator that maintains only O(log n) state while supporting:

- **Efficient extension**: Add new block headers with ~2 hash operations on average.
- **Inclusion proofs**: Verify a block header is in the accumulator, against a peak, the root, or an explicit (leaf count, trusted root) pair.
- **Bootstrap from proof**: Initialize from a single proof-to-root for the last leaf.
- **Bitcoin-compatible roots**: Produces identical Merkle roots to Bitcoin's block transaction trees.

## Implementations

| Language | Path | Package |
|----------|------|---------|
| TypeScript (Node.js >= 22) | [ts/](ts/) | `@0353F40E/mmr-accumulator-ts` |
| Python (>= 3.8) | [python/](python/) | `mmr-accumulator` |
| C++ | [external](https://gitlab.com/0353F40E/mmr/-/blob/v1.1.0/implementation/src/mmr.h) | CHIP reference implementation |

See [changelog.md](changelog.md) for the release history of both libraries.

## How It Works

Every Bitcoin Merkle tree contains an MMR structure, which is the subset of nodes arranged in complete binary subtrees.
If leaves are only appended, then the whole MMR structure becomes append-only: new leaves result in new nodes being added on top of existing ones.
Only the "peaks" of the previous state need to be known in order to compute the new nodes.
The accumulator stores only the peaks of complete binary subtrees in the MMR. For n leaves, there are at most log₂(n) peaks, corresponding to the set bits in n.
From those peaks, a Merkle root can be computed by constructing the auxiliary subtree which "bags the peaks" into a single root node.
Proofs can be verified against a peak or against the root.

The leaf count determines the exact structure, and the leaf index determines the exact path for the proof.
When the leaf count is represented in binary, the 1s represent mountain peak sizes.
When the leaf index is represented in binary, the bits indicate left/right orientation of the sibling: lowest bit for the lowest level.
The proof for the last leaf will pass through all the peaks, making bootstrapping from proof possible.

```text
Example with 11 leaves (binary 1011):

                             **root**
                     __________/  \_________
                    /                       \
                  [14]                       c          Height 3
               _ /   \ _                    / \
             /           \                 /   \
            6             13              b     b'      Height 2
          /    \        /    \         /      \
         2      5      9      12     [17]      a        Height 1
        / \    / \    / \    /  \    /  \     /  \
       0   1  3   4  7   8  10  11  15  16  [18]  18'   Height 0 (leaves)
       ------------------------------------------------------------------
       0   1  2   3  4   5   6   7   8   9   10         Leaf index

    Note: nodes are marked in order of appending; those marked with ' are duplicates;
    lowercase letters mark the auxiliary subtree; [] mark MMR peaks.

Peaks: [14], [17], [18]
State: { leafCount: 11, peaks: [peak0, peak1, peak2] }
```

### Security

This library implements protections against known Bitcoin Merkle tree vulnerabilities.

**Duplicate Subtree Ambiguity (CVE-2012-2459).**
Bitcoin's Merkle tree duplicates nodes to balance the tree when the count is not a power of 2.
This creates an ambiguity: multiple leaf sequences can produce the same root.
An attacker can exploit this to forge proofs for phantom leaf positions that don't exist in the real tree.

This library detects such forgeries with two checks during proof-to-root verification and bootstrapping.
First, left-sibling duplicates are rejected: legitimate duplicates from the bagging process only appear as right siblings, so this has no false positives.
Second, at the right edge of an odd-width level the right sibling must be a bagging duplicate of the current hash, which rejects truncated leaf counts and malformed padding before any root comparison.
Proof-to-peak verification is not vulnerable because peaks have a 1-to-1 mapping with the leaf sequence.

**Domain Separation (CVE-2017-12842).**
Bitcoin's Merkle tree lacks domain separation between leaf and internal nodes.
This does not apply to header commitments because leaves are 80 bytes (header size) while internal nodes are 64 bytes (two concatenated hashes).
The length difference provides implicit domain separation.

### Operations

Names below use the TypeScript camelCase; the Python API uses snake_case equivalents (`get_root`, `verify_proof_to_root`, `leaf_hash`, ...).

**leaf(header)**: Compute the leaf hash of an 80-byte block header: sha256d(header), the standard Bitcoin block hash.

**extend(state, leaf)**: Append a leaf, merging peaks as needed:

```text
leafCount = 11 (1011) → 12 (1100)
Trailing ones in 11 = 2, so merge 2 peaks with new leaf
```

**getRoot(state)**: Compute Bitcoin-style Merkle root by bagging peaks with duplication to balance heights.

**verifyProofToPeak(state, index, leaf, siblings)**: Verify inclusion against the covering peak.

**verifyProofToRoot(state, index, leaf, siblings)**: Verify inclusion against the root of the accumulator state.

**verifyProofToRootForCount(leafCount, trustedRoot, index, leaf, siblings)**: Verify inclusion against an explicit leaf count and trusted root, for clients holding only a checkpoint root or verifying a server-supplied target (P2P/RPC) rather than a full accumulator.

**bootstrapFromProof(leafCount, lastLeaf, siblings)**: Extract all peaks from a proof-to-root for the last leaf.
The proof MUST be for the last leaf; this is not a general proof verifier.
The caller MUST compare the resulting root against a trusted root before adopting the state.

## Testing

All implementations share the same [test vectors](test_vectors/mmr_test_vectors.json), ensuring cross-implementation consistency.
The file is vendored from the canonical copy in the [CHIP repository](https://gitlab.com/0353F40E/mmr/-/blob/v1.1.0/test_vectors/mmr_test_vectors.json); to refresh, copy it from the spec tag permalink and review the diff — never hand-edit the vendored file.
The JSON carries a format version; the test suites reject unknown versions.

Byte-order conventions: all 32-byte hash strings in the vectors are display order (byte-reversed hex, as in Bitcoin RPC / Electrum) and MUST be byte-reversed to internal order before hashing or comparison; `header`/`headers` fields are raw 80-byte header hex; the `getshv_hex`/`shv_hex` fields are wire serializations (internal-order hashes, compactSize heights).

### Test Coverage

| Category | Description |
|----------|-------------|
| Empty state | Empty accumulator returns correct defaults; proof verification fails |
| Single leaf | Root equals leaf; empty proofs verify; single peak |
| Root equivalence | Accumulator root matches known Bitcoin Merkle roots |
| Peak structure | Power-of-two yields single peak; other counts yield multiple peaks |
| Two peaks | Independent subtrees combine correctly |
| Rewind pattern | Past state reconstructed via extend |
| Header segment consistency | sha256d(raw header) equals the pinned header hashes |
| Proof-to-root | Electrum proofs verify; invalid proofs rejected |
| Proof-to-peak | Proof lengths match mountain heights; peak proof is a prefix of the root proof |
| Bootstrap from proof | Peaks extracted from last-leaf proof; state matches reference; genesis and power-of-two vectors |
| Bootstrap edge cases | Empty, single leaf, wrong proof length, non-last-leaf proofs rejected |
| High-cp bootstrap | Bootstrap at 1000 leaves (6 peaks); cross-fetched roots agree; interior proofs verify to root and peak |
| CVE-2012-2459 | Forged proofs rejected against the shared CVE root; attack premise demonstrated |
| Right-edge padding | Truncated leaf counts and corrupted bagging duplicates rejected; positive controls verify |
| Input validation | Invalid inputs rejected appropriately |
| Serialization | Roundtrip preserves state |

### Running Tests

**TypeScript:**
```bash
cd ts && npm test
```

**Python:**
```bash
cd python && pytest
```

## Use Cases

### Light Client Sync

1. Obtain a trusted root (e.g., from multiple servers or embedded checkpoint).
2. Bootstrap accumulator from proof-to-root for last header; compare the extracted root against the trusted root.
3. Verify new headers by extending and checking work and chain linkage.

### Trustless Root Verification

1. Build accumulator by extending with each block hash since genesis.
2. Compare final root against known checkpoint.
3. State size remains O(log n) regardless of chain length.

### Spot-Verification of Headers

Verify any past header against the trusted or independently verified checkpoint, using the count+root verification form when only a checkpoint root is held.

## Specification

See the CHIP-2026-02 [SHV Client Specification](https://gitlab.com/0353F40E/mmr/-/blob/v1.1.0/readme.md#shv-client-specification) for the complete protocol specification.

## License

MIT License. See [LICENSE](LICENSE) for details.
