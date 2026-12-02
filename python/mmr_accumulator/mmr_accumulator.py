# Copyright (c) 2026 bitcoincashautist
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

r"""
MMR Accumulator for Simplified Header Verification (SHV) clients.

Maintains only the minimal state needed to verify proofs and extend the MMR:
the leaf count and the peaks (one per set bit in the binary representation
of leaf_count). This is O(log n) storage for n leaves.

Unlike server-side MMR which stores all internal nodes for proof generation,
this class stores only peaks, making it suitable for light clients.

Example with 11 leaves (indices 0-10):

           [6]
        _ /   \ _
      /           \
     2             5
   /   \         /   \
  0     1       3     4      [7]
 / \   / \     / \   / \     / \
0   1 2   3   4   5 6   7   8   9  [10]

Peaks marked with []: [6], [7], [10].
For leaf_count = 11 (binary 1011), the accumulator stores 3 peaks:

- peaks[0]: node 6, height-3 peak covering leaves 0-7
- peaks[1]: node 7, height-1 peak covering leaves 8-9
- peaks[2]: leaf 10, height-0 peak (the leaf hash itself)

Peaks are ordered from tallest to shortest (left to right in the tree).
The number of peaks equals popcount(leaf_count).

Input Validation Philosophy
---------------------------
Functions that construct or modify accumulator state (__init__, extend)
raise exceptions on invalid input, as they are expected to be called with
trusted/validated data.

Functions that verify untrusted proofs (verify_proof_to_peak, verify_proof_to_root,
bootstrap_from_proof) return False or None on invalid input, as they must
handle adversarial data gracefully without raising exceptions.
"""

from __future__ import annotations

import hashlib
from typing import List, Optional


def _popcount(n: int) -> int:
    """Return the number of set bits in n."""
    return bin(n).count('1')


def _countr_one(n: int) -> int:
    """Return the count of trailing one bits in n."""
    if n == 0:
        return 0
    count = 0
    while n & 1:
        count += 1
        n >>= 1
    return count


def _countr_zero(n: int) -> int:
    """
    Return the count of trailing zero bits in n.

    Returns 64 for n=0, matching C++ std::countr_zero<uint64_t> behavior.
    """
    if n == 0:
        return 64
    count = 0
    while not (n & 1):
        count += 1
        n >>= 1
    return count


def _bit_width(n: int) -> int:
    """
    Return the number of bits needed to represent n.

    Returns 0 for n=0, matching C++ std::bit_width behavior.
    """
    return n.bit_length()


def _sha256d(left: bytes, right: bytes) -> bytes:
    """
    Compute SHA256d of concatenated inputs.

    This is the standard Bitcoin merged node hash: SHA256(SHA256(left || right)).
    """
    return hashlib.sha256(hashlib.sha256(left + right).digest()).digest()


def leaf_hash(header: bytes) -> bytes:
    """
    Compute the leaf hash for an 80-byte block header: sha256d(header).

    The display-order hex of the result equals the block hash.

    Raises:
        ValueError: If header is not exactly 80 bytes.
    """
    if not isinstance(header, (bytes, bytearray)) or len(header) != 80:
        raise ValueError("header must be 80 bytes")
    return hashlib.sha256(hashlib.sha256(bytes(header)).digest()).digest()


def verify_proof_to_root_for_count(  # noqa: C901
    leaf_count: int,
    trusted_root: bytes,
    leaf_index: int,
    leaf: bytes,
    siblings: List[bytes]
) -> bool:
    """
    Verify a proof-to-root against an explicit leaf count and trusted root.

    Same algorithm as MMRAccumulator.verify_proof_to_root, but the
    commitment is a (leaf_count, root) pair instead of accumulator state.
    Applies both CVE-2012-2459 guards: left-sibling duplicates are
    rejected, and at the right edge of an odd-width level the right
    sibling must be a bagging duplicate of the current hash.
    """
    if not isinstance(trusted_root, (bytes, bytearray)) or len(trusted_root) != 32:
        return False
    if not isinstance(leaf, (bytes, bytearray)) or len(leaf) != 32:
        return False
    for sibling in siblings:
        if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != 32:
            return False

    if leaf_count <= 0 or leaf_index < 0 or leaf_index >= leaf_count:
        return False

    if leaf_count == 1:
        return len(siblings) == 0 and leaf == trusted_root

    if len(siblings) != _bit_width(leaf_count - 1):
        return False

    current = leaf
    idx = leaf_index
    width = leaf_count

    for sibling in siblings:
        if idx & 1:
            if sibling == current:
                return False
            current = _sha256d(sibling, current)
        else:
            if idx == width - 1 and sibling != current:
                return False
            current = _sha256d(current, sibling)
        idx >>= 1
        width = (width >> 1) + (width & 1)

    return current == trusted_root


class MMRAccumulator:
    """
    Client-side MMR accumulator for Simplified Header Verification.

    Maintains the minimal state needed to verify Merkle proofs and extend
    the MMR: just the leaf count and peak hashes. Storage is O(log n) for
    n leaves.

    Uses Bitcoin-style double-SHA256 hashing and supports Bitcoin's Merkle
    tree construction where unpaired nodes are duplicated.

    Attributes:
        leaf_count: Number of leaves in the MMR.
        peak_count: Number of peaks (equals popcount of leaf_count).
        peaks: List of peak hashes, ordered tallest to shortest.
    """

    __slots__ = ('_leaf_count', '_peaks')

    def __init__(
        self,
        leaf_count: int = 0,
        peaks: Optional[List[bytes]] = None
    ) -> None:
        """
        Initialize accumulator with given state.

        Args:
            leaf_count: Number of leaves. Must be non-negative.
            peaks: Peak hashes ordered tallest to shortest. Length must
                equal popcount(leaf_count). Each peak must be 32 bytes.

        Raises:
            ValueError: If leaf_count is negative, peak count doesn't
                match popcount(leaf_count), or any peak is not 32 bytes.
        """
        if peaks is None:
            peaks = []

        if leaf_count < 0:
            raise ValueError(f"leaf_count must be non-negative, got {leaf_count}")

        expected_peak_count = _popcount(leaf_count)
        if len(peaks) != expected_peak_count:
            raise ValueError(
                f"leaf_count {leaf_count} requires {expected_peak_count} peaks, "
                f"got {len(peaks)}"
            )

        for i, peak in enumerate(peaks):
            if not isinstance(peak, (bytes, bytearray)) or len(peak) != 32:
                raise ValueError(f"peak[{i}] must be 32 bytes")

        self._leaf_count = leaf_count
        self._peaks: List[bytes] = [bytes(p) for p in peaks]

    @property
    def leaf_count(self) -> int:
        """Return the number of leaves in the accumulator."""
        return self._leaf_count

    @property
    def peak_count(self) -> int:
        """Return the number of peaks stored."""
        return len(self._peaks)

    @property
    def peaks(self) -> List[bytes]:
        """Return a copy of the peaks, ordered tallest to shortest."""
        return list(self._peaks)

    def is_empty(self) -> bool:
        """Return True if the accumulator contains no leaves."""
        return self._leaf_count == 0

    def clear(self) -> None:
        """Reset the accumulator to its initial empty state."""
        self._leaf_count = 0
        self._peaks.clear()

    def extend(self, leaf: bytes) -> None:
        """
        Append a new leaf to the accumulator.

        The number of merges equals the trailing 1-bits in the current
        leaf count. For example, with leaf_count=11 (binary 1011), there
        are two trailing 1-bits, so two merges occur before appending.

        Args:
            leaf: The 32-byte hash of the new leaf (typically a block hash).

        Raises:
            ValueError: If leaf is not 32 bytes.
        """
        if not isinstance(leaf, (bytes, bytearray)) or len(leaf) != 32:
            raise ValueError(f"leaf must be 32 bytes, got {len(leaf) if isinstance(leaf, (bytes, bytearray)) else type(leaf)}")

        merge_count = _countr_one(self._leaf_count)
        current = bytes(leaf)

        for _ in range(merge_count):
            current = _sha256d(self._peaks.pop(), current)

        self._peaks.append(current)
        self._leaf_count += 1

    def get_root(self) -> bytes:
        """
        Compute the Bitcoin-style Merkle root.

        Bags peaks from smallest to largest, duplicating nodes as needed
        to match heights before merging. This produces the same root as
        Bitcoin's Merkle tree construction where unpaired nodes are
        duplicated.

        Returns:
            32 zero bytes if empty, the single peak if only one exists,
            otherwise the bagged root hash.
        """
        if self._leaf_count == 0:
            return bytes(32)

        if len(self._peaks) == 1:
            return self._peaks[0]

        # Start with the smallest peak (rightmost in tree, last in array).
        current = self._peaks[-1]
        remaining = self._leaf_count
        height = _countr_zero(remaining)

        # Work backwards through progressively larger peaks.
        for i in range(len(self._peaks) - 1, 0, -1):
            # Clear lowest set bit to find next peak's height.
            remaining &= remaining - 1
            next_height = _countr_zero(remaining)

            # Duplicate until heights match (Bitcoin-style balancing).
            while height < next_height:
                current = _sha256d(current, current)
                height += 1

            # Merge with next larger peak.
            current = _sha256d(self._peaks[i - 1], current)
            height += 1

        return current

    def verify_proof_to_peak(
        self,
        leaf_index: int,
        leaf: bytes,
        siblings: List[bytes]
    ) -> bool:
        """
        Verify an inclusion proof against the appropriate peak.

        The proof length must equal the height of the mountain containing
        the leaf. The proof may be empty when the leaf is a lone peak
        (occurs when leaf_index == leaf_count - 1 and leaf_count is odd).

        No CVE-2012-2459 check is needed: proof-to-peak verifies against
        trusted accumulator state, which has 1-to-1 mapping with leaf
        sequence, even if there are duplicate leaves.

        Args:
            leaf_index: Zero-based position of the leaf being proven.
            leaf: The 32-byte leaf hash being proven.
            siblings: Sibling hashes from leaf level upward to peak.

        Returns:
            True if the computed path matches the expected peak.
            False if inputs are malformed or proof is invalid.
        """
        # Input validation.
        if not isinstance(leaf, (bytes, bytearray)) or len(leaf) != 32:
            return False
        for sibling in siblings:
            if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != 32:
                return False

        # Malformed proof check.
        if leaf_index < 0 or leaf_index >= self._leaf_count:
            return False

        # Find which peak covers this leaf.
        # XOR identifies where leaf_index and leaf_count differ; the highest
        # differing bit indicates the mountain boundary.
        diff = leaf_index ^ self._leaf_count
        diff_width = _bit_width(diff)
        mountain_height = diff_width - 1
        peak_index = _popcount(self._leaf_count >> diff_width)

        # Malformed proof check.
        if len(siblings) != mountain_height:
            return False

        # Compute path to peak. Path computation uses leaf_index directly
        # because only the lowest mountain_height bits matter for orientation,
        # and these bits are identical to the local offset within the mountain.
        current = leaf
        idx = leaf_index

        for sibling in siblings:
            if idx & 1:
                current = _sha256d(sibling, current)
            else:
                current = _sha256d(current, sibling)
            idx >>= 1

        return current == self._peaks[peak_index]

    def verify_proof_to_root(
        self,
        leaf_index: int,
        leaf: bytes,
        siblings: List[bytes]
    ) -> bool:
        """
        Verify an inclusion proof against the current root.

        The proof contains the full path from leaf to root, including
        duplicated siblings from the bagging process. The proof length
        is always bit_width(leaf_count - 1), which equals the height of
        the bagged tree. The proof is empty only when leaf_count == 1.

        Applies both CVE-2012-2459 guards: left-sibling duplicates are
        rejected (forged phantom positions), and at the right edge of an
        odd-width level the right sibling must be a bagging duplicate of
        the current hash (rejects truncated-count and malformed-padding
        proofs before any root comparison). Delegates to
        verify_proof_to_root_for_count with the accumulator's own count
        and root.

        Args:
            leaf_index: Zero-based position of the leaf being proven.
            leaf: The 32-byte leaf hash being proven.
            siblings: Sibling hashes from leaf level upward to root.

        Returns:
            True if the computed path matches get_root().
            False if inputs are malformed or proof is invalid.
        """
        return verify_proof_to_root_for_count(
            self._leaf_count, self.get_root(), leaf_index, leaf, siblings
        )

    @classmethod
    def bootstrap_from_proof(  # noqa: C901
        cls,
        leaf_count: int,
        last_leaf: bytes,
        siblings: List[bytes]
    ) -> Optional[MMRAccumulator]:
        """
        Initialize an accumulator from a proof-to-root for the last leaf.

        The proof contains all MMR peaks as siblings along the path,
        interleaved with duplicates from the bagging process. This allows
        a client to bootstrap from just the last leaf and its proof.

        The proof MUST be for the last leaf (index leaf_count - 1); on
        that path every right sibling is a bagging duplicate. Both
        CVE-2012-2459 guards are enforced along the whole path, since
        leaf_count is untrusted: left siblings must differ from the
        computed hash, and right siblings must equal it. Do not use this
        as a general proof verifier; use verify_proof_to_root for
        arbitrary leaves.

        The caller MUST compare get_root() of the result against a
        trusted root before adopting the state.

        Args:
            leaf_count: Total number of leaves in the MMR.
            last_leaf: The 32-byte hash of the last leaf (at index leaf_count - 1).
            siblings: Proof-to-root siblings for the last leaf.

        Returns:
            MMRAccumulator with extracted peaks, or None if inputs are
            malformed or proof structure is invalid.
        """
        # Input validation.
        if not isinstance(last_leaf, (bytes, bytearray)) or len(last_leaf) != 32:
            return None
        for sibling in siblings:
            if not isinstance(sibling, (bytes, bytearray)) or len(sibling) != 32:
                return None

        # Edge cases.
        if leaf_count < 0:
            return None

        if leaf_count == 0:
            if len(siblings) != 0:
                return None
            return cls(0, [])

        # Trivial verification and initialization.
        if leaf_count == 1:
            if len(siblings) != 0:
                return None
            return cls(1, [bytes(last_leaf)])

        # Malformed proof check.
        expected_length = _bit_width(leaf_count - 1)
        if len(siblings) != expected_length:
            return None

        peak_count = _popcount(leaf_count)
        peaks: List[Optional[bytes]] = [None] * peak_count

        remaining = leaf_count
        proof_idx = 0
        peak_idx = peak_count
        current_height = 0

        # Track path computation for extracting the root as the only peak
        # when leaf count is power of two.
        computed = bytes(last_leaf)
        idx = leaf_count - 1

        # We must guard against CVE-2012-2459 throughout the whole path
        # (path segments inside & outside MMR structure) because MMR
        # structure is determined from leaf_count, and it cannot be trusted.

        while remaining > 0:
            peak_height = _countr_zero(remaining)

            # Advance through proof to reach peak height.
            while current_height < peak_height:
                if proof_idx >= len(siblings):
                    return None
                sibling = siblings[proof_idx]

                # CVE-2012-2459: left siblings must differ; right siblings
                # on the last-leaf path are bagging duplicates and must
                # equal computed.
                if idx & 1:
                    if sibling == computed:
                        return None
                    computed = _sha256d(sibling, computed)
                else:
                    if sibling != computed:
                        return None
                    computed = _sha256d(computed, sibling)
                idx >>= 1
                proof_idx += 1
                current_height += 1

            peak_idx -= 1

            if peak_height == 0 and peak_idx == peak_count - 1:
                # Smallest peak is the last_leaf itself.
                peaks[peak_idx] = bytes(last_leaf)
            elif proof_idx < len(siblings):
                # Next sibling in proof is this peak.
                peaks[peak_idx] = bytes(siblings[proof_idx])

                # CVE-2012-2459 (proof-to-root segment), same guards.
                if idx & 1:
                    if siblings[proof_idx] == computed:
                        return None
                    computed = _sha256d(siblings[proof_idx], computed)
                else:
                    if siblings[proof_idx] != computed:
                        return None
                    computed = _sha256d(computed, siblings[proof_idx])
                idx >>= 1
                proof_idx += 1
                current_height += 1
            else:
                # Exhausted proof; computed value is the final peak (root).
                peaks[peak_idx] = computed

            remaining &= remaining - 1

        # Defensive: exact-length pre-check makes this unreachable, but
        # mirror the reference implementation's final consumption check.
        if proof_idx != len(siblings):
            return None

        return cls(leaf_count, peaks)  # type: ignore[arg-type]

    def serialize(self) -> bytes:
        """
        Serialize the accumulator for storage or transmission.

        Format: 8-byte little-endian leaf_count followed by concatenated
        32-byte peak hashes (tallest to shortest).

        Returns:
            Serialized bytes that can be restored with deserialize().
        """
        result = bytearray(self._leaf_count.to_bytes(8, 'little'))
        for peak in self._peaks:
            result.extend(peak)
        return bytes(result)

    @classmethod
    def deserialize(cls, data: bytes) -> MMRAccumulator:
        """
        Restore an accumulator from serialized bytes.

        Args:
            data: Bytes previously produced by serialize().

        Returns:
            Restored MMRAccumulator instance.

        Raises:
            ValueError: If data length doesn't match expected size for
                the encoded leaf_count.
        """
        if len(data) < 8:
            raise ValueError(f"need at least 8 bytes, got {len(data)}")

        leaf_count = int.from_bytes(data[:8], 'little')
        peak_count = _popcount(leaf_count)
        expected_length = 8 + 32 * peak_count

        if len(data) != expected_length:
            raise ValueError(f"expected {expected_length} bytes, got {len(data)}")

        peaks = [data[8 + 32 * i: 8 + 32 * (i + 1)] for i in range(peak_count)]
        return cls(leaf_count, peaks)

    def __eq__(self, other: object) -> bool:
        """Return True if both accumulators have identical state."""
        if not isinstance(other, MMRAccumulator):
            return NotImplemented
        return (
            self._leaf_count == other._leaf_count
            and self._peaks == other._peaks
        )

    def __repr__(self) -> str:
        """Return detailed string representation for debugging."""
        if not self._peaks:
            return "MMRAccumulator(leaf_count=0, peaks=[])"
        peak_previews = [p.hex()[:16] + '...' for p in self._peaks]
        return f"MMRAccumulator(leaf_count={self._leaf_count}, peaks={peak_previews})"

    def __str__(self) -> str:
        """Return concise string representation."""
        return f"MMRAccumulator({self._leaf_count} leaves, {len(self._peaks)} peaks)"
