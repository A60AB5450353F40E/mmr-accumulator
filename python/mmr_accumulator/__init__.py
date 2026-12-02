# Copyright (c) 2026 bitcoincashautist
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""
MMR Accumulator for Simplified Header Verification (SHV) clients.

This package provides a client-side MMR (Merkle Mountain Range) accumulator
that maintains only O(log n) state while supporting proof verification and
extension operations.

Example usage::

    >>> from mmr_accumulator import MMRAccumulator, leaf_hash
    >>> acc = MMRAccumulator()
    >>> acc.extend(leaf_hash(header))  # header: raw 80-byte block header
    >>> root = acc.get_root()
    >>> acc.verify_proof_to_root(leaf_index, leaf_hash(header), siblings)
    True
"""

from .mmr_accumulator import (
    MMRAccumulator,
    leaf_hash,
    verify_proof_to_root_for_count,
)

__all__ = ['MMRAccumulator', 'leaf_hash', 'verify_proof_to_root_for_count']

__version__ = '1.2.0'
__author__ = 'bitcoincashautist'
