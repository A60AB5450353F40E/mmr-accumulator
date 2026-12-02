# Changelog

Release log for both client libraries. Each library versions independently; entries are keyed by release date and list the tags published. Bullets are prefixed `py:` / `ts:` / `shared:`. The earliest entry is a feature snapshot rather than a diff.

## 2026-12-02 — CHIP v1.1.0 sync (`python-v1.2.0`, `ts-v1.3.0`)

- shared: canonical test vectors moved to the CHIP repository; this repo now vendors mmr_test_vectors.json from the CHIP v1.1.0 tag (manual copy from the tag permalink, versioned by CHIP spec tags; format version stays 1, suites reject unknown versions).
- py, ts: right-edge padding guard (CVE-2012-2459, second check) in proof-to-root verification and at both bootstrap merge sites; defensive proof-exhaustion check in bootstrap, mirroring mmr.cpp in CHIP v1.1.0.
- py, ts: new free function verify_proof_to_root_for_count / verifyProofToRootForCount — verify against an explicit (leaf_count, trusted root) pair; state-based verify now delegates to it.
- py: new leaf_hash(header) helper (sha256d of the 80-byte header); ts already had leaf(header).
- py, ts: CVE test strengthened — forged proofs now also rejected against (forged_leaf_count, shared CVE root), pinning the left-duplicate guard itself.
- py, ts: new test groups: header-segment consistency, right-edge padding, genesis and power-of-two bootstrap (replacing the stub), high-cp bootstrap (1000 leaves, 6 peaks).
- py, ts: proof-to-peak mountain lookup replaced with bitwise math (XOR + bit_width + popcount); behavior unchanged. Previously unreleased (2026-04-01).
- ts: uint64 range guards in verifyProofToRootForCount and bootstrapFromProof; negative leafCount in bootstrap now returns null instead of throwing (latent bug fixed).
- shared: CI change filters include test_vectors/** (vectors-only commits previously ran no tests); workflow self-references fixed; node-20 CI jobs dropped to match ts engines >=22; package-lock re-synced.
- shared: readme rewritten — two-check CVE paragraph, new operations, coverage table, manual vendoring procedure, byte-order conventions, links pinned to the v1.1.0 tag.
- ts: hexToHash / hexToHashReversed now reject non-hex characters instead of silently producing zero bytes (trust-boundary hardening; verifiers unchanged).
- shared: GitHub python-3.8/3.9 CI jobs pinned to ubuntu-22.04 (setup-python has no builds for these EOL versions on the newer ubuntu-latest image); support floor unchanged, GitLab unaffected (Docker images).

## 2026-04-01 — proof-to-peak optimization (unreleased)

- py, ts: replaced the mountain-finding loop in proof-to-peak verification with bitwise math; behavior unchanged. Never tagged; shipped with the 2026-12-02 release.

## 2026-03-17 — CHIP v1.0.0 baseline (`python-v1.1.0`, `ts-v1.2.0`)

Feature snapshot at the CHIP v1.0.0 release; earlier history lives in git.

- py: MMRAccumulator class with O(log n) state (leaf count + peaks): extend, get_root (Bitcoin-style peak bagging), verify_proof_to_peak, verify_proof_to_root, bootstrap_from_proof, serialize/deserialize, equality, clear.
- ts: functional mirror with immutable state and bigint counts: create/empty/clone, extend/batchExtend/build, getRoot, verifyProofToPeak, verifyProofToRoot, bootstrapFromProof, serialize/deserialize, stateEquals/hashEquals, leaf(header) helper, hex utilities incl. display-order (reversed) conversions.
- py, ts: CVE-2012-2459 protection via left-sibling duplicate rejection in proof-to-root verification and along the whole bootstrap path (right-edge padding check not yet present — added with CHIP v1.1.0).
- shared: test suites in both languages driven by mmr_test_vectors.json, whose canonical copy lived in this repo at the time (moved to the CHIP repo with the v1.1.0 sync) — merkle-root equivalence against real blocks, peak structure, rewind pattern, Electrum-style proofs to root and peak, bootstrap round-trips and edge cases, full CVE attack-premise demonstration, input validation, serialization round-trips.
- shared: CI on GitHub and GitLab (node 20/22, python 3.8–3.13); ts publish job to the GitLab npm registry on ts-v* tags.
