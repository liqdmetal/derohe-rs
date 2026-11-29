# HF4 consensus parity track

**Status:** opened 2026-11-27 on branch `hf4-consensus-parity`. The first
reject-only claim-endpoint slice is implemented; proof verification and claim
settlement are not ported.

## Baselines and boundaries

- Rust base: `derohe-rs` commit `ef200ca` (`main` at track creation).
- Go reference: `derohe-2027-hf4-branch`, pinned committed HEAD
  `3f1195c39baf71f8a368ecccb5d849b4e127ce02` for the record/payload vectors.
  That Go checkout has uncommitted policy/proof work. Treat those working-tree
  changes as unpinned research until reviewed and committed; do not silently use
  them as consensus rules.
- The Rust repository is clean-room and BSD-3-Clause. Implement protocol
  behavior independently from public specifications and differential vectors;
  do not copy Go implementation code. Keep the existing NOTICE and the
  test-only Go oracle boundary intact.
- The HF4 Go branch is the working reference for this track, not DERO mainline.
  Any Rust/Go consensus change needs an explicit common HF4 specification and
  vectors before either node is described as production-compatible.

## First milestone: reserved claim endpoint parity

The committed Go reference reserves SCID `00..03` for HF4 claims. A claim
endpoint reference is an `SC_TX` carrying that SCID in `SC_ID`; the Go guard
does not require a particular entrypoint before refusing the call. The guard
rejects the call at or after the configured HF4 activation height because
claim proof verification and atomic settlement are not implemented. It does
not reject before activation or while HF4 is unscheduled.

Activation settings to preserve from the current Go reference:

- Mainnet: unscheduled (`HeightUnscheduled`).
- Testnet development: height `0`.
- At an active height, fail before fee accounting or SC execution. Keep block
  validation and mempool admission consistent.

Implemented slice: `chain::validate_hf4_claim_call` covers transaction type,
reserved and ordinary SCIDs, supported argument encodings,
unscheduled/pre-activation/activation/post-activation heights, and controls for
ordinary SC calls. It runs in raw transaction admission and at the start of
`add_complete_block`, before miner registration, fee accounting, or SC execution.
The node currently sets simulator mode to activation height 0 and `--mainnet` to
unscheduled, matching this track's development/mainnet defaults.

This is an initial port, not full path parity. The Rust node's P2P subset applies
headers with an empty non-miner transaction list (`txs = Vec::new()`); claim-call
block rejection over that path is therefore impossible until transaction bodies
are implemented. The block-application guard covers every transaction passed to
it, but this transport gap remains a blocker before consensus use.

## Wire-format work completed

Rust now exposes strict v1/v2 stored-record codecs in `crypto/src/hf4_claim.rs`.
The codec pins byte encoding, refuses cross-version reads, truncation, trailing
bytes, empty destinations/commitments, zero commitments, and inconsistent v2
release totals. It deliberately does not implement payload decoding, proof
verification, claim authorization, or settlement.

The clean-room tests consume the Go fixture copied to
`crypto/tests/data/hf4-parity-vectors.json`. Its SHA-256 is
`57c1ca32d168f81a0125aaa18bd223a2c54627af618493bac6a9dd2793a7a120`; the
fixture is pinned to Go commit `3f1195c39baf71f8a368ecccb5d849b4e127ce02`.
The JSON's embedded provenance field is a placeholder, so the external pin
above is authoritative. Payload v1 remains explicitly provisional in the Go
reference; its vector and public-key nullifier sample are not implemented as
consensus rules here.

## Subsequent milestones

1. **Payload wire contract:** resolve and document canonical `SC_TX` fields and
   the versioned claim payload, then add Rust parity tests against an approved
   Go vector. Keep the reserved endpoint non-deployable.
2. **Claim statement:** port only after the Go proof relation, policy authority,
   anchor identity, and source snapshot are specified and pinned. Preserve the
   chosen old-to-new unlinkability requirement; public-link claims are not an
   approved fallback.
3. **State transitions:** implement claim nullifier, source-value/output
   binding, sponsor reserve accounting, replay handling, and atomic rollback
   with byte-identical fixtures and negative tests.
4. **Chain integration:** prove parity in mempool and block validation, restart,
   reorg, bootstrap, and competing-branch replay before enabling a fork height.
5. **Release gate:** run independent testnet rehearsals and review the full
   supply audit, proof backend, activation policy, and operator procedures.

## Read-only cross-track recheck (2026-11-27)

The Go working tree is still dirty, so these findings describe work in progress
and are not pinned consensus rules. Keep the Go byte-vector source at
committed HEAD `3f1195c39baf71f8a368ecccb5d849b4e127ce02` as the only current
cross-language wire baseline.

- `dvm/hf4_claim_payload.go` explicitly marks payload v1 provisional. Its field
  set, widths, and version slot are open; do not add a Rust payload codec from
  that candidate. The committed payload vector is useful for tracking bytes,
  not for choosing the final privacy protocol.
- `research-docs/hf4-private-claim-architecture.md` leaves the proof system,
  claim root/hash, audited supply, and policy open. A source checkpoint still
  needs a block hash, commit version, balance and metadata roots, and their
  consensus root.
- The current transparent Go source helper reveals the legacy source leaf and
  uses public source information. The selected unlinkability requirement needs
  a reviewed ZK relation and secret-derived nullifier; neither has a production
  verifier or consensus caller.
- The current working-tree v3 record adds a policy commitment, but its notes say
  the stored value is caller-supplied and not authoritative until an approved
  anchor binds it. Do not port this uncommitted record version into Rust yet.
- The Go integration audit still lists no claim block caller, no reserve-backed
  fee path, and open mempool/block/reorg replay coverage. The payload has no
  sponsor/reserve fields, while signer and `NoSigner` behavior remain unresolved.

Next Rust parity work should start from a reviewed, committed common payload and
proof statement. Until then, the record codec is a wire-format slice, not a
claim path or a production-readiness claim.

## Acceptance rules

- On 2026-11-27, `cargo test --release --offline` passed: 80 unit tests passed,
  1 slow wallet test was ignored by default, and all 9 lifecycle integration
  tests passed. The reserved-endpoint guard, migration-funnel isolation, and
  all six record-codec tests passed.
- `rustfmt --check` passed on the changed Rust files. Whole-crate
  `cargo fmt --check` may still report the unrelated pre-existing formatting
  diff in `crypto/examples/genesis_check.rs`.
- The local record tests establish byte parity only for the pinned v1/v2 stored
  record vectors. They do not establish payload, proof, settlement, or complete
  Go/Rust consensus parity.
- Differential tests compare Rust results against the pinned Go HF4 behavior;
  a fixture records both source commit and vector-generation procedure.
- Unsupported claim calls fail before fees/state changes after activation.
- Ordinary calls, pre-activation behavior, and unscheduled-mainnet behavior
  match the pinned Go rule until a shared consensus decision changes it.
- No production claim issuance is enabled until proof verification, the
  authoritative anchor/snapshot, source-supply reconciliation, replay/reorg
  behavior, and wallet/operator flows all pass review.

## Current blockers inherited from HF4

The Go research branch does not yet provide a production claim verifier or
settlement caller. Its authoritative legacy snapshot/anchor, supply
reconciliation, proof backend and complete private statement, mainnet
activation policy, and full block/mempool/reorg/bootstrap replay remain open.
The Rust track must keep the endpoint reject-only until those inputs are pinned;
it must not invent a fork height, payout rule, or policy authority.
