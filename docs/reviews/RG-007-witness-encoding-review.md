# RG-007 witness transition encoding review

**Strict v1 resolution:** Initialization time,178-byte header and canonical journal path/recovery diagnostics are now selected in [witness-journal-v1](../contracts/witness-journal-v1.md) and implemented/verified at scoped component level in [RG-007-A](../evidence/RG-007-A.md). The proposal below is historical; its170-byte header and strict open-decision notes are superseded. Credit schemas and full service integration remain future work.

**Status:** Proposed next-increment design review, not an accepted runtime contract. No witness implementation, tests, journal, or durability capability is established by this note.

**Date:** 2026-11-29 UTC · **Reviewed inputs:** LLD 12 from feature commit39523f7 and existing canonical policy v1; PRD 8/SRD 5 remain binding. Senior developer proposal with Master and Junior review corrections.

## Finding

LLD 12 §16.1 settles the transaction identity, inputs, linearization ordering, independent recomputation, durable journal-before-ack rule, retry behavior, and fail-closed response. It still leaves the canonical bytes for the transaction fingerprint, full tenant-state image, record length, payload hash, and journal chain unspecified. The current `CanonicalPolicyCodec` does not fill those gaps: it encodes immutable policy (schema version 1) and hashes those bytes directly with SHA-256. Reusing that digest or adding witness fields to it would change policy identity and conflate immutable configuration with runtime transitions.

## Recommended encoding boundary

Keep the existing policy codec unchanged. Add independent, versioned witness encoders with distinct fixed domain strings. All integer fields are unsigned big-endian unless explicitly marked signed; all strings are validated ASCII identifiers and encoded as `u32 byte_length || bytes`, with maximum length 128. Reject noncanonical lengths, unknown versions/enums, extra bytes, and invalid values. Do not parse uint64 values through JSON floating point.

The first implementation increment should be **strict-only**. Its transaction mode is fixed to `STRICT`; any credit/grant transition is rejected as `UnsupportedMode`, never encoded as a no-op or treated as already acknowledged. This gives Release A a stable witness contract without pretending the grant journal is designed. Credit support needs a separate versioned transition body and independent tests before Release C.

The internal port should expose only typed operations such as `Validate(StrictTransitionRequest) -> Result<Reservation, WitnessError>`, `Commit(Reservation, StrictCommitPayload) -> Result<DurableAck, WitnessError>`, `QueryAck(TransactionId, RequestFingerprint, PayloadDigest) -> Ack/NotCommitted/Unknown`, and `AbortBeforeCommit(Reservation)`. `StrictCommitPayload` is an immutable value containing the exact encoded bytes in the complete v1 field order below plus its transaction ID, request fingerprint, and payload digest. The authority seals it once at the logical commit point and retains it with the reservation until durable acknowledgment or epoch fencing. `DurableAck` contains exactly the transaction ID, request fingerprint, payload digest, journal index, and record hash from the persisted record; it has private construction, and the journal writer is the only code that can create one. A valid request derives from the authenticated registered authority principal and immutable policy snapshot. Payload fields cannot assert caller role, principal, cost, policy, or mode. The endpoint checks the authenticated principal/authority incarnation before parsing or mutating witness state. A transport success, pure-model output or response field named `ack` is not a `DurableAck` capability.

### Strict state image v1

Canonical bytes are:

```text
ASCII "RGWITNESS-STATE-V1\0"  (19 bytes including the terminating NUL)
u32 schema_version = 1
epoch_id[16]
policy_digest[32]
tenant_id: u32 length + ASCII bytes
transition_version: u64
bucket_balance_subunits: u64
last_refill_monotonic_ns: u64
```

`transition_version` is the last completed version for this tenant; the initialized image has version 0. A SHA-256 digest over the complete bytes is the state hash. The image does not contain wall time, request deadline, process identity, or a caller-selected timestamp. The policy digest already binds capacity, rate, operations, and cost. Balance is subunits (10^9 per unit); refill time is integer nanoseconds in the validated shared `CLOCK_MONOTONIC` epoch. Validate `balance <= B*10^9`, timestamp nondecreasing, and version bounded/nonwrapping before hashing.

### Strict request fingerprint v1

Transaction identity is `(epoch_id[16], tenant_id, transition_version:u64)`. The request fingerprint is SHA-256 over:

```text
ASCII "RGWITNESS-REQUEST-V1\0" (21 bytes including the terminating NUL)
u32 schema_version = 1
mode:u32 = 1 (STRICT)
epoch_id[16]
tenant_id: u32 length + bytes
transition_version:u64
attempt_id[16]
operation_id: u32 length + bytes
cost_units:u64
policy_digest[32]
previous_state_hash[32]
```

This semantic fingerprint is stable before the commit clock sample, so it can identify the reservation during `Validate`. Deadline, transport metadata, retry count, commit time, and response status are excluded; a retry of the same semantic transaction must reproduce the exact fingerprint. The operation and cost are derived from trusted policy; if the request includes a cost assertion, reject mismatch before creating a reservation.

## Journal record v1 and durable-ack boundary

The authority seals one immutable `StrictCommitPayload` at its logical commit point. It samples `commit_monotonic_ns` once, computes the candidate once, and stores the exact encoded bytes with the tenant reservation before sending Commit. A retry after uncertain delivery resends those same bytes; it must not resample time, recompute the candidate, or substitute a new retry estimate. Duplicate commit acceptance compares the complete payload bytes/digest, not just the precommit request fingerprint.

The payload has this single authoritative complete field order. Every integer is unsigned big-endian; strings are length-prefixed validated ASCII identifiers (1–128 bytes); no padding or trailing bytes are allowed:

```text
epoch_id[16]
tenant_id_length:u32 || tenant_id[tenant_id_length]
transition_version:u64
request_fingerprint[32]
mode:u32 = 1 (STRICT)
attempt_id[16]
operation_id_length:u32 || operation_id[operation_id_length]
cost_units:u64
policy_digest[32]
previous_state_hash[32]
commit_monotonic_ns:u64
old_balance_subunits:u64
old_last_refill_monotonic_ns:u64
new_balance_subunits:u64
new_last_refill_monotonic_ns:u64
decision_outcome:u32 (1=ALLOW, 2=LIMITED)
retry_delay_present:u8 (0 for ALLOW, 1 for LIMITED)
retry_delay_ns:u64 only when present
new_state_hash[32]
```

The witness parses the complete payload, recomputes the semantic request fingerprint from its fields and the prior state hash, loads its independently owned old image, checks old values/hash/version, derives `elapsed = commit_monotonic_ns - old_last_refill_monotonic_ns`, runs its own checked integer refill/debit, and compares every proposed field and outcome. Refill is `min(B*10^9, old_balance + rate_units_per_second*elapsed_ns)` with checked unsigned 128-bit intermediates. ALLOW iff available subunits are at least `cost_units*10^9`; otherwise LIMITED and no debit. Both outcomes set new refill time to the commit time. LIMITED requires retry delay exactly `ceil((cost_units*10^9 - available_subunits)/rate_units_per_second)` nanoseconds; ALLOW requires the retry field absent. The witness must not call production `BucketMath`, `PolicyLoader`, or an authority callback as its oracle. The new state hash is SHA-256 over the canonical state-image v1 bytes defined above.

The outer record uses a separate chain domain:

```text
ASCII "RGWITNESS-JOURNAL-V1\0" (21 bytes including the terminating NUL)
record_length:u32       // bytes after this field, including final record hash
schema_version:u32 = 1
journal_index:u64       // starts at 1, never wraps
previous_record_hash[32] // all zero only for index 1
payload_length:u32
payload[payload_length] // exact StrictCommitPayload bytes above
payload_sha256[32]       // SHA256("RGWITNESS-PAYLOAD-V1\0" (21 bytes) || payload)
record_hash[32]          // SHA256(JOURNAL domain || record_length || schema || index || prev_hash || payload_length || payload || payload_hash); excludes itself
```

The journal file itself begins with one fixed 170-byte header before record index 1:

```text
ASCII "RGWITNESS-FILE-V1\0" (18 bytes including NUL)
header_body_length:u32 = 148  // bytes after this field
schema_version:u32 = 1
domain_id[16]
epoch_id[16]
authority_incarnation[16]
policy_digest[32]
genesis_state_root[32]
header_hash[32] // SHA256("RGWITNESS-FILEHEADER-V1\0" || all preceding header bytes)
```

`genesis_state_root` is SHA-256 over `ASCII "RGWITNESS-GENESIS-V1\0" || u32 tenant_count || each initial state_hash[32] in bytewise tenant-ID order`; each state hash binds its tenant ID. Initial tenant balance is full `B*10^9`, transition version is 0, and `last_refill_monotonic_ns` comes from the explicitly selected epoch initialization instant. Header identity must match the independently loaded immutable epoch/domain/authority/policy before records are used. The source of that initial instant remains an open decision below.

The entire encoded record, including the 21-byte domain string and 4-byte length, must be ≤16 KiB; the exact-size check is applied before append. `record_length` counts bytes after its 4-byte field, includes the trailing 32-byte `record_hash`, and exactly matches the remaining bytes after the length field. The record-hash input uses the journal domain string, canonical big-endian length and all preceding record fields through `payload_sha256`; it excludes the trailing `record_hash` itself. Charge every encoded byte to the LLD's 2 GiB/epoch journal cap. There is no padding, optional unknown field, host-endian integer, or ambiguous trailing byte. Verify contiguous indexes, previous-hash chaining, payload hashes, record hashes, request fingerprints, transition math, version progression, and policy/domain binding during diagnostic validation. A digest detects accidental mutation and binds replay; it is not an anti-rollback witness against rollback of the entire VM and journal.

The authority reservation prevents successor work for the tenant while the witness validates and commits. The witness validates a reservation without mutating its expected state, then accepts one exact Commit. The POSIX adapter must create the journal file exclusively in the validated epoch directory, bind the opened file to the expected path/inode without symlink traversal, write and sync its identifying header, and sync the parent directory before it can issue any production `DurableAck`. If this first-create sequence fails or becomes uncertain, latch the epoch unusable; a file `fsync` alone does not make the directory entry durable. For each transaction, under the single-writer serialization, verify the old image and recompute the transition, append the complete framed record, check all writes, and `fsync` the journal before updating the in-memory expected image or returning `DurableAck`. Preallocate bounded encode/ack storage before append so allocation failure cannot follow durable publication. `fsync` error, short write, timeout after possible dispatch, journal cap, or process failure yields no `DurableAck`, latches the epoch unusable, and is reported as uncertain; never truncate/rollback the record and continue serving. If acknowledgment is lost, retry and QueryAck return the same ack only when transaction ID, request fingerprint, and complete payload digest match the durable entry; same transaction ID with a different fingerprint or payload digest is a conflict. A process restart never treats a recovered hash chain as permission to resume ACTIVE.

An exact `QueryAck` may resolve an already durable current transaction from the still-live witness, even after the epoch has entered DRAINING. This is reconciliation only: it cannot reopen the gate, restore serving or forwarding eligibility, or bypass a caller deadline. After witness process loss, recovery may report the durable record diagnostically but cannot recreate an active witness or issue an ack for service continuation.

## Bounds, statuses, and implementation evidence

Bound witness tenants to the already selected policy cap (10,000); at most one outstanding reservation per tenant; fixed state size; one journal writer and bounded queue. Preserve the LLD queue limit of 1,024 records and 16 KiB per transition record and 2 GiB journal cap. Expose fixed error codes such as `InvalidRequest`, `WrongEpochOrPolicy`, `StaleVersion`, `FingerprintConflict`, `StateMismatch`, `ArithmeticMismatch`, `UnsupportedMode`, `ResourceLimit`, `JournalFailure`, `DurabilityUncertain`, and `AllocationFailure`. No error includes raw request/certificate/journal bytes. Only a `DurableAck` type produced after successful fsync is a commit acknowledgment; unit-model output, dry-run validation, a computed hash, a successful `write`, or an HTTP/gRPC success is never that type.

The next smallest implementation slice is: canonical strict state/request/record encoders plus independent golden byte/hash vectors; an in-memory witness state machine with explicit Validate/Commit/QueryAck and fault-injected persistence port; then a POSIX journal adapter with separate create/header/parent-sync and append/file-sync crash-boundary tests. Keep the durability adapter separate from the pure model. Acceptance should include independent encoder agreement, strict transition boundary tests, duplicate/lost-ack recovery in a still-live witness, conflict/stale-version tests, and injected partial-write/fsync failures that prove no ack and sticky fail-closed state. A real Linux filesystem test must exercise both first-create directory durability and append sync using production syscalls; a fake persistence port is not durability evidence.

## Remaining contract decision

The eventual product witness handles both strict checks and grant allocation. The strict-only increment must not be integrated as a general `IStateWitness` that silently accepts credit requests. Before Release C, define a versioned grant record encoding that binds slot/incarnation/sequence/grant ID/result and independently validates the fixed-Q/LIMITED rules. The current LLD specifies the grant state machine but does not yet specify its exact journal bytes. No policy digest change is required.

There is also an artifact-layout integration blocker: LLD 12 §21.2 says witness/journal names are not yet recognized by the recovery reader and unknown entries make the scan incomplete. A journal implementation must not silently place an unrecognized child under the runtime root and then claim complete recovery inventory. Freeze a versioned allowed path/layout and a read-only validator before composing the writer with BootstrapRecoveryReader; specify private file ownership, create/replace rules, directory durability, and corrupt/torn-tail reporting. This does not change journal semantics, but it blocks end-to-end startup/recovery integration.
