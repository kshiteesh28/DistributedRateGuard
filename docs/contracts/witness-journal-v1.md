# Strict witness and journal v1

**Selected:** 2026-11-29 UTC · **Scope:** Release A strict transitions; PRD8/SRD5 and LLD13 §16.1 remain binding. This contract resolves the proposed witness-encoding review. Source/test presence and qualification are reported separately; credit transitions and active recovery are excluded.

## Initialization and artifact decisions

`GenesisSeed::Create` takes a validated immutable strict policy, runtime domain and trusted `IClock`. It verifies healthy, nonzero boot/time-namespace identity, CLOCK_MONOTONIC ID1, legal offsets and identical provenance before/after construction. It samples Now exactly once before serving. Every tenant starts at full B×10^9 balance, version0 and that same genesis nanosecond. The canonical policy SHA-256 remains unchanged. Production composition must inject the verified Linux clock; a fake clock is only a test dependency. A seed grants no activation/reset authority.

The file is `<runtime>/epoch-<32 lowercase epoch hex>/witness-journal.v1`. Create requires a fresh validated RuntimeOwner and an already existing private canonical epoch directory; open relative to its owned descriptor without symlink traversal. File creation is exclusive, mode0600, one hard link, current effective UID. Existing files are never reopened for active service. Write/sync the complete identifying header and sync the parent directory before accepting appends. Preserve the owner/root/epoch/file inode bindings throughout the instance lifetime. Ownership or uncertain durability failure makes the instance unusable.

## Canonical bytes

All integers are unsigned big-endian. Strings are u32 byte length plus1–128 ASCII identifier bytes (`A–Z a–z 0–9 _ . -`). Domain literals below include exactly one terminating NUL. Unknown versions/enums, noncanonical flags, extra bytes, malformed lengths and wrong bindings reject. SHA-256 uses the frozen OpenSSL dependency.

| Object | Canonical field order |
| --- | --- |
| State hash input | `RGWITNESS-STATE-V1\0`, u32 schema1, epoch16, policy_digest32, tenant string, u64 version, u64 balance_subunits, u64 last_refill_ns |
| Request fingerprint input | `RGWITNESS-REQUEST-V1\0`, u32 schema1, u32 STRICT1, epoch16, tenant string, u64 next_version, attempt16, operation string, u64 cost_units, policy_digest32, previous_state_hash32 |
| Commit payload | epoch16, tenant string, u64 version, request_fingerprint32, u32 STRICT1, attempt16, operation string, u64 cost_units, policy_digest32, previous_state_hash32, u64 commit_ns, u64 old_balance, u64 old_refill_ns, u64 new_balance, u64 new_refill_ns, u32 outcome, u8 retry_present, optional u64 retry_ns, new_state_hash32 |
| Payload hash input | `RGWITNESS-PAYLOAD-V1\0`, complete payload |
| Record | `RGWITNESS-JOURNAL-V1\0`, u32 bytes_after_length, u32 schema1, u64 index, previous_record_hash32, u32 payload_length, payload, payload_hash32, record_hash32 |
| Record hash input | Complete preceding record bytes including domain/length, excluding final record_hash |
| File header | `RGWITNESS-FILE-V1\0`, u32 body_length156, u32 schema1, domain16, epoch16, authority16, policy_digest32, u64 genesis_ns, genesis_root32, header_hash32 |
| Header hash input | `RGWITNESS-FILEHEADER-V1\0`, complete preceding header bytes excluding final header_hash |
| Genesis root input | `RGWITNESS-GENESIS-V1\0`, u32 tenant_count, each initial state_hash32 in bytewise tenant-ID order |

The header is178 bytes; persisting genesis_ns resolves the earlier proposed170-byte header's inability to reconstruct initialization time. First record index is1 with zero previous hash; later indexes increase without wrap and link the exact preceding record hash. The16KiB limit covers the entire record, including its domain and length fields. Charge header plus all records to the2GiB/epoch cap. No deadline, transport retry count or wall time enters a request fingerprint.

## Independent transitions and retries

WitnessStateMachine preloads the fixed configured tenants, owns their full expected images, and permits one reservation per tenant with at most1,024 pending reservations. Validate checks supplied full state/version/hash against the independently held image and derives cost from immutable policy. Unknown identities cannot create state. A reservation is not a commit acknowledgment.

At the authority's future logical commit point, seal one immutable commit timestamp/candidate/result payload. The witness independently computes integer refill and debit with checked128-bit intermediates, without production BucketMath: `available=min(B×10^9, old_balance+r×elapsed_ns)`. ALLOW iff `available≥cost×10^9`; otherwise LIMITED debits nothing. Both advance refill time. LIMITED carries exactly `ceil((cost×10^9−available)/r)` retry nanoseconds; ALLOW has no retry field. Compare every proposed field and state hash. Before append and acknowledgment, require genesis_ns ≤ commit_ns ≤ the verified current common-clock sample; a future or pre-genesis proposal is an integrity failure and cannot mint refill. An internal deadline must still be strictly future; arithmetic-only extreme-time vectors are not valid runtime clock evidence.

Release the witness mutex before journal I/O. A single joined worker serializes the bounded1,024-record queue. Only complete record write plus successful file fsync creates DurableAck. Preallocate candidate/result storage before appending; publish expected state only after matching acknowledgment. The writer's receipt establishes storage completion, not independent quota validity, serving eligibility or an ALLOW response.

Exact duplicates match transaction identity, request fingerprint and immutable payload digest/bytes and return the retained live acknowledgment without another append. Changed, stale or skipped transactions reject. Uncertain dispatch never changes the timestamp/payload. Append completion has a20ms budget from submission, bounded by its internal deadline; timeout/failure can conceal a durable write and latches DRAINING. QueryAck may reconcile a still-live writer during DRAINING, but cannot reopen serving or bypass deadlines. No truncation/refund/active restart follows failure.

## Diagnostic recovery and verification

BootstrapRecoveryReader recognizes this optional child, validates private metadata, matching bootstrap binding, header/record hashes, indexes, chains and per-tenant state links, and detects changed files. It retains the existing64MiB aggregate read budget; oversized journals produce incomplete diagnostics rather than a larger allocation or a partial success claim. Structural journal verification is not policy arithmetic verification or proof of fsync. BootstrapV1 does not declare journal presence, so a missing optional journal proves nothing about missing history; runtime safety checking separately requires complete journal evidence. No read result can resume an old ACTIVE epoch.

Verify with independent Python/C++ bytes/hashes, actual POSIX creation/append paths, wrong candidates, concurrency, bounded resources, partial writes, file/directory sync failures, lost acknowledgment and deterministic retries. Linux CI uses real pinned OpenSSL; any local test adapter is excluded from the repository and is not Linux/OpenSSL evidence. Full authority/admission/activation/fencing and Release A gates remain separate.
