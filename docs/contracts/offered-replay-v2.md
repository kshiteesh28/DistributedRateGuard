# Complete offered-trace replay v2

Source requirements: PRD-006, SRD FR-011/012, AT-12; RG-011B. Implementation on the review branch remains subject to integrated CI. This offline reference model supplies no runtime safety or performance acceptance.

Run `python3 tools/replay/replay.py --scenario scenario.json --alternative-policy alternative-policy.json --output NEW-report.json`. Inputs are regular, non-symlink JSON files; duplicate fields, non-finite numbers, malformed rows and oversized inputs reject. Output is private, bounded to 1 GiB and atomically created; existing output is never overwritten.

The scenario's exact fields are `schema_version: 2`, `model_version: "strict-offered-v2"`, `seed` (uint64), `complete: true`, `declared_attempts`, `trace_sha256`, `policy`, `initial_buckets` and `attempts`. Trace digest is SHA-256 of the attempts array encoded with sorted keys, compact separators and no newline. Declarations detect truncation relative to the supplied inventory; they do not authenticate an external capture.

Each attempt has contiguous zero-based `ordinal`, uint64 `logical_time_ns`, `tenant_id` and `operation_id`. Times are nondecreasing; ordinal orders ties. At most one million attempts, 10,000 tenants and 100,000 configured operations are accepted. Policy fields use integer units, rates in units/s and explicit initial balance in subunits (10^9/unit). Every configured tenant needs one initial state; chronology and capacity bounds are checked before producing rows.

Both policies replay the identical trace, seed and explicit initial state. Independent integer arithmetic refills `r × elapsed_ns` subunits, saturates at capacity and debits only ALLOW. Unknown selectors are INVALID without state mutation. Infeasible alternative initial state rejects rather than resetting a bucket silently.

Results include input/policy/state/trace/output hashes, before/after state, reasons, retry estimates, per-tenant counts and admitted cost, changed decisions and first divergence. Unknown operation costs stay unknown. External comparison validates hashes and reconstructs summaries; it cannot certify source authenticity. Schema-v1 Python compatibility is explicitly `LEGACY_UNDECLARED`; the CLI requires v2. No live policy mutation or changed-demand prediction is implied.
