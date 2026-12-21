# DistributedRateGuard — Low-Level Design

**Revision:** 25 · **Date:** 2026-12-21 UTC · **Status:** Proposed design with component implementations; strict RPC and trusted adapter qualification have separate evidence; full runtime/deployment and release gates remain open
**Current source branch:** `feature/distributed-rateguard`; layout contract on `feature/RG-006-epoch-artifact-layout`
**Binding sources:** [PRD revision 8](PRD.md), [SRD revision 5](SRD.md)
**Architecture input:** [proposed HLD revision 5](HLD.md), delivered with this LLD.
**Revision input:** LLD revision17 from feature/distributed-rateguard at d75a2e909c7c389566606914bae9df62d6123f7c.
**Component input:** PR24 corrected source `b26d4fa4aa8e6e6a9126d83e1299217431594a5a`, branch `feature/RG-011A-strict-sequence-oracle`; selected contract [revision 2](contracts/strict-sequence-oracle-v1.md). [Exact-source component verification](evidence/RG-011-A.md) passed on run 46169772434.
**Component input:** Docker inspect/stop and process-probe source on review branch `feature/RG-006-docker-process-control`; source `dbc1f8fbb3d5d4fc9bc4c59286e2a05e82ee021b`; [scoped component qualification](evidence/RG-006-H.md) passed on run 46103748414.
**Selected contract input:** `docs/contracts/epoch-artifact-layout-v1.md` from `feature/RG-006-epoch-artifact-layout` (blob `9e262317fd7ea029b48723805bf7b063d1bb78c5`).
**Input blob identities before principal review (historical):** PRD `04456d95ed2474700198361db2314c50a73cb300`; SRD `dd82770809e1a56900336070404360c33b3b08a2`; HLD `fb835c70b4d53f1f4bf980dde1f0cd3065212cf3`.

## 1. Scope and implementation status

This LLD serves implementers and reviewers of a tenant admission service. A delivers strict quota decisions, B delivers deterministic replay and evaluation, and C delivers fixed-Q credits and independent model/history validation. PRD-013 live policy changes and PRD-014 long-operation permits remain deferred. Multi-host operation, transparent failover, automatic credit reclamation, and continuous cross-epoch quota guarantees are excluded.

The implementation feature contains component code for RuntimeOwner, InitialEpochClaim, BootstrapInventory, BootstrapStore, BootstrapRecoveryReader, the pure epoch-artifact layout helper, Docker inspect/stop control and Linux recorded-process probing; their boundaries are listed in §17.1 and §21. The PR23 control/probe code has passed scoped native qualification on run 46103748414; it is not composed into participant activation. Container launch, complete supervisor lifecycle, and successor-epoch recovery remain integration work. PRD/SRD are binding; SRD §8 explicitly supersedes historical open decisions. The HLD's in-memory authority is a proposal conditional on integrity/fencing decisions. This LLD distinguishes component qualification from integration: PR23 component CI/native qualification passed, but full lifecycle and release acceptance, benchmarks, production deployment, and complete fencing are not claimed.

## 2. Modules and dependency graph

Public means a process boundary; internal means a C++ library boundary. Rows labeled implemented identify component code present on the integration feature; the remaining rows are proposed or partially implemented and do not imply end-to-end acceptance.

| Module/path | Boundary; dependencies | State owned; source |
| --- | --- | --- |
| `proto/rateguard/v1/*.proto` | Public gRPC, Protocol Buffers | Versioned wire contract; FR-005/015 |
| `src/policy/` | Internal; digest/codec | Immutable policy/authorization snapshot; FR-001/003 |
| `src/platform/clock_linux.*` | Internal Linux API | Clock provenance; D3/D4, PRD-024 |
| `src/security/` | Public peer identity + internal resolver; gRPC TLS | Authorized principals, synthetic tenant/operation bindings; FR-003 |
| `src/admission/` | Public CheckAdmission; policy, authority client, credits | Bounded in-flight calls; FR-005/006/010 |
| `src/authority/` | Internal strict/grant engine plus internal gRPC | Buckets, grant journal, tenant transition order; FR-002/015 |
| `src/credits/` | Internal; authority client, clock | Fixed-slot confirmed credit and pending sequence; FR-014–018 |
| `src/supervisor/` and `src/supervisor/witness.*` | Local CLI/control and authenticated witness protocol; manifest, journal and lifecycle orchestration | Independent expected image, journal, inventory and epoch lifecycle; FR-001/007/008; supervisor integration proposed |
| `src/supervisor/runtime_owner.h/.cpp` | Internal; POSIX filesystem and lock ownership | One configured runtime-root owner, anchor/lock identity, fresh/recovery mode, one-use initial claim; implemented component |
| `src/supervisor/unix_http_transport.h/.cpp`, `http1_parser.h/.cpp` | Internal bounded local Docker HTTP transport and pure parser | Immutable socket binding, per-call descriptors and atomic in-flight cap; component code present, verification tracked separately |
| `src/supervisor/bootstrap_inventory.h/.cpp` | Internal immutable value model and canonical codec | Fixed planned roster, observed process identities, monotonic revision and recovery latch; implemented component |
| `src/supervisor/bootstrap_store.h/.cpp` | Internal; RuntimeOwner claim, BootstrapInventory, POSIX durable file operations | Initial epoch intent creation, revision/digest CAS, last durable snapshot and candidate data handoff; implemented component |
| `src/supervisor/epoch_artifact_layout.h` | Pure internal path/name utility; no filesystem access or state | Shared epoch artifact names and checked epoch-directory parse/format; no ownership or fencing capability |
| `src/supervisor/bootstrap_recovery_reader.h/.cpp` | Internal read-only diagnostic scan; recovery-mode RuntimeOwner, BootstrapInventory and ManifestCodec | Bounded scan contract covers recorded intents and optional manifest-store artifacts, including pending identities; bootstrap/optional-manifest reader component code is present; full orchestration pending |
| `src/supervisor/epoch_gate.h` | Internal lifecycle gate and legacy `IProcessController` interface | Fixed single-epoch candidate, commit leases, generic stop/inspect seam and local phase; component-verified, not durable successor authorization; not implemented by the PR23 recovery controller |
| `src/supervisor/manifest_store.h/.cpp` | Internal POSIX manifest store | Prepared/Active/Draining/Closed manifest snapshots and recovery-only existing open; component-verified, not launch or exit proof |
| `src/adapter/`, `src/backend/` | Trusted embedding API; pinned admission client, epoch gate, bounded events | Opaque context proof, bounded handler IDs and forward CAS; FR-003/005/006/009; see §27 |
| `src/events/` | Internal; bounded recorder/export | Event buffers and bounded aggregate metrics; FR-009 |
| `tools/loadgen/`, `tools/report/` | Offline CLI; traces and manifest | Schedule, paired samples, gate calculations; FR-013/019 |
| `tools/replay/` | Offline CLI; independent arithmetic/model | Comparison output; FR-011/012 |
| `model/`, `tools/history_checker/` | Offline; event schema only | Explored model states and counterexamples; FR-021 |

Proposed C++ libraries own state using RAII; configuration snapshots use immutable shared ownership; tenant/slot state has process lifetime and is never evicted during an epoch. Requests own buffers, cancellation tokens and bounded event reservations. Background threads use joined shutdown, not detached access to destroyed state. gRPC/protobuf are required; crypto hashing support and test/model tooling versions must be pinned before build work. No additional storage service or queue is selected.

```mermaid
flowchart LR
  P["Immutable policy"] --> S["Admission service"]
  I["Peer authentication"] --> S
  S --> A["Authority client"]
  S --> C["Credit manager"]
  C --> A
  A --> Q["Authority engine"]
  K["Clock and provenance"] --> Q
  K --> C
  E["Epoch supervisor"] --> S
  E --> Q
  Q --> H["Bounded histories"]
  C --> H
  H --> V["Independent checker"]
  T["Offered trace"] --> R["Independent replay"]
```

## 3. Types, ownership, units and lifetime

Illustrative domain declarations below are design notation, not compiling production interfaces.

```cpp
struct CheckInput { TrustedPrincipal principal; TenantId tenant;
  OperationId operation; AttemptId attempt; EpochId epoch; Deadline deadline; };
struct GrantInput { TenantId tenant; SlotId slot; Incarnation incarnation;
  EpochId epoch; PolicyDigest digest; uint64_t sequence; Units trigger_cost; };
struct Bucket { uint64_t balance_subunits; uint64_t last_refill_ns;
  uint64_t transition_order; };
enum class Outcome { Allow, Limited, Invalid, Unauthenticated,
                     Unavailable, Overloaded };
struct Decision { Outcome outcome; EpochId epoch; PolicyDigest digest;
  Mode mode; AttemptId attempt; OptionalDuration retry_after; };
```

TrustedPrincipal is constructed only from validated transport identity, never deserialized from an untrusted override. Tenant/operation selectors are accepted only against immutable principal authorization; cost/rate/mode come from policy.

| Type/state | Validation; mutation/owner | Lifetime, serialization and reuse |
| --- | --- | --- |
| TenantId / OperationId | Exact configured identifier, bounded by message/config limits; immutable policy | Epoch; serialized in authorized request/history; no lazy creation |
| Principal | Registered URI SAN, role and permitted pair; security resolver | Connection + epoch snapshot; log pseudonym only |
| PolicyDigest | Proposed SHA-256 of canonical validated policy; immutable | Manifest/wire/artifacts; A-05 encoding |
| EpochId | Supervisor-generated unique value, never reused; immutable | Manifest, every result/event |
| SlotId / incarnation | Registered fixed slot ≤8; exact incarnation match | One epoch; no credit-slot reuse after restart |
| AttemptId | Adapter-generated unique attempt identity; duplicate active IDs rejected by adapter | Wire/history; no idempotency/refund semantics; new application retry uses new ID |
| GrantId / sequence | Unique within epoch, tuple binds tenant/slot/incarnation/sequence | Last result per tenant/slot; uint64 starts 1, no wrap |
| Units / subunits | Positive integer input units, internal 10^9 subunits/unit | Wire uses explicit units; state stores subunits |
| Deadline / commit time | Trusted service deadline conversion; monotonic ns at commit | Request lifetime/history; caller timestamps cannot mint refill |
| Bucket | balance≤B×10^9, time nondecreasing, ordered transitions | Authority memory; no same-epoch reconstruction after loss |
| Pending grant | Exact input fingerprint, sequence, pending/unknown status | Replica epoch; one per tenant/slot |
| Confirmed credit | Grant provenance, activated once, remaining≤grant | Replica memory; no transfer, refund, or resurrection |
| Retired / unresolved | Monotonic accounting counters and pending identity | History; unknown outcome is not zero spend |
| Event / checker result | Version, epoch, owner/order, timestamp, complete flag | Export; verdict PASS/FAIL/UNKNOWN plus provenance |
| Manifest / replay input | Version, validated policy and identity/provenance hashes | Durable file / versioned artifact; no silent field defaults |

Numeric bounds from D3: 1≤B,r≤10^9; 1≤c≤B; max_cost≤Q≤B. B_sub=B×10^9≤10^18 fits uint64. Let S=10^9 subunits/unit and T=10^9 ns/s:
`refill_sub = r(unit/s) × elapsed(ns) × S/T = r × elapsed`.
Compute product and sum in checked unsigned 128-bit, cap at B_sub, then narrow. No floating-point enforcement arithmetic. floor(available_sub/S) gives whole grant units; fractional bucket balance stays at authority. Never round grants upward. Sequence max is usable once; after its recorded result no next grant sequence exists.

Examples for independent golden tests: B=r=c=1, balance=0, elapsed=1 ns adds 1 subunit and cannot admit one unit; elapsed=10^9 ns adds 10^9 subunits and admits exactly one. B=r=10^9, balance=0, elapsed=10^9 ns yields 10^18 subunits. B=3,r=2,balance=2 units,elapsed=1 s caps at 3; cost 3 then leaves zero. available=5S−1 cannot admit c=5. Rate/B=10^9+1 or c=0 rejects policy/input without mutation. Checked arithmetic failure never wraps: stop affected enforcement and report integrity failure. Product at legal uint64 elapsed remains below 2^128; overflow guard is still required before conversion/addition and malformed-range inputs are rejected.

## 4. Interfaces and outcome mapping

Signatures below express lifetime and cancellation; A-05 allocates the proposed v1 wire fields.

```cpp
Result<Decision, ServiceError> CheckAdmission(
    const CheckInput&, const CancellationToken&);
Result<GrantResult, ServiceError> AcquireCredit(
    const AuthorizedReplica&, const GrantInput&, Deadline,
    const CancellationToken&);
ReadinessSnapshot Readiness(); // liveness is separate
ControlResult StartEpoch(const SupervisorCommand&);
ControlResult StopEpoch(const SupervisorCommand&);
ExportResult ExportHistory(const ExportSpec&);
ReplayReport Replay(const CompleteTrace&, const PolicyPair&);
CheckReport ValidateHistory(const CompleteHistory&, const ModelConfig&);
```

Common validation order: transport identity/role → bounded request decoding → active epoch/digest/incarnation → configured authorization/policy → numeric/sequence syntax → queue/deadline → state transition. Invalid input never creates quota state. Transport failures may occur before a structured response exists. Data RPCs cap at 16 KiB and pending checks at 1,024/replica. Offline exports/inputs stream under explicit run size limits; they do not pretend to fit one data RPC.

| Interface | Caller, input/output; commit | Deadline, retry and emitted record |
| --- | --- | --- |
| CheckAdmission | Adapter role; trusted selector, operation, attempt, deadline → outcome/epoch/digest/mode/correlation and advisory delay. Strict authority debit or local spend commits. | Expiry observed precommit: no debit. Lost/late result may conceal debit; application repeat is a new attempt. Offered/response/commit events distinct. |
| AcquireCredit | Replica role bound to slot/incarnation; grant tuple + trigger + deadline → grant or LIMITED plus provenance. Debit+result commit together. | Duplicate current seq returns recorded identical result; stale/skipped rejects; unknown retries same tuple/seq only. Record allocation and replay events separately. |
| Readiness/health | Authenticated operator/local supervisor; readiness snapshot lists epoch/clock/state/authority checks; health only says process alive. | Read-only, bounded poll; safe retry, no quota commit. Partitioned credit replica may serve confirmed units despite inability to obtain grants; publish degraded state. |
| StartEpoch | Supervisor only; fresh identity/policy/provenance/inventory → activation record or blocked reason. | Not complete until all fencing/start checks pass. Retry command ID retrieves operation state; cannot mint second epoch. |
| StopEpoch | Supervisor only; epoch+command ID → quiescing/stopped/unknown inventory. | Timeout means unknown, never stopped. Repeat observes same stop operation. |
| ExportHistory | Local authorized tool; epoch/run + destination → count/hash/complete flag. | Read-only streaming; cap/write failure marks incomplete; retry must not claim missing records recovered. |
| Replay | Local tool; complete trace, initial state, two policies → deterministic decisions/comparison or validation errors. | No enforcement mutation; cancellation yields incomplete result; repeat immutable inputs is safe. |
| ValidateHistory | Local tool; complete events/model bounds → PASS/FAIL/UNKNOWN and counterexample. | Missing clocks/events yields UNKNOWN. Resource exhaustion is not PASS; repeat same model/config reproducible. |

Binding D1/D2 from SRD §8: invalid→INVALID_ARGUMENT, unauthenticated→UNAUTHENTICATED, unauthorized→PERMISSION_DENIED; none charge. ALLOW/LIMITED are explicit application outcomes over successful transport. UNAVAILABLE/OVERLOADED are distinct application outcomes when the service can return them. Raw transport UNAVAILABLE/DEADLINE_EXCEEDED/CANCELLED after dispatch leaves commitment uncertain. A-05 settles structured overload versus predecode transport rejection. Earlier SRD sections still mention open D1/D2; §8 supersedes them for the three settled mappings. A late ALLOW cannot authorize forwarding.

**A-05 — wire and canonical identity decisions:** Keep ALLOW/LIMITED/UNAVAILABLE/OVERLOADED as explicit application outcomes over gRPC OK when a structured response is available. Invalid fields use INVALID_ARGUMENT, missing identity UNAUTHENTICATED, wrong role/permission PERMISSION_DENIED. Transport RESOURCE_EXHAUSTED is reserved for rejection before application decoding (e.g. message size); raw transport loss after dispatch always leaves commitment uncertain. Enum zero is UNSPECIFIED and never permits forwarding. Disable automatic retry/hedging for strict calls; a new application call is a fresh chargeable attempt. Retrying AcquireCredit always retains the same sequence and fingerprint.

Proposed v1 wire field allocation: CheckAdmission tenant=1, operation=2, attempt_id=3, epoch=4, policy_digest=5, presence-bearing caller_deadline_mono_ns=6; no client cost/refill-time/mode field. Decision outcome=1, epoch=2, digest=3, mode=4, attempt_id=5, optional retry_delay_ns=6. AcquireCredit tenant=1, slot=2, incarnation=3, epoch=4, digest=5, sequence=6, trigger_cost_units=7, trigger_operation_id=8; authority derives cost from immutable policy and rejects a mismatched cost or unauthorized operation; role is derived from transport. GrantResult grant_outcome=1, sequence=2, composite_grant_id=3, grant_units=4, epoch=5, digest=6. GrantOutcome is a separate enum: UNSPECIFIED, GRANTED, LIMITED, INVALID, UNAVAILABLE, OVERLOADED. GRANTED allocates credits and is never a forwarding ALLOW. Zero-valued grant amount is valid only for a known non-grant result; distinguish field presence. Preserve retired field numbers, reject unknown enum values, never reinterpret field units. The original typed common-monotonic deadline is mandatory and unchanged across hops (§32.5); transport conversion and D6 can only shorten the effective deadline. No caller wall timestamp enters refill.

Configured identifiers use nonempty ASCII [A-Za-z0-9_.-], at most 128 bytes; fixed binary digests/IDs have explicit versioned lengths. Canonical policy encoding v1 uses sorted tenant/principal/operation records, fixed-width big-endian integers and length-prefixed UTF-8/ASCII bytes, includes mode/Q/slots and every authorization field, and hashes with SHA-256. Reject duplicate names/keys. Human JSON is parsed to this typed form; object iteration order is never hashed. Artifact schemas retain explicit versions, units, order and completeness; uint64 JSON values are decimal strings to avoid floating-point loss. Golden encoding and compatibility vectors are acceptance evidence, not generated code.

## 5. Strict bucket algorithm

Preload every configured tenant at explicit epoch initialization with full B. Request handling uses find-only lookup. Validate canonical policy digest at startup and compare immutable snapshot identity, not untrusted request cost. Each tenant has a stable owning object with a mutex; no request inserts/evicts entries. Only one supervisor-registered authority incarnation serves an epoch. Local locks give no safety across two authority processes.

Illustrative pseudocode; proposed event reservation fails before spend if correctness evidence cannot be bounded:

```text
validate request, authorization, policy, epoch
reserve bounded event space if correctness run enabled
reserve tenant exclusively; validate pre-state/version with witness outside mutex
lock tenant
  verify epoch still admitting and independently witnessed tenant version (A-01)
  now := verified CLOCK_MONOTONIC
  if observed deadline expired: exit without mutation
  if now < last_refill: mark integrity failure; exit unavailable
  available := min(B*S, checked128(balance + r*(now-last_refill)))
  if available >= c*S: next := available-c*S; outcome := ALLOW
  else: next := available; outcome := LIMITED
  commit balance, last_refill=now, transition_order++, event slot
unlock tenant
journal/witness the exact transition; await matching durable acknowledgment
on failure: mark epoch DRAINING, preserve uncertainty, never roll back and resume
release logical tenant reservation
return decision only after acknowledgment; receipt may still time out
```

Sampling inside the mutex is the proposed logical linearization instant: no observer can see intermediate state; all result-relevant fields transition together. LLD-07 requires a demonstrable mapping between that instant and history timestamps; a timestamp taken at RPC ingress is insufficient. A clock read/system failure stops the transition. LIMITED advances refill time but charges no cost.

Advisory retry for c≤B: if deficit=cS−available>0, delay_ns=ceil(deficit/r), using integer quotient/remainder; this is not a reservation. No refund follows downstream failure. At exactly available=cS admit; at cS−1 deny. Equal timestamps get a monotonic per-tenant order; model tests exercise both event boundaries. On [t0,t1), committed strict cost ≤B+r(t1−t0) within the same epoch. Ledger order validates state transitions, and interval checks independently validate the envelope. Uncertain calls reconcile against ledger events; reject-all mutants must fail eligible serial fixtures.

## 6. Credit algorithm and retry state

Authority record keyed by (tenant,slot) contains incarnation, current sequence, exact request fingerprint, outcome, granted units, grant ID and commit metadata. Retain the last result until the next sequence commits; older sequences reject as stale per SRD. Current-sequence retries with different content reject without debit. This fingerprint rule prevents changing the triggering cost under an idempotency key.

| State/event | Required transition |
| --- | --- |
| EMPTY + attempt | Designate one pending caller/sequence, request grant outside lock |
| ACTIVE + sufficient balance | Atomically spend and record grant-linked commit; remain ACTIVE |
| ACTIVE + insufficient balance | Retire remainder exactly once; enter EMPTY/PENDING |
| PENDING + concurrent attempt | Wait bounded by caller deadline or overload; no second grant |
| PENDING + known grant | Validate tuple, activate once, spend only if triggering caller still eligible |
| PENDING + known LIMITED | Consume sequence, return LIMITED; future new attempt may advance |
| PENDING + lost response | UNKNOWN(seq,input); prohibit next sequence |
| UNKNOWN + retry | Same sequence and fingerprint only; resolve same result |
| Any + epoch/fatal mismatch | STOPPED; never recreate allowance |

Authority grant transition under tenant lock:
```text
authenticate registered replica/slot; validate tuple and trigger
if seq == recorded.seq: return identical result iff fingerprint matches
if seq != expected_next: reject
refill via strict arithmetic at authority linearization point
g := min(Q, floor(available/S))
if g < trigger: result := LIMITED, amount=0
else: result := GRANT(unique tuple-derived id), amount=g
atomically record balance debit (g*S or zero), refill time and result
witness/journal exact transition under reservation; respond only after acknowledgment
```

Known LIMITED is replayed after refill; it is not reevaluated under the same sequence. Grant activation verifies full provenance and is protected by a per-tenant replica mutex; duplicate network callbacks cannot activate twice. The sequence coordinator holds no lock across RPC. On grant success after the initiating check deadline, retain the confirmed batch without spending for that expired check; later eligible calls can spend it. A lost grant response stays UNKNOWN, and a subsequent same-sequence resolution cannot turn the expired check into a forward.

Local spend checks epoch, incarnation, deadline and sufficient remaining under one lock, samples the common clock, subtracts cS, and fills pre-reserved event storage. Crash before/after commit may make exact accounting unknowable; no refund. Authority partition permits already confirmed credits, then unavailable after exhaustion. No prefetch, transfer, reclamation or automatic slot replacement.

Conservation: every spent unit belongs to exactly one unique confirmed grant and no unit is spent twice. For one epoch, carried confirmed credits ≤NQ, new grant debits satisfy authority bucket envelope, hence committed cost ≤B+rΔt+NQ. This is a conservative bound, not strict-equivalent behavior. Verify history and common-clock provenance before reporting PASS.

**A-04 — commit, evidence and forwarding:** A tenant transition has an exclusive logical reservation across witness operations, without holding a C++ mutex over RPC or file I/O. Capture pre-state under lock, release it for witness validation, reacquire and verify the same reserved version before computing/committing; all other operations for this tenant wait with bounded deadlines. Sample CLOCK_MONOTONIC inside the serialized transition. The timestamp defines the logical state change; witness flush/ack determines whether a successful result can be delivered. If the witness fails after the transition, retain the possible debit as uncertain and terminate the epoch; do not roll back and resume. Duplicate transition records replay without another debit.

For local credits, inspect/retire/check at the same protected point as the clock sample and subtraction. A process pause or deadline expiry after this point can conceal a commit but never makes a late ALLOW usable. Allocate bounded event slots before spending; recording includes reserved/published state so a torn/unpublished event is visibly incomplete. Shared run buffers may survive an individual process crash but are not host-crash durability. Exact post-crash accounting requires complete verified durable export; otherwise report ranges/UNKNOWN.

Adapter forwarding uses one Pending→ForwardStarted compare-and-swap, conditioned on receipt before deadline and locally active epoch. Each application retry gets a new attempt ID. On adapter crash, do not replay old pending/forward-started attempts. Backend invocation may remain uncertain; no exactly-once backend execution guarantee is claimed. Fencing stops every old replica, so stale local credits cannot survive into a fresh epoch.

## 7. Synchronization and C++ lifetime rules

| Shared object | Proposed protection, ordering and shutdown |
| --- | --- |
| Immutable policy/identity registry | Publish before readiness, read-only shared ownership. No live replacement within epoch. |
| Tenant table | Fixed indexed collection after startup; stable unique owners, no request-time insert/erase. Exact ID map is immutable. |
| Bucket + tenant grant records | One tenant mutex, covering refill/debit/result/order/event state; unrelated tenants proceed independently. |
| Replica tenant/slot state | One mutex/condition for active batch, coordinator, sequence and local accounting. Network continuation validates generation before applying. |
| Epoch readiness | Atomic gate plus supervisor lifecycle. Authority transition checks under its state synchronization; local credit spends check local gate. Isolated replicas cannot be instantaneously notified. |
| Adapter attempt | Single atomic transition Pending→ForwardStarted or Pending→Expired/Failed. ForwardStarted is never entered twice. No automatic replay after adapter crash. |
| Events/metrics | Preallocated event reservations; fixed atomic counters; bounded exporter. Never invoke external callback while holding tenant lock. |
| Supervisor manifest/inventory | Single owner control thread and exclusive process-control lock; ID-keyed command state. Persisted recovery and exit evidence follow A-03. |

No tenant lock is held across RPC, disk I/O, user callbacks, or blocking log export. Acquire configuration snapshot and locate stable tenant before locking; never hold authority and replica locks together. Reserve bounded recorder space before state lock; fill an exclusive reservation inside the transition and publish nonblocking. If reserve fails, do not start commit; if publication/integrity fails after commit, invalidate run, stop affected service and report uncertainty. Event evidence follows A-04; incomplete records invalidate exact claims.

Cancellation stops waiting and forwarding; it does not undo a committed debit or grant. Shutdown closes admission gate, wakes waiters, cancels bounded outbound waits, joins all workers, exports/marks incomplete histories and reports process exit. A supervisor timeout cannot substitute for exit confirmation. Race checks target duplicate callbacks, simultaneous local spends, lock acquisition at deadline, stop concurrent with spend, and two simultaneous requests for one grant sequence.

## 8. Manifest, integrity and fencing

Proposed manifest v1 fields: schema version; never-reused epoch ID; mode; canonical policy bytes/digest; authority incarnation; kernel boot and time-namespace identities; clock ID; fixed slot/incarnation bindings; expected tenant IDs/count; supervisor operation ID; container IDs/PID start identities; lifecycle state and activation generation. File permissions: supervisor write-only ownership, participants read-only, secret keys stored separately. Unknown versions or mismatched digests fail startup. Canonical policy proposal is sorted typed records with explicit lengths, UTF-8 identifiers and integer quantities; A-05 defines encoding; golden vectors must precede code generation. No unspecified JSON serialization order may define a digest.

Proposed write procedure: construct a complete validated temporary file on the same filesystem, write and fsync it, rename atomically, then fsync the directory. This protects against torn replacement; it does not prove rollback absence. Manifest activation/fencing recovery follows A-01/A-03; never restore an active epoch after supervisor loss.

Startup: validate complete manifest/policy, clock provenance, registered process identities and unique authority ownership; initialize authority state only during explicit new epoch; validate expected tenant inventory/grant state; start replicas with fixed slots; start adapter last. Readiness stays false until checks pass. Prohibit two supervisors using exclusive OS ownership and exact persisted container IDs; supervisor lock loss stops new activation. A lock alone cannot fence processes after supervisor failure.

Stop/reset: persist quiescing intent, stop ingress, stop adapters and every old replica, wait for OS/container-runtime exited evidence tied to exact container/PID identity, close channels and stop authority, then record terminal epoch. Fresh activation requires a completed inventory, new authority incarnation and new epoch. Unknown/unreachable container, PID reuse, partial shutdown or missing manifest evidence leaves BLOCKED. Host reboot changes boot identity and mandates a new fenced epoch; previous activation cannot resume automatically. Supervisor crash never authorizes adopting a guessed fresh inventory.

**Reviewed architecture decision A-01:** The authority keeps its hot state in memory, with an independently owned supervisor witness. Before every tenant transition or cached grant response, a bounded witness exchange compares the complete current tenant state/version and all fixed-slot grant records with the supervisor-owned expected image. Missing, older, or mismatched records fail closed. The authority reserves the tenant, commits a transition at the shared monotonic timestamp, and sends a versioned before/after record to the witness. It returns a usable result only after the witness records and acknowledges that exact transition. Until acknowledgment, that tenant admits no later transition. A lost acknowledgment retries the identical transition ID; an unavailable witness stops new authority work. Local confirmed credits remain governed by the partition contract.

The witness appends an ordered hash-chained journal, with flush before acknowledgment, and retains an independent expected-state image. A complete checkpoint contains policy, epoch and every tenant/slot state; no eviction or reconstruction of missing live state is allowed. Checkpoints are audit exports at CLOSED, never an input to restart an old epoch. Journal cap is a proposed 2 GiB per epoch; reaching it stops new authority transitions and triggers fenced shutdown. This is separate from the 1 GiB correctness-history cap. A single writer may batch flushes without acknowledging an unflushed transition. No same-epoch recovery or automatic replay is introduced.

The witness detects declared single-record deletion, version rollback and inconsistent grant results before subsequent authority use. It is not a claim to detect coordinated corruption of both independent images or malicious rollback of the whole host; such evidence is UNKNOWN. Witness/supervisor loss terminates the authority incarnation and blocks reset until all old processes are confirmed stopped. Crash-window, acknowledgment-loss, journal corruption and record-rollback checks are mandatory evidence before this mechanism can satisfy FR-008/AT-09. Added coordination and flush cost may miss performance gates; thresholds must not be reduced to conceal it.

**A-03 — lifecycle recovery:** One supervisor holds the exclusive lock for the deployment's single trusted runtime root across epoch creation, serving and recovery. Before starting a participant, durably record its exact created/stopped container ID, role, slot/incarnation, epoch and policy binding in a launch-intent artifact. OS creation enters a non-serving bootstrap phase. After start, obtain and verify the exact host PID, PID-start identity, boot/time-namespace provenance and container identity while admission remains disabled. Persist those observations before acknowledging activation. Complete inventory, policy, clock, trust and witness readiness are required before the epoch becomes ACTIVE; adapters activate last. No participant is unregistered or automatically restarted. Recovery from supervisor loss reads every recorded intent, including containers whose process identity was never completed, stops each exact container/process and verifies exit before any successor epoch. Existing ownership or manifest acquisition never adopts serving state. Host reboot requires verified changed boot identity plus inventory and cessation of any auto-started containers. Missing or untrusted intent/inventory blocks reset until controlled complete-VM shutdown supplies positive fencing evidence. Stop operations remain monotonic and idempotent by operation ID; partial writes never authorize activation.


## 9. mTLS and authorization

**Reviewed decision A-02 — service identity:** Use a local epoch-scoped CA and separate leaf/key per process. URI SAN roles are `spiffe://rateguard.local/adapter/<id>`, `.../replica/<slot>/<incarnation>` and `.../authority/<incarnation>`; the epoch manifest binds each registered identity to its role and policy permissions. Server leafs require serverAuth, clients clientAuth; verify chain, exact expected server SAN, client role, validity and manifest allowlist. Authority checks require authenticated replica roles bound to their slot; adapter principals cannot acquire credits. Witness control uses a supervisor-owned local Unix socket with OS peer credentials bound to the authority inventory entry, not an arbitrary caller-supplied PID.

Provision keys outside the repo with owner-only permissions and read-only process mounts. Disable automatic gRPC application retries/hedging; grant retries are managed explicitly by sequence. Every RPC, including a reused connection, rechecks peer authorization and certificate validity using trusted system wall time; wall time never refills quota. Reject calls when wall-clock trust is lost or a leaf expires; do not let an established channel bypass expiry. Certificate rotation/revocation means closing old channels and starting a fenced new epoch with a rebuilt trust registry. No online revocation or live rotation is claimed. Never export private keys, credentials or full certificates in run artifacts. Proposed negative fixtures cover wrong role/SAN/EKU, expiry on a reused channel, stale epoch leaf and forged tenant headers.

## 10. Persistence, journals and telemetry

| Record | Durability/write boundary; failure behavior | Bound/lifetime |
| --- | --- | --- |
| Policy/epoch manifest | Durable supervisor file proposed; failed validation/fsync/rename prevents activation | Finite configured tenants/slots; active manifest plus explicitly retained artifacts |
| Bucket/grant result | Authority volatile epoch state; mutation protected together; missing record stops epoch | 10k tenants × at most 8 last grant results; no same-epoch reconstruction |
| Local confirmed/pending credit | Volatile replica state; atomic spend/activation; crash strands units | One batch and one pending result per configured tenant/slot |
| Correctness event history | Reserved bounded in-memory events then exported; crash may lose unpublished history | Proposed global run budget ≤1 GiB across producers; no per-process multiplication |
| Aggregate metrics | Volatile counters/gauges; exporter failure visible, no quota refund | Fixed labels only; no tenant/grant/attempt/correlation labels |
| Trace/replay/model output | Versioned artifacts with input/output hashes and complete flag; write failure produces incomplete report | Explicit streamed limits, cleanup; no unlimited model output |

Proposed global history budget allocates bounded producer reservations before the run; a consumer cannot allocate beyond its share. If cap/write failure occurs, stop correctness traffic and mark run INCOMPLETE, not PASS. Performance runs omit full histories but retain bounded aggregate metrics and manifest. Any rejection caused by evidence limits is reported, never hidden as quota denial.

Owners and reconciliation: generator OFFERED; authority STRICT_COMMIT/GRANT_COMMIT; replica LOCAL_COMMIT/RESPONDED; adapter RECEIVED/FORWARDED; backend COMPLETED. Every event has schema version, epoch, attempt/grant tuple, monotonic timestamp, component and per-component order, policy digest, outcome and cost when applicable. IDs identify events, not authorization. Separate each application retry's attempt ID; repeated grant RPCs reuse grant sequence and input fingerprint.

At quiescence: completed⊆forwarded⊆timely received ALLOW⊆committed ALLOW; LIMITED has no cost debit. A commit may lack received/responded events. Classify offered attempts as known responded, expired/cancelled, or unresolved. Grant ledger totals reconcile consumed+remaining+retired+stranded, with unresolved allocations separate. Complete durable local history permits exact stranded cost; otherwise report a conservative range [0, granted−last verified consumed−last verified retired], tightened only by sound evidence. Missing grant/clock provenance can make the result UNKNOWN. Never treat zero observed local consumption as proof that credits are unused.

D7: only synthetic/pseudonymized published data, explicit correctness export disabled by default, local artifacts retained seven days with cleanup at next tool startup/run. Published versioned synthetic benchmark artifacts are retained under project control and distinguished from local exports. Cleanup errors are visible; no claim of immediate timed deletion when tools are not running.

## 11. Replay, model and history validation

Artifact schemas follow A-05's version/units/completeness and integer encoding:
- OfferedTraceV1: initial state, relative arrival_ns, stable row order, tenant, operation, schema/model version, seed, policy hashes, row count and content hash. No historical-admissions-only trace qualifies.
- ReplayReportV1: per-policy row decisions, per-tenant offered/admitted counts/cost, changed decisions, first divergence with explanation, full input/hash provenance.
- HistoryV1: invocation/response and commit/grant/spend/lifecycle events, clock provenance, per-source ordering and completeness/truncation markers.
- ModelConfigV1: N, B/r/Q/cost domains, time/horizon bounds, allowed fault actions, fairness assumptions, expected invariants and tool version.
- CheckReportV1: PASS/FAIL/UNKNOWN, explored bounds/state count or search timeout, invariant, witness/counterexample and deterministic reproduction command.

Replay uses a separate model implementation and exact integer or rational reasoning; production policy decision/arithmetic routines are not imported as the oracle. Run hand-calculated fixtures for equal arrivals, exact eligibility, partial refill, weighted costs, malformed row, unknown policy identity, first divergence and maximum values. Invalid source rows fail rather than disappear.

AT-26 explores valid combinations of two replicas/two tenants, B∈{2,3}, Q∈{1,2}, costs∈{1,2} constrained max_cost≤Q≤B; include retry, loss, crash, partition and epoch actions, with a declared finite time/horizon. Tool choice (e.g. TLA+/TLC plus independent trace checker) is proposed, not an implemented dependency. Archive complete config, state counts, model version and counterexamples. Absence of faults in a bounded model does not establish correctness for all executions.

Concurrent checker: validate schema/complete clock provenance, reconcile ledger events, find a legal per-tenant order respecting completed nonoverlapping calls and committed event order; uncertain calls can be committed/uncommitted only consistently with known ledger. Check all event-induced half-open intervals with tie order and empty-interval conventions; zero-duration empty intervals contain no work, tied timestamps require declared ordering. Missing history or exhausted search budget yields UNKNOWN. Full interval enumeration can be quadratic: use small exhaustive histories for equivalence and a separately validated efficient prefix/envelope checker for million-attempt histories. Do not claim feasible exhaustive state search at that scale without a complexity plan.

Required mutations: double debit/spend, duplicate grant on retry, reject-all, stale epoch reuse, lost-response replacement and violated bound. A reproducible failing history includes seed, minimized schedule where supported, inputs, model/checker versions and affected invariant. Ordinary model/pseudocode is not production code.

## 12. Failure matrix

All rows require no forwarding without timely received ALLOW. Evidence IDs refer to planned SRD checks, not existing tests.

| Trigger / detection | Already committed? | Outcome, retry and forwarding | Event / evidence |
| --- | --- | --- | --- |
| Deadline observed before transition | No | Expiry; no debit; new attempt only if caller chooses | Expired-precommit; AT-07 |
| Deadline races during/after transition | Possible/yes | Unknown or late ALLOW; do not forward/refund | Commit plus expired receipt; AT-07 |
| Strict response lost before commit | Unknown to client | No forward; repeat is new attempt, not deduplication | Unresolved; ledger establishes truth; AT-07/08 |
| Strict response lost after commit | Yes | Same uncertainty; no refund | Committed-unanswered; AT-07 |
| Duplicate current grant | Same recorded result | Replay without debit; activate once | Grant replay; AT-15/21 |
| Stale/skipped or tuple-changed sequence | No new commit | Reject; cannot advance unknown sequence | Validation failure; AT-15 |
| Grant response lost | Possible | UNKNOWN(k), retry exact k/tuple; no replacement | Pending/unresolved allocation; AT-15/18 |
| Credit replica crash | Earlier grants/spends possible | Slot not reused; conservative stranded range; reset requires fencing | Crash/incomplete local history; AT-18 |
| Authority crash | Existing commit possible | Terminal authority incarnation; supervisor stops/reset, no promotion | Epoch terminal/unknown; AT-08/09 |
| Record missing/rollback suspicion | Unknown | Stop before further spend if detectable; A-01 witness check must fail closed | Integrity failure; AT-09; LLD-01 |
| Partition with confirmed credit | Granted earlier | Local eligible spends allowed within old epoch; no new grants | Degraded/local commit; AT-18 |
| Partition without credit | None usable | UNAVAILABLE, not LIMITED unless authority confirmed quota denial | Dependency error; AT-18 |
| Stale epoch/slot process | Possible old credit | Reject new mismatches; do not activate fresh epoch until old process stopped | Fencing evidence; AT-14/18/26 |
| Boot/time namespace mismatch | No new eligible commit | Readiness false, safety UNKNOWN; no bound pass | Provenance failure; AT-01/17 |
| Unknown/expired/wrong-role certificate | No | UNAUTHENTICATED/PERMISSION_DENIED or handshake failure | Bounded auth counter; AT-04 |
| Unknown tenant/operation | No | INVALID/PERMISSION_DENIED per validation boundary; no allocation | Invalid attempt; AT-04 |
| Queue saturation / oversized request | No | OVERLOADED / INVALID or agreed transport mapping | Rejection counts; AT-11 |
| History cap/write failure | Before or after commit | Stop correctness run as incomplete; no refund for past commits | Truncated/incomplete flag; AT-10/11 |
| Supervisor failure during reset | Old processes uncertain | New epoch blocked until complete positive inventory/fence recovery | Control operation state; AT-09 |

**Resolved LLD-08:** Authority failure stops new authority transitions and moves the epoch to DRAINING. Participants that observe DRAINING stop new local spends and forwarding. Isolated replicas/adapters may still act on confirmed old-epoch credits under their last observed ACTIVE state; these events remain part of the old epoch. CLOSED means every registered old adapter, replica and authority has been positively confirmed exited. A fresh epoch may activate only after CLOSED. Guarantees cover the entire old epoch through its final commit, including partitioned spending during DRAINING; no instantaneous remote-stop guarantee or cross-epoch envelope is claimed.

## 13. Test seams and requirement traceability

Inject internal ClockSource/ProvenanceProvider, authority port, fault-capable RPC transport, immutable policy fixture, ProcessController, TraceSource and bounded EventRecorder. No public test-only RPC. Failpoints occur before/after authority transition, before response dispatch, before/after local subtraction/event publication, before grant activation and before/after each manifest/fencing step. Fake clock tests deterministic logic; real-kernel provenance and process tests are separate.

| PRD | FR / NFR | Owner, invariant/interface | Planned evidence |
| --- | --- | --- | --- |
| 001 | FR-001; NFR-001 | Supervisor/authority; same policy and budget across replicas | AT-01–03 |
| 002–003 | FR-002/003; NFR-001 | Strict engine/D3, exact permissive bucket decision | AT-02–04/21 |
| 004 | FR-004; NFR-002 | Separate tenant state, noisy-tenant service | AT-05/22 |
| 005 | FR-005/006 | API/adapter, deadlines and forwarding CAS | AT-06/07 |
| 006 | FR-011/012 | RG-011A StrictSequenceOracle for typed synthetic ordered decisions; RG-011B ReplayModel/CLI remains future Release B | AT-12; no runtime provenance PASS |
| 007–008 | FR-001/003/007/008 | Lifecycle/identity, no unsafe restart | AT-01/04/08/09 |
| 009 | FR-009 | Event owners and reconciliation | AT-10 |
| 010–012 | FR-013; NFR-003/006/007 | Generator/report, p99 and clean reproductions | AT-13/23/25 |
| 013–014 | Deferred | No live policy or permits | New design required |
| 015 | FR-008/010; NFR-008 | Bounded state and integrity | AT-09/11 |
| 016 | FR-014 | Epoch/slot fixed, no mode mixing | AT-14 |
| 017 | FR-015/016; NFR-001 | Atomic grants and unique local spends | AT-15/16/21 |
| 018 | FR-017; NFR-001 | Provenance and interval bound | AT-17/21 |
| 019 | FR-018 | Unknown/stranded state, no refunds | AT-18 |
| 020 | FR-019; NFR-003–005 | Paired authority-op ratio/admitted cost | AT-19/23/24 |
| 021 | FR-020 | Contract→module→independent checks before generation | AT-20 |
| 022 | NFR-009 | Delivered terminal ALLOW/LIMITED numerator | AT-27 |
| 023 | FR-021 | Independent model/history checker and mutants | AT-26 |
| 024 | FR-001/003/008/017 | Clock identity, authentication, positive fencing | AT-01/04/09/17/18 |
| 025 | FR-022 | Supervisor/participants, ACTIVE/DRAINING/CLOSED | AT-28 |
| 026 | FR-023 | Generator, exact uniform and labeled skew traces | AT-29 |

Numerical acceptance remains unchanged: zero observed model/bound violations in ≥1 million attempts per mode with defect detection; noisy-tenant ≥99% timely ALLOW in each of five runs; nearest-rank p99≤5 ms at 5,000 offered checks/s over all delivered attempts, 1,000 tenants, N=3, 50 ms deadline; ≥99% delivered checks receive timely ALLOW/LIMITED; generator delivery≥99.5%. Credit efficiency requires ≥50% fewer authority operations/1,000 admitted units, ≥95% strict admitted cost, same policy/trace/budget and other gates; compare five-run medians, publish each sample and zero-denominator failure. Two clean pinned reproductions must recalculate results. N=1/3/8 and clamped Q sensitivity are not alternate pass configurations. Correctness/fault histories and performance runs remain separate. No gate is claimed passed.

Measure every attempted authority check/grant RPC, including retries and failures, not just unique successful grants. Report witness calls, journal records/bytes, flushes and wait time separately plus total coordination traffic, so batching cannot hide work moved to the supervisor. Freeze exact metric definitions in the manifest before comparison; never exclude retries from the efficiency accounting.

## 14. Complexity, bounds and ordered increments

Proposed immutable hash ID lookup: average O(1), worst O(T) collision chain; validate finite T≤10,000. Once resolved, bucket and local spend computation are O(1), excluding mutex queueing. Grant-result lookup can use fixed slot array O(1), ≤8 records/tenant. Pending queue wait bounded by deadline and configured count; no worst-case latency is implied by O(1) arithmetic. Replica credit storage O(TN) system-wide ≤80,000 tenant/slot states, with one batch/pending state each. A replica holds ≤1,024 in-flight checks; all eight can hold ≤8,192. Request payload allowance alone can total 128 MiB (8,192×16 KiB); object/transport/TLS overhead is additional and measured before freezing host budget. Histories share ≤1 GiB/run. Configuration key/string lengths and exact memory are part of LLD-04 capacity/schema work.

Replay is O(M) decision work for M sorted offered rows, plus per-tenant aggregates and streamed output; unsorted input is rejected rather than sorted invisibly. Exhaustive ordering/model search is exponential in concurrency/state bounds; pairwise interval enumeration O(M²). Large history validation requires a separate bounded-memory efficient checker verified against the exhaustive small checker. Publish resource-limit UNKNOWN rather than claiming completion.

| Increment / proposed files | Prerequisites, sources | Acceptance and stop condition |
| --- | --- | --- |
| 1 Contract/build: proto, policy, toolchain manifest | LLD-04 mapping/schema; PRD-005/008/021 | Versioned encoding and config golden vectors; missing contracts block network code |
| 2 Pure arithmetic/clock: policy, platform, independent model | D3/D4, PRD-001–003/024 | Boundary/refill/overflow tests AT-01–04; clock provenance prototype LLD-07; arithmetic/model disagreement blocks |
| 3 Lifecycle/identity: supervisor/security/manifest | LLD-01/02/06/08; PRD-007/008/015/024 | Positive fencing and state-fault checks AT-04/08/09/11; witness evidence failure blocks serving |
| 4 Strict A: authority/admission/adapter/events | Independent serial oracle, lifecycle/auth and record completeness | AT-01–11/21 and ≥1m attempts; no release A completion on integrity/accounting miss |
| 5 Evaluation B: replay/loadgen/report | Strict baseline, PRD-026 trace validation and frozen manifest | AT-12/13/22/23/25/27, five runs and two clean reproductions; missed gate remains incomplete |
| 6 Credits C: credits/grant service | Strict correctness, LLD-05/07 event/clock design | AT-14–19/21/24; ≥1m credit attempts, no duplication/refund/unsafe slot reset |
| 7 Formal assurance: model/checker | Stable schema, independently implemented oracle | AT-20/26 seeded mutants and reproducible counterexamples; incomplete search cannot PASS |
| 8 Release evidence review | All applicable source gates | Link requirements→contracts→design→checks→observed results; no threshold adjustment after results |

## 15. Principal review disposition and implementation gates

This revision incorporates HLD revision 3 as its co-delivered architecture. The previous list of open implementation choices is superseded by A-01 through A-05; source wording conflicts are resolved by PRD-025/026.

| Finding | Principal review disposition |
| --- | --- |
| HLD-01 / LLD-01: state integrity | Design mechanism selected in A-01: independent supervisor witness, pre-state validation, versioned journal and acknowledgment barrier. Missing/corrupt witness fails closed; implementation/fault evidence pending. |
| HLD-02 / LLD-02: internal identity | A-02 fixes roles, endpoint SAN checks, local provisioning, per-RPC expiry and fenced epoch rotation. Negative certificate evidence pending. |
| HLD-03 / LLD-03: routing | Resolved by PRD-026/FR-023/AT-29; exact uniform trace and distinct block-skew sensitivity trace. |
| HLD-04 / LLD-07: time | A-04 locates logical timestamps within reserved serialized transitions, separates durability acknowledgment, and preserves unknown results. Kernel/protocol validation pending. |
| HLD-05 / LLD-06: supervisor recovery | A-03 requires exact inventory/OS exit evidence, prohibits adopting a running epoch after supervisor loss, and blocks unknown processes. Crash-recovery evidence pending. |
| HLD-06 / LLD-04/05: wire/events/forwarding | A-04/A-05 define bounded precommit event reservations, incomplete-history verdicts, forwarding CAS, explicit outcomes and versioned fields/encoding. No exact host-crash accounting claim. |
| LLD-08: epoch lifecycle | Resolved by PRD-025/FR-022/AT-28: ACTIVE, DRAINING and positively fenced CLOSED. |
| HLD-07: operating targets | All gates retained. Witness RPC/journal flush cost is measured, not assumed to fit 5 ms. No optional cheaper path may bypass integrity to pass benchmarks. |

A-01 is deliberately conservative: per-tenant reservations prevent later work until witness acknowledgment; a witness/journal error ends service rather than replaying uncertain spend. Journal cap is proposed 2 GiB/epoch, separate from correctness histories. Add witness expected-state/journal memory O(TN) and journal bytes to capacity reporting; prototypes must include this overhead. No durability acknowledgment permits mutation of clock timestamps after the fact.

Review invariants: every spend has one owner/provenance; no unknown result authorizes forward/refund; each active grant has one activation; all old replica processes stop before new epoch; no lock spans RPC/I/O, although logical reservations span witness work. Volatile histories require incomplete/UNKNOWN after missing publications; exact accounting needs durable complete evidence. Every gate in §13 remains binding.

Before compiling, RG-001 freezes the numbered wire schema, canonicalization golden vectors, and a machine-readable build lock using versions observed on the actual build host. Do not invent or mark versions validated without a successful build. Implement the remaining modules in §14 order; use clock/commit, witness fail-stop, process-fencing/recovery, and mTLS fixtures as gates before enabling the affected service or claiming its safety properties. Validate PRD-025/026 with AT-28/29; no immediate remote-stop behavior is promised. The documents remain proposed; executable evidence and measured performance are outstanding.

See [principal review record](reviews/principal-design-review-2026-11-04.md). This revision aligns with PRD 7 and SRD 4, whose changes are included in this review.

## 16. Principal contract closure: executable design rules

These rules complete A-01–A-05 and supersede earlier descriptions where a sequencing detail was unspecified. They are design contracts with pending executable evidence.

### 16.1 Witness protocol and failure boundaries

One logical reservation per tenant serializes all strict decisions, grant allocation and cached-grant replies. No C++ mutex remains held across witness IPC or I/O. Transaction identity is (epoch, tenant, next_transition_version); transition versions and journal indices are uint64 starting at 1, never wrap, and exhaustion stops new authority work and initiates DRAINING; request fingerprint covers mode, operation, cost, sequence/slot/incarnation if applicable, previous-state hash and policy digest. Transport request deadlines are not part of an idempotency fingerprint.

1. Reserve tenant, snapshot full bucket plus all ≤8 grant records under mutex, release mutex. Witness Validate compares complete snapshot/version with its independently owned image. Missing/rollback/mismatch ends new authority work; do not recreate state.
2. Reacquire mutex and compare full snapshot again. Check epoch phase and caller deadline, sample CLOCK_MONOTONIC, compute candidate and record event/order in a reserved slot. This is the logical commit instant. Record the candidate as pending visibility; block every successor on this tenant.
3. Send Commit(transaction ID, exact fingerprint, old/new state, commit timestamp). Witness independently recomputes refill/debit/sequence transition from its prior image and immutable policy, rejecting invalid transitions. Do not merely trust the authority's new-state hash.
4. Witness validates expected version, appends a length-delimited record with schema/version, prior-chain hash, payload hash and monotonically increasing journal index, then flushes before publishing new expected state and acknowledgment. Single writer serializes records; batching may combine records from different reserved tenants without acknowledging before flush.
5. On acknowledgment, expose completed result and release reservation. Retry of the same pending transaction must match full fingerprint; witness returns the same acknowledgment for an already committed transaction, with no new append/debit. Older version/different fingerprint rejects. Keep the current transaction result per tenant until a successor completes.
6. Caller cancellation before step 2 releases the reservation without mutation or consuming a grant sequence. After step 2, cancellation only abandons the response; finish internal persistence or fail closed. Caller expiry never rolls back the candidate. Hard witness completion timeout is 20 ms from commit submission; a client can time out sooner. Timeout/failure after possible write enters DRAINING; no successor/reconstruction is allowed.
7. Witness or supervisor crash, torn journal, missing/invalid checksum/index, disk-full, fsync failure, or 2 GiB epoch-journal exhaustion blocks acknowledgments/new work and triggers fencing. Startup never resumes this journal as an ACTIVE epoch. Common-mode rollback of the entire VM and both images is outside the detectable single-record failure model; evidence is UNKNOWN, never a safe pass.

The cached-grant response path performs witness state validation but creates no new debit/transaction. It returns only a previously acknowledged result. Pre-reserve response/event memory to avoid allocation failure halfway through a state mutation. Any postcommit allocation/publication failure follows the uncertain-result/fence rule. Record every witness message, disk write/flush and byte for coordination reports.

### 16.2 Grant concurrency and retry completion

The first eligible waiting request becomes coordinator. Store its exact operation/cost and sequence fingerprint until a known result; changing caller, deadline or operation cannot change an unresolved grant's semantic tuple. Other callers remain bounded by their own deadlines, at most the configured total pending checks; no polling loop spins indefinitely. Same-sequence resolution uses a new transport deadline, exactly the original semantic fingerprint, at most one resolution RPC at a time, and no detached retry worker after epoch shutdown.

Upon a known grant, activate once and atomically reserve/spend the initiating caller's cost before waking unrelated waiters if that caller is still eligible. If the initiating caller has expired, preserve the confirmed batch and return no ALLOW for that caller. A known LIMITED completes the sequence; future attempts may use the next sequence. If UINT64_MAX is consumed, mark EXHAUSTED; it never wraps, while existing confirmed units can still be spent. Return UNAVAILABLE for attempts needing an impossible new sequence and require fenced reset to regain grant issuance.

A grant ID is the canonical composite (epoch UUID16, tenant ID, slot uint32, incarnation UUID16, sequence uint64). It is never used as an admission response. Verify complete tuple, actual granted amount and policy digest before activation. Strict and credit mode are immutable and cannot share one tenant bucket in an epoch.

### 16.3 Timing and response rules

Only trusted internal code converts a gRPC remaining deadline into local monotonic duration on receipt. Clamp internal authority waits to min(20 ms, caller remaining budget); do not propagate an absolute client-supplied clock. After queueing or witness validation, recheck expiry under state protection at the commit instant. A late reply is discarded by the adapter even if server-side work completed.

CLOCK_MONOTONIC provenance is kernel boot ID, identical time-namespace inode/offset and clock ID across authority, replicas and witness. A sampled backwards value or failed syscall fails closed. Wall time is used only for TLS validity; it never determines quota refill. Historical UNKNOWN real-time verdicts cannot be turned into PASS by sorting incomparable clocks.

### 16.4 Wire, values and canonical bytes

Package rateguard.v1. Check strings tenant/operation are configured ASCII identifiers ≤128 bytes. Epoch/incarnation/attempt IDs are exactly 16 bytes; policy digest exactly 32 bytes. Slot is uint32 with configured range, costs/rates/capacity/sequence/retry delay are uint64 with D3 validation. No uint64 JSON number is decoded through floating point. Reply epoch/digest/mode must match the request's active configuration before an adapter considers ALLOW.

Enum numbers: DecisionOutcome {UNSPECIFIED=0, ALLOW=1, LIMITED=2, INVALID=3, UNAUTHENTICATED=4, UNAVAILABLE=5, OVERLOADED=6}; GrantOutcome {UNSPECIFIED=0, GRANTED=1, LIMITED=2, INVALID=3, UNAVAILABLE=4, OVERLOADED=5}; Mode {UNSPECIFIED=0, STRICT=1, CREDIT=2}. Invalid/auth failures use settled transport statuses; reserved application enum values are never mistaken for success. Duplicate scalar protobuf fields and unknown fields follow protobuf parsing rules, but cannot override any trusted transport identity/cost; decoded values still undergo validation. Reuse of removed field numbers is forbidden.

The earlier A-05 field numbering is retained. AcquireCredit operation ID=8 resolves the gap between a trusted operation policy and an unverified numeric trigger cost. No independent requested-batch field is needed: Q comes from policy. SRD §2 reflects this fixed-Q contract. Retry estimate is optional uint64 nanoseconds; absent means unavailable, zero is valid only for immediately eligible/advisory conditions.

Canonical policy bytes begin with schema version u32 big endian. Encode all integral policy fields in their explicit fixed widths, sorted identifier tables using bytewise ASCII order, arrays as u32 count plus records, strings as u32 length plus bytes. Bind tenant B/r/operation costs/Q, mode, slot/incarnation/role/authorization tables and epoch identity. Hash these bytes with SHA-256. Reject duplicate IDs/authorization keys and unknown mandatory fields. Artifact JSON uses named units, decimal-string uint64 values and versioned completeness/count/hash fields. Identifier count limits and 16 KiB decoded protobuf-message limit are checked before new quota state or large dynamic allocation; message framing/compression is outside the 16 KiB protobuf payload but decompression must enforce that bound.

### 16.5 Event completeness and scalable interval checking

Correctness event slots carry Reserved, Published or Incomplete status and a monotonically increasing producer index. Reserve before commit; publish after filling immutable event bytes with checksum. A missing sequence, Reserved slot at crash, truncation, checksum failure or missing producer termination marker prevents an exact complete-history claim. Counters alone never prove that no local spend occurred. Durable acknowledged authority journal supplies grant/strict state evidence; exact local spending requires complete local evidence. Partial histories may establish a concrete violation, but absence of one is UNKNOWN.

Efficient interval check for complete histories: group committed costs at each distinct monotonic integer-nanosecond time t_i, in epoch-relative time. Let P_i be cumulative committed cost in subunits after group i, P_0=0, and K=B*S (strict) or (B+NQ)*S (credit). For all representable half-open integer-nanosecond intervals, maintain m=min over starts i≤j of (P_(i-1)−r*t_i). At each end group j verify P_j−r*(t_j+1)≤K+m. The endpoint t_j+1 includes the entire group; empty intervals contain no events. Use signed checked 128-bit intermediates and reject time+1 overflow. This checks every relevant interval without O(M²) enumeration after sorting; sorting costs O(M log M), scanning O(M), state O(tenants). Compare against independently enumerated small histories and boundary fixtures before using it on million-attempt evidence. The sequential bucket/reference-model check remains separately required: interval bounds alone do not detect reject-all or every illegal state transition.

### 16.6 Frozen workloads and release evidence

PRD-026 defines uniform routing, cost and time exactly; start attempt index j=0 at epoch traffic start, preserve it through 30-second warmup and 60-second measurement, and classify by scheduled arrival time. Wait at most the 50 ms caller deadline after measurement end to settle outcomes; the extra wait creates no new measured arrivals. For three-tenant service load, schedule the two conforming streams every 20 ms and the hot stream every 1 ms; at ties use tenant-ID order, and route each tenant's consecutive attempts round robin. All use cost 1, B=r=100. Each conforming tenant schedules 3,000 measured attempts; hot schedules 60,000.

Performance schedules 450,000 attempts including warmup, 300,000 measured. Every measured block of ten costs is nine unit-1 and one unit-5 overall. Define nearest-rank p99 on all delivered measured attempts, sorted ascending, index ceil(0.99*n); n=0 fails. Measure from adapter receipt to terminal response, include application errors, use cancellation time for caller-cancelled attempts, and record the caller-deadline duration for attempts with no response by deadline. Report outcome-specific distributions and all missed/error counts. Timely means adapter receives ALLOW/LIMITED strictly before its 50 ms deadline; errors/timeouts are failures. Required service ≥99% ALLOW uses offered conforming attempts, not only delivered ones. Generator gate uses delivered/scheduled≥99.5%; terminal gate uses timely valid responses/delivered≥99%. A delivered check is one the generator submitted to the adapter at the scheduled service boundary; mere scheduling is not delivery.

Efficiency uses median of each mode's five per-run operations-per-1000-admitted-cost values; reduction=1−median_credit/median_strict, preserve=median_credit_admitted/median_strict_admitted. Zero baseline or zero admitted cost invalidates comparison. Count every attempted authority RPC including failed/duplicate retries; disclose witness messages/flushes and total coordination separately. All paired runs use identical trace and host/resource limits. No hardware value or capacity-knee evidence is invented: record actual CPU/RAM/container limits before the first benchmark; if delivery or below-knee conditions fail, the run is invalid rather than a reason to relax thresholds.

### 16.7 Generation checklist

Before each module is generated, its inputs, validation, failure path, ownership, algorithm and acceptance evidence must point to these contracts. Generate pure policy/arithmetic plus independent fixtures first; then lifecycle/security/witness, strict A, replay B, credits C and independent model/checker. Pin compiler/CMake/gRPC/protobuf/crypto/model-tool versions in a machine-readable build lock using versions available on the actual build host before compiling; this records environment evidence and never changes runtime semantics. Any discovered inconsistency becomes a failing review gate, not an implicit implementation choice.

The recorded semantic findings are resolved in this revision. Conformance tests, fault experiments, model exploration and performance measurement are still required; neither this checklist nor a zero-findings review can guarantee bug-free generated code.

## 17. Class design and construction contracts

Unless marked implemented, classes/files below are **planned**. C++20 is the implementation language baseline; use std::variant<T,Error> as Result<T>, not an undeclared exception convention or C++23-only std::expected. Error has category, stable code, retry disposition, commitment (NotCommitted/Possible/Committed) and optional bounded diagnostics; no credential values. Constructors return validated factories when validation can fail. Runtime dependencies outlive services and are injected by reference; no hidden global mutable state.

### 17.1 Class ownership and interfaces

Signatures are contract sketches; strong domain types and cancellation/deadline arguments refer to §§3–4/16.

| Class / planned file | Owned state and dependencies | Public operations and invariant |
| --- | --- | --- |
| PolicySnapshot / src/policy/policy_snapshot.h | Immutable tenants, operations, role permissions, mode/Q/slots; shared_ptr<const PolicySnapshot> | FindTenant, ResolveOperation, Authorize; lookup never inserts, returns immutable view with snapshot lifetime |
| PolicyLoader / src/policy/policy_loader.h | No runtime state; bounded parser + CanonicalPolicyCodec | Load(ConfigBytes)→Result<PolicySnapshot>; reject duplicate/malformed/out-of-range config before readiness |
| CanonicalPolicyCodec / src/policy/canonical_codec.h | Stateless | Encode, Digest; §16.4 fixed canonical order/widths, independent golden vectors |
| IClock / src/platform/clock.h | Abstract dependency | Now→Result<MonoNanos>, Provenance→ClockIdentity; fake clock internal only |
| LinuxMonotonicClock / src/platform/clock_linux.h | Verified boot/namespace/clock identity | Implements IClock; syscall/provenance/backwards failures return typed integrity error |
| PeerAuthenticator / src/security/peer_authenticator.h | Immutable trust registry + trusted wall-time provider | Authenticate(TransportPeer)→Result<AuthenticatedPeer>; role/SAN/EKU/expiry checked every RPC |
| AuthorizationResolver / src/security/authorization.h | PolicySnapshot reference | Resolve(peer,tenant,operation)→Result<AuthorizedOperation>; sole constructor of trusted operation/cost |
| EpochGate / src/supervisor/epoch_gate.h (component-verified) | Mutex-protected shared fixed-epoch candidate, lifecycle phase, in-flight commit count; injected `IProcessController` | Create, Activate, TryAcquireCommitPermit, BeginDrain, FenceAndClose, phase; PreActivation→Active→Draining→Closed. This gate is local to one candidate and cannot authorize a successor epoch |
| IProcessController / src/supervisor/epoch_gate.h (implemented interface only) | Abstract boundary injected into EpochGate; no concrete Docker implementation | RequestStop(exact participant, operation ID), Inspect(exact participant); errors/unknown states do not count as positive exit |
| RuntimeOwner / src/supervisor/runtime_owner.h + runtime_owner.cpp (implemented component) | Exclusive lock and immutable anchor for one configured runtime root; process identity and owner validation | CreateNew, OpenExisting, ValidateOwnership, ClaimInitialEpoch; existing roots are recovery-only and cannot mint a fresh claim |
| InitialEpochClaim / src/supervisor/runtime_owner.h (implemented component) | Move-only one-use capability retaining the RuntimeOwner lock state | Supplies validated domain/epoch ownership and a duplicated root descriptor; proves neither process launch nor fencing |
| BootstrapInventory / src/supervisor/bootstrap_inventory.h + bootstrap_inventory.cpp (implemented component) | Immutable planned roster, observations, canonical digest inputs, revision and recovery state | Create, RecordIdentity, RequireRecovery, ReadyCandidate; exact replay is idempotent, identity mismatch irreversibly requires recovery |
| BootstrapStore / src/supervisor/bootstrap_store.h + bootstrap_store.cpp (implemented component) | InitialEpochClaim plus durable per-epoch intent file and last committed snapshot | CreateNew, RecordIdentity(revision,digest CAS), ReadyCandidate; distinguishes NotVisible, Durable and VisibleDurabilityUnknown; uncertainty blocks further writes |
| BootstrapRecoveryReader / src/supervisor/bootstrap_recovery_reader.h + bootstrap_recovery_reader.cpp (component code present) | Read-only bounded scan; recovery-mode RuntimeOwner, bootstrap decoder, and manifest codec | `Read(owner,test_io) → variant<shared_ptr<const BootstrapRecoverySnapshot>, RecoveryReaderFatal>`; returns diagnostic inventories/manifests/issues, including pending process identities; no claim, candidate, store, stop proof or fencing capability |
| TenantLedger / src/authority/tenant_ledger.h | Mutex, immutable identity, bucket, fixed grant-result array, version, reservation state | BeginReservation→Result<TenantReservation>; ReadSnapshot; no public balance setter |
| TenantReservation / src/authority/tenant_reservation.h | Move-only reservation token, original version/snapshot, phase | ValidateSnapshot, CommitCandidate, CompleteAck, Fail; only this token can change the reserved tenant |
| BucketMath / src/authority/bucket_math.h | Stateless production arithmetic | Refill, Decide, RetryDelay; checked 128-bit D3 arithmetic, never accesses clock or global state |
| IStateWitness / src/authority/witness_port.h | Abstract authority boundary | Validate, Commit, QueryAck; exact identity/fingerprint/version per §16.1 |
| LocalWitnessClient / src/authority/local_witness_client.h | Unix-socket client bound to supervisor identity; implements IStateWitness | Validate, Commit, QueryAck; authenticates expected server and keeps exact transaction fingerprint |
| WitnessServer / src/supervisor/witness_server.h | Supervisor-owned local socket; refs peer identity, WitnessStateMachine and JournalWriter | Dispatch validated authority requests; reject unrelated process identity before touching witness state |
| `IRecoveryProcessController` / `src/supervisor/docker_process_controller.h` | Internal bounded recovery-control port; borrowed clock outlives calls | `Inspect(exact pending/observed target, deadline, cancel)` and `RequestStop(target, operation ID, deadline, cancel)`; unknown/mismatched evidence never counts as exit; no start, activation, retry, or successor authorization |
| DockerProcessController / `src/supervisor/docker_process_controller.h/.cpp` (component code present; scoped native qualification passed, run 46103748414) | Owns bounded Unix transport and process probe; explicit API version and fixed socket/proc configuration | Implements `IRecoveryProcessController`; exact-ID/eight-label Inspect and one SIGTERM stop request; ACK is not exit evidence; no automatic stop retry |
| `IRecordedProcessProbe` / `src/platform/linux_process_probe.h` (component code present; scoped native qualification passed, run 46103748414) | Read-only process evidence; qualified observer PID namespace, boot identity and recorded clock identity | `Check(recorded PID/start ticks, deadline, cancel)`; PID-directory ENOENT requires pidfd-open ESRCH plus provenance rechecks; returns point-in-time evidence only |
| ContainerLauncher / proposed `src/supervisor/container_launcher.h` | Future supervisor-owned launch boundary; exact durable inventory and owner gate | Create/register/start non-serving participants; no implementation or launch-fencing guarantee exists in PR23 |
| WitnessStateMachine / src/supervisor/witness_state.h/.cpp (strict component source) | Fixed independent tenant images, reservations and last/pending immutable commit; owns real JournalWriter | Create, Validate, Commit, AbortBeforeCommit, QueryAck, ExpectedImage, draining; only acknowledged state publishes, no active recovery |
| JournalWriter / src/supervisor/journal_writer.h/.cpp (strict component source) | Borrowed RuntimeOwner/clock; exclusive private file, joined worker and bounded queue | CreateNew, AppendAndFlush, QueryAck, draining; actual file/parent sync, durable record receipts, no same-epoch reopen |
| AuthorityEngine / src/authority/authority_engine.h | Preloaded TenantLedger objects; refs clock, witness, policy, gate, recorder | StrictCheck, AllocateCredit, ReplayGrant; private shared ExecuteTransition follows reservation/ack protocol |
| IAuthorityClient / src/admission/authority_client.h | Abstract replica dependency | Check, Acquire, ResolveGrant; deadline/cancel propagation; automatic transport retry disabled |
| GrpcAuthorityClient / src/admission/grpc_authority_client.h | RAII channel/stub + registered identity | Implements client; maps raw transport loss to Possible commitment |
| ReplicaTenantCredits / src/credits/tenant_credits.h | Mutex/CV, active batch, seq/fingerprint, pending coordinator, remainder counters | TrySpend, BeginAcquire, Resolve, Stop; state transitions exactly §6/16.2 |
| CreditManager / src/credits/credit_manager.h | Fixed map of ReplicaTenantCredits, slot/incarnation; refs client/policy/clock/gate | Check; one coordinator and one grant RPC at a time per tenant; no prefetch or cross-slot reuse |
| AdmissionService / src/admission/admission_service.h | gRPC handler, bounded pending-slot pool; refs auth/authority/credits/events | CheckAdmission; mode routing immutable, decodes/validates before state allocation |
| AuthorityService / src/authority/authority_service.h | Internal gRPC facade; refs auth and AuthorityEngine | StrictCheck and AcquireCredit RPCs; only registered replica identity can call |
| ForwardAttempt / adapter/forward_attempt.h | Attempt ID, deadline, atomic Pending/ForwardStarted/Expired/Failed | TryForwardTransition; exactly one CAS winner; does not retry backend automatically |
| SampleAdapter / adapter/sample_adapter.h | Trusted fixture mapping and bounded active ForwardAttempt objects | Handle; derive authorized context, call admission, enforce receipt/epoch/deadline, never replay after crash |
| ManifestStore / src/supervisor/manifest_store.h/.cpp (component-verified) | Caller-supplied directory/lock fd; immutable validated manifest snapshots | CreateNew, OpenExisting, snapshot, digest, Transition; existing opens are recovery-only; caller must compose the exact `<root>/epoch-<id>/manifest-store` path under validated global ownership; layout strings do not grant path authority; fsync/rename/directory-fsync uncertainty blocks writes; no anti-rollback claim from rename |
| EpochSupervisor / src/supervisor/epoch_supervisor.h | Exclusive control thread, inventory/operation state, WitnessStateMachine, JournalWriter | StartEpoch, Drain, FenceAndClose, RecoverAfterCrash; never adopts old ACTIVE epoch |
| EventRecorder / src/events/event_recorder.h | Fixed run-wide budget, producer sequences and reserved slots | Reserve→Result<EventReservation>, Publish, SealIncomplete; no identifiers as metric labels |
| HistoryExporter / src/events/history_exporter.h | Bounded streaming file writer | Export with count/hash/complete markers; cleanup follows D7; missing producer seal yields incomplete |
| TraceGenerator / tools/loadgen/trace_generator.h | Immutable workload spec and integer index | Next; exact PRD-026 schedule, no output-dependent retry/routing |
| BenchmarkRunner / tools/loadgen/runner.h | Open-loop scheduler and pinned manifest | RunPair; scheduled membership, 50 ms settlement, counts and invalid-run reasons |
| StrictSequenceOracle / tools/replay/reference_model.h (PR24 component verified; run 46169772434) | Pure in-memory typed strict-sequence input/expected-result model; owns no runtime or product state | `Run(const StrictScenario&) noexcept → RunResult`; independent implementation, no production math/policy/service imports |
| ReplayModel / tools/replay/replay_model.h (future Release B) | Full offered-trace replay state | ApplyOffered, ComparePolicies, first divergence; separate from the RG-011A sequence oracle |
| ReplayCLI / tools/replay/main.cpp (future Release B) | Trace I/O and deterministic report orchestration | Parse versioned replay inputs, call the future ReplayModel and publish complete outputs; not part of RG-011A |
| HistoryChecker / tools/history_checker/checker.h | Independent parser/model/config | Check, ExplainCounterexample; prefix interval check plus serial/provenance validation; UNKNOWN on missing evidence/resource limit |
| ModelHarness / model/runner | Pinned external model-check tool/config | EnumerateDeclaredBounds, Mutate, ExportCounterexample; tool output cannot self-certify production code |

The recovery-reader dependency boundary is read-only:

```mermaid
classDiagram
  class RuntimeOwner {
    +OpenExisting(root, domain)
    +mode()
    +ValidateOwnership()
    +DuplicateRootFd()
  }
  class BootstrapStore {
    +CreateNew(claim, plan)
    +RecordIdentity(revision, digest, observed)
    +ReadyCandidate()
  }
  class BootstrapRecoveryReader {
    +Read(owner, test_io)
  }
  class BootstrapRecoverySnapshot {
    +domain_id
    +scan_complete
    +epochs
    +issues
    +issues_truncated
  }
  class RecoveryEpochDiagnostic {
    +directory_name
    +intent_identity
    +canonical_digests
    +issues
    +issues_truncated
  }
  class BootstrapInventory {
    +records()
    +recovery_required()
  }
  class ManifestV1 {
    +candidate
    +phase
    +generation
  }
  BootstrapRecoveryReader ..> RuntimeOwner : validates mode and duplicates root
  BootstrapRecoveryReader ..> BootstrapInventory : bounded intent decode
  BootstrapRecoveryReader ..> ManifestV1 : bounded manifest decode
  BootstrapRecoveryReader --> BootstrapRecoverySnapshot : diagnostic result
  BootstrapRecoverySnapshot o-- RecoveryEpochDiagnostic : per-epoch results
  RecoveryEpochDiagnostic o-- BootstrapInventory : optional intent model
  RecoveryEpochDiagnostic o-- ManifestV1 : optional manifest model
  BootstrapStore *-- InitialEpochClaim : consumes and retains lock capability
  BootstrapStore ..> BootstrapInventory : durable initial writes
```

The shared `epoch_layout_v1` helper is a pure header utility, not a service or capability. It defines the literal names `epoch-`, `intent.json`, `intent.tmp`, `manifest-store`, `owner.lock`, `manifest.json`, and `manifest.tmp`, plus checked `ParseEpochDirectoryName` / `FormatEpochDirectoryName` functions. Parsing accepts only the exact `epoch-<32 lowercase hexadecimal digits>` form for a nonzero ID; formatting rejects a zero ID and reports allocation failure. BootstrapStore, BootstrapRecoveryReader, and ManifestStore reuse these names. The helper performs no filesystem checks and cannot grant path ownership.

### 17.2 Construction, lifetime and threading

ServiceRuntime owns instances in dependency order: validated policy/trust/clock → gate/recorder → ledger/witness/client → engines/services → servers. Stop reverses admission: reject new RPCs, mark DRAINING, wake CV waiters, cancel bounded transport waits, join workers, seal/export available histories, destroy services, then dependencies. A crash bypassing graceful shutdown triggers incomplete evidence and supervisor fencing. No detached task may retain raw pointers to destroyed services; pending operations hold owned request buffers and validated snapshot shared_ptrs.

TenantReservation is move-only. Destruction before CommitCandidate cancels reservation without mutating state. Destruction after CommitCandidate without durable acknowledgment calls Fail, enters DRAINING and preserves Possible commitment; it must never undo the debit or release the ledger for successors. CompleteAck checks exact tenant/version/fingerprint, then clears reservation and wakes waiters. No recursive calls into the ledger while its mutex is held. Only one reservation is active per tenant across strict/grant/read-replay paths.

JournalWriter owns its descriptor and joined worker exclusively. Queue capacity is fixed at 1,024 transition records, each bounded to 16 KiB; reservation/queue acquisition occurs before commit so overload cannot silently strand a postcommit append. Per-tenant ordering and durable indices are maintained; batching never changes commit timestamps. Grant result snapshots contain ≤8 fixed-slot records, so encoding must be size-validated at startup; configuration whose transition record cannot fit is rejected before traffic. Existing in-flight records finish or become uncertain when the 2 GiB cap/IO failure occurs. Supervisor continues to account old credit holders until CLOSED.

AuthorityService exposes both the strict internal check and credit grant port. AdmissionService never exposes the witness socket or a balance-reset endpoint. Only Supervisor constructs a new epoch and authority identity; local mutexes cannot authorize a second authority instance. The `IProcessController` contract requires identity-bound stop/inspection evidence; the interface alone and container names alone do not prove that an OS process exited.

### 17.3 Class collaboration

```mermaid
classDiagram
  RuntimeOwner --> InitialEpochClaim : issues once for fresh root
  BootstrapStore *-- InitialEpochClaim : consumes and retains
  BootstrapStore --> BootstrapInventory : durable CAS snapshots
  BootstrapInventory --> EpochCandidate : complete roster data only
  EpochGate --> EpochCandidate : validates fixed candidate
  AdmissionService --> AuthorizationResolver
  AdmissionService --> IAuthorityClient
  AdmissionService --> CreditManager
  CreditManager *-- ReplicaTenantCredits
  AuthorityService --> AuthorityEngine
  AuthorityEngine *-- TenantLedger
  TenantLedger --> TenantReservation
  AuthorityEngine --> IStateWitness
  IStateWitness <|.. LocalWitnessClient
  LocalWitnessClient --> WitnessServer
  WitnessServer --> WitnessStateMachine
  IAuthorityClient <|.. GrpcAuthorityClient
  DockerProcessController ..|> IRecoveryProcessController
  EpochSupervisor --> IRecoveryProcessController
  EpochSupervisor ..> ContainerLauncher : future launch integration
  EpochSupervisor *-- WitnessStateMachine
  EpochSupervisor *-- JournalWriter
  EpochSupervisor --> ManifestStore
  EpochSupervisor --> IProcessController
  AuthorityEngine --> IClock
  CreditManager --> IClock
  class StrictSequenceOracle {
    +Run(StrictScenario const&) RunResult
  }
  class ReplayModel : Future Release B
  class ReplayCLI : Future Release B
  StrictSequenceOracle ..> StrictScenario
  StrictSequenceOracle ..> StrictSequenceResult
  ReplayCLI ..> ReplayModel
  SampleAdapter *-- ForwardAttempt
  AuthorityEngine --> EventRecorder
  CreditManager --> EventRecorder
```

The `InitialEpochClaim` edge is a move-only capability that retains root-lock ownership; `BootstrapStore` consumes and owns it. `BootstrapInventory` can produce only complete candidate data. The diagram does not imply that `ReadyCandidate` activates the gate or authorizes a later epoch.

Class-level seams: `EpochGate` retains its legacy `IProcessController` seam; the PR23 Docker component separately implements `IRecoveryProcessController`. Neither interface substitution nor a component observation grants successor authority. Test duplicate RPC callbacks against ReplicaTenantCredits; injected mutation during reservation against TenantLedger/WitnessStateMachine; fsync/ack loss against JournalWriter/AuthorityEngine; forwarding races against ForwardAttempt; lifecycle gate outcomes against EpochGate. Docker native qualification, supervisor composition, launch fencing, recovery and successor authorization remain open. The RG-011A `StrictSequenceOracle` is separate from the future Release B `ReplayModel`/`ReplayCLI` and the Release C `HistoryChecker`; none may reuse production decision functions as its oracle. Every proposed class maps to a story in [implementation stories](STORIES.md) and the machine-readable [context blocks](context-blocks.json).

### 17.4 Per-process composition

The proposed SupervisorRuntime composition is RuntimeOwner, BootstrapStore, BootstrapRecoveryReader, ManifestStore, EpochGate, DockerProcessController through `IRecoveryProcessController`, a future ContainerLauncher, EpochSupervisor, WitnessServer, WitnessStateMachine and JournalWriter. RuntimeOwner, InitialEpochClaim, BootstrapInventory, BootstrapStore, BootstrapRecoveryReader, DockerProcessController and the native recorded-process probe have component source present; PR23 scoped native qualification passed on run 46103748414. `IProcessController` remains the separate legacy interface declared in `epoch_gate.h`; DockerProcessController does not implement it. No current composition joins launch calls, activates participants, proves all processes stopped, or authorizes successor epochs. Full recovery orchestration, launcher, activation and successor-epoch recovery remain pending. AuthorityRuntime owns TenantLedgers, AuthorityEngine/AuthorityService and LocalWitnessClient; it never shares a pointer to supervisor witness memory. ReplicaRuntime owns AdmissionService, CreditManager and GrpcAuthorityClient. AdapterRuntime owns SampleAdapter and its gRPC admission client. Evaluation tools own independent ReplayModel/HistoryChecker. ServiceRuntime is a per-process construction pattern, not one address space for all components. All cross-process transitions use the explicit authenticated ports.

Witness Validate pre-reserves a bounded journal queue slot and maximum record byte budget before returning permission to prepare a transition; no automatic eviction/lease expiry can remove it while the authority may commit. It is released only on explicit precommit abort, committed acknowledgment, or fenced epoch shutdown. This prevents postcommit capacity rejection from becoming an unrecorded ordinary overload. Duplicate Validate with identical transaction identity returns its existing reservation. Only crashes/I/O/integrity failures can invalidate a postcommit reservation, and those follow DRAINING/uncertainty rules.


## 18. Revision 5 — metric and implementation-readiness closure

PRD 8 / SRD 5 define the p99 population as all delivered attempts, including error responses; a missing response contributes the caller-deadline duration. The latency measurement begins at adapter receipt and ends at the first terminal application response or deadline. This prevents completion-only sampling from hiding timed-out calls.

The implementation toolchain and component evidence are tracked with the integration feature and RG-001 build records. A successful component build does not establish Docker runtime identity, participant activation, recovery fencing, performance gates, or release acceptance. Clock, witness, fencing, certificate, and end-to-end integration evidence remain required before activating enforcement services or claiming acceptance.


## 19. RG-002 representation addendum — version 1

[Canonical policy v1 revision 1](contracts/policy-v1.md) fixes the aggregate byte/JSON layout and finite startup parsing caps before codec implementation. It preserves D3 quotas, fixed membership, full-B initialization in §5, identity roles in §9, and release/deferred scope. The loader normalizes input order and rejects duplicates; a digest cannot depend on JSON iteration order. The public trust fingerprint belongs in canonical bytes; live CA/X.509 validation remains RG-004, so offline policy replay does not need exported certificates.

The implementation uses immutable sorted vectors with binary-search lookups and no insertion for unknown IDs. This is a recorded implementation choice replacing the proposed hash-table estimate in §14: lookup is O(log T), with bounded T≤10,000; canonical bytes remain independent of this storage choice. Performance gates remain measurements, not assertions. The representation record is a versioned implementation decision; it does not claim the policy code or its acceptance evidence exists yet.


## 20. RG-003 clock implementation addendum — version 1

[Linux clock v1](contracts/clock-v1.md) fixes the internal provenance grammar, Linux namespace source checks, mandatory manifest matching and initial successful clock sample, and serialized sticky failure behavior before component acceptance. Namespace offsets describe the children namespace, so current/children device and inode must agree across all four startup snapshots. A process-leader startup probe precedes worker creation; runtime namespace changes are prohibited.

Sampling uses the shared CLOCK_MONOTONIC source; lock direction is tenant transition → process clock. Factory success is clock-component readiness, not authority/replica activation: RG-006 must verify every participant and trusted manifest. Actual commit/deadline mapping remains RG-007/008 and strict UNKNOWN history semantics the RG-011A/005 Release A evidence gate, extended by RG-013 for C. Inadequate clock/history provenance cannot produce a safety PASS in A; this obligation is not deferred to the formal checker. A local or fork/exec smoke test alone cannot claim the Docker shared-clock premise or a quota bound. This addendum records implementation decisions, not completed tests or measured latency.

## Startup ordering clarification — 2026-11-23

Revision 5 of the HLD and revision 7 of the LLD clarify A-03 without changing PRD 8 or SRD 5. A PID-start identity becomes available after OS process creation. The previous pre-launch wording could not be implemented literally. The selected sequence preserves durable registration before process start and complete verified identity before serving.

1. Hold ownership of the one configured runtime root. Fresh initialization requires a new root; existing acquisition enters recovery.
2. Create stopped containers and persist the complete fixed launch plan before any container start.
3. Start registered containers with admission disabled. Record exact runtime-observed identity and common clock provenance.
4. Persist every identity. A failed or uncertain write keeps startup unavailable and requires recovery.
5. Construct the complete epoch manifest and validate policy/trust/witness/clock readiness. Activate the epoch and acknowledge participants, with adapters last.
6. After failure, fence every recorded container, including pending-identity entries. An omitted/missing record cannot be replaced by an empty inventory.

```mermaid
sequenceDiagram
    participant S as Supervisor
    participant D as Durable artifacts
    participant R as Container runtime
    participant P as Bootstrap participant
    S->>R: Create stopped registered containers
    R-->>S: Exact container IDs
    S->>D: Persist fixed launch intents
    D-->>S: Durable result
    S->>R: Start non-serving bootstrap
    R->>P: Create process
    S->>R: Inspect exact process and clock identity
    R-->>S: Verified identity observations
    S->>D: Persist identity-complete inventory
    D-->>S: Durable result
    S->>S: Validate all epoch readiness gates
    S->>P: Activate matching epoch and policy
```

Runtime ownership is global across epoch directories within the deployment's one trusted configured root. Different configured roots require deployment-level reconciliation before serving; changing that root while an old epoch may act cannot bypass fencing. A fresh ownership claim alone supplies no launch or durability proof. Bootstrap models supply no actual OS observation, authenticated control-channel or persistence guarantee. Those guarantees require the corresponding controller, durable store and participant integration tests.


## 21. RG-006 implementation boundary — revision 9

These components support PRD-007, PRD-024 and PRD-025 / FR-001, FR-007, FR-008 and FR-022. Component fixtures exercise ownership, intent and identity persistence; the end-to-end restart, state-integrity and fencing evidence in AT-08, AT-09 and AT-28 remains pending.

The integration feature contains five bounded supervisor-side components:

- **RuntimeOwner** (`src/supervisor/runtime_owner.h`, `src/supervisor/runtime_owner.cpp`) acquires exclusive ownership of one configured runtime root, validates its owner lock and immutable anchor, and distinguishes a newly created root from recovery-only opening. `ClaimInitialEpoch` can issue one move-only `InitialEpochClaim` from a fresh root. The claim retains owner state and provides the root descriptor only while ownership validates. It is not a successor-epoch or process-fencing token.
- **BootstrapInventory** (`src/supervisor/bootstrap_inventory.h`, `src/supervisor/bootstrap_inventory.cpp`) is an immutable planned roster plus observed identity records. It binds domain, epoch, authority incarnation, policy digest, and expected clock identity. Revisions start at one, advance without wrapping on new observations/recovery latches, and remain unchanged for an exact duplicate observation unless recovery is already latched. A new observation at revision exhaustion cannot wrap and enters recovery-required state. Unknown or mismatched observations latch recovery-required state.
- **BootstrapStore** (`src/supervisor/bootstrap_store.h`, `src/supervisor/bootstrap_store.cpp`) consumes the initial claim to create one epoch intent directory and its canonical inventory file. Updates use expected revision and digest as a compare-and-swap precondition. The returned visibility is `NotVisible`, `Durable`, or `VisibleDurabilityUnknown`; only a durable write advances the acknowledged in-memory snapshot. `store_error` reports persistence/ownership outcomes independently from `transition_status`: for example, a detected identity mismatch can be durably recorded as recovery-required while the transition reports the mismatch. An uncertain publication makes the store unavailable for further writes. `ReadyCandidate` checks ownership, canonical persisted bytes, domain/epoch binding, and complete observed inventory before returning candidate data.
- **BootstrapRecoveryReader** (`src/supervisor/bootstrap_recovery_reader.h`, `src/supervisor/bootstrap_recovery_reader.cpp`) is the component reader for recovery diagnostics. `Read(const RuntimeOwner&, IRecoveryReaderIo*)` accepts only a valid `RecoveryRequired` owner, validates ownership, duplicates the root descriptor, scans bounded root/epoch entries, and validates ownership again. Fatal results are limited to wrong owner mode, invalid owner, unavailable root descriptor, and allocation failure. Other scan uncertainty is returned in an immutable `BootstrapRecoverySnapshot` with typed issues and truncation flags where allocation permits. The reader retains safely decoded inventories and their planned container IDs even when a record has no PID/start identity; it preserves historical clock/boot provenance and does not compare it with the current boot. It does not open a BootstrapStore, return an `EpochCandidate`, adopt an epoch, issue stop commands, prove exit, or authorize reset/activation.
- **InitialEpochClaim** is a one-use ownership capability, not proof that a participant has started or stopped. `RuntimeOwner::OpenExisting` is recovery-only; the current code has no API to reopen an existing bootstrap intent for serving or to authorize a successor epoch. Any diagnostic read of an existing intent is not authority to serve or reset.

The intended startup handoff is: after the controller confirms the fixed containers exist in a stopped state, persist their exact IDs and bindings before process start; start each container in a non-serving mode; inspect its exact host PID, PID-start identity, container identity and shared clock provenance; persist each observation; then obtain candidate data and continue through the remaining readiness gates. These ownership/bootstrap components implement durable roster/observation storage, candidate-data validation, and the diagnostic recovery reader only. They do not implement a Docker process controller, participant activation acknowledgment, authority/witness readiness, `ACTIVE` transition, stopping, positive exit confirmation, supervisor-crash recovery orchestration, or a fenced-successor authorization.

A create operation that succeeds in the container runtime while persisting its returned container ID fails or becomes uncertain cannot be treated as an empty roster. Recovery remains blocked until the container is reconciled or the HLD/LLD-required controlled complete-VM shutdown supplies positive fencing evidence. No token or API currently proves that all prior participants are stopped and authorizes a successor epoch.

### 21.1 BootstrapRecoveryReader v1 component contract

The [bootstrap-only base contract](contracts/bootstrap-recovery-v1.md) is extended by [Epoch artifact layout v1](contracts/epoch-artifact-layout-v1.md) for optional manifest-store validation. Sources are PRD 8, SRD 5 and HLD 5 A-03. The bootstrap and optional-manifest reader components are implemented; full recovery orchestration/controller remains pending. Verification evidence is tracked separately, and this document makes no end-to-end recovery or fencing claim.

**API and result semantics.** `BootstrapRecoveryReader::Read(const RuntimeOwner&, IRecoveryReaderIo*) noexcept` returns either `shared_ptr<const BootstrapRecoverySnapshot>` or `RecoveryReaderFatal`. The owner must be in `RecoveryRequired` mode and pass initial validation; otherwise the call returns a fatal outcome. The reader duplicates its root descriptor and revalidates ownership after scanning; later failure returns incomplete diagnostic evidence. The snapshot carries the domain, `scan_complete`, per-epoch diagnostics, global issues, and `issues_truncated`. An epoch diagnostic may include its canonical directory name and identity, intent identity, a safely decoded immutable `BootstrapInventory`, an optional safely decoded immutable `ManifestV1`, canonical digests, epoch-local issues, and an `issues_truncated` flag. File identities record device, inode, owner UID, link count, mode, size, mtime, and ctime. Arbitrary raw filesystem names and file contents are excluded.

`scan_complete=true` means only that the bounded structural scan was stable and all examined artifacts were valid. It does not mean all planned participants have recorded process identities, that a previous write was durably synced, that an epoch was active, that any process exited, that rollback did not occur, or that reset/serve is safe. A structurally valid inventory may contain pending identities. Empty roots, missing or invalid intents, unknown entries, collisions, detected mutation, and every resource-limit/truncation condition make the scan incomplete. The result is diagnostic data only: it is not a `BootstrapStore`, `EpochCandidate`, `InitialEpochClaim`, stop/exit acknowledgment, fencing token, or successor authorization.

**Scan order and validation.** The reader validates recovery-mode ownership and duplicates the root descriptor; it enumerates all root entries rather than choosing a newest epoch. It recognizes only canonical nonzero `epoch-<32 lowercase hex>` directories with owner-only `0700` permissions. An epoch directory contains `intent.json` and may contain `manifest-store`; absence of that directory is valid for a bootstrap-only structural scan and proves no activation state. The epoch child-entry cap includes both names. `intent.json` must be an owner-only `0600` regular single-link file within the existing 4 MiB inventory codec cap. If `manifest-store` exists, it must be owner-only `0700` and have no more than 16 entries; its only accepted entries are an empty, owner-owned regular single-link `0600` `owner.lock` and an owner-owned regular single-link `0600` `manifest.json`. The manifest has its own 4 MiB codec cap. It opens entries with no-follow and nonblocking flags. It records symlinks, special files, hard links, malformed names, unknown or temporary entries (`intent.tmp`, `manifest.tmp`), missing required files, invalid checksums/schema, domain or directory-epoch mismatch, and identity collisions across epochs as issues. Safely decoded sibling artifacts remain in the result when another artifact is invalid. A readable manifest remains in its epoch diagnostic even if the intent is missing, corrupt, or inconsistent, when remaining caps permit. It revalidates file/directory identities and entry listings around reads, repeats root enumeration, and validates ownership again. These checks detect observed changes; they are not an atomic filesystem snapshot or protection against a hostile same-UID writer. The scan never writes, repairs, removes, fsyncs, starts, stops, or adopts filesystem/process state.

Every safely decoded inventory contributes each planned container ID as a diagnostic target, whether or not `identity_recorded` is true. PID and PID-start identity are included only when recorded. This preserves exact container targets for pending identities. If an intent is unreadable, malformed, missing, or absent, unknown targets may exist; the reader reports uncertainty and retains known targets from other valid artifacts rather than presenting a complete empty set. Historical boot/clock identity remains diagnostic evidence; decoding does not require it to match the current boot.

If both artifacts decode, candidate comparison occurs only when `BootstrapInventory::ReadyCandidate` succeeds. Compare exact epoch ID, authority incarnation, policy digest, shared clock identity, and every participant identity, using canonical ordering by role, participant ID, and slot. Incomplete comparison data or any mismatch makes the scan incomplete; do not select the newer artifact or repair one from the other. Same-epoch duplicate representations that match are expected and are not cross-epoch collisions. `Prepared`, `Active`, `Draining`, and `Closed` are recorded metadata only; no phase, including `Closed`, proves process cessation. Manifest and intent checksums detect corruption only; they do not authenticate a writer, prove rollback freshness, or prove that a prior directory fsync completed.

**Finite reader limits.** The component uses these fixed caps. Exceeding a cap retains collected evidence where possible, reports a limit/truncation condition, and forces `scan_complete=false`.

| Resource | Limit | Overflow behavior |
| --- | ---: | --- |
| Epoch directories | 1,024 | Stop enumerating more epoch directories and report a limit issue |
| Root entries (excluding `.` and `..`) | 4,096 | Truncate the root listing and report a limit issue |
| Entries per epoch directory | 16 | Truncate that child listing and report an epoch issue |
| Entries in `manifest-store` | 16 | Truncate nested listing and report an epoch issue |
| Aggregate attempted intent and manifest bytes | 64 MiB | Shared budget before read/decode; failed attempts still consume budget |
| Retained bootstrap and manifest participant records | 16,384 | Shared record budget; count both matching representations, preserve prior records, report a limit issue |
| Global issues | 256 | Stop retaining issues and set `issues_truncated` |
| Issues per epoch | 16 | Stop retaining local issues and set epoch `issues_truncated` |

Each intent and manifest also obey its 4 MiB codec cap. These reader bounds do not amend product quota limits. Issue truncation, any resource cap, and allocation failure cannot become a clean scan. Matching bootstrap/manifest records in the same epoch do not collide; duplicate container or process identities across epoch directories remain conflicts.

**Recovery handoff and remaining gates.** `EpochSupervisor` may use decoded container IDs as inputs to a future stop/reconcile operation, but it must independently inspect and positively confirm exit for each exact process/container. The reader cannot report “all stopped.” Unknown targets, missing/untrusted artifacts, or incomplete evidence block successor activation until reconciliation or the contracts' controlled complete-VM shutdown evidence. Full recovery orchestration, the Docker process controller, stop/exit evidence, participant activation, and successor-epoch authorization remain pending. Independent tests and pinned Linux/sanitizer CI evidence for the reader are required before component acceptance; no end-to-end recovery or fencing result is claimed.

### 21.2 Epoch artifact layout v1

The selected names and structure are specified in [Epoch artifact layout v1](contracts/epoch-artifact-layout-v1.md). The pure `epoch_layout_v1` utility is shared by BootstrapStore, BootstrapRecoveryReader, and ManifestStore: one canonical parser/formatter for nonzero epoch IDs and one source for all artifact name constants. Format/parse helpers produce or validate strings only. They do not validate filesystem ownership, authorize file access, prove an epoch is active, or issue any capability.

The per-epoch layout is `epoch-<id>/intent.json`, optionally followed by `epoch-<id>/manifest-store/{owner.lock,manifest.json}`. BootstrapStore persists the launch intent before process start. ManifestStore may create a new private manifest-store directory only after the complete observed candidate exists; it cannot initialize an existing directory or adopt an ACTIVE epoch. These are separate durable transitions, not one transaction. `manifest.tmp` is uncertain evidence. The optional witness-journal.v1 file is recognized and structurally validated under the strict witness/journal v1 contract (LLD §24); other witness/recovery-operation names remain unrecognized and make the scan incomplete. Journal diagnostics grant no serving or recovery permission.

The generic ManifestStore factory receives a caller-supplied directory and does not itself bind that path to the validated runtime root and epoch directory. Supervisor integration must construct exactly `<configured-root>/epoch-<formatted-id>/manifest-store` while holding and validating global RuntimeOwner ownership. Shared path constants are not path capabilities. This complete supervisor-to-manifest-store binding and the recovery controller remain unimplemented; layout conformance alone does not authorize serving, stopping, or successor creation.



### 21.3 Docker Engine Unix HTTP transport — revision 11

[Transport v1](contracts/docker-engine-unix-http-v1.md) supplies the internal local HTTP exchange used by the PR23 inspect/stop component (RG-006; PRD-007/024/025, FR-007/008/022). The transport itself does not interpret container identity/state or prove process control, and neither it nor the controller implements EpochSupervisor activation, orphan reconciliation or successor authorization. HLD 5 architecture and PRD 8/SRD 5 product semantics remain unchanged. The transport is outside admission/quota latency measurements.

| Element | Ownership, lifetime and synchronization |
| --- | --- |
| `IUnixHttpTransport` | Internal interface; caller owns the transport and must finish calls before destruction |
| Private `NativeUnixHttpTransport` | Owns canonical pathname and pinned socket device/inode/owner; immutable after factory construction; owns atomic active-call count |
| `detail::ParseHttpResponse` | Pure complete-response parser; owns no cross-call state; input remains caller-owned; returned body is independently owned |
| `IClock&` | Borrowed; must outlive transport and all calls; clock exceptions become `ClockFailure` rather than escaping a noexcept boundary |
| Cancellation flag | Borrowed atomic; caller retains it until return; no detached worker or callback retains it |
| Socket descriptor and wire buffer | Per-call RAII state, never shared; four calls maximum, no queue; no mutex held across I/O |

**Exchange.** A caller supplies GET/POST, bounded origin-form target, future absolute monotonic deadline and cancellation flag. The transport generates fixed headers and an empty body. Each Linux call uses a fresh nonblocking close-on-exec AF_UNIX descriptor, revalidates pinned pathname metadata and checks peer credentials before writing. Production controller composition must fix socket owner/peer UID to 0; configurable UID fields are an internal native-test seam. There is no TCP/proxy/Docker-context lookup, CLI subprocess, redirect or automatic retry. A failed Unix connect with EAGAIN fails safely; only EINPROGRESS enters completion polling. Non-Linux factory use returns UnsupportedPlatform.

**Bounds.** Target/request caps are 2,048/4,096 bytes. Header bytes/fields are 8,192/64; complete wire/decoded body caps are 512/256 KiB; chunk count/size-line caps are 4,096/128 bytes. At most 4 active exchanges are allowed; the fifth returns Overloaded before connecting or writing. Factory pins the configured canonical socket; missing/replaced socket or wrong owner/peer prevents dispatch. These are internal component bounds, not amendments to product tenant/queue limits.

**Framing and outcomes.** The parser requires strict CRLF HTTP/1.0 or 1.1 and rejects informational responses, duplicate/ambiguous lengths/codings, folded headers, truncation, invalid chunks, extensions, nonempty trailers and trailing framed bytes. Exactly one Content-Length, chunked encoding, or EOF-delimited body is supported. This narrow Docker profile accepts 204/304 only with no transfer coding, absent/zero Content-Length and zero body. Every response requires EOF within the same deadline. Valid HTTP error/redirect statuses are returned as data and never followed; the Docker controller interprets only its allowed statuses (§21.4). Parser allocation failure maps distinctly to transport AllocationFailure.

**Deadline and uncertainty.** Initial deadline must be future and at most 30 seconds away. Reads/writes and readiness waits use that absolute deadline, never restarted after interruption. Cancellation/clock/deadline are checked at I/O boundaries and again after parsing before allocation-free move of a successful response. Failures are known-unsent only until the first positive write; every later failure preserves request_possibly_sent=true. A possible stop dispatch requires higher-layer inspection/reconciliation; transport completion alone proves no stop, cessation or fence. No late result authorizes serving or forwarding.

**Choice and evidence.** Direct local HTTP avoids CLI executable/environment selection and subprocess-tree cleanup; the cost is a deliberately limited, independently tested HTTP parser. Socket UID checks do not authenticate a particular daemon binary; trusted local rootful-daemon placement and actual API compatibility remain deployment qualification obligations. The transport never chooses an API version. Fake peers and synthetic version strings are not real Docker qualification. Independent parser/bounds/allocation and Linux socket/UID/replacement/cancel/deadline/concurrency/throwing-clock fixtures are separate from production functions. [RG-006-G evidence](evidence/RG-006-G.md) records actual run status and exclusions; no forced short-write or exact post-EOF scheduling-race result is implied by source review.


### 21.4 Docker inspect/stop and recorded-process evidence component — revision 11

The selected internal boundary is specified in [Docker process control v1](contracts/docker-process-control-v1.md), based on PRD 8, SRD 5 and HLD 5 A-03. Source is present on PR23 review branch `feature/RG-006-docker-process-control`; scoped native qualification passed on run 46103748414; [exact-source evidence](evidence/RG-006-H.md) records the accepted component run and limits. No PRD, SRD or HLD behavior is changed by this component.

`IRecoveryProcessController` is a separate recovery-control interface in `src/supervisor/docker_process_controller.h`. `DockerProcessController` implements it in `src/supervisor/docker_process_controller.cpp`. It is not an implementation of the older `IProcessController` interface in `epoch_gate.h`; that legacy seam remains local to EpochGate. The recovery interface accepts a structurally valid exact target supplied by its future trusted supervisor caller: either a pending container binding or an observed container binding. Structural validation does not authorize arbitrary caller-selected containers.

For Docker requests, the controller uses a canonical full 64-character container ID and checks all eight immutable identity labels against the expected binding. It requires an explicit numeric Engine API version qualified against the daemon's advertised minimum/maximum and at least v1.42; it does not choose a default, negotiate transparently, use container names/prefixes, follow redirects, invoke CLI tools, or retry. The production factory fixes a root-owned local Unix socket peer and native `/proc` probe; observer PID-namespace placement and rootful local-daemon use remain deployment qualifications, not facts inferred by the factory.

`Inspect` yields positive `MatchedExited` only when the exact container ID and labels match, restart policy is disabled, state is exited, and Docker reports PID 0 with Running/Restarting false. A pending target can provide only `RuntimeOnlyPendingTarget` evidence. An observed target additionally requires `RecordedProcessAbsent` from the Linux process probe and yields `RuntimeAndRecordedProcessAbsent`; any unavailable, malformed, mismatched, zombie, reused-PID, hidden-proc or uncertain observation remains Unknown. For an observed PID, the probe checks recorded PID/start ticks, qualified observer namespace, boot identity, and recorded shared-clock identity. If the proc PID directory is ENOENT, absence is corroborated only when `pidfd_open` returns ESRCH and the boot/observer context rechecks match. A returned pidfd or any other error is Unknown. It does not signal, wait for, or adopt the process; a dead target's time namespace is not presented as freshly observed.

`RequestStop` re-inspects the exact ID/labels before POST. A logically bound known container may still be drained despite bad PID/restart-policy evidence, but those conditions prevent positive exit classification. It sends one bounded SIGTERM request with the fixed one-second grace. A 204/304 result is only an acknowledgement; after every result, a future supervisor must separately inspect/reconcile. Any post-dispatch failure preserves possibly-sent uncertainty and cannot trigger an automatic retry; pre-dispatch failure is known-unsent only where the transport proves no request byte was written. Deadline, cancellation and clock health are rechecked before returning a positive result.

This component owns transport/probe objects and per-call state only. It does not create or start containers, join in-flight launch requests, latch launch uncertainty, activate participants, drain all registered participants, prove a whole epoch CLOSED, recover/adopt an old epoch, or mint a fencing/successor token. The future `ContainerLauncher` and `EpochSupervisor` must be separately designed and integrated. Native Linux/Docker qualification, including actual container inspect/stop/exited transitions and constrained cleanup of only the exact test-owned container, passed for this component scope on run 46103748414. [Exact-source evidence](evidence/RG-006-H.md) records the accepted component run and limits. No full RG-006, end-to-end recovery, or fencing acceptance is claimed.


## 22. RG-011A pure strict-sequence oracle — revision 12

**Readiness handoff.** The accepted RG-011-A1 pure model and golden fixtures may be used as an input dependency for RG-008 development; that named component is not equivalent to full RG-011 completion, and the oracle remains test-support-only with no production reuse. RG-008 strict acceptance still depends on distinct RG-011-A2 runtime comparison/provenance evidence joining RG-003-D, RG-005, and RG-007/008 actual commit records. Until that complete evidence exists, the safety result is UNKNOWN and the Release A gate remains blocked. This clarifies the existing story dependency without changing the DAG or acceptance criteria.

The selected test-support boundary is [Strict Sequence Oracle v1, revision 2](contracts/strict-sequence-oracle-v1.md), sourced from PRD 8, SRD 5 (D3/D4, FR-011/012/020, AT-12 and strict arithmetic FR-002/003, AT-02/03), HLD 5 and this LLD. The C++20 source is present at `tools/replay/reference_model.h` on PR24 branch `feature/RG-011A-strict-sequence-oracle`, source commit `b26d4fa4aa8e6e6a9126d83e1299217431594a5a`. The initial run 46169353785 failed during GCC test-harness compilation before CTest; it is not acceptance evidence. The correction isolates the allocation-failure injector under `tests/replay/failing_allocator.h/.cpp` and links it only to the resource-test executable; production model, assertions and compiler flags are unchanged. [Corrected exact-source run 46169772434](evidence/RG-011-A.md) passed 77 CTest groups in each of two clean builds,29 Python tests,12 matching generated files and 52 selected sanitizer groups. These are component results, not product release metrics. This component is A test support, not a delivered Release B replay product.

**Ownership and type boundary.** `rateguard::replay::StrictSequenceOracle` is a stateless pure entry point over caller-owned `StrictScenario`; `Run` borrows a const scenario synchronously and callers must not mutate it concurrently. It does not copy the whole input trace or retain caller views. It returns either `StrictSequenceResult` with owned `StepResult` rows or one `ModelError`. Types include typed tenant/operation policy, an explicit initial bucket per tenant, ordered `SyntheticAttempt` rows, `Decision::{Allow,Limited,Invalid}`, optional `InvalidReason`, before/after `BucketView`, and optional retry nanoseconds. Invalid syntax/unknown-selector results are model decisions representing policy-invalid requests, not corrupted or omitted serialized trace records; full trace/wire completeness checking remains outside this slice. Malformed policy, state, order, chronology, resource overflow or implementation failure is a whole-run `ModelError`. A `ModelError` never exposes a partial prefix.

**Validation and invalid-row semantics.** Validate in the contract order: finite resource caps; policy and identifier syntax; identifier uniqueness and exact initial-state membership/balances; contiguous ordinals and globally nondecreasing logical timestamps; then per-attempt classification. The per-attempt classification order is malformed tenant selector, unknown tenant, malformed operation selector, unknown operation. An oversized selector returns `ResourceLimit` before result copying. For a known tenant, check that the attempt time is not earlier than that tenant's current refill time before classifying the operation; even an invalid operation cannot hide a chronology regression. An invalid selector never creates, refills, or debits state. For known tenant plus invalid operation, before and after views are identical; an unresolved tenant has no bucket views. Unknown/extra/missing initial tenant membership maps to `MissingInitialState`; it never synthesizes a balance. Exact error precedence is structural phase order, then ordinal before time within an attempt.

`ModelError` distinguishes `InvalidScenario`, `DuplicateIdentifier`, `MissingInitialState`, `InvalidInitialBalance`, `InvalidAttemptOrder`, `TimeRegression`, `ResourceLimit`, `ArithmeticInvariant`, `AllocationFailure`, and `InternalFailure`. `bad_alloc` becomes `AllocationFailure`; `length_error` becomes `ResourceLimit`; unexpected exceptions become `InternalFailure`, not an invented arithmetic defect. An empty attempt sequence with a valid nonempty policy and complete initial state yields an empty result, but proves no gate.

**Strict transition math.** Use D3 exactly: `S=10^9` subunits per unit; integer units/nanoseconds; `1≤B,r≤10^9`, `1≤c≤B`, and `0≤balance≤B*S`. Cost derives only from the configured operation table. For known valid attempts, refill advances on both ALLOW and LIMITED; LIMITED debits nothing. To preserve implementation independence, the oracle uses divide-before-multiply saturation rather than production `BucketMath`'s direct refill product:

```text
cap = B*S
headroom = cap - balance
elapsed = now_ns - last_refill_ns
ns_to_full = ceil(headroom / r)
if elapsed >= ns_to_full:
    available = cap
else:
    refill = checked_u128(r * elapsed)  // proven < headroom
    available = checked_u64(checked_u128(balance + refill))
if available >= c*S:
    ALLOW; next_balance = available - c*S
else:
    LIMITED; next_balance = available
    retry_ns = ceil((c*S - available) / r)
next_refill_ns = now_ns
```

All products, additions and narrowing conversions are checked; no floating point or wraparound. Ceilings use quotient/remainder. Equal timestamps preserve caller ordinal and are never reordered. Golden sequence fixtures cover exact balance boundaries, weighted costs, saturation, partial refill, LIMITED time advance, ties, isolation, invalid selectors, maximum legal values and regressions. Fifteen fixed arithmetic transition vectors also match the existing independent Python reference.

**Bounds and evidence scope.** The model cap is 1–10,000 tenants, 1–64 operations per tenant, 100,000 total operations, 128-byte identifiers and 0–1,000,000 attempts/results. Counts and identifiers are validated before result allocation; fixed record and identifier limits bound the model input/output shape, but no model byte-budget or production D6 cap is claimed. A one-million-row malformed-input resource-cap fixture tests only rejection/cap behavior; it is not one million valid attempts, runtime attempts, or a PRD performance/correctness gate.

The PR24 review report lists 3 positive CTest groups, 11 generated/compiled negative controls that were rejected at runtime, 15 arithmetic vectors compared with the independent Python big-integer reference, and allocation-failure/resource-cap cases. `tests/replay/failing_allocator.h/.cpp` are test-only fault-injection support, not enforcement code. These are component test reports, not formal proof; the exact-source Linux run passed and successful mutation controls do not establish all executions safe. The independent C++ model imports none of production `BucketMath`, `PolicyLoader`, `AuthorityEngine`, clock, event recorder or service code. It performs no I/O, hashing, wire parsing, CLI, deadline/transport simulation or runtime timestamp validation.

**Release and integration boundary.** The oracle accepts synthetic logical times and already-ordered attempts; it cannot label inputs trusted, runtime-valid or provenance-passed. Runtime conformance requires a separate complete join of offered attempt, tenant/operation, policy/epoch, committed outcome/cost and verified commit time. Existing event/run-plan data is insufficient. RG-003-D, RG-005 and RG-007/008 runtime joins remain required. This slice supports FR-011/012 and AT-12 only, not FR-017; it cannot authorize runtime Safety PASS or claim one million real strict attempts. Full RG-011B first-divergence replay, full replay CLI/report, concurrency/interval history checking, and all runtime/Release A gates remain open.


## 23. Read-only Docker inventory diagnostics — revision 13

The selected additive interface is [Docker inventory v1](contracts/docker-inventory-v1.md); [RG-006-I evidence](evidence/RG-006-I.md) owns exact-source qualification status. PRD 8/SRD 5 are unchanged. Source presence, local tests and native qualification are separate checkpoints; this slice cannot close RG-006 or AT-09/28.

**Classes, ownership and lifetime.** Existing `DockerProcessController` implements two additional `IRecoveryProcessController` operations; callers borrow the configured clock/controller and own immutable inputs for each synchronous call. `ListDomainInventory(DockerDomainInventoryScope, deadline, cancel)` returns an owned `DockerDomainInventory` or typed controller failure. `ResolveCreateName(DockerCreateIntentIdentity, deadline, cancel)` returns an owned `DockerCreateNameResolution` or failure. The controller retains no inventory, registration, absence certificate or mutable recovery state. Existing Inspect/RequestStop behavior is unchanged. Both methods reuse the qualified rootful local socket, explicit selected Engine API, HTTP/parser limits and trusted clock; they perform only GET and never retry automatically.

**Input and evidence boundary.** Domain scans use the fixed percent-encoded domain-label filter with `all=true`, without pagination or limit. Exact-name lookup validates a persisted intent name `rg1-<domain32>-<epoch32>-<create-operation32>`, all lowercase/nonzero identifiers, and every logical label. List rows read root Labels/Names; Inspect reads Config.Labels/Name. All eight labels, full64-character container ID, role/slot rules and exactly one canonical slash-prefixed name must validate. A scan retains valid other epochs/policies in the same domain as observations; it cannot infer registration. Only a later trusted source-of-truth join may classify those records.

**Failure, bounds and concurrency.** Default completeness is Incomplete and default name observation Conflict. Structural HTTP/JSON/type/parser failures yield no inferred row prefix. Decoded bad rows and retention overflow yield explicit Incomplete data with bounded issues. At most256 records and 256 issues are retained; valid unique records beyond the first256 increment omission count, and issue257 sets truncation. Indices are zero-based response positions. Duplicate detection includes otherwise valid omitted records; invalid/duplicate rows cannot poison either unique-ID or unique-name set. Records sort by container ID after response-order retention. All output allocations precede one final validated clock sample; completed_at is that exact sample. Each call owns its parse/collection state; borrowed dependencies must satisfy their existing concurrency contracts. Cancellation or deadline failure yields no usable success observation.

**Non-authorizing observations.** Complete means the bounded received response decoded without row/retention issues; it does not mean an atomic Engine snapshot or a complete process census. Empty lists, IdentityMatched and NotFoundDiagnostic (404) never authorize closure, reset, activation, refunds or a successor. A name conflict carries no trusted binding. Existing256KiB/4,096-node limits remain; maximum1,024-participant/all-epoch recovery completeness is not promised. BootstrapV1 does not persist CreateName, so actual unknown-Create recovery requires a separately designed durable pre-dispatch intent schema; names cannot be reconstructed from untrusted runtime responses.

**Native qualification design.** The private16KiB/0600 probe input becomes schema2 and carries create_intent with operation ID/name minted before Create. The clock observation and public sanitized summary remain schema1. The existing constrained single-container fixture retains eight inspect/stop/process checks and adds exact domain inventory, exact-name matching, wrong-policy conflict without binding, and a distinct never-created-name diagnostic. Independent terminal inspection and exact-ID/name/eight-label cleanup remain mandatory. These are component observations, not VM-reboot, launch fencing or deployment acceptance. See the evidence record for actual execution; no proposed check is a claimed pass.

**Observed component qualification.** [Run 46207373697](evidence/RG-006-I.md) passed 79 CTest groups in each of two clean builds,31 Python tests,12 matching generated files and 54 selected sanitizer groups. All twelve native Docker checks and owned-container cleanup passed on Engine 28.0.4/API 1.48. Tested source is `e54b400deda10fd10c963d69a4822eeed8dcceb1`, merge checkout `0c32610ff00b1882ad458910930b9511eeddecc6`, base `39523f7c21559dcb50972d698fc6ff15cfcbd747`. These observations do not satisfy full RG006, deployment, runtime quota, benchmark or release gates.


## 24. Strict witness and durable journal — revision 14

The selected [strict witness/journal v1 contract](contracts/witness-journal-v1.md) resolves the earlier [encoding review](reviews/RG-007-witness-encoding-review.md) for Release A. PRD 8/SRD 5 are unchanged. PR26 contains the concrete modules and tests; [RG-007-A evidence](evidence/RG-007-A.md) is authoritative for execution status. This is a strict-only component, not an authority/admission server or complete RG007/Release A delivery.

**Initialization and ownership.** GenesisSeed::Create borrows the trusted IClock, verifies matching healthy boot/namespace/CLOCK_MONOTONIC provenance, samples Now once before serving, computes the unchanged canonical policy digest, and seeds every tenant at full balance/version0/the same genesis_ns. The178-byte file header persists that timestamp and the genesis-state root. A seed is not an activation, ownership or successor capability. Production composition must use the verified Linux clock; unit fake-clock arithmetic is not runtime provenance evidence.

JournalWriter::CreateNew requires a fresh RuntimeOwner, matching seed/policy/domain/clock and an existing canonical private epoch directory. It exclusively creates epoch-<id>/witness-journal.v1 with0600 mode and one link; paths/inodes/UID/type/mode are checked without following symlinks. Header/file and parent directory sync complete before appends. Owner, clock and optional test hook outlive the writer; callers join before destruction and the writer joins its single worker. Existing files are never reopened for ACTIVE use.

**State, commit and acknowledgment.** WitnessStateMachine owns the fixed independent tenant images and mandatory real writer. Validate compares the full supplied image/hash/version and policy-derived operation/cost before issuing an opaque reservation. Only one per tenant and at most1,024 total are pending. Commit independently recomputes strict integer arithmetic with checked128-bit intermediates, then retains the exact immutable candidate/fingerprint/digest and preallocates result storage before I/O. It releases its mutex while the writer runs. The writer uses one joined worker, a bounded1,024-entry queue,16KiB whole records and2GiB total bytes including the header. Index/version counters do not wrap.

The common-clock sanity check requires genesis_ns≤commit_ns≤current verified time before dispatch/write/ack. The internal completion deadline remains strictly future and at most20ms from submission; a caller timeout can conceal a durable write. Only actual successful record write+file fsync can create a storage DurableAck. Only matching acknowledgment publishes the independently recomputed expected image. A bare writer receipt does not mean quota validity, ALLOW, forwarding or readiness.

Exact transaction/fingerprint/payload replay returns the retained live result without another append/debit. Changed/stale/skipped semantics reject. Full semantic bytes and timestamp stay unchanged after uncertainty. Pending immutable payload survives lost-after-sync acknowledgment so QueryAck can reconcile it while DRAINING. It cannot reopen serving or roll back/refund. Integrity, I/O, capacity or uncertain completion failure blocks successors and requires lifecycle handling by the future integration.

**Diagnostics and resources.** Before another append the writer checks expected file extent, identifying header and retained last-record bytes. BootstrapRecoveryReader recognizes the optional journal and checks private metadata, bootstrap binding, complete framing/hashes/indexes/chain and per-tenant state links. Its existing64MiB aggregate budget is unchanged; oversized/corrupt/changing files remain incomplete. encoding_chain_complete is not policy arithmetic verification, fsync proof or active recovery. BootstrapV1 does not declare journal presence; missing optional files prove nothing about history. Runtime Safety PASS still requires complete independently joined evidence.

**Verification and boundaries.** Protocol goldens use independent Python SHA256/packing; the separate state/journal suite tests real filesystem paths and arithmetic adversaries. A compiled candidate-validation bypass must be caught at runtime by reject-all/no-debit, double-debit and wrong-retry cases. Actual Linux/OpenSSL CI is required; local CommonCrypto adapter results are explicitly separate. No destructive VM power-loss/reboot, complete OS-process topology, authenticated witness transport, live authority/adapter integration, runtime provenance join, one-million-attempt gate or performance claim follows from these component tests.

Requirements supported include PRD-002/007/009/024/025, FR-002/003/007/008/009/017/022 and applicable AT-02/03/08/09/10/21; full-story evidence remains assigned to its runtime owners. Credits, grant-record schemas and credit assurance remain Release C work. The existing LLD witness ordering/deadline/state-integrity rules still apply; HLD/service implementation must not turn storage receipts or structural diagnostics into serving permission.

**Observed component evidence:** [Run 46562581500](evidence/RG-007-A.md) at source `a6ad33b7a8371fd80529326c18f70c30dd53e461` passed 84 CTest groups in each clean build,37 Python tests,12 matching generated files and58 selected sanitizer groups, including four witness groups. The compiled unsafe candidate bypass was detected. Earlier run 46561868412 failed before CTest on a missing test-only link and is excluded. These are component results, not release metrics.

## 25. Strict authority core and local witness IPC — revision 15

**Selected component design and source:** [PR27](https://github.com/kshiteesh28/DistributedRateGuard/pull/27), [internal IPC contract](contracts/authority-witness-ipc-v1.md), [verification](evidence/RG-008-A.md). PRD8/SRD5 remain binding. This section supplies concrete interfaces for the strict internal core and supersedes earlier placeholder class names for this slice. External service, process activation/fencing and release acceptance remain separate.

### 25.1 Concrete classes, ownership and construction

| Class and concrete source | Owner and lifetime | Contract |
|---|---|---|
| `AuthorityEngine` / `src/authority/authority_engine.{h,cpp}` | One authority process; preloaded immutable policy and one private tenant state/mutex per configured tenant | `Create` imports the supervisor's persisted JournalHeader, verified clock identity, real EpochGate, nonzero supervisor drain-operation ID, mandatory IStateWitness and Authority-owned event producer. Epoch/policy/owner mismatches reject construction. It never activates a gate. |
| `IStateWitness` / `src/authority/witness_port.h` | Borrowed by engine; must outlive it | `Validate`, `Commit`, `QueryAck`, `Abort` are typed noexcept ports. A durable receipt proves its bound transaction, not ALLOW or forwarding permission. |
| `LocalWitnessClient` / `src/authority/local_witness_client.{h,cpp}` | Authority-owned; shared clock/probe outlive client | Implements port over one bounded Unix connection per call. Supervisor-provisioned socket path, epoch binding and expected server UID/process identity are immutable. No automatic Commit retry. |
| `WitnessServer` / `src/supervisor/witness_server.{h,cpp}` | Supervisor-owned; owns four joined workers, one acceptor, bounded descriptors and permit cache; RuntimeOwner, clock and process probe outlive it | Owns a shared real WitnessStateMachine in the supervisor process. `Create/Start/Stop` never activate or fence an epoch. Start is one-shot; uncertain shutdown cannot authorize reset. |
| `witness_ipc_v1` / `src/supervisor/witness_wire.{h,cpp}` | Stateless codec | Version1, network-order fixed32-byte header, bounded16KiB packet, correlation ID, absolute common-clock deadline and typed Validate/Commit/QueryAck/Abort payloads. Unknown/malformed/oversized messages reject. |
| `EventRecorder::ProducerHandle` / `src/events/event_recorder.h` | Move-owned by engine | Read-only epoch/digest/owner binding; reserve before logical commit, publish actual commit outcome, seal explicitly after draining and zero active calls. |

`TenantLedger` and `TenantReservation` remain conceptual responsibilities for this slice, implemented as private engine state and a per-tenant busy reservation rather than separate public classes/files. `CheckTrusted(TrustedRequest, absolute_deadline, cancelled)` accepts only internal authenticated-facade selectors and a nonzero attempt ID. The future facade must bind identity to allowed tenant/operation; the core API is not an authentication boundary. Caller cost/mode/time cannot select allowance.

### 25.2 Strict transition and failure protocol

1. Validate selectors against the preloaded policy; reject invalid, expired, cancelled or draining calls before quota mutation. Reserve one tenant, acquire the epoch CommitLease and reserve event capacity. Unknown selectors never create state.
2. Build exact next-version request and prior image/hash. Witness Validate independently compares policy, state and epoch, and reserves the worst-case encoded record bytes and pending occupancy before authority commit. Exact pending retries reuse the same proof/token; changed requests reject. Immutable slots are never evicted or expired.
3. After Validate, prepare candidate storage before mutation. Under the tenant mutex, sample verified CLOCK_MONOTONIC, compute fixed-point strict math, and prepare the immutable hash-bound transition. Recheck clock/deadline/cancellation/gate eligibility before publishing primitive state. The selected sample is the operation's serialized logical transition point; later eligibility checks cannot retimestamp the immutable transaction.
4. Publish the reserved commit event and issue exact Commit outside tenant mutex. Return an application decision only after a receipt matches binding/tenant/version/fingerprint/payload/index and the clock/deadline remains valid. Same-tenant successors remain blocked throughout.
5. A witness transport/identity/durability failure within its authority-owned finalization budget may hide a durable commit (caller expiry alone after a fully verified matching ACK follows §32). Retain exact immutable commit, latch fail-closed before releasing the lease, and begin drain only after releasing tenant mutex/lease. QueryAck may resolve accounting but cannot return ALLOW, resume serving, refund, or create a successor.
6. Lost Validate response is different: no authority quota commit exists, but remote resources may be held. One bounded identical Validate can recover its token and Abort it before mutation. Unresolved reservation ownership drains rather than silently abandoning capacity. No implicit transport loop is introduced.
7. Supervisor-only `SealEvents` requires a non-Active gate. It bars new checks and returns Busy until active calls finish; unresolved commits seal incomplete. A finalized producer cannot reopen. Absence of a live response is not absence of a debit.

The single supervisor lifecycle owner serializes Create/Start/Stop and SealEvents calls; concurrent request/reconciliation calls use the engine active-call accounting. Multiple concurrent lifecycle finalizers are outside this internal ownership contract. No tenant mutex is held over IPC or journal I/O. The per-tenant busy reservation serializes a hot tenant while distinct tenants can proceed. Atomic fields alone provide neither durability nor cross-process authority uniqueness; the supervisor's still-separate process inventory/fencing integration must enforce those properties.

### 25.3 Authentication, deployment prerequisites and bounded resources

The canonical endpoint is `epoch-<id>/witness.sock`, owned/private0600 beneath the existing private0700 epoch directory. Existing sockets are never unlinked to acquire ownership; cleanup checks the owned inode through the validated directory descriptor. Recovery scans accept only this canonical socket's safe metadata and stable identity; they do not connect, unlink, infer listener liveness, prove process exit or authorize reuse.

Both connection SO_PEERCRED and every packet's SCM_CREDENTIALS must match expected UID/PID. A real recorded-process probe additionally checks PID start ticks and bound boot/time provenance; the peer cannot self-register identity from its packet. Unknown ancillary data rejects; delivered SCM_RIGHTS descriptors are closed before rejection. An inherited/passed socket does not let a second PID borrow the registered authority identity.

This design requires qualified common observer/host PID visibility in addition to the shared Linux time namespace. Future Docker placement must qualify host PID namespace visibility and UID mapping, with no weaker UID-only fallback when /proc evidence is unavailable. Hosted fork fixtures qualify that synthetic component placement only. They do not qualify a deployed Docker service topology or privileged-host threat boundary.

Precommit Validate uses `min(caller_deadline, checked_now + 20ms)`. Postcommit finalization and precommit reservation cleanup use the separate fixed authority-owned budgets in §32; a packet carries that operation’s effective absolute common-clock deadline. These budgets cannot extend replica-to-authority caller waiting or adapter forwarding eligibility. Four workers and at most64 queued connections bound server work; readiness polling is bounded and cancellation-aware. Pending permits are at most1,024, with at most one retained completed result per configured tenant (maximum10,000); IDs never wrap. Pending reservations consume worst-case bytes under the existing2GiB journal cap, including the178-byte header; actual acknowledged smaller records release the unused reservation. Reaching a cap never creates a quota debit without reserved witness capacity.

### 25.4 Verification boundary and remaining ownership

Developer and independent tests use real state/journal/gate/event components. The test-only direct witness adapter is not a production substitute for IPC. Linux integration separately exercises the real client/server, actual clock/proc probe, two child PIDs, socket-FD handoff rejection, wrong start/PID-namespace evidence, exact duplicate reservation/commit and durable QueryAck with one debit. Local Darwin/CommonCrypto checks are recorded separately from Linux/OpenSSL CI.

Supporting requirements: PRD-001/002/003/005/007/009/015/024/025, FR-002/003/005/006/007/008/009/010/017/022 and applicable AT-02/03/06/07/08/09/10/11/15/21. These component tests support those obligations; full runtime joins and numerical release gates are not discharged. Remaining owners are RG008 authenticated gRPC authority/admission, RG009 adapter forwarding, RG006 activation/fencing, RG011-A2 provenance/oracle joins, ReleaseB replay/evaluation and ReleaseC credits/model checking. No benchmark, million-attempt safety result or production deployment follows from this slice.

**Observed component evidence:** [Run 46706958647](evidence/RG-008-A.md) at source `40072f6616e8924e088583202531f74efdb6ad07` passed88 CTest groups in each clean build,37 Python tests,12 generated-file matches and62 sanitizer groups. Native IPC ran in normal/reproduction/sanitizer lanes; full runtime and release acceptance remain pending.

## 26. Authenticated strict RPC integration — revision 16

[PR28](https://github.com/kshiteesh28/DistributedRateGuard/pull/28) provides the concrete service/client composition described in [strict RPC v1](contracts/strict-rpc-v1.md), with [exact-source evidence](evidence/RG-008-B.md). PRD8/SRD5 and HLD5 are unchanged.

| Class and source | Ownership and contract |
|---|---|
| AuthorityService · src/authority/authority_service.{h,cpp} | Borrows the real engine and clocks; owns immutable auth/resolver bindings. Factory checks epoch/incarnation/digest. StrictCheck accepts registered, authorized replicas; AcquireCredit never allocates credit. |
| ICommitEligibility · src/authority/authority_engine.h | External RPCs must provide a live fence after witness validation and before primitive mutation. Internal arithmetic fixtures may omit it. Rejected eligibility aborts without debit. |
| IAuthorityClient / GrpcAuthorityClient · src/admission/authority_client.h and grpc_authority_client.{h,cpp} | Concrete client owns the pinned transport and exact registry/slot/incarnation binding. A validated decision is opaque, tied to the original operation, and never an adapter forwarding permit. |
| AdmissionService · src/admission/admission_service.{h,cpp} | Borrows client/clock/gate; owns the bound Replica response producer. Reserves history before dispatch, holds an epoch lease, rechecks the adapter/deadline/gate and publishes Responded before returning a usable result. |
| strict_rpc_common · src/rpc/strict_rpc_common.{h,cpp} | Integer finite-deadline conversion, trusted envelopes, explicit outcome/status mapping and required server transport limits. |

Replica producer index equals its fixed slot. Registry/client/gate/provenance/producer mismatches fail construction. The lifecycle owner stops and joins handlers before serialized finalization. SealedIncomplete is distinct from recorder failure; no incomplete result becomes a complete run.

PinnedPeerRpcClient::ValidateAfterCall revalidates invocation-bound credentials for replica→authority responses; adapter-only ValidateBeforeForward remains intact. PrepareConnection and its concrete authority-client wrapper establish pinned TLS without a quota RPC under a finite startup deadline. They recheck credentials and confer no epoch readiness, ALLOW or forwarding permission. Timed checks retain20ms waits with no automatic spend retry. The fixture asserts zero witness calls during setup.

Independent tests exercise actual mTLS across both service hops and real quota/state/journal components. The test-only direct witness bridge does not replace supervisor IPC in production. Full process activation/fencing, offered/commit/respond/forward provenance, seeded end-to-end faults, million-attempt safety and numerical release gates remain open. These component results support applicable FR-001/002/003/005/006/008/009/010 and AT-04/06/07/09/10/11 obligations without closing them globally. Next implement the trusted adapter forwarding gate, then runtime composition/evidence; Release B/C order remains binding.

## 27. Trusted adapter forwarding — revision 17

This section supersedes earlier proposed `adapter/` paths and statements that adapter code is wholly future work. [Adapter forwarding v1](contracts/adapter-forwarding-v1.md) defines the concrete component contract; [RG009-A evidence](evidence/RG-009-A.md) separately records qualification. PRD8/SRD5/HLD5 are unchanged. Full runtime and release acceptance remain open.

| Class/source | Ownership, construction and synchronization |
| --- | --- |
| SyntheticRequestContextResolver / TrustedRequestContext · src/adapter/trusted_request_context.{h,cpp} | Resolver owns an immutable sorted map of trusted synthetic subject/route keys. Only it constructs copyable context proofs owning the exact registry, adapter URI and policy-derived tenant/operation/cost. Resolution never inserts or allocates. Equal digests do not substitute for pointer-identical registry ownership. Trusted upstream authentication belongs to the embedding server; no public HTTP ingress is supplied. |
| ForwardAttempt · src/adapter/forward_attempt.{h,cpp} | Stack-owned ID/deadline and atomic Pending/ForwardStarted/Expired/Failed state. One CAS wins; terminal attempts cannot restart. No crash replay or distributed exactly-once guarantee. |
| SampleAdapter · src/adapter/sample_adapter.{h,cpp} | Owns pinned client, registry, Adapter producer and bounded handler/counter lifecycle. Borrows gate/clocks; backend outlives each synchronous call. Create validates role, URI, slot/incarnation, epoch/digest, participant inventory, producer and provenance. Context proof is rechecked before dispatch. |
| ActiveTransitionGuard · src/supervisor/epoch_gate.h | Move-only lock-owning guard validates the expected active epoch and serializes final clock/deadline/cancel checks plus forwarding CAS with BeginDrain. No RPC, logging, event publication, backend invocation or reentrant gate call is allowed while held. A separate CommitLease remains held through backend invocation so fencing cannot overtake in-flight work. |
| IProtectedBackend / CountingBackend · src/backend/protected_backend.{h,cpp} | Backend owns Completed and the optional Backend producer. Sample operation atomically increments a counter after capacity/deadline checks; it is not a network service. Embedding owner quiesces calls before sealing. No admission refund or backend retry. |

Attempt identity is big-endian adapter-participant ordinal64 plus non-wrapping instance counter64. Exactly one adapter instance per registered participant per epoch is a startup dependency; this component cannot enforce process-wide uniqueness or restore a counter after restart. Same-epoch participant reuse is prohibited by the embedding/supervisor contract.

Handle permits at most1,024 active handlers and makes one finite pinned CheckAdmission call. Mode/epoch/digest/attempt/outcome/retry shape and invocation-bound certificate checks precede forwarding. Transport success, a late ALLOW or an uncertain result is insufficient. LIMITED maps to429; UNAVAILABLE/OVERLOADED to503; other suggested embedding codes are specified in the contract. No HTTP response is actually sent by this library.

Adapter reserves Received before admission. Only a validated timely ALLOW reserves Forwarded; the final guarded CAS and successful Forwarded publication precede the sole backend invocation. No synthetic Forwarded event is emitted for a denial. Failure or an abandoned reservation marks history incomplete and never triggers a refund. Recorded Forwarded means the local invocation boundary, not backend completion or proof of recovery after a crash.

Finalization requires nonActive epoch and zero handlers; incomplete is a distinct result. Backend finalization is separate. Context routes cap at100,000, strings at128 bytes, RPC payload at16KiB and internal authority wait at20ms capped by caller budget. The public adapter RPC uses its caller's remaining deadline; it must not impose the internal20ms cap on the entire two-hop request. Release workloads retain their50ms caller deadline. Recorder exhaustion stops correctness evidence as incomplete under the existing run-wide1GiB cap.

Independent component cases include the real mTLS admission→authority→engine path, trusted/foreign context, LIMITED, authority failure, backend failure without refund/retry, late ALLOW, drain, bounded history, concurrent CAS and the drain/transition ordering. Existing RPC test bodies are unchanged after fixture extraction. These support FR-003/005/006/009/010 and AT-04/06/07/10/11; full story ACs still require composed lifecycle/fencing, complete runtime history/oracle joins and release-level fault campaigns. No numerical release gate is inferred.

## 28. Durable epoch to Docker process binding — revision 18

The new [Docker epoch binding v1](contracts/docker-epoch-binding-v1.md) and [RG006-J evidence](evidence/RG-006-J.md) connect the two process-control interfaces without merging their responsibilities. PRD8/SRD5/HLD5 are unchanged. Earlier statements about a missing bridge are superseded only for this bounded component.

| Class/path | Ownership and concrete contract |
| --- | --- |
| DockerEpochBinding · src/supervisor/docker_epoch_process_controller.{h,cpp} | Nonconstructible handoff owns an immutable candidate and bridge. Factory obtains durable ReadyCandidate, crosschecks Snapshot's candidate/domain and verifies clock/cancel. All borrowed dependencies outlive binding and gate. |
| DockerEpochProcessController · same source | Implements legacy IProcessController using captured observed targets and a qualified IRecoveryProcessController. Exact roster membership and evidence validation precede Running/Exited conversion. Retains BootstrapStore and revalidates durable ownership/candidate before and after every Inspect. |
| Native qualification probe · tools/probes/docker_epoch_gate_linux_probe.cpp | Persists a complete four-role observed roster and drives one local gate Activate/Drain/FenceAndClose; independently inspects exact recorded targets afterward. It never creates or starts containers. |
| Qualification harness · tools/probes/docker_epoch_gate_preflight.py | Reuses bounded existing fixture helpers and explicitly reads the profile fields omitted by the sparse identity helper; completes all synthetic container starts before the probe boundary, verifies actual constrained profile, terminal state and owned cleanup. Not a production launcher. |

Lookup is bounded by the1,024-participant cap. Inspect/stop use5s/15s finite common-clock deadlines under existing30s maximum helpers. No bridge lock is held across I/O; immutable state is shared and existing store/controller synchronization applies. Foreign participants cause no dispatch. Healthy matching provenance, cancellation and operation deadlines are checked around delegates.

Running requires complete exact native live evidence. Exited requires runtime Exited/PID0 plus recorded-process absence;404, pending-only exit evidence, zombies, malformed responses and ACKs cannot satisfy it. Stops remain possible for captured containers after storage damage, but Inspect cannot return usable evidence if ownership or persisted identity is lost. No automatic stop retry is introduced; legacy unavailable results must be treated as possibly dispatched.

A local ACTIVE phase does not publish a durable manifest or authenticate service readiness. A local CLOSED phase does not join outstanding starts, exclude external restart, prove global host placement, or authorize a successor epoch. Native qualification applies only to a frozen owned four-process synthetic fixture, with actual Engine/image/clock/process evidence and cleanup. Its bootstrap files are created after the harness starts these synthetic processes, so it does not test the production durable-plan-before-Start sequence. Production launch/start coordination, global fence/successor authority, manifest ACTIVE and service-readiness composition remain RG006 work; full release gates remain open.

Independent tests use real RuntimeOwner/BootstrapStore files plus explicit process-controller faults, covering pre/post inspection storage loss, captured-stop availability, foreign identities, live/absent evidence shape, deadline/cancellation/provenance, uncertain/wrong ACK and gate lease/drain ordering. These support FR-001/007/008/022 and AT-08/09/28 rather than discharging them globally.


## 29. Proposed runtime composition and operational recovery — revision 19

This section describes the implementation under review in PR31, branch `feature/complete-release-a`. PRD8/SRD5/HLD5 remain binding. Earlier missing-composition statements remain accurate for accepted feature-branch behavior until this increment qualifies. Focused component tests and image packaging passed on draft run47699228439; actual service startup failed. No complete deployment, million-attempt campaign, reboot recovery, benchmark or release acceptance is claimed.

| Concrete class/module | State, lifetime and synchronization |
| --- | --- |
| LaunchJournal · src/supervisor/launch_journal.{h,cpp} | Owns bounded canonical checksum-protected registration/dispatch/identity/removal history; fsync and atomic replacement precede external effects. A mutex serializes snapshots/writes. Historical epochs are retained; uncertain durability blocks use. |
| ContainerLauncher · src/supervisor/container_launcher.{h,cpp} | Owns pinned transport and native identity reader; borrows journal/controller/clock/cancel. Serializes and joins Start work. Complete returned CID roster is durable before first Start. Exact nonforce removal acknowledgement plus404 eliminates old Start capability; unknown operations remain blocking. |
| EpochSupervisor · src/supervisor/epoch_supervisor.{h,cpp} | Borrows dependencies, owns active gate/binding/bootstrap/manifest. One coordinator mutex serializes lifecycle transitions. Prepared→readiness→gate activation→durable ACTIVE→service activation enables adapters last. Drain joins starts, fences ingress before authority/witness and records CLOSED before a private successor claim. No old serving-state adoption. |
| HostBootAnchor / VerifiedHostBootTransition · src/supervisor/host_boot_anchor.{h,cpp} | Private durable anchor pins root/domain, fixed native machine ID and authenticated local daemon ID before Create. Native clock is independently requalified. Only HostBootAnchor constructs the opaque domain/old-epoch/old-clock/current-clock/hash proof. Structural ValidateStored confers no host/process/reset authority. See [contract](contracts/host-boot-anchor-v1.md). |
| RuntimeParticipantReadiness · src/runtime/participant_readiness.{h,cpp} | Owns fixed local control endpoints; borrows owner/clock/native probe. Validates socket peer UID/PID and exact native identity before and after commands. Startup connect retries are bounded and send no command; a sent PREPARE/ACTIVATE/RUN is never retried. Both active supervisor loops monitor every participant and enter whole-epoch drain on failure/unknown. |
| DelegatedWitnessOwner · src/runtime/witness_delegation.{h,cpp} | Witness holds only an authenticated SCM_RIGHTS epoch-directory descriptor, bound to owner PID/start/clock, exact epoch/digest and directory inode. It never holds global flock or epoch-creation authority. It creates journal/socket through that delegated directory while ordinary root binds stay read-only. |
| RoleRuntime / runtime executables · src/runtime | Fixed authority, witness, N replicas and N adapters run nonserving initially (2+2N roles). Each owns local services, pinned credentials, bounded producers and explicit shutdown. Supervisor retains global ownership; every managed role is stopped before reset. No automatic restart. |
| Evaluation support · tools/runtime_history, tools/runtime, tools/replay, tools/report | Independent journal/history checker uses complete producer inventory, policy and verified common time. Known delivery misses require explicit trusted IDs and offer-only evidence; undeclared silence remains UNKNOWN. All scheduled misses/errors remain in benchmark denominators. Model/checker success is never inferred from transport success. |

Borrowed owner/clock/controller/transport/anchor dependencies outlive their consumers; native worker and RPC handlers are joined before history finalization or object destruction. No quota, forwarding or state-changing control RPC is automatically retried. Existing tenant commit synchronization and the forwarding transition guard remain authoritative.

The image packager records the actual clean Git checkout plus exact executable/library hashes and immutable local Docker image ID. The strict campaign counts only complete independently checked real commits, with finite12-epoch bounds and at most1GiB runtime correctness artifacts per epoch/run. Simultaneous offers, policy numeric boundaries and N1/3/8 routing are test inputs, not performance results. Crash scenarios require native closure, exact removal and no restart; incomplete admission histories remain UNKNOWN. A full ReleaseA decision still requires every applicable AC/fault gate, actual host reboot/trust rotation and qualified final-source evidence. B/C sequence and all numerical release gates remain unchanged.


### 29.1 Recovered closure evidence and offline inspection

Recovery does not rewrite or adopt a historical ManifestStore. Its retained ACTIVE phase is historical metadata; normal live shutdown still writes CLOSED through the live owned writer. The proposed [recovery-close v1 contract](contracts/recovery-close-v1.md) supplies the terminal recovery representation required before a successor claim. RecoveryCloseStore privately publishes a bounded no-replace fsynced epoch sidecar only after exact fencing and launch-journal CLOSED. It binds intent/manifest, immutable journal prefix/removals/close operation, clock/host anchor, compiled source and actual executable hash. Every uncertain publication boundary blocks replacement. Missing pre-bootstrap inventory remains unavailable rather than inventing provenance.

Read validates current durable artifacts and allows later journal appends only with the captured closed prefix unchanged. The offline rateguard_recovery_inspect tool requires exclusive ownership and grants no serving/reset authority. Native acceptance additionally requires exact CID absence/domain reconciliation and lifecycle observations. Disposable-QEMU tooling is preparatory: its package inputs, source bundle, event export and actual reboot execution remain required. Forty portable runtime-tool tests establish fixture logic only. No actual reboot, strict numerical campaign or release acceptance is inferred.

### 29.2 Constrained coordinator deployment

The proposed coordinator placement is a dedicated same-profile container, specified in [production launch v1](contracts/production-launch-v1.md#constrained-supervisor-placement-proposed-qualification-change). `tools/runtime/supervisor_container.py` owns bounded host-side registration/Create/Start observation and exact-container cleanup; native `RuntimeOwner` remains the sole owner of the global flock and all successor authorization. Coordinator labels are disjoint from epoch spender labels, so it cannot contaminate the complete participant inventory. Worker-to-coordinator native authentication remains unchanged.

The runtime image resolves ELF dependencies of both role binaries and native tools, including the separately mounted hash-pinned supervisor. A wrapper transport result cannot substitute for the coordinator container's actual terminal state/exit code, and wrapper cleanup cannot substitute for native epoch fencing. Runtime, crash and controlled-reboot harnesses must use this same placement. The change is not accepted until exact-source native tests establish successful authenticated startup, workload execution and required closure/recovery behavior.


## 30. Complete replay and independent runtime evidence — revision 20

The review implementation of [offered replay v2](contracts/offered-replay-v2.md) supplies the RG-011B/FR-011/012 offline functional boundary. `validate()` checks complete schema-v2 input before output; `replay()` owns isolated per-policy bucket dictionaries and independent integer arithmetic; `compare()` owns verified per-tenant summaries and first divergence; the CLI owns bounded regular-file input and atomic create-only publication. These are single-process Python functions, with no shared production quota state or production arithmetic imports. Schema-v1 API compatibility is explicitly incomplete provenance and unavailable through the product CLI. Source presence and synthetic tests are not Release B acceptance or runtime safety evidence.

The runtime checker separates supplied integer-time oracle results from D4-qualified runtime conclusions. `IncompleteEvidence` produces UNKNOWN/nonzero for missing files, producer seals, reserved gaps, truncated journal or absent/mismatched clock provenance. Semantic contradictions, forged participant ownership and verified quota violations remain FAIL. Both outcomes block acceptance. Pure `evaluate()` cannot claim runtime safety; runtime CLI qualification additionally joins the frozen launch plan and native CLOSED manifest, epoch/authority/policy, exact participant roster, every participant clock and producer ownership. Source-bound observation joins cross-check offered/delivered attempt inventories, stage order and terminal outcomes. These checks establish internal consistency of recorded artifacts, not authenticity against a malicious host.

PRD8 and SRD5 are unchanged. Native exact-source qualification, full runtime fault/retention checks, numerical release gates and controlled reboot remain required. Historical component and synthetic fixture passes do not close those integration gates.

### 30.1 Admission measurement ownership

`SampleAdapter` owns an immutable internal `AdmissionMeasurement`: actual handler-entry monotonic receipt, first terminal admission time and admission outcome. Validated ALLOW freezes this value at the same timestamp as Stage4 Received, before forwarding/backend work. Later backend failure cannot rewrite the admission observation or refund quota. `AdapterResult` retains the separate final forwarding/backend outcome. `WorkTrace` publishes the first-terminal measurement marker and both outcomes; missing measurement invalidates a correctness run rather than substituting handler-return latency. The independent checker joins these fields to owned stages and checks exact Stage4 time for the new marker. Historical handler-return measurements remain explicitly unqualified for exact decision latency. No wire field, security check or forwarding CAS is changed by this measurement interface.

### 30.2 Selected service-capacity protocol

The principal review selects [service capacity measurement v1](contracts/service-capacity-knee-v1.md) as the concrete empirical method for SRD NFR-002's prerequisite. This resolves an implementation-method choice, without changing the product contract. `CapacityRunner` reuses the native lifecycle through a bounded internal schedule seam; the ordinary workload CLI stays frozen. The offline qualifier independently rechecks raw correctness inputs and first-terminal observations. The service campaign may consume only source/image/actual-host/instrumentation/schedule-matched recalculated evidence, with subsequent byte/provenance drift checks. Missing, unbracketed or invalid evidence keeps the service claim blocked. This method has not been measured on the native target; it is not a claim that the knee or any release gate has passed.

### 30.3 Runtime export retention

[Runtime retention v1](contracts/runtime-history-retention-v1.md) specifies the concrete `RuntimeExportRegistry`, `RuntimeExportRun` and collector `RuntimeRetentionSession` boundaries. Registry/index access and run guards use bounded exclusive file locks; paths and file identities are checked through no-follow descriptors. Startup cleanup precedes traffic. Native CLOSED plus normal cleanup permits finalization; uncertain cleanup cannot. Errors block tool acceptance and remain observable. Only finalized exact local export files expire after seven days; published versioned artifacts and live recovery state are excluded. Unfinalized crash recovery and other exporters remain explicit acceptance gaps rather than guessed deletion authority.


## 31. Operational fault barriers and credential replacement — revision 21

This section records the concrete candidate interfaces on `feature/complete-release-a`. PRD8/SRD5 remain binding. Selected normal native tests and scoped operational evidence exist; complete final-source sanitizer, correctness, reboot and release qualification remain required.

| Type / proposed or candidate path | Ownership, contract and evidence boundary |
| --- | --- |
| `ConfirmedForwardedCounter`, `src/runtime/forwarded_barrier.h` | One immutable-epoch adapter owns an atomic counter. Only terminal `AdapterOutcome::Forwarded` increments it; generated, scheduled, rejected and attempted calls cannot. Checked cap1,000,000; overflow drains with finite `confirmed_forwarded_capacity`. This proves backend completion, not complete quota-history integrity. |
| `ObserveConfirmedForwarded`, same header | Single supervisor thread owns the optional emitted-epoch cache. Called after authenticated READY and native process checks. Exact roster adapter, ACTIVE state, epoch, digest, participant, healthy clock and common provenance are mandatory. Emits at most one current-epoch marker; malformed/uncertain proof fails. |
| `tools/runtime/faults.py --after-forwarded` | Host orchestrator joins ACTIVE→workload-start→native marker→host receipt→SIGKILL start/end timestamps on the verified common clock. It validates this chain before issuing SIGKILL and requires known native exit afterwards. It tests post-forward containment only: it cannot claim the killed replica served the observed request, lost-ACK injection, or complete post-crash admission history. |
| `AuthorityDrainStatus`, `src/authority/authority_engine.h` | Authority owns one atomically latched first-cause word. Reason, witness code, commitment, local stage and saturated250μs phase buckets are read-only bounded diagnostics. Later failures cannot overwrite the first. Wire failure remains two bytes; no retry, debit, refund, deadline or serving fence changes. |
| `credential_rotation_contract.h` / `credential_rotation_probe.cpp` | Linux test tool uses production peer verification for fresh-current-credential INVALID_ARGUMENT controls. Old credential rejection requires a currently valid old client chain, different roots, verified current server, actual client Certificate transmission and an allowlisted fatal certificate alert. Reset, timeout, expiry and generic RPC failure cannot pass. No enforcement helper is replaced by the probe. |

The probe has two2s positive RPC controls around a3s negative TLS observation, bounded by a10s orchestration budget. IDs are fresh, distinct and nonzero. Invalid operation controls cannot mutate quota. A dedicated20-offer successor smoke trace alone has a15s leading offset, permitting the observation before its first offer; performance/service traces retain their frozen arrivals and50ms caller/20ms dependency deadlines. The successor must remain ACTIVE with unchanged pinned server, common clock, epoch/policy, source/image/tool hashes and journal prefix. Missing evidence is UNKNOWN. Credentials, private keys, arbitrary exceptions and private paths do not enter exported diagnostics.

The image/bundle/reboot tool inventory includes the byte-pinned `credential_rotation` executable. Local filesystem atomicity and a successful negative TLS observation do not establish production PKI, durable exact post-crash credits, cross-epoch bounds or transparent failover.

Actual diagnostic run49070774405 at1ec9297 observed all three post-forward authority/witness/replica containment cases PASS with known native exits and completed wrapper cleanup. Its admission-history verdict is UNKNOWN, lost-ACK and performance acceptance NOT_EVALUATED. Controlled VM run49070660365 stopped at transfer (`guest_extract_image_load_failed`); reboot and credential rotation remain unverified. Eight witness workers did not fix the stress failure, so four remains the selected baseline pending a measured change. No story or numerical release gate closes from these observations.


### 31.1 Fresh delegated journal ownership and finite failure evidence

`IWitnessArtifactOwner::DuplicateVerifiedEpochFd(epoch,digest)` requires fresh ownership validation before returning a duplicate. Its default calls `ValidateOwnership` then `DuplicateEpochFd`, preserving existing implementations. `DelegatedWitnessOwner` overrides it with its existing freshly validating duplicate operation. This avoids two identical validations within a single delegated path-check; it does not cache process identity or remove the before-write/after-sync path checks. Native-root ownership validation is unchanged. Descriptor/inode/mode/domain/digest and journal integrity checks remain mandatory.

`JournalWriter` owns an immutable atomic first-drain diagnostic (finite stage/error). `WitnessStateMachine` and `SupervisorWitness` expose read-only getters; role status and supervisor projection emit only bounded integer fields. This is evidence of a local failure path, not durability proof. Original writer deadlines, fsync-before-ACK, uncertain-result drain and UNKNOWN acknowledgment semantics remain unchanged. Candidate regression tests verify default-interface compatibility, fresh proof counts, invalidation after write and first-cause retention. Native qualification of this candidate is required; no speedup is asserted.

The correctness CLI uses `--target-decisions`, retaining `--target-commits` as an alias. Both mean independently validated journal transitions: ALLOW and LIMITED count, offers/errors/misses do not. Additive outcome/tenant/replica coverage is disclosed separately from its numerical count and remaining mutation/boundary evidence. The original100k-offer/5000checks/s stress trace,12-epoch ceiling and million-decision gate are unchanged.


## 32. Caller expiry versus committed-ledger finalization — revision 22

**Selected design correction; implementation and qualification pending.** Binding sources are unchanged: SRD FR-006 requires no precommit charge and retention of committed/unresolved results after expiry; FR-010/NFR-008 require bounded waits/resources; D5 ends an epoch on authority/identity/state-integrity failure; D6 caps the replica’s authority wait at20ms or its remaining caller budget. SRD does not require an already committed authority ledger operation to abandon verification when the client stops waiting. This section supersedes any earlier wording that couples postcommit witness verification to caller cancellation/expiry. It aligns §25 with §16’s already separate bounded persistence completion. It does not add a strict retry, refund, new payload or usable late ALLOW.

1. **Original eligibility remains binding.** Preserve the original caller monotonic deadline and cancellation token throughout. After witness Validate, recheck caller expiry/cancellation, epoch, exact tenant reservation/version and verified clock under state protection before the logical transition. If expired, do not mutate quota. Never retimestamp the immutable commit or reuse a request as a new attempt.
2. **Single finalization budget.** At the protected final clock/eligibility sample immediately before primitive state publication, checked-add20,000,000ns to create one authority-owned absolute finalization deadline. Overflow fails before debit. This fixed deadline covers commit encoding, IPC, all fresh peer proofs, independent witness validation, write/fsync and receipt verification. Local dispatch may only shorten it via the existing20ms call cap; it must never renew it, retry Commit or substitute a new transaction.
3. **Cancellation and synchronization.** Caller cancellation stops caller waiting/forwarding, not ledger finalization. Internal finalization does not reuse the caller cancellation token. Epoch shutdown and identity/clock failures remain fail-closed through gate/provenance checks and the finite budget. Hold the logical tenant busy reservation, exact uncertain commit, reserved event and CommitLease until verified completion or drain; hold no tenant mutex over IPC/I/O. Same-tenant successors cannot pass an unfinished transition. A bounded server handler can outlive a cancelled client RPC; replica’s outbound wait remains≤min(20ms,original remaining caller budget), adapter deadline remains50ms.
4. **Known matching completion.** Only an exact durable receipt matching epoch/tenant/version/fingerprint/payload/index, with fresh valid peer/clock proofs and a healthy published event, resolves the uncertain commit. While retaining the tenant reservation and CommitLease, sample/check original caller eligibility again, then clear the resolved uncertain record and release the reservation. If expired/cancelled, return the internal Deadline/Cancelled error with Committed accounting; never return a StrictDecision/ALLOW or authorize forwarding. An external replica that already timed out still has Possible commitment; it cannot infer the server’s later knowledge. Caller expiry alone does not corrupt known state or force an epoch drain. Inactive epoch, real witness failure, mismatched receipt, failed event/provenance or exhausted finalization budget retains existing fail-closed/draining behavior.
5. **Precommit permit cleanup.** A known permit abandoned before debit is aborted exactly once under one separately sampled, checked20ms authority-owned cleanup deadline, independent of caller cancellation. An uncertain Validate result can use one identical Validate to recover its permit and Abort it, sharing this SAME cleanup deadline for both calls. It cannot reset20ms per operation. Any unresolved reservation ownership, invalid proof, overflow or cleanup expiry drains. Cleanup never charges, refunds or authorizes forwarding. Known ordinary Busy/ResourceLimit outcomes retain their existing overload mapping.
6. **Required evidence.** Test expiry/cancellation before commit (zero debit), after commit with matching durable ACK (retained debit, no ALLOW, known state), late peer proof within internal budget, same-tenant exclusion through finalization, fixed nonrenewed deadlines, overflow rejection, lost/mismatched ACK and internal-budget exhaustion (uncertain/drain), exact shared-budget permit cleanup, event/clock/gate failure, and original late-forward rejection. Re-run unchanged stress and every retained clean/SAN/source qualification. This is a requirements-grounded design correction, not a claim of measured root cause, throughput or release acceptance.

**Review disposition:** Principal implementation review identified the old deadline coupling; independent test review approved the refinement under the six constraints above. Native stage10/OwnershipFailure does not by itself prove DeadlineExpired or a changed PID: that observation remains insufficient to assign the exact probe cause. This correction is justified by the explicit deadline contract and covered failure path, not by a fabricated diagnosis.


### 32.1 Disposable guest image-store compatibility

Controlled fixture provisioning selects the classic `overlay2` Docker image store explicitly before the owned guest daemon starts, and verifies the effective backend before image transfer and after reboot. This is a fixture operating assumption, not an authorization to modify host Docker or an existing external daemon. The current bundle contract pins the legacy configuration-digest image ID; it does not translate an OCI manifest/index ID into that identity or accept a tag in place of the exact digest.

Run49124543728 reached successful image load then failed the exact image-identity step. [Docker documents](https://docs.docker.com/engine/storage/containerd/) the containerd store default for fresh29 installations; [Docker’s maintainer explanation](https://github.com/docker/cli/issues/6670) describes differing image identifiers when loading legacy images into that store. The observed failure is consistent with this compatibility issue; its original report alone does not expose the old backend or actual returned identifier. The selected correction pins and verifies a compatible fixture backend while retaining all existing source/image/tool equality checks. Backend mismatch is unavailable/UNKNOWN, never a reason to substitute an image ID. Native verification remains required.


### 32.2 Caller uncertainty and producer completeness

A replica’s `Possible` response describes what its caller knows; it does not alone mean an event is missing. If the replica publishes its actual terminal dependency/error response with a valid event timestamp, that producer can seal structurally complete. At quiescence, the independent checker must still reconcile the complete authority history, witness journal, replica response and adapter receipt. A committed-but-unforwarded attempt remains charged. Missing authority/receipt/response evidence, abandoned slots, unsealed producer or publication/clock failure remains UNKNOWN or a semantic FAIL; it cannot qualify through this distinction. No incomplete-producer/checksum/forwarding predicate is relaxed.

The native first100k stress run atd3bbfea reached ACTIVE→workload→CLOSED/nativeexit0 after the finalization correction, but its independent history was UNKNOWN for an incomplete producer. Thus no campaign decisions were accepted. Source review found the replica previously latched incompleteness solely from caller commitment Possible even when it published its error event; the candidate removes only that false implication. Real mTLS regression tests must distinguish a complete recorded lost response from a genuinely missing response event. Bounded producer diagnostics and preserved raw synthetic histories identify other owners’ actual evidence gaps without fabricating completion.


### 32.3 Persistence completion versus caller-response authorization

Clarification selected after independent source review: the fixed authority-owned20ms completion budget ends only after matching receipt verification plus fresh trusted completion-clock/provenance, healthy commit-event, gate and drain checks. Sample and validate this completion evidence BEFORE the optional post-ACK caller-response eligibility/authentication callback. Retain the tenant reservation, uncertain record and CommitLease through that callback. Then sample a separate trusted response clock, require nonrollback relative to verified completion and recheck gate/drain/authorization. Caller-response work cannot renew the finished persistence budget and must not retroactively label known durable completion uncertain solely because response processing took time. It remains subject to the original caller deadline/cancellation; no late ALLOW is usable. Missing/expired completion evidence before the callback, receipt mismatch, clock/provenance failure, inactive gate or nonexpiry authorization failure retains fail-closed/draining behavior. No IPC/writer deadline, transport retry or wire schema changes.

Required controls: a post-ACK eligibility callback advancing time beyond the internal budget after verified completion can produce a Committed deadline/cancelled result without ALLOW or refund; a completion-clock sample at the same deadline BEFORE that callback still fails/drains. Response-clock rollback or provenance failure still drains. The observed run does not prove the callback caused its overrun; this correction aligns the measured budget boundary with its documented scope.


### 32.4 Conservative RPC deadline conversion

The workload’s original monotonic deadline remains `epoch_start + scheduled_arrival + deadline_duration`; actual receipt, response or commit time cannot move it. Independent review found that sampling monotonic time before wall time for outbound conversion, or wall time before monotonic time for inbound conversion, can add the sampling gap to the allowed interval. Selected correction: for monotonic→wall conversion sample wall first then monotonic; for wall→monotonic conversion sample monotonic first then wall. Compute remaining time only from that conservative pair, reject expired/overflowed values, retain the20ms internal wait cap and never reset the original deadline across hops. Certificate validity still uses its trusted UTC checks; these changes confer no permission to supply client-controlled enforcement timestamps.

The strict checker retains its exact original-deadline predicate. Native run49197353613/de95e1f completed the stress lifecycle but FAILED that predicate; no safety or benchmark gate passed. A read-only retained-artifact counterexample and deterministic positive sampling-gap tests are required alongside fresh native histories before claiming this correction resolves the observed failure. Read ordering alone does not establish arbitrary cross-clock slew or gRPC rounding bounds; any remaining uncertainty must be measured/reported, not hidden with a deadline tolerance.


### 32.5 Original deadline across trusted one-VM RPC hops

**Accepted pre-release v1 engineering decision; PRD8/SRD5 unchanged.** Add a presence-bearing `uint64 caller_deadline_mono_ns` at a verified unused field number in the shared admission/strict-check request. It is the original caller's absolute deadline in the epoch's verified common CLOCK_MONOTONIC namespace, not a caller-supplied refill or commit timestamp. Registered adapter code binds it from the immutable trusted attempt deadline. It cannot select tenant identity, cost, policy, mode or accounting time.

After authentication and normal shape/binding checks, missing/zero is INVALID_ARGUMENT without quota mutation; no legacy fallback reconstructs a weaker bound. This deliberately strengthens the unreleased v1 semantic contract: old clients missing the field fail closed, while existing field numbers retain meaning. Update fixtures and wire-contract evidence explicitly. The replica uses min(original typed deadline, conservative transport deadline, checked20ms authority-wait cap), and forwards the original typed bound unchanged; shorter effective caps remain internal. The authority repeats that minimum before the existing engine eligibility check. A future/MAX value cannot bypass transport/D6 caps; an expired value cannot charge. Malformed/duplicate wire semantics follow protobuf validation and payload limits; unregistered principals and foreign epochs remain rejected. Independently verified common-clock provenance and epoch readiness are prerequisites; this does not add cross-host enforcement.

The engine still samples server CLOCK_MONOTONIC for refill and the actual logical transition. It never derives accounting time from this field. Transport rounding, scheduling, clock-conversion gaps or a late response cannot move the immutable typed original deadline forward. Client20ms wait/adapter50ms, retries, refund and forwarding rules remain unchanged. New tests must cover missing/zero/expired/MAX bounds, shorter transport cap, unchanged propagation across both hops, deliberate transport-deadline extension, exact expiry equality, unknown identity/epoch, late results and original frozen-workload reconciliation. No epsilon is added to the checker.


Deployment compatibility for §32.5: protobuf field addition is binary-readable but not semantically compatible with legacy servers that ignore it. Activate only a newly fenced epoch whose registered participants all use the new exact source/image and byte-pinned tools. Mixed/legacy serving cannot qualify readiness. Absence/zero rejection and unchanged propagation are required independent tests; rollout cannot silently rely on older transport-only enforcement.


## 33. Timeout-only accounting resolution — revision24

Selected candidate implementation; native qualification remains pending. PRD8/SRD5 unchanged. FR-006 permits committed/unresolved caller results; D5/FR-008/022 require drain on authority/identity/integrity failure. This section supersedes unconditional postcommit-timeout drain ONLY under the proof below. Existing accounting-only QueryAck/Reconcile never authorizes serving or reopening DRAINING.

Original Commit completion and replica authority wait remain20ms (the latter capped by original caller budget); adapter deadline remains50ms. A positively classified local DeadlineExpired with Possible commitment may enter ONE separate accounting-only operation under fresh checked absolute Now+20ms. Total server bookkeeping may outlive the client. This does not renew Commit or extend caller waiting. Generic OwnershipFailure/stage10, missing classification, actual identity/integrity/clock failure, overflow, shutdown or an already-draining epoch cannot qualify.

Retain exact immutable commit, permit/token, tenant busy reservation and CommitLease through resolution; no same-tenant successor, authority mutex over IPC, Commit retry, loop, new sequence/attempt, refund or reclamation. Existing bounded pending/tenant caps apply; at most one resolution per transition.

NEW read-only ResolveTimedOutCommit(permit_token,immutable commit,cleanup_deadline) is distinct from QueryAck. Fresh UID/PID/start/epoch/common-clock checks apply before/after IPC. In existing permit→state lock order, require exact committed permit/fingerprint/payload/receipt, no committing/pending/append, exact last transition/version, expected image==commit.after and matching new_state_hash, exact Durable writer ACK, and writer+state non-draining through final proof check. It must never append, apply, repair, replay or clear drain. Durable ACK alone, pending publication, newer/different image or any draining object cannot return ContinuityConfirmed.

Only fresh exact ContinuityConfirmed permits authority to recheck its unchanged poststate/hash, clock, epoch and gate, clear uncertain bookkeeping and release busy/lease. The original attempt returns Committed timeout/dependency error NEVER StrictDecision/ALLOW, even if caller deadline remains future. Later NEW attempts can proceed. Unknown/NotFound, stale or missing proof, mismatch, identity/clock/I/O failure, cleanup expiry or any drain takes the existing fail-closed epoch-drain path. No already-drained object resumes.

Independent tests must reject Durable-before-image-publication and Durable-while-draining, preserve one debit/version and original failed response, block same-tenant successors through proof, enforce one nonrenewed cleanup budget and no Commit retry, reject forged/missing proof and non-timeout identity reasons, and cover overflow/shutdown. Require fresh fenced same-source/image participants, updated wire/decoder contracts, normal/SAN/native tests and unchanged original-deadline/numerical gates. Bounded model evidence is not a universal proof. No new release acceptance is claimed.


### 33.1 Independent adapter-error receipt ordering

An adapter terminal UNAVAILABLE may record its own transport/deadline failure before replica completion. It is not receipt of the later replica result. For that error only, the history checker does not infer Responded→Received causality. Known ALLOW/LIMITED receipts still require matching ordered commit/response. A replica deadline error (Responded outcome7) is independently terminal and may precede the authority's no-charge abort or commit under the original caller deadline; only this proven error path removes the inferred authority-to-replica causal edge. Known ALLOW/LIMITED responses remain ordered after the exact matching journal-backed decision. Offer-before-all, forwarding/completion order, original commit/forward deadlines, complete evidence and conservation remain enforced. An error never permits forwarding and remains outside the timely terminal-response numerator. This narrow correction follows the retained artifact diagnostic50874788066, not a performance result.


## 34. Bounded immutable certificate facts — revision 25

Selected implementation design; native qualification and system performance measurements are separate acceptance work. `PeerAuthenticator` may receive an optional noncopyable `RpcPeerCertificateMemo`. Default calls still perform full validation. The authority creates one memo per synchronous RPC only after its existing 1,024 in-flight admission cap and deadline validation. Initial authentication remains unchanged. The first eligibility boundary also performs full authentication and may seal immutable facts only after successful certificate pin and fresh time-validity checks.

Reuse requires the same retained immutable registry object, exact current URI bytes, full current PEM bytes and registered role. Every boundary still checks the current authenticated context, TLS transport, property uniqueness and bounds, registered principal, fresh trusted UTC health/time, root and leaf validity, current authorization equality, cancellation, and deadlines. Changed inputs undergo full validation and cannot replace the original memo. A memo is never an authentication, authorization or admission decision. It is not shared between requests or used to resume a failed epoch.

The private immutable record owns its bytes and registry lifetime; there is no global lookup cache, eviction policy or provider-supplied digest. At most 65,792 bytes of URI/PEM content per admitted RPC, or 67,371,008 bytes across 1,024 holders, plus bounded object/allocator overhead, are possible under existing limits. The synchronous eligibility callbacks use one request-owned memo without concurrent mutation. All original clock, identity, validity and no-late-forwarding rules remain binding. Tests must cover expiry/trust loss between checks, changed or ambiguous contexts, NUL/trailing PEM, equivalent PEM fallback, destroyed context storage, foreign registry snapshots and independent concurrent RPC ownership. Parser work reduction is a design expectation, not a measured latency or capacity result.

### 34.1 Correctness evidence counters

`strict_decisions` counts only independently reconciled ALLOW/LIMITED journal transitions. `authority_terminal_events` counts every recorded authority terminal event; `authority_terminal_errors` separately counts non-ALLOW/LIMITED authority outcomes. A no-charge error cannot increase validated decisions. For ten offered attempts with nine journal transitions and one authority error, these counters are nine, ten and one. The existing campaign equality and million-validated-decision target remain unchanged. These counters do not satisfy the separate timely-response or performance gates.
