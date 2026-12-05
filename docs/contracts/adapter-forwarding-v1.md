# Sample adapter forwarding contract v1

Status: component implementation; exact-source qualification is recorded in
[RG009-A evidence](../evidence/RG-009-A.md). This describes `adapter::SampleAdapter`,
`TrustedRequestContext`, `ForwardAttempt` and `backend::IProtectedBackend`. It claims
no HTTP listener, deployment, fencing or release acceptance.

## Requirement binding

Bindings below refer to [SRD](../SRD.md), §§3, 6–8.

| SRD binding | Concrete responsibility |
| --- | --- |
| FR-003; D9; AT-04 | Resolve trusted synthetic tenant/operation against registered adapter permissions; reject overrides and mixed registry proof. |
| FR-004; AT-05 | Carry only the configured tenant/cost; distinguish overload/dependency failure from quota denial. Tenant quota isolation remains a service responsibility. |
| FR-005; AT-06 | Validate decision mode, epoch, digest and attempt correlation; preserve optional LIMITED retry delay. |
| FR-006; AT-07 | Forward at most once on timely ALLOW; cancellation, expiry, transport loss and downstream error never imply refund. |
| FR-009; AT-10 | Adapter owns Received/Forwarded; backend owns Completed; incomplete histories remain explicit. |
| D6; AT-04/11 | Bound context maps, active handlers, RPC payload/wait and recorder capacity; reject exhaustion. |

SRD groups AT-05–07 and AT-08–11 into scenario rows. These are verification
obligations; full-story acceptance remains pending.

## Trusted embedding context

`SyntheticRequestContextResolver::Create(registry, adapter_uri, routes)` installs
an immutable server-side map. Each `SyntheticRoute::opaque_context` is an exact
synthetic subject-plus-configured-route key supplied by the trusted embedding
server. The embedding server must derive that key from trusted test configuration;
passing a raw client-controlled header as this key would violate the contract.
This component supplies neither public upstream authentication nor HTTP ingress.
`Resolve(opaque)` rejects unknown keys without insertion. Creation checks the
registered adapter role, known tenant/operation and immutable policy permission;
resolution rechecks permission. Cost comes exclusively from `OperationPolicy`.
No client cost, tenant override, timestamp or caller-provided mode is accepted.
Only the resolver constructs `TrustedRequestContext`, whose private payload owns
the exact `CertificateRegistry` and adapter URI. `Handle` requires pointer-identical
registry ownership and the configured local URI, then rechecks
permission and policy cost. Equal digests from separately loaded registries do
not make their context proofs interchangeable. Context copies retain ownership.

## Attempt identity and forwarding boundary

`SampleAdapter::Create` binds the pinned adapter-to-replica client, expected
replica slot/incarnation, epoch gate candidate, monotonic clock provenance and
Adapter producer epoch/digest. Attempt IDs encode a one-based adapter-participant
ordinal in the first eight bytes and a per-instance uint64 counter starting at
one in the last eight bytes, both big endian. The ordinal follows lexicographic
participant IDs in the gate inventory. Counter exhaustion ends admission.
Uniqueness depends on exactly one instance per configured adapter participant
per epoch. Startup enforcement and preventing same-epoch restart/reuse are
embedding/supervisor obligations; this class provides no process-wide registry,
durable counter, restart recovery or fencing proof.
`Handle` obtains a local gate commit lease and makes one pinned CheckAdmission
call. Transport success alone is insufficient. Decision validation checks mode,
epoch, digest, attempt ID, recognized outcome and retry-field shape. Peer/clock
guards, cancellation and both caller deadlines are checked before forwarding.
`ForwardAttempt::TryStart` changes Pending to ForwardStarted by one successful
CAS only when the sampled monotonic deadline is unexpired. An
ActiveTransitionGuard serializes the final clock/deadline/cancel checks and CAS
with BeginDrain for the expected active epoch. The guard is released before
publication or backend invocation; no RPC, I/O, callback or reentrant gate call
is permitted while it is held. Clocks in that scope must not reenter the gate.
The separate CommitLease remains held through the backend call. This local
boundary does not establish distributed fencing.
One `IProtectedBackend::Forward(context, id, MonoNanos deadline)` call is permitted.
No application retry or refund occurs. A committed but unforwarded ALLOW remains
charged; transport loss cannot authorize forwarding.

## Events and completion

The Adapter producer reserves Received capacity before the admission call.
Rejected or denied attempts create no synthetic Forwarded event. Only a validated
timely ALLOW obtains a Forwarded reservation. After the forwarding CAS, publishing
Forwarded must succeed before invoking the backend. Abandoned reservations or
publish failures make the correctness run incomplete rather than dropping gaps.
A process loss between this recorded boundary and the call requires incomplete
history treatment; Forwarded is not evidence of backend success.
`CountingBackend` is an in-process sample side effect: an atomic completion
counter. Its optional Backend producer checks owner, epoch and digest and reserves
capacity before incrementing. It rechecks clock/deadline immediately before the
increment and publishes Completed only after actual success. Backend failure
causes neither a retry nor a refund; recorder failure returns IncompleteHistory.

## Result mapping and lifecycle

`AdapterResult::http_status` is a suggested embedding response code, not a sent
HTTP response: Forwarded 200; Limited 429; Invalid 400; Unauthenticated 401;
Forbidden 403; DeadlineExceeded 504; Cancelled 499; BackendFailure 502; and
Unavailable, Overloaded or IncompleteHistory 503. Current RPC transport failures
normalize to Unavailable; they do not propagate peer transport status as 400/401.
LIMITED alone may carry `retry_delay_ns`; overload never becomes quota denial.

The embedding server stops ingress and quiesces handlers before finalization.
`SampleAdapter::SealEvents` refuses Active epochs or busy handlers, seals incomplete
when latched, and returns AlreadyFinalized on repetition. Quiesce and seal the
backend producer separately before export. Unsealed producers are incomplete;
finalization does not confirm old-process termination.

Context configuration permits at most 100,000 unique sorted routes, with each
key/tenant/operation/adapter URI bounded to 128 bytes. The adapter permits 1,024
active handlers. The pinned RPC client bounds send/receive messages to 16 KiB;
the public adapter call uses the remaining caller budget. The separate internal
authority RPC wait remains at most 20 ms, capped by that budget. The 20 ms cap
must not replace the caller's end-to-end deadline (50 ms in release workloads).
D6's tenant/replica caps remain policy/service obligations. Recorder plans are
finite, strictly below 1 GiB per run; exhausted partitions stop the run incomplete.
