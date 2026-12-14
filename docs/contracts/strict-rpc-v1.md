# Authenticated strict RPC contract v1

**Status:** Proposed pre-release contract revision2; sources PRD8/SRD5 and LLD23§32. Prior [RG008-B component evidence](../evidence/RG-008-B.md) predates the mandatory deadline field and does not qualify this revision. This does not establish deployment, forwarding or release acceptance.

## Interfaces and trust

AuthorityService implements StrictCheck over the real engine and witness port. Its registry must match the engine epoch, authority incarnation and policy digest. Only registered replicas with the configured tenant/operation permission may call. AcquireCredit is non-mutating and unavailable in this release.

AdmissionService authenticates adapters through the existing PeerAuthenticator/AuthorizationResolver. It binds its authority client, gate, shared-clock provenance and Replica event producer to the registry and fixed slot/incarnation. Producer index equals registered replica slot. Neither service activates or resets an epoch.

GrpcAuthorityClient invokes the existing pinned client once. Only it creates an opaque ValidatedAuthorityDecision after checking transport success, current credentials and exact epoch/digest/mode/attempt/outcome/retry fields. Admission verifies the returned proof belongs to its current operation. Cost comes from policy; caller headers, costs or timestamps cannot increase allowance.

## Timing and outcomes

External calls supply ICommitEligibility to CheckTrusted. It rechecks authorization, certificate validity, cancellation and actual RPC deadline after witness validation and immediately before mutation. Failure aborts the precommit permit without a debit.

Trusted integer deadline conversion caps authority waits at20ms and remaining caller budget. Early dependency/capacity responses bind to the server registry and use explicit UNAVAILABLE/OVERLOADED with gRPC OK. Invalid, unauthenticated and unauthorized requests retain their distinct transport statuses. Unknown, malformed or late post-dispatch results remain conservatively Possible; they never authorize forwarding or a refund.

PrepareConnection establishes the unchanged URI/pin-verified TLS transport under a separate finite startup deadline, checking credentials before and after connection. It issues no quota RPC or application retry and is neither epoch readiness nor forwarding permission. Runtime startup must prepare connections before timed admission traffic. The20ms enforcement bound remains unchanged.

## Resources and history

ConfigureStrictRpcServerLimits sets16KiB send/receive limits and1024 streams per connection. Admission separately caps pending authority checks at1024; full deployment resource qualification remains open.

Admission reserves its Replica Responded event before dispatch, without duplicating Authority StrictDecision events. Failed publication prevents ALLOW. A published caller-uncertain error is recorded history, not inherently incomplete; complete authority/journal/receipt reconciliation is still mandatory. Missing or failed publication remains incomplete. Serialized finalization requires a non-Active gate and zero handlers; SealedIncomplete differs from recorder failure.

## Verification boundary

Tests use actual mTLS and generated RPC services with actual policy, gate, engine, state machine and durable journal. A direct witness adapter exists only in the fixture; production retains the previously verified authenticated supervisor socket. Tests cover ALLOW/LIMITED/refill, authorization and malformed selectors, precommit expiry/deadline aborts, non-charging connection setup and a durable-but-late upstream result.

Adapter/backend forwarding, Docker activation/positive fencing, complete runtime provenance/oracle joins, million-attempt safety, numerical benchmarks and Release B/C remain pending. Final PR13 to main stays unmerged.


## Original deadline revision2

CheckAdmissionRequest field6 is presence-bearing uint64 caller_deadline_mono_ns, shared with StrictCheck. It contains the original absolute CLOCK_MONOTONIC deadline in the verified epoch namespace. Registered adapter code sets it from its immutable trusted attempt; upstream overrides are ignored. The replica forwards it unchanged. Each receiver takes min(original, conservative transport budget, checked Now+20ms where D6 applies). Missing/zero is INVALID_ARGUMENT without mutation; expired before commit is DEADLINE_EXCEEDED/NotCommitted. Future/MAX input cannot bypass transport/D6, select identity/cost, or supply refill/commit time. Server CLOCK_MONOTONIC remains the accounting source.

This unreleased semantic change rejects legacy missing-field clients and requires all new exact-source/image participants in a positively fenced fresh epoch. Older servers ignoring the field cannot serve a qualified mixed deployment. Keep existing16KiB/1024 limits, mTLS/epoch authorization, no strict retry/refund, explicit outcomes and timely-forwarding checks. The strict original-deadline checker is unchanged; no epsilon or receipt-based extension is permitted. Native normal/SAN, wire fixtures, missing/zero/expired/MAX and deliberately extended transport-deadline tests must qualify this revision.
