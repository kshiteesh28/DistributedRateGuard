# Authenticated strict RPC contract v1

**Status:** Qualified component design; sources PRD8/SRD5, LLD16 and [RG008-B evidence](../evidence/RG-008-B.md). This does not establish deployment, forwarding or release acceptance.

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

Admission reserves its Replica Responded event before dispatch, without duplicating Authority StrictDecision events. Failed publication prevents ALLOW. Possible commitment marks history incomplete. Serialized finalization requires a non-Active gate and zero handlers; SealedIncomplete differs from recorder failure.

## Verification boundary

Tests use actual mTLS and generated RPC services with actual policy, gate, engine, state machine and durable journal. A direct witness adapter exists only in the fixture; production retains the previously verified authenticated supervisor socket. Tests cover ALLOW/LIMITED/refill, authorization and malformed selectors, precommit expiry/deadline aborts, non-charging connection setup and a durable-but-late upstream result.

Adapter/backend forwarding, Docker activation/positive fencing, complete runtime provenance/oracle joins, million-attempt safety, numerical benchmarks and Release B/C remain pending. Final PR13 to main stays unmerged.
