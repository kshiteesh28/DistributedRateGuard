# Docker epoch process binding v1

**Status:** Component source; qualification is recorded separately in [RG006-J evidence](../evidence/RG-006-J.md). No production activation or successor authorization is conferred.

## Purpose and binding

This connects EpochGate's `IProcessController` to the qualified `IRecoveryProcessController`; those remain distinct ports. Supporting requirements are PRD-007/024/025, FR-001/007/008/022 and AT-08/09/28. Component tests support these obligations without closing full RG006 or Release A.

`CreateDockerEpochBinding(BootstrapStore&, IClock&, IRecoveryProcessController&, const atomic_bool&)` obtains the candidate only from the store's durable `ReadyCandidate()`, crosschecks Snapshot's exact candidate/domain and verifies clock provenance and cancellation. Invalid, incomplete, recovery-required, lost-owner, uncertain or tampered storage cannot yield a binding. `DockerEpochBinding` has no public constructor; it owns the immutable candidate and bridge. Store, clock, recovery controller and cancellation flag must outlive the binding and its gate.

Use the qualified Linux controller factory for native evidence. An injected interface implementation is trusted internal test/configuration code, not a self-authenticating proof of native or global-host qualification.

## Inspection and stopping

Each operation accepts only a participant byte-for-byte equal to a captured roster member, including role, slot, incarnation, full container ID, PID/start ticks and clock. Membership lookup is bounded by the existing1,024-participant limit. Target conversion includes captured domain, epoch, authority incarnation and policy digest; no names or prefixes are used.

Inspect checks healthy matching clock and durable store/candidate before dispatch and again afterward. Its deadline is5s; stop uses15s; existing deadline helpers enforce the30s maximum. Results after cancellation, unhealthy/mismatched/backwards clock or deadline expiry are unavailable.

Running requires exact CID, labels, restart disabled, Running state with the expected engine PID and complete native live identity/start/clock evidence. Exited requires Exited state, PID0, Running/Restarting false, exact labels/CID, restart disabled and `RuntimeAndRecordedProcessAbsent` evidence. Recorded absence has no rereadable target clock: require its actual absent shape, zero start/state and a qualified observer namespace. Zombie,404, Unknown, pending-target-only evidence and missing/malformed evidence cannot become exit.

RequestStop attempts a known captured target even if its bootstrap store has become unavailable; loss of readiness must not obstruct draining. Clock/deadline/cancellation guards still apply. It makes one delegate call, checks the exact operation ACK and never promotes ACK to exit. Every delegate failure remains unavailable and potentially uncertain; the legacy port loses finer dispatch certainty, so callers must not infer that no request was sent. No automatic retry, polling or reconciliation is hidden in the bridge.

## Composition, ownership and locking

Construct the binding before `EpochGate::Create(binding.candidate(), binding.controller())` and retain it until all gate calls finish. The bridge owns no mutable participant registry or private lock. Underlying store/controller synchronize their own bounded state; EpochGate already performs controller I/O outside its phase mutex. Local gate leases and drain ordering remain unchanged.

Gate activation is a local phase transition after exact running evidence; it does not perform authenticated service activation, policy/witness readiness or durable ManifestStore ACTIVE publication. Gate closure remains local and cannot join outstanding Create/Start operations, exclude an external restart, prove global placement, or issue fenced-successor authority.

## Native fixture and acceptance boundary

The Python qualification harness imports existing bounded clock/API/image/process helpers and adds a bounded, duplicate-safe selected profile read alongside the sparse identity projection. It creates four constrained nonserving synthetic containers and completes every start before invoking the native probe. Each role has a distinct CID/PID. The probe performs no Create/Start: it persists observed identities, obtains the binding, calls one Activate→BeginDrain→FenceAndClose, and independently verifies exact recorded-target exits. No stop retry is added. Bootstrap files in this fixture are created after the
harness starts the synthetic processes; it therefore does not test the required
production durable-plan-before-Start sequence.

Evidence must include the actual API/Engine, image ID/digest, shared clock and observer PID namespace, constrained runtime profile, all six positive native checks, independent terminal verification and exact owned cleanup. Any mismatch, unknown result or failed cleanup fails qualification. Fixture CLOSED means only this frozen owned fixture was observed stopped.

Production ContainerLauncher, durable Create/Start registration/joining, unresolved-Create recovery, complete global fencing/successor authorization, manifest ACTIVE/service-readiness integration and runtime quota evidence remain separate work. An empty inventory, stop ACK, timeout or point-in-time exit is never new-epoch permission.
