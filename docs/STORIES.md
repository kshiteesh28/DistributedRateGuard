# Implementation stories

**Updated:** 2026-12-05 · **Status:** Foundation/security/history/lifecycle components are integrated on `feature/distributed-rateguard`; full runtime story acceptance remains pending. PR27/28 supply strict core/local IPC and authenticated service components; PR29 adds trusted adapter/backend forwarding. Full lifecycle, runtime provenance and release acceptance remain open. PR #13 is the final promotion to `main`. Earlier per-increment PR notes below record historical states.

Machine-readable handoff: [context blocks](context-blocks.json). Follow dependency IDs rather than numeric order. Release labels indicate the deliverable; independent oracle work precedes dependent correctness checks even when delivered with release B.

## RG-001

**Freeze wire contracts and build manifest** · Release A · Component accepted; merged to feature

Dependencies: none.

Freeze numbered v1 fields, enums, cost/operation binding, typed errors, and a C++20 target build lock before compiling services. Select compiler, CMake, library, model-tool, and Linux image versions by successfully configuring and building on the actual target environment; record exact versions and image digest rather than guessing or claiming an unbuilt lock is validated. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `proto/rateguard/v1/admission.proto`, `proto/rateguard/v1/authority.proto`, `CMakeLists.txt`, `build-lock.json`.

Classes: AdmissionService, AuthorityService.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-005, PRD-021, FR-005, FR-020.

Acceptance criteria: component PASS; see [RG-001 evidence](evidence/RG-001.md). Product/service integration remains assigned to later stories.

- **RG-001-AC01** — Golden protobuf/encoding fixtures reject unspecified enums, invalid widths and malformed payloads without quota mutation. Evidence: AT-04, AT-06.
- **RG-001-AC02** — Build manifest records exact tool/compiler/library versions and reproducible build commands; no runtime metric is claimed. Evidence: AT-13, AT-20.
- **RG-001-AC03** — Raw transport failure after dispatch carries Possible commitment; automatic strict retry/hedging is disabled. Evidence: AT-07.

## RG-002

**Implement immutable policy and checked arithmetic** · Release A · Component accepted; merged to feature

Dependencies: RG-001.

Preload finite immutable policy and integer state. Never insert unknown tenants. Use checked 128-bit refill and independent golden calculations. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `src/policy/policy_snapshot.h`, `src/policy/policy_loader.h`, `src/policy/canonical_codec.h`, `src/authority/bucket_math.h`.

Classes: PolicySnapshot, PolicyLoader, CanonicalPolicyCodec, BucketMath.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-001, PRD-002, PRD-003, FR-001, FR-002, FR-003.

Acceptance criteria: component PASS after corrected [run 43353832066](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/43353832066) and independent Tester review. See [RG-002 evidence](evidence/RG-002.md) and [scrum log](SCRUM-WORK-LOG.md). Runtime quota/identity/clock integration remains separately gated.

- **RG-002-AC01** — Canonical byte fixtures produce identical digests regardless of input map order; duplicate IDs and invalid policy bounds reject. Evidence: AT-01, AT-04.
- **RG-002-AC02** — At available=c*S admit; at c*S-1 limit. Maximum bounds, saturation, fractions and overflow fixtures agree with independent arithmetic. Evidence: AT-02, AT-03.
- **RG-002-AC03** — LIMITED advances refill accounting without cost debit; reject-all and double-debit mutations are detected. Evidence: AT-21.

## RG-003

**Implement shared clock provenance and commit timing** · Release A · Component verified; integration pending

Dependencies: RG-001.

Clock identity binds boot ID, time namespace and CLOCK_MONOTONIC. Client time and wall-clock TLS validity never create refill. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `src/platform/clock.h`, `src/platform/clock_linux.h`.

Classes: IClock, LinuxMonotonicClock.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-002, PRD-024, FR-001, FR-017.

Component evidence: [RG-003](https://github.com/kshiteesh28/DistributedRateGuard/blob/feature/RG-003-clock-provenance/docs/evidence/RG-003.md), head `2d55c6e032ae75947f045ac76ffa383b2b1dd9d8`, run 43355987772, independent acceptance. Full story is not Done.

| Deliverable | Status / owner |
| --- | --- |
| RG-003-A clock API/startup/sampling | Verified input for RG-006/007/008 development |
| RG-003-B participant topology | Pending RG-006; Master/Senior Dev |
| RG-003-C actual commit/deadline mapping | Pending RG-007/008; Senior Dev/Tester; AC02 |
| RG-003-D strict UNKNOWN evidence gate | Pending RG-011A with RG-005 completeness/runtime inputs; before RG-008 acceptance; AC03. RG-013 adds C credit/formal extensions |

Acceptance criteria (unchanged; disposition above):

- **RG-003-AC01** — Wrong namespace/boot/clock ID prevents readiness; backwards time or syscall failure stops transitions. Evidence: AT-01, AT-17.
- **RG-003-AC02** — Clock samples and ordered state transitions have an auditable linearization mapping; late responses cannot move timestamps. Evidence: AT-02, AT-07.
- **RG-003-AC03** — Unknown provenance yields UNKNOWN safety evidence rather than PASS. Evidence: AT-17.

## RG-004

**Implement mTLS identity and operation authorization** · Release A · RG-004-A/B1/B2/B3 implementation inputs accepted; full story in progress

Dependencies: RG-001, RG-002.

Validate role/SAN/EKU/expiry every RPC including reused channels. Bind peer to tenant/operation and derive cost from policy. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Implemented component paths on review branches: `include/rateguard/security/{peer_authenticator,authorization_resolver,client_call_guard,pinned_peer_rpc_client}.h` and corresponding `src/security/*.cpp`. Service/lifecycle integration remains pending.

Classes: PeerAuthenticator, AuthorizationResolver, ClientCallGuard, PinnedPeerRpcClient.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-008, PRD-024, FR-003.

Compatibility input **RG-004-A** is independently accepted in [PR #9](https://github.com/kshiteesh28/DistributedRateGuard/pull/9), head `f5b3e975225c869e4a9638af57ab9f7c8a06e546`, [run 43980308204](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/43980308204). Exact URI/leaf pin verification, real TLS rejection controls, compiled bypass detection and trusted UTC primitive passed. Docker observations matched under restricted permissions; [the record](evidence/RG-004-A/docker-time-43980308204.json) is capability evidence only. This initial compatibility slice alone does not provide registry, authorization or connection-expiry guards; B1/B2/B3 supply the scoped inputs below. Manifest binding and epoch/service integration remain open. All full-story acceptance criteria below remain unverified.

Registry input **RG-004-B1** is independently accepted in [PR #10](https://github.com/kshiteesh28/DistributedRateGuard/pull/10), head `6366df84903049fde3fd92243b3aa7bd06c43986`, [run 44016873892](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/44016873892). Both 21-test builds and targeted sanitizers passed; the independent suite detects a separately compiled root-pin bypass. [Evidence](evidence/RG-004-B1.md). This permits typed-registry/manifest development, not service activation or full authentication acceptance.

Peer/policy input **RG-004-B2** passed [run 44022842950](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/44022842950) and independent QA/senior review: actual TLS handler/spy/dispatch-expiry and isolated permission/pin controls, 25 tests twice and 9 security sanitizer checks. [Evidence](evidence/RG-004-B2.md). [PR #11](https://github.com/kshiteesh28/DistributedRateGuard/pull/11) is ready and unmerged after final run 44023785687 at `20210d5fbabcd891dbbb20ab89eca26f3a73a1db`; no implementation has been merged. Actual commit/forward, manifest/fencing and full service acceptance remain open; B3 supplies the client primitives described next.

Client input **RG-004-B3** passed [run 44128491936](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/44128491936) at `0a1b37b6147adb39c885459253d59c8561c9c5cc`; [PR #12](https://github.com/kshiteesh28/DistributedRateGuard/pull/12) is ready and unmerged. [Evidence](evidence/RG-004-B3.md) covers the sealed typed client, current root/own-client/server validity guards, pre-forward time/identity primitive, independent mTLS/mutation checks and native SDK resumption qualification. Production caching remains disabled. This is not actual ALLOW/forwarding, epoch lifecycle, provisioning or full-story acceptance.

Acceptance criteria (full integration not run):

- **RG-004-AC01** — Wrong principal/role/SAN/EKU and spoofed overrides reject without quota allocation. Evidence: AT-04.
- **RG-004-AC02** — Expired certificate on an existing connection is rejected; fenced new epoch is required for trust rotation. Evidence: AT-04, AT-14.
- **RG-004-AC03** — No private keys, full credentials or raw sensitive payloads appear in event/export fixtures. Evidence: AT-10, AT-13.

## RG-005

**Implement bounded events and incomplete-history accounting** · Release A · In progress

Dependencies: RG-001.

Reserve slots before commit. Published checksummed records and producer seals distinguish complete evidence from crash gaps. Run-wide cap is 1 GiB. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Component files include `src/events/` and `tools/history/`. See [RG-005 evidence](evidence/RG-005.md) for exact scope and test results.

Classes: EventRecorder, HistoryExporter.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-009, PRD-015, FR-009, FR-010.

Component verification passed in Linux run 45126587562. Full acceptance remains pending service/supervisor wiring and the RG-011A provenance gate.

- **RG-005-AC01** — Reserved but unpublished slots, gaps, checksum loss and missing producer seals mark a run incomplete/UNKNOWN. Evidence: AT-10, AT-11.
- **RG-005-AC02** — Cap exhaustion stops correctness traffic; no event is silently dropped and no debit is refunded. Evidence: AT-11.
- **RG-005-AC03** — Owner-stage counters reconcile; metric labels are bounded and local synthetic export cleanup follows seven-day policy. Evidence: AT-10, AT-13.

## RG-006

**Implement supervisor lifecycle and positive fencing** · Release A · In progress

Local [gate](evidence/RG-006-A.md), [manifest](evidence/RG-006-B.md) and [runtime ownership](evidence/RG-006-C.md) components are verified on the integration feature. [Bootstrap inventory/store](evidence/RG-006-D.md), [recovery reader](evidence/RG-006-E.md), [artifact composition](evidence/RG-006-F.md) and [Unix HTTP transport](evidence/RG-006-G.md) are verified component inputs. PR23 adds Docker inspect/stop and Linux recorded-process source, and its scoped native qualification passed on run 46103748414. The final evidence write-up remains with the integration owner; full runtime acceptance remains open.

[PR25](https://github.com/kshiteesh28/DistributedRateGuard/pull/25) implements `ListDomainInventory` and `ResolveCreateName` under [inventory contract v1](contracts/docker-inventory-v1.md). [Exact-source run 46207373697](evidence/RG-006-I.md) passed 79 CTest groups twice,31 Python tests,12 matching generated files,54 sanitizer groups and all 12 native Docker checks with owned cleanup. [LLD 13 §23](LLD.md#23-read-only-docker-inventory-diagnostics--revision-13) records class/API ownership and scope. Existing Inspect/RequestStop behavior and BootstrapV1 are unchanged; BootstrapV1 lacks persisted CreateName. The256KiB/4,096-node parser and 256-record/256-issue caps do not promise maximum1,024-participant/all-epoch completeness. Lists, exact-name matches and 404 are diagnostic only and grant no activation/reset/fencing/successor authority. Full RG006/AT-09/28 remain open.

Implemented component paths include `src/supervisor/epoch_gate.h`, `manifest_codec.{h,cpp}`, `manifest_store.{h,cpp}`, `runtime_owner.{h,cpp}`, `bootstrap_inventory.{h,cpp}`, `bootstrap_store.{h,cpp}`, `bootstrap_recovery_reader.{h,cpp}`, `epoch_artifact_layout.h`, `unix_http_transport.{h,cpp}`, `http1_parser.{h,cpp}`, `docker_process_controller.{h,cpp}`, and `src/platform/linux_process_probe.{h,cpp}`. This list records source presence, not acceptance. The Docker controller implements `IRecoveryProcessController`; it is separate from the legacy EpochGate `IProcessController`. It inspects and requests stop for exact registered targets; it does not create/start containers, activate participants, join launch operations, or authorize a successor. See [PR23 control contract](contracts/docker-process-control-v1.md) and [review evidence checkpoint](evidence/RG-006-H.md).

[Docker epoch binding](contracts/docker-epoch-binding-v1.md) and [RG006-J evidence](evidence/RG-006-J.md) add the durable-roster→legacy-gate→Docker bridge. Before/after inspection ownership checks, exact native evidence and a frozen four-role fixture are component scope. Production launch/start ordering, global fencing, successor authority, manifest ACTIVE and service readiness remain open.

Dependencies: RG-002, RG-003-A, RG-005 and named verified RG-004-A/B1 inputs. B1 supplies typed certificate metadata only; RG-006 does not require full RG-004 completion. Full RG-004-AC02 later consumes RG-006 manifest/fencing evidence. This separates development inputs from final integration acceptance without waiving either gate.

Use ACTIVE/DRAINING/CLOSED; preserve exact process/container inventory. Supervisor failure never adopts a running old epoch. Use LLD sections 16, 17 and 21 for ownership and control boundaries. A point-in-time inspect or stop acknowledgement is not whole-epoch exit proof.

Remaining proposed integration files: `src/supervisor/container_launcher.h`, `src/supervisor/epoch_supervisor.h`, durable recovery/orphan reconciliation, participant activation, and verified successor authorization. PR23 scoped native Docker qualification passed on run 46103748414; full RG006 story acceptance is not claimed.

Classes/components: EpochGate, legacy IProcessController, IRecoveryProcessController, DockerProcessController, IRecordedProcessProbe, RuntimeOwner, InitialEpochClaim, BootstrapInventory, BootstrapStore, BootstrapRecoveryReader, ManifestStore, future ContainerLauncher, EpochSupervisor.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), and [LLD 14 class contracts](LLD.md#17-class-design-and-construction-contracts). PR25 design is recorded in LLD revision13 §23. Requirements: PRD-007, PRD-024, PRD-025, FR-001, FR-007, FR-008, FR-022.

Acceptance criteria (not run / not accepted for the full story):

- **RG-006-AC01** — Isolated confirmed-credit process blocks fresh epoch activation until positive exact-identity exit evidence exists. Evidence: AT-09, AT-28.
- **RG-006-AC02** — Partial manifest write, lost inventory, PID reuse and supervisor crash cannot silently reset state. Evidence: AT-08, AT-09.
- **RG-006-AC03** — Host reboot and trust rotation follow fenced new-epoch procedure; all lifecycle fixtures distinguish DRAINING from CLOSED. Evidence: AT-14, AT-28.

## RG-007

**Implement independently validated witness transactions** · Release A · Strict component verified; full runtime integration pending

Dependencies: RG-002, RG-003, RG-005, RG-006.

Independent expected-state recomputation, exact transaction IDs and pre-reserved bounded journal slots. Flush before ack; lost acknowledgment repeats exact transaction only. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `src/authority/witness_port.h`, `src/supervisor/witness_state.h`, `src/supervisor/journal_writer.h`, `src/authority/local_witness_client.h`, `src/supervisor/witness_server.h`.

Classes: IStateWitness, WitnessStateMachine, JournalWriter, LocalWitnessClient, WitnessServer.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-007, PRD-015, PRD-024, FR-008, FR-010.

Component evidence: [PR26](https://github.com/kshiteesh28/DistributedRateGuard/pull/26), [run 46562581500](evidence/RG-007-A.md), [selected contract](contracts/witness-journal-v1.md), [LLD 14 §24](LLD.md#24-strict-witness-and-durable-journal--revision-14). Source includes witness_protocol, witness_state and journal_writer header/implementation pairs, bounded recovery-reader integration and independent tests. Exact immutable retries, real sync-before-ack and future-time rejection are verified at component scope. PR27 adds IStateWitness, authenticated Linux WitnessServer/LocalWitnessClient and the internal AuthorityEngine with real gate/events dependencies. Qualification: [RG008-A](evidence/RG-008-A.md); design: [LLD15 §25](LLD.md#25-strict-authority-core-and-local-witness-ipc--revision-15). Full external services, process-death topology and runtime lifecycle joins remain pending.

Acceptance criteria (component support tested; full integration not complete):

- **RG-007-AC01** — Single-record deletion/rollback and invalid candidate transitions are rejected by an independently held witness image. Evidence: AT-09.
- **RG-007-AC02** — Duplicate transaction/ack loss cannot append a second debit; successor is blocked until exact acknowledgment. Evidence: AT-09, AT-15.
- **RG-007-AC03** — Disk full, fsync failure, witness death and 2 GiB cap produce DRAINING and uncertainty without rollback-and-resume. Evidence: AT-09, AT-11.

## RG-011

**Build the independent oracle (A acceptance prerequisite; replay CLI in B)** · Release B deliverable · RG-011A component in progress; full story incomplete

Dependencies: RG-002, RG-005.

RG-011 is split by scope without changing its dependencies or release order. **RG-011A** supplies a pure independent strict-sequence oracle and synthetic golden fixtures. Once accepted, this named A1 component is an input RG-008 may use during development; it does not require the full RG-011 story to be Done. RG-008 full acceptance still requires separate RG-011-A2 runtime comparison/provenance evidence joining RG-003-D, RG-005, and RG-007/008 actual commits. Missing evidence remains UNKNOWN and blocks the strict safety gate. **RG-011B** remains the future Release B full deterministic offered-trace replay, policy comparison, first-divergence report and replay CLI. RG-011A is not full PRD-006 replay and does not prove runtime event provenance.

Current component source: `tools/replay/reference_model.h` on PR24 branch `feature/RG-011A-strict-sequence-oracle`; corrected source commit `b26d4fa4aa8e6e6a9126d83e1299217431594a5a`; canonical contract: [revision 2](contracts/strict-sequence-oracle-v1.md). The actual class is `rateguard::replay::StrictSequenceOracle`, returning typed `StrictSequenceResult` or `ModelError`. Future full replay uses separate `ReplayModel`/`ReplayCLI` files; keep this oracle focused on already-ordered synthetic strict decisions.

Scope details in [LLD 12 §22](LLD.md#22-rg-011a-pure-strict-sequence-oracle--revision-12): whole-run structural/model errors expose no partial rows; invalid selectors produce per-step Invalid without bucket mutation; bounds include a 1,000,000-attempt model cap, not a million runtime-attempt gate. No production math, policy loader, authority, clock, recorder, I/O, hash, or service imports. Full RG011 replay, runtime provenance joins, concurrency/interval checking and all release gates remain open.

Proposed/future files: `tools/replay/replay_model.h`, `tools/replay/main.cpp`. Component-present files: `tools/replay/reference_model.h` and test-only `tests/replay/failing_allocator.h/.cpp` (PR24 branch; component verification passed on run 46169772434).

Classes: StrictSequenceOracle; future ReplayModel, ReplayCLI.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-006, FR-011, FR-012; RG-011A also supplies the strict-oracle prerequisite for FR-002/003 verification.

Acceptance criteria (the current slice has pending exact-source CI; full story remains not accepted):

- **RG-011-AC01** — RG-011A typed synthetic strict golden fixtures cover equal-time ordinal order, weighted operation costs, partial refill, saturation, exact/one-subunit-short admission and retry boundaries before RG-008 acceptance. Full RG-011B replay fixtures additionally cover first divergence and changed decisions. Evidence: AT-01–03/12.
- **RG-011-AC02** — The pure oracle returns no partial trace on whole-run errors; invalid selectors do not mutate buckets. Full Release B replay separately rejects missing/invalid rows and produces deterministic complete outputs/hashes. Evidence: AT-12.
- **RG-011-AC03** — The oracle imports no production BucketMath or AuthorityEngine logic; synthetic input cannot claim trusted runtime provenance or Safety PASS. Evidence: AT-20/21; runtime gate remains separate.

## RG-008

**Implement strict authority and admission service** · Release A · Strict core and authenticated RPC components verified; full runtime acceptance pending

Dependencies: RG-001, RG-003, RG-004, RG-005, RG-007, RG-011. The RG-011 edge is a readiness dependency for the named RG-011-A1 pure-model/golden-fixture input only; it does not mean the full RG-011B replay story must be complete before RG-008 development. Full RG-008 acceptance separately requires RG-011-A2 runtime comparison and provenance joins; absent or incomplete evidence remains UNKNOWN.

Per-tenant reservation spans witness work without mutex held over RPC/I/O. Commit under lock, respond after durable witness ack. Invalid/expired precommit calls never debit. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Component source: `src/authority/authority_engine.h/.cpp`, `src/authority/witness_port.h`, `src/authority/local_witness_client.h/.cpp`, `src/supervisor/witness_server.h/.cpp` and `witness_wire.h/.cpp`. The per-tenant ledger and busy reservation are private engine responsibilities, not separate public files. PR28 component source includes AuthorityService, AdmissionService, IAuthorityClient/GrpcAuthorityClient and strict_rpc_common header/implementation files. [Qualification](evidence/RG-008-B.md) covers actual mTLS and the live commit/response guards; adapter/runtime/numerical acceptance stays open.

[PR27](https://github.com/kshiteesh28/DistributedRateGuard/pull/27) supports deadline/response-loss, immutable genesis/policy binding, precommit resources and fail-closed drain through actual component interfaces. [Evidence](evidence/RG-008-A.md) states its qualification boundary. No million-attempt, concurrent runtime oracle/provenance or full release result is claimed.

Classes: AuthorityEngine and LocalWitnessClient; AuthorityService, AdmissionService, GrpcAuthorityClient and opaque ValidatedAuthorityDecision.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-001, PRD-002, PRD-003, PRD-005, FR-002, FR-005, FR-006.

Acceptance criteria (full runtime evidence pending; component support is listed above):

- **RG-008-AC01** — One and three replicas match independent serial/concurrent model and preserve quota bounds across at least one million attempts. Evidence: AT-01, AT-02, AT-03.
- **RG-008-AC02** — Deadline/lost-response races preserve Possible commitment, no refunds and explicit outcomes. Evidence: AT-06, AT-07.
- **RG-008-AC03** — Mutation fixtures detect double-spend and reject-all; malformed/missing state fails closed. Evidence: AT-09, AT-21.

## RG-009

**Implement trusted adapter forwarding gate** · Release A · Component source present; full acceptance pending

The adapter component consumes [qualified RG008-B](evidence/RG-008-B.md); [RG009-A evidence](evidence/RG-009-A.md) records the exact qualification scope. [Adapter contract](contracts/adapter-forwarding-v1.md) and LLD17 §27 define actual classes, trusted context, lifetime and gate-lock ordering. Full RG009 acceptance still requires process lifecycle/fencing, complete runtime provenance and release-level fault campaigns.

Dependencies: RG-004, RG-006, RG-008.

One Pending→ForwardStarted CAS; timely ALLOW and locally ACTIVE epoch required. No automatic backend retries or pending replay after adapter crash. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Component files: `src/adapter/forward_attempt.{h,cpp}`, `src/adapter/sample_adapter.{h,cpp}`, `src/adapter/trusted_request_context.{h,cpp}`, `src/backend/protected_backend.{h,cpp}`; active-transition guard in `src/supervisor/epoch_gate.h`.

Classes: ForwardAttempt, SampleAdapter, SyntheticRequestContextResolver, TrustedRequestContext, IProtectedBackend, CountingBackend, ActiveTransitionGuard.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-004, PRD-005, FR-004, FR-006.

Acceptance criteria (component scenarios covered; full runtime acceptance pending):

- **RG-009-AC01** — Late ALLOW, LIMITED and raw transport errors never forward. Evidence: AT-06, AT-07.
- **RG-009-AC02** — Duplicate callback and shutdown races produce at most one backend invocation per attempt. Evidence: AT-07.
- **RG-009-AC03** — Backend failure never refunds quota; committed/forwarded/completed events remain distinct. Evidence: AT-07, AT-10.

## RG-010

**Implement fixed-Q grants and replica credit state** · Release C · Planned

Dependencies: RG-006, RG-007, RG-008, RG-009, RG-011.

At most one confirmed batch/in-flight grant. GRANTED allocates; only local spend yields ALLOW. Coordinator identity/fingerprint persists until known result. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `src/credits/tenant_credits.h`, `src/credits/credit_manager.h`, `src/admission/authority_client.h`.

Classes: ReplicaTenantCredits, CreditManager, IAuthorityClient.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-016, PRD-017, PRD-018, PRD-019, FR-014, FR-015, FR-016, FR-017, FR-018.

Acceptance criteria (not run):

- **RG-010-AC01** — Duplicate LIMITED after refill returns the old result; stale/skipped/changed fingerprints reject; unknown result blocks next sequence. Evidence: AT-15.
- **RG-010-AC02** — Partial grant c-1/c/Q boundaries, remainder retirement, one-time activation and expired initiating caller match the contract. Evidence: AT-15, AT-16.
- **RG-010-AC03** — Crash/partition/sequence exhaustion never refunds or reuses slots; conservation and per-epoch B+rΔt+NQ hold in complete histories. Evidence: AT-17, AT-18, AT-28.

## RG-012

**Implement frozen workloads and comparative reports** · Release B · Planned

Dependencies: RG-005, RG-009, RG-011.

Deterministic PRD-026 routing and separate skew trace; open-loop scheduling, no retries, five 60-second runs after 30-second warmup. Credit-mode gate requires RG-010. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `tools/loadgen/trace_generator.h`, `tools/loadgen/runner.h`, `tools/report/main.cpp`.

Classes: TraceGenerator, BenchmarkRunner.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-010, PRD-011, PRD-012, PRD-020, PRD-022, PRD-026, FR-013, FR-019, FR-023, NFR-002, NFR-003, NFR-004, NFR-005, NFR-006, NFR-007, NFR-009.

Acceptance criteria (not run):

- **RG-012-AC01** — For N>1, uniform and block-skew routing schedules differ; each has its own named manifest/hash. Exact N=1/3/8 counts/cost mix and warmup indexing pass schedule checks. Evidence: AT-25, AT-29.
- **RG-012-AC02** — Each run applies ≥99.5% delivery, nearest-rank p99≤5 ms at 5,000/s over all delivered attempts (include errors; caller-cancellation time is a failure sample; no-response timeouts use the caller-deadline duration), ≥99% timely ALLOW/LIMITED and noisy-tenant ≥99% ALLOW without excluding failures. Evidence: AT-22, AT-23, AT-27.
- **RG-012-AC03** — Credit comparison preserves ≥95% admitted cost with ≥50% fewer authority operations; retries/witness overhead are disclosed and two clean reproductions recalculate gates. Evidence: AT-13, AT-19, AT-24.

## RG-013

**Implement bounded formal model and history checker** · Release C · Planned

Dependencies: RG-005, RG-010, RG-011.

Independent bounded model and implementation histories; efficient prefix-min interval scan cross-checked against exhaustive small histories. Missing evidence never PASS. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `model/runner`, `model/RateGuard.tla`, `tools/history_checker/checker.h`.

Classes: HistoryChecker, ModelHarness.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-018, PRD-021, PRD-023, FR-017, FR-020, FR-021.

Acceptance criteria (not run):

- **RG-013-AC01** — Complete histories satisfy legal tenant order, grant conservation and integer-time interval bounds; small exhaustive and streaming checkers agree. Evidence: AT-17, AT-26.
- **RG-013-AC02** — Double-spend, duplicate grant, reject-all, bound-break and stale-epoch mutants emit reproducible counterexamples. Evidence: AT-21, AT-26.
- **RG-013-AC03** — Archive bounds/tool versions/state counts; resource exhaustion or incomplete provenance returns UNKNOWN. Evidence: AT-20, AT-26.

## RG-014

**Assemble release evidence and reproducible handoff** · Release C · Planned

Dependencies: RG-010, RG-012, RG-013.

Keep release A/B/C applicability explicit. Every claim points to the exact source/implementation/test revision and observed result; unresolved misses keep the applicable release incomplete. Use LLD sections 16 and 17 for exact sequencing and class ownership; evidence must be independent of production decision logic.

Proposed files: `docs/releases/manifest.json`, `docs/releases/requirements-evidence.json`, `scripts/reproduce.sh`.

Classes: release artifacts and runner integration.

Sources: [PRD 8](PRD.md), [SRD 5](SRD.md), [HLD 5](HLD.md), [LLD 18](LLD.md#17-class-design-and-construction-contracts). Requirements: PRD-010, PRD-011, PRD-012, PRD-021, PRD-023, FR-013, FR-020, FR-021, NFR-001, NFR-006.

Acceptance criteria (not run):

- **RG-014-AC01** — At least one million attempts per mode with zero observed model violations and seeded-defect detection have complete evidence. Evidence: AT-02, AT-17, AT-21, AT-26.
- **RG-014-AC02** — Two clean setup-and-run reproductions regenerate machine-readable results under pinned inputs. Evidence: AT-13.
- **RG-014-AC03** — Requirement-to-contract-to-design-to-check-to-observed-result links are complete; future implementation is never labeled delivered. Evidence: AT-20.


## Readiness clarification — 2026-11-12

The full replay command/report remains a Release B deliverable. Its independent strict decision oracle and golden fixtures are required earlier as test support for Release A; this does not move replay product scope into A. The performance p99 population and target-build lock are defined in PRD 8 / SRD 5 / LLD 9. No story is implemented or accepted by this clarification.



## Current review implementation — 2026-12-12

PR31 (`feature/complete-release-a` → `feature/distributed-rateguard`) contains reviewed work in progress. This status supplements historical component notes above; no additional full story or numerical release gate is accepted. Current design is LLD20 §30; PRD8/SRD5 remain binding.

| Story | Review code and remaining evidence |
| --- | --- |
| RG-005 | Runtime registry/collector retention lifecycle, exact-file seven-day cleanup and visible incomplete recovery. Native qualification, unfinalized crash recovery and other export-producing tools remain open. |
| RG-009 | Immutable first-terminal admission measurement separated from final backend outcome; native regression tests require exact-source CI. |
| RG-011B | Complete schema2 offered-trace replay, two-policy comparison, per-tenant counts/costs, hashes and first divergence. Synthetic tests establish the offline contract; full Release B evidence remains pending. |
| RG-012 | Bounded empirical service-knee collector, independent raw-history/observation rechecking and source/image/host-bound evidence consumption. Actual knee, five-run latency/service and credit comparison measurements remain unperformed. |

Latest full run48927876579 passed focused normal/SAN and real20-check strict smoke but failed the first large correctness epoch; zero campaign commits were accepted. The SDK refresh stays pending validation. Controlled reboot, postcommit failure paths, trust rotation, complete strict evidence and B/C delivery remain open. Final PR13 to main stays unmerged.
