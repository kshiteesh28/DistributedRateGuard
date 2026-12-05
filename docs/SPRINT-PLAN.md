# Agile Sprint Plan — DistributedRateGuard

**Date:** 2026-12-05  
**Status:** RG-001 component verified; Sprint 0 deployment gate open. RG-002 component verified; RG-003-A and RG-004-A/B1/B2/B3 implementation inputs verified; full integration pending. Product Owner authorized development and testing on 2026-11-12.  
**Source contracts:** PRD 8 / SRD 5 from `main`; HLD 5 / LLD 18 startup, artifact-layout, diagnostic-recovery, bounded transport/control and strict-oracle clarification and current implementation tracking on `feature/distributed-rateguard`; LLD 13 §23 records verified inventory-diagnostic scope. See [PRD](PRD.md), [SRD](SRD.md), [HLD](HLD.md), [LLD](LLD.md), [stories](STORIES.md), and [JSON context blocks](context-blocks.json). Final promotion to `main` remains PR #13.

## Current lifecycle checkpoint —2026-12-05 UTC

PR30 supplies the durable bootstrap→local gate→qualified Docker bridge. [Evidence](evidence/RG-006-J.md), [contract](contracts/docker-epoch-binding-v1.md), LLD18 §28 and the [per-agent log](SCRUM-WORK-LOG.md) record scope. Run47533335446 passed91 CTest groups twice,65 sanitizer groups,49 Python tests and12 matching generated files. The frozen four-role native fixture passed all six checks with independent exact terminal evidence and owned cleanup.

The fixture is not production startup: its bootstrap files are created after harness starts. Production durable-before-Start registration, start joining, global fencing/successor authority, manifest ACTIVE/service readiness and Release A acceptance remain open. Native qualification now precedes full clean builds for faster failure feedback; all prior checks remain. Qualified CI took13m27s; no70% efficiency claim is made.

## Historical adapter checkpoint — 2026-12-05 UTC

PR29 supplies the trusted synthetic-context adapter/backend component on the qualified RPC/core. [Evidence](evidence/RG-009-A.md), [contract](contracts/adapter-forwarding-v1.md), LLD17 §27 and the [per-agent log](SCRUM-WORK-LOG.md) define scope. Run47461465835 passed90 CTest groups twice,64 sanitizer groups,37 Python tests and12 generated-file matches. Full lifecycle/fencing, runtime provenance and ReleaseA acceptance remain open.

The workflow retains both clean reproductions and all12 existing test selections while sharing one instrumented tree. Build directories fell11→3. Qualified CI took13m04s versus PR28's17m35s (25.7% shorter across different increments); the70% time reduction was not met, and token reduction is unmeasured. Only finalPR13 promotes implementation to main.

## Historical delivery checkpoint — 2026-12-04 UTC

PR28 supplies actual authenticated authority/admission RPC integration. [Exact-source evidence](evidence/RG-008-B.md), [contract](contracts/strict-rpc-v1.md) and [per-agent log](SCRUM-WORK-LOG.md) record qualification and remaining scope. The team preserved all existing tests while checking new normal/sanitized targets early, compiling clean directories concurrently and reusing instrumented security objects. The requested70% reduction was not verified or claimed; failed fixture/build/cold-start rounds remain disclosed.

## Historical delivery checkpoint — 2026-12-01

PR27 adds the strict internal AuthorityEngine and authenticated supervisor-owned Linux witness IPC, including precommit journal reservations, real gate/event dependencies, lost-response handling and native process-identity tests. [Evidence and remaining scope](evidence/RG-008-A.md), [class design](LLD.md#25-strict-authority-core-and-local-witness-ipc--revision-15), and [per-agent work](SCRUM-WORK-LOG.md) record the exact-source qualification status. The full RG007/RG008 stories remain open until external authenticated services, process lifecycle composition and runtime evidence joins pass. Minute estimates below remain planning estimates, not measured agent execution times or release results.

## Historical delivery checkpoint — 2026-11-29

PR24 / RG-011A corrected source `b26d4fa4aa8e6e6a9126d83e1299217431594a5a` passed [exact-source Linux verification](evidence/RG-011-A.md) (run 46169772434). Initial run 46169353785 failed during test-harness compilation before CTest and is excluded. Observed checks passed:77 CTest groups in each clean build,29 Python tests,12 generated-file matches and 52 sanitizer groups, including3 positive oracle sanitizer groups; both clean builds also ran11 negative controls. The one-million-malformed-row case is only a model resource-cap test. The 120–185 active-minute contract estimate is a scoped estimate, not actual effort; CI wait time is excluded. PR24 merged as cd218968 after documentation-only verification. Full RG-011, runtime joins and release gates remain open.



PRs #5–12 and #14–26 are merged into the integration feature. PR23's Docker inspect/stop and recorded-process evidence component passed [exact-source Linux qualification](evidence/RG-006-H.md):63 CTest groups in each of two clean builds,29 Python tests,12 matching generated files,49 sanitizer groups and all eight real Docker checks with owned cleanup. PR23 merged as dd43694c after exact readback and documentation-only comparison; these are component results, not release metrics. RG006 remains In progress: durable launch/old-Start exclusion, orphan reconciliation, authenticated activation, whole-epoch fencing and successor authorization are open. Quota services, witness, independent sequence/replay evidence, evaluation and distributed-credit assurance remain dependent work. Historical entries retain their original status. Only PR13 promotes the feature to main and remains unmerged. [PR25](https://github.com/kshiteesh28/DistributedRateGuard/pull/25) inventory diagnostics passed [run 46207373697](evidence/RG-006-I.md):79 CTest groups in each clean build,31 Python tests,12 matching generated files,54 sanitizer groups and 12 native Docker checks with owned cleanup. LLD 13 §23 records the read-only boundary. BootstrapV1 lacks persisted CreateName; unchanged parser budgets and 256/256 output caps cannot promise complete maximum-roster recovery. No list/name/404 observation authorizes activation, reset or fencing. Full RG006 and all release gates remain open.

## Team and control

The user is Product Owner and controls priority and the command to proceed. The Master agent coordinates the work and reports status. Four independent role agents contribute under the Master/Scrum Master:

- **Scrum Master:** owns the dependency board, story readiness, sprint coordination, blocker tracking, review, and retrospective.
- **Senior developer:** leads architecture-sensitive work (wire contract, shared clock, supervisor, witness, concurrency, and integration); reviews junior changes.
- **Junior developer:** implements bounded, ready stories and records requirement links, failure behavior, and PR evidence.
- **Tester:** independently prepares/runs acceptance and fault checks, reviews evidence against the requirements, and never uses production decision code as its only oracle.

The tester’s findings are independent of the developer’s completion claim. Scrum Master coordinates; the Master resolves cross-role conflicts and submits the integrated result to the Product Owner.

## Estimate rules

All estimates below are **active agent minutes**, not elapsed time, calendar duration, or T-shirt sizing. Sprint boundaries are dependency and acceptance gates, not promised dates. Concurrent work may reduce elapsed time but does not reduce summed agent-minutes. The baseline includes story work and the coordination allocation shown below; it excludes unattended build, CI, download, model-checking, and benchmark runtime, external environment delays, major scope changes, and defect-rework beyond a normal review pass.

The current local path was observed to contain documentation only, without verified Git metadata, source code, or build output. Estimates therefore have high uncertainty. Re-estimate after RG-001 and the first two implementation PRs. Toolchain versions are selected from the actual target Linux environment and are not guessed in advance.

## Sprint sequence and effort

Role order in the table: **Scrum Master / Senior Dev / Junior Dev / Tester**.

| Sprint | Stories and objective | Active minutes by role | Total |
| --- | --- | ---: | ---: |
| **0 — Bootstrap** | RG-001: verify/sync a real checkout, freeze v1 wire and canonical encodings, build the C++20 target environment, record the tested toolchain/image lock. | 120 / 180 / 200 / 150 | **650** |
| **1 — Foundations and oracle** | RG-002–005 plus RG-011A: policy/arithmetic, Linux clock provenance, mTLS authorization, bounded event history, and the minimal independent strict oracle/golden fixtures needed before A acceptance. Run a short clock+witness feasibility spike after bootstrap. | 235 / 915 / 1,110 / 1,125, **plus 120–240 Senior Dev minutes for the spike** | **3,385 + 120–240** |
| **2 — Lifecycle and strict A** | RG-006 → RG-007 → RG-008 → RG-009: supervisor and positive fencing, independent witness/journal, strict authority/admission, then adapter forwarding. Enforce dependencies in order; no late or uncertain ALLOW may forward. | 275 / 1,335 / 1,530 / 1,650 | **4,790** |
| **3 — Evaluation B** | RG-011B and RG-012: full deterministic replay CLI, workload generator, and comparative reports. Keep the full replay deliverable in B; RG-011A is only A test support. | 165 / 510 / 750 / 705 | **2,130** |
| **4 — Credits and assurance C** | RG-010 → RG-013 → RG-014: fixed-Q credit spending, independent bounded model/history checker, then release evidence and reproducible handoff. Do not start credits until strict behavior and its oracle are accepted. | 260 / 1,065 / 1,290 / 1,680 | **4,295** |

**Baseline total:** 15,250 active agent-minutes. The feasibility spike adds 120–240 minutes, for **15,370–15,490 minutes**. This is effort, not a wall-clock completion forecast.

### Story effort reference

Combined agent-minutes from the Scrum Master’s role allocation; coordination is added once per sprint above.

| Sprint | Story estimates |
| --- | --- |
| 0 | RG-001: 480 |
| 1 | RG-002: 620; RG-003: 590; RG-004: 720; RG-005: 650; RG-011A: 565 |
| 2 | RG-006: 935; RG-007: 1,245; RG-008: 1,605; RG-009: 750 |
| 3 | RG-011B: 750; RG-012: 1,185 |
| 4 | RG-010: 1,850; RG-013: 1,665; RG-014: 525 |

The independent Junior Dev estimate is 4,260–7,620 active minutes for its implementation share. The Tester’s independent QA estimate is 2,800–4,550 minutes before defect-rework contingency; this plan uses a conservative 5,310-minute tester allocation including coordination. The Senior Dev supplied a 4,740–8,100-minute engineering estimate assuming the senior owns all implementation, plus review allowance; it is not added to this role-split baseline. Reconcile estimates after bootstrap rather than treating these different ownership assumptions as additive commitments.

## Sprint goals and exit gates

### Sprint 0 — Bootstrap

Complete RG-001 only after the actual target Linux/Docker environment is available. Freeze protobuf numbers/enums, error and retry contract, canonical policy encoding vectors, dependency versions, compiler/CMake versions, and image digest. A lock is considered valid only after a reproducible build succeeds. No service is enabled by an untested lock.

### Sprint 1 — Foundations and oracle

Implement the independent policy/arithmetic, clock-provenance, identity, and event foundations in dependency order. The early feasibility spike measures one strict transition through the shared clock, witness validate/commit, and durable journal flush on the target VM. It is diagnostic, not a release-gate pass. If it threatens p99 ≤5 ms, stop for design review; do not bypass witness integrity.

The independent strict oracle and fixtures are a **Release A acceptance prerequisite**. Full trace replay, policy comparison, and user-facing replay CLI remain **Release B**.

### Sprint 2 — Lifecycle and strict A

Prove the supervisor’s process inventory and positive exit confirmation, then witness transaction and fail-stop behavior, before serving strict requests. Release A exits only after the required strict correctness and fault evidence is recorded; failures, uncertain commitments, and incomplete histories cannot be counted as passes.

### Sprint 3 — Evaluation B

Run the frozen open-loop workload only after the strict baseline and trace/report schemas are accepted. Preserve all denominators and raw run artifacts. The p99 is nearest-rank over all delivered attempts, including errors; caller cancellation uses cancellation time and counts as a failure; no-response timeout uses the caller-deadline duration. The 99% timely ALLOW/LIMITED gate and 99.5% generator-delivery gate remain separate.

### Sprint 4 — Credits and assurance C

Implement credits only after Release A acceptance. Keep fixed-Q grants, same-sequence retry for uncertain outcomes, no refund/reclaim, fencing, and per-epoch bound semantics. The model checker must be independent of production decision functions. Release C remains incomplete until the required million-attempt correctness evidence, seeded-fault counterexamples, efficiency/service gates, and two clean reproductions are published.

## Workflow, acceptance, and PR rules

- A story is **Ready** only when its explicitly named input dependency contracts are verified, its source requirements/design are linked, failure behavior is explicit, and acceptance evidence is identified.
- A story is **Done** only when code is reviewed, required tests have actually run, independent evidence is recorded against the commit and environment, and the story/context status is updated. Planned tests or documentation alone are not evidence.
- After the Product Owner’s proceed command, use a separate feature branch and PR for each coherent story or vertical slice, based on current `main` or a verified prerequisite feature branch for a stacked PR. Stacked PRs target that feature branch so their diff remains independent; main merge requires Product Owner authorization. Rebase/retarget and rerun checks after the base changes. PRs include story IDs, PRD/SRD IDs, failure cases, evidence IDs, and observed results.
- Senior Dev reviews implementation and concurrency; Tester independently reviews acceptance; Scrum Master tracks dependencies and status; Master reviews integration. Do not merge or mark releases complete without the Product Owner’s authorization.
- Track work as **Ready → In Progress → Review → Acceptance → Done**, or **Blocked** with the unmet dependency/evidence stated. Do not pull blocked credit work forward to fill capacity.

## Current gates and work log

RG-001 API/helpers and the primary hosted Ubuntu package build are verified in [PR #5](https://github.com/kshiteesh28/DistributedRateGuard/pull/5); this is component acceptance. **Sprint 0 remains open for the actual Docker target, image digest and topology evidence**, owned by Master/Senior Dev. The optional gRPC source-build experiment remains unverified.

RG-002 policy/arithmetic is implemented on a stacked branch in [PR #6](https://github.com/kshiteesh28/DistributedRateGuard/pull/6); its final cap/crypto extensions passed both clean builds in run 43353832066 and independent Tester acceptance. See [RG-002 evidence](evidence/RG-002.md). RG-003-A clock component passed Linux/sanitizer checks and independent review; full RG-003 integration remains pending. Pure foundations may proceed; enforcement cannot activate until its runtime prerequisites pass. RG-004-A TLS/UTC compatibility is independently accepted in [PR #9](https://github.com/kshiteesh28/DistributedRateGuard/pull/9); [run 43980308204](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/43980308204) passed normal/clean/sanitizer checks. Constrained Docker clock observations matched, but service topology and the actual target deployment gate remain open. Typed certificate-registry input B1 is verified separately below. Production manifest binding, authorization, expiry wrappers, full-system tests, benchmarks, model checking, witness durability and process fencing remain pending.

The [per-agent scrum work log](SCRUM-WORK-LOG.md) records handoffs, findings, failures, corrections and exact evidence. Earlier agent-minute estimates remain estimates; actual historical effort was not recorded. No release completion or main merge is claimed.

**Historical strict witness increment:** [PR26](https://github.com/kshiteesh28/DistributedRateGuard/pull/26) passed [run 46562581500](evidence/RG-007-A.md):84 CTest groups twice,37 Python tests,12 matching generated files,58 sanitizer groups and one detected compiled unsafe control. The selected [witness/journal v1 contract](contracts/witness-journal-v1.md) resolves initialization-time and journal-path decisions. Four real-code test suites cover protocol, writer, state and independent integration; recovery diagnostics keep their existing64MiB budget. Full RG007, authenticated transport, authority/admission/adapter integration and release gates remain open. Main promotion is still PR13.

## Named dependency contracts

Implementation readiness depends on verified input deliverables rather than completion of their entire parent stories. Each contract identifies interface, tested revision/evidence, permitted consumers and excluded guarantees. Component acceptance permits dependent development only; system activation, story completion and release acceptance still require all applicable integration/product gates. Changes to a consumed contract require affected consumers to be reviewed and retested.

**RG-003-A** supplies IClock/LinuxMonotonicClock at `2d55c6e032ae75947f045ac76ffa383b2b1dd9d8`, [run 43355987772](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/43355987772). RG-006/007/008 may consume its verified startup identity, initial sample, serialized sampling and sticky failure behavior. **RG-003-B** (RG-006) still must prove every participant's topology; **RG-003-C** (RG-007/008) must complete actual commit/deadline mapping; **RG-003-D** is the Release A strict provenance evidence gate, delivered in RG-011A using RG-005 completeness and RG-006/007/008 runtime provenance/commit inputs. Missing, inconsistent or uncertain evidence must produce UNKNOWN and block a strict safety PASS before RG-008 acceptance and Release A completion. RG-013 extends this guard for credit/formal checks in C; it cannot postpone the A obligation. Full RG-003 remains incomplete until its applicable A integrations close. This removes a scheduling dependency cycle without changing any acceptance criterion or release gate.


**RG-004-A** supplies the pin-verifier compatibility and trusted UTC primitive at `f5b3e975225c869e4a9638af57ab9f7c8a06e546`, run 43980308204. It permits registry/authorization development; it does not permit enforcement activation or close RG-004 AC01–03. Verified RG-004-B1 supplies immutable certificate metadata; RG-006 owns manifest/topology/epoch fencing; RG-008/009 own live commit/forward guard integration. SEC-01–11 revision 2 remains the selected default contract. The 4,980-minute expanded estimate overlaps other stories and is not adopted; neither it nor the historical 720-minute estimate is measured actual effort.

**Dependency correction (2026-11-16):** RG-006 consumes named verified RG-004-A/B1 security inputs rather than full RG-004 Done. Full RG-004-AC02 consumes RG-006 manifest/fencing evidence and AC03 consumes RG-005 real export/privacy evidence. This removes the implicit story-level cycle; all integration and activation gates remain required. RG-004-B1 is typed public-certificate validation and an immutable metadata snapshot, with no manifest format, authorization or service readiness claim. Its 64 KiB/certificate and 64 MiB aggregate PEM caps are implementation bounds; the 10,000 principal cap comes from policy-v1, not SRD D6's tenant cap.


**RG-004-B1** passed [run 44016873892](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/44016873892) at `6366df84903049fde3fd92243b3aa7bd06c43986`; [PR #10](https://github.com/kshiteesh28/DistributedRateGuard/pull/10) is ready and unmerged. [Independent evidence](evidence/RG-004-B1.md) covers typed public-certificate validation and owned metadata only. RG-006 may consume it for manifest development; B2 runtime authorization and all lifecycle/service activation gates remain open.


**RG-004-B2** peer authentication/authorization passed run 44022842950 at `9d14bb74bd937401471e96e039f651c17c226c43`; QA and Senior accepted the scoped input. [PR #11](https://github.com/kshiteesh28/DistributedRateGuard/pull/11) is ready and unmerged after final run 44023785687 passed at `20210d5fbabcd891dbbb20ab89eca26f3a73a1db`. [B2 evidence](evidence/RG-004-B2.md) covers actual TLS dispatch/spy/expiry and two isolated unsafe variants, not quota/commit/forward/fencing or reconnect/resumption. RG-006 retains A/B1 named prerequisites; B2 does not create a new lifecycle cycle. Remaining integration and full-story gates are unchanged.


**RG-004-B3** passed [run 44128491936](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/44128491936) at `0a1b37b6147adb39c885459253d59c8561c9c5cc`; [PR #12](https://github.com/kshiteesh28/DistributedRateGuard/pull/12) is ready and unmerged. [Evidence](evidence/RG-004-B3.md) covers the sealed client/guards, independent mTLS/mutant and test-only SDK resumption qualification. Production caching remains disabled; actual service commit/forward/fencing and full RG004 ACs stay open. RG005 is the next ready component from RG001; freeze run-wide budget/producer/encoding decisions before implementation.

