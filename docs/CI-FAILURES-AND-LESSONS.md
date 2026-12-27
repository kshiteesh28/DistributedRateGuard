# CI failures, corrective actions and delivery rules

Audit date: 2026-12-05 (America/Chicago). Goal: all 14 stories working and accepted, with every required gate retained.
Scope: documented runs in [context-blocks.json](context-blocks.json), `verification.*`, and targeted entries in [SCRUM-WORK-LOG.md](SCRUM-WORK-LOG.md), through LLD 18 / PR30.
This is an audit of those documented runs, not an exhaustive audit of repository CI. Run links below identify recorded evidence; this pass did not independently download their logs.
Failed, cancelled, superseded and intentional diagnostic runs are excluded from acceptance. A partial pass proves only the checks actually completed on that source.

## Diagnoses and accountable follow-through

### 1. Fixture API, type and lifetime failures
- Evidence: [43976130802](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/43976130802) rejected `BIO_free`'s int-returning deleter; [47123292066](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47123292066) rejected ACK access, move-only producer lifetime, declaration order and const-mutex use.
- Classification: test/support integration defects; the failed compilations provide no product runtime result.
- Correction: use the actual typed APIs and valid ownership/declaration order; freeze headers before parallel implementation and tests consume them immediately.
- Owner: Tester owns fixture repair; Senior owns interface freeze; build owner owns early target coverage.
- Regression/check: compile all new fixture/native targets with the pinned GCC warning policy before full builds; retain the real mTLS/core fixture rather than a permissive replacement.

### 2. Clock construction-order UB and unsafe literal fixtures
- Evidence: [47124114317](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47124114317) hit UBSan on fixture provenance read before `MonoClock` construction. LOG-014/016 separately record embedded-NUL literal lengths exceeding storage, caught locally with sanitizers.
- Classification: fixture UB, not evidence that the production clock violated provenance.
- Correction: construct clock before dependent objects; build NUL strings safely rather than supplying guessed literal lengths.
- Owner: Tester owns independent fixture lifetime; developer owns developer fixtures; Senior checks declaration dependencies.
- Regression/check: run the same focused normal and ASan/UBSan fixture early; require initialized provenance and safe parser boundaries before Linux qualification.

### 3. GCC diagnostics missed by local Clang checks
- Evidence: [47125923476](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47125923476) stopped ordinary builds on optional retry `maybe-uninitialized`; [46703759987](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/46703759987) rejected three ignored cleanup writes.
- Evidence: [46704702196](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/46704702196) passed both 88-group clean builds, then sanitizer compilation rejected a one-byte Abort vector initializer with a bounds diagnostic.
- Evidence: [47475766987](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47475766987) rejected native-probe misleading indentation; [46169353785](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/46169353785) rejected inlined test delete/free support as mismatched-new-delete.
- Classification: target-toolchain/build compatibility findings; ignored writes and harness support are fixture defects. A compiler diagnostic alone does not establish an observed production memory fault.
- Correction: make retry-state handling explicit, use checked `WriteExact`, construct the response with clear/push_back, correct indentation and isolate allocator test support. Keep `-Werror`, fortification and sanitizers.
- Owner: author owns the affected source; build owner ensures ordinary and instrumented GCC compile all new targets early.
- Regression/check: exact target GCC normal plus sanitizer builds are required. Local Clang syntax checks are useful preparation and cannot substitute for GCC/Linux qualification.

### 4. Cold RPC timeout after a valid debit
- Evidence: [47124849216](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47124849216) initially exposed only a failed first ALLOW assertion; cause was unknown at that point.
- Evidence: failure-only diagnostics in [47127231002](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47127231002) established `DEADLINE_EXCEEDED(4)` on a cold first call after a valid debit.
- Classification: timed-call/transport preparation issue and ambiguous outcome, not evidence of a missing debit. Increasing budgets or retrying spend would conceal the contract.
- Correction: explicit guarded, pinned connection preparation before timed quota calls; preparation sends zero quota RPCs and retains identity checks. No automatic spend retry or refund.
- Owner: RPC/client developer owns preparation; Tester owns debit/outcome assertions and preparation non-charging checks.
- Regression/check: real cold transport, prepared quota call, zero preparation quota calls, exact one debit and lost/late-result cases in normal and sanitized lanes; qualifying [47128305393](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47128305393) is scoped component evidence.

### 5. Public deadline incorrectly clamped to internal 20 ms
- Evidence: [47460658909](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47460658909) passed normal focused tests but failed sanitized adapter ALLOW expectations; review identified the adapter-wide cap.
- Classification: actual product logic/contract implementation bug. SRD D6 limits the internal authority wait, not the whole public caller budget.
- Correction: preserve the public deadline through the adapter; retain the separate internal authority cap and last-moment eligibility checks.
- Owner: Senior owns adapter deadline propagation; Tester owns the independent boundary case.
- Regression/check: a scripted replica ALLOW after 25 ms forwards under a 50 ms public budget; internal authority cap, late ALLOW and drain rejection remain tested. Qualified [47461465835](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47461465835).

### 6. LIMITED version assertions misunderstood durable state
- Evidence: [47459998193](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47459998193) failed two independent assertions that expected an unchanged version after LIMITED.
- Classification: test contract misunderstanding. LIMITED advances durable state version/refill accounting without a quota cost debit; it need not leave version unchanged.
- Correction: assert the expected version transition and independently assert unchanged balance for that fixture; never weaken the result to merely checking LIMITED.
- Owner: Tester owns independent expectations; authority owner confirms the documented transition contract.
- Regression/check: ALLOW/LIMITED sequences check both exact version and balance. [47460398389](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47460398389) was superseded/cancelled and is not acceptance evidence.

### 7. Sparse helper mocked as a full Docker projection
- Evidence: [47476536429](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47476536429) passed focused checks and both clean builds, then rejected a created container before any Start; owned cleanup succeeded.
- Evidence: intentional diagnostic [47477542301](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47477542301) showed requested constraints matched. The reused `_inspect` helper omitted Image/profile fields; the test mock had supplied an unrealistic full object.
- Classification: native harness/dependency-contract defect, not evidence of an invalid Docker profile or a product fencing failure.
- Correction: separate bounded duplicate-safe exact-CID profile projection; test the actual sparse identity/state/label schema. No profile constraint removed.
- Owner: harness developer owns helper integration; Tester owns realistic dependency fixtures and pre-Start cleanup assertions.
- Regression/check: missing, malformed, duplicate and oversized projection data fail safely; real four-role native fixture and cleanup passed [47533335446](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47533335446). This remains synthetic local lifecycle evidence.

### 8. Fault injection missed the fortified call boundary
- Evidence: [45557524588](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/45557524588) failed sanitized injected poll-deadline cases after clean builds passed; initially the cause required investigation.
- Evidence: diagnostic [45558599588](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/45558599588) showed normal objects call `poll`, sanitized objects call `__poll_chk`.
- Classification: test-injection/toolchain boundary mismatch; no production decision function changed.
- Correction: typed fortified-call wrapper and target-only linker flag; remove temporary diagnostic workflow after confirmation.
- Owner: Tester owns injection coverage; build owner owns target-only linkage.
- Regression/check: preserve exact 80/50/20 ms budgets, both call paths, fortification and ASan/UBSan; corrected [45558880696](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/45558880696) passed scoped transport checks.

### 9. Workflow mutation and expensive, ambiguous feedback
- Evidence: [45328285923](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/45328285923) lost a selector shell quote through replacement syntax; [45330502633](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/45330502633) hit duplicate artifact upload from duplicated steps.
- Classification: workflow authoring defects. Later sanitizer/native failures after long clean builds also exposed poor feedback ordering, not permission to drop checks.
- Correction: patch from verified workflow baseline; validate YAML, unique steps and shell blocks; scope artifacts by attempt. Compile new native targets and run focused normal/SAN/native qualification before full clean builds.
- Owner: build owner owns workflow integrity; Scrum Master owns feedback ordering and terminal status visibility.
- Regression/check: exact-source complete workflow and artifact provenance, with both clean builds and all retained selections. Controlled failure-only diagnostics must name the unknown they resolve; diagnostic/cancelled runs never qualify.

## Execution rules adopted for completion

1. Freeze interfaces and real dependency schemas early; hand over absolute paths and headers before dependent work starts.
2. Assign disjoint whole vertical epics with one accountable implementation owner and independent acceptance owner. Integrate real services, storage and transport; avoid mocks that invent richer contracts.
3. Deliver compound changes that close complete acceptance criteria; component micro-PR counts are not story completion. Keep each unmet AC visibly open.
4. Run focused target-GCC normal, sanitizer and native checks first. Include every new executable in early compilation; retain two independent clean builds, warning policies, leak checks and prior test selections.
5. After changes settle, obtain one complete qualifying run at the exact final source. A new failure-driven fix requires fresh exact-source qualification; earlier green fragments cannot be combined into a final pass.
6. Diagnose one concrete failure with bounded, allowlisted failure-only observations. Remove intentional stop/diagnostic workflow steps before qualification; preserve failed evidence and owned cleanup.
7. Avoid repetitive reviews, broad source refreshes and status polls. Read terminal evidence once; review again only for a concrete change, failure or unresolved concern.
8. Scrum Master tracks the completion critical path and blockers; Tester checks full AC evidence, source identity and actual native execution. Master publishes only the reviewed, qualified result.

## Efficiency and completion accounting

The requested 90% efficiency/time-token reduction is a target. Its comparable baseline, active effort and token usage are unmeasured; achievement cannot be claimed.
Recorded CI durations of 1,055 s and 784 s represent a 25.7% job-duration decrease across different component increments; PR30 recorded 807 s. These are not comparable end-to-end delivery measurements.
Directory reductions (11 to 3), reused sanitizer objects, scoped CI counts and nine-minute initial source readiness show concrete process changes, not delivered-story throughput or a 90% saving.
Record start/end, active effort, tokens if available, failed-run cost and ACs accepted for comparable deliveries before calculating a reduction. Exclude user-message interruption from active effort, but disclose elapsed delivery time.
Completion remains evidence-based: all 14 story ACs, runtime safety/provenance and required release/performance gates must pass. A green component workflow, synthetic local CLOSED or merged PR does not establish global fencing, successor authority or release acceptance.

## Completion critical path

A → Production lifecycle: durable Create/Start registration and joins, global fence/successor authorization, manifest ACTIVE and authenticated service readiness.
B → Composed Release A runtime: real admission/authority/backend execution, complete participant/commit/event provenance and strict oracle joins; UNKNOWN or incomplete evidence blocks safety PASS.
C → Remaining full-story and Release B/C work: replay/measurement/credits and their specified gates, then exact-source integrated qualification and AC-by-AC acceptance for all 14 stories. Preserve the existing dependencies and numerical release criteria.

## Completion integration failures (2026-12-06)

- Draft run 47693806935 rejected ambiguous GCC indentation in the new journal codec. The follow-up uses explicit braces throughout the affected control paths; `-Werror` remains enabled.
- Draft run 47694771852 collected independent compiler failures in one pass with Ninja `-k 0`: lifecycle lacked its recovery-reader link dependency, and the scheduler test used `assert` under `NDEBUG`, disabling checks and causing unused-variable errors. The lifecycle now links its direct dependency; the test uses explicit throwing checks that execute in release builds. Both normal and sanitizer failures remain excluded from acceptance.
- Independent tester review caught differing probe/native JSON clock types and a smoke trace horizon exceeding the native 90-second limit. Validated clock normalization and the 4,500-attempt cap have portable regression tests. These tests do not establish successful Docker execution.
- CI now preserves selected failure artifacts with `always()`. Private keys, certificate provisioning directories and raw configuration mounts are excluded. Draft smoke and focused green results never replace the complete retained qualification lanes.

- Run 47695572980 failed configuration because a truncated tool read was mistakenly published as CMake source. This was an agent publishing defect, not a compiler defect. The intact file was restored in 9321bb5; publishing now reads bounded JSON chunks, rejects truncation notices and retains exact source content. The shared launch journal is a direct library dependency of both recovery and lifecycle.
- Run 47695784701 compiled all early executables but one lifecycle fixture incorrectly required zero removals when an uncertain authority Start blocked closure. Safe removal of two known never-started ingress containers is permitted; the strengthened test checks DRAINING, retention of the unknown live target, and blocked successor/recovery. All failed runs remain excluded.

- Draft run47699228439 passed focused normal/SAN tests and immutable packaging but failed actual supervisor startup. Component green is insufficient: preserve source-bound native failure artifacts and print selected bounded failure records when the client cannot download artifacts. Do not infer the cause or rerun full qualification before observing startup diagnostics.

- Run47700509930 preserved std::bad_alloc before any container Create. Configure used an iterator into read_only_mounts after push_back could reallocate it. Copy immutable identifiers/paths before changing a vector; do not retain iterators or references across mutations. Actual trace-mount service startup is the regression path, and a fresh native run is required after the fix.

## Native identity and supervisor placement (2026-12-07)

- The create-name failure was a contract mismatch: the production launcher emitted `drg-` while the qualified resolver required `rg1-`. Both now use one structural intent validator before Create; durable registration, exact CID checks and cleanup requirements remain unchanged.
- Draft run47733399900 passed 11 focused normal, 11 sanitizer and 8 witness-sanitizer tests, then failed actual worker readiness with `control_unauthorized`. Successful component tests did not qualify the deployment. Run47894285059 then resolved the native rejection to LinuxProcessReason6 (PermissionDenied), disposition3; this corroborates the separate permission observation.
- The bounded platform observer in [run47894285059](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/47894285059) confirmed that docker-default workers could read same-profile peers' process namespace metadata, while namespace metadata reads for the unconfined host coordinator returned EACCES. Matching numeric UID alone was insufficient under the observed LSM boundary. The probe's selected container profile and exact cleanup were independently retained; this separate job is diagnostic, not same-VM quota evidence.
- Corrective design: run the coordinator in its own constrained same-image container, retaining nonroot/capability/read-only restrictions and all native identity checks. Keep coordinator registration separate from the epoch spender roster and inspect its actual exit status. Never fix identity failures with unconfined mode, extra tracing capabilities or skipped provenance checks. Resolve native-tool ELF dependencies during image packaging as well as worker dependencies.
- A created container may expose an empty AppArmorProfile before Start and docker-default afterward; validate fields at their lifecycle boundary. The observer accepts only the bounded observed no-new-privileges representations, including Docker's added `label=disable`; explicit unconfined remains rejected.
- One earlier adapter regression failed and passed on a subsequent source run without an established cause. Bounded failure-only per-call observations were added. The cause remains unconfirmed; an isolated later pass is not proof of a product fix.

- Run47898029685 was rejected before creating jobs: the new artifact-list entry had ten spaces instead of the literal block's twelve. This was a publishing/workflow authoring defect. Bash syntax checks cannot validate YAML indentation. The corrected complete workflow is parsed with the available Ruby Psych YAML parser before publication; missing Python PyYAML is not a reason to skip an available full parser. No runtime result is inferred from this configuration-only failure.

- Run47898414654 passed11 normal,11 sanitizer and8 witness-sanitizer groups, then the constrained coordinator exited before ACTIVE. The new bounded failed-supervisor-result.json was written but absent from the smoke artifact/log allowlist, hiding its stderr after runner shutdown. Add every intended public failure transcript to both allowlists before native qualification; private PKI/config remains excluded. Coordinator-only diagnostic removal is not epoch fencing and its tombstone correctly blocks fresh follow-on launches. The next runtime cause remains unconfirmed until actual stderr is observed.

## Completion corrections and acceptance checks (2026-12-11)

- Run48786432994 passed constrained coordinator identity and reached authority preparation, which rejected `certificate_registry`. The generator issued clientAuth+serverAuth on every leaf; the registry correctly requires authority serverAuth only, adapter clientAuth only and replica both. Correct the synthetic issuer from an explicit trusted roster role map and verify only each role's required purposes. Keep the registry's exact-profile checks. Mocked issuer regressions are preparation; native restart/workload/fencing must qualify the corrected source.
- Independent benchmark tests caught false-PASS paths before publication: empty gate maps, missing tails/counts, truthy non-Boolean evidence, self-consistent but incorrect D8 denominators, errors counted as timely allowance, reused epochs, and drift during the fifth run. Validate required evidence and exact fixed workloads, recompute every per-run gate, and recheck provenance after collection. Five averages cannot rescue a failed run. Failed diagnostic removal or remaining containers yields UNKNOWN, never completed cleanup.
- The prior Dec7 diagnostic run remained queued without jobs when work resumed Dec11. One draft reopen retriggered execution. Queue cause was not established; do not label it an outage or treat queued time as active implementation effort. Continue independent work instead of repeatedly restarting expensive builds.
- Fast package metadata identified stock Noble Git1:2.43.0-1ubuntu7.4 and OpenSSL/libssl3t643.0.13-0ubuntu3.16; observed libssl-dev3.16 requires that exact runtime library. Record the metadata/run and pin these inputs, rather than copying a runner PPA candidate. Guest installation remains an independent check.

- Run48788916715 completed actual ACTIVE/workload/CLOSED with native exit0, but correctness remained failed: all20 offers returned UNAVAILABLE, authority reserved/published0, and replica exports were incomplete. Source review found fixture replica permissions empty even though AuthorityService requires exact tenant/operation authorization. Grant only the generated workload pairs to replicas, keep authority empty, and compare exact replica/adapter grants in the roster test. Do not repair this by weakening authorization, transport uncertainty or producer-completeness checks.
- The same run's strict-services SAN test failed ALLOW/LIMITED/uncertain-state assertions. Both fixture channels already preconnect, so cold TLS is not an established cause. Added at most six failure-only enum/state/timing diagnostics while preserving all59 original predicates, the20ms internal cap and60ms injected fault. Cause remains unconfirmed until observed; a later green run alone must not be labelled a causal fix.
- Retained reports were inspected through the isolated diagnostics/native-history-48788916715 workflow with the exact artifact SHA-256, bounded ZIP/report reads, read-only token scopes and no credential forwarding to artifact storage. This produced source-bound diagnostic evidence without rebuilding C++; the diagnostic branch is not a release or main-branch change.
- VM source review caught UUID visibility configured in once-per-instance runcmd even though sysfs permissions must be restored after reboot. The disposable guest now uses per-boot bootcmd for that visibility operation while Docker/bootstrap initialization remains once-per-instance. Cloud-init documents these frequencies at https://docs.cloud-init.io/en/latest/reference/modules.html#bootcmd and #runcmd. Eleven portable provisioning tests pass; actual reboot qualification is still required.

## Guest bootstrap and SDK refresh (2026-12-11)

- Full run48793470878 passed focused normal/SAN groups, actual20/20 strict smoke/history and three role-kill containment cases, then reported generic VM Unavailable. The million-commit and complete clean/SAN lanes had not run; do not infer their success from earlier groups. Move the unchanged VM check to the end of the full lane so an independent environment failure does not hide other evidence.
- The first remote probe attempted Docker before producing JSON and could crash when Docker was absent. Return bounded partial observations for expected missing tools/read failures; identity and exact-package checks still gate readiness. Preserve a fixed failure phase rather than raw exception text. Thirty-three mocked provisioning/orchestration cases pass, including redaction and cleanup; this does not prove guest readiness.
- Isolated run48923127035 observed matching readable UUID/boot evidence, cloud-init package errors and apt_pinned_version_unavailable. Old Git1:2.43.0-1ubuntu7.4 and OpenSSL3.0.13-0ubuntu3.16 were unavailable in current stock indexes, leaving Docker/dev packages missing. Cleanup completed. Do not increase boot timeouts or weaken exact pins to repair a package-selection failure.
- Fresh stock Ubuntu metadata in run48926921193/job150479555670 observed Git7.5 and OpenSSL3.18 and confirmed the other primary pins. Record image digests and available versions in docs/evidence/sdk-package-refresh-48926921193.json. Explicitly refresh host/guest pins; retain prior qualification historically and mark the new inputs frozen_pending_verification/validated=false. APT availability is input evidence, not a build or release PASS.
- Consumer review found vm_bundle correctly requires a validated SDK. Keep that guard: qualify the pending SDK with actual retained clean/codegen/native/SAN evidence, record SDK-only qualification, then rerun the controlled-VM/full checks at the new HEAD. A pending run stopped at this guard remains incomplete. Read observer package arguments from the lock to prevent stale diagnostic versions.
- Bounded model preparation run48921193603 passed21 tests independently of production code. It is not implementation-trace validation, universal proof, production credits or Release C delivery.

## Large-workload and evidence corrections (2026-12-12 UTC)

- Run48927876579 installed the refreshed SDK pins and passed11 focused normal,11 focused sanitizer and8 witness-sanitizer groups, real20/20 strict smoke/history and three idle containment cases. The first correctness epoch then ended with supervisor_failed/workload_failed; zero campaign commits were accepted. The cause is not established by that generic label. [Partial SDK evidence](evidence/sdk-refresh-native-48927876579.json) remains unqualified. Keep the lock pending.
- The million-commit failure masked the full clean/SAN/manifest checks. Move that unchanged campaign after those independent SDK checks and before the unchanged VM check. Retain failure status, all tests, sanitizer/leak settings and numerical thresholds. Add correctness-epoch supervisor/failure reports to both bounded output and artifact allowlists. Structured first-cause/progress/health flags are source-owned diagnostic data; arbitrary exception text stays excluded.
- The retained artifact was inspected by digest-pinned read-only diagnostic run48928913492, avoiding a C++ rebuild just to retrieve its result. It confirmed ACTIVE/workload_start followed by generic workload_failed; this is not enough to assert a quota defect, timing cause or successful cleanup/fencing beyond the recorded evidence.
- Independent review found that the standalone runtime checker could evaluate supplied timestamps without clock provenance, and mapped missing history to FAIL. Runtime qualification must join frozen launch/native CLOSED identity, roster, participant clocks and producer ownership. Missing/incomplete evidence is UNKNOWN/nonzero; actual semantic contradictions remain FAIL. Pure timestamp fixtures explicitly exclude runtime acceptance.
- Saved PASS summaries and matching hashes alone did not join benchmark observations to owned receipt/outcome stages. Recompute independent raw history and observation consistency at the consumer boundary. Synthetic glue fixtures must explicitly mock the oracle; add a negative control where matching summaries and nonparseable raw history still fail.
- Native workload timing sampled after HandlePrepared, including backend work. Capture immutable handler-entry/first-terminal admission timestamps; preserve final backend outcome separately. Require the exact-measurement marker for new capacity claims and do not silently relabel legacy handler-return latency. Native compilation and qualification of this correction remain pending.
- Guest diagnostics initially counted recoverable cloud-init warnings as fatal errors. Separate fatal counts, warning counts and per-stage completion. Run48928199270 reached completed package processing with a dpkg failure; run48928972285 instead timed out during a still-progressing final package stage with zero fatal errors. Both remain UNKNOWN with completed owned cleanup. One isolated600-second diagnostic observation is used to collect the completed transaction; product boot300/full1200 limits are unchanged. Do not call warning-only progress a fatal installation error or claim the longer observation qualifies the product deadline.
- Run48930315169/job150490703117 finally classified `guest_disk_full` and `dpkg_tar_failed` from bounded cloud-init/module/APT terminal windows. Exact package versions were available; the guest lacked disk capacity. The correction explicitly grows only the new owned qcow2 overlay to12GiB, verifies its virtual size/backing, and enables guest root growth. The0400 pinned base is unchanged. Before PROVISIONED, require ≥11GiB root capacity and ≥4GiB available for transferred artifacts/two histories. These are fixture capacity reservations, not quota/performance results.23provision and14orchestration tests pass; the fresh isolated native observation remains required.


## Native stress first cause and diagnostic lane (2026-12-13 UTC)

Run49022256914 completed two99-group clean runs, all retained SAN lanes,12matching generated files and exact SDK manifest verification before the strict campaign failed. Treat SDK qualification separately from failed product qualification. Candidate SDK metadata can become validated without claiming quotas, throughput, reboot or release acceptance.

Bounded engine/IPC first-cause data replaced the generic workload_failed label. Run49068330877 found ValidateUnresolved at AfterResponseDeadline; run49069278775 found WitnessCommitFailure at Receive, with possible commitment and2.75ms before-send/11.5ms response time. Neither supports removing identity checks, refunding a debit, suppressing DRAINING or extending request deadlines. Normal-only native diagnostics collect causes quickly; the complete final checks are retained.

The first VM diagnostic failed before provisioning because its workdir did not start rgvm-ci-. Keep ownership guards and fix the caller. The12GiB virtual disk's usable filesystem is about10.58GiB; a size-minus1GiB assumption wrongly rejected a healthy root with about7.98GiB free. Use explicit8GiB usable/4GiB free reservations plus the verified selected-disk ceiling. Run49022439814 then reached PROVISIONED with exact pins/identity and completed cleanup. This is bootstrap evidence, not controlled reboot or performance acceptance.

Independent operational lanes keep stress failure from hiding post-forward containment and fenced credential-rotation evidence. A confirmed Forwarded counter is evidence of prior committed backend work; generated counts are not. A missing/stale marker must prevent SIGKILL. Old TLS credentials are rejected only when a valid new endpoint is positively bracketed and an actual certificate alert is observed; timeout/reset alone is never a rejection PASS.


## 2026-12-13: independent operational diagnostics

- Run49070774405 at1ec9297 passed actual post-forward authority, witness and replica kill containment. All three barriers bind ACTIVE/workload/forwarded observation/kill ordering to the same epoch and clock, and require known native exit. This is stronger than earlier idle kills, but admission history remains UNKNOWN and lost-ACK safety NOT_EVALUATED. Keep those scopes explicit.
- Run49070612079 atf8035213 tested eight witness workers with unchanged100k/5000s⁻¹ trace and deadlines. It failed with witness_healthy=false; increasing worker count is not an established fix. Keep the four-worker baseline and inspect durable-writer/ownership overhead, preserving uncertainty-driven drain.
- Controlled VM run49070660365 at22a3ac8 reached transfer then returned guest_extract_image_load_failed. The report did not preserve the failed subphase, so the cause cannot be inferred from this generic label. Add finite installer phase/category labels and execute the embedded archive installer in SDK-free regression tests; never export raw remote stderr, credentials or private paths.
- Source inspection found another definite transfer follow-on bug: fixture_config expected four tool hashes while the new image/bundle/reboot contract requires five, including credential_rotation. Update the exact inventory together and reject missing/extra pins. This mismatch does not establish the cause of the preceding generic installer failure.
- The correctness journal counts both ALLOW and LIMITED transitions. Its commits count is a validated-decision count, not admitted requests; replacing it with offered/delivered/error counts would weaken the million-decision safety gate. Keep high-load performance qualification and safety coverage visibly distinct.
- New native helper targets must participate in the early build, normal/SAN test regexes and appropriate sanitizer compile flags before image packaging. A new CTest entry alone does not ensure its executable was built in a selected-target CI lane.


## 2026-12-13: bounded finalization and Docker image-store compatibility

- Native run49124809403 atce199996 compiled the ownership optimization and passed7affected normal CTest groups, then failed unchanged stress at postresponse identity verification (stage10), Possible commitment. Phase timings alone do not identify the Linux probe reason. Do not label this a proven PID change or deadline expiry.
- Independent PRD8/SRD5 review approved LLD22§32: distinguish original caller eligibility/waiting from one nonrenewable authority-owned20ms ledger-finalization budget after commit. Retain fresh proofs/fsync/ACK, exact immutable transaction and tenant exclusion. Known matching completion after caller expiry cannot return ALLOW; real uncertain completion still drains. Validate-recovery/Abort share one fixed cleanup budget. Client20ms/adapter50ms and numerical gates stay unchanged. Implementation and fault tests must qualify this refinement before any acceptance claim.
- VM run49124543728 at85eb769 passed source/hash extraction, binary install and image load, then failed guest_install_image_identity_assertion. The new subphase label avoided another generic failure investigation. FreshDocker29 containerd image-store IDs may differ from legacy configuration IDs ([maintainer discussion](https://github.com/docker/cli/issues/6670), [Docker documentation](https://docs.docker.com/engine/storage/containerd/)). Pin and verify classicoverlay2 in the owned disposable guest before daemon startup; never relax exact image equality or modify the host daemon. The old report does not itself prove the effective backend. Actual rerun is still needed.


- Finalization candidate49126311299 atd3bbfea passed7affected normal groups and actual100k stress lifecycle ACTIVE→workload→CLOSED/nativeexit0, but independent history was UNKNOWN (unsealed/incomplete producer), so acceptedcampaigncount remains0. Structural lifecycle success is not safety evidence. CallerPossible must be distinguished from a missing producer event; preserve actual publication failures, all independent reconciliation and complete-history requirements. Future diagnostic artifacts retain bounded producer summaries and raw synthetic histories instead of only the first generic reason.
- Full source49125119209 atb4940fa failed earlySAN compilation of credential_rotation_probe.cpp: GCC13 emitted maybe-uninitialized in the std::regex/std::function instantiation under O2+ASan/UBSan+Werror. Replaced fixed-format regexes with equivalent bounded allocation-free ASCII validators and boundary/malformed/all-byte tests. No warning, optimization or sanitizer flags were disabled. Focused026262e run49126576582 compiled both normal/SAN probes and passed the contract test in both builds. Full-source qualification is still required.
- Classicoverlay2 VM candidate49126172847 reached complete orchestration and actual reboot observation, but returned FAIL without exported phase-specific reboot blockers. This means the earlier image transfer passed; it does not qualify reboot, fencing or credential rotation. Retain the exact result and add bounded phase-specific failure evidence before diagnosing a new cause.

- Run49195436284 compiled candidate code and passed7of8normal groups; the RPC deadline test used UINT64_MAX to simulate ordinary expiry while expecting Abort. The new checked cleanup budget correctly cannot exist at UINT64_MAX. Changed that fixture to finite+10s expiry, preserving all original deadline/no-debit/one-Abort assertions. Separate engine overflow tests retain no-charge/drain checks. No production overflow check was removed.


## Original deadline preservation — typed one-VM bound

Retained-artifact-only run49198390837 proves an actual charged transition2020886ns beyond its frozen original deadline. Runtime and checker both use scheduled arrival, so the checker is not changed. Clock bridge read order can extend deadlines by sampling gaps, and gRPC relative timeout propagation cannot independently preserve an exact original bound. The candidate carries mandatory presence-bearing field6 unchanged across both hops, applying original/transport/D6 minimums while server time alone drives accounting. Pre-release legacy messages fail closed and all participants require one new exact-source/image fenced epoch. See deadline-counterexample-49198390837.json and LLD23§32.5; no safety pass claimed.

Root initially named a new contract-test variable zero, colliding with the existing AdmissionDecision zero in main. Independent review caught it; renamed zero_deadline before qualification. Fast CI explicitly builds/tests rateguard.contracts, so this cannot be hidden by a partial test selection. New schema and fixtures still require complete source qualification.


## 2026-12-21: typed-timeout accounting and independent event causality

- Native49601338652 failed GCC13 -Werror maybe-uninitialized in nested optional drain diagnostics. Construct value-initialized status and emplace nested fields explicitly; no flags disabled. Correctedfebcea91 run49602538735 passed12affected normal and6SAN groups, smoke/history20PASS, and100k lifecycle CLOSED/nativeexit0, but failed history stage ordering. Component/lifecycle success is not full safety acceptance.
- Immutable retained artifact16910707365, independently inspected by read-only50874788066, contains adapter UNAVAILABLE before replica completion. Adapter timeout is a separate event, not receipt of a later replica response. Correct only that proven causal edge. Preserve known ALLOW/LIMITED ordering, commit→response, offer-before-all, hashes/seals, original deadlines, conservation and no-error-forwarding. Include negative successful-response reversals so a checker correction cannot become a general timestamp waiver.648journal transitions and0latejournal commits in100koffers do not meet the million-attempt or performance gates.
- Lost/wait-expired Commit may leave accounting known only after a separate bounded proof. QueryAck durable alone cannot establish live applied state or reopen drain. New read-only proof requires exact permit/postimage/version/hash, durable ACK and non-draining writer/state, plus fresh peer/clock/epoch checks. Original caller still gets an error; no retry/refund/lateALLOW. Preserve full native qualification after promotion.
- VM49600340577 advanced to successor ACTIVE; credential probe failure is the current blocker. Surface bounded native exit/strict allowlisted proof fields rather than inferring certificate rejection from timeout or generic wrapper error. No TLS gate relaxed.
- Historical component acceptance must be requalified after behavior-changing wire additions; mutable context labels are not independent current-source evidence.

- Follow-on retained inspection50875874107 isolated two remaining authority-error-to-replica-deadline reversals. The shorter replica wait can expire before authority abort/commit; only response outcome7 gets this independent-event exception. Known ALLOW/LIMITED still requires ordered matching evidence. Tested correction50876294252 verifies648decisions with complete artifact histories.99981terminalerrors and19timely terminal quota responses among100000delivered attempts expose a separate severe responsiveness failure; safety replay PASS cannot qualify this service gate.


## 2026-12-21: decision counters, mutation expectations and bounded diagnostics

- Full run 50876673769 passed both 102-group clean builds, retained sanitizer lanes and exact SDK equality. Its first 100k history passed for 360 decisions, but `strict_decisions` incorrectly also included 1,437 uncharged authority errors. Separate terminal events from journal-backed decisions. Preserve exact journal equality and the million-decision target; do not count errors to reach it. Valid checksums also cannot make a None/zero terminal outcome acceptable.
- Mutation generators use exact source anchors. Nesting a production guard requires updating the anchor with an exact-one replacement check. When new independent tests detect the same seeded defect, update the harness to require every expected rejection exactly; never substitute arbitrary nonzero exit acceptance. Run 50905931283 exposed the old singleton expectation. Corrected 50906732376 passed six normal and six ASan/UBSan groups.
- Cache immutable certificate parsing facts only behind exact request-owned identity/registry/byte binding. Keep fresh authorization and time-validity checks at every boundary. Component tests do not establish latency improvement; rerun the original workload before making that claim.
- VM failures need bounded evidence at initial startup as well as successor startup. Preserve fixed status fields and allowlisted codes; do not export raw stderr or treat a missing failure explanation as certificate rejection. Thirty-five portable VM tests pass; actual recovery acceptance remains pending.


## 2026-12-22: preserve failure evidence across the complete pipeline

- Test the producer, assessment, outer projection and serialized artifact together. A correctly bounded inner diagnostic is useless when the public CI wrapper drops it. The 94-test VM suite now exercises that complete path and rejects malformed or private nested data.
- A gRPC certificate-rejection alert generated inside OpenSSL may not reach the wire when both TSI and the outer handshaker return before transmitting failure output. Controlled pinned-SDK observations reproduce missing alerts; this does not mean the old certificate was accepted. Keep the original alert gate false until actual evidence satisfies it.
- Diagnostic protocol controls must survive setters inside the reused production probe. Record fixed minimum/maximum bounds and observed completed-handshake versions rather than labelling a requested cap as a proven negotiated protocol. An SSL callback wrapper must match the actual SSL_CTX API used by the source.
- Verify the patch artifact itself against independently reviewed postimages. Root found that an intermediate patch file lagged the reviewed source files and regenerated it before publication. Source archive hashes, official distro patches, local patch identity and custom SDK library hashes must remain distinguishable from official package qualification.
- Journal CallerWait expiry identifies the failed budget boundary, not the expensive operation. Do not claim a disk bottleneck or relax the 20 ms bound from that label alone.


## 2026-12-22: SDK build-only dependencies and result parsers

- Building grpc_cpp_plugin from source requires libprotoc-dev even when the official plugin binary was sufficient for earlier application builds. Use the verified matching Protobuf version and record this additional build-only dependency; do not guess or float package versions.
- JSON object key order is not a record discriminator. Run 51120921328 completed native SDK/TLS controls but lost their structured verdict because the exporter looked for diagnostic_only as the first key. Fixed-schema parsing now accepts reordered records, rejects unknown/private fields, verifies case inventory and numeric types, and detects disagreement between raw proof fields and the native predicate. Print finite passing records before export so a collector failure does not erase useful native evidence.
- Test-only SDK source overlays must explicitly enable CTest when upstream tests are disabled and inherit the SDK's private include paths. Authored native fault tests are not evidence until compiled and executed under the actual source-built SDK.


## 2026-12-27: source-built SDK and VM startup diagnostics

- SDK prototype run [51124100482](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/51124100482) passed both actual-source failure-test groups normally and under ASan/UBSan, plus both TLS control groups in each build. Eight controlled observations reported fatal certificate alert 48 with positive controls and verified identities. This is component evidence only; production SDK lock, full clean reproduction, packaged VM recovery and release gates remain unqualified.
- The first SDK source build stopped at missing libprotoc-dev after source and patch verification. Derive the build-only package version from the frozen Protobuf input, verify signed repository metadata, and record it separately. Do not relax package pins or silently change the production build lock.
- A later collector rejected otherwise completed controls because it matched JSON key order. Parse structurally with a finite field/type inventory and compare raw observations against the native acceptance predicate. Missing alerts remain failures. Test reordered fields and malformed/private fields before another expensive native build.
- VM run [51849597611](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/51849597611) stopped before provisioning: rgvm-sdk-* violated the existing rgvm-ci-* work-directory contract. One environment value now feeds both the early preflight and orchestration, using the same validation helper. Preserve fresh ownership, private/public separation and the socket-path length bound.
- Run [51891605326](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/51891605326) passed SDK/TLS component checks but failed successor startup with StartUncertain. It did not reach credential rotation. That label alone cannot identify a Docker HTTP error, transport deadline, clock failure or exception. Commit 3ac7c7c adds only bounded failure categories and retains the original uncertain-start return, durable dispatch record, deadlines and fencing. Its three projection tests pass; native diagnosis is pending in run 52145306545. Never retry an uncertain start or classify a timeout as certificate rejection.
- Witness CallerWait in run 50907880884 also conflates expiry before queueing with expiry while waiting after queueing. A source-reviewed diagnostic split is being prepared; no queue, disk or scheduling bottleneck is established. Keep the original 20 ms completion budget and uncertainty-driven drain while gathering discriminating evidence.


## Diagnostic portability and evidence completeness (2026-12-27)

- Run 52147766666 failed a diagnostic test before artifact download: Python 3.12 reached the object-row guard for deeply nested JSON while the local parser raised RecursionError. Test semantic rejection and redaction, and exercise parser exceptions deterministically; do not assume which safe validation layer fails first. The corrected test-only source passed all 11 tests in run 52148022806. No production parser behavior or acceptance gate was weakened.
- That read-only run verified the immutable failed-run archive without rebuilding. All 100000 frozen attempts lacked adapter observations, so timing distributions are UNKNOWN. Missing files cannot be counted as zero delivery or repaired with invented samples. Inspect producer export/shutdown before spending another native run on evidence that cannot be retained.
- Run 52146051578 passed 12 normal and seven sanitizer groups plus 20 smoke decisions, but stress failed. Its stage8/error17 is a local receive classification, including zero bytes, syscall/ancillary failure or credential mismatch. Server deadline/proof failures can close the connection without an encoded error. A roughly 21 ms response bucket is compatible with expiry, not proof of it. Preserve Possible commitment and fail-closed behavior while distinguishing causes.
