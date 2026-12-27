# Strict Capacity Investigation

**Status:** source analysis and proposed measurements; no performance fix or acceptance claim.  
**Source reviewed:** `b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40` (`feature/complete-release-a`).  
**Scope:** Release A strict runtime; PRD8/SRD5 remain unchanged.

## What the source establishes

- Each adapter partition runs **64 blocking invocation workers**, with a **1,024-entry dispatch queue**. A row that reaches a worker at or after its scheduled arrival plus 50 ms is counted as missed, rather than receiving a fresh budget. See [RunTrace](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/tools/runtime_trace_runner.h#L63) and [runtime invocation](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/runtime/role_runtime.cpp#L607).
- The original deadline is `trace_start + arrival_ns + 50,000,000`; it is carried in the request. RPC conversion intersects the transport deadline, the original common-clock deadline and the 20 ms authority-wait cap. These bounds must not be extended to improve results. See [original deadline](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/runtime/role_runtime.cpp#L614), [adapter propagation](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/adapter/sample_adapter.cpp#L315) and [deadline capture](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/rpc/strict_rpc_common.cpp#L21).
- The adapter lifecycle mutex is released before the RPC. Authority tenant state has a per-tenant busy reservation; it does not hold one global mutex across every tenant's RPC. These are not evidence of a global adapter serialization bottleneck. See [adapter lifecycle](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/adapter/sample_adapter.cpp#L234) and [tenant reservation](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/authority/authority_engine.cpp#L399).
- The witness has **four IPC workers** and a **64-connection queue**. A Commit worker waits synchronously for the state machine/journal. The journal has one consumer and writes and fsyncs each new record before acknowledgment. See [witness bounds](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/supervisor/witness_server.cpp#L30), [dispatch](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/supervisor/witness_server.cpp#L259), [Commit wait](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/supervisor/witness_server.cpp#L367) and [write/sync](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/supervisor/journal_writer.cpp#L493).
- Each witness call creates a new Unix connection, checks peer credentials, and performs fresh process proofs before send and after response; the server independently checks the authority process. The native proof reads multiple kernel process/namespace records. See [client call](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/authority/local_witness_client.cpp#L147), [server proof](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/supervisor/witness_server.cpp#L280) and [native proof](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/platform/linux_process_probe.cpp#L203).
- Journal integrity checking reads the fixed header and retained last record, not the entire growing journal. Fresh ownership, clock and path checks remain around durable I/O. See [bounded contents check](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/src/supervisor/journal_writer.cpp#L226).

## Necessary capacity arithmetic, not measured throughput

Assume 5,000 checks/s all reach a strict ALLOW or LIMITED transition, without retries or cleanup:

| Resource | Required work | Necessary average service/occupation |
| --- | --- | --- |
| Four witness workers | Validate + Commit = 10,000 IPC jobs/s | At most 4 / 10,000 s = **400 µs/job** |
| One journal worker | 5,000 new transition records/s | At most 1 / 5,000 s = **200 µs/record** |
| 64 adapter workers, N=1 | 5,000 blocking invocations/s | At most 64 / 5,000 s = **12.8 ms/invocation** |

These are saturation limits with zero scheduling margin, not sufficient conditions for p99 ≤5 ms. Journal service includes integrity checks, serialization, write, fsync and publication. IPC occupation includes time waiting for the journal. Retries, cleanup and rejection traffic change this work mix. Increasing N adds adapter partitions; it does not multiply the single authority/journal capacity.

## What was actually observed

[Run 50907880884](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/50907880884), source b6 above, completed 103 test groups in each of two clean builds and retained sanitizer checks, but the strict correctness campaign failed in its first epoch with `supervisor_failed`. The witness reported error19 (`DurabilityUncertain`) and stage14 (`CallerWait`).

That stage was ambiguous in this source: both an already-expired submission and expiry while waiting used14; a waiting clock-read failure also used14. This observation does **not** establish an fsync bottleneck, a successful million-decision campaign, or capacity acceptance. A witness trace-progress count of zero is expected because the witness does not run the workload generator.

## Ranked next evidence

1. **Use the already-published diagnostic split first.** New stages19/20 distinguish prequeue expiry and waiting clock failure;14 remains queued expiry. Preserve the existing 20 ms budget and first-cause latch. Existing witness failure diagnostics already expose bounded before-send, response and after-response durations in 250 µs buckets. Interpret saturation and first-cause races explicitly.
2. **Analyze existing complete artifacts offline.** Join frozen ordinals, acceptance attempt IDs/deadlines, observations, journal commit timestamps and authority/replica events. For each attempt compute scheduled time `S = deadline − 50 ms`, receipt lateness `receipt − S`, worker dispatch delay (producer scheduling plus queue wait), remaining budget `deadline − receipt`, and first terminal latency `terminal − receipt`. Report 100 ms offered-time bins with delivered/missed, outcomes, commits and delay/latency distributions. Separate pre-failure traffic from subsequent fail-closed errors. No new enforcement-path clocks are needed.
3. **Respect missing evidence.** In this source, `release_a.py` raises on supervisor failure before copying the journal/closed manifest and combining observations or producing the acceptance manifest ([failure boundary](https://github.com/kshiteesh28/DistributedRateGuard/blob/b6dc6b8841d3b506ca0f2bfc1b5aa8744d6cdd40/tools/runtime/release_a.py#L576)). Per-role histories and observations are already mounted under output/histories and may exist, possibly unsealed; inspect only the existing diagnostic artifact allowlist. If the required deadline/start binding or complete join inputs are absent, the corresponding distributions are unknown. Do not export private configuration to reconstruct them or use incomplete history as acceptance. A later collection change could preserve the known workload start and a derived frozen attempt mapping explicitly as diagnostic-only NOT_EVALUATED evidence; it must not create an acceptance claim.
4. **Only if queued expiry persists:** propose one bounded, failure-only journal progress snapshot distinguishing queued, validation, write, sync and publication. Its synchronization and cost need review before implementation. Phase alone would show where the worker was observed, not duration or causality; fsync duration requires a separately justified seam.

## Changes deliberately not selected

No thread-count increase, trust-proof cache, deadline extension, integrity-check removal or batching policy is selected by this analysis.

Group commit is only a future candidate requiring contract review. It must preserve ordered complete records, per-record immutable identity and acknowledgment mapping, all integrity checks, crash uncertainty, original caller and owned 20 ms completion bounds, bounded queue/memory, and a successful fsync covering every acknowledged record. No acknowledgment may precede that sync; batch waiting cannot extend deadlines or reinterpret uncertain outcomes. Any conflict with the accepted per-record contract requires explicit design change control. Measurements must first establish that journal service is the limiting resource.

## Follow-up: receive-path failure in run 52146051578

[Run 52146051578](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/52146051578), source `7fe69aae`, passed 12 targeted normal groups, seven targeted sanitizer groups and the 20-attempt smoke check. The 100,000-attempt correctness run failed. These component passes are not release acceptance.

The first authority diagnostic was `WitnessCommitFailure`, witness error17 (`OwnershipFailure`), commitment1 (`Possible`), stage8 (`Receive`), before-send bucket1, response bucket84 and after-response bucket0. The witness remained healthy with no journal-drain diagnostic. The earlier stage14 journal failure was not reproduced in this run.

### Exact classification map

The [client source at this revision](https://github.com/kshiteesh28/DistributedRateGuard/blob/7fe69aae/src/authority/local_witness_client.cpp#L172) is unchanged from b6:

| Path | Actual source behavior | What the diagnostic establishes |
| --- | --- | --- |
| Client `Receive()` returns false | `recvmsg<=0`, truncated/missing/unexpected ancillary data or unsupported platform; descriptors received through SCM_RIGHTS are closed | Local receive failure, not a proven peer identity change |
| Client valid ancillary credentials differ from connected peer | Same stage8/error17 branch | A credential mismatch, indistinguishable from the preceding cases in the current export |
| Server duplicate/ownership/path proof fails | Close connection without a response | Can cause client receive failure; no encoded ownership verdict is sent |
| Server request deadline/probe/clock proof fails | Close connection without a response | Deadline expiry can cause the same observable client stage8 |
| Server pre-send deadline/clock check fails | Close connection without a response, potentially after a commit | Client cannot infer whether commitment occurred |
| Decoded server error response | Client sets `RemoteRejected`, stage12 | Not the stage observed in this run |

See [client receive predicate](https://github.com/kshiteesh28/DistributedRateGuard/blob/7fe69aae/src/authority/local_witness_client.cpp#L63), [server request checks](https://github.com/kshiteesh28/DistributedRateGuard/blob/7fe69aae/src/supervisor/witness_server.cpp#L269) and [server response checks](https://github.com/kshiteesh28/DistributedRateGuard/blob/7fe69aae/src/supervisor/witness_server.cpp#L447).

`WaitFd` treats POLLHUP/POLLERR as readiness, after which a zero/error receive enters the generic branch. A zero-length receive alone does not distinguish orderly close from every possible zero-length record. Delegated ownership checks also collapse a failed `Live(owner/self)` process proof into `OwnerProcessChanged`; `Live` has its own 20 ms probe budget and returns false for a typed deadline failure ([delegated proof](https://github.com/kshiteesh28/DistributedRateGuard/blob/7fe69aae/src/runtime/witness_delegation.cpp#L11), [ownership collapse](https://github.com/kshiteesh28/DistributedRateGuard/blob/7fe69aae/src/runtime/witness_delegation.cpp#L121)).

The response bucket uses ceiling division by250 µs. Bucket84 therefore represents approximately **(20.75,21] ms**. This is compatible with a 20 ms cap and scheduling delay; it does not prove expiry, an EOF, an fsync delay or a process change.

### Proposed bounded classification, not implemented

Append local `WitnessFailureStage` values13–16: `ReceiveZeroLength`, `ReceiveSyscall`, `ReceiveAncillary`, `ReceiveCredentialMismatch`. Preserve existing0–12, error17, commitment mapping, syscall count, descriptor cleanup, first-cause latch and original deadlines. No witness-wire fields change. The existing engine packs stage into eight bits and readiness exports accept unsigned values≤255. A new receive stage must not qualify for accounting resolution restricted to typed `AfterResponseIdentity` deadline failures.

Test real Unix receive/close and ancillary rejection, descriptor cleanup, static numeric compatibility, unchanged failure-wire bytes and unchanged valid response handling. A minimal internal classification seam may cover otherwise nondeterministic syscall outcomes; no public test endpoint is needed.

If server-side discrimination is still needed, propose one atomic first-close record containing only finite reason, opcode (unknown0 allowed) and an optional **actual typed** probe reason. Expose it through WitnessServer → SupervisorWitness → role health → readiness allowlist, without changing health itself. Categories should separate owner duplication/validation, path checks, request deadline, process proof, clock, pre-send deadline, empty/invalid response and send failure. Record immediately before existing close paths with no extra clock, proof or retry. The first global close is not a correlation proof for a particular concurrent client failure.

**No deadline, error-code, commitment, trust or recovery behavior change is selected.** This is a diagnostic proposal; root review and independent tests precede implementation or another native run.


## Retained artifact inspection result

Read-only run [52148022806](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/52148022806), analyzer source 7ae12693, verified historical artifact17488205566 by exact archive SHA-256 and run/head metadata. The observed image/build source is 7992822ae8a40ef5cf37e4a77433a0e1c493f876. The frozen epoch contains100,000 scheduled attempts, but adapter observations and adapter history epoch headers are unavailable: observed0, missing100,000, status UNKNOWN, all latency quantiles null. This proves an evidence gap, not zero deliveries or a measured bottleneck. Release acceptance remains NOT_EVALUATED. See [the aggregate diagnostic](https://github.com/kshiteesh28/DistributedRateGuard/actions/runs/52148022806); no native workload was rerun.
