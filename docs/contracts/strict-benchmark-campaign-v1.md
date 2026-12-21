# Strict benchmark campaign v1

This proposed tool contract prepares strict, history-instrumented D8 evidence. It changes no PRD/SRD requirement and claims no native benchmark or release acceptance result.

Run on nonroot Linux with qualified local Docker access:

```sh
python3 tools/runtime/benchmark_campaign.py \
  --source-root /absolute/source --build-dir /absolute/build \
  --image-manifest /absolute/image.json --host-manifest /absolute/host.json \
  --private-dir /absolute/new-private --output-dir /absolute/new-public \
  --workload performance --replicas 3 \
  --run-deadline-seconds 600 --campaign-deadline-seconds 3300
```

One invocation selects `performance|service` and `1|3|8` replicas. N=3 is the proposed gate configuration; N=1/8 provide sensitivity only. Exactly five independent fresh epochs/authority incarnations start with full buckets, each warming up 30 seconds before measuring 60 seconds; no retries occur.

The host manifest requires exactly `schema_version: 1`, optionally `notes` (string, at most 4096 characters); unknown keys fail. Its SHA-256 freezes auxiliary operator notes, not physical CPU/RAM or noisy-neighbor qualification. Actual probed clock identity, Docker server, observer PID namespace, kernel, CPU count/affinity and cgroup limits are frozen and rechecked; unavailable limits remain explicit. Source commit, immutable image ID, image/binary hashes, generator/evaluator/driver hashes, strict policy, deterministic schedule hash and instrumentation are pinned.

Every run requires complete independently recalculated raw history/observation verification, matching provenance, native CLOSED and completed cleanup. New native data must carry `first_terminal_admission_v1`: handler-entry receipt through exact Stage4 admission terminal, with backend outcomes separately reported. Measured delivery must be ≥99.5%; timely ALLOW/LIMITED within50ms must be ≥99% of delivered attempts. Performance requires nearest-rank p99 ≤5ms over every delivered attempt, including errors/cancellations; missing responses contribute50ms. Service separately requires each conforming tenant's timely ALLOW ≥99% of its3000 offered attempts.

Service/N=3 additionally requires paired `--capacity-evidence PUBLIC --capacity-private-dir PRIVATE` inputs from [capacity measurement v1](service-capacity-knee-v1.md). One independent raw recalculation binds source/image/actual-host/instrumentation/schedule; all input hashes are frozen and rechecked after run five. Missing, invalid, unbracketed or changed evidence yields UNKNOWN; a Boolean cannot qualify it. Actual capacity evidence has not been collected. N=1/8 sensitivity cannot substitute.

Reports publish per-run scheduled/delivered/missed/responded, timeouts, quota limits, cancellations and dependency/identity errors, individual gates and p99 range; averaging cannot rescue failure. Incomplete evidence yields UNKNOWN. Exit codes are 0/1/2 for PASS/FAIL/UNKNOWN.

Run deadlines cover provenance, collection and qualification: 120–900 seconds, capped by remaining campaign budget (120–4500 seconds). Cleanup has bounded grace beyond that budget. Private directories retain raw PKI/history (0700 directories, 0600 files): history ≤1 GiB−1 byte, artifacts ≤2 GiB/run. Separate new public directories expose only bounded summaries (≤2 MiB/file). Release A/B acceptance, uninstrumented performance, paired credit medians, authority reduction and admitted-cost comparisons remain `NOT_EVALUATED`.
