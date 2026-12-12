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

Every run requires complete independent strict-history verification, matching inventories/provenance, native CLOSED evidence and completed cleanup. Measured delivery must be ≥99.5% of scheduled arrivals; falling below this gate invalidates the run. ALLOW/LIMITED before 50 ms must be ≥99% of delivered attempts. Performance additionally requires nearest-rank p99 ≤5 ms over **all delivered attempts**, including errors/cancellations (sampled at cancellation); absent responses contribute the 50 ms deadline. Service additionally requires each conforming tenant's timely ALLOW ≥99% of its 3000 offered attempts and independently established below-knee capacity. The driver has no certified independent capacity-knee input: service remains blocked; no Boolean override qualifies it.

Reports publish per-run scheduled/delivered/missed/responded, timeouts, quota limits, cancellations and dependency/identity errors, individual gates and p99 range; averaging cannot rescue failure. Incomplete evidence yields UNKNOWN. Exit codes are 0/1/2 for PASS/FAIL/UNKNOWN.

Run deadlines cover provenance, collection and qualification: 120–900 seconds, capped by remaining campaign budget (120–4500 seconds). Cleanup has bounded grace beyond that budget. Private directories retain raw PKI/history (0700 directories, 0600 files): history ≤1 GiB−1 byte, artifacts ≤2 GiB/run. Separate new public directories expose only bounded summaries (≤2 MiB/file). Release A/B acceptance, uninstrumented performance, paired credit medians, authority reduction and admitted-cost comparisons remain `NOT_EVALUATED`.
