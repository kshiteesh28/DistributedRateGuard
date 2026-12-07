# Production launch v1

The supervisor executable is `rateguard_supervisor`. It retains exclusive runtime ownership, performs real Docker HTTP Create/Start and the complete durable epoch activation/fence sequence. [Runtime closure](../decisions/runtime-closure-v1.md) records the selected safety assumptions. Role binaries are `/usr/local/bin/rateguard-{authority,replica,adapter,witness}` and receive exactly `--runtime-config /run/rateguard/runtime.json --non-serving`.

## Invocation

```
rateguard_supervisor --launch-plan /absolute/plan.json \
  --runtime-root /absolute/new-runtime-root \
  --engine-api <qualified-version> --docker-socket /var/run/docker.sock \
  --observer-pidns-device <qualified-device> --observer-pidns-inode <qualified-inode> \
  --run-adapters --trace /absolute/frozen-trace.jsonl --timeout-seconds 100
```

The nonroot supervisor requires access to the qualified root-owned local Docker socket. The plan and runtime config files are private owned files. No image tag, clock/API version, policy or host provenance is guessed. `--run-adapters` runs the actual prepared adapter workload with a common monotonic start, waits for completion, drains every participant, and returns only after durable closure. Without that flag it serves until SIGINT/SIGTERM and then drains. A failed or unknown fence returns nonzero and retains history without a reset.

Recovery uses the same runtime-root, domain, Docker and observer arguments, `--recover --launch-plan /absolute/current-clock-plan.json`; the trusted input plan supplies the currently qualified clock and operation ID. Historical identities are read from validated retained inventories. It drains old actors and never adopts them into serving. A successor is explicit `--recover --successor /absolute/new-plan.json`; its epoch/incarnations must be fresh. Every old record must already have an acknowledged exact-resource removal fence and durable CLOSED. A changed clock alone remains unavailable. Proposed [host-boot anchoring](host-boot-anchor-v1.md) supplies an explicit verified same-VM reboot path; its native reboot acceptance remains pending.

## Plan schema

Objects have exactly the listed keys; duplicates/unknown keys are rejected. `schema_version` is numeric1. All remaining integral plan fields are canonical decimal strings. IDs are nonzero lowercase hex, epoch/incarnation/operation/domain32 characters and policy64. Example values below are schematic placeholders, not qualified identities.

```json
{
  "schema_version": 1,
  "domain_id": "<32 hex>",
  "epoch_id": "<32 hex>",
  "authority_incarnation": "<32 hex>",
  "policy_digest": "<64 hex>",
  "clock_identity": {
    "boot_uuid": "<32 hex>",
    "namespace_device": "<decimal>",
    "namespace_inode": "<decimal>",
    "monotonic_offset_seconds": "0",
    "monotonic_offset_nanoseconds": "0",
    "boottime_offset_seconds": "0",
    "boottime_offset_nanoseconds": "0",
    "clock_id": "1"
  },
  "operation_id": "<32 hex>",
  "containers": [{
    "role": "authority",
    "slot_id": "0",
    "participant_id": "authority",
    "incarnation": "<32 hex>",
    "create_operation_id": "<32 hex>",
    "image": "sha256:<64 hex>",
    "read_only_mounts": [{"source":"/absolute/authority.json","destination":"/run/rateguard/runtime.json"}],
    "control_directory": "/absolute/control",
    "history_directory": "/absolute/history"
  }]
}
```

The complete container array requires exactly one authority, one witness, one or more fixed adapters and one through eight replicas. Authority incarnation equals the plan authority incarnation. Slot IDs are unique for replicas; other roles use slot0. There are at most1024 participants over the complete retained launch history and at most1024 epoch records. The4MiB encoded journal and16KiB Docker JSON request caps also apply. Exhaustion blocks new launch without deleting historical records.

Each participant config is mounted at `/run/rateguard/runtime.json`. The CLI atomically writes its own actual host PID/start ticks/UID, qualified observer namespace, exact future manifest path and fixed participant control socket before creating that participant. It adds a read-only bind of the owned runtime root at the same absolute path so later durable manifests are visible. Explicit policy/certificate/key binds remain the caller's fixed plan. A requested frozen trace adds `/run/rateguard/workload.jsonl` read-only for adapters. The only writable binds are control and history directories at `/run/rateguard/control` and `/run/rateguard/history`. Those private directories are siblings or separate configured paths outside the runtime root, preserving strict artifact grammar.

The JSON runtime config itself is specified by `src/runtime/runtime_config.h/.cpp`; numeric fields there are numeric values. Workload rows and record completeness are specified by the runtime-history checker. The supervisor does not rewrite policies, tenant state, trust files or workload contents.


## Recovered closure export

An old manifest remains read-only during recovery and may retain its historical ACTIVE phase. [Recovery-close v1](recovery-close-v1.md) binds the independently fenced CLOSED launch-journal prefix to that actual retained manifest and tested publisher identity. Publication/reopen/anchor validation completes before recovery succeeds or a successor claim is minted. Offline recovery inspection is structural evidence; native exact-CID and complete inventory reconciliation remain mandatory.
