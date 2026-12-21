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

## Constrained supervisor placement (proposed qualification change)

`tools/runtime/supervisor_container.py` prepares a dedicated supervisor container using the same immutable runtime image as its workers. This coordinator is outside the epoch's spender inventory: its labels use `io.rateguard.supervisor.*`, never `io.rateguard.domain`. Its actual host PID/start identity is sampled by the native supervisor itself; the Docker CLI PID is not a participant identity. The coordinator retains the existing runtime-root `owner.lock` for its entire native lifetime.

The coordinator runs as the invoking nonroot numeric UID/GID with all capabilities dropped, no-new-privileges, a read-only root filesystem, host PID/network namespaces and restart disabled. Only the Docker socket's group is added. Read-only mounts contain the exact hash-pinned supervisor executable, root-owned machine ID and local Docker socket; private runtime-parent and output directories are writable at their original absolute paths. The runtime image includes resolved ELF dependencies for both workers and native tools. There is no unconfined profile or namespace-check bypass.

A private host registration is durably written before Create; exact CID/image ownership is retained before Start is dispatched. Unknown Create/Start results are not automatically retried. Actual container ExitCode and nonrunning state determine native completion, rather than the attached Docker client's exit status. Wrapper cleanup concerns only its exact owned coordinator and cannot establish worker termination, epoch closure or successor permission.

This placement addresses an observed Linux security boundary: a docker-default worker could inspect an equally confined peer's namespace metadata but received EACCES for the unconfined host coordinator. Startup still verifies native credentials, boot/time namespace and process identity; an unexpected security profile or inaccessible identity remains a readiness failure. Portable wrapper tests and the platform probe are preparation, not composed runtime qualification.

Global wrapper registration is capped at1,024 records and16MiB, retained without eviction. Diagnostic coordinator removal retains a tombstone: subsequent launch is restricted to explicit recovery against that exact runtime root. It cannot authorize a fresh root or epoch. Terminal-only reopen after a VM reset cannot Start and requires diagnostic removal; the new native recovery coordinator must still establish every old-participant fence before successor activation. Normal wrapper removal is reserved for callers that have already verified native CLOSED and exact-removal evidence.

The full CI lane also prepares controlled disposable-QEMU recovery through `tools/runtime/vm_ci.py`: private pinned bundles/SSH fixtures remain outside public artifacts, an overall deadline and owned cleanup are mandatory, and cleanup failure yields UNKNOWN. Only `controlled-vm-ci-result.json` is exported. Exact guest git/OpenSSL package pins remain required inputs; missing pins block execution. No controlled reboot result is claimed by this tooling contract.
