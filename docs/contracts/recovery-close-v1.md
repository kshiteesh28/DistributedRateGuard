# Recovery-close evidence v1

Status: proposed implementation; native qualification and controlled reboot evidence remain pending. Sources: PRD-024/025, SRD FR-008/022 and D5, HLD A-03, LLD sections8/21/29.

## Historical state and terminal evidence

Opening an existing ManifestStore is read-only. Its retained `ACTIVE` phase records historical activation; it never authorizes adoption or describes present-day process liveness. Normal live shutdown writes CLOSED through its owned store. Recovery retains that historical file and publishes a separate private `epoch-<id>/recovery-close.v1` after positive fencing and durable launch-journal closure.

The bounded canonical/checksummed record binds the exact domain/epoch/policy/authority/roster, canonical intent and actual historical manifest digest/phase/generation, captured closed journal revision/hash/prefix and close operation. Created CIDs must be durably Removed; never-dispatched records are distinguished explicitly. Missing preactivation manifests are represented as null only with corroborating preactivation evidence. Historical process identities are never rewritten.

Clock evidence distinguishes qualified same-boot exact-process fencing from an opaque verified same-host boot transition with anchor hash. Source revision comes from the compiled Git identity; executable SHA256 comes from the actual running image. Removed records attest the source's durable DELETE204/GET404 transition; the record does not invent a per-call HTTP transcript.

## Publication and verification

Only EpochSupervisor can publish. Write, file sync, no-replace link, directory sync, temporary-name removal, second directory sync and exact reopen verification must complete before recovery succeeds. Any uncertainty or leftover temporary file blocks replacement. Later journal appends are allowed only when the captured old closed prefix is unchanged and its revision has not rolled back. Source, binding or anchor changes fail closed.

`rateguard_recovery_inspect --runtime-root /absolute/root --domain <32hex> --epoch <32hex>` requires offline exclusive ownership and exports structurally validated canonical evidence. It does not establish current process exit. Native acceptance must independently verify exact CID absence, complete domain inventory and source-bound lifecycle observations. Console success, checksums, historical phases and diagnostic cleanup cannot replace those checks. Incomplete admission histories remain UNKNOWN; no quota or benchmark acceptance follows from recovery closure.
