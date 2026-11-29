# Docker Inventory Diagnostic Contract v1

**Status:** Selected internal component contract, revision 1 (2026-11-28); source implementation and verification pending. It is read-only and grants no launch, stop, activation, reset, closure, or successor authority.

**Inputs:** PRD 8, SRD 5 (especially D5/D6, FR-008, FR-022, AT-09/AT-28), HLD 5, LLD 12, `epoch-artifact-layout-v1`, and the current `IRecoveryProcessController` / `IUnixHttpTransport` contracts.

## Purpose and boundaries

The existing `BootstrapRecoveryReader` reads only local `epoch-*/intent.json` and optional manifest artifacts; it does not query Docker. The existing `DockerProcessController` can inspect or request stop only after an exact container ID is known. This component adds bounded read-only observations to connect those boundaries: enumerate containers bearing a trusted runtime domain label and resolve a persisted Create intent's exact canonical name to the runtime-assigned full ID.

The current BootstrapV1 artifact does **not** persist `create_name`. This does not block implementing the pure resolver API with a trusted typed caller input, but it blocks using that API to clear a real unknown-Create recovery until a later durable CreateIntent schema records the name before dispatch. Do not migrate BootstrapV1 or reconstruct the name from Docker's runtime response in this diagnostic slice.

Results are observations of Docker's response at one point in time. A complete list is not an atomic inventory, a proof that no request is pending, evidence that a Start was not dispatched, proof of process exit, or permission to activate/reset. An empty list is not exit evidence and must not create `safe_to_reset`, `all_stopped`, `closed`, or successor-token fields. A name `404` is diagnostic `NotFound`, never proof of absence: a Create may still be pending on the same boot. Malformed, incomplete, oversized, conflicting, or unknown results fail closed.

The scope value and expected identity must originate from a separately validated durable runtime profile/inventory. The Engine's own labels never authorize a participant. No external HTTP target, caller-provided URL, shell command, container command, environment, image, or arbitrary daemon response body is surfaced.

## Proposed internal API

```cpp
namespace rateguard::supervisor {

struct DockerDomainInventoryScope {
  RuntimeDomainId domain_id; // exactly 16 bytes, nonzero
};

struct DockerCreateIntentIdentity {
  RuntimeDomainId domain_id;
  EpochId epoch_id;
  IncarnationId authority_incarnation;
  PolicyDigest policy_digest;
  ParticipantRole role;
  uint32_t slot_id;
  std::string participant_id;
  IncarnationId incarnation;
  OperationId create_operation_id;
  std::string create_name; // exact name already persisted before Create
};

enum class DockerInventoryIssueCode : uint8_t {
  MalformedRow, MissingIdentity, InvalidContainerId, MissingLabel,
  LabelMismatch, InvalidLabelValue, InvalidCreateName,
  DuplicateContainerId, DuplicateCreateName, CreateNameConflict
};
enum class DockerInventoryCompleteness : uint8_t { Incomplete, Complete };

struct DockerInventoryIssue {
  DockerInventoryIssueCode code;
  std::optional<uint32_t> response_index; // zero-based list index; absent for name lookup
  std::optional<std::string> canonical_container_id; // diagnostic only
};
struct DockerDomainContainerRecord {
  DockerTargetBinding binding; // all 8 exact labels + canonical full 64-hex ID
  std::string create_name; // one validated canonical name, without leading slash
};
struct DockerDomainInventory {
  RuntimeDomainId queried_domain;
  DockerInventoryCompleteness completeness{DockerInventoryCompleteness::Incomplete};
  platform::MonoNanos completed_at;
  uint32_t response_row_count{};
  uint32_t records_omitted_count{}; // valid decoded rows beyond the retention cap
  std::vector<DockerDomainContainerRecord> records; // sorted by full ID
  std::vector<DockerInventoryIssue> issues;          // bounded, stable order
  bool issues_truncated{};
};

enum class CreateNameObservation : uint8_t {
  IdentityMatched, NotFoundDiagnostic, Conflict
};
struct DockerCreateNameResolution {
  CreateNameObservation observation{CreateNameObservation::Conflict};
  std::optional<DockerTargetBinding> observed_binding; // only on exact match
  std::optional<DockerInventoryIssue> issue; // may retain a canonical candidate ID
  platform::MonoNanos completed_at;
};

using DockerDomainInventoryResult =
  std::variant<DockerDomainInventory, DockerControllerFailure>;
using DockerCreateNameResolutionResult =
  std::variant<DockerCreateNameResolution, DockerControllerFailure>;

class IRecoveryProcessController {
 public:
  virtual DockerDomainInventoryResult ListDomainInventory(
      const DockerDomainInventoryScope&, ControllerDeadline,
      const std::atomic_bool& cancel_requested) noexcept = 0;
  virtual DockerCreateNameResolutionResult ResolveCreateName(
      const DockerCreateIntentIdentity&, ControllerDeadline,
      const std::atomic_bool& cancel_requested) noexcept = 0;
};
}
```

The declarations are additive operations on the existing interface, not an independent client or service. Each uses the controller's already-qualified Engine API version, root-owned Unix socket, same monotonic clock, 30-second operation ceiling, cancellation, and final post-parse deadline/health check. Calls are one GET each, with no retry, pagination, server result limit, or mutation. `ResolveCreateName` accepts only a complete value decoded from the durable Create intent; it never takes an arbitrary path segment.

## Exact names and endpoints

Selected Create-name grammar: `rg1-<domain-hex32>-<epoch-hex32>-<create-operation-hex32>` (102 lowercase ASCII bytes). The 16-byte nonzero domain, epoch, and never-reused Create operation ID are fixed before the intent is written. Persist this exact name in the durable intent before one Create request. An Inspect `Name` must equal `/` plus the expected canonical name, with exactly one leading slash; no unslashed, decoded, case-folded or otherwise normalized response is accepted. Empty, noncanonical, overlength, or mismatched names are `InvalidTarget`/`Conflict`. Names are recovery lookup keys only; Start and stop continue to require a durably bound full container ID.

`ListDomainInventory` issues `GET /v<selected-api>/containers/json?all=true&filters=<percent-encoded-json>`. The fixed JSON filter is exactly `{"label":["io.rateguard.domain=<lowercase-domain-hex>"]}`, serialized without whitespace and then RFC 3986 query-encoded; no caller text is interpolated. Omit `limit`: Docker documents that it returns only the most recently created containers and could hide an orphan. `all=true` includes stopped/created records; validate all required labels locally even though the daemon applied the filter. The Docker v1.48 reference documents this endpoint, `all`, `limit`, label filters and the `id-or-name` Inspect path parameter ([Engine API v1.48](https://docs.docker.com/reference/api/engine/version/v1.48/)). The actual path uses the explicit configured/qualified API version, not an assumed default.

`ResolveCreateName` issues `GET /v<selected-api>/containers/<canonical-name>/json`, with the name as one strictly validated path segment. Accept only HTTP 200 for a parseable result. HTTP 404 returns `NotFoundDiagnostic` only after complete bounded HTTP framing and the final clock gate; ignore its body rather than parsing or returning daemon error text. Other non-200 statuses, and every non-200 list status, return `TransportUnavailable`. A 200 response must contain a canonical full ID, the exact canonical name, and all eight immutable labels matching the persisted intent: domain, epoch, authority incarnation, policy digest, role, slot, participant ID, and incarnation. A mismatch/missing field returns `Conflict`, optionally carrying only a bounded typed issue and a canonical candidate ID; do not populate `observed_binding` on conflict or use the candidate ID to stop anything. Exact match supplies a full-ID `DockerTargetBinding` for later durable persistence; it does not itself update inventory or authorize Start.

## Parsing and canonical field rules

Reuse the current duplicate-key rejecting bounded SAX-first JSON profile and its explicit DOM parse. For a list response, require one top-level array. For name Inspect, require one top-level object. Ignore unrelated open-schema Docker fields after the bounded parser validates their syntax; never export `Image`, `Command`, mounts, environment, host paths, daemon error text, or raw response bytes.

Apply existing limits: 256 KiB decoded body (`kDockerMaxInspectBodyBytes`), nesting depth 16, no more than 256 fields in any object, 4,096 JSON value nodes, and 16 KiB per decoded string. Add these diagnostic-output limits: at most 256 retained records and 256 issue records, inclusive. A limit is an implementation resource cap, not D6 or an admission quota. The bootstrap model permits up to 1,024 participants and the recovery reader can retain up to 16,384 participant records across up to 1,024 epoch directories; these HTTP/parser limits cannot promise a complete 1,024-row or all-epochs Engine response. Overflow must never produce `Complete`: structural limits return typed failure and retention limits return `Incomplete` as specified below. Do not globally raise transport/parser budgets or claim max-roster completeness in this increment. A later recovery design must address that scale without pagination that can hide rows.

Separate whole-response validation from row retention. Framing, body-size, truncation, duplicate-key, depth/node/string/field-cap, or top-level-type failure returns `DockerControllerFailure` (`InvalidJson`, `ResponseTooLarge`, `HttpProtocolError`, etc.) with **no** partial rows: the SAX prepass and complete JSON parse must succeed before row extraction. Once a valid top-level array exists, a malformed row or identity inconsistency creates an `Incomplete` snapshot issue while other fully validated rows may be retained. On the 257th valid row, keep the first 256 in stable response order, increment `records_omitted_count`, and mark `Incomplete`; exactly 256 is within cap. Keep `response_row_count` for the fully decoded array. Store up to 256 row issues; on a 257th issue set `issues_truncated=true` and retain no extra issue code. This makes omissions visible without inventing an unbounded `IssueLimit` list entry. Never claim a complete empty result after any row/retention issue. Raw bytes, DOM, rows, and issue storage remain explicitly bounded. Do not impose a Docker-side `limit` parameter to obtain a smaller apparently complete result.

`Id` must be exactly 64 lowercase hex characters. `Labels` must be an object containing all eight keys and canonical values. `Names` is required and must be an array containing exactly one name, `/rg1-<domain32>-<epoch32>-<create-operation32>`; strip exactly one leading slash and store the canonical 102-byte no-slash `create_name`. The domain/epoch components in the name must equal the corresponding label values, and the Create operation ID must be nonzero. Missing, multiple, malformed, noncanonical, or duplicate names make the row an issue and the snapshot `Incomplete`. Hex IDs/digests are lowercase, fixed width; role strings are exactly `authority`, `replica`, `adapter`, or `witness`; slot is canonical unsigned decimal with no sign or leading zeros except `0`; participant ID follows the existing `[a-z0-9_-]{1,64}` rule. Reuse `ValidateRecoveryContainerTarget` semantics for role/slot/incarnation consistency. A row missing any required identity field, wrong domain label, duplicate ID, or conflicting labels marks the whole snapshot `Incomplete`. Preserve only canonical candidate IDs in issue metadata; do not treat a partially labeled row as a trusted target.

Domain-list records are structural runtime observations, not an authorization lookup: retain all valid domain rows even if their epoch or policy is not present in the caller's local recovery snapshot. Do not call a row an unknown/invalid epoch or policy merely because it is absent from local state. The exact-name resolver alone compares all eight label values to the expected durable Create-intent identity.

Scan every decoded array row in response order, emitting at most one issue per invalid row. Validation order is row object shape; ID presence/canonical form; label presence/type/canonical values and role consistency; queried-domain equality; name shape/grammar/domain-epoch consistency; duplicate ID; duplicate name. Use `MalformedRow` for a nonobject row; `MissingIdentity` for absent/wrong-type ID or label-envelope fields (`Labels` or Inspect `Config`); `MissingLabel` for an absent required label key; `InvalidLabelValue` for wrong-type/noncanonical label or role/slot/incarnation inconsistency; `LabelMismatch` for wrong domain or resolver expected-label mismatch; `InvalidCreateName` for absent, wrong-type, malformed or noncanonical response `Name`/`Names`; `CreateNameConflict` for a canonical but mismatching expected name. Duplicate rows are not retained; the first fully validated unique row remains, while the snapshot becomes `Incomplete`. Track duplicates across fully validated unique rows, including rows omitted by the retention cap. Test both ID/name sets before adding either key; a rejected row cannot poison the other set. Invalid rows are accounted for by their response index and the bounded issue list/truncation flag. `records_omitted_count` counts only otherwise valid unique rows omitted by the output cap. Sort retained records by full ID only after selecting the bounded prefix; issue indices/order refer to the original response. Caller-owned prior inventory is never cleared by a failed scan.

For name resolution, the same identity and JSON bounds apply. Exactly one expected name and all labels must agree. Duplicate JSON keys are malformed even when the duplicated key is unrelated. Unknown additional JSON fields are ignored; additional labels are not returned. An empty name result is not a usable response.

## Completeness, errors, and time

`Complete` means only that the entire HTTP response was received, parsed under limits, and every returned list row was structurally valid and domain-matched. It does not mean an atomic Engine snapshot, no omitted/unlabelled container, no subsequent create/start, no outstanding API call, or old processes exited. `Incomplete` includes a malformed row while retaining other valid records; absence of any rows may be `Complete` as a response fact but never a fence. Consumers may compare known rows to durable intents and report discrepancies; only a future supervisor protocol can interpret them.

Invalid scope/intent/name returns `InvalidTarget` before I/O. Cancellation, timeout, clock failure, unsupported platform, socket/HTTP failure, invalid JSON, and response-too-large use bounded `DockerControllerFailure` codes already on `IRecoveryProcessController`; they never become an empty successful list. List requires exactly HTTP 200. For name lookup only, 404 is the distinct `NotFoundDiagnostic` observation; it is not an absence certificate. No retry occurs for any status or transport result. Construct the full bounded result, including strings/vectors and omission counts, before its final clock check. Sample `now` exactly once for the final gate; use that same value to check clock health, cancellation, and `now < deadline`, then assign it to `completed_at`. Do not call `Now()` again after that gate. If the gate fails, return typed failure rather than a snapshot. The timestamp does not establish ordering against another Engine operation.

The controller's existing transport permits four in-flight calls, no queue, one 30-second maximum deadline, 256 KiB body, and only GET/POST. Inventory methods use the same limits and no lock across I/O. The controller factory's version check remains the existing fixed five-second startup qualification; API version is explicit and validated against `/version` with no negotiation.

## Race and ownership limits

The list and exact-name lookup are point observations. Two equal lists do not prove no Create/Start is queued. During same-boot recovery, only a healthy supervisor that closed its Start gate and joined every Start lease can establish there are no outstanding in-process Start calls; a timed-out possibly-sent call stays sticky unknown. No Docker daemon ping, 404, double list, `restart=no`, or stop ACK replaces that rule.

The domain scope is obtained from the validated RuntimeOwner/profile; the runtime label is a selector, not a trust root. If a persisted intent has no trustworthy name, if name lookup returns conflicting labels, or if the complete all-container response contains malformed/unlabelled candidates, retain `Incomplete` and block recovery. Domain label listing cannot find a container whose domain label is absent; exact persisted names handle expected unresolved Creates, while corrupt/missing intent remains unresolved. Never silently omit such a case.

## Evidence and proposed implementation file

Add private parsing helpers and the two GET methods in `src/supervisor/docker_process_controller.cpp`; add the result/input types and virtual methods to `src/supervisor/docker_process_controller.h`. No new service, dependency, filesystem writer, process-control action, Create/Start method, or reset API is part of this increment. Add independent fakes/tests for endpoint construction and encoding, `all=true` with no `limit`, exact name lookup, 404 versus malformed/identity conflict, duplicate keys, missing labels, wrong domain, duplicate IDs, canonical name bounds, output/parser caps, cancellation/deadline after parse, no retries, partial records plus `Incomplete`, and empty complete response carrying no fence semantics. A separate real Linux Docker qualification must exercise the selected Engine/Moby profile; a portable fake transport is component evidence only.

This contract enables a bounded diagnostic increment, not AT-09 or AT-28. Those tests still need durable Create/Start intent, launch-gate close/join, a qualified boot-generation fence, exact process checks, and end-to-end non-overlap. No activation or safe-recovery claim follows from this component.
