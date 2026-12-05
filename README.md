# DistributedRateGuard

## About

DistributedRateGuard explores how replicated services can enforce per-tenant API quotas with less coordination. It compares strict authority checks with fixed-Q credits held by replicas, measuring the trade-off between authority traffic and bounded burst allowance. The project includes specifications for deterministic replay and correctness evaluation; release-level guarantees remain in development.

## Implementation status

[PR30](https://github.com/kshiteesh28/DistributedRateGuard/pull/30) connects the durable bootstrap roster to the Docker-backed local epoch gate. The bridge rejects foreign participants and incomplete exit evidence, rechecks durable ownership around inspection, and retains captured stop targets after storage damage. [Qualification evidence](docs/evidence/RG-006-J.md) covers a frozen four-role synthetic fixture; it does not authorize production activation or a successor epoch.

[PR29](https://github.com/kshiteesh28/DistributedRateGuard/pull/29) adds a trusted synthetic-context adapter and sample protected backend on the authenticated strict RPC/core. Only a timely validated ALLOW may start one backend invocation. A narrow epoch guard serializes forwarding with drain; late, uncertain and denied results never forward, and backend failure never refunds or retries admission. Public caller deadlines remain distinct from the internal20ms authority wait.

[Component qualification](docs/evidence/RG-009-A.md) records the exact source, checks and limitations. The adapter is an embedding library with suggested HTTP status codes; it supplies no public HTTP listener or upstream authentication. Docker activation/fencing, full runtime provenance/oracle joins, million-attempt safety and numerical benchmarks remain pending.

## Current specification bundle

Read in this order:

1. [PRD revision8](docs/PRD.md) — product goals and release gates.
2. [SRD revision5](docs/SRD.md) — normative behavior and test obligations.
3. [HLD revision5](docs/HLD.md) — proposed process and deployment architecture.
4. [LLD revision18](docs/LLD.md) — proposed design and concrete component/class boundaries.
5. [Implementation stories](docs/STORIES.md) and [JSON context blocks](docs/context-blocks.json) — work, dependencies and acceptance evidence.
6. [Agile sprint plan](docs/SPRINT-PLAN.md) — minute-based estimates, roles and gates.

## Release plan

- **A — strict quota core:** authenticated admission, exact per-request authority decisions, and safe adapter forwarding.
- **B — evaluation:** deterministic replay, open-loop workloads, and reproducible reports.
- **C — distributed credits:** fixed-Q local spending, bounded burst accounting, and independent state-machine/history checks.

Live policy changes (PRD-013) and long-operation permits (PRD-014) are deferred.

## Status and implementation notes

Component code is integrated on `feature/distributed-rateguard`: wire/build contracts, immutable policy and fixed-point arithmetic, clock provenance, mTLS identity/client guards, bounded history, local lifecycle and durable bootstrap/recovery diagnostics, bounded Docker inspect/stop, strict witness/journal and authority/RPC components. Read the [per-agent scrum log](docs/SCRUM-WORK-LOG.md), [build instructions](docs/build.md), [adapter contract](docs/contracts/adapter-forwarding-v1.md) and [component evidence](docs/evidence/RG-009-A.md). Only the [final feature-to-main PR13](https://github.com/kshiteesh28/DistributedRateGuard/pull/13) promotes implementation to main; it remains unmerged.

PRD8/SRD5 on main remain binding; current HLD/LLD and implementation evidence live on the feature until final promotion. The local path hint is not a verified Git checkout. Hosted component checks do not satisfy the Docker deployment gate. Complete lifecycle, runtime evidence, release benchmarks and credits/model assurance remain open; product thresholds remain goals.

## Research foundation

The design is informed by [Cloud Control with Distributed Rate Limiting (SIGCOMM2007)](https://cseweb.ucsd.edu/~kvishwanath/papers/fp076-raghavan.pdf), and compares its proposed fixed-credit contract with [Envoy ratelimit](https://github.com/envoyproxy/ratelimit) and [Gubernator](https://github.com/gubernator-io/gubernator). No novelty, equivalent-semantics speedup or production-readiness claim is made.
