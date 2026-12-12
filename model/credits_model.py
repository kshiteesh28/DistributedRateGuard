"""Independent bounded credit oracle. No production imports; Python stdlib only.

API: Config, initial, step, invariants, explore, replay_counterexample,
validate_history. `step` returns (new_state, observable_result). States/actions
are JSON values; all time is sharedMono nanoseconds. Costs/grants are whole
units; authority arithmetic uses 10**9 subunits and checked uint128 intermediates.

Decision notes (spec vs exploration choices):
* SRD 3.2 / LLD 6 require exact fixed-Q/floor grants, no refund, known-result
  sequencing, confirmed-only spends and positive fencing of all participants.
* Finite tenant/slot counts, integer time advances and maximum epochs are model
  bounds, not production restrictions or a fairness/liveness proof.
* Deadline expiry prevents a commit; late delivery confirms a grant for a future
  attempt, never resurrecting the initiating attempt. Transport deadline is not
  part of the exact request fingerprint (LLD 16.1).
* All adapters, replicas and authority are represented in fencing. A crash is
  distinct from positive exit evidence; only `fence` records that evidence.
* HistoryV1 here is a normalized *operation-level* input contract. Production
  exports require an independently reviewed adapter preserving every event,
  invocation/response, commit provenance and completeness marker. A PASS here
  means bounded conformance of that supplied history, never implementation proof.
* Search respects real-time precedence, per-source order, explicit commit order
  and known commit timestamps. An unresolved invocation may be omitted only if
  no commit is recorded. Missing evidence and exhausted resources are UNKNOWN.
"""
from __future__ import annotations
import argparse
from collections import deque
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json
from pathlib import Path
import platform
from typing import Any

VERSION = "credits-model-v1.0"
S = 10**9
U64 = 2**64 - 1
U128 = 2**128 - 1
VARIANTS = ("safe", "duplicateGrant", "doubleSpend", "reclaim", "staleEpoch", "advanceUnknown", "rejectAll")


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"))


def digest(value: Any) -> str:
    return hashlib.sha256(canonical(value).encode()).hexdigest()


def uint(value: Any, maximum: int = U64) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, str)):
        raise ValueError("unsigned integer required")
    if isinstance(value, str) and (not value.isascii() or not value.isdecimal()):
        raise ValueError("canonical unsigned decimal required")
    n = int(value)
    if n < 0 or n > maximum:
        raise ValueError("unsigned integer range")
    return n


@dataclass(frozen=True)
class Config:
    tenants: int = 2
    slots: int = 2
    B: int = 2
    r: int = 1
    Q: int = 1
    costs: tuple[int, ...] = (1,)
    max_time_ns: int = S
    max_epochs: int = 2

    def __post_init__(self):
        for v in (self.tenants, self.slots, self.B, self.r, self.Q, self.max_time_ns, self.max_epochs):
            uint(v)
        if not (1 <= self.tenants <= 2 and 1 <= self.slots <= 8 and
                1 <= self.B <= S and 1 <= self.r <= S and self.costs and
                all(1 <= uint(c) <= self.Q for c in self.costs) and self.Q <= self.B and
                1 <= self.max_epochs <= 8):
            raise ValueError("invalid policy/model bounds")


def config_from(value: dict) -> Config:
    value = dict(value)
    value["costs"] = tuple(uint(c) for c in value.get("costs", (1,)))
    return Config(**{k: (v if k == "costs" else uint(v)) for k, v in value.items()})


def participants(c: Config) -> list[str]:
    return ["authority"] + [f"{role}:{s}" for s in range(c.slots) for role in ("replica", "adapter")]


def initial(c: Config) -> dict:
    return {"now": 0, "epoch": 1, "mode": "ACTIVE", "old_fenced": True,
            "participants": {p: "LIVE" for p in participants(c)},
            "buckets": [{"balance": c.B*S, "last": 0} for _ in range(c.tenants)],
            "slots": [{"tenant": t, "slot": s, "next": 1, "active": None,
                       "pending": None, "journal": None, "connected": True,
                       "observed_active": True, "activated": []}
                      for t in range(c.tenants) for s in range(c.slots)],
            "ledger": [], "spends": [], "refunds": 0}


def refill(bucket: dict, now: int, c: Config) -> int:
    elapsed = uint(now) - uint(bucket["last"])
    if elapsed < 0:
        raise ValueError("sharedMono moved backwards")
    product = elapsed*c.r
    if product > U128 or bucket["balance"] + product > U128:
        raise ValueError("checked uint128 overflow")
    return min(c.B*S, bucket["balance"] + product)


def fingerprint(epoch: int, t: int, s: int, seq: int, cost: int, operation: str) -> list:
    # Incarnation/digest are immutable symbols within this model's epoch.
    return [epoch, t, s, f"inc-{epoch}-{s}", f"policy-{t}", seq, operation, cost]


def _slot(st: dict, c: Config, a: dict) -> dict:
    t, s = uint(a.get("tenant", 0)), uint(a.get("slot", 0))
    if t >= c.tenants or s >= c.slots:
        raise ValueError("unregistered tenant/slot")
    return st["slots"][t*c.slots+s]


def _entry(st: dict, grant: str) -> dict:
    return next(g for g in st["ledger"] if g["id"] == grant)


def step(state: dict, action: dict, c: Config, variant: str = "safe") -> tuple[dict, dict]:
    """Execute one atomic model event; rejected events leave quota unchanged."""
    if variant not in VARIANTS:
        raise ValueError("unknown unsafe variant")
    st = deepcopy(state)
    kind = action.get("kind")
    result = {"outcome": "OK"}
    if kind == "tick":
        new = uint(action["now_ns"])
        if new < st["now"] or new > c.max_time_ns:
            return st, {"outcome": "INVALID"}
        st["now"] = new
        return st, result
    if kind == "drain":
        st["mode"] = "DRAINING"
        return st, result
    if kind == "fence":
        p = action.get("participant")
        if p not in st["participants"]:
            return st, {"outcome": "INVALID"}
        st["participants"][p] = "FENCED"
        if p.startswith("replica:"):
            slot = int(p.split(":")[1])
            for g in st["ledger"]:
                if g["epoch"] == st["epoch"] and g["slot"] == slot:
                    g["stranded"] = g["amount"]-g["spent"]-g["retired"]
            for owned in st["slots"]:
                if owned["slot"] == slot:
                    owned.update(active=None, pending=None)
        if all(v == "FENCED" for v in st["participants"].values()):
            st["mode"] = "CLOSED"
        return st, result
    if kind == "reset":
        fenced = all(v == "FENCED" for v in st["participants"].values())
        if st["epoch"] >= c.max_epochs or (not fenced and variant != "staleEpoch"):
            return st, {"outcome": "UNAVAILABLE"}
        new = initial(c)
        new.update(now=st["now"], epoch=st["epoch"]+1, old_fenced=fenced,
                   ledger=st["ledger"], spends=st["spends"], refunds=st["refunds"])
        for b in new["buckets"]:
            b["last"] = st["now"]
        return new, result
    try:
        local = _slot(st, c, action)
    except ValueError:
        return st, {"outcome": "INVALID"}
    t, s = local["tenant"], local["slot"]
    replica_live = st["participants"][f"replica:{s}"] == "LIVE"
    if kind == "partition":
        local["connected"] = not local["connected"]
        return st, result
    if kind == "observe_drain":
        local["observed_active"] = st["mode"] == "ACTIVE"
        return st, result
    if kind == "crash":
        st["participants"][f"replica:{s}"] = "CRASHED"
        # A replica process owns all its tenant slots, not just the triggering one.
        for owned in st["slots"]:
            if owned["slot"] != s:
                continue
            if owned["active"]:
                g = _entry(st, owned["active"])
                remaining = g["amount"]-g["spent"]-g["retired"]-g["stranded"]
                g["stranded"] += remaining
                if variant == "reclaim":
                    st["buckets"][owned["tenant"]]["balance"] += remaining*S
                    st["refunds"] += remaining
                owned["active"] = None
        for g in st["ledger"]:
            if g["epoch"] == st["epoch"] and g["slot"] == s and not g["confirmed"]:
                g["stranded"] = g["amount"]-g["spent"]-g["retired"]
        return st, result
    if not replica_live:
        return st, {"outcome": "UNAVAILABLE"}
    if kind == "request":
        try:
            seq = uint(action.get("sequence", local["next"]))
        except ValueError:
            return deepcopy(state), {"outcome": "INVALID"}
        if seq == 0:
            return deepcopy(state), {"outcome": "INVALID"}
        cost = uint(action.get("cost", 1))
        if (cost not in c.costs or action.get("operation", f"cost-{cost}") != f"cost-{cost}" or not local["observed_active"]):
            return st, {"outcome": "INVALID"}
        pending = local["pending"]
        if pending and not (variant == "advanceUnknown" and pending["phase"] == "UNKNOWN"):
            return st, {"outcome": "BUSY"}
        if local["active"]:
            g = _entry(st, local["active"])
            remaining = g["amount"]-g["spent"]-g["retired"]-g["stranded"]
            if remaining >= cost:
                return st, {"outcome": "USE_LOCAL"}
            g["retired"] += remaining
            local["active"] = None
        if pending:  # seeded bug: abandons unresolved allocation
            seq += 1
        if seq == 0 or seq > U64:
            return state, {"outcome": "INVALID"}
        fp = fingerprint(st["epoch"], t, s, seq, cost, str(action.get("operation", f"cost-{cost}")))
        local["pending"] = {"seq": seq, "fp": fp, "cost": cost,
                            "deadline": uint(action.get("deadline_ns", c.max_time_ns+1)),
                            "phase": "REQUESTED", "result": None}
        return st, {"outcome": "PENDING", "sequence": seq}
    p = local["pending"]
    if kind == "retry":
        if p is None or p["phase"] != "UNKNOWN":
            return st, {"outcome": "INVALID"}
        p["phase"] = "REQUESTED"
        p["deadline"] = uint(action.get("deadline_ns", c.max_time_ns+1))
        return st, {"outcome": "PENDING", "sequence": p["seq"]}
    if kind == "authority":
        if p is None or p["phase"] != "REQUESTED":
            return st, {"outcome": "INVALID"}
        if (not local["connected"] or st["mode"] != "ACTIVE" or
                st["participants"]["authority"] != "LIVE"):
            p["phase"] = "UNKNOWN"
            return st, {"outcome": "UNAVAILABLE"}
        if st["now"] >= p["deadline"]:
            p["phase"] = "UNKNOWN"
            return st, {"outcome": "EXPIRED"}
        j = local["journal"]
        if j and p["seq"] == j["seq"]:
            if p["fp"] != j["fp"]:
                return st, {"outcome": "INVALID"}
            if variant != "duplicateGrant" or j["result"]["outcome"] != "GRANTED":
                p.update(phase="COMMITTED", result=deepcopy(j["result"]))
                return st, deepcopy(p["result"])
        elif p["seq"] != (1 if j is None else j["seq"]+1):
            return st, {"outcome": "INVALID"}
        b = st["buckets"][t]
        available = refill(b, st["now"], c)
        amount = min(c.Q, available//S)
        if amount < p["cost"] or variant == "rejectAll":
            result = {"outcome": "LIMITED", "sequence": p["seq"], "amount": 0}
            amount = 0
        else:
            ident = f"{st['epoch']}:{t}:{s}:{p['seq']}"
            if variant == "duplicateGrant" and j and j["seq"] == p["seq"]:
                ident += f":duplicate-{len(st['ledger'])}"
            result = {"outcome": "GRANTED", "sequence": p["seq"], "amount": amount, "grant": ident}
            st["ledger"].append({"id": ident, "epoch": st["epoch"], "tenant": t, "slot": s,
                                 "seq": p["seq"], "amount": amount, "spent": 0, "retired": 0,
                                 "stranded": 0, "confirmed": False, "time": st["now"]})
        b.update(balance=available-amount*S, last=st["now"])
        local["journal"] = {"seq": p["seq"], "fp": p["fp"], "result": deepcopy(result)}
        p.update(phase="COMMITTED", result=deepcopy(result))
        return st, result
    if kind == "lose":
        if p is None or p["phase"] not in ("REQUESTED", "COMMITTED"):
            return st, {"outcome": "INVALID"}
        p.update(phase="UNKNOWN", result=None)
        return st, {"outcome": "UNKNOWN"}
    if kind == "deliver":
        if p is None or p["phase"] != "COMMITTED":
            return st, {"outcome": "INVALID"}
        result = deepcopy(p["result"])
        if result["outcome"] == "GRANTED":
            ident = result["grant"]
            if ident not in local["activated"]:
                if local["active"] is not None:
                    raise ValueError("two active batches")
                local["activated"].append(ident)
                local["active"] = ident
                _entry(st, ident)["confirmed"] = True
        local["next"] = p["seq"]+1  # U64+1 is exhausted sentinel, never transmitted.
        local["pending"] = None
        return st, result
    if kind == "spend":
        cost = uint(action.get("cost", 1))
        if cost not in c.costs:
            return st, {"outcome": "INVALID"}
        if (not local["observed_active"] or st["now"] >= uint(action.get("deadline_ns", c.max_time_ns+1))):
            return st, {"outcome": "UNAVAILABLE"}
        if local["active"] is None:
            return st, {"outcome": "UNAVAILABLE"}
        g = _entry(st, local["active"])
        if g["amount"]-g["spent"]-g["retired"]-g["stranded"] < cost:
            return st, {"outcome": "LIMITED"}
        if variant != "doubleSpend":
            g["spent"] += cost
        st["spends"].append({"epoch": st["epoch"], "tenant": t, "slot": s,
                             "grant": g["id"], "cost": cost, "time": st["now"]})
        return st, {"outcome": "ALLOW", "grant": g["id"], "cost": cost}
    return st, {"outcome": "INVALID"}


def invariants(st: dict, c: Config) -> list[str]:
    errors = []
    if not st["old_fenced"]:
        errors.append("positive-fencing-before-reset")
    if st["refunds"]:
        errors.append("no-refund-or-reclamation")
    tuples = set()
    for g in st["ledger"]:
        key = (g["epoch"], g["tenant"], g["slot"], g["seq"])
        if key in tuples:
            errors.append("unique-grant-per-sequence")
        tuples.add(key)
        actual = sum(x["cost"] for x in st["spends"] if x["grant"] == g["id"])
        if actual != g["spent"] or g["spent"]+g["retired"]+g["stranded"] > g["amount"]:
            errors.append("grant-conservation-and-atomic-spend")
        if actual and not g["confirmed"]:
            errors.append("confirmed-only-spending")
    for local in st["slots"]:
        if local["active"] is not None and local["pending"] is not None:
            errors.append("one-active-batch-no-prefetch")
        if local["active"] is not None:
            g = _entry(st, local["active"])
            if g["epoch"] != st["epoch"] or not g["confirmed"]:
                errors.append("active-grant-epoch-provenance")
    for x in st["spends"]:
        matches = [g for g in st["ledger"] if g["id"] == x["grant"]]
        if len(matches) != 1 or (matches[0]["epoch"], matches[0]["tenant"], matches[0]["slot"]) != (x["epoch"], x["tenant"], x["slot"]):
            errors.append("spend-provenance")
    # Exhaustive finite event-induced closed timestamp groups. Any nonempty
    # half-open interval has a duration at least last-first (infimum at right).
    # Tied events are included together, not an empty [t,t) interval.
    for epoch in range(1, st["epoch"]+1):
        for t in range(c.tenants):
            xs = [x for x in st["spends"] if x["epoch"] == epoch and x["tenant"] == t]
            times = sorted({x["time"] for x in xs})
            for left in times:
                for right in times:
                    if right < left:
                        continue
                    spent = sum(x["cost"] for x in xs if left <= x["time"] <= right)
                    if spent*S > (c.B+c.slots*c.Q)*S+c.r*(right-left):
                        errors.append("per-epoch-B+r-delta+NQ-envelope")
    return sorted(set(errors))


def transition_invariants(old: dict, a: dict, new: dict, result: dict, c: Config) -> list[str]:
    errors = invariants(new, c)
    if a.get("kind") in ("request", "authority"):
        l = _slot(old, c, a)
        n = _slot(new, c, a)
        if a["kind"] == "request" and l["pending"] and l["pending"]["phase"] == "UNKNOWN" and n["pending"] != l["pending"]:
            errors.append("unknown-blocks-next-sequence")
        if a["kind"] == "authority" and l["pending"] and result["outcome"] in ("GRANTED", "LIMITED"):
            p, j = l["pending"], l["journal"]
            if j and p["seq"] == j["seq"] and p["fp"] == j["fp"]:
                if result != j["result"]:
                    errors.append("identical-retry-result")
            else:
                available = refill(old["buckets"][l["tenant"]], old["now"], c)
                amount = min(c.Q, available//S)
                expected = amount if amount >= p["cost"] else 0
                if result.get("amount") != expected:
                    errors.append("deterministic-eligible-fixed-Q-grant")
    return sorted(set(errors))


def actions(st: dict, c: Config) -> list[dict]:
    out = []
    for l in st["slots"]:
        base = {"tenant": l["tenant"], "slot": l["slot"]}
        for k in ("authority", "deliver", "lose", "retry", "partition", "crash", "observe_drain"):
            out.append(dict(base, kind=k))
        for cost in c.costs:
            for k in ("request", "spend"):
                out.append(dict(base, kind=k, cost=cost))
        # Expired initiating requests are a separate finite deadline class.
        out.append(dict(base, kind="request", cost=c.costs[0], deadline_ns=st["now"]))
    for now in sorted({1, S, c.max_time_ns}):
        if st["now"] < now <= c.max_time_ns:
            out.append({"kind": "tick", "now_ns": now})
    out += [{"kind": "drain"}, {"kind": "reset"}]
    out += [{"kind": "fence", "participant": p} for p in participants(c)]
    return out


def metadata(c: Config) -> dict:
    return {"tool_version": VERSION, "python": platform.python_version(), "model_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            "config": asdict(c), "config_sha256": digest(asdict(c)), "clock": "sharedMono", "subunits_per_unit": str(S),
            "scope": "bounded independent model; not implementation or universal proof"}


def explore(c: Config, depth: int = 6, max_states: int = 20000, variant: str = "safe", seed: int = 0) -> dict:
    if depth < 0 or max_states < 1:
        raise ValueError("invalid exploration resource bounds")
    root = initial(c)
    queue = deque([(root, [])])
    seen = {canonical(root)}
    transitions = 0
    report = dict(metadata(c), schema="CheckReportV1", variant=variant, seed=seed,
                  bounds={"depth": depth, "max_states": max_states, "fairness": "none", "time_domain_ns": [1, S, c.max_time_ns]},
                  verdict="PASS", complete_within_bounds=True,
                  seed_role="artifact metadata; deterministic exhaustive BFS has no random choices")
    while queue:
        st, path = queue.popleft()
        if len(path) >= depth:
            continue
        for action in actions(st, c):
            new, result = step(st, action, c, variant)
            transitions += 1
            errors = transition_invariants(st, action, new, result, c)
            if errors:
                schedule = path+[action]
                report.update(verdict="FAIL", complete_within_bounds=False, stop_reason="counterexample found",
                              invariant=errors, schedule=schedule,
                              schedule_sha256=digest(schedule), final_state_sha256=digest(new), final_result=result,
                              states=len(seen), transitions=transitions,
                              replay="python3 model/credits_model.py replay --counterexample REPORT.json --output REPLAY.json")
                return report
            key = canonical(new)
            if key not in seen:
                if len(seen) >= max_states:
                    report.update(verdict="UNKNOWN", complete_within_bounds=False, reason="state cap exhausted", states=len(seen), transitions=transitions)
                    return report
                seen.add(key)
                queue.append((new, path+[action]))
    report.update(states=len(seen), transitions=transitions)
    return report


def replay_counterexample(report: dict) -> dict:
    c = config_from(report["config"])
    if report.get("tool_version") != VERSION or report.get("model_sha256") != metadata(c)["model_sha256"]:
        return {"verdict": "UNKNOWN", "reason": "model version/hash mismatch"}
    if digest(report.get("schedule")) != report.get("schedule_sha256"):
        return {"verdict": "UNKNOWN", "reason": "schedule hash mismatch"}
    st, errors, result = initial(c), [], None
    for a in report["schedule"]:
        old = st
        st, result = step(st, a, c, report["variant"])
        errors += transition_invariants(old, a, st, result, c)
    reproduced = (sorted(set(errors)) == report.get("invariant") and digest(st) == report.get("final_state_sha256") and result == report.get("final_result"))
    return {"schema": "CheckReportV1", "tool_version": VERSION, "verdict": "FAIL" if reproduced else "UNKNOWN",
            "counterexample_reproduced": reproduced, "invariant": sorted(set(errors)), "final_state_sha256": digest(st)}


def validate_history(history: dict, max_states: int = 100000, max_operations: int = 128) -> dict:
    """Check normalized HistoryV1 by bounded legal serial-order search.

    Required top-level fields: schema, config, policy_digests, complete,
    truncated, clock={kind,verified,boot_id,time_namespace,participants,
    commit_sampled_in_atomic_transition}, operations. Each operation contains id,
    source, source_order, invoke_ns, response_ns (null if unresolved), action,
    result (null if unresolved), and commit_ns (null means no known commit).
    A committed-but-unresponded event additionally needs committed_result from
    the ledger; its outcome cannot be guessed from response absence.
    Known responses require a recorded atomic event timestamp; for nonmutating
    rejection it denotes the observation point. Missing records are UNKNOWN.
    Optional commit_order adds a global authoritative ordering constraint.
    Decimal-string uint64 timestamps/orders are accepted without float loss.
    """
    base = {"schema": "CheckReportV1", "tool_version": VERSION,
            "history_sha256": digest(history), "verdict": "UNKNOWN", "states": 0,
            "scope": "bounded normalized-history conformance, not universal implementation proof"}
    def unknown(reason):
        return dict(base, reason=reason)
    if max_states < 1 or max_operations < 1:
        return unknown("invalid search resource cap")
    try:
        if history.get("schema") != "HistoryV1":
            return unknown("unsupported history schema")
        c = config_from(history["config"])
        base.update(metadata(c))
        if history.get("complete") is not True or history.get("truncated") is not False:
            return unknown("incomplete or truncated history")
        clock = history["clock"]
        if (clock.get("kind") != "sharedMono" or clock.get("verified") is not True or
            not isinstance(clock.get("boot_id"), str) or not clock["boot_id"] or
            not isinstance(clock.get("time_namespace"), str) or not clock["time_namespace"] or
            clock.get("commit_sampled_in_atomic_transition") is not True or
            set(clock.get("participants", [])) != set(participants(c))):
            return unknown("missing sharedMono/atomic commit provenance")
        if history.get("policy_digests") != [f"policy-{t}" for t in range(c.tenants)]:
            return unknown("missing or mismatched immutable policy provenance")
        ops = deepcopy(history["operations"])
        if not isinstance(ops, list) or len(ops) > max_operations:
            return unknown("operation cap exhausted or malformed operations")
        ids, orders = set(), set()
        for op in ops:
            if not isinstance(op["id"], str) or not op["id"] or op["id"] in ids:
                return unknown("missing or duplicate operation identity")
            ids.add(op["id"])
            if op["source"] not in participants(c):
                return unknown("missing source provenance")
            op["source_order"] = uint(op["source_order"])
            key = (op["source"], op["source_order"])
            if key in orders:
                return unknown("duplicate per-source event order")
            orders.add(key)
            op["invoke_ns"] = uint(op["invoke_ns"])
            if op["response_ns"] is not None:
                op["response_ns"] = uint(op["response_ns"])
                if op["response_ns"] < op["invoke_ns"] or not isinstance(op["result"], dict):
                    return unknown("malformed invocation/response")
                if op["commit_ns"] is None:
                    return unknown("known result missing atomic event timestamp")
            elif op.get("result") is not None:
                return unknown("unresolved call has invented known result")
            elif op["commit_ns"] is not None and not isinstance(op.get("committed_result"), dict):
                return unknown("unresolved atomic event missing recorded committed outcome")
            if op["commit_ns"] is not None:
                op["commit_ns"] = uint(op["commit_ns"])
                if op["commit_ns"] < op["invoke_ns"] or (op["response_ns"] is not None and op["commit_ns"] > op["response_ns"]):
                    return unknown("atomic event outside operation interval")
                if op["commit_ns"] > c.max_time_ns:
                    return unknown("history exceeds declared time bound")
            if "commit_order" in op:
                op["commit_order"] = uint(op["commit_order"])
            if not isinstance(op["action"], dict) or op["action"].get("kind") not in {
                "tick", "drain", "fence", "reset", "partition", "observe_drain", "crash",
                "request", "retry", "authority", "lose", "deliver", "spend"}:
                return unknown("unsupported event/action; normalization required")
        # Dense order from one is required: a missing source event is not benign.
        for source in participants(c):
            sequence = sorted(n for s, n in orders if s == source)
            if sequence != list(range(1, len(sequence)+1)):
                return unknown("gap in per-source history")
    except (KeyError, TypeError, ValueError, OverflowError):
        return unknown("malformed or missing history/config/provenance")
    n = len(ops)
    predecessors = [0]*n
    for i, x in enumerate(ops):
        for j, y in enumerate(ops):
            if i == j:
                continue
            before = ((x["response_ns"] is not None and x["response_ns"] < y["invoke_ns"]) or
                      (x["source"] == y["source"] and x["source_order"] < y["source_order"]) or
                      ("commit_order" in x and "commit_order" in y and x["commit_order"] < y["commit_order"]) or
                      (x["commit_ns"] is not None and y["commit_ns"] is not None and x["commit_ns"] < y["commit_ns"]))
            if before:
                predecessors[j] |= 1 << i
    goal = (1 << n)-1
    stack = [(initial(c), 0, [], [])]
    seen = set()
    explored = 0
    while stack:
        st, done, order, omitted = stack.pop()
        key = (canonical(st), done)
        if key in seen:
            continue
        if explored >= max_states:
            base.update(states=explored)
            return unknown("serial-order search state cap exhausted")
        seen.add(key)
        explored += 1
        if done == goal:
            base.update(verdict="PASS", states=explored, serial_order=order,
                        omitted_unresolved=omitted, complete_within_bounds=True,
                        max_states=max_states, max_operations=max_operations,
                        final_state_sha256=digest(st))
            return base
        # Reverse push makes the first input operation the first explored choice.
        for i in reversed(range(n)):
            bit = 1 << i
            if done & bit or predecessors[i] & ~done:
                continue
            op = ops[i]
            if op["response_ns"] is None and op["commit_ns"] is None:
                stack.append((st, done | bit, order, omitted+[op["id"]]))
                # No commit evidence in an explicitly complete ledger means this
                # unresolved call is uncommitted. Never invent a hidden spend.
                continue
            at = op["commit_ns"]
            if at < st["now"]:
                continue
            before = deepcopy(st)
            before["now"] = at
            try:
                after, result = step(before, op["action"], c)
                errors = transition_invariants(before, op["action"], after, result, c)
            except (ValueError, TypeError, KeyError, StopIteration):
                continue
            expected = op["result"] if op["response_ns"] is not None else op.get("committed_result")
            if errors or (expected is not None and result != expected):
                continue
            if op["action"].get("kind") == "tick" and after["now"] != at:
                continue
            stack.append((after, done | bit, order+[op["id"]], omitted))
    base.update(verdict="FAIL", states=explored, invariant="no-legal-serial-order",
                complete_within_bounds=True, max_states=max_states,
                operation_ids=[o["id"] for o in ops])
    return base


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="command", required=True)
    exp = sub.add_parser("explore")
    exp.add_argument("--output", required=True)
    exp.add_argument("--config")
    exp.add_argument("--depth", type=int, default=6)
    exp.add_argument("--max-states", type=int, default=20000)
    exp.add_argument("--variant", choices=VARIANTS, default="safe")
    exp.add_argument("--seed", type=int, default=0)
    val = sub.add_parser("validate")
    val.add_argument("--history", required=True)
    val.add_argument("--output", required=True)
    val.add_argument("--max-states", type=int, default=100000)
    val.add_argument("--max-operations", type=int, default=128)
    rep = sub.add_parser("replay")
    rep.add_argument("--counterexample", required=True)
    rep.add_argument("--output", required=True)
    args = p.parse_args()
    try:
        if args.command == "explore":
            c = config_from(json.loads(Path(args.config).read_text())) if args.config else Config()
            report = explore(c, args.depth, args.max_states, args.variant, args.seed)
        elif args.command == "validate":
            report = validate_history(json.loads(Path(args.history).read_text()), args.max_states, args.max_operations)
        else:
            report = replay_counterexample(json.loads(Path(args.counterexample).read_text()))
    except (ValueError, TypeError, KeyError, OSError) as exc:
        report = {"schema": "CheckReportV1", "tool_version": VERSION, "verdict": "UNKNOWN", "reason": str(exc)}
    Path(args.output).write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")
    print(json.dumps({k: report[k] for k in ("verdict", "states", "invariant", "reason") if k in report}, sort_keys=True))


if __name__ == "__main__":
    main()
