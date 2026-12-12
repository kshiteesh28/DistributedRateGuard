"""Independent hand-calculated fixtures and adversarial bounded histories."""
import importlib.util
from copy import deepcopy
from dataclasses import asdict
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

MODEL = Path(__file__).resolve().parents[2]/"model"/"credits_model.py"
spec = importlib.util.spec_from_file_location("independent_credit_oracle", MODEL)
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)


class CreditFixtures(unittest.TestCase):
    def setUp(self):
        self.c = m.Config(tenants=1, slots=1, B=3, r=2, Q=2, costs=(1, 2))
        self.st = m.initial(self.c)

    def do(self, kind, **kwargs):
        self.st, result = m.step(self.st, dict(kind=kind, **kwargs), self.c)
        self.assertEqual(m.invariants(self.st, self.c), [])
        return result

    def grant(self, cost=1):
        self.do("request", cost=cost)
        answer = self.do("authority")
        self.do("deliver")
        return answer

    def test_numeric_boundaries_hand_calculated(self):
        c = m.Config(tenants=1, slots=1, B=1, r=1, Q=1)
        self.assertEqual(m.refill({"balance": 0, "last": 0}, 1, c), 1)
        self.assertEqual(m.refill({"balance": 0, "last": 0}, 10**9, c), 10**9)
        maximum = m.Config(tenants=1, slots=1, B=10**9, r=10**9, Q=10**9)
        self.assertEqual(m.refill({"balance": 0, "last": 0}, 10**9, maximum), 10**18)
        self.assertEqual(m.refill({"balance": 2*10**9, "last": 0}, 10**9, self.c), 3*10**9)
        self.assertEqual(m.refill({"balance": 0, "last": 0}, m.U64, maximum), 10**18)
        with self.assertRaises(ValueError):
            m.refill({"balance": 0, "last": 2}, 1, self.c)

    def test_invalid_policy_and_unsigned_values(self):
        for value in (-1, 1.0, True, "-1", str(m.U64+1), " 1"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                m.uint(value)
        for kw in ({"B": 10**9+1}, {"r": 0}, {"Q": 0}, {"costs": (0,)}, {"costs": (3,)}, {"Q": 4}):
            fields = dict(tenants=1, slots=1, B=3, r=2, Q=2, costs=(1, 2))
            fields.update(kw)
            with self.subTest(kw=kw), self.assertRaises(ValueError):
                m.Config(**fields)

    def test_exact_Q_then_retire_remainder_then_partial_floor(self):
        self.assertEqual(self.grant(1)["amount"], 2)
        self.assertEqual(self.do("spend", cost=1)["outcome"], "ALLOW")
        self.do("request", cost=2)
        self.assertEqual(self.st["ledger"][0]["retired"], 1)
        self.assertEqual(self.do("authority")["outcome"], "LIMITED")
        self.do("deliver")
        # 1.5 available units floor to one; charge exactly one, retain fraction.
        self.do("tick", now_ns=250_000_000)
        self.do("request", cost=1)
        self.assertEqual(self.do("authority")["amount"], 1)
        self.assertEqual(self.st["buckets"][0]["balance"], 500_000_000)

    def test_fraction_below_trigger_never_rounds_up(self):
        self.st["buckets"][0]["balance"] = 2*10**9-1
        self.do("request", cost=2)
        self.assertEqual(self.do("authority")["outcome"], "LIMITED")
        self.assertEqual(self.st["buckets"][0]["balance"], 2*10**9-1)

    def test_lost_response_retries_identically_without_second_debit(self):
        self.do("request", cost=1)
        first = self.do("authority")
        balance = self.st["buckets"][0]["balance"]
        self.do("lose")
        self.assertEqual(self.do("request", cost=1)["outcome"], "BUSY")
        self.do("retry")
        self.assertEqual(self.do("authority"), first)
        self.assertEqual(self.st["buckets"][0]["balance"], balance)
        self.do("deliver")
        self.assertEqual(len(self.st["ledger"]), 1)
        self.assertEqual(self.do("deliver")["outcome"], "INVALID")

    def test_limited_replay_after_refill_consumes_sequence(self):
        self.st["buckets"][0]["balance"] = 0
        self.do("request", cost=1)
        first = self.do("authority")
        self.do("lose")
        self.do("tick", now_ns=10**9)
        self.do("retry")
        self.assertEqual(self.do("authority"), first)
        self.do("deliver")
        self.assertEqual(self.st["slots"][0]["next"], 2)
        self.do("request", cost=1)
        self.assertEqual(self.do("authority")["amount"], 2)

    def test_changed_fingerprint_stale_and_skipped_reject(self):
        self.grant(2)
        self.do("spend", cost=2)
        for seq in (0, 3):
            self.do("request", cost=1, sequence=seq)
            if seq:
                self.assertEqual(self.do("authority")["outcome"], "INVALID")
                self.st["slots"][0]["pending"] = None
        self.do("request", cost=1, sequence=1)
        balance = deepcopy(self.st["buckets"])
        self.assertEqual(self.do("authority")["outcome"], "INVALID")
        self.assertEqual(self.st["buckets"], balance)

    def test_no_prefetch_and_one_pending(self):
        self.grant()
        self.assertEqual(self.do("request", cost=1)["outcome"], "USE_LOCAL")
        self.assertIsNone(self.st["slots"][0]["pending"])
        self.do("spend", cost=2)
        self.do("request", cost=1)
        self.assertEqual(self.do("request", cost=1)["outcome"], "BUSY")

    def test_late_confirmation_can_be_used_only_by_new_eligible_attempt(self):
        self.do("request", cost=1, deadline_ns=1)
        self.do("authority")
        self.do("tick", now_ns=1)
        self.do("deliver")
        self.assertEqual(self.do("spend", cost=1, deadline_ns=1)["outcome"], "UNAVAILABLE")
        self.assertEqual(self.do("spend", cost=1, deadline_ns=2)["outcome"], "ALLOW")

    def test_expired_unknown_rpc_can_resolve_with_fresh_retry_deadline(self):
        self.do("request", cost=1, deadline_ns=1)
        first = self.do("authority")
        self.do("lose")
        self.do("tick", now_ns=1)
        self.do("retry", deadline_ns=2)
        self.assertEqual(self.do("authority"), first)

    def test_partition_spends_confirmed_and_drain_is_not_remote_stop(self):
        self.grant()
        self.do("partition")
        self.do("drain")
        self.assertEqual(self.do("spend", cost=1)["outcome"], "ALLOW")
        self.do("observe_drain")
        self.assertEqual(self.do("spend", cost=1)["outcome"], "UNAVAILABLE")
        self.assertEqual(self.do("reset")["outcome"], "UNAVAILABLE")

    def test_crash_strands_without_refund_and_needs_all_positive_fences(self):
        self.grant()
        before = deepcopy(self.st["buckets"])
        self.do("crash")
        self.assertEqual(self.st["ledger"][0]["stranded"], 2)
        self.assertEqual(self.st["buckets"], before)
        self.assertEqual(self.do("reset")["outcome"], "UNAVAILABLE")
        for p in m.participants(self.c):
            self.do("fence", participant=p)
        self.assertEqual(self.st["mode"], "CLOSED")
        self.assertEqual(self.do("reset")["outcome"], "OK")
        self.assertEqual(self.st["epoch"], 2)
        self.assertEqual(self.st["buckets"][0]["balance"], 3*10**9)

    def test_max_sequence_usable_once_then_exhausted(self):
        local = self.st["slots"][0]
        local["next"] = m.U64
        local["journal"] = {"seq": m.U64-1, "fp": [], "result": {"outcome": "LIMITED"}}
        self.grant()
        self.assertEqual(local["next"], m.U64)  # old object is a snapshot
        self.do("spend", cost=2)
        self.assertEqual(self.do("request", cost=1)["outcome"], "INVALID")


class ExplorationTests(unittest.TestCase):
    def test_bounded_safe_and_all_required_mutants(self):
        c = m.Config(tenants=1, slots=1, B=2, Q=1)
        self.assertEqual(m.explore(c, 5, 12000)["verdict"], "PASS")
        for variant in m.VARIANTS[1:]:
            with self.subTest(variant=variant):
                report = m.explore(c, 5, 12000, variant, seed=27)
                self.assertEqual(report["verdict"], "FAIL")
                encoded = json.loads(json.dumps(report))
                self.assertTrue(m.replay_counterexample(encoded)["counterexample_reproduced"])
                self.assertEqual(report["schedule"], m.explore(c, 5, 12000, variant, seed=27)["schedule"])
                encoded["schedule"][0]["altered"] = True
                self.assertEqual(m.replay_counterexample(encoded)["verdict"], "UNKNOWN")

    def test_caps_and_two_tenant_two_slot_domain(self):
        for B, Q, costs in ((2, 1, (1,)), (2, 2, (1, 2)), (3, 1, (1,)), (3, 2, (1, 2))):
            with self.subTest(B=B, Q=Q):
                report = m.explore(m.Config(B=B, Q=Q, costs=costs), depth=2, max_states=4000)
                self.assertEqual(report["verdict"], "PASS")
                self.assertGreater(report["states"], 1)
        self.assertEqual(m.explore(m.Config(), 4, 1)["verdict"], "UNKNOWN")


class HistoryTests(unittest.TestCase):
    def history(self):
        c = m.Config(tenants=1, slots=1, B=2, Q=1)
        return {"schema": "HistoryV1", "config": asdict(c), "policy_digests": ["policy-0"],
                "complete": True, "truncated": False,
                "clock": {"kind": "sharedMono", "verified": True, "boot_id": "boot-fixture",
                          "time_namespace": "ns-fixture", "participants": m.participants(c),
                          "commit_sampled_in_atomic_transition": True}, "operations": []}

    def add(self, h, ident, action, result, source="replica:0", at=0, invoke=0, response=0):
        order = 1+sum(x["source"] == source for x in h["operations"])
        h["operations"].append({"id": ident, "source": source, "source_order": str(order),
                                "invoke_ns": str(invoke), "response_ns": str(response) if response is not None else None,
                                "commit_ns": str(at) if at is not None else None, "action": action, "result": result})

    def simple(self):
        h = self.history()
        self.add(h, "request", {"kind": "request", "cost": 1}, {"outcome": "PENDING", "sequence": 1})
        grant = {"outcome": "GRANTED", "sequence": 1, "amount": 1, "grant": "1:0:0:1"}
        self.add(h, "allocate", {"kind": "authority"}, grant, source="authority")
        self.add(h, "confirm", {"kind": "deliver"}, grant)
        self.add(h, "consume", {"kind": "spend", "cost": 1}, {"outcome": "ALLOW", "grant": "1:0:0:1", "cost": 1})
        return h

    def test_complete_legal_and_tied_concurrent_order_search(self):
        report = m.validate_history(self.simple())
        self.assertEqual(report["verdict"], "PASS")
        self.assertEqual(report["serial_order"], ["request", "allocate", "confirm", "consume"])
        h = self.simple()
        h["operations"].reverse()
        self.assertEqual(m.validate_history(h)["verdict"], "PASS")

    def test_double_spend_and_reject_all_histories_fail(self):
        h = self.simple()
        self.add(h, "consume-again", {"kind": "spend", "cost": 1}, {"outcome": "ALLOW", "grant": "1:0:0:1", "cost": 1})
        self.assertEqual(m.validate_history(h)["verdict"], "FAIL")
        h = self.simple()
        h["operations"][1]["result"] = {"outcome": "LIMITED", "sequence": 1, "amount": 0}
        self.assertEqual(m.validate_history(h)["verdict"], "FAIL")

    def test_real_time_and_commit_order_precedence(self):
        h = self.simple()
        # Force spend before grant. Effects cannot be reordered to make it legal.
        h["operations"][3].update(invoke_ns="0", commit_ns="0", response_ns="0")
        for op in h["operations"][:3]:
            op.update(invoke_ns="1", commit_ns="1", response_ns="1")
        self.assertEqual(m.validate_history(h)["verdict"], "FAIL")
        h = self.simple()
        h["operations"][0]["commit_order"] = "2"
        h["operations"][1]["commit_order"] = "1"
        self.assertEqual(m.validate_history(h)["verdict"], "FAIL")

    def test_missing_or_bad_provenance_never_pass(self):
        for mutate in (lambda h: h.update(complete=False), lambda h: h.update(truncated=True),
                       lambda h: h["clock"].update(verified=False),
                       lambda h: h["clock"].pop("boot_id"),
                       lambda h: h["clock"].update(commit_sampled_in_atomic_transition=False),
                       lambda h: h.pop("policy_digests"),
                       lambda h: h["operations"][0].pop("commit_ns"),
                       lambda h: h["operations"][0].update(source_order="2")):
            h = self.simple()
            mutate(h)
            self.assertEqual(m.validate_history(h)["verdict"], "UNKNOWN")

    def test_resource_cap_and_unknown_calls(self):
        h = self.simple()
        self.assertEqual(m.validate_history(h, max_states=1)["verdict"], "UNKNOWN")
        self.assertEqual(m.validate_history(h, max_operations=1)["verdict"], "UNKNOWN")
        self.add(h, "unresolved", {"kind": "spend", "cost": 1}, None, at=None, response=None)
        result = m.validate_history(h)
        self.assertEqual(result["verdict"], "PASS")
        self.assertEqual(result["omitted_unresolved"], ["unresolved"])
        # Committed-but-unresponded events cannot be silently omitted.
        h["operations"][-1]["commit_ns"] = "0"
        self.assertEqual(m.validate_history(h)["verdict"], "UNKNOWN")
        h["operations"][-1]["committed_result"] = {"outcome": "ALLOW", "grant": "1:0:0:1", "cost": 1}
        self.assertEqual(m.validate_history(h)["verdict"], "FAIL")
        # Insufficient credit yields LIMITED, so a raw unresolved spend is legal
        # but carries no ALLOW. Include the recorded outcome by resolving it.
        h["operations"][-1]["response_ns"] = "0"
        h["operations"][-1]["result"] = {"outcome": "ALLOW", "grant": "1:0:0:1", "cost": 1}
        self.assertEqual(m.validate_history(h)["verdict"], "FAIL")

    def test_cli_outputs_json_artifact_and_replay(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d)/"counterexample.json"
            replay = Path(d)/"replay.json"
            subprocess.run([sys.executable, str(MODEL), "explore", "--variant", "staleEpoch", "--depth", "1", "--output", str(out)], check=True, capture_output=True)
            self.assertEqual(json.loads(out.read_text())["verdict"], "FAIL")
            subprocess.run([sys.executable, str(MODEL), "replay", "--counterexample", str(out), "--output", str(replay)], check=True, capture_output=True)
            self.assertTrue(json.loads(replay.read_text())["counterexample_reproduced"])
            hist = Path(d)/"history.json"
            hist.write_text(json.dumps(self.simple()))
            subprocess.run([sys.executable, str(MODEL), "validate", "--history", str(hist), "--output", str(replay)], check=True, capture_output=True)
            self.assertEqual(json.loads(replay.read_text())["verdict"], "PASS")


if __name__ == "__main__":
    unittest.main()
