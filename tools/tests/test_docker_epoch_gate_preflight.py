#!/usr/bin/env python3
"""Portable negative and ordering tests for the four-role qualification harness."""
import argparse
import json
from pathlib import Path
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "probes"))
import docker_epoch_gate_preflight as gate


class HarnessTest(unittest.TestCase):
    def sparse_inspect(self, container):
        # This is the real base._inspect contract: neither Image nor the
        # resource/security settings are returned by its selected projection.
        return {"Id": container["Id"], "Name": container["Name"],
                "State": dict(container["State"]),
                "HostConfig": {"RestartPolicy": dict(container["HostConfig"]["RestartPolicy"])},
                "Config": {"Labels": dict(container["Config"]["Labels"])}}

    def profile_projection(self, cid="a" * 64):
        return {"Id": cid, "Image": "sha256:image",
                "HostConfig": {"RestartPolicy": {"Name": "no"}, "ReadonlyRootfs": True,
                    "NetworkMode": "none", "Memory": 64 * 1024 * 1024,
                    "NanoCpus": 1_000_000_000, "PidsLimit": 32,
                    "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"]}}

    def result(self):
        return {"schema_version": 1, "passed": True, "participant_count": 4,
                "selected_api_version": "1.45", "checks": {key: True for key in gate.CHECKS}}

    def test_result_requires_every_positive_check_and_success_exit(self):
        gate._validate_result(self.result(), "1.45", 0)
        for key in gate.CHECKS:
            broken = self.result()
            broken["checks"][key] = False
            with self.assertRaises(gate.base.PreflightError):
                gate._validate_result(broken, "1.45", 0)
        for field, value in (("passed", 1), ("participant_count", True), ("participant_count", 1),
                             ("schema_version", True), ("selected_api_version", "1.44"), ("checks", [])):
            broken = self.result()
            broken[field] = value
            with self.assertRaises(gate.base.PreflightError):
                gate._validate_result(broken, "1.45", 0)
        with self.assertRaises(gate.base.PreflightError):
            gate._validate_result(self.result(), "1.45", 1)

    def test_terminal_requires_labels_no_restart_and_exact_integer_zero(self):
        labels = gate._labels(gate._binding("a"*32, "b"*32, "c"*32, "d"*64, "authority"))
        row = {"Config": {"Labels": dict(labels)}, "HostConfig": {"RestartPolicy": {"Name": "no"}},
               "State": {"Status": "exited", "Pid": 0, "Running": False, "Restarting": False}}
        self.assertTrue(gate._terminal(row, labels))
        for key, value in (("Pid", False), ("Pid", 42), ("Running", True), ("Restarting", True), ("Status", "dead")):
            changed = json.loads(json.dumps(row))
            changed["State"][key] = value
            self.assertFalse(gate._terminal(changed, labels))
        row["Config"]["Labels"][gate.base.LABELS[0]] = "0"*32
        self.assertFalse(gate._terminal(row, labels))

    def test_fixture_size_cap_applies_before_file_creation(self):
        with tempfile.TemporaryDirectory() as td:
            target = str(Path(td) / "fixture.json")
            with mock.patch.object(gate.base, "MAX_FIXTURE", 8):
                with self.assertRaises(gate.base.PreflightError) as raised:
                    gate._write_fixture(target, {"oversized": "payload"})
            self.assertEqual(raised.exception.code, "fixture_too_large")
            self.assertFalse(Path(target).exists())

    def test_actual_runtime_profile_is_required(self):
        row = {"Image": "qualified", "HostConfig": {"RestartPolicy": {"Name": "no"},
               "ReadonlyRootfs": True, "NetworkMode": "none", "Memory": 64 * 1024 * 1024,
               "NanoCpus": 1_000_000_000, "PidsLimit": 32, "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"]}}
        self.assertTrue(gate._profile(row, "qualified"))
        self.assertFalse(gate._profile(row, "other-image"))
        for key, value in (("ReadonlyRootfs", False), ("NetworkMode", "host"), ("Memory", True),
                           ("NanoCpus", 0), ("PidsLimit", 0), ("CapDrop", []), ("SecurityOpt", [])):
            broken = json.loads(json.dumps(row))
            broken["HostConfig"][key] = value
            self.assertFalse(gate._profile(broken, "qualified"))

    def exercise(self, fail_probe=False, missing_profile=False):
        calls, containers = [], {}
        profile_calls = []
        probe_seen = False
        fixture_seen = None
        def docker(_docker, _env, *argv, **kwargs):
            nonlocal probe_seen
            calls.append(argv[0])
            if argv[:2] == ("image", "inspect"):
                return b'sha256:image|["example@sha256:qualified"]'
            if argv[0] == "create":
                self.assertFalse(probe_seen)
                cid = format(len(containers)+1, "064x")
                labels = {}
                for i, value in enumerate(argv):
                    if value == "--label":
                        key, item = argv[i+1].split("=", 1)
                        labels[key] = item
                containers[cid] = {"Id": cid, "Name": "/" + argv[argv.index("--name")+1],
                    "Image": "sha256:image", "Config": {"Labels": labels},
                    "HostConfig": {"RestartPolicy": {"Name": "no"}, "ReadonlyRootfs": True, "NetworkMode": "none",
                        "Memory": 64 * 1024 * 1024, "NanoCpus": 1_000_000_000, "PidsLimit": 32,
                        "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"]},
                    "State": {"Running": False, "Restarting": False, "Status": "created", "Pid": 0}}
                return cid.encode()
            if argv[0] == "start":
                self.assertFalse(probe_seen)
                containers[argv[1]]["State"] = {"Running": True, "Restarting": False, "Status": "running", "Pid": 100 + int(argv[1], 16)}
                return b""
            if argv[0] == "inspect":
                self.assertFalse(probe_seen)
                self.assertEqual(argv[:3], ("inspect", "--format", gate.PROFILE_FORMAT))
                self.assertEqual(len(argv), 4)
                container = containers[argv[3]]
                profile_calls.append((argv[3], container["State"]["Status"]))
                projection = {key: container[key] for key in ("Id", "Image", "HostConfig")}
                if missing_profile:
                    del projection["Image"]
                return json.dumps(projection).encode()
            if argv[0] == "rm":
                return b""
            self.fail("unexpected docker command " + str(argv))
        def invoke(argv, env, timeout):
            nonlocal probe_seen, fixture_seen
            self.assertEqual(calls.count("create"), 4)
            self.assertEqual(calls.count("start"), 4)
            self.assertTrue(all(c["State"]["Running"] for c in containers.values()))
            fixture_seen = json.loads(Path(argv[-1]).read_text())
            self.assertEqual({p["binding"]["role"] for p in fixture_seen["participants"]}, set(gate.ROLES))
            self.assertEqual(len({p["recorded_process"]["host_pid"] for p in fixture_seen["participants"]}), 4)
            probe_seen = True
            calls.append("probe")
            for container in containers.values():
                container["State"] = {"Running": False, "Restarting": False, "Status": "exited", "Pid": 0}
            result = self.result()
            if fail_probe:
                result["checks"]["closed"] = False
            return (1 if fail_probe else 0), json.dumps(result).encode(), b""
        original_stat = gate.os.stat
        def stat(path, *args, **kwargs):
            if path == "/proc/self/ns/pid":
                return SimpleNamespace(st_dev=7, st_ino=9)
            return original_stat(path, *args, **kwargs)
        with mock.patch.object(gate.os, "stat", side_effect=stat), \
             mock.patch.object(gate.sys, "platform", "linux"), \
             mock.patch.object(gate.os.path, "isfile", return_value=True), \
             mock.patch.object(gate.os, "access", return_value=True), \
             mock.patch.object(gate.shutil, "which", side_effect=lambda s: "/usr/bin/"+s), \
             mock.patch.object(gate.base, "_read_json", return_value={}), \
             mock.patch.object(gate.base, "_clock_fields", return_value=([], {"clock_id": 1})), \
             mock.patch.object(gate.base, "_repo_digest", return_value=("example@sha256:qualified", "sha256:image")), \
             mock.patch.object(gate.base, "_http_get_version", return_value={"api_version": "1.45", "engine_version": "test"}), \
             mock.patch.object(gate.base, "_docker", side_effect=docker), \
             mock.patch.object(gate.base, "_inspect", side_effect=lambda d, e, cid: self.sparse_inspect(containers[cid])), \
             mock.patch.object(gate.base, "_parse_start_ticks", side_effect=lambda pid: pid+1000), \
             mock.patch.object(gate.base, "_run", side_effect=invoke):
            args = argparse.Namespace(probe="/tmp/fixture-probe", clock_observation="/tmp/clock")
            if missing_profile:
                with self.assertRaises(gate.base.PreflightError) as raised:
                    gate.run(args)
                self.assertEqual(raised.exception.code, "docker_profile_invalid")
                self.assertTrue(raised.exception.diagnostics["owned_containers_removed"])
            elif fail_probe:
                with self.assertRaises(gate.base.PreflightError) as raised:
                    gate.run(args)
                self.assertEqual(raised.exception.code, "probe_assertions_failed")
                self.assertTrue(raised.exception.diagnostics["owned_containers_removed"])
            else:
                result = gate.run(args)
                self.assertEqual(result["state"], "EPOCH_GATE_CLOSED")
                self.assertTrue(result["owned_containers_removed"])
        if missing_profile:
            self.assertEqual(calls.count("create"), 1)
            self.assertEqual(calls.count("rm"), 1)
            self.assertEqual(calls.count("start"), 0)
            self.assertFalse(probe_seen)
            self.assertIsNone(fixture_seen)
            return
        self.assertEqual(calls.count("rm"), 4)
        self.assertEqual(len(profile_calls), 8)
        self.assertEqual([state for _, state in profile_calls], ["created"] * 4 + ["running"] * 4)
        self.assertTrue(all(action == "rm" for action in calls[calls.index("probe")+1:]))
        self.assertIsNotNone(fixture_seen)

    def test_four_role_fixture_frozen_before_probe_and_owned_cleanup(self):
        self.exercise()

    def test_probe_failure_still_cleans_every_owned_container(self):
        self.exercise(fail_probe=True)

    def test_missing_profile_fails_before_start_and_cleans_owned_container(self):
        self.exercise(missing_profile=True)

    def test_sparse_helper_without_image_succeeds_via_separate_profile_projection(self):
        cid = "a" * 64
        full = self.profile_projection(cid)
        full.update({"Name": "/owned", "Config": {"Labels": {"expected": "label"}},
                     "State": {"Status": "created", "Running": False, "Restarting": False, "Pid": 0}})
        sparse = self.sparse_inspect(full)
        self.assertNotIn("Image", sparse)
        self.assertEqual(set(sparse["HostConfig"]), {"RestartPolicy"})
        self.assertFalse(gate._profile(sparse, "sha256:image"))
        for state in ("created", "running"):
            with self.subTest(state=state):
                sparse["State"].update(Status=state, Running=state == "running", Pid=42 if state == "running" else 0)
                with mock.patch.object(gate.base, "_inspect", return_value=sparse), \
                     mock.patch.object(gate.base, "_docker", return_value=json.dumps(self.profile_projection(cid)).encode()) as docker:
                    merged = gate._inspect_profile("docker", {}, cid)
                docker.assert_called_once_with("docker", {}, "inspect", "--format", gate.PROFILE_FORMAT, cid)
                self.assertTrue(gate._profile(merged, "sha256:image"))
                self.assertEqual(merged["State"], sparse["State"])
                self.assertEqual(merged["Config"], sparse["Config"])

    def test_profile_projection_rejects_malformed_duplicate_and_oversized_json(self):
        valid = json.dumps(self.profile_projection()).encode()
        duplicate_id = b'{"Id":"' + b"a" * 64 + b'",' + valid[1:]
        duplicate_host = valid.replace(b'"Memory": 67108864', b'"Memory": 67108864, "Memory": 67108864')
        for payload, code in ((b"{", "docker_profile_invalid"),
                              (b"\xff", "docker_profile_invalid"),
                              (duplicate_id, "docker_profile_invalid"),
                              (duplicate_host, "docker_profile_invalid"),
                              (b" " * (gate.base.MAX_CHILD_OUTPUT + 1), "docker_profile_too_large")):
            with self.subTest(code=code, size=len(payload)), \
                 mock.patch.object(gate.base, "_inspect", return_value={"Id": "a" * 64}), \
                 mock.patch.object(gate.base, "_docker", return_value=payload):
                with self.assertRaises(gate.base.PreflightError) as raised:
                    gate._inspect_profile("docker", {}, "a" * 64)
                self.assertEqual(raised.exception.code, code)

    def test_profile_projection_requires_exact_identity_fields_and_types(self):
        cases = []
        for key in ("Id", "Image", "HostConfig"):
            broken = self.profile_projection()
            del broken[key]
            cases.append(("missing_" + key, broken, "docker_profile_invalid"))
        for key in self.profile_projection()["HostConfig"]:
            broken = self.profile_projection()
            del broken["HostConfig"][key]
            cases.append(("missing_" + key, broken, "docker_profile_invalid"))
        for key, value in (("Id", "b" * 64), ("Id", "a" * 12)):
            broken = self.profile_projection()
            broken[key] = value
            cases.append(("mismatched_cid", broken, "docker_profile_identity_mismatch"))
        for key, value in (("HostConfig", []),):
            broken = self.profile_projection()
            broken[key] = value
            cases.append(("invalid_" + key, broken, "docker_profile_invalid"))
        for key, value in (("RestartPolicy", {}),):
            broken = self.profile_projection()
            broken["HostConfig"][key] = value
            cases.append(("invalid_" + key, broken, "docker_profile_invalid"))
        broken = self.profile_projection()
        broken["Env"] = ["PRIVATE=must-not-be-read"]
        cases.append(("unexpected_top_field", broken, "docker_profile_invalid"))
        broken = self.profile_projection()
        broken["HostConfig"]["Privileged"] = False
        cases.append(("unexpected_host_field", broken, "docker_profile_invalid"))
        for name, projection, code in cases:
            with self.subTest(case=name), \
                 mock.patch.object(gate.base, "_inspect", return_value={"Id": "a" * 64}), \
                 mock.patch.object(gate.base, "_docker", return_value=json.dumps(projection).encode()):
                with self.assertRaises(gate.base.PreflightError) as raised:
                    gate._inspect_profile("docker", {}, "a" * 64)
                self.assertEqual(raised.exception.code, code)

    def test_complete_projection_with_invalid_profile_types_fails_qualification(self):
        for key, value in (("Image", None), ("Memory", True), ("ReadonlyRootfs", "true"),
                           ("CapDrop", "ALL"), ("SecurityOpt", [1])):
            broken = self.profile_projection()
            if key == "Image":
                broken[key] = value
            else:
                broken["HostConfig"][key] = value
            with self.subTest(field=key), \
                 mock.patch.object(gate.base, "_inspect", return_value={"Id": "a" * 64}), \
                 mock.patch.object(gate.base, "_docker", return_value=json.dumps(broken).encode()):
                merged = gate._inspect_profile("docker", {}, "a" * 64)
                self.assertFalse(gate._profile(merged, "sha256:image"))

    def test_cleanup_never_removes_label_mismatched_container(self):
        entry = {"name": "owned", "cid": "a"*64, "labels": {key: "value" for key in gate.base.LABELS}}
        row = {"Name": "/owned", "Config": {"Labels": {}}}
        with mock.patch.object(gate.base, "_inspect", return_value=row), mock.patch.object(gate.base, "_docker") as docker:
            self.assertFalse(gate._cleanup("docker", {}, [entry]))
            docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
