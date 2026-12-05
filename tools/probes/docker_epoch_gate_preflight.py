#!/usr/bin/env python3
"""Qualify one frozen four-role EpochGate fixture using the native Docker bridge.

Only this test harness creates/starts the nonserving sleep containers. Every
start completes before the probe is invoked; no start is issued afterwards.
The result proves only local closure of this owned fixture at observation time.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import sys
import tempfile
from typing import Any

import docker_controller_preflight as base

CHECKS = ("durable_ready", "observed_running_all", "activated", "draining", "closed", "observed_exit_all")
ROLES = ("authority", "replica", "adapter", "witness")
SCOPE = "one frozen owned four-role synthetic fixture; no successor authorization, global host proof or deployment acceptance"


def _binding(domain: str, epoch: str, authority: str, policy: str, role: str) -> dict[str, Any]:
    return {"domain_id": domain, "epoch_id": epoch, "authority_incarnation": authority,
            "policy_digest": policy, "role": role, "slot_id": 7 if role == "replica" else 0,
            "participant_id": role, "incarnation": authority if role == "authority" else secrets.token_hex(16)}


def _labels(binding: dict[str, Any]) -> dict[str, str]:
    fields = ("domain_id", "epoch_id", "authority_incarnation", "policy_digest", "role", "slot_id", "participant_id", "incarnation")
    return {key: str(binding[field]) for key, field in zip(base.LABELS, fields)}


def _profile(container: dict[str, Any], image_id: str) -> bool:
    host = container.get("HostConfig", {})
    return (container.get("Image") == image_id and host.get("RestartPolicy", {}).get("Name") == "no"
            and host.get("ReadonlyRootfs") is True and host.get("NetworkMode") == "none"
            and type(host.get("Memory")) is int and host["Memory"] == 64 * 1024 * 1024
            and type(host.get("NanoCpus")) is int and host["NanoCpus"] == 1_000_000_000
            and type(host.get("PidsLimit")) is int and host["PidsLimit"] == 32
            and host.get("CapDrop") == ["ALL"] and host.get("SecurityOpt") == ["no-new-privileges"])


def _write_fixture(path: str, fixture: dict[str, Any]) -> None:
    payload = json.dumps(fixture, sort_keys=True, separators=(",", ":")).encode("ascii")
    if len(payload) > base.MAX_FIXTURE:
        raise base.PreflightError("fixture_too_large")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        base._write_all(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)


def _terminal(container: dict[str, Any], labels: dict[str, str]) -> bool:
    state = container.get("State", {})
    return (base._labels(container, labels) and state.get("Status") == "exited" and type(state.get("Pid")) is int
            and state["Pid"] == 0 and state.get("Running") is False and state.get("Restarting") is False
            and container.get("HostConfig", {}).get("RestartPolicy", {}).get("Name") == "no")


def _cleanup(docker: str, env: dict[str, str], owned: list[dict[str, Any]]) -> bool:
    removed = []
    for entry in reversed(owned):
        cid = entry.get("cid", "")
        try:
            if not cid:
                found = base._docker(docker, env, "ps", "--all", "--quiet", "--no-trunc",
                                     "--filter", "name=^/" + entry["name"] + "$").decode("ascii").splitlines()
                if len(found) == 1 and re.fullmatch(r"[0-9a-f]{64}", found[0]):
                    cid = found[0]
            if cid and re.fullmatch(r"[0-9a-f]{64}", cid):
                current = base._inspect(docker, env, cid)
                if current.get("Name") == "/" + entry["name"] and base._labels(current, entry["labels"]):
                    base._docker(docker, env, "rm", "--force", cid)
                    removed.append(True)
                    continue
            removed.append(False)
        except Exception:
            removed.append(False)
    return len(removed) == len(owned) and all(removed)


def _validate_result(result: Any, api: str, code: int) -> None:
    checks = result.get("checks", {}) if isinstance(result, dict) else {}
    if (not isinstance(result, dict) or type(result.get("schema_version")) is not int
            or result["schema_version"] != 1 or result.get("passed") is not True
            or result.get("selected_api_version") != api or type(result.get("participant_count")) is not int
            or result["participant_count"] != 4 or not isinstance(checks, dict)
            or any(checks.get(key) is not True for key in CHECKS) or code != 0):
        raise base.PreflightError("probe_assertions_failed", {"probe_exit_code": code,
            "probe_checks": {key: isinstance(checks, dict) and checks.get(key) is True for key in CHECKS}})


def run(args: argparse.Namespace) -> dict[str, Any]:
    if not sys.platform.startswith("linux"):
        raise base.PreflightError("linux_only")
    if not os.path.isabs(args.probe) or not os.path.isfile(args.probe) or not os.access(args.probe, os.X_OK):
        raise base.PreflightError("probe_must_be_absolute_executable")
    observation = base._read_json(args.clock_observation, base.MAX_OBSERVATION)
    _, clock = base._clock_fields(observation)
    digest, image_id = base._repo_digest(observation)
    engine = base._http_get_version(base.DOCKER_SOCKET)
    docker, sudo = shutil.which("docker"), shutil.which("sudo")
    if not docker or not sudo:
        raise base.PreflightError("docker_or_sudo_missing")
    docker, sudo = os.path.realpath(docker), os.path.realpath(sudo)
    with tempfile.TemporaryDirectory(prefix="rateguard-epoch-gate-") as td:
        os.chmod(td, 0o700)
        config = os.path.join(td, "docker-config")
        os.mkdir(config, 0o700)
        env = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LANG": "C", "LC_ALL": "C",
               "DOCKER_CONFIG": config, "DOCKER_API_VERSION": engine["api_version"]}
        inspected = base._docker(docker, env, "image", "inspect", "--format", '{{.Id}}|{{json .RepoDigests}}', digest)
        try:
            actual, repos = inspected.decode("ascii").strip().split("|", 1)
            repos = json.loads(repos)
            if actual != image_id or not isinstance(repos, list) or digest not in repos:
                raise ValueError
        except (ValueError, UnicodeError):
            raise base.PreflightError("qualified_image_not_present_or_mismatched") from None
        domain, epoch, authority, policy = secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(16), secrets.token_hex(32)
        owned: list[dict[str, Any]] = []
        result: dict[str, Any] | None = None
        try:
            # Freeze all logical identities, create all four, then start all four.
            # There are no create/start calls beneath the probe-invocation boundary.
            for role in ROLES:
                binding = _binding(domain, epoch, authority, policy, role)
                labels = _labels(binding)
                name = base._create_name(domain, epoch, secrets.token_hex(16))
                entry = {"name": name, "labels": labels, "binding": binding, "cid": ""}
                owned.append(entry)
                argv = ["create", "--name", name, "--restart=no", "--cap-drop=ALL", "--security-opt=no-new-privileges",
                        "--read-only", "--network=none", "--pids-limit=32", "--memory=64m", "--cpus=1"]
                for key, value in labels.items():
                    argv += ["--label", key + "=" + value]
                argv += [digest, "sleep", "infinity"]
                cid = base._docker(docker, env, *argv).decode("ascii").strip()
                if not re.fullmatch(r"[0-9a-f]{64}", cid):
                    raise base.PreflightError("container_id_invalid")
                entry["cid"] = cid
                binding["container_id"] = cid
                created = base._inspect(docker, env, cid)
                if (not base._labels(created, labels) or not _profile(created, image_id)
                        or created.get("State", {}).get("Running") is not False):
                    raise base.PreflightError("created_container_binding_mismatch")
            for entry in owned:
                base._docker(docker, env, "start", entry["cid"])
            participants = []
            pids: set[int] = set()
            for entry in owned:
                running = base._inspect(docker, env, entry["cid"])
                state = running.get("State", {})
                pid = state.get("Pid")
                if (not base._labels(running, entry["labels"]) or not _profile(running, image_id)
                        or state.get("Running") is not True or type(pid) is not int or pid <= 0 or pid in pids):
                    raise base.PreflightError("running_container_binding_mismatch")
                pids.add(pid)
                participants.append({"binding": entry["binding"], "recorded_process": {
                    "host_pid": pid, "pid_start_ticks": base._parse_start_ticks(pid)}})
            if len({entry["cid"] for entry in owned}) != 4:
                raise base.PreflightError("duplicate_container_identity")
            ns = os.stat("/proc/self/ns/pid")
            fixture = {"schema_version": 1, "socket_path": base.DOCKER_SOCKET, "api_version": engine["api_version"],
                       "expected_clock_identity": clock, "expected_observer_pid_namespace": {"device": ns.st_dev, "inode": ns.st_ino},
                       "stop_operation_id": secrets.token_hex(16), "participants": participants}
            fixture_path = os.path.join(td, "fixture.json")
            _write_fixture(fixture_path, fixture)
            # Frozen fixture boundary: after this line the harness never starts a container.
            code, output, _ = base._run([sudo, "-n", "env", "DOCKER_HOST=unix:///var/run/docker.sock",
                "DOCKER_API_VERSION=" + engine["api_version"], "DOCKER_CONFIG=" + config,
                args.probe, "--fixture", fixture_path], {"PATH": env["PATH"], "LANG": "C", "LC_ALL": "C"}, base.CHILD_TIMEOUT)
            try:
                probe = json.loads(output.decode("utf-8"), object_pairs_hook=base._unique_object)
            except Exception:
                raise base.PreflightError("probe_result_invalid") from None
            _validate_result(probe, engine["api_version"], code)
            for entry in owned:
                if not _terminal(base._inspect(docker, env, entry["cid"]), entry["labels"]):
                    raise base.PreflightError("independent_terminal_verification_failed")
            result = {"schema_version": 1, "state": "EPOCH_GATE_CLOSED", "probe_exit_code": code,
                      "docker_engine_version": engine["engine_version"], "docker_api_version": engine["api_version"],
                      "image_repo_digest": digest, "image_id": image_id, "host_uid": os.getuid(),
                      "participant_count": 4, "container_ids": [entry["cid"] for entry in owned],
                      "expected_clock_identity": clock,
                      "runtime_profile": {"read_only": True, "network": "none", "restart_policy": "no",
                          "memory_bytes": 64 * 1024 * 1024, "nano_cpus": 1_000_000_000, "pids_limit": 32,
                          "cap_drop": ["ALL"], "security_opt": ["no-new-privileges"]},
                      "expected_observer_pid_namespace": fixture["expected_observer_pid_namespace"],
                      "independent_terminal_check": "ALL_FOUR_MATCHED_EXITED_PID_ZERO_RESTART_DISABLED",
                      "probe_checks": {key: True for key in CHECKS}, "scope": SCOPE}
            return result
        finally:
            removed = _cleanup(docker, env, owned)
            if result is not None:
                result["owned_containers_removed"] = removed
                if not removed:
                    result["state"] = "CLEANUP_FAILED"
            active = sys.exc_info()[1]
            if isinstance(active, base.PreflightError):
                active.diagnostics["owned_containers_removed"] = removed


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("--probe", "--clock-observation", "--output"):
        parser.add_argument(option, required=True)
    args = parser.parse_args()
    try:
        result = run(args)
        status = 0 if result.get("state") == "EPOCH_GATE_CLOSED" else 2
    except base.PreflightError as error:
        result = {"schema_version": 1, "state": "NOT_READY", "reason": error.code, "scope": SCOPE, **error.diagnostics}
        status = 2
    except Exception:
        result = {"schema_version": 1, "state": "ERROR", "reason": "unexpected_harness_error", "scope": SCOPE}
        status = 1
    payload = (json.dumps(result, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    target = os.path.abspath(args.output)
    temporary = target + ".tmp-" + secrets.token_hex(8)
    try:
        fd = os.open(temporary, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
        try:
            base._write_all(fd, payload)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temporary, target)
    except Exception:
        return 1
    print(payload.decode("utf-8"), end="")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
