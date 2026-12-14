#!/usr/bin/env python3
"""Build an immutable, network-free Linux runtime image from qualified binaries.

This packages the exact resolved ELF dependencies; it does not install packages
or publish an image to a registry. Qualification remains a separate gate.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile

ROLES = ("authority", "replica", "adapter", "witness")
TOOLS = {"supervisor": "rateguard_supervisor", "recovery_inspect": "rateguard_recovery_inspect",
         "clock": "rateguard_clock_linux_smoke", "reader": "rateguard_history_inspect",
         "credential_rotation": "rateguard_credential_rotation_probe"}
IMAGE_ID = re.compile(r"sha256:[0-9a-f]{64}\Z")


def run(argv: list[str], timeout: int = 30) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if result.returncode or len(result.stdout) > 262144:
        raise ValueError("runtime image command failed: " + Path(argv[0]).name)
    return result.stdout


def parse_ldd(output: str) -> dict[str, str]:
    """Preserve loader sonames and fail on unresolved or unexpected entries."""
    result: dict[str, str] = {}
    for raw in output.splitlines():
        line = raw.strip()
        if not line or line.startswith("linux-vdso"):
            continue
        if "=>" in line:
            name, value = (part.strip() for part in line.split("=>", 1))
            path = value.split(" (", 1)[0]
        else:
            path = line.split(" (", 1)[0]
            name = Path(path).name
        if (not path.startswith(("/lib/", "/lib64/", "/usr/lib/"))
                or name != Path(name).name or not name or "not found" in path):
            raise ValueError("unresolved or non-system ELF dependency")
        if name in result and result[name] != path:
            raise ValueError("conflicting ELF dependency")
        result[name] = path
    if not result or len(result) > 256:
        raise ValueError("ELF dependency bounds")
    return result


def interpreter(output: str) -> str:
    matches = re.findall(r"Requesting program interpreter: ([^\]]+)\]", output)
    if len(matches) != 1 or not matches[0].startswith(("/lib/", "/lib64/")):
        raise ValueError("unsupported ELF interpreter")
    return matches[0]


def sha(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1048576), b""):
            digest.update(block)
    return digest.hexdigest()


def resolve_elf_dependencies(executables: list[Path]) -> tuple[dict[str, str], str]:
    deps: dict[str, str] = {}
    loaders: set[str] = set()
    for binary in executables:
        if not binary.is_file() or not os.access(binary, os.X_OK):
            raise ValueError("missing runtime executable")
        loaders.add(interpreter(run(["readelf", "-l", str(binary)])))
        for name, path in parse_ldd(run(["ldd", str(binary)])).items():
            if name in deps and Path(deps[name]).resolve() != Path(path).resolve():
                raise ValueError("runtime dependency conflict")
            deps[name] = path
    if len(loaders) != 1:
        raise ValueError("inconsistent runtime ELF interpreters")
    return deps, next(iter(loaders))


def build(build_dir: Path, source_commit: str | None = None) -> dict:
    if sys.platform != "linux":
        raise ValueError("Linux runtime image build required")
    source_root = Path(__file__).resolve().parents[2]
    observed_commit = run(["git", "-C", str(source_root), "rev-parse", "HEAD"]).strip()
    if not re.fullmatch(r"[0-9a-f]{40}", observed_commit) or (source_commit is not None and source_commit != observed_commit):
        raise ValueError("runtime source revision mismatch")
    if run(["git", "-C", str(source_root), "status", "--porcelain", "--untracked-files=no"]).strip():
        raise ValueError("runtime source has tracked changes")
    build_dir = build_dir.resolve(strict=True)
    binaries = {role: build_dir / ("rateguard-" + role) for role in ROLES}
    tools = {name: build_dir / executable for name, executable in TOOLS.items()}
    # Mounted native tools execute in the same image and need their DSOs too.
    deps, loader = resolve_elf_dependencies([*binaries.values(), *tools.values()])
    with tempfile.TemporaryDirectory(prefix="rateguard-image-") as temporary:
        context = Path(temporary)
        root = context / "rootfs"
        (root / "usr/local/bin").mkdir(parents=True)
        (root / "opt/rateguard/lib").mkdir(parents=True)
        records = {}
        for name, tool in tools.items():
            if not tool.is_file() or not os.access(tool, os.X_OK):
                raise ValueError("missing runtime evidence tool")
            records["tool:" + name] = sha(tool)
        for role, binary in binaries.items():
            shutil.copy2(binary, root / "usr/local/bin" / binary.name)
            records["binary:" + role] = sha(binary)
        for name, value in deps.items():
            path = Path(value).resolve(strict=True)
            metadata = path.stat()
            if not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != 0 or metadata.st_mode & 0o022:
                raise ValueError("unsafe system dependency metadata")
            shutil.copy2(path, root / "opt/rateguard/lib" / name)
            records["library:" + name] = sha(path)
        destination = root / loader.lstrip("/")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(Path(loader).resolve(strict=True), destination)
        records["loader:" + loader] = sha(Path(loader))
        (context / "Dockerfile").write_text(
            "FROM scratch\nCOPY rootfs /\nENV LD_LIBRARY_PATH=/opt/rateguard/lib\n",
            encoding="utf-8")
        id_file = context / "image-id"
        run(["docker", "--host", "unix:///var/run/docker.sock", "build", "--network=none",
             "--iidfile", str(id_file), str(context)], timeout=180)
        image_id = id_file.read_text().strip()
        if not IMAGE_ID.fullmatch(image_id):
            raise ValueError("invalid immutable image ID")
        observed = json.loads(run(["docker", "--host", "unix:///var/run/docker.sock", "image", "inspect", image_id]))
        if len(observed) != 1 or observed[0]["Id"] != image_id:
            raise ValueError("runtime image identity mismatch")
        return {"schema_version": 1, "image_id": image_id, "source_commit": observed_commit, "files_sha256": records,
                "network_build": "none", "scope": "packaging evidence, not runtime qualification"}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--build-dir", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--source-commit", help="must match the actual clean Git checkout")
    args = parser.parse_args()
    result = build(args.build_dir, args.source_commit)
    args.output.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(json.dumps({"image_id": result["image_id"], "packaged_files": len(result["files_sha256"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
