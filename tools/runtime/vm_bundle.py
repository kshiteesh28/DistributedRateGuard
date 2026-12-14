#!/usr/bin/env python3
"""Create a credential-free source/native-image bundle for an owned VM.

No VM launch, installation, loader rewriting, image build, or qualification.
Exact guest SDK packages are copied from the source build lock, never inferred.
"""
from __future__ import annotations
import argparse
import configparser
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import selectors
import shutil
import stat
import subprocess
import tarfile
import tempfile
import time

CAP = 2 * 1024 ** 3
TOOLS = {'supervisor': 'rateguard_supervisor', 'recovery_inspect': 'rateguard_recovery_inspect',
         'clock': 'rateguard_clock_linux_smoke', 'reader': 'rateguard_history_inspect',
         'credential_rotation': 'rateguard_credential_rotation_probe'}
ROLES = ('authority', 'replica', 'adapter', 'witness')
FILES = {**{'tool:' + key: name for key, name in TOOLS.items()},
         **{'binary:' + role: 'rateguard-' + role for role in ROLES}}
HEX = re.compile('[0-9a-f]{64}\\Z')


def need(value, reason):
    if not value:
        raise ValueError(reason)


def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n').encode()


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for data in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(data)
    return digest.hexdigest()


def safe_env():
    env = {key: value for key, value in os.environ.items() if not key.startswith(('GIT_', 'SSH_'))}
    env.update(GIT_CONFIG_NOSYSTEM='1', GIT_CONFIG_SYSTEM='/dev/null', GIT_CONFIG_GLOBAL='/dev/null',
               GIT_TERMINAL_PROMPT='0', GIT_NO_REPLACE_OBJECTS='1')
    return env


def stream_command(argv, destination, cap=CAP, timeout=180, env=None):
    """Stream only to a caller-owned file; enforce capture and elapsed caps."""
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=env, start_new_session=True)
    until = time.monotonic() + timeout
    count = 0
    digest = hashlib.sha256()
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                need(time.monotonic() < until, 'command_timeout:' + Path(argv[0]).name)
                for key, _ in selector.select(min(0.25, max(0, until - time.monotonic()))):
                    data = os.read(key.fd, 65536)
                    if not data:
                        selector.unregister(key.fileobj)
                        continue
                    count += len(data)
                    need(count <= cap, 'command_output_cap:' + Path(argv[0]).name)
                    digest.update(data)
                    destination.write(data)
        process.wait(timeout=max(0.01, until - time.monotonic()))
        need(process.returncode == 0, 'command_failed:' + Path(argv[0]).name)
        return count, digest.hexdigest()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stdout.close()


def git(root, *args, cap=1024 * 1024):
    import io
    output = io.BytesIO()
    stream_command(['git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
                    '-c', 'credential.helper=', '-c', 'protocol.file.allow=always',
                    '-C', str(root), *args], output, cap=cap, timeout=60, env=safe_env())
    return output.getvalue()


def clean_source(root, expected):
    need(type(expected) is str and re.fullmatch('[0-9a-f]{40}', expected), 'source_commit_required')
    need(git(root, 'rev-parse', 'HEAD').decode().strip() == expected, 'source_commit_mismatch')
    need(not git(root, 'status', '--porcelain', '--untracked-files=no').strip(), 'tracked_source_changes')
    # Only tracked source is copied; local PKI, build trees, keys and auth files
    # cannot enter through untracked files. Tracked input credentials are refused.
    for entry in git(root, 'ls-files', '--stage', '-z').split(b'\0'):
        if not entry:
            continue
        metadata, name = entry.split(b'\t', 1)
        need(metadata.split()[0] in (b'100644', b'100755'), 'source_symlink_or_submodule')
        path = PurePosixPath(name.decode('utf-8'))
        safe_path(str(path))
        lower = [piece.lower() for piece in path.parts]
        need(not any(piece in ('pki', '.ssh', '.aws', 'credentials', 'input-keys') for piece in lower)
             and path.suffix.lower() not in ('.pem', '.key', '.p12', '.pfx')
             and path.name not in ('id_rsa', 'id_ed25519', '.git-credentials'), 'tracked_input_credentials_refused')


def safe_path(value):
    path = PurePosixPath(value)
    need(value and not path.is_absolute() and '\\' not in value and
         all(piece not in ('', '.', '..') for piece in value.split('/')) and
         all(ord(char) >= 32 and ord(char) != 127 for char in value), 'unsafe_archive_path')
    return path


def sanitized_config(data):
    parser = configparser.ConfigParser()
    parser.read_string(data.decode())
    need(parser.sections() == ['core'] and set(parser['core']) <=
         {'repositoryformatversion', 'filemode', 'bare', 'logallrefupdates'}, 'git_config_auth_or_external_fields')
    need(parser['core'].get('bare') == 'false' and parser['core'].get('repositoryformatversion') == '0', 'git_config_required')


def source_archive(root, target, expected):
    with tempfile.TemporaryDirectory(prefix='rgvm-source-') as temporary:
        clone = Path(temporary) / 'workspace'
        # --no-local avoids unreachable objects/alternates; depth one excludes
        # removed historical input keys while retaining the actual commit ID.
        # Local transport also supports a source that is already shallow.
        git(root, 'clone', '--no-local', '--no-hardlinks', '--no-checkout', '--single-branch', '--depth', '1',
            '--template=', '--', str(root), str(clone))
        config = b'[core]\nrepositoryformatversion = 0\nfilemode = true\nbare = false\nlogallrefupdates = false\n'
        (clone / '.git/config').write_bytes(config)
        git(clone, 'checkout', '--detach', expected)
        keep = {'HEAD', 'config', 'index', 'shallow', 'packed-refs', 'refs', 'objects'}
        for item in (clone / '.git').iterdir():
            if item.name not in keep:
                if item.is_dir() and not item.is_symlink():
                    shutil.rmtree(item)
                else:
                    item.unlink()
        need(not (clone / '.git/objects/info/alternates').exists(), 'external_git_object_store')
        sanitized_config((clone / '.git/config').read_bytes())
        clean_source(clone, expected)
        metadata = []
        with tarfile.open(target, 'w', format=tarfile.PAX_FORMAT) as archive:
            for item in sorted(clone.rglob('*')):
                relative = 'workspace/' + item.relative_to(clone).as_posix()
                safe_path(relative)
                info = item.lstat()
                need(stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode), 'source_archive_special_file')
                record = dict(path=relative, type='directory' if item.is_dir() else 'file',
                              mode=0o755 if item.is_dir() or info.st_mode & 0o111 else 0o644)
                entry = tarfile.TarInfo(relative)
                entry.uid = entry.gid = entry.mtime = 0
                entry.mode = record['mode']
                if item.is_dir():
                    entry.type = tarfile.DIRTYPE
                    archive.addfile(entry)
                else:
                    entry.size = info.st_size
                    record.update(size=info.st_size, sha256=sha(item))
                    with item.open('rb') as stream:
                        archive.addfile(entry, stream)
                metadata.append(record)
        need(target.stat().st_size <= CAP, 'source_archive_cap')
        validate_source_archive(target)
        return hashlib.sha256(canonical(metadata)).hexdigest()


def validate_source_archive(path):
    need(Path(path).stat().st_size <= CAP, 'source_archive_cap')
    seen = set()
    with tarfile.open(path, 'r:') as archive:
        for index, member in enumerate(archive):
            need(index < 100000 and member.name not in seen, 'archive_member_cap_or_duplicate')
            seen.add(member.name)
            relative = safe_path(member.name)
            need(relative.parts[0] == 'workspace' and (member.isfile() or member.isdir()), 'fixed_source_root_regular_only')
            need(member.mode in (0o644, 0o755) and not member.pax_headers, 'archive_metadata_refused')
            if member.name == 'workspace/.git/config':
                need(member.size <= 4096, 'git_config_cap')
                sanitized_config(archive.extractfile(member).read())
        need({'workspace/.git/config', 'workspace/.git/HEAD'} <= seen, 'git_checkout_metadata_required')


class Docker:
    def inspect(self, image_id):
        import io
        output = io.BytesIO()
        stream_command(['docker', '--host', 'unix:///var/run/docker.sock', 'image', 'inspect', image_id],
                       output, cap=1024 * 1024, timeout=30)
        observed = json.loads(output.getvalue())
        need(type(observed) is list and len(observed) == 1 and observed[0].get('Id') == image_id, 'docker_image_identity_mismatch')

    def save(self, image_id, destination, cap):
        return stream_command(['docker', '--host', 'unix:///var/run/docker.sock', 'image', 'save', image_id],
                              destination, cap=cap, timeout=180)


def validate_image_archive(path, image_id):
    need(Path(path).stat().st_size <= CAP, 'docker_archive_cap')
    with tarfile.open(path, 'r:') as archive:
        members = {}
        for index, member in enumerate(archive):
            safe_path(member.name.rstrip('/'))
            need(index < 10000 and member.name not in members and (member.isfile() or member.isdir()), 'docker_archive_unsafe_member')
            members[member.name] = member
        need('manifest.json' in members and members['manifest.json'].size <= 1024 * 1024, 'docker_save_manifest_required')
        manifest = json.load(archive.extractfile(members['manifest.json']))
        need(type(manifest) is list and len(manifest) == 1, 'mixed_docker_images_refused')
        config = manifest[0].get('Config')
        layers = manifest[0].get('Layers')
        need(type(config) is str and type(layers) is list and len(layers) <= 256 and config in members, 'docker_image_entries_required')
        need(members[config].size <= 16 * 1024 * 1024, 'docker_config_cap')
        config_hash = hashlib.sha256(archive.extractfile(members[config]).read()).hexdigest()
        need('sha256:' + config_hash == image_id, 'docker_saved_config_identity_mismatch')
        for layer in layers:
            need(type(layer) is str and layer in members and members[layer].isfile(), 'docker_layer_missing')
        if 'index.json' in members:
            need(members['index.json'].size <= 1024 * 1024, 'oci_index_cap')
            index = json.load(archive.extractfile(members['index.json']))
            descriptors = index.get('manifests', [])
            need(index.get('schemaVersion') == 2 and len(descriptors) == 1, 'mixed_oci_images_refused')
            def blob(descriptor, cap):
                digest = descriptor.get('digest', '')
                need(re.fullmatch('sha256:[0-9a-f]{64}', digest), 'oci_digest_required')
                name = 'blobs/sha256/' + digest[7:]
                need(name in members and members[name].isfile() and members[name].size <= cap and
                     descriptor.get('size') == members[name].size, 'oci_blob_missing_or_size')
                data = archive.extractfile(members[name]).read()
                need(hashlib.sha256(data).hexdigest() == digest[7:], 'oci_blob_digest_mismatch')
                return data
            image = json.loads(blob(descriptors[0], 1024 * 1024))
            need(image.get('schemaVersion') == 2 and image.get('config', {}).get('digest') == image_id,
                 'mixed_oci_image_identity')
            need(blob(image['config'], 16 * 1024 * 1024) == archive.extractfile(members[config]).read(), 'oci_config_mismatch')
            need(len(image.get('layers', [])) == len(layers), 'oci_layers_mismatch')
            for descriptor, layer in zip(image['layers'], layers):
                digest = descriptor.get('digest', '')
                need(re.fullmatch('sha256:[0-9a-f]{64}', digest) and
                     descriptor.get('size') == members[layer].size, 'oci_layer_descriptor_mismatch')
                actual = hashlib.sha256()
                with archive.extractfile(members[layer]) as stream:
                    for data in iter(lambda: stream.read(1024 * 1024), b''):
                        actual.update(data)
                need(actual.hexdigest() == digest[7:], 'oci_layer_digest_mismatch')


def create(source_root, build_dir, image_manifest, output, docker=None):
    source = Path(source_root).resolve(strict=True)
    build = Path(build_dir).resolve(strict=True)
    output = Path(output)
    need(output.is_absolute() and output == output.resolve() and not output.exists() and not output.is_symlink(), 'new_absolute_bundle_directory_required')
    raw = Path(image_manifest).read_bytes()
    need(len(raw) <= 1024 * 1024, 'image_manifest_cap')
    manifest = json.loads(raw)
    need(manifest.get('schema_version') == 1 and re.fullmatch('sha256:[0-9a-f]{64}', manifest.get('image_id', '')), 'immutable_image_manifest_required')
    expected = manifest.get('source_commit', '')
    clean_source(source, expected)
    records = manifest.get('files_sha256', {})
    need(type(records) is dict, 'image_file_hash_mapping_required')
    for key, name in FILES.items():
        binary = build / name
        metadata = binary.lstat()
        need(stat.S_ISREG(metadata.st_mode) and metadata.st_mode & 0o111 and
             HEX.fullmatch(records.get(key, '')) and sha(binary) == records[key], 'build_binary_hash_mismatch:' + key)
    lock_path = source / 'build-lock.json'
    lock = json.loads(lock_path.read_bytes())
    packages = lock['dependencies']['package_versions']
    need(lock.get('schema_version') == 1 and lock.get('lock_status') == 'validated' and
         type(packages) is dict and packages and all(type(k) is str and type(v) is str and v for k, v in packages.items()), 'validated_sdk_package_lock_required')
    docker = docker or Docker()
    docker.inspect(manifest['image_id'])
    output.mkdir(mode=0o700)
    (output / 'bin').mkdir(mode=0o700)
    try:
        tree_hash = source_archive(source, output / 'source.tar', expected)
        for key, name in FILES.items():
            shutil.copyfile(build / name, output / 'bin' / name)
            os.chmod(output / 'bin' / name, 0o700)
            need(sha(output / 'bin' / name) == records[key], 'binary_changed_during_copy')
        (output / 'image-manifest.json').write_bytes(canonical(manifest))
        with open(output / 'image.tar', 'xb') as stream:
            os.chmod(output / 'image.tar', 0o600)
            count, image_hash = docker.save(manifest['image_id'], stream, CAP)
            stream.flush()
            os.fsync(stream.fileno())
        need(count <= CAP and sha(output / 'image.tar') == image_hash, 'docker_save_hash_or_cap_mismatch')
        validate_image_archive(output / 'image.tar', manifest['image_id'])
        docker.inspect(manifest['image_id'])
        clean_source(source, expected)
        artifacts = {item.relative_to(output).as_posix(): dict(sha256=sha(item), bytes=item.stat().st_size)
                     for item in sorted(output.rglob('*')) if item.is_file()}
        result = dict(schema_version=1, source_commit=expected, image_id=manifest['image_id'],
                      artifacts=artifacts, bundle_sha256=hashlib.sha256(canonical(artifacts)).hexdigest(),
                      source_metadata_sha256=tree_hash, build_lock_sha256=sha(lock_path),
                      required_guest_sdk_packages=packages, build_tool_versions=lock.get('tools', {}),
                      expected_tool_hashes={key: records['tool:' + key] for key in TOOLS},
                      guest_layout=dict(source_root='workspace', build_relative='build-native',
                                        image_manifest_relative='runtime-image-manifest.json'),
                      scope='transfer artifacts only; no VM, SDK-installation, or reboot qualification')
        (output / 'bundle.json').write_bytes(canonical(result))
        for item in output.iterdir():
            if item.is_file():
                os.chmod(item, 0o600)
        return result
    except Exception:
        # Preserve only this new owned directory for review. No caller inputs,
        # parent directories, build trees or images are removed on failure.
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', required=True, type=Path)
    parser.add_argument('--build-dir', required=True, type=Path)
    parser.add_argument('--image-manifest', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        result = create(args.source_root, args.build_dir, args.image_manifest, args.output)
        print(json.dumps(dict(status='BUNDLED', source_commit=result['source_commit'], image_id=result['image_id'],
                              bundle_sha256=result['bundle_sha256'])))
        return 0
    except (ValueError, OSError, subprocess.SubprocessError, tarfile.TarError, KeyError, TypeError, AttributeError) as error:
        print(json.dumps(dict(status='UNKNOWN', reason=str(error) if type(error) is ValueError else type(error).__name__)))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
