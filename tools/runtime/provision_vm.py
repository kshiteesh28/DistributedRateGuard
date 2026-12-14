#!/usr/bin/env python3
"""Provision one owned, disposable Linux QEMU child; never reboot the host.

Requires caller-installed host tools. A verified cloud image and explicit guest
package versions are independent prerequisites; unspecified packages remain
UNKNOWN. Private key bytes and cloud-init seed/user-data must not be published.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import selectors
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time
import urllib.request
import uuid

CAP = 1024 * 1024
GIB = 1024 ** 3
MAX_GUEST_DISK_BYTES = 16 * GIB
MIN_GUEST_ROOTFS_BYTES = 8 * GIB
MIN_GUEST_FREE_BYTES = 4 * GIB
LOCK = Path(__file__).with_name('vm-fixture-lock.json')
NAMES = frozenset({'base.img', 'overlay.qcow2', 'seed.img', 'user-data', 'meta-data',
                   'client-key', 'client-key.pub', 'host-key', 'host-key.pub',
                   'known_hosts', 'ownership.json', 'fixture.json', 'qmp.sock'})
SECRET_NAMES = frozenset({'client-key', 'host-key', 'user-data', 'seed.img'})


class Unavailable(ValueError):
    pass


# Public diagnostics use fixed vocabulary, never exception text from tools/SSH.
PHASES = frozenset({'preflight', 'image', 'overlay', 'keys', 'seed', 'qemu_launch',
                    'qmp_ready', 'guest_bootstrap', 'guest_validate', 'complete'})
PUBLIC_REASONS = frozenset({
    'manifest_size_cap', 'unsupported_fixture_lock', 'fixed_image_url_required',
    'fixed_image_hash_required', 'cloud_image_copy_timeout', 'cloud_image_size_cap',
    'cloud_image_hash_mismatch', 'package_lock_cap', 'exact_guest_package_mapping_required',
    'package_name', 'exact_package_version_required', 'explicit_docker_package_required',
    'ed25519_keys_required', 'unprivileged_loopback_port_required', 'qmp_path_cap',
    'guest_qemu_uuid_mismatch', 'guest_machine_id_invalid', 'linux_owned_qemu_host_required',
    'supply_image_or_explicit_download', 'bounded_boot_timeout_required',
    'new_safe_rgvm_workdir_required', 'new_workdir_required', 'image_redirect_forbidden',
    'owned_qemu_exited', 'qmp_not_ready', 'guest_bootstrap_timeout',
    'guest_probe_invalid', 'guest_identity_unreadable', 'guest_identity_mismatch',
    'bounded_guest_disk_size_required', 'owned_overlay_directory_required', 'new_owned_overlay_required',
    'pinned_base_image_required', 'owned_overlay_size_mismatch', 'guest_rootfs_capacity_not_observed',
    'bootstrap_dependencies_unspecified', 'guest_package_or_docker_pin_not_observed',
    'disposable_guest_only_no_reboot_acceptance_claim',
}) | frozenset(prefix + ':' + tool for prefix in ('tool_timeout', 'tool_output_cap', 'tool_failed')
              for tool in ('qemu-system-x86_64', 'qemu-img', 'ssh-keygen', 'cloud-localds', 'ssh'))
PROBE_RESULTS = PUBLIC_REASONS | frozenset({'not_attempted', 'bootstrap_complete',
    'bootstrap_incomplete', 'probe_invalid_response', 'probe_os_error', 'probe_failed'})
DOCKER_STATES = frozenset({'not_requested', 'missing', 'not_ready', 'ready', 'timeout', 'unavailable', 'output_cap'})
CLOUD_INIT_STATES = frozenset({'unreadable', 'invalid', 'not_started', 'running', 'done', 'error'})
CLOUD_INIT_STAGES = ('init-local', 'init', 'modules-config', 'modules-final')
ERROR_CATEGORIES = frozenset({'apt_pinned_version_unavailable', 'apt_package_unavailable', 'apt_downgrade_refused',
    'apt_dependency_conflict', 'apt_dns_failure', 'apt_network_failure', 'apt_fetch_failed',
    'apt_http_not_found', 'apt_repository_authentication', 'apt_source_configuration',
    'apt_lock_contention', 'apt_update_failed', 'package_module_failed', 'dpkg_failure',
    'dpkg_archive_invalid', 'dpkg_archive_missing', 'dpkg_archive_truncated',
    'dpkg_decompression_failed', 'dpkg_decompression_killed', 'dpkg_tar_failed',
    'dpkg_file_conflict', 'dpkg_postinst_failed', 'dpkg_preinst_failed',
    'dpkg_prerm_failed', 'dpkg_postrm_failed', 'dpkg_maintscript_helper_failed',
    'dpkg_dependency_unconfigured', 'guest_out_of_memory', 'guest_rootfs_read_only',
    'guest_storage_io_error', 'guest_disk_full', 'bootstrap_command_failed', 'cloud_init_other_error'})
PUBLIC_PACKAGE_NAMES = frozenset({'libgrpc++-dev', 'libgrpc-dev', 'libprotobuf-dev',
    'protobuf-compiler', 'protobuf-compiler-grpc', 'libssl-dev', 'zlib1g-dev',
    'nlohmann-json3-dev', 'docker.io', 'git', 'openssl', 'libssl3t64'})

# Shared by the root bootstrap classifier and the unprivileged read-only probe.
# Only category labels leave this function; input strings are never returned.
ERROR_CLASSIFIER = """def classify(text):
 text=text.lower(); labels=set()
 if any(('version ' in line and 'was not found' in line) or 'version is not available' in line for line in text.splitlines()): labels.add('apt_pinned_version_unavailable')
 if any('package_update_upgrade_install' in line and any(word.strip('[]():,') in ('failed','failure','error') for word in line.split()) for line in text.splitlines()): labels.add('package_module_failed')
 rules=(
  ('apt_downgrade_refused',('packages were downgraded and -y was used without --allow-downgrades',)),
  ('apt_package_unavailable',('unable to locate package','has no installation candidate')),
  ('apt_dependency_conflict',('unmet dependencies','held broken packages','but it is not installable','but it is not going to be installed')),
  ('apt_dns_failure',('temporary failure resolving','could not resolve')),
  ('apt_network_failure',('network is unreachable','connection timed out','could not connect','connection refused')),
  ('apt_fetch_failed',('failed to fetch',)),
  ('apt_http_not_found',('404 not found',)),
  ('apt_repository_authentication',('no_pubkey','is not signed','does not have a release file','signatures couldn')),
  ('apt_source_configuration',('conflicting values set for option','malformed entry')),
  ('apt_lock_contention',('could not get lock','unable to acquire the dpkg frontend lock')),
  ('apt_update_failed',('apt update failed','apt-get update failed','package update failed','package update/upgrade failed')),
  ('package_module_failed',('package installation failed','failed to install packages')),
  ('dpkg_failure',('dpkg was interrupted','dpkg: error','sub-process /usr/bin/dpkg returned an error')),
  ('dpkg_archive_invalid',('not a debian format archive','archive has premature member','archive is not in debian format')),
  ('dpkg_archive_missing',('cannot access archive',)),
  ('dpkg_archive_truncated',('unexpected end of file or stream','unexpected end of file in archive','unexpected end of archive')),
  ('dpkg_decompression_failed',('lzma error','zstd error','decompression error','decompressing archive member:')),
  ('dpkg_decompression_killed',('decompress> subprocess was killed by signal','decompress subprocess was killed by signal')),
  ('dpkg_tar_failed',('tar subprocess returned error exit status',)),
  ('dpkg_file_conflict',('trying to overwrite',)),
  ('dpkg_postinst_failed',('post-installation script subprocess returned error','post-installation script returned error')),
  ('dpkg_preinst_failed',('pre-installation script subprocess returned error','pre-installation script returned error')),
  ('dpkg_prerm_failed',('pre-removal script subprocess returned error','pre-removal script returned error')),
  ('dpkg_postrm_failed',('post-removal script subprocess returned error','post-removal script returned error')),
  ('dpkg_maintscript_helper_failed',('dpkg-maintscript-helper: error',)),
  ('dpkg_dependency_unconfigured',('dependency problems - leaving unconfigured','dependency problems prevent configuration')),
  ('guest_out_of_memory',('out of memory: killed process','out-of-memory: killed process','oom-kill:')),
  ('guest_rootfs_read_only',('read-only file system',)),
  ('guest_storage_io_error',('input/output error',)),
  ('guest_disk_full',('no space left on device','not enough free space',)),
  ('bootstrap_command_failed',('unexpected error while running command','failed to run module')),
 )
 for label,patterns in rules:
  if any(pattern in text for pattern in patterns): labels.add(label)
 return labels
"""

BOOTSTRAP_DIAGNOSTIC = """import json,os,pathlib
""" + ERROR_CLASSIFIER + """categories=set(); readable=False
for name in ('/var/log/cloud-init-output.log','/var/log/cloud-init.log','/var/log/apt/term.log'):
 try:
  with pathlib.Path(name).open('rb') as stream:
   stream.seek(0,2); size=stream.tell(); stream.seek(0); head=stream.read(32768)
   stream.seek(max(len(head),size-32768)); tail=stream.read(32768); raw=head+bytes([10])+tail
  readable=True; categories.update(classify(raw.decode('utf-8',errors='replace')))
 except OSError: pass
value={'log_readable':readable,'error_categories':sorted(categories)}
try:
 fd=os.open('/var/lib/rateguard-vm-bootstrap-diagnostic.json',os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o644)
 with os.fdopen(fd,'w') as stream: json.dump(value,stream,sort_keys=True)
except OSError: pass
"""


def public_reason(error):
    reason = str(error) if type(error) is Unavailable else ''
    if reason in PUBLIC_REASONS:
        return reason
    if reason.startswith('missing_host_tools:'):
        return 'missing_host_tools'
    return 'provision_io_error' if isinstance(error, OSError) else 'provision_failed'


def public_failure(error):
    """Bounded failure evidence safe to publish outside the private workdir."""
    result = dict(status='UNKNOWN', reason=public_reason(error))
    phase = getattr(error, 'phase', 'preflight')
    result['phase'] = phase if type(phase) is str and phase in PHASES else 'preflight'
    probes = getattr(error, 'probe_summary', None)
    if type(probes) is dict:
        summary = {}
        for key in ('attempts', 'responses'):
            value = probes.get(key)
            if type(value) is int and 0 <= value <= 901:
                summary[key] = value
        value = probes.get('boot_elapsed_ms')
        if type(value) is int and 0 <= value <= 1000000:
            summary['boot_elapsed_ms'] = value
        value = probes.get('last_result')
        if type(value) is str and value in PROBE_RESULTS:
            summary['last_result'] = value
        for key in ('bootstrap_complete', 'package_pins_match', 'docker_ready', 'machine_id_readable',
                    'product_uuid_readable', 'machine_id_valid', 'product_uuid_matches', 'apt_diagnostic_completed'):
            if type(probes.get(key)) is bool:
                summary[key] = probes[key]
        for key, allowed in (('docker_state', DOCKER_STATES), ('cloud_init_status', CLOUD_INIT_STATES)):
            value = probes.get(key)
            if type(value) is str and value in allowed:
                summary[key] = value
        for key in ('cloud_init_error_count', 'cloud_init_warning_count'):
            value = probes.get(key)
            if type(value) is int and 0 <= value <= 10000:
                summary[key] = value
        for key in ('guest_disk_bytes', 'rootfs_capacity_bytes', 'rootfs_available_bytes'):
            value = probes.get(key)
            if type(value) is int and 0 <= value <= MAX_GUEST_DISK_BYTES:
                summary[key] = value
        stages = probes.get('cloud_init_stages')
        if type(stages) is dict:
            bounded = {}
            for name in CLOUD_INIT_STAGES:
                record = stages.get(name)
                if type(record) is not dict:
                    continue
                fields = {key: record[key] for key in ('started', 'finished') if type(record.get(key)) is bool}
                fields.update({key: record[key] for key in ('errors', 'warnings')
                               if type(record.get(key)) is int and 0 <= record[key] <= 10000})
                bounded[name] = fields
            summary['cloud_init_stages'] = bounded
        for key in ('error_categories', 'warning_categories'):
            values = probes.get(key)
            if type(values) is list:
                summary[key] = sorted({value for value in values if type(value) is str and value in ERROR_CATEGORIES})
        if type(probes.get('bootstrap_log_readable')) is bool:
            summary['bootstrap_log_readable'] = probes['bootstrap_log_readable']
        records = probes.get('package_states')
        if type(records) is dict:
            states = {}
            for name in sorted(PUBLIC_PACKAGE_NAMES & records.keys()):
                record = records[name]
                if type(record) is not dict:
                    continue
                state = record.get('state')
                if type(state) is not str or state not in ('missing', 'matched', 'version_mismatch', 'unobserved'):
                    continue
                item = dict(state=state)
                version = record.get('observed_version')
                if state in ('matched', 'version_mismatch') and type(version) is str and re.fullmatch(r'[0-9][A-Za-z0-9.+:~_-]{0,199}', version):
                    item['observed_version'] = version
                if type(record.get('exact_pin_available')) is bool:
                    item['exact_pin_available'] = record['exact_pin_available']
                states[name] = item
            summary['package_states'] = states
        value = probes.get('last_exit_code')
        if type(value) is int and -128 <= value <= 255:
            summary['last_exit_code'] = value
        result['probes'] = summary
    return result


def public_status(manifest):
    error = Unavailable(manifest.get('reason', ''))
    provisioned = manifest.get('status') == 'PROVISIONED'
    error.phase = 'complete' if provisioned else 'guest_validate'
    error.probe_summary = manifest.get('probe_summary', {})
    result = public_failure(error)
    result['status'] = 'PROVISIONED' if provisioned else 'UNKNOWN'
    return result


def need(value, reason):
    if not value:
        raise Unavailable(reason)


def private_write(path, data):
    if isinstance(data, str):
        data = data.encode()
    with open(path, 'xb') as stream:
        os.chmod(path, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def persist(path, value):
    data = json.dumps(value, sort_keys=True, separators=(',', ':')) + '\n'
    need(len(data) <= CAP, 'manifest_size_cap')
    private_write(path, data)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def run(argv, timeout=30, limit=CAP):
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, start_new_session=True)
    output = bytearray()
    until = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = until - time.monotonic()
                need(remaining > 0, 'tool_timeout:' + Path(argv[0]).name)
                for key, _ in selector.select(min(remaining, 0.25)):
                    data = os.read(key.fd, min(65536, limit + 1))
                    if not data:
                        selector.unregister(key.fileobj)
                    else:
                        output.extend(data)
                        need(len(output) <= limit, 'tool_output_cap:' + Path(argv[0]).name)
        process.wait(timeout=max(0.01, until - time.monotonic()))
        if process.returncode != 0:
            error = Unavailable('tool_failed:' + Path(argv[0]).name)
            error.tool_returncode = process.returncode
            raise error
        return output.decode('utf-8', errors='strict')
    except subprocess.TimeoutExpired:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        raise Unavailable('tool_timeout:' + Path(argv[0]).name)
    except Exception:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        raise
    finally:
        process.stdout.close()


def load_lock(path=LOCK):
    lock = json.loads(Path(path).read_text())
    need(lock['schema'] == 1 and lock['architecture'] == 'amd64', 'unsupported_fixture_lock')
    need(lock['image_url'] == 'https://cloud-images.ubuntu.com/noble/20261017/noble-server-cloudimg-amd64.img', 'fixed_image_url_required')
    need(lock['image_sha256'] == '04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94', 'fixed_image_hash_required')
    disk_size(lock.get('guest_disk_bytes'))
    return lock


def disk_size(value):
    need(type(value) is int and 8 * GIB <= value <= MAX_GUEST_DISK_BYTES, 'bounded_guest_disk_size_required')
    return value


def prepare_owned_overlay(tools, workdir, size):
    size = disk_size(size)
    workdir = Path(workdir)
    metadata = workdir.lstat()
    need(workdir.is_absolute() and workdir == workdir.resolve() and workdir.name.startswith('rgvm-') and
         stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid() and
         stat.S_IMODE(metadata.st_mode) == 0o700, 'owned_overlay_directory_required')
    base, overlay = workdir / 'base.img', workdir / 'overlay.qcow2'
    metadata = base.lstat()
    need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and
         stat.S_IMODE(metadata.st_mode) == 0o400, 'pinned_base_image_required')
    need(not overlay.exists() and not overlay.is_symlink(), 'new_owned_overlay_required')
    run([tools['qemu-img'], 'create', '-q', '-f', 'qcow2', '-F', 'qcow2', '-b', str(base), str(overlay)])
    metadata = overlay.lstat()
    need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and
         metadata.st_nlink == 1, 'new_owned_overlay_required')
    os.chmod(overlay, 0o600)
    run([tools['qemu-img'], 'resize', '-q', '-f', 'qcow2', str(overlay), str(size)])
    info = json.loads(run([tools['qemu-img'], 'info', '--output=json', str(overlay)], limit=16384))
    need(type(info) is dict and type(info.get('virtual-size')) is int and
         info['virtual-size'] == size and info.get('format') == 'qcow2' and
         info.get('backing-filename') == str(base), 'owned_overlay_size_mismatch')


def rootfs_ready(observed, size):
    capacity, available = observed.get('rootfs_capacity_bytes'), observed.get('rootfs_available_bytes')
    return (type(capacity) is int and type(available) is int and
            MIN_GUEST_ROOTFS_BYTES <= capacity <= size and
            MIN_GUEST_FREE_BYTES <= available <= capacity)


def record_boot_elapsed(probes, started):
    if started is not None:
        elapsed = int((time.monotonic() - started) * 1000)
        if 0 <= elapsed <= 1000000:
            probes['boot_elapsed_ms'] = elapsed


def copy_image(source, target, lock):
    digest = hashlib.sha256()
    total = 0
    until = time.monotonic() + 600
    with open(target, 'xb') as destination:
        os.chmod(target, 0o600)
        while True:
            need(time.monotonic() < until, 'cloud_image_copy_timeout')
            data = source.read(1024 * 1024)
            if not data:
                break
            total += len(data)
            need(total <= lock['image_max_bytes'], 'cloud_image_size_cap')
            digest.update(data)
            destination.write(data)
        destination.flush()
        os.fsync(destination.fileno())
    need(total > 0 and digest.hexdigest() == lock['image_sha256'], 'cloud_image_hash_mismatch')
    os.chmod(target, 0o400)
    return total


def package_input(path):
    if path is None:
        return {}
    raw = json.dumps(path).encode() if type(path) is dict else Path(path).read_bytes()
    need(len(raw) <= 65536, 'package_lock_cap')
    packages = json.loads(raw)
    need(type(packages) is dict and 0 < len(packages) <= 128, 'exact_guest_package_mapping_required')
    for name, version in packages.items():
        need(type(name) is str and re.fullmatch(r'[a-z0-9][a-z0-9+.-]{0,100}', name), 'package_name')
        need(type(version) is str and re.fullmatch(r'[A-Za-z0-9.+:~_-]{1,200}', version) and '*' not in version,
             'exact_package_version_required')
    need('docker.io' in packages or 'docker-ce' in packages, 'explicit_docker_package_required')
    return packages



# The v1 bundle pins the OCI configuration digest as the Docker image ID.
# Fresh Docker 29 defaults to a manifest-based containerd image store. Pin the
# compatible backend in this owned disposable guest before package installation.
DOCKER_STORAGE_BOOTSTRAP = """import json,os,pathlib,stat
ROOT_UID=0
DIRECTORY='/etc/docker'
assert os.geteuid()==ROOT_UID
base=pathlib.Path(DIRECTORY)
base.mkdir(mode=0o755,exist_ok=True)
info=base.lstat()
assert stat.S_ISDIR(info.st_mode) and info.st_uid==ROOT_UID and not info.st_mode&0o022
path=base/'daemon.json'
expected=b'{"features":{"containerd-snapshotter":false},"storage-driver":"overlay2"}\\n'
if path.exists() or path.is_symlink():
 info=path.lstat()
 assert stat.S_ISREG(info.st_mode) and info.st_uid==ROOT_UID and stat.S_IMODE(info.st_mode)==0o600
 with path.open('rb') as stream: assert stream.read(4097)==expected
else:
 temporary=base/'.rateguard-daemon.json.new'
 fd=os.open(temporary,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 try:
  with os.fdopen(fd,'wb') as stream:
   stream.write(expected);stream.flush();os.fsync(stream.fileno())
  os.replace(temporary,path)
  directory=os.open(base,os.O_RDONLY|os.O_DIRECTORY)
  try: os.fsync(directory)
  finally: os.close(directory)
 finally:
  if temporary.exists(): temporary.unlink()
"""


def cloud_config(client_public, host_private, host_public, packages):
    need(client_public.startswith('ssh-ed25519 ') and host_public.startswith('ssh-ed25519 '), 'ed25519_keys_required')
    docker = bool(packages)
    config = {
        'disable_root': True, 'ssh_pwauth': False,
        'users': [{'name': 'rateguard', 'lock_passwd': True, 'shell': '/bin/bash',
                   'ssh_authorized_keys': [client_public], 'sudo': False,
                   'groups': ['docker'] if docker else []}],
        'ssh_deletekeys': True,
        'ssh_keys': {'ed25519_private': host_private, 'ed25519_public': host_public},
        'ssh_genkeytypes': [], 'package_update': docker, 'package_upgrade': False,
        'growpart': {'mode': 'auto', 'devices': ['/']}, 'resize_rootfs': True,
        'packages': [[name, version] for name, version in sorted(packages.items())],
        # Guest sysfs permissions reset on boot; keep nonroot QMP UUID binding readable.
        'bootcmd': [['chmod', '0444', '/sys/class/dmi/id/product_uuid']],
        'write_files': [{'path': '/usr/local/lib/rateguard-bootstrap-diagnostic.py', 'owner': 'root:root',
                         'permissions': '0700', 'content': BOOTSTRAP_DIAGNOSTIC}],
        'runcmd': [],
    }
    if docker:
        config['groups'] = ['docker']
        # bootcmd precedes package installation and runs again after reset.
        # It validates an existing exact config instead of replacing it.
        config['bootcmd'].append(['python3', '-c', DOCKER_STORAGE_BOOTSTRAP])
        config['runcmd'].append(['systemctl', 'enable', 'docker'])
        config['runcmd'].append(['systemctl', 'restart', 'docker'])
    # Root reads only a bounded tail and writes fixed labels, never raw logs.
    config['runcmd'].append(['python3', '/usr/local/lib/rateguard-bootstrap-diagnostic.py'])
    config['runcmd'].append(['touch', '/var/lib/rateguard-vm-bootstrap-complete'])
    return '#cloud-config\n' + json.dumps(config, sort_keys=True) + '\n'


def qemu_command(tools, workdir, fixture_uuid, name, port):
    need(1024 <= port <= 65535, 'unprivileged_loopback_port_required')
    need(len(str(workdir / 'qmp.sock').encode()) < 108, 'qmp_path_cap')
    return [tools['qemu-system-x86_64'], '-no-user-config', '-nodefaults', '-display', 'none',
            '-serial', 'null', '-monitor', 'none', '-accel', 'tcg', '-m', '4096', '-smp', '2',
            '-uuid', fixture_uuid, '-name', name,
            '-drive', 'file=' + str(workdir / 'overlay.qcow2') + ',if=virtio,format=qcow2',
            '-drive', 'file=' + str(workdir / 'seed.img') + ',if=virtio,format=raw,readonly=on',
            '-netdev', 'user,id=net0,hostfwd=tcp:127.0.0.1:' + str(port) + '-:22',
            '-device', 'virtio-net-pci,netdev=net0',
            '-qmp', 'unix:' + str(workdir / 'qmp.sock') + ',server=on,wait=off']


def process_identity(pid):
    proc = Path('/proc') / str(pid)
    fields = (proc / 'stat').read_text().rsplit(')', 1)[1].split()
    argv = (proc / 'cmdline').read_bytes()
    return int(fields[19]), hashlib.sha256(argv).hexdigest()


def ssh_command(endpoint, script):
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'UserKnownHostsFile=' + endpoint['known_hosts'],
            '-o', 'ProxyCommand=none', '-o', 'ProxyJump=none', '-o', 'ClearAllForwardings=yes',
            '-o', 'ConnectTimeout=3', '-o', 'ConnectionAttempts=1',
            '-i', endpoint['ssh_identity'], '-p', str(endpoint['ssh_port']),
            endpoint['ssh_user'] + '@127.0.0.1', shlex.join(['python3', '-c', script])]


def guest_probe_script(packages, diagnose=False):
    return """import json,os,pathlib,platform,re,subprocess
CLASSIFIER
p=pathlib.Path
packages=PACKAGES
def read(path,maximum):
 try:
  with p(path).open('rb') as stream: raw=stream.read(maximum+1)
  return raw.decode('utf-8').strip() if len(raw)<=maximum else None
 except (OSError,UnicodeError): return None
def query(argv,timeout,maximum):
 try:
  r=subprocess.run(argv,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,timeout=timeout)
  if len(r.stdout)>maximum: return 'output_cap',None
  return ('ready',r.stdout.strip()) if r.returncode==0 else ('not_ready',None)
 except FileNotFoundError: return 'missing',None
 except subprocess.TimeoutExpired: return 'timeout',None
 except (OSError,UnicodeError): return 'unavailable',None
actual={}; package_states={}
for name in packages:
 state,value=query(['dpkg-query','-W','-f=${Version}',name],5,200)
 actual[name]=value if state=='ready' else None
 package_states[name]={'state':'matched' if value==packages[name] and state=='ready' else 'version_mismatch' if state=='ready' else 'missing' if state=='not_ready' else 'unobserved'}
 if state=='ready' and re.fullmatch(r'[0-9][A-Za-z0-9.+:~_-]{0,199}',value): package_states[name]['observed_version']=value
docker_state,daemon=query(['docker','info','--format','{{.ID}}'],10,512) if packages else ('not_requested',None)
machine=read('/etc/machine-id',128)
product=read('/sys/class/dmi/id/product_uuid',128)
try: bootstrap=p('/var/lib/rateguard-vm-bootstrap-complete').exists()
except OSError: bootstrap=False
capacity=None; available_bytes=None
try:
 filesystem=os.statvfs('/'); capacity=filesystem.f_frsize*filesystem.f_blocks; available_bytes=filesystem.f_frsize*filesystem.f_bavail
except OSError: pass
cloud_status='unreadable'; error_count=0; warning_count=0; error_categories=set(); warning_categories=set(); log_readable=False; stage_states={}
raw=read('/run/cloud-init/status.json',65536)
if raw is not None:
 try:
  status=json.loads(raw)['v1']
  assert type(status) is dict
  stages=[status.get(name,{}) for name in ('init-local','init','modules-config','modules-final')]
  assert all(type(stage) is dict for stage in stages)
  for name,stage in zip(('init-local','init','modules-config','modules-final'),stages):
   errors=stage.get('errors',[]); recoverable=stage.get('recoverable_errors',{})
   assert type(errors) is list and type(recoverable) is dict
   assert all(type(values) is list for values in recoverable.values())
   stage_states[name]={'started':bool(stage.get('start')),'finished':bool(stage.get('finished')),'errors':min(10000,len(errors)),'warnings':min(10000,sum(len(values) for values in recoverable.values()))}
   error_count=min(10000,error_count+len(errors))
   warning_count=min(10000,warning_count+sum(len(values) for values in recoverable.values()))
   for message in errors:
    if type(message) is str: error_categories.update(classify(message))
   for values in recoverable.values():
    for message in values:
     if type(message) is str: warning_categories.update(classify(message))
  cloud_status='error' if error_count else 'done' if stages[-1].get('finished') else 'running' if any(stage.get('start') for stage in stages) else 'not_started'
 except (ValueError,KeyError,TypeError,AssertionError,RecursionError): cloud_status='invalid'; error_count=0; warning_count=0; stage_states={}
raw=read('/var/lib/rateguard-vm-bootstrap-diagnostic.json',4096)
if raw is not None:
 try:
  diagnostic=json.loads(raw)
  log_readable=diagnostic.get('log_readable') is True
  values=diagnostic.get('error_categories',[])
  if type(values) is list: error_categories.update(value for value in values if type(value) is str and value in ALLOWED_CATEGORIES)
 except (ValueError,AttributeError,RecursionError): pass
if error_count and not error_categories: error_categories.add('cloud_init_other_error')
if DIAGNOSE and bootstrap:
 state,value=query(['apt-cache','madison']+sorted(packages),2,65536)
 if state=='ready':
  available={name:set() for name in packages}
  for line in value.splitlines():
   parts=line.split('|')
   if len(parts)>1 and parts[0].strip() in available: available[parts[0].strip()].add(parts[1].strip())
  for name,version in packages.items(): package_states[name]['exact_pin_available']=version in available[name]
print(json.dumps(dict(machine_id=machine,product_uuid=product.lower() if product is not None else None,kernel=platform.release(),packages=actual,daemon_id=daemon,docker_state=docker_state,bootstrap_complete=bootstrap,cloud_init_status=cloud_status,cloud_init_error_count=error_count,cloud_init_warning_count=warning_count,cloud_init_stages=stage_states,error_categories=sorted(error_categories),warning_categories=sorted(warning_categories),bootstrap_log_readable=log_readable,package_states=package_states,rootfs_capacity_bytes=capacity,rootfs_available_bytes=available_bytes)))
""".replace('PACKAGES', repr(dict(sorted(packages.items())))).replace('CLASSIFIER', ERROR_CLASSIFIER).replace('ALLOWED_CATEGORIES', repr(sorted(ERROR_CATEGORIES))).replace('DIAGNOSE', repr(diagnose))


def observe_guest(endpoint, packages, diagnose=False, timeout=25):
    script = guest_probe_script(packages, diagnose)
    observed = json.loads(run(ssh_command(endpoint, script), timeout=timeout, limit=65536))
    need(type(observed) is dict and type(observed.get('packages')) is dict and
         type(observed.get('bootstrap_complete')) is bool, 'guest_probe_invalid')
    machine, product = observed.get('machine_id'), observed.get('product_uuid')
    observed['machine_id_readable'] = type(machine) is str
    observed['product_uuid_readable'] = type(product) is str
    observed['machine_id_valid'] = type(machine) is str and re.fullmatch('[0-9a-f]{32}', machine) is not None
    observed['product_uuid_matches'] = type(product) is str and product == endpoint['fixture_uuid']
    return observed


def owned_process(manifest):
    if 'endpoint' not in manifest:
        return False
    endpoint = manifest['endpoint']
    pid = endpoint['qemu_pid']
    need(type(pid) is int and pid > 1, 'owned_child_pid_required')
    try:
        fields = (Path('/proc') / str(pid) / 'stat').read_text().rsplit(')', 1)[1].split()
        if fields[0] == 'Z':
            return False
        start, digest = process_identity(pid)
    except FileNotFoundError:
        return False
    need(start == endpoint['qemu_start_ticks'] and digest == manifest['process_argv_sha256'], 'owned_process_identity_changed')
    argv = (Path('/proc') / str(pid) / 'cmdline').read_bytes().split(b'\0')
    need(b'-uuid' in argv and argv[argv.index(b'-uuid') + 1].decode() == endpoint['fixture_uuid'], 'owned_process_uuid_mismatch')
    return True


def cleanup(manifest):
    need(manifest.get('schema') == 1 and manifest.get('kind') == 'rateguard-owned-qemu', 'owned_manifest_required')
    workdir = Path(manifest['workdir'])
    need(workdir.is_absolute() and workdir == workdir.resolve() and workdir.name.startswith('rgvm-'), 'owned_workdir_required')
    metadata = workdir.lstat()
    need(stat.S_ISDIR(metadata.st_mode) and metadata.st_uid == os.geteuid() and stat.S_IMODE(metadata.st_mode) == 0o700,
         'private_owned_workdir_required')
    marker = workdir / 'ownership.json'
    need(hashlib.sha256(marker.read_bytes()).hexdigest() == manifest['ownership_sha256'], 'ownership_marker_mismatch')
    ownership = json.loads(marker.read_bytes())
    need(ownership['fixture_uuid'] == manifest['fixture_uuid'] and ownership['workdir'] == str(workdir) and
         ownership['uid'] == os.geteuid(), 'ownership_binding_mismatch')
    if 'endpoint' in manifest:
        need(ownership.get('qemu_pid') == manifest['endpoint']['qemu_pid'] and
             ownership.get('qemu_start_ticks') == manifest['endpoint']['qemu_start_ticks'] and
             ownership.get('process_argv_sha256') == manifest['process_argv_sha256'], 'owned_process_record_mismatch')
    resources = manifest['owned_resources']
    need(type(resources) is list and set(resources) == {str(workdir / name) for name in NAMES}, 'exact_owned_resources_required')
    if owned_process(manifest):
        pid = manifest['endpoint']['qemu_pid']
        os.kill(pid, signal.SIGTERM)
        until = time.monotonic() + 10
        while time.monotonic() < until:
            try:
                os.waitpid(pid, os.WNOHANG)
            except ChildProcessError:
                pass
            if not owned_process(manifest):
                break
            time.sleep(0.05)
        if owned_process(manifest):
            os.kill(pid, signal.SIGKILL)
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
    # Only direct recorded children are unlinked. Never recurse into a caller's
    # directory or delete the supplied base image, parent, or shared resources.
    for name in sorted(NAMES - {'ownership.json', 'fixture.json'}):
        path = workdir / name
        if path.exists() or path.is_symlink():
            need(not path.is_dir() or path.is_symlink(), 'unexpected_owned_subdirectory')
            path.unlink()
    need(set(p.name for p in workdir.iterdir()) <= {'ownership.json', 'fixture.json'}, 'unrecorded_resources_preserved')
    (workdir / 'fixture.json').unlink(missing_ok=True)
    marker.unlink()
    workdir.rmdir()


def provision(workdir, image=None, download=False, packages=None, timeout=300):
    need(sys.platform == 'linux' and Path('/proc/self/stat').exists(), 'linux_owned_qemu_host_required')
    lock = load_lock()
    tools = {name: shutil.which(name) for name in lock['host_tools']}
    need(all(tools.values()), 'missing_host_tools:' + ','.join(k for k, v in tools.items() if not v))
    need((image is not None) != download, 'supply_image_or_explicit_download')
    need(10 <= timeout <= 900, 'bounded_boot_timeout_required')
    packages = package_input(packages if packages is not None else lock.get('guest_packages'))
    workdir = Path(workdir)
    need(workdir.is_absolute() and workdir == workdir.resolve() and workdir.name.startswith('rgvm-') and
         re.fullmatch('[A-Za-z0-9_./-]+', str(workdir)), 'new_safe_rgvm_workdir_required')
    need(not workdir.exists() and not workdir.is_symlink(), 'new_workdir_required')
    need(len(str(workdir / 'qmp.sock').encode()) < 108, 'qmp_path_cap')
    fixture_uuid = str(uuid.uuid4())
    name = 'rgvm-' + fixture_uuid[:8]
    qemu_version = run([tools['qemu-system-x86_64'], '--version'], limit=16384).splitlines()[0]
    workdir.mkdir(mode=0o700)
    ownership = dict(fixture_uuid=fixture_uuid, workdir=str(workdir), uid=os.geteuid(), token=secrets.token_hex(32))
    persist(workdir / 'ownership.json', ownership)
    manifest = dict(schema=1, kind='rateguard-owned-qemu', fixture_uuid=fixture_uuid, workdir=str(workdir),
                    ownership_sha256=hashlib.sha256((workdir / 'ownership.json').read_bytes()).hexdigest(),
                    owned_resources=sorted(str(workdir / item) for item in NAMES),
                    secret_resources=sorted(str(workdir / item) for item in SECRET_NAMES),
                    status='UNKNOWN', reason='bootstrap_incomplete', image_sha256=lock['image_sha256'],
                    image_url=lock['image_url'], guest_package_input=packages,
                    qemu_version=qemu_version, guest_disk_bytes=lock['guest_disk_bytes'])
    child = None
    phase = 'image'
    probes = dict(attempts=0, responses=0, last_result='not_attempted', guest_disk_bytes=lock['guest_disk_bytes'])
    observed = None
    boot_started = None
    try:
        if image is not None:
            with open(image, 'rb') as source:
                manifest['image_bytes'] = copy_image(source, workdir / 'base.img', lock)
        else:
            request = urllib.request.Request(lock['image_url'], headers={'User-Agent': 'RateGuard-disposable-fixture/1'})
            class NoRedirect(urllib.request.HTTPRedirectHandler):
                def redirect_request(self, *args, **kwargs):
                    raise Unavailable('image_redirect_forbidden')
            opener = urllib.request.build_opener(NoRedirect)
            with opener.open(request, timeout=30) as source:
                need(source.geturl() == lock['image_url'], 'image_redirect_forbidden')
                manifest['image_bytes'] = copy_image(source, workdir / 'base.img', lock)
        phase = 'overlay'
        prepare_owned_overlay(tools, workdir, lock['guest_disk_bytes'])
        phase = 'keys'
        for prefix in ('client-key', 'host-key'):
            run([tools['ssh-keygen'], '-q', '-t', 'ed25519', '-N', '', '-C', '', '-f', str(workdir / prefix)])
            os.chmod(workdir / prefix, 0o600)
            os.chmod(workdir / (prefix + '.pub'), 0o600)
        phase = 'seed'
        client_public = (workdir / 'client-key.pub').read_text().strip()
        host_public = (workdir / 'host-key.pub').read_text().strip()
        private_write(workdir / 'user-data', cloud_config(client_public, (workdir / 'host-key').read_text(), host_public, packages))
        private_write(workdir / 'meta-data', json.dumps({'instance-id': fixture_uuid, 'local-hostname': name}))
        run([tools['cloud-localds'], str(workdir / 'seed.img'), str(workdir / 'user-data'), str(workdir / 'meta-data')])
        os.chmod(workdir / 'seed.img', 0o600)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        endpoint = dict(isolated_disposable=True, fixture_uuid=fixture_uuid, qemu_name=name,
                        qmp_socket=str(workdir / 'qmp.sock'), ssh_host='127.0.0.1', ssh_port=port,
                        ssh_user='rateguard', ssh_identity=str(workdir / 'client-key'), known_hosts=str(workdir / 'known_hosts'))
        private_write(workdir / 'known_hosts', '[127.0.0.1]:' + str(port) + ' ' + ' '.join(host_public.split()[:2]) + '\n')
        argv = qemu_command(tools, workdir, fixture_uuid, name, port)
        phase = 'qemu_launch'
        boot_started = time.monotonic()
        child = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL, start_new_session=True, umask=0o077)
        endpoint['qemu_pid'] = child.pid
        endpoint['qemu_start_ticks'], manifest['process_argv_sha256'] = process_identity(child.pid)
        manifest['endpoint'] = endpoint
        ownership.update(qemu_pid=child.pid, qemu_start_ticks=endpoint['qemu_start_ticks'],
                         process_argv_sha256=manifest['process_argv_sha256'])
        # Record exact launched process identity in the original private marker.
        fd = os.open(workdir / 'ownership.json', os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW)
        with os.fdopen(fd, 'w') as marker:
            json.dump(ownership, marker, sort_keys=True, separators=(',', ':'))
            marker.flush()
            os.fsync(marker.fileno())
        manifest['ownership_sha256'] = hashlib.sha256((workdir / 'ownership.json').read_bytes()).hexdigest()
        phase = 'qmp_ready'
        until = time.monotonic() + timeout
        while not (workdir / 'qmp.sock').exists() and time.monotonic() < until:
            need(child.poll() is None, 'owned_qemu_exited')
            time.sleep(0.05)
        qmp = workdir / 'qmp.sock'
        need(qmp.exists() and stat.S_ISSOCK(qmp.lstat().st_mode), 'qmp_not_ready')
        os.chmod(qmp, 0o600)
        endpoint['qmp_device'], endpoint['qmp_inode'] = qmp.lstat().st_dev, qmp.lstat().st_ino
        phase = 'guest_bootstrap'
        while time.monotonic() < until:
            need(child.poll() is None, 'owned_qemu_exited')
            try:
                probes['attempts'] += 1
                probes.pop('last_exit_code', None)
                observed = observe_guest(endpoint, packages)
                identity_ready = observed['machine_id_valid'] and observed['product_uuid_matches']
                probes.update(responses=probes['responses'] + 1,
                              bootstrap_complete=observed['bootstrap_complete'] is True,
                              package_pins_match=observed['packages'] == packages,
                              docker_ready=bool(observed['daemon_id']),
                              last_result=('guest_identity_unreadable' if not (observed['machine_id_readable'] and observed['product_uuid_readable'])
                                  else 'guest_identity_mismatch' if not identity_ready
                                  else 'bootstrap_complete' if observed['bootstrap_complete'] else 'bootstrap_incomplete'))
                for key in ('machine_id_readable', 'product_uuid_readable', 'machine_id_valid',
                            'product_uuid_matches', 'docker_state', 'cloud_init_status', 'cloud_init_error_count', 'cloud_init_warning_count', 'cloud_init_stages',
                            'error_categories', 'warning_categories', 'bootstrap_log_readable', 'package_states',
                            'rootfs_capacity_bytes', 'rootfs_available_bytes'):
                    probes[key] = observed.get(key)
                if observed['bootstrap_complete'] and identity_ready:
                    break
            except (Unavailable, ValueError, OSError) as error:
                probes['last_result'] = (public_reason(error) if type(error) is Unavailable else
                    'probe_os_error' if isinstance(error, OSError) else 'probe_invalid_response')
                if probes['last_result'] not in PROBE_RESULTS:
                    probes['last_result'] = 'probe_failed'
                code = getattr(error, 'tool_returncode', None)
                if type(code) is int and -128 <= code <= 255:
                    probes['last_exit_code'] = code
            time.sleep(1)
        need(observed is not None and observed['bootstrap_complete'], 'guest_bootstrap_timeout')
        phase = 'guest_validate'
        need(observed['machine_id_valid'], 'guest_machine_id_invalid')
        need(observed['product_uuid_matches'], 'guest_qemu_uuid_mismatch')
        if observed['packages'] != packages or not observed['daemon_id']:
            # One optional read-only diagnosis; it cannot extend the boot deadline
            # or change the readiness observation/identity used below.
            probes['apt_diagnostic_completed'] = False
            remaining = min(15, until - time.monotonic())
            if remaining > 0:
                try:
                    diagnosed = observe_guest(endpoint, packages, diagnose=True, timeout=remaining)
                    manifest['post_bootstrap_diagnostic'] = diagnosed
                    for key in ('error_categories', 'bootstrap_log_readable', 'package_states'):
                        probes[key] = diagnosed.get(key)
                    probes['apt_diagnostic_completed'] = True
                except (Unavailable, OSError, json.JSONDecodeError):
                    pass
        manifest['observed_guest'] = observed
        endpoint['guest_machine_id'] = observed['machine_id']
        if observed['daemon_id']:
            endpoint['guest_daemon_id'] = observed['daemon_id']
        if not packages:
            manifest['reason'] = 'bootstrap_dependencies_unspecified'
        elif observed['packages'] != packages or not observed['daemon_id']:
            manifest['reason'] = 'guest_package_or_docker_pin_not_observed'
        else:
            need(rootfs_ready(observed, lock['guest_disk_bytes']), 'guest_rootfs_capacity_not_observed')
            manifest['status'] = 'PROVISIONED'
            manifest['reason'] = 'disposable_guest_only_no_reboot_acceptance_claim'
        record_boot_elapsed(probes, boot_started)
        manifest['probe_summary'] = probes
        persist(workdir / 'fixture.json', manifest)
        return manifest
    except Exception as error:
        record_boot_elapsed(probes, boot_started)
        error.phase, error.probe_summary = phase, probes
        # The direct Popen child is ours; no PID from untrusted input is killed.
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        manifest['reason'] = public_reason(error)
        manifest['failure'] = public_failure(error)
        if observed is not None:
            manifest['observed_guest'] = observed
        if not (workdir / 'fixture.json').exists():
            persist(workdir / 'fixture.json', manifest)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    create = sub.add_parser('provision')
    create.add_argument('--workdir', required=True)
    create.add_argument('--image')
    create.add_argument('--download', action='store_true')
    create.add_argument('--guest-package-lock')
    create.add_argument('--timeout', type=int, default=300)
    remove = sub.add_parser('cleanup')
    remove.add_argument('--fixture', required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == 'cleanup':
            cleanup(json.loads(Path(args.fixture).read_text()))
            print(json.dumps({'status': 'CLEANED', 'scope': 'owned_child_resources_only'}))
        else:
            result = provision(args.workdir, args.image, args.download, args.guest_package_lock, args.timeout)
            print(json.dumps(public_status(result)))
        return 0 if args.action == 'cleanup' or result['status'] == 'PROVISIONED' else 2
    except (Unavailable, OSError, ValueError, subprocess.SubprocessError) as error:
        # Labels only; command output, user-data and private keys never enter reports.
        print(json.dumps(public_failure(error)))
        return 2


if __name__ == '__main__':
    raise SystemExit(main())
