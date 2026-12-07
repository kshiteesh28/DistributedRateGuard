#!/usr/bin/env python3
"""Controlled reset of an explicitly provisioned disposable QEMU guest only.

No provisioning, host reboot, SSH reboot command, cleanup, journal decoding, or
production recovery changes. Current native interfaces cannot export durable
recovery-close proof: even successful observed recovery is reported UNKNOWN.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shlex
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
import uuid

MAX_OUTPUT = 1024 * 1024
GAPS = [
    'missing_native_source_bound_recovery_close_export: launch-journal revision/hash, exact historical CIDs Removed, closed operation, historical manifest digest, verified host-boot anchor hash',
    'missing_durable_across_reboot_container_event_export: pre-reset and post-reset observations cannot establish a complete lifecycle across daemon restart',
]


class FixtureError(ValueError):
    pass


class FixtureUnavailable(FixtureError):
    pass


def need(value, label):
    if not value:
        raise FixtureError(label)


def persist(path, value):
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'
    need(len(data) <= MAX_OUTPUT, 'report_cap')
    with open(path, 'xb') as stream:
        os.chmod(path, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def private_file(path):
    need(path.is_absolute() and re.fullmatch(r'/[A-Za-z0-9_./-]+', str(path)), 'absolute_safe_fixture_file_required')
    value = path.lstat()
    need(stat.S_ISREG(value.st_mode) and value.st_uid == os.geteuid() and stat.S_IMODE(value.st_mode) == 0o600,
         'unsafe_fixture_file')
    return value


def guest_path(value):
    need(type(value) is str and value.startswith('/') and len(value) <= 200 and re.fullmatch(r'/[A-Za-z0-9_./-]+', value), 'unsafe_guest_path')
    need(value != '/' and not any(piece in ('.', '..', '') for piece in value.split('/')[1:]), 'unsafe_guest_path')
    return value


def validate_config(config):
    required = {'isolated_disposable', 'fixture_uuid', 'qemu_name', 'qemu_pid', 'qemu_start_ticks', 'qmp_socket',
                'qmp_device', 'qmp_inode', 'ssh_host', 'ssh_port', 'ssh_user', 'ssh_identity', 'known_hosts',
                'guest_workspace', 'guest_runtime_root', 'guest_machine_id', 'guest_daemon_id', 'guest_docker_root',
                'source_revision', 'image_id', 'build_relative', 'image_manifest_relative'}
    need(type(config) is dict and {'qmp_socket', 'qmp_device', 'qmp_inode', 'qemu_pid', 'qemu_start_ticks'}.issubset(config),
         'missing_qmp_peer_socket_metadata')
    need(set(config) == required, 'fixture_fields_required')
    need(config['isolated_disposable'] is True, 'explicit_disposable_fixture_required')
    need(str(uuid.UUID(config['fixture_uuid'])) == config['fixture_uuid'], 'canonical_fixture_uuid')
    need(config['ssh_host'] == '127.0.0.1', 'loopback_forward_only')
    need(type(config['ssh_port']) is int and 1024 <= config['ssh_port'] <= 65535, 'unprivileged_forwarded_port_required')
    need(re.fullmatch('[a-z_][a-z0-9_-]{0,31}', config['ssh_user']) and config['ssh_user'] != 'root', 'nonroot_guest_user_required')
    need(re.fullmatch('[A-Za-z0-9_-]{1,64}', config['qemu_name']), 'qemu_name')
    for key in ('qemu_pid', 'qemu_start_ticks', 'qmp_device', 'qmp_inode'):
        need(type(config[key]) is int and config[key] > 0, 'qmp_peer_metadata_required')
    for key in ('guest_workspace', 'guest_runtime_root', 'guest_docker_root'):
        guest_path(config[key])
    root = Path(config['guest_runtime_root'])
    need(root.name == 'r' and root.parent.name == 'rgvm-' + config['fixture_uuid'][:8] and
         len(str(root).encode()) <= 55, 'dedicated_short_guest_root_required')
    for key in ('build_relative', 'image_manifest_relative'):
        value = config[key]
        need(type(value) is str and re.fullmatch('[A-Za-z0-9_./-]+', value) and not value.startswith('/') and
             not any(part in ('', '.', '..') for part in value.split('/')), 'workspace_relative_input_required')
    need(re.fullmatch('[0-9a-f]{32}', config['guest_machine_id']), 'guest_machine_id_required')
    need(re.fullmatch('[A-Za-z0-9:_-]{1,128}', config['guest_daemon_id']), 'guest_daemon_id_required')
    need(re.fullmatch('[0-9a-f]{40}', config['source_revision']), 'source_revision_required')
    need(re.fullmatch('sha256:[0-9a-f]{64}', config['image_id']), 'immutable_image_required')
    for key in ('ssh_identity', 'known_hosts'):
        private_file(Path(config[key]))
    known = Path(config['known_hosts']).read_text().splitlines()
    need(len(known) == 1 and re.fullmatch(r'\[127\.0\.0\.1\]:' + str(config['ssh_port']) +
         r' ssh-ed25519 [A-Za-z0-9+/]+={0,2}', known[0]), 'single_exact_ed25519_hostkey_pin_required')
    validate_qmp_path(config)
    return config


def validate_qmp_path(config):
    path = Path(config['qmp_socket'])
    need(path.is_absolute() and len(str(path).encode()) < 108, 'absolute_bounded_qmp_socket_required')
    need(path.resolve() == path, 'qmp_path_alias_forbidden')
    parent, value = path.parent.lstat(), path.lstat()
    need(stat.S_ISDIR(parent.st_mode) and parent.st_uid == os.geteuid() and stat.S_IMODE(parent.st_mode) == 0o700,
         'unsafe_qmp_parent')
    need(stat.S_ISSOCK(value.st_mode) and value.st_uid == os.geteuid() and stat.S_IMODE(value.st_mode) == 0o600 and
         value.st_dev == config['qmp_device'] and value.st_ino == config['qmp_inode'], 'unsafe_or_replaced_qmp_socket')


def consume_endpoint(config):
    path = Path(config['qmp_socket']).parent / ('.vm-reboot-port-' + str(config['ssh_port']) + '.consumed')
    try:
        persist(path, dict(fixture_uuid=config['fixture_uuid'], qmp_inode=config['qmp_inode'],
                           qemu_pid=config['qemu_pid'], qemu_start_ticks=config['qemu_start_ticks']))
    except FileExistsError:
        raise FixtureError('reused_fixture_endpoint')


class QMP:
    ALLOWED = {'qmp_capabilities', 'query-name', 'query-uuid', 'query-status', 'system_reset'}

    def __init__(self, config):
        if sys.platform != 'linux' or not hasattr(socket, 'SO_PEERCRED'):
            raise FixtureUnavailable('fixture_host_requires_linux_qmp_peer_credentials')
        validate_qmp_path(config)
        self.config = config
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.socket.settimeout(5)
        self.socket.connect(config['qmp_socket'])
        pid, uid, _ = struct.unpack('3i', self.socket.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        need(pid == config['qemu_pid'] and uid == os.geteuid(), 'qmp_peer_mismatch')
        proc = Path('/proc') / str(pid)
        start = int((proc / 'stat').read_text().rsplit(')', 1)[1].split()[19])
        need(start == config['qemu_start_ticks'], 'qmp_process_reused')
        need(re.fullmatch('qemu-system-[A-Za-z0-9_-]+', (proc / 'exe').resolve().name), 'qmp_peer_not_qemu')
        args = (proc / 'cmdline').read_bytes().split(b'\0')
        text = [arg.decode('utf-8', errors='strict') for arg in args if arg]
        need('-uuid' in text and text[text.index('-uuid') + 1] == config['fixture_uuid'], 'qemu_uuid_argument_mismatch')
        need(any('hostfwd=tcp:127.0.0.1:' + str(config['ssh_port']) + '-:22' in arg.split(',') for arg in text), 'qemu_forwarding_not_bound')
        self.stream = self.socket.makefile('rb')
        need('QMP' in self.read(), 'qmp_greeting_required')
        self.command('qmp_capabilities')
        need(self.command('query-name').get('name') == config['qemu_name'], 'qmp_name_mismatch')
        need(self.command('query-uuid').get('UUID', '').lower() == config['fixture_uuid'], 'qmp_uuid_mismatch')
        need(self.command('query-status').get('running') is True, 'qemu_not_running')

    def read(self):
        data = self.stream.readline(65537)
        need(data and len(data) <= 65536, 'qmp_response_cap_or_eof')
        return json.loads(data)

    def command(self, name):
        need(name in self.ALLOWED, 'qmp_command_forbidden')
        token = uuid.uuid4().hex
        self.socket.sendall(json.dumps(dict(execute=name, id=token)).encode() + b'\n')
        for _ in range(64):
            value = self.read()
            if value.get('id') == token:
                need('return' in value, 'qmp_command_failed')
                return value['return']
        raise FixtureError('qmp_event_cap')

    def reset(self):
        validate_qmp_path(self.config)
        self.command('system_reset')
        return dict(command='system_reset', acknowledged=True, fixture_uuid=self.config['fixture_uuid'],
                    qemu_pid=self.config['qemu_pid'], host_monotonic_ns=time.monotonic_ns())

    def close(self):
        self.stream.close()
        self.socket.close()


BOOTSTRAP = """import hashlib,pathlib,runpy,subprocess,sys
p=pathlib.Path(sys.argv[1]); expected=sys.argv[2]; digest=sys.argv[3]
r=subprocess.run(['git','-C',str(p),'rev-parse','HEAD'],capture_output=True,text=True,check=True)
assert r.stdout.strip()==expected,'guest_source_revision_mismatch'
subprocess.run(['git','-C',str(p),'diff','--quiet','HEAD','--'],check=True)
s=p/'tools/runtime/vm_reboot.py'
assert hashlib.sha256(s.read_bytes()).hexdigest()==digest,'guest_harness_source_mismatch'
sys.argv=[str(s),'--guest-action',sys.argv[4],'--fixture-json',sys.argv[5]]
runpy.run_path(str(s),run_name='__main__')
"""


def ssh_command(config, action):
    need(action in ('preflight', 'initial', 'postboot', 'recover'), 'guest_action_forbidden')
    encoded = base64.b64encode(json.dumps(config, sort_keys=True).encode()).decode()
    remote = shlex.join(['python3', '-c', BOOTSTRAP, config['guest_workspace'], config['source_revision'],
                         hashlib.sha256(Path(__file__).read_bytes()).hexdigest(), action, encoded])
    return ['ssh', '-F', '/dev/null', '-T', '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes',
            '-o', 'IdentityAgent=none', '-o', 'StrictHostKeyChecking=yes', '-o', 'UpdateHostKeys=no',
            '-o', 'GlobalKnownHostsFile=/dev/null', '-o', 'UserKnownHostsFile=' + config['known_hosts'],
            '-o', 'ProxyCommand=none', '-o', 'ProxyJump=none', '-o', 'ClearAllForwardings=yes',
            '-o', 'ConnectTimeout=5', '-o', 'ConnectionAttempts=1', '-o', 'ServerAliveInterval=5',
            '-o', 'ServerAliveCountMax=2', '-i', config['ssh_identity'], '-p', str(config['ssh_port']),
            config['ssh_user'] + '@127.0.0.1', remote]


class Session:
    def __init__(self, argv):
        self.process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                        stderr=subprocess.PIPE, start_new_session=True)
        self.messages, self.buffers, self.truncated = queue.Queue(maxsize=32), {}, False
        self.threads = [threading.Thread(target=self.drain, args=(self.process.stdout, 'stdout', MAX_OUTPUT)),
                        threading.Thread(target=self.drain, args=(self.process.stderr, 'stderr', 4096))]
        for thread in self.threads:
            thread.start()

    def drain(self, pipe, name, cap):
        data = bytearray()
        while True:
            line = pipe.readline(65537)
            if not line:
                break
            if len(line) > 65536 or len(data) + len(line) > cap:
                self.truncated = True
                continue
            data.extend(line)
            if name == 'stdout':
                try:
                    self.messages.put_nowait(json.loads(line))
                except (ValueError, queue.Full):
                    self.truncated = True
        self.buffers[name] = data.decode('utf-8', errors='replace')

    def message(self, status, timeout=120):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                value = self.messages.get(timeout=min(.2, max(.001, deadline - time.monotonic())))
            except queue.Empty:
                need(self.process.poll() is None, 'guest_command_exited_before_' + status)
                continue
            if type(value) is dict and value.get('status') == status:
                return value
        raise FixtureUnavailable('guest_command_timeout_' + status)

    def finish(self, timeout=20):
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            os.killpg(self.process.pid, signal.SIGKILL)
            code = self.process.wait()
        for thread in self.threads:
            thread.join(timeout=10)
            need(not thread.is_alive(), 'ssh_output_drain_timeout')
        self.process.stdout.close()
        self.process.stderr.close()
        return dict(return_code=code, output_truncated=self.truncated, **self.buffers)


def guest_facts(config, runtime, faults):
    need(os.geteuid() != 0, 'guest_nonroot_required')
    machine = Path('/etc/machine-id').read_text().strip()
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip().replace('-', '')
    hardware = Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()
    need(machine == config['guest_machine_id'] and hardware == config['fixture_uuid'], 'guest_machine_or_vm_uuid_mismatch')
    version = json.loads(runtime.checked(['docker', '--host', 'unix:///var/run/docker.sock', 'version', '--format', '{{json .Server}}'])['stdout'])
    engine = faults.Engine(version['ApiVersion'])
    code, body = engine.request('GET', '/info')
    need(code == 200, 'guest_daemon_info')
    info = json.loads(body)
    need(info['ID'] == config['guest_daemon_id'] and info['DockerRootDir'] == config['guest_docker_root'], 'guest_daemon_binding_mismatch')
    build = Path(config['guest_workspace']) / config['build_relative']
    image = json.loads((Path(config['guest_workspace']) / config['image_manifest_relative']).read_text())['image_id']
    need(image == config['image_id'], 'guest_packaged_image_mismatch')
    code, image_observed = engine.request('GET', '/images/' + image + '/json')
    need(code == 200 and json.loads(image_observed)['Id'] == image, 'guest_image_identity_mismatch')
    sample = runtime._parse_clock_sample(runtime.checked([build / 'rateguard_clock_linux_smoke', '--child']))
    need(sample is not None, 'guest_native_clock_probe')
    clock = runtime.canonical_clock(dict(zip(runtime.CLOCK_KEYS, sample['identity_fields'])))
    need(clock['boot_uuid'] == boot, 'guest_native_boot_clock_mismatch')
    return dict(machine_id=machine, boot_uuid=boot, qemu_uuid=hardware, daemon_id=info['ID'],
                docker_root=info['DockerRootDir'], clock_identity=clock, source_revision=config['source_revision'],
                image_id=image, engine_api=version['ApiVersion']), engine, build


def anchors(root):
    result = {}
    for name in ('runtime-anchor.json', 'host-boot-anchor.json'):
        path = root / name
        value = path.lstat()
        need(stat.S_ISREG(value.st_mode) and value.st_uid == os.geteuid() and stat.S_IMODE(value.st_mode) == 0o600 and value.st_size <= 65536,
             'guest_native_anchor_missing_or_unsafe')
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def guest_main(action, config):
    workspace = Path(config['guest_workspace'])
    sys.path.insert(0, str(workspace / 'tools/runtime'))
    import release_a as runtime
    import faults
    facts, engine, build = guest_facts(config, runtime, faults)
    root = Path(config['guest_runtime_root'])
    artifacts = workspace / ('.vm-reboot-' + config['fixture_uuid'])
    state_path = artifacts / 'initial-state.json'
    if action == 'preflight':
        code, body = engine.request('GET', '/containers/json?all=1')
        need(code == 200 and json.loads(body) == [], 'disposable_guest_daemon_must_be_empty')
        need(not root.parent.exists() and not artifacts.exists(), 'reused_guest_fixture_root')
        print(json.dumps(dict(status='fixture_preflight', facts=facts)), flush=True)
        return 0
    if action in ('postboot', 'recover'):
        old = json.loads(state_path.read_text())
        current = dict(facts=facts, anchors=anchors(root), runtime_root=str(root))
        verify_reboot(old, current, config)
        old_states = {}
        for cid in old['container_ids'].values():
            code, observed = engine.inspect(cid)
            old_states[cid] = dict(http_status=code)
            if code == 200:
                need(observed['State']['Running'] is False and observed['RestartCount'] == 0 and
                     observed['HostConfig']['RestartPolicy']['Name'] == 'no', 'old_container_restarted')
                old_states[cid].update(running=False, restart_count=0, restart_policy='no')
        current['old_container_observations'] = old_states
        if action == 'postboot':
            print(json.dumps(dict(status='fixture_postboot', observation=current)), flush=True)
            return 0
    rows = runtime.schedule('smoke', 3, 20)
    if action == 'initial':
        runtime.private_dir(root.parent)
        runtime.private_dir(artifacts)
        output = artifacts / 'initial'
        runtime.private_dir(output)
        plan, _, _, assembled_root, trace = runtime.assemble(output, root.parent, rows, 3, config['image_id'], facts['clock_identity'], 'smoke')
        need(assembled_root == root, 'guest_runtime_root_mismatch')
    else:
        output = artifacts / 'successor'
        runtime.private_dir(output)
        successor_parent = root.parent / 's'
        runtime.private_dir(successor_parent)
        plan, _, _, _, trace = runtime.assemble(output, successor_parent, rows, 3, config['image_id'], facts['clock_identity'], 'smoke')
        plan['domain_id'] = old['domain_id']
        need(plan['epoch_id'] != old['epoch_id'] and plan['authority_incarnation'] != old['authority_incarnation'], 'successor_identity_reused')
        for entry in plan['containers']:
            if entry['role'] == 'authority':
                path = Path(entry['read_only_mounts'][0]['source'])
                value = json.loads(path.read_text())
                value['upstream_address'] = str(root / ('epoch-' + plan['epoch_id']) / 'witness.sock')
                path.write_text(json.dumps(value, sort_keys=True, separators=(',', ':')))
        (output / 'launch-plan.json').write_text(json.dumps(plan, sort_keys=True, separators=(',', ':')))
    ns = os.stat('/proc/self/ns/pid')
    command = [str(build / 'rateguard_supervisor'), '--runtime-root', str(root), '--engine-api', facts['engine_api'],
        '--docker-socket', '/var/run/docker.sock', '--observer-pidns-device', str(ns.st_dev),
        '--observer-pidns-inode', str(ns.st_ino), '--trace', str(trace), '--timeout-seconds', '100']
    command += ['--launch-plan', str(output / 'launch-plan.json')] if action == 'initial' else [
        '--recover', '--successor', str(output / 'launch-plan.json'), '--run-adapters']
    child = faults.Supervisor(command)
    if action == 'initial':
        child.wait_active(plan['epoch_id'])
        native = faults.read_manifest(root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json', plan, 'ACTIVE')
        ids = faults.freeze_containers(engine, plan, native)
        snapshot = dict(facts=facts, anchors=anchors(root), runtime_root=str(root), container_ids=ids,
                        epoch_id=plan['epoch_id'], authority_incarnation=plan['authority_incarnation'], domain_id=plan['domain_id'])
        persist(state_path, snapshot)
        print(json.dumps(dict(status='fixture_active', snapshot=snapshot)), flush=True)
        # This idle native supervisor is interrupted only by the owned QMP reset.
        result = child.finish(timeout=600)
        persist(output / 'supervisor-result.json', result)
        return 1
    result = child.finish(timeout=180)
    persist(output / 'supervisor-result.json', result)
    current['recovery_return_code'] = result['return_code']
    if result['return_code'] == 0 and not result['stdout_truncated'] and not result['timed_out']:
        new_manifest = faults.read_manifest(root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json', plan, 'CLOSED')
        current.update(successor_epoch_id=plan['epoch_id'], successor_clock=plan['clock_identity'],
                       successor_phase=new_manifest['phase'], successor_authority_incarnation=plan['authority_incarnation'])
    current['old_container_http_statuses'] = {cid: engine.inspect(cid)[0] for cid in old['container_ids'].values()}
    current['domain_inventory'] = [row['Id'] for row in engine.domain(old['domain_id'])]
    historical = json.loads((root / ('epoch-' + old['epoch_id']) / 'manifest-store/manifest.json').read_text())
    current['historical_manifest_phase_observed'] = historical['manifest']['phase']
    journal = root / 'launch-journal.v1'
    need(journal.stat().st_size <= 4 * 1024 * 1024, 'launch_journal_cap')
    current['launch_journal_sha256'] = hashlib.sha256(journal.read_bytes()).hexdigest()
    current['native_launch_journal_decoded'] = False
    print(json.dumps(dict(status='fixture_recovered_observation', observation=current)), flush=True)
    return 0


def verify_reboot(before, after, config):
    old, new = before['facts'], after['facts']
    need(old['boot_uuid'] != new['boot_uuid'] and old['clock_identity']['boot_uuid'] != new['clock_identity']['boot_uuid'], 'actual_native_reboot_fact_missing')
    for key in ('machine_id', 'qemu_uuid', 'daemon_id', 'docker_root', 'source_revision', 'image_id'):
        need(old[key] == new[key], 'reboot_binding_changed_' + key)
    need(new['machine_id'] == config['guest_machine_id'] and new['qemu_uuid'] == config['fixture_uuid'], 'reconnected_guest_not_fixture')
    need(before['anchors'] == after['anchors'] and before['runtime_root'] == after['runtime_root'] == config['guest_runtime_root'],
         'persistent_runtime_anchor_changed')


def assess(before, after, config, reset):
    need(reset.get('acknowledged') is True and reset.get('command') == 'system_reset' and reset.get('fixture_uuid') == config['fixture_uuid'],
         'owned_qmp_reset_fact_missing')
    verify_reboot(before, after, config)
    statuses = after.get('old_container_http_statuses', {})
    observed = (after.get('recovery_return_code') == 0 and after.get('successor_phase') == 'CLOSED' and
                after.get('successor_epoch_id') not in (None, before['epoch_id']) and
                after.get('successor_clock') == after['facts']['clock_identity'] and
                after.get('successor_authority_incarnation') not in (None, before['authority_incarnation']) and
                set(statuses) == set(before['container_ids'].values()) and all(code == 404 for code in statuses.values()) and
                after.get('domain_inventory') == [])
    return dict(schema_version=1, verdict='UNKNOWN', scope='controlled_vm_reboot_observation',
                native_recovery_observed=observed, blockers=GAPS,
                admission_history_verdict='UNKNOWN', continuous_quota_bound='NOT_CLAIMED',
                durable_old_epoch_closed='NOT_EXPORTED', cleanup_used=False)


def collect(config, output):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    qmp, session, report = None, None, dict(schema_version=1, verdict='UNKNOWN', scope='controlled_vm_reboot_observation', blockers=GAPS)
    try:
        validate_config(config)
        report.update(source_revision=config['source_revision'], image_id=config['image_id'], fixture_uuid=config['fixture_uuid'],
                      runtime_root=config['guest_runtime_root'])
        if sys.platform != 'linux':
            raise FixtureUnavailable('fixture_host_requires_linux_qmp_peer_credentials')
        local_machine = Path('/etc/machine-id').read_text().strip()
        need(local_machine != config['guest_machine_id'], 'guest_endpoint_is_this_host')
        qmp = QMP(config)
        preflight = Session(ssh_command(config, 'preflight'))
        try:
            pre = preflight.message('fixture_preflight', timeout=30)
        finally:
            result = preflight.finish()
            persist(output / 'preflight-ssh-result.json', result)
        need(result['return_code'] == 0 and not result['output_truncated'], 'guest_preflight_failed')
        persist(output / 'guest-preflight.json', pre)
        consume_endpoint(config)
        session = Session(ssh_command(config, 'initial'))
        before = session.message('fixture_active', timeout=180)['snapshot']
        need(before['facts']['machine_id'] != local_machine, 'guest_endpoint_is_this_host')
        persist(output / 'before-reset.json', before)
        reset = qmp.reset()
        persist(output / 'owned-qmp-reset.json', reset)
        report['owned_reset'] = reset
        persist(output / 'interrupted-ssh.json', session.finish(timeout=30))
        session = None
        deadline, after, last_probe_stderr = time.monotonic() + 180, None, ''
        while time.monotonic() < deadline:
            probe = Session(ssh_command(config, 'postboot'))
            try:
                after = probe.message('fixture_postboot', timeout=10)['observation']
                break
            except FixtureError:
                pass
            finally:
                probe_result = probe.finish(timeout=2)
                last_probe_stderr = probe_result.get('stderr', '')[-4096:]
            time.sleep(1)
        if after is None:
            report['last_reconnect_diagnostic'] = last_probe_stderr
            raise FixtureUnavailable('isolated_guest_did_not_return_with_verified_new_native_boot')
        verify_reboot(before, after, config)
        persist(output / 'after-reset.json', after)
        report.update(old_boot_uuid=before['facts']['boot_uuid'], new_boot_uuid=after['facts']['boot_uuid'])
        recovery = Session(ssh_command(config, 'recover'))
        try:
            observation = recovery.message('fixture_recovered_observation', timeout=240)['observation']
        finally:
            result = recovery.finish(timeout=5)
            persist(output / 'recovery-ssh-result.json', result)
        need(result['return_code'] == 0 and not result['output_truncated'], 'guest_recovery_observation_failed')
        persist(output / 'recovery-observation.json', observation)
        report.update(assess(before, observation, config, reset))
        report.update(source_revision=config['source_revision'], image_id=config['image_id'], fixture_uuid=config['fixture_uuid'],
                      old_epoch_id=before['epoch_id'], new_epoch_id=observation.get('successor_epoch_id'))
    except Exception as error:
        report.update(verdict='UNKNOWN' if isinstance(error, (FixtureUnavailable, FileNotFoundError)) else 'FAIL',
                      reason=str(error) if isinstance(error, FixtureError) else type(error).__name__, cleanup_used=False)
    finally:
        if session is not None:
            try:
                persist(output / 'unfinished-ssh.json', session.finish(timeout=2))
            except Exception as teardown_error:
                report['ssh_teardown_error'] = type(teardown_error).__name__
        if qmp is not None:
            try:
                qmp.close()
            except Exception as teardown_error:
                report['qmp_teardown_error'] = type(teardown_error).__name__
    persist(output / 'vm-reboot-result.json', report)
    return report


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if argv and argv[0] == '--guest-action':
        parser = argparse.ArgumentParser()
        parser.add_argument('--guest-action', choices=('preflight', 'initial', 'postboot', 'recover'), required=True)
        parser.add_argument('--fixture-json', required=True)
        args = parser.parse_args(argv)
        return guest_main(args.guest_action, json.loads(base64.b64decode(args.fixture_json)))
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixture', type=Path, required=True, help='explicit caller-provisioned isolated QEMU fixture JSON')
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        private_file(args.fixture)
        need(args.fixture.stat().st_size <= 16384 and args.output_dir.is_absolute(), 'bounded_fixture_and_absolute_output_required')
        configured = json.loads(args.fixture.read_text())
        report = collect(configured.get('endpoint', configured), args.output_dir)
    except (FixtureError, OSError, ValueError) as error:
        report = dict(verdict='UNKNOWN' if isinstance(error, (FixtureUnavailable, FileNotFoundError)) else 'FAIL',
                      scope='controlled_vm_reboot_observation', blockers=GAPS,
                      reason=str(error) if isinstance(error, FixtureError) else 'fixture_input_' + type(error).__name__)
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 2 if report['verdict'] == 'UNKNOWN' else 1


if __name__ == '__main__':
    raise SystemExit(main())
