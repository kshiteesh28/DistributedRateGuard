"""Durably registered, constrained supervisor containers outside epoch rosters.

prepare() creates only. Cache Runner.argv once and execute it once through the
caller's bounded capture/Popen. finish() maps inspected native exit metadata,
never docker-start's exit status. cleanup() is not epoch fencing evidence.
"""
from __future__ import annotations
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys
import threading
import time
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from probes.docker_time_preflight import run_capture

LABEL = 'io.rateguard.supervisor.'
EXECUTABLE = '/usr/local/bin/rateguard_supervisor'
MAX_REGISTRATIONS = 1024
MAX_REGISTRY_BYTES = 16 * 1024 * 1024
INSPECT = '''{"id":{{json .Id}},"image":{{json .Image}},"state":{{json .State}},"user":{{json .Config.User}},"labels":{{json .Config.Labels}},"read_only":{{json .HostConfig.ReadonlyRootfs}},"pid_mode":{{json .HostConfig.PidMode}},"network":{{json .HostConfig.NetworkMode}},"cap_drop":{{json .HostConfig.CapDrop}},"cap_add":{{json .HostConfig.CapAdd}},"privileged":{{json .HostConfig.Privileged}},"security_opt":{{json .HostConfig.SecurityOpt}},"restart":{{json .HostConfig.RestartPolicy.Name}},"restart_count":{{json .RestartCount}},"groups":{{json .HostConfig.GroupAdd}},"apparmor_profile":{{json .AppArmorProfile}},"mounts":{{json .Mounts}}}'''


class RunnerError(ValueError):
    pass


def require(value, reason):
    if not value:
        raise RunnerError(reason)


def command(argv, timeout=30):
    return run_capture([str(value) for value in argv], timeout=timeout)


def ok(result):
    return (result.get('return_code') == 0 and not result.get('timed_out') and not result.get('stdout_truncated'))


def canonical_path(path):
    path = Path(path)
    require(path.is_absolute() and path.resolve(strict=True) == path and ',' not in str(path) and '\n' not in str(path), 'unsafe_mount_path')
    return path


def docker_socket_path(path):
    path = Path(path)
    if str(path) == '/var/run/docker.sock' and path.parent.resolve(strict=True) == Path('/run'):
        link = path.parent.lstat()
        require(stat.S_ISLNK(link.st_mode) and link.st_uid == 0, 'unsafe_fixed_socket_parent_alias')
        root = Path('/run').lstat()
        leaf = path.lstat()
        require(stat.S_ISDIR(root.st_mode) and root.st_uid == 0 and not root.st_mode & 0o022 and
                stat.S_ISSOCK(leaf.st_mode) and leaf.st_uid == 0, 'unsafe_fixed_docker_socket')
        return Path('/run/docker.sock')
    return canonical_path(path)


def private_directory(path):
    path = canonical_path(path)
    value = path.lstat()
    require(stat.S_ISDIR(value.st_mode) and value.st_uid == os.geteuid() and stat.S_IMODE(value.st_mode) == 0o700,
            'private_owned_directory_required')
    return path


def persist(path, value, initial=False):
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode()
    require(len(data) <= 65536, 'registration_cap')
    temporary = path.with_name(path.name + '.tmp')
    with open(temporary, 'xb') as stream:
        os.chmod(temporary, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    if initial:
        os.link(temporary, path)
        temporary.unlink()
    else:
        os.replace(temporary, path)
    fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def file_hash(path):
    value = path.lstat()
    require(stat.S_ISREG(value.st_mode) and value.st_uid == os.geteuid() and not value.st_mode & 0o022 and
            0 < value.st_size <= 256 * 1024 * 1024, 'supervisor_binary_metadata')
    digest = hashlib.sha256()
    with open(path, 'rb') as stream:
        for block in iter(lambda: stream.read(1048576), b''):
            digest.update(block)
    return digest.hexdigest()


def source_revision():
    source = Path(__file__).resolve().parents[2]
    result = command(['git', '-C', str(source), 'rev-parse', 'HEAD'])
    require(ok(result) and re.fullmatch('[0-9a-f]{40}', result['stdout'].strip()), 'source_checkout_unavailable')
    clean = command(['git', '-C', str(source), 'status', '--porcelain', '--untracked-files=no'])
    require(ok(clean) and not clean['stdout'].strip(), 'source_checkout_not_clean')
    return result['stdout'].strip()


def accepted_security_options(value):
    # Docker may append its SELinux label-disable representation itself. We
    # never request this option and require Docker-default AppArmor at runtime.
    return (type(value) is list and len(value) in (1, 2) and all(type(item) is str for item in value) and len(set(value)) == len(value) and
            sum(item in ('no-new-privileges', 'no-new-privileges:true') for item in value) == 1 and
            all(item in ('no-new-privileges', 'no-new-privileges:true', 'label=disable') for item in value))


def registry_records(directory):
    total, count = 0, 0
    for path in directory.iterdir():
        if path.name == 'registration.lock':
            continue
        count += 1
        require(count <= MAX_REGISTRATIONS, 'supervisor_registration_count_cap')
        metadata = path.lstat()
        require(path.name.endswith('.json') and stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and
                stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_nlink == 1 and 0 < metadata.st_size <= 65536,
                'unknown_global_supervisor_registration')
        total += metadata.st_size
        require(total <= MAX_REGISTRY_BYTES, 'supervisor_registration_aggregate_cap')
        yield path, json.loads(path.read_text())


def parse_supervisor_arguments(arguments):
    """Classify only unambiguous native CLI arguments; never infer recovery."""
    flags = {'--recover', '--run-adapters'}
    options = {'--launch-plan', '--successor', '--runtime-root', '--domain', '--engine-api', '--docker-socket',
               '--observer-pidns-device', '--observer-pidns-inode', '--trace', '--timeout-seconds'}
    parsed, index = {}, 0
    while index < len(arguments):
        key = arguments[index]
        require(key in flags | options and key not in parsed, 'ambiguous_or_duplicate_supervisor_argument')
        if key in flags:
            parsed[key] = True
            index += 1
        else:
            require(index + 1 < len(arguments) and not arguments[index + 1].startswith('--'), 'missing_supervisor_argument_value')
            parsed[key] = arguments[index + 1]
            index += 2
    root = parsed.get('--runtime-root')
    require(type(root) is str and root.startswith('/') and str(Path(root)) == root and
            '..' not in Path(root).parts and root != '/', 'unambiguous_runtime_root_required')
    recovery = parsed.get('--recover') is True
    require(not ('--successor' in parsed and not recovery) and
            not ('--successor' in parsed and '--launch-plan' in parsed) and
            ('--successor' in parsed or '--launch-plan' in parsed), 'ambiguous_supervisor_recovery_mode')
    return dict(runtime_root=root, recovery=recovery)


def admit_registered_history(records, requested):
    for _, prior in records:
        require(prior.get('phase') == 'removed', 'prior_supervisor_not_proven_removed')
        diagnostic = prior.get('cleanup_diagnostic_only')
        require(type(diagnostic) is bool, 'prior_supervisor_cleanup_classification_unknown')
        if diagnostic:
            historical = parse_supervisor_arguments(prior.get('supervisor_args', []))
            require(prior.get('runtime_root', historical['runtime_root']) == historical['runtime_root'],
                    'prior_supervisor_runtime_root_mismatch')
            require(requested['recovery'] and requested['runtime_root'] == historical['runtime_root'],
                    'diagnostic_cleanup_requires_same_root_explicit_recovery')


def process_observation(pid):
    require(type(pid) is int and 0 < pid < 1 << 31, 'invalid_supervisor_pid')
    raw = Path('/proc') / str(pid) / 'stat'
    data = raw.read_bytes()
    require(len(data) <= 8192 and data.startswith((str(pid) + ' (').encode()), 'supervisor_proc_stat')
    fields = data.rsplit(b')', 1)[1].split()
    require(len(fields) >= 20 and fields[19].isdigit() and int(fields[19]) > 0, 'supervisor_start_ticks')
    result = dict(pid=pid, start_ticks=int(fields[19]), namespaces={})
    for name in ('pid', 'time', 'time_for_children'):
        path = Path('/proc') / str(pid) / 'ns' / name
        try:
            metadata = path.stat()
            result['namespaces'][name] = dict(device=metadata.st_dev, inode=metadata.st_ino, link=os.readlink(path))
        except OSError as error:
            result['namespaces'][name] = dict(errno=error.errno)
    try:
        with open(Path('/proc') / str(pid) / 'attr/current', 'rb') as stream:
            label = stream.read(4097)
        require(len(label) <= 4096, 'supervisor_lsm_cap')
        result['lsm'] = label.decode(errors='replace')
    except OSError as error:
        result['lsm_errno'] = error.errno
    return result


class Runner:
    def __init__(self, registration, record, image, binary, socket_path, mounts, uid, gid, socket_gid):
        self.registration, self.record = registration, record
        self.image, self.binary, self.socket_path, self.mounts = image, binary, socket_path, mounts
        self.uid, self.gid, self.socket_gid = uid, gid, socket_gid
        self.cid = record.get('container_id')
        self._mutex, self._stop = threading.RLock(), threading.Event()
        self._monitor = None
        self._dispatched = False
        self._terminal_only = False

    def _update(self, **changes):
        with self._mutex:
            self.record.update(changes)
            persist(self.registration, self.record)

    @property
    def docker(self):
        return ['docker', '--host', 'unix://' + str(self.socket_path)]

    def _inspect(self, target=None):
        result = command(self.docker + ['inspect', '--format', INSPECT, target or self.cid], timeout=5)
        if not ok(result):
            raise RunnerError('supervisor_inspect_unknown')
        try:
            value = json.loads(result['stdout'])
        except ValueError:
            raise RunnerError('supervisor_inspect_invalid')
        return value

    def _owned(self, value):
        labels = value.get('labels') or {}
        return (value.get('id') == self.cid and value.get('image') == self.image and
            labels.get(LABEL + 'registration') == self.record['registration_id'] and
            labels.get(LABEL + 'source') == self.record['source_revision'] and
            labels.get(LABEL + 'executable') == self.record['executable_sha256'] and
            not any(key.startswith('io.rateguard.domain') for key in labels))

    def _profile(self, value):
        expected = {(source, target, not readonly) for source, target, readonly in self.mounts}
        observed = value.get('mounts', [])
        actual = {(m.get('Source'), m.get('Destination'), m.get('RW')) for m in observed if m.get('Type') == 'bind'}
        return (value.get('user') == f'{self.uid}:{self.gid}' and value.get('read_only') is True and
            value.get('pid_mode') == 'host' and value.get('network') == 'host' and value.get('cap_drop') == ['ALL'] and
            not value.get('cap_add') and value.get('privileged') is False and value.get('restart') == 'no' and
            accepted_security_options(value.get('security_opt')) and value.get('restart_count') == 0 and
            value.get('groups') == [str(self.socket_gid)] and len(observed) == len(expected) and actual == expected and
            value.get('apparmor_profile') in ('', 'docker-default'))

    def _validated(self):
        value = self._inspect()
        require(self._owned(value), 'supervisor_ownership_mismatch')
        require(self._profile(value), 'supervisor_profile_mismatch')
        state = value['state']
        if state.get('Running') or state.get('StartedAt', '').startswith(('1', '2')):
            require(value.get('apparmor_profile') == 'docker-default', 'supervisor_apparmor_profile_mismatch')
        return value

    def observe(self):
        with self._mutex:
            value = self._validated()
            if value['state'].get('Running') is True:
                observed = process_observation(value['state']['Pid'])
                previous = self.record.get('process')
                require(previous is None or all(previous[k] == observed[k] for k in ('pid', 'start_ticks')),
                        'supervisor_process_identity_changed')
                self._update(process=observed, security_context=value, observation_error=None)
            return value

    def _watch(self):
        while not self._stop.is_set():
            try:
                value = self.observe()
                if value['state'].get('Status') in ('exited', 'dead'):
                    break
            except Exception as error:
                try:
                    self._update(observation_error=str(error) if isinstance(error, RunnerError) else type(error).__name__)
                except Exception:
                    break
            self._stop.wait(.1)

    @property
    def argv(self):
        with self._mutex:
            require(not self._terminal_only and not self._dispatched, 'supervisor_start_already_dispatched_no_retry')
            require(self.cid and self.record['phase'] == 'created', 'supervisor_not_durably_created')
            require(file_hash(self.binary) == self.record['executable_sha256'], 'supervisor_binary_changed_before_start')
            self._validated()
            self._update(phase='start_dispatched')
            self._dispatched = True
            self._monitor = threading.Thread(target=self._watch, daemon=True)
            self._monitor.start()
            return self.docker + ['start', '--attach', self.cid]

    def _stop_monitor(self):
        self._stop.set()
        if self._monitor:
            self._monitor.join(timeout=10)
            require(not self._monitor.is_alive(), 'supervisor_monitor_not_stopped')

    def finish(self, transport_result):
        """Return native exit code only after exact owned terminal metadata."""
        self._stop_monitor()
        result = dict(transport_result)
        result['transport_return_code'] = transport_result.get('return_code')
        result['return_code'] = None
        result['native_exit_known'] = False
        result['supervisor_container_id'] = self.cid
        try:
            require(self._dispatched, 'supervisor_start_not_dispatched')
            value = self._validated()
            state = value['state']
            require(state.get('Running') is False and state.get('Restarting') is False and
                    state.get('Status') in ('exited', 'dead') and type(state.get('ExitCode')) is int and
                    state.get('StartedAt') and not state['StartedAt'].startswith('0001-') and
                    state.get('FinishedAt') and not state['FinishedAt'].startswith('0001-'), 'supervisor_exit_unknown')
            self._update(phase='exited', exit_code=state['ExitCode'], final_security_context=value)
            result.update(return_code=state['ExitCode'], native_exit_known=True, process=self.record.get('process'))
        except Exception as error:
            result['supervisor_error'] = str(error) if isinstance(error, RunnerError) else type(error).__name__
            self._update(phase='start_or_exit_unknown', mapping_error=result['supervisor_error'])
        return result

    def cleanup(self, diagnostic_only=False):
        """Remove this supervisor only; never attest epoch fencing.

        diagnostic_only=False is reserved for callers that independently checked
        native CLOSED/removal. Diagnostic tombstones admit only same-root recovery.
        """
        self._stop_monitor()
        require(not self._terminal_only or diagnostic_only is True, 'terminal_reopen_cleanup_must_be_diagnostic')
        value = self._validated()
        if value['state'].get('Running'):
            require(diagnostic_only, 'live_supervisor_requires_diagnostic_cleanup')
            self.observe()
            value = self._validated()
            current = process_observation(value['state']['Pid'])
            require(all(current[key] == self.record['process'][key] for key in ('pid', 'start_ticks')),
                    'supervisor_cleanup_pid_mismatch')
            self._update(phase='diagnostic_stop_dispatched')
            stopped = command(self.docker + ['stop', '--time', '2', self.cid], timeout=10)
            require(ok(stopped), 'supervisor_stop_unknown_no_retry')
            value = self._validated()
        require(value['state'].get('Running') is False and value['state'].get('Restarting') is False,
                'supervisor_not_stopped_for_removal')
        self._update(phase='remove_dispatched', cleanup_diagnostic_only=bool(diagnostic_only))
        removed = command(self.docker + ['rm', self.cid], timeout=15)
        require(ok(removed), 'supervisor_remove_unknown_no_retry')
        self._update(phase='removed')
        return dict(container_id=self.cid, removed=True, diagnostic_only=bool(diagnostic_only), epoch_fencing='NOT_ATTESTED')


def prepare(*, build_dir, image_manifest, runtime_parent, output_dir, supervisor_args,
            source_revision=None, registry_dir=None, docker_socket=Path('/var/run/docker.sock')):
    """Durably register+create once; no Docker Start happens in this function."""
    uid, gid = os.geteuid(), os.getegid()
    require(uid != 0, 'nonroot_supervisor_required')
    runtime_parent, output_dir = private_directory(runtime_parent), private_directory(output_dir)
    binary = canonical_path(Path(build_dir) / 'rateguard_supervisor')
    manifest = image_manifest if type(image_manifest) is dict else json.loads(Path(image_manifest).read_text())
    image, source = manifest['image_id'], manifest['source_commit']
    require(re.fullmatch('sha256:[0-9a-f]{64}', image) and re.fullmatch('[0-9a-f]{40}', source), 'immutable_image_or_source_required')
    observed_source = globals()['source_revision']()
    require(source == observed_source and (source_revision is None or source == source_revision), 'supervisor_source_mismatch')
    executable_hash = file_hash(binary)
    require(manifest.get('files_sha256', {}).get('tool:supervisor') == executable_hash, 'supervisor_manifest_tool_hash_mismatch')
    docker_socket = docker_socket_path(docker_socket)
    socket_metadata = docker_socket.lstat()
    require(stat.S_ISSOCK(socket_metadata.st_mode) and socket_metadata.st_uid == 0, 'root_owned_docker_socket_required')
    machine = canonical_path(Path('/etc/machine-id'))
    machine_metadata = machine.lstat()
    require(stat.S_ISREG(machine_metadata.st_mode) and machine_metadata.st_uid == 0 and not machine_metadata.st_mode & 0o022,
            'root_owned_machine_id_required')
    require(type(supervisor_args) is list and 0 < len(supervisor_args) <= 64 and
            all(type(arg) is str and len(arg) <= 4096 and '\x00' not in arg for arg in supervisor_args), 'bounded_supervisor_arguments_required')
    parsed_arguments = parse_supervisor_arguments(supervisor_args)
    require(Path(parsed_arguments['runtime_root']).parent.resolve(strict=True) == runtime_parent, 'runtime_root_outside_private_parent')
    if registry_dir is None:
        registry_dir = Path('/tmp') / ('rateguard-supervisors-' + str(uid))
        try:
            registry_dir.mkdir(mode=0o700)
        except FileExistsError:
            pass
    registry_dir = private_directory(registry_dir)
    lock_path = registry_dir / 'registration.lock'
    descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        value = os.fstat(descriptor)
        require(stat.S_ISREG(value.st_mode) and value.st_uid == uid and stat.S_IMODE(value.st_mode) == 0o600,
                'unsafe_registration_mutex')
        deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                require(time.monotonic() < deadline, 'supervisor_registration_busy')
                time.sleep(.05)
        records = list(registry_records(registry_dir))
        require(len(records) < MAX_REGISTRATIONS, 'supervisor_registration_count_cap')
        require(sum(path.stat().st_size for path, _ in records) + 65536 <= MAX_REGISTRY_BYTES, 'supervisor_registration_aggregate_cap')
        admit_registered_history(records, parsed_arguments)
        token = uuid.uuid4().hex
        registration = registry_dir / (token + '.json')
        name = 'rateguard-supervisor-' + token
        mounts = [(str(binary), EXECUTABLE, True), (str(machine), '/etc/machine-id', True),
                  (str(docker_socket), '/var/run/docker.sock', True),
                  (str(runtime_parent), str(runtime_parent), False), (str(output_dir), str(output_dir), False)]
        require(len({target for _, target, _ in mounts}) == len(mounts), 'duplicate_supervisor_mount')
        record = dict(schema_version=1, registration_id=token, phase='registered_before_create', name=name,
            image_id=image, source_revision=source, executable_sha256=executable_hash, container_id=None,
            caller_pid=os.getpid(), mounts=mounts, supervisor_args=supervisor_args,
            uid=uid, gid=gid, socket_gid=socket_metadata.st_gid, docker_socket=str(docker_socket),
            binary=str(binary), runtime_parent=str(runtime_parent), output_dir=str(output_dir),
            runtime_root=parsed_arguments['runtime_root'], requested_recovery=parsed_arguments['recovery'])
        persist(registration, record, initial=True)
        runner = Runner(registration, record, image, binary, docker_socket, mounts, uid, gid, socket_metadata.st_gid)
        argv = runner.docker + ['create', '--name', name, '--user', f'{uid}:{gid}', '--group-add', str(socket_metadata.st_gid),
            '--pid=host', '--network=host', '--cap-drop=ALL', '--read-only', '--restart=no',
            '--security-opt=no-new-privileges:true', '--entrypoint', EXECUTABLE]
        for key, value in (('registration', token), ('source', source), ('executable', executable_hash)):
            argv += ['--label', LABEL + key + '=' + value]
        for source_path, target, readonly in mounts:
            argv += ['--mount', 'type=bind,source=' + source_path + ',target=' + target + (',readonly' if readonly else '')]
        created = command(argv + [image] + supervisor_args, timeout=30)
        if not ok(created) or not re.fullmatch('[0-9a-f]{64}', created.get('stdout', '').strip()):
            runner._update(phase='create_unknown', create_diagnostic={key: created.get(key) for key in ('return_code', 'timed_out', 'stderr', 'error')})
            raise RunnerError('supervisor_create_unknown_registered_no_retry:' + str(registration))
        runner.cid = created['stdout'].strip()
        runner._update(container_id=runner.cid, phase='created')
        runner._validated()
        return runner
    finally:
        os.close(descriptor)


def reopen_terminal(registration_path, *, image_manifest=None, source_revision=None):
    """Reopen a pre-reset exact supervisor only for terminal metadata/removal.

    This does not retry Create/Start, change epoch records, or establish fencing.
    The old registration must retain its exact returned CID and pinned identity.
    """
    registration = canonical_path(registration_path)
    directory = private_directory(registration.parent)
    records = dict(registry_records(directory))
    require(registration in records, 'supervisor_registration_missing')
    record = records[registration]
    require(record.get('phase') not in ('registered_before_create', 'create_unknown', 'removed') and
            re.fullmatch('[0-9a-f]{64}', record.get('container_id') or ''), 'supervisor_exact_cid_unavailable')
    require(record.get('uid') == os.geteuid() != 0 and record.get('gid') == os.getegid(), 'supervisor_registration_uid_gid')
    source = globals()['source_revision']()
    require(record['source_revision'] == source and (source_revision is None or source_revision == source), 'supervisor_source_mismatch')
    binary = canonical_path(record['binary'])
    require(file_hash(binary) == record['executable_sha256'], 'supervisor_reopen_binary_hash_mismatch')
    socket_path = docker_socket_path(record['docker_socket'])
    metadata = socket_path.lstat()
    require(stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == 0 and metadata.st_gid == record['socket_gid'],
            'supervisor_reopen_socket_identity')
    runtime_parent, output = private_directory(record['runtime_parent']), private_directory(record['output_dir'])
    expected = [(str(binary), EXECUTABLE, True), ('/etc/machine-id', '/etc/machine-id', True),
                (str(socket_path), '/var/run/docker.sock', True),
                (str(runtime_parent), str(runtime_parent), False), (str(output), str(output), False)]
    require(record['mounts'] == [list(row) for row in expected], 'supervisor_reopen_mount_identity')
    if image_manifest is not None:
        manifest = image_manifest if type(image_manifest) is dict else json.loads(Path(image_manifest).read_text())
        require(manifest['image_id'] == record['image_id'] and manifest['source_commit'] == source and
                manifest.get('files_sha256', {}).get('tool:supervisor') == record['executable_sha256'], 'supervisor_reopen_external_pins')
    runner = Runner(registration, record, record['image_id'], binary, socket_path, expected,
                    record['uid'], record['gid'], record['socket_gid'])
    runner._terminal_only = runner._dispatched = True
    value = runner._validated()
    state = value['state']
    require(state.get('Running') is False and state.get('Restarting') is False and state.get('Status') in ('exited', 'dead') and
            value.get('restart_count') == 0 and type(state.get('ExitCode')) is int and
            state.get('StartedAt') and not state['StartedAt'].startswith('0001-') and
            state.get('FinishedAt') and not state['FinishedAt'].startswith('0001-'), 'supervisor_reopen_requires_terminal_no_restart')
    runner._update(phase='terminal_reopened', terminal_reopen_context=value)
    return runner
