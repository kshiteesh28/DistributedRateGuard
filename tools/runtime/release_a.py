#!/usr/bin/env python3
"""Run real, nonroot Linux Docker roles and retain independently checked evidence.

Smoke establishes no throughput or capacity claim. Frozen benchmark failures,
including missed arrivals and resource caps, remain failures.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import queue
import re
import shutil
import socket
import signal
import subprocess
import threading
import sys
import tempfile
import time
import uuid

TOOLS = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(TOOLS))
from policy_v1_oracle import digest
from probes.docker_time_preflight import run_capture, _parse_clock_sample, _drain
from loadgen.trace import canonical, performance, service, policy_tenants, summarize
from runtime.correctness import correctness_trace, correctness_tenants
from history.retention import RuntimeExportRegistry

GLOBAL_BUDGET = (1 << 30) - 1
CLOCK_KEYS = ('boot_uuid', 'namespace_device', 'namespace_inode',
              'monotonic_offset_seconds', 'monotonic_offset_nanoseconds',
              'boottime_offset_seconds', 'boottime_offset_nanoseconds', 'clock_id')


class DriverError(ValueError):
    pass


def require(value, label):
    if not value:
        raise DriverError(label)


def canonical_clock(value):
    """Compare native integer fields with the probe's decimal string fields."""
    require(type(value) is dict and set(value) == set(CLOCK_KEYS), 'clock_identity_fields')
    require(type(value['boot_uuid']) is str and re.fullmatch('[0-9a-f]{32}', value['boot_uuid']),
            'clock_boot_identity')
    normalized = {'boot_uuid': value['boot_uuid']}
    for key in CLOCK_KEYS[1:]:
        item = value[key]
        require(type(item) in (int, str), 'clock_field_type')
        encoded = str(item)
        require(re.fullmatch('-?(0|[1-9][0-9]*)', encoded) and encoded != '-0', 'clock_field_encoding')
        number = int(encoded)
        if key.endswith('_seconds'):
            require(-(1 << 63) <= number < (1 << 63), 'clock_seconds_range')
        elif key.endswith('_nanoseconds'):
            require(0 <= number < 1_000_000_000, 'clock_nanoseconds_range')
        elif key == 'clock_id':
            require(number == 1, 'clock_id_not_monotonic')
        else:
            require(0 < number < (1 << 64), 'clock_namespace_range')
        normalized[key] = encoded
    return normalized


def write_json(path, value):
    with open(path, 'x', encoding='utf-8') as stream:
        os.chmod(path, 0o600)
        json.dump(value, stream, sort_keys=True, separators=(',', ':'))
        stream.write('\n')


def checked(argv, timeout=45):
    result = run_capture([str(a) for a in argv], timeout=timeout)
    if (result.get('return_code') != 0 or result.get('timed_out') or result.get('stdout_truncated')):
        error = DriverError('command_failed:' + Path(argv[0]).name)
        error.diagnostic = {key: result.get(key) for key in ('return_code', 'timed_out', 'stderr', 'stderr_truncated', 'error')}
        raise error
    return result


def checker_capture(argv, timeout=240):
    """The per-tenant checker report needs a larger, still bounded stdout cap."""
    process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, start_new_session=True, close_fds=True)
    buffers = {}
    threads = [threading.Thread(target=_drain, args=(process.stdout, 1024 * 1024, buffers, 'stdout')),
               threading.Thread(target=_drain, args=(process.stderr, 2048, buffers, 'stderr'))]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        os.killpg(process.pid, signal.SIGKILL)
        code = process.wait()
    for thread in threads:
        thread.join()
    process.stdout.close()
    process.stderr.close()
    return dict(return_code=code, timed_out=timed_out, **buffers)


def private_dir(path):
    path.mkdir(mode=0o700)
    os.chmod(path, 0o700)


def prepare_supervisor(build, image_manifest, runtime_parent, output, arguments, source_revision=None, registry_dir=None):
    """Prepare one pinned supervisor; args exclude the host executable path."""
    from runtime import supervisor_container
    options={} if registry_dir is None else {'registry_dir':registry_dir}
    return supervisor_container.prepare(build_dir=build, image_manifest=image_manifest,
        runtime_parent=runtime_parent, output_dir=output, supervisor_args=arguments,
        source_revision=source_revision,**options)


def reopen_supervisor(registration, image_manifest, source_revision):
    """Reopen an old supervisor only for qualified terminal-only removal."""
    from runtime import supervisor_container
    return supervisor_container.reopen_terminal(registration, image_manifest=image_manifest,
        source_revision=source_revision)


class Supervisor:
    """Bounded marker/output capture, with actual container exit qualification."""
    def __init__(self, argv, runner=None):
        self.runner = runner
        self.supervisor_observation = None
        self.process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
        self.markers = queue.Queue(maxsize=32)
        self.buffers, self.messages = {}, []
        self.truncated, self.finished_result = False, None
        self.threads = [threading.Thread(target=self._stdout), threading.Thread(target=_drain,
            args=(self.process.stderr, 4096, self.buffers, 'stderr'))]
        for thread in self.threads:
            thread.start()

    def _stdout(self):
        retained = bytearray()
        while True:
            line = self.process.stdout.readline(4097)
            if not line:
                break
            if len(line) > 4096 or len(retained) + len(line) > 32768:
                self.truncated = True
                continue
            retained.extend(line)
            try:
                message = json.loads(line)
                if type(message) is dict:
                    self.messages.append(message)
                    self.markers.put_nowait(message)
            except (ValueError, queue.Full):
                self.truncated = True
        self.buffers['stdout'] = retained.decode('utf-8', errors='replace')

    def wait_active(self, epoch, timeout=90):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            try:
                message = self.markers.get(timeout=min(0.2, max(0.001, end - time.monotonic())))
            except queue.Empty:
                require(self.process.poll() is None, 'supervisor_exited_before_active')
                continue
            if message.get('status') == 'active':
                require(message.get('epoch') == epoch, 'active_marker_epoch')
                if self.runner is not None:
                    self.supervisor_observation = self.runner.observe()
                return time.monotonic_ns()
        raise DriverError('active_marker_timeout')

    def finish(self, timeout=140):
        if self.finished_result is not None:
            return self.finished_result
        timed_out = False
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.killpg(self.process.pid, signal.SIGKILL)
            code = self.process.wait()
        for thread in self.threads:
            thread.join(timeout=10)
            require(not thread.is_alive(), 'supervisor_pipe_timeout')
        self.process.stdout.close()
        self.process.stderr.close()
        result = dict(return_code=code, timed_out=timed_out, stdout_truncated=self.truncated, **self.buffers)
        self.finished_result = self.runner.finish(result) if self.runner is not None else result
        return self.finished_result


def pki_leaf_profiles(identities, roles):
    """Validate the trusted fixture roster before issuing role-scoped leaves.

    Roles come from assemble's roster, never from an RPC or a claimed URI.
    URI/name checks bind that roster to the fixture namespace; they do not grant
    production authorization.
    """
    require(type(identities) is dict and 1 <= len(identities) <= 17 and
            type(roles) is dict and set(identities) == set(roles), 'pki_identity_role_roster')
    profiles = {'authority': ('serverAuth', ('sslserver',)),
                'replica': ('clientAuth,serverAuth', ('sslclient', 'sslserver')),
                'adapter': ('clientAuth', ('sslclient',))}
    result = {}
    for name, uri in identities.items():
        role = roles[name]
        require(type(name) is str and type(uri) is str and type(role) is str and role in profiles,
                'pki_identity_role')
        if role == 'authority':
            match = re.fullmatch(r'spiffe://rateguard\.local/authority/([0-9a-f]{32})', uri)
            valid = name == 'authority' and match is not None and bool(match[1].strip('0'))
        elif role == 'replica':
            named = re.fullmatch(r'replica0([0-7])', name)
            match = re.fullmatch(r'spiffe://rateguard\.local/replica/([0-7])/([0-9a-f]{32})', uri)
            valid = (named is not None and match is not None and named[1] == match[1] and
                     bool(match[2].strip('0')))
        else:
            valid = (re.fullmatch(r'adapter0[0-7]', name) is not None and
                     uri == 'spiffe://rateguard.local/adapter/' + name)
        require(valid, 'pki_identity_role_binding')
        result[name] = profiles[role]
    return result


def make_pki(directory, identities, roles):
    """Issue P-256 leaves with the registry's exact role EKUs and one URI SAN."""
    profiles = pki_leaf_profiles(identities, roles)
    private_dir(directory)
    openssl = shutil.which('openssl')
    require(openssl, 'openssl_missing')
    root_key, root = directory / 'root.key', directory / 'root.pem'
    checked([openssl, 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', root_key])
    os.chmod(root_key, 0o600)
    checked([openssl, 'req', '-new', '-x509', '-key', root_key, '-sha256', '-days', '2',
             '-subj', '/CN=RateGuard runtime root', '-addext', 'basicConstraints=critical,CA:TRUE,pathlen:0',
             '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-addext', 'subjectKeyIdentifier=hash',
             '-addext', 'authorityKeyIdentifier=keyid:always', '-out', root])
    der = directory / 'root.der'
    checked([openssl, 'x509', '-in', root, '-outform', 'DER', '-out', der])
    trust = hashlib.sha256(der.read_bytes()).hexdigest()
    for serial, (name, uri) in enumerate(identities.items(), 2):
        eku, purposes = profiles[name]
        key, csr, cert = (directory / (name + suffix) for suffix in ('.key', '.csr', '.pem'))
        checked([openssl, 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', key])
        os.chmod(key, 0o600)
        checked([openssl, 'req', '-new', '-key', key, '-subj', '/CN=RateGuard runtime leaf', '-out', csr])
        extension = directory / (name + '.ext')
        extension.write_text('basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n'
                             'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n'
                             'extendedKeyUsage=' + eku + '\nsubjectAltName=URI:' + uri + '\n')
        checked([openssl, 'x509', '-req', '-in', csr, '-CA', root, '-CAkey', root_key,
                 '-set_serial', str(serial), '-days', '1', '-sha256', '-extfile', extension, '-out', cert])
        for purpose in purposes:
            checked([openssl, 'verify', '-CAfile', root, '-purpose', purpose, cert])
    # Signing material is never mounted into runtime containers.
    root_key.unlink()
    for path in directory.iterdir():
        os.chmod(path, 0o600)
    return trust


def schedule(workload, replicas, attempts=20, *, capacity_factor=None):
    if capacity_factor is not None:
        require(workload == 'capacity-knee' and replicas == 3, 'capacity_profile_requires_three_replicas')
        from runtime.capacity_knee import service_trace
        return list(service_trace(capacity_factor))
    require(workload in ('smoke', 'correctness', 'performance', 'service'), 'unknown_runtime_workload')
    if workload == 'smoke':
        require(replicas <= attempts <= 4500, 'smoke_attempts_must_cover_roster_and_be_bounded')
        return [dict(ordinal=i, arrival_ns=i * 20_000_000, tenant_id='smoke', operation_id='cost1',
                     cost_units=1, replica_index=i % replicas, measured=True,
                     deadline_duration_ns=50_000_000) for i in range(attempts)]
    if workload == 'correctness':
        return list(correctness_trace(replicas, attempts))
    return list(performance(replicas) if workload == 'performance' else service(replicas))


def make_policy(epoch, authority, trust, slots, adapter_names, tenants):
    tenants = [{k: v for k, v in tenant.items() if k != 'credit_batch_units'} for tenant in tenants]
    permissions = [dict(tenant_id=t['tenant_id'], operation_id=o['operation_id'])
                   for t in tenants for o in t['operations']]
    principals = [dict(uri='spiffe://rateguard.local/authority/' + authority, role='authority', permissions=[])]
    for slot, incarnation in enumerate(slots):
        principals.append(dict(uri=f'spiffe://rateguard.local/replica/{slot}/{incarnation}',
                               role='replica', slot_id=slot, permissions=permissions))
    principals += [dict(uri='spiffe://rateguard.local/adapter/' + name, role='adapter', permissions=permissions)
                   for name in adapter_names]
    return dict(schema_version=1, mode='strict', epoch_id=epoch, authority_incarnation=authority,
                trust_root_sha256=trust, replica_slots=[dict(slot_id=i, incarnation_id=value)
                for i, value in enumerate(slots)], tenants=tenants, principals=principals)


def budgets(rows, replicas):
    counts = Counter(row['replica_index'] for row in rows)
    require(set(counts) == set(range(replicas)), 'empty_adapter_partition')
    # Include NDJSON overhead and adapter observations, not merely binary extents.
    result = {'authority': 225 * sum(counts.values()) + 65536, 'witness': 650 * sum(counts.values()) + 65536}
    for slot in range(replicas):
        result[f'replica{slot:02d}'] = 225 * counts[slot] + 65536
        result[f'adapter{slot:02d}'] = 1150 * counts[slot] + 65536
    require(sum(result.values()) <= GLOBAL_BUDGET, 'allocated_run_budget_exceeded')
    return counts, result


def reserve_ports(count):
    held = []
    try:
        for _ in range(count):
            handle = socket.socket()
            held.append(handle)
            handle.bind(('127.0.0.1', 0))
        return [handle.getsockname()[1] for handle in held]
    finally:
        for handle in held:
            handle.close()


def expected_attempts(rows, start_ns):
    counters = Counter()
    attempts = []
    for row in rows:
        slot = row['replica_index']
        counters[slot] += 1
        aid = (slot + 1).to_bytes(8, 'big').hex() + counters[slot].to_bytes(8, 'big').hex()
        attempts.append(dict(attempt_id=aid, tenant_id=row['tenant_id'], operation_id=row['operation_id'],
                             deadline_ns=start_ns + row['arrival_ns'] + row['deadline_duration_ns'],
                             replica_index=slot, producer_indices={str(stage): (0 if stage == 2 else slot)
                             for stage in range(1, 7)}))
    return attempts


def assemble(output, runtime_parent, rows, replicas, image, clock, workload, *, capacity_factor=None):
    require((capacity_factor is None and workload != 'capacity-knee') or
            (type(capacity_factor) is int and capacity_factor in (1, 2, 4) and
             workload == 'capacity-knee' and replicas == 3), 'invalid_capacity_profile')
    domain, epoch, authority = (uuid.uuid4().hex for _ in range(3))
    slots = [uuid.uuid4().hex for _ in range(replicas)]
    adapter_names = [f'adapter{i:02d}' for i in range(replicas)]
    identities = {'authority': 'spiffe://rateguard.local/authority/' + authority}
    identity_roles = {'authority': 'authority'}
    identities.update({f'replica{i:02d}': f'spiffe://rateguard.local/replica/{i}/{slots[i]}' for i in range(replicas)})
    identity_roles.update({f'replica{i:02d}': 'replica' for i in range(replicas)})
    identities.update({name: 'spiffe://rateguard.local/adapter/' + name for name in adapter_names})
    identity_roles.update({name: 'adapter' for name in adapter_names})
    inputs = output / 'input'
    private_dir(inputs)
    trust = make_pki(inputs / 'pki', identities, identity_roles)
    tenants = ([dict(tenant_id='smoke', capacity_units='100', rate_units_per_second='100',
                     operations=[dict(operation_id='cost1', cost_units='1')])]
               if workload == 'smoke' else correctness_tenants() if workload == 'correctness' else
               policy_tenants('service' if workload == 'capacity-knee' else workload))
    policy = make_policy(epoch, authority, trust, slots, adapter_names, tenants)
    policy_hash = digest(policy)
    write_json(inputs / 'policy.json', policy)
    trace = output / 'frozen.jsonl'
    with open(trace, 'xb') as stream:
        os.chmod(trace, 0o600)
        for row in rows:
            stream.write(canonical(row))
    write_json(output / 'schedule.json', dict(schema_version=1, workload=workload, routing='uniform',
               replicas=replicas, warmup_ns=30_000_000_000 if workload in ('performance', 'service', 'capacity-knee') else 0,
               measurement_ns=60_000_000_000 if workload in ('performance', 'service', 'capacity-knee') else 0,
               automatic_retries=0, **({'capacity_factor': capacity_factor} if capacity_factor is not None else {}),
               **summarize(rows)))
    counts, allocation = budgets(rows, replicas)
    runtime_root = runtime_parent / 'r'
    control = runtime_parent / 'c'
    private_dir(control)
    configs, histories = output / 'configs', output / 'histories'
    private_dir(configs)
    private_dir(histories)
    ports = reserve_ports(replicas + 1)
    upstream_witness = str(runtime_root / ('epoch-' + epoch) / 'witness.sock')
    require(len(upstream_witness.encode()) <= 107, 'unix_socket_path_bound')
    leaves = ['/run/rateguard/input/pki/' + name + '.pem' for name in identities]
    routes = [dict(opaque_context=f'route{i}', tenant_id=t['tenant_id'], operation_id=o['operation_id'])
              for i, (t, o) in enumerate((t, o) for t in policy['tenants'] for o in t['operations'])]
    roster = [('witness', 'witness', 0, uuid.uuid4().hex), ('authority', 'authority', 0, authority)]
    roster += [('replica', f'replica{i:02d}', i, slots[i]) for i in range(replicas)]
    roster += [('adapter', name, i, uuid.uuid4().hex) for i, name in enumerate(adapter_names)]
    containers, producers, paths, file_budgets = [], [], {}, {}
    for role, name, slot, incarnation in roster:
        history_dir = histories / name
        private_dir(history_dir)
        config_path = configs / (name + '.json')
        cap = len(rows) if role in ('authority', 'witness') else counts[slot]
        config = dict(schema_version=1, role=role, participant_id=name,
            policy_file='/run/rateguard/input/policy.json', root_certificate_file='/run/rateguard/input/pki/root.pem',
            leaf_certificate_files=leaves, local_certificate_file='/run/rateguard/input/pki/' + name + '.pem',
            private_key_file='/run/rateguard/input/pki/' + name + '.key', local_uri=identities.get(name, ''),
            listen_address=f'127.0.0.1:{ports[0 if role == "authority" else slot + 1]}',
            upstream_address=upstream_witness if role == 'authority' else f'127.0.0.1:{ports[slot + 1 if role == "adapter" else 0]}',
            upstream_uri=identities.get(f'replica{slot:02d}' if role == 'adapter' else 'authority', ''),
            replica_slot=slot, replica_incarnation=slots[slot], manifest_file='/provisional', journal_file='/provisional',
            control_socket='/provisional', history_file='/run/rateguard/history/events.ndjson',
            supervisor_uid=os.geteuid(), supervisor_pid=os.getpid(), supervisor_start_ticks=1,
            observer_pidns_device=1, observer_pidns_inode=1, routes=routes if role == 'adapter' else [],
            event_capacity=cap, artifact_byte_limit=allocation[name],
            max_journal_bytes=allocation['witness'] if role == 'witness' else 178,
            workload_trace_file='', observation_file='/run/rateguard/history/observations.ndjson')
        write_json(config_path, config)
        containers.append(dict(role=role, slot_id=str(slot if role == 'replica' else 0), participant_id=name, incarnation=incarnation,
            create_operation_id=uuid.uuid4().hex, image=image,
            read_only_mounts=[dict(source=str(config_path), destination='/run/rateguard/runtime.json'),
                              dict(source=str(inputs), destination='/run/rateguard/input')],
            control_directory=str(control), history_directory=str(history_dir)))
        if role != 'witness':
            paths[name] = str(history_dir / 'events.ndjson')
            file_budgets[name] = allocation[name]
            owner = 2 if role == 'authority' else 3 if role == 'replica' else 4
            producers.append(dict(file=name, owner=owner, index=0 if role == 'authority' else slot,
                                  capacity=cap * (2 if role == 'adapter' else 1)))
            if role == 'adapter':
                producers += [dict(file=name, owner=owner, index=slot, capacity=cap) for owner in (1, 5)]
    plan = dict(schema_version=1, domain_id=domain, epoch_id=epoch, authority_incarnation=authority,
                policy_digest=policy_hash, clock_identity=clock, operation_id=uuid.uuid4().hex, containers=containers)
    write_json(output / 'launch-plan.json', plan)
    acceptance = dict(schema_version=1, mode='strict', domain_id=domain, epoch_id=epoch,
                      authority_incarnation=authority, policy_digest=policy_hash, policy=policy,
                      budget_bytes=GLOBAL_BUDGET, journal_budget_bytes=allocation['witness'],
                      producers=producers, file_budgets=file_budgets, healthy_strict=(workload == 'smoke'))
    return plan, acceptance, paths, runtime_root, trace


def cleanup_owned(plan, output):
    """Diagnostic cleanup after failure; never supplies closure/fencing evidence."""
    docker = ['docker', '--host', 'unix:///var/run/docker.sock']
    found = run_capture(docker + ['ps', '-aq', '--filter', 'label=io.rateguard.domain=' + plan['domain_id']])
    actions = []
    for container in found.get('stdout', '').splitlines():
        if not re.fullmatch('[0-9a-f]{12,64}', container):
            continue
        inspected = run_capture(docker + ['inspect', '--format', '{"Id":{{json .Id}},"Name":{{json .Name}},"Config":{"Labels":{{json .Config.Labels}}}}', container])
        try:
            selected_profile = json.loads(inspected['stdout'])
            labels = selected_profile['Config']['Labels']
        except (ValueError, KeyError):
            continue
        for entry in plan['containers']:
            expected = {'io.rateguard.' + key: value for key, value in dict(domain=plan['domain_id'],
                epoch=plan['epoch_id'], authority=plan['authority_incarnation'], policy=plan['policy_digest'],
                role=entry['role'], slot=entry['slot_id'], participant=entry['participant_id'],
                incarnation=entry['incarnation']).items()}
            if all(labels.get(key) == value for key, value in expected.items()):
                logs = run_capture(docker + ['logs', '--tail', '20', container], timeout=10)
                actions.append(dict(participant=entry['participant_id'], selected_profile=selected_profile, logs=logs.get('stderr', '')[-2048:],
                    remove_return_code=run_capture(docker + ['rm', '--force', container], timeout=15).get('return_code')))
                break
    write_json(output / 'failure-cleanup.json', dict(scope='diagnostic_only', actions=actions))
    return actions


def runtime_export_paths(replicas):
    """Exact local correctness exports; never PKI or versioned artifacts."""
    require(type(replicas) is int and replicas in (1, 3, 8), 'retention_replica_count')
    paths = ['histories/authority/events.ndjson', 'witness-journal.v1', 'observations.ndjson']
    for slot in range(replicas):
        paths += [f'histories/replica{slot:02d}/events.ndjson',
                  f'histories/adapter{slot:02d}/events.ndjson',
                  f'histories/adapter{slot:02d}/observations.ndjson']
    return paths


class RuntimeRetentionSession:
    """Lifecycle bridge; producer quiescence is supplied by the collector."""
    def __init__(self, output, replicas):
        self.registry = self.run = None
        self.startup = dict(status='INCOMPLETE', reason='retention_not_started')
        try:
            location = Path(os.environ.get('RATEGUARD_LOCAL_EXPORT_REGISTRY',
                                          str(Path.home()/'.rateguard-local-exports')))
            self.registry = RuntimeExportRegistry(location)
            self.startup = self.registry.cleanup(int(time.time()))
            if self.startup.get('status') != 'COMPLETE':
                write_json(output/'retention-startup.json', self.startup)
                raise DriverError('retention_startup_incomplete')
            self.run = self.registry.begin_run(output, int(time.time()), planned=runtime_export_paths(replicas))
            write_json(output/'retention-startup.json', self.startup)
        except BaseException:
            if self.run is not None:
                self.run.close()
            if self.registry is not None:
                self.registry.close()
            raise

    def finish(self, *, quiesced):
        result = dict(schema_version=1, startup=self.startup, status='INCOMPLETE')
        try:
            if self.run is None:
                result['reason'] = 'retention_run_not_registered'
            elif quiesced:
                self.run.finalize()
                result['status'] = 'FINALIZED'
            else:
                result['reason'] = 'native_writer_quiescence_unknown'
        except Exception as error:
            result['reason'] = 'retention_finalize_failed'
            result['error_type'] = type(error).__name__
        finally:
            if self.run is not None:
                self.run.close()
            if self.registry is not None:
                self.registry.close()
        return result


def collect(args, *, capacity_factor=None, capacity_verification=None):
    output = args.output_dir
    require(output.is_absolute(), 'absolute_output_directory_required')
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    os.chmod(output, 0o700)
    stage, plan, report, runner, child = 'retention_startup', None, None, None, None
    supervisor_cleanup_attempted = False
    retention = None
    writers_may_exist = normal_quiesced = False
    try:
        retention = RuntimeRetentionSession(output, args.replicas)
        stage = 'platform'
        require(sys.platform == 'linux' and os.geteuid() != 0, 'linux_nonroot_required')
        build = args.build_dir.resolve(strict=True)
        image_metadata = json.loads(args.image_manifest.read_text())
        image = image_metadata['image_id']
        source_commit = image_metadata['source_commit']
        require(type(source_commit) is str and re.fullmatch('[0-9a-f]{40}', source_commit), 'image_source_revision_required')
        image_manifest_hash = hashlib.sha256(args.image_manifest.read_bytes()).hexdigest()
        require(re.fullmatch(r'sha256:[0-9a-f]{64}', image), 'immutable_image_id_required')
        docker = ['docker', '--host', 'unix:///var/run/docker.sock']
        stage = 'docker_version'
        version = json.loads(checked(docker + ['version', '--format', '{{json .Server}}'])['stdout'])
        api = version['ApiVersion']
        require(re.fullmatch(r'1\.[0-9]{1,3}', api), 'invalid_engine_api')
        require(json.loads(checked(docker + ['image', 'inspect', '--format', '{{json .Id}}', image])['stdout']) == image,
                'image_identity_mismatch')
        stage = 'clock_identity'
        sample = _parse_clock_sample(checked([build / 'rateguard_clock_linux_smoke', '--child']))
        require(sample, 'clock_probe_rejected')
        clock = dict(zip(CLOCK_KEYS, sample['identity_fields']))
        write_json(output / 'host-observation.json', dict(clock_identity=clock, docker_server=version,
                   observer_pidns_device=os.stat('/proc/self/ns/pid').st_dev,
                   observer_pidns_inode=os.stat('/proc/self/ns/pid').st_ino))
        rows = schedule(args.workload, args.replicas, args.attempts, capacity_factor=capacity_factor)
        # Retain this short private root for recovery and post-failure inspection.
        runtime_parent = Path(tempfile.mkdtemp(prefix='rg-', dir='/tmp'))
        os.chmod(runtime_parent, 0o700)
        stage = 'assemble'
        if capacity_factor is None:
            plan, manifest, paths, root, trace = assemble(output, runtime_parent, rows, args.replicas, image, clock, args.workload)
        else:
            plan, manifest, paths, root, trace = assemble(output, runtime_parent, rows, args.replicas,
                image, clock, args.workload, capacity_factor=capacity_factor)
        write_json(output / 'run-location.json', dict(runtime_root=str(root), image_id=image))
        ns = os.stat('/proc/self/ns/pid')
        stage = 'supervisor'
        writers_may_exist = True
        runner = prepare_supervisor(build, image_metadata, runtime_parent, output,
            ['--launch-plan', str(output / 'launch-plan.json'),
            '--runtime-root', str(root), '--engine-api', api, '--docker-socket', '/var/run/docker.sock',
            '--observer-pidns-device', str(ns.st_dev), '--observer-pidns-inode', str(ns.st_ino),
            '--trace', str(trace), '--run-adapters', '--timeout-seconds', '100'], source_commit)
        supervisor_argv = runner.argv
        child = Supervisor(supervisor_argv, runner=runner)
        child.wait_active(plan['epoch_id'])
        result = child.finish(timeout=240)
        write_json(output / 'supervisor-result.json', result)
        if result.get('native_exit_known') is not True or result.get('return_code') != 0 or result.get('timed_out') or result.get('stdout_truncated'):
            error = DriverError('supervisor_failed')
            error.diagnostic = {key: result.get(key) for key in
                ('return_code', 'timed_out', 'stderr', 'stdout', 'stdout_truncated', 'stderr_truncated')}
            raise error
        messages = [json.loads(line) for line in result['stdout'].splitlines()]
        require(messages and messages[-1].get('status') == 'closed', 'supervisor_closure_missing')
        starts = [message['start_ns'] for message in messages if message.get('status') == 'workload_start']
        require(len(starts) == 1 and type(starts[0]) is int and starts[0] > 0, 'measured_workload_start_missing')
        native_envelope = json.loads((root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json').read_text())
        native_manifest = native_envelope['manifest']
        require(native_manifest.get('phase') == 'CLOSED', 'durable_closed_manifest_missing')
        require(all(native_manifest.get(key) == plan[key] for key in ('epoch_id', 'authority_incarnation', 'policy_digest'))
                and canonical_clock(native_manifest.get('clock_identity')) == canonical_clock(plan['clock_identity']),
                'closed_manifest_binding_mismatch')
        frozen_roster = {(p['role'].upper(), p['participant_id'], int(p['slot_id']), p['incarnation']) for p in plan['containers']}
        observed_roster = {(p['role'], p['participant_id'], p['slot_id'], p['incarnation']) for p in native_manifest['participants']}
        require(frozen_roster == observed_roster and len(observed_roster) == len(native_manifest['participants']),
                'closed_manifest_roster_mismatch')
        stage = 'history'
        manifest['attempts'] = expected_attempts(rows, starts[0])
        journal = root / ('epoch-' + plan['epoch_id']) / 'witness-journal.v1'
        shutil.copy2(journal, output / 'witness-journal.v1')
        shutil.copy2(root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json', output / 'closed-manifest.json')
        observed = {}
        for slot in range(args.replicas):
            with open(output / 'histories' / f'adapter{slot:02d}' / 'observations.ndjson') as stream:
                for line in stream:
                    row = json.loads(line)
                    require(type(row.get('delivered')) is bool, 'observation_delivery_type')
                    ordinal = row['ordinal']
                    require(type(ordinal) is int and 0 <= ordinal < len(rows) and ordinal not in observed and rows[ordinal]['replica_index'] == slot,
                            'observation_inventory_mismatch')
                    if row.get('delivered'):
                        require(row.get('attempt_id') == manifest['attempts'][ordinal]['attempt_id'], 'attempt_id_mapping_mismatch')
                    observed[ordinal] = row
        require(len(observed) == len(rows), 'missing_scheduled_observations')
        manifest['not_delivered_attempt_ids'] = [manifest['attempts'][ordinal]['attempt_id']
            for ordinal in range(len(rows)) if not observed[ordinal]['delivered']]
        if args.workload == 'smoke':
            require(not manifest['not_delivered_attempt_ids'], 'healthy_smoke_missed_delivery')
        write_json(output / 'acceptance-manifest.json', manifest)
        with open(output / 'observations.ndjson', 'xb') as stream:
            os.chmod(output / 'observations.ndjson', 0o600)
            for ordinal in range(len(rows)):
                stream.write(canonical(observed[ordinal]))
        require(sum(path.stat().st_size for path in (output / 'histories').rglob('*') if path.is_file()) + journal.stat().st_size <= GLOBAL_BUDGET,
                'aggregate_runtime_artifact_budget_exceeded')
        argv = [sys.executable, str(TOOLS / 'runtime_history/check.py'), '--manifest', str(output / 'acceptance-manifest.json'),
                '--journal', str(journal), '--reader', str(build / 'rateguard_history_inspect'),
                '--launch-plan', str(output / 'launch-plan.json'),
                '--closed-manifest', str(output / 'closed-manifest.json'),
                '--observations', str(output / 'observations.ndjson')]
        for name, path in paths.items():
            argv += ['--history', name + '=' + path]
        checked_history = checker_capture(argv, timeout=240)
        write_json(output / 'history-command-result.json', checked_history)
        require(not checked_history.get('stdout_truncated'), 'checker_report_size_exceeded')
        history_report = json.loads(checked_history.get('stdout', '{}'))
        write_json(output / 'history-report.json', history_report)
        require(checked_history.get('return_code') == 0 and history_report.get('verdict') == 'PASS', 'independent_history_check_failed')
        benchmark_report = None
        if args.workload in ('performance', 'service'):
            stage = 'benchmark_report'
            from report.report import evaluate, capacity_verified
            if capacity_verification is not None:
                require(args.workload == 'service' and args.replicas == 3 and capacity_verified(capacity_verification) and
                        capacity_verification.get('source_revision') == source_commit and
                        capacity_verification.get('image_digest') == image and
                        capacity_verification.get('workload_sha256') == summarize(rows)['schedule_sha256'],
                        'verified_capacity_binding_mismatch')
            benchmark_report = evaluate(rows, observed.values(), args.workload,
                capacity_verification=capacity_verification)
            write_json(output / 'benchmark-report.json', benchmark_report)
        report = dict(schema_version=1, verdict='PASS' if benchmark_report is None else benchmark_report['verdict'],
                      scope='docker_smoke' if args.workload == 'smoke' else 'single_correctness_run' if args.workload == 'correctness' else 'capacity_knee_native_run' if args.workload == 'capacity-knee' else 'single_benchmark_run', workload=args.workload,
                      replicas=args.replicas, attempts=len(rows), history_verdict=history_report['verdict'],
                      performance_acceptance='NOT_EVALUATED' if benchmark_report is None else benchmark_report['verdict'],
                      runtime_root=str(root), image_id=image, source_commit=source_commit,
                      image_manifest_sha256=image_manifest_hash)
        supervisor_cleanup_attempted = True
        report['supervisor_container_cleanup'] = runner.cleanup()
        normal_quiesced = (report['supervisor_container_cleanup'].get('removed') is True and
                           report['supervisor_container_cleanup'].get('diagnostic_only') is False)
        require(normal_quiesced, 'retention_native_cleanup_incomplete')
    except Exception as error:
        report = dict(schema_version=1, verdict='FAIL', stage=stage,
                      reason=str(error) if isinstance(error, DriverError) else type(error).__name__,
                      performance_acceptance='NOT_EVALUATED')
        if isinstance(error, DriverError) and hasattr(error, 'diagnostic'):
            report['command_diagnostic'] = error.diagnostic
        if child is not None:
            try:
                write_json(output / 'failed-supervisor-result.json', child.finish(timeout=5))
            except Exception as capture_error:
                report['supervisor_capture_error'] = type(capture_error).__name__
        if runner is not None and not supervisor_cleanup_attempted:
            supervisor_cleanup_attempted = True
            try:
                report['supervisor_container_cleanup'] = runner.cleanup(diagnostic_only=True)
            except Exception as cleanup_error:
                report['supervisor_container_cleanup_error'] = type(cleanup_error).__name__
        if plan is not None:
            try:
                report['cleanup'] = cleanup_owned(plan, output)
            except Exception as cleanup_error:
                report['cleanup_error'] = type(cleanup_error).__name__
    finally:
        retention_result = (retention.finish(quiesced=normal_quiesced or not writers_may_exist)
                            if retention is not None else
                            dict(schema_version=1, status='INCOMPLETE', reason='retention_startup_failed'))
        if report is None:
            report = dict(schema_version=1, verdict='FAIL', stage=stage,
                          reason='collector_interrupted', performance_acceptance='NOT_EVALUATED')
        report['retention'] = retention_result
        if retention_result['status'] != 'FINALIZED':
            report['verdict'] = 'FAIL'
        write_json(output/'retention-result.json', retention_result)
    write_json(output / 'result.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-dir', required=True, type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--image-manifest', required=True, type=Path)
    parser.add_argument('--workload', choices=('smoke', 'performance', 'service', 'correctness'), default='smoke')
    parser.add_argument('--replicas', type=int, choices=(1, 3, 8), default=3)
    parser.add_argument('--attempts', type=int, default=20)
    args = parser.parse_args(argv)
    try:
        report = collect(args)
    except (DriverError, OSError) as error:
        report = dict(verdict='FAIL', reason=str(error) if isinstance(error, DriverError) else type(error).__name__)
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
