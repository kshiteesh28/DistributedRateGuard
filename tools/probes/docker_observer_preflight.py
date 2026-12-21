#!/usr/bin/env python3
"""Read-only child-to-host/peer proc observations with the native Docker profile.

No native clock/process qualification is performed. Errno names in container
observations are explicitly derived from preserved C-locale utility diagnostics;
the Ubuntu image needs shell/coreutils, not Python or a compiled SDK probe.
"""
from __future__ import annotations
import argparse
import errno
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import threading
import sys
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
from docker_time_preflight import run_capture, _drain

DOCKER = ['docker', '--host', 'unix:///var/run/docker.sock']
LABEL = 'io.rateguard.observer-preflight'
INSPECT = '''{"id":{{json .Id}},"image":{{json .Image}},"pid":{{json .State.Pid}},"running":{{json .State.Running}},"user":{{json .Config.User}},"labels":{{json .Config.Labels}},"read_only":{{json .HostConfig.ReadonlyRootfs}},"pid_mode":{{json .HostConfig.PidMode}},"network":{{json .HostConfig.NetworkMode}},"cap_drop":{{json .HostConfig.CapDrop}},"cap_add":{{json .HostConfig.CapAdd}},"privileged":{{json .HostConfig.Privileged}},"security_opt":{{json .HostConfig.SecurityOpt}},"restart":{{json .HostConfig.RestartPolicy.Name}},"apparmor_profile":{{json .AppArmorProfile}}}'''
SCRIPT = r'''set -f
LC_ALL=C
export LC_ALL
case "$1:$2" in *[!0-9:]*|:*|*:) exit 64;; esac
probe() {
  subject=$1; operation=$2; label=$3; path=$4
  case "$operation" in
    read) value=$(head -c 4097 -- "$path" 2>&1); result=$?;;
    readlink) value=$(readlink -- "$path" 2>&1); result=$?;;
    stat) value=$(stat -L -c '%d|%i|%a|%u|%g|%F' -- "$path" 2>&1); result=$?;;
    status) value=$(awk '/^(Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):/' /proc/self/status 2>&1); result=$?;;
    *) exit 64;;
  esac
  encoded=$(printf '%s' "$value" | od -An -v -tx1 | tr -d ' \n')
  printf 'O|%s|%s|%s|%s|%s\n' "$subject" "$operation" "$label" "$result" "$encoded"
}
printf 'M|pid|%s\n' "$$"
printf 'M|uid|%s\n' "$(id -u)"
printf 'M|gid|%s\n' "$(id -g)"
probe context status status /proc/self/status
probe context read lsm /proc/self/attr/current
probe context read boot /proc/sys/kernel/random/boot_id
for subject in host_parent peer; do
  case "$subject" in host_parent) pid=$1;; peer) pid=$2;; esac
  probe "$subject" read stat "/proc/$pid/stat"
  for namespace in pid time time_for_children; do
    for operation in read readlink stat; do
      probe "$subject" "$operation" "ns_$namespace" "/proc/$pid/ns/$namespace"
    done
  done
done
printf 'DONE\n'
'''


class ProbeError(ValueError):
    pass


def need(value, label):
    if not value:
        raise ProbeError(label)


def pid_path(pid, suffix):
    need(type(pid) is int and 0 < pid < 1 << 31, 'invalid_native_pid')
    need(suffix in ('stat', 'status', 'ns/pid', 'ns/time', 'ns/time_for_children', 'attr/current'), 'invalid_proc_suffix')
    return '/proc/' + str(pid) + '/' + suffix


def proc_start(raw, pid):
    need(type(raw) is str and len(raw.encode()) <= 8192 and raw.startswith(str(pid) + ' ('), 'invalid_proc_stat')
    closing = raw.rfind(')')
    fields = raw[closing + 1:].split()
    need(closing > 0 and len(fields) >= 20 and re.fullmatch('[1-9][0-9]*', fields[19]), 'invalid_proc_start_ticks')
    return int(fields[19])


def native_operation(path, operation):
    try:
        if operation == 'read':
            with open(path, 'rb', buffering=0) as stream:
                data = stream.read(8193)
            need(len(data) <= 8192, 'host_read_cap')
            value = data.decode('utf-8', errors='replace')
        elif operation == 'readlink':
            value = os.readlink(path)
        else:
            metadata = os.stat(path)
            value = dict(device=metadata.st_dev, inode=metadata.st_ino, uid=metadata.st_uid,
                         gid=metadata.st_gid, mode=oct(metadata.st_mode))
        return dict(success=True, value=value, errno=None, errno_name=None, errno_source='native_python_os')
    except OSError as error:
        return dict(success=False, errno=error.errno, errno_name=errno.errorcode.get(error.errno),
                    errno_source='native_python_os')


def identity():
    pid = os.getpid()
    stat = native_operation(pid_path(pid, 'stat'), 'read')
    need(stat['success'], 'host_parent_stat_unavailable')
    boot = native_operation('/proc/sys/kernel/random/boot_id', 'read')
    need(boot['success'] and re.fullmatch('[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\n?', boot['value']), 'host_boot_identity_unavailable')
    return dict(pid=pid, uid=os.geteuid(), gid=os.getegid(), start_ticks=proc_start(stat['value'], pid),
                boot_uuid=boot['value'].strip(), stat=stat,
                lsm=native_operation('/proc/self/attr/current', 'read'),
                namespaces={name: {op: native_operation(pid_path(pid, 'ns/' + name), op)
                for op in ('read', 'readlink', 'stat')} for name in ('pid', 'time', 'time_for_children')})


def checked(argv, timeout=30):
    result = run_capture(argv, timeout=timeout)
    if result.get('return_code') != 0 or result.get('timed_out') or result.get('stdout_truncated'):
        error = ProbeError('command_failed:' + Path(argv[0]).name)
        error.diagnostic = {key: result.get(key) for key in ('return_code', 'timed_out', 'stderr', 'error')}
        raise error
    return result


def capture_observer(argv, timeout=30):
    """Drain the complete protocol with explicit 64 KiB/2 KiB capture caps."""
    try:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, close_fds=True, start_new_session=True)
    except OSError as error:
        return dict(started=False, return_code=None, timed_out=False, stdout='', stderr='',
                    error='observer_spawn_errno:' + str(error.errno))
    buffers = {}
    threads = [threading.Thread(target=_drain, args=(process.stdout, 65536, buffers, 'stdout')),
               threading.Thread(target=_drain, args=(process.stderr, 2048, buffers, 'stderr'))]
    for thread in threads:
        thread.start()
    timed_out = False
    try:
        code = process.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except OSError:
            process.kill()
        code = process.wait()
    for thread in threads:
        thread.join()
    process.stdout.close()
    process.stderr.close()
    return dict(started=True, return_code=code, timed_out=timed_out,
                error='timeout' if timed_out else None, **buffers)


def inspect(target):
    result = run_capture(DOCKER + ['inspect', '--format', INSPECT, target], timeout=10)
    if result.get('return_code') != 0 or result.get('stdout_truncated') or result.get('timed_out'):
        return None
    try:
        value = json.loads(result['stdout'])
        return value if type(value) is dict else None
    except (ValueError, KeyError):
        return None


def profile(uid, gid):
    return ['--user', f'{uid}:{gid}', '--pid=host', '--network=none', '--cap-drop=ALL',
            '--read-only', '--security-opt=no-new-privileges:true', '--pids-limit=32',
            '--memory=64m', '--cpus=0.5', '--restart=no']


def create_argv(image, uid, gid, run_id, role, name, parent_pid=None, peer_pid=None):
    need(re.fullmatch('sha256:[0-9a-f]{64}', image), 'immutable_image_id_required')
    need(role in ('peer', 'observer') and re.fullmatch('[0-9a-f]{32}', run_id), 'invalid_owned_role')
    command = ['exec sleep 60'] if role == 'peer' else [SCRIPT, '--', str(parent_pid), str(peer_pid)]
    if role == 'observer':
        pid_path(parent_pid, 'stat')
        pid_path(peer_pid, 'stat')
    return DOCKER + ['create', '--name', name, '--label', LABEL + '.run=' + run_id,
                    '--label', LABEL + '.role=' + role] + profile(uid, gid) + ['--entrypoint', '/bin/sh', image, '-c'] + command


def owns(observed, image, run_id, role):
    return (type(observed) is dict and re.fullmatch('[0-9a-f]{64}', observed.get('id', '')) is not None and
            observed.get('image') == image and (observed.get('labels') or {}).get(LABEL + '.run') == run_id and
            (observed.get('labels') or {}).get(LABEL + '.role') == role)


def constrained(observed, uid, gid):
    return (observed.get('user') == f'{uid}:{gid}' and observed.get('read_only') is True and
            observed.get('pid_mode') == 'host' and observed.get('network') == 'none' and
            observed.get('cap_drop') == ['ALL'] and not observed.get('cap_add') and observed.get('privileged') is False and
            observed.get('restart') == 'no' and observed.get('security_opt') in
            (['no-new-privileges'], ['no-new-privileges:true'],
             ['no-new-privileges', 'label=disable'], ['no-new-privileges:true', 'label=disable']))


def cleanup_owned(targets, image, run_id):
    actions = []
    for role, target in reversed(targets):
        observed = inspect(target)
        if not owns(observed, image, run_id, role):
            actions.append(dict(role=role, removed=False, reason='ownership_not_confirmed'))
            continue
        result = run_capture(DOCKER + ['rm', '--force', observed['id']], timeout=15)
        actions.append(dict(role=role, container_id=observed['id'], removed=result.get('return_code') == 0,
                            return_code=result.get('return_code')))
    return actions


def decode_observations(result):
    need(result.get('return_code') == 0 and not result.get('timed_out') and not result.get('stdout_truncated'), 'observer_command_failed_or_truncated')
    lines = result.get('stdout', '').splitlines()
    need(lines and lines[-1] == 'DONE' and len(lines) <= 32, 'observer_protocol_incomplete')
    metadata, rows = {}, {}
    mapped = [('Permission denied', 13, 'EACCES'), ('Operation not permitted', 1, 'EPERM'),
              ('Invalid argument', 22, 'EINVAL'), ('No such file or directory', 2, 'ENOENT')]
    for line in lines[:-1]:
        fields = line.split('|')
        if fields[0] == 'M':
            need(len(fields) == 3 and fields[1] in ('pid', 'uid', 'gid') and fields[1] not in metadata and re.fullmatch('[0-9]+', fields[2]), 'observer_metadata')
            metadata[fields[1]] = int(fields[2])
            continue
        need(len(fields) == 6 and fields[0] == 'O' and re.fullmatch('[0-9]{1,3}', fields[4]), 'observer_row')
        _, subject, operation, label, code, encoded = fields
        need(subject in ('context', 'host_parent', 'peer') and operation in ('read', 'readlink', 'stat', 'status') and
             re.fullmatch('[0-9a-f]{0,8194}', encoded) and len(encoded) % 2 == 0, 'observer_row_fields')
        key = subject + '.' + label + '.' + operation
        need(key not in rows, 'duplicate_observer_row')
        data = bytes.fromhex(encoded).decode('utf-8', errors='replace')
        code = int(code)
        number, name = None, None
        if code:
            for diagnostic, number_value, name_value in mapped:
                if diagnostic in data:
                    number, name = number_value, name_value
                    break
        rows[key] = dict(success=code == 0 and len(bytes.fromhex(encoded)) < 4097, return_code=code, value=data,
                         errno=number, errno_name=name,
                         errno_source='C_locale_utility_diagnostic_mapping' if number is not None else 'not_observed')
    expected = {'context.status.status', 'context.lsm.read', 'context.boot.read'}
    expected |= {subject + '.stat.read' for subject in ('host_parent', 'peer')}
    expected |= {subject + '.ns_' + namespace + '.' + operation for subject in ('host_parent', 'peer')
                 for namespace in ('pid', 'time', 'time_for_children') for operation in ('read', 'readlink', 'stat')}
    need(set(metadata) == {'pid', 'uid', 'gid'} and set(rows) == expected, 'observer_inventory')
    return metadata, rows


def flags(rows, subject):
    return dict(parent_stat_readable=rows[subject + '.stat.read']['success'],
                namespace_links_readable=all(rows[subject + '.ns_' + name + '.readlink']['success'] for name in ('pid', 'time', 'time_for_children')),
                namespace_metadata_readable=all(rows[subject + '.ns_' + name + '.stat']['success'] for name in ('pid', 'time', 'time_for_children')))


def collect(args):
    targets, image, stage = [], None, 'host_identity'
    run_id = uuid.uuid4().hex
    report = dict(schema_version=1, status='NOT_OBSERVED', scope='docker_proc_permission_observation',
                  native_runtime_qualification='NOT_EVALUATED', run_id=run_id, capability_flags={})
    try:
        need(sys.platform == 'linux', 'linux_observer_host_required')
        need(os.geteuid() == args.expected_uid and args.expected_uid != 0, 'expected_nonroot_observer_uid_required')
        before = identity()
        report['host_parent_before'] = before
        stage = 'image'
        image_result = checked(DOCKER + ['image', 'inspect', '--format', '{{json .Id}}', args.image])
        image = json.loads(image_result['stdout'])
        need(re.fullmatch('sha256:[0-9a-f]{64}', image), 'immutable_image_id_unavailable')
        report.update(requested_image=args.image, resolved_image_id=image,
                      configured_profile=profile(before['uid'], before['gid']))
        for role in ('peer', 'observer'):
            stage = role + '_create'
            name = 'rateguard-observer-' + run_id + '-' + role
            targets.append((role, name))
            argv = create_argv(image, before['uid'], before['gid'], run_id, role, name,
                               before['pid'], peer['pid'] if role == 'observer' else None)
            cid = checked(argv)['stdout'].strip()
            need(re.fullmatch('[0-9a-f]{64}', cid), 'created_container_id_invalid')
            targets[-1] = (role, cid)
            observed = inspect(cid)
            report[role + '_created_observation'] = observed
            need(owns(observed, image, run_id, role) and constrained(observed, before['uid'], before['gid']), 'created_container_profile_or_ownership')
            if role == 'peer':
                checked(DOCKER + ['start', cid])
                peer = inspect(cid)
                need(owns(peer, image, run_id, role) and peer['running'] is True and type(peer['pid']) is int and peer['pid'] > 0,
                     'owned_peer_not_running')
                report['peer'] = peer
                report['host_to_peer_stat'] = native_operation(pid_path(peer['pid'], 'stat'), 'read')
            else:
                report['observer'] = observed
                stage = 'observer_capture'
                result = capture_observer(DOCKER + ['start', '--attach', cid], timeout=30)
                report['observer_command'] = result
                metadata, rows = decode_observations(result)
                report.update(child_metadata=metadata, observations=rows)
                observer_end = inspect(cid)
                need(owns(observer_end, image, run_id, role) and constrained(observer_end, before['uid'], before['gid']),
                     'observer_final_profile_or_ownership')
                report['observer'] = observer_end
        after = identity()
        report['host_parent_after'] = after
        same_parent = all(before[key] == after[key] for key in ('pid', 'uid', 'gid', 'start_ticks', 'boot_uuid'))
        child_identity = metadata['uid'] == before['uid'] and metadata['gid'] == before['gid'] and rows['context.boot.read']['success'] and rows['context.boot.read']['value'].strip() == before['boot_uuid']
        status_rows = dict(line.split(':', 1) for line in rows['context.status.status']['value'].splitlines() if ':' in line)
        effective_cap0 = rows['context.status.status']['success'] and all(status_rows.get(name, '').strip() == '0000000000000000'
            for name in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'))
        actual_nnp = rows['context.status.status']['success'] and status_rows.get('NoNewPrivs', '').strip() == '1'
        stat_matches = rows['host_parent.stat.read']['success'] and proc_start(rows['host_parent.stat.read']['value'], before['pid']) == before['start_ticks']
        report['capability_flags'] = dict(host_parent_unchanged=same_parent, host_parent_start_ticks_match=stat_matches,
            configured_child_identity_matches=child_identity, child_effective_capabilities_dropped=effective_cap0, child_no_new_privileges=actual_nnp,
            same_container_apparmor_profile=report['peer']['apparmor_profile'] == report['observer']['apparmor_profile'],
            child_to_host_parent=flags(rows, 'host_parent'), child_to_same_profile_peer=flags(rows, 'peer'))
        peer_end = inspect(report['peer']['id'])
        report['peer_alive_after_probe'] = bool(owns(peer_end, image, run_id, 'peer') and peer_end['running'] and peer_end['pid'] == peer['pid'])
        report['status'] = 'OBSERVED'
        report['diagnostic_capabilities_available'] = (same_parent and stat_matches and child_identity and effective_cap0 and actual_nnp and report['peer_alive_after_probe'] and
            report['capability_flags']['same_container_apparmor_profile'] and all(
            all(report['capability_flags'][key].values()) for key in ('child_to_host_parent', 'child_to_same_profile_peer')))
    except Exception as error:
        report.update(stage=stage, reason=str(error) if isinstance(error, ProbeError) else type(error).__name__, diagnostic_capabilities_available=False)
        if hasattr(error, 'diagnostic'):
            report['command_diagnostic'] = error.diagnostic
    finally:
        if targets and image:
            report['cleanup'] = cleanup_owned(targets, image, run_id)
            if not all(item['removed'] for item in report['cleanup']):
                report['diagnostic_capabilities_available'] = False
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--image', default='ubuntu:24.04', help='preloaded Ubuntu 24.04 reference; resolved immutable ID is used')
    parser.add_argument('--expected-uid', type=int, default=1001)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args(argv)
    report = collect(args)
    encoded = json.dumps(report, sort_keys=True, separators=(',', ':'))
    if len(encoded.encode()) > 128 * 1024:
        report = dict(schema_version=1, status='NOT_OBSERVED', scope='docker_proc_permission_observation',
                      native_runtime_qualification='NOT_EVALUATED', reason='artifact_128k_cap_exceeded',
                      diagnostic_capabilities_available=False, capability_flags={}, cleanup=report.get('cleanup', []))
        encoded = json.dumps(report, sort_keys=True, separators=(',', ':'))
    if args.output:
        with open(args.output, 'x') as stream:
            os.chmod(args.output, 0o600)
            stream.write(encoded + '\n')
    print(encoded)
    return 0 if report.get('diagnostic_capabilities_available') else 1


if __name__ == '__main__':
    raise SystemExit(main())
