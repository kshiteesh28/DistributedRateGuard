#!/usr/bin/env python3
"""Controlled disposable-QEMU CI orchestration; performs no package installation.

Install only vm-fixture-lock.json host_packages pins on an isolated Linux CI
runner first. All credentials, fixtures and raw SSH reports stay in a NEW private
work directory; the output directory contains one bounded public result only.
"""
from __future__ import annotations
import argparse
import base64
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import time

CAP = 1024 * 1024


class Blocked(ValueError):
    pass


class ProvisionFailure(Blocked):
    def __init__(self, summary):
        super().__init__(summary['reason'])
        self.summary = summary


def need(value, label):
    if not value:
        raise Blocked(label)


def sha(path):
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    return digest.hexdigest()


def write_private(path, value):
    data = json.dumps(value, sort_keys=True, separators=(',', ':')).encode() + b'\n'
    need(len(data) <= CAP, 'result_cap')
    with open(path, 'xb') as stream:
        os.chmod(path, 0o600)
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def new_directory(path):
    path = Path(path)
    need(path.is_absolute() and path == path.resolve() and not path.exists() and not path.is_symlink(),
         'new_absolute_directory_required')
    need(re.fullmatch(r'[A-Za-z0-9_./-]+', str(path)), 'safe_directory_path_required')
    return path


def command(argv, timeout, input_file=None):
    process = subprocess.Popen(argv, stdin=input_file if input_file is not None else subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
    output, total = bytearray(), 0
    until = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(process.stdout, selectors.EVENT_READ)
            selector.register(process.stderr, selectors.EVENT_READ)
            while selector.get_map():
                need(time.monotonic() < until, 'command_deadline')
                for key, _ in selector.select(min(0.25, max(0, until - time.monotonic()))):
                    chunk = os.read(key.fd, 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    total += len(chunk)
                    need(total <= CAP, 'command_capture_cap')
                    if key.fileobj is process.stdout:
                        output.extend(chunk)
        process.wait(timeout=max(0.01, until - time.monotonic()))
        return process.returncode, output.decode()
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        process.stdout.close()
        process.stderr.close()


@contextlib.contextmanager
def deadline(seconds):
    need(sys.platform == 'linux' and hasattr(signal, 'setitimer'), 'linux_ci_host_required')
    def expired(*_):
        raise Blocked('controlled_vm_deadline')
    old = signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


RECEIVE = """import hashlib,json,os,pathlib,sys
p=pathlib.Path(PATH); expected=HASH; maximum=SIZE
assert not p.exists() and p.parent.is_dir()
h=hashlib.sha256(); n=0
with p.open('xb') as f:
 os.chmod(p,0o600)
 while True:
  b=sys.stdin.buffer.read(1048576)
  if not b: break
  n+=len(b); assert n<=maximum
  h.update(b); f.write(b)
 f.flush();os.fsync(f.fileno())
assert n==maximum and h.hexdigest()==expected
print(json.dumps({'received':True}))
"""

INSTALL_PHASES = ('artifact_verify', 'source_extract', 'source_validate', 'binary_install',
                  'docker_storage_driver', 'docker_storage_status',
                  'image_load', 'image_identity', 'daemon_identity', 'package_identity')
INSTALL_ERRORS = ('assertion', 'timeout', 'os_error', 'malformed', 'unexpected')

INSTALL_BODY = """import configparser,hashlib,json,os,pathlib,shutil,subprocess,tarfile
p=pathlib.Path; base=p(BASE); bundle=json.loads(BUNDLE); expected=bundle['source_commit']
def run(argv):
 r=subprocess.run(argv,capture_output=True,text=True,timeout=180)
 assert r.returncode==0 and len(r.stdout)+len(r.stderr)<=1048576
 return r.stdout.strip()
def digest(path):
 h=hashlib.sha256()
 with path.open('rb') as f:
  for b in iter(lambda:f.read(1048576),b''): h.update(b)
 return h.hexdigest()
phase='artifact_verify'
for name,record in bundle['artifacts'].items():
 path=base/'inputs'/name.replace('/','__')
 assert path.stat().st_size==record['bytes'] and digest(path)==record['sha256']
phase='source_extract'
with tarfile.open(base/'inputs/source.tar','r:') as archive:
 seen=set()
 for i,m in enumerate(archive):
  pieces=m.name.split('/')
  assert i<100000 and m.name not in seen and pieces[0]=='workspace'
  assert all(x not in ('','..','.') for x in pieces) and not m.name.startswith('/') and chr(92) not in m.name
  assert (m.isfile() or m.isdir()) and m.mode in (420,493) and not m.pax_headers
  seen.add(m.name); target=base.joinpath(*pieces)
  if m.isdir(): target.mkdir(mode=0o755,parents=True,exist_ok=True)
  else:
   target.parent.mkdir(mode=0o755,parents=True,exist_ok=True)
   with target.open('xb') as f: shutil.copyfileobj(archive.extractfile(m),f)
   target.chmod(m.mode)
phase='source_validate'
workspace=base/'workspace'
c=configparser.ConfigParser();c.read(workspace/'.git/config')
assert c.sections()==['core'] and set(c['core'])<={'repositoryformatversion','filemode','bare','logallrefupdates'}
assert run(['git','-C',str(workspace),'rev-parse','HEAD'])==expected
assert run(['git','-C',str(workspace),'diff','--name-only','HEAD'])==''
phase='binary_install'
build=workspace/'build-native';build.mkdir(mode=0o700)
for name,record in bundle['artifacts'].items():
 if name.startswith('bin/'):
  destination=build/name.split('/')[1]
  shutil.copyfile(base/'inputs'/name.replace('/','__'),destination);destination.chmod(0o700)
  assert digest(destination)==record['sha256']
manifest=workspace/'runtime-image-manifest.json';assert not manifest.exists()
shutil.copyfile(base/'inputs/image-manifest.json',manifest)
phase='docker_storage_driver'
assert json.loads(run(['docker','--host','unix:///var/run/docker.sock','info','--format','{{json .Driver}}']))=='overlay2'
phase='docker_storage_status'
status=json.loads(run(['docker','--host','unix:///var/run/docker.sock','info','--format','{{json .DriverStatus}}']))
assert type(status) is list and all(type(row) is list and len(row)==2 and all(type(v) is str for v in row) for row in status)
assert not any(row[0]=='driver-type' and row[1]=='io.containerd.snapshotter.v1' for row in status)
phase='image_load'
run(['docker','--host','unix:///var/run/docker.sock','image','load','--input',str(base/'inputs/image.tar')])
phase='image_identity'
image=json.loads(run(['docker','--host','unix:///var/run/docker.sock','image','inspect',bundle['image_id'],'--format','{{json .Id}}']))
assert image==bundle['image_id']
phase='daemon_identity'
facts=run(['docker','--host','unix:///var/run/docker.sock','info','--format','{{json .ID}}\\n{{json .DockerRootDir}}']).splitlines()
phase='package_identity'
packages={}
for name in PACKAGES:
 packages[name]=run(['dpkg-query','-W','-f=${Version}',name])
print(json.dumps(dict(source_commit=expected,image_id=image,daemon_id=json.loads(facts[0]),docker_root=json.loads(facts[1]),packages=packages)))
"""


# Emit finite diagnostics only. Raw subprocess output, exception messages,
# paths, archive contents and credentials must never enter public reports.
INSTALL = "import json,subprocess,sys\nphase='artifact_verify'\ntry:\n" + ''.join(
    ' ' + line + '\n' for line in INSTALL_BODY.splitlines()) + """except Exception as error:
 category=('assertion' if isinstance(error,AssertionError) else
           'timeout' if isinstance(error,subprocess.TimeoutExpired) else
           'os_error' if isinstance(error,OSError) else
           'malformed' if isinstance(error,(ValueError,KeyError,TypeError)) else 'unexpected')
 print(json.dumps({'status':'FAILED','phase':phase,'category':category}))
 sys.exit(1)
"""

def install_failure(output):
    try:
        value = json.loads(output)
    except (ValueError, TypeError):
        return 'guest_extract_image_load_failed'
    if (type(value) is dict and set(value) == {'status', 'phase', 'category'} and
            value['status'] == 'FAILED' and value['phase'] in INSTALL_PHASES and
            value['category'] in INSTALL_ERRORS):
        return 'guest_install_' + value['phase'] + '_' + value['category']
    return 'guest_extract_image_load_failed'


def fixture_config(provisioned, bundled, observed):
    endpoint = dict(provisioned['endpoint'])
    uuid = endpoint['fixture_uuid']
    need(re.fullmatch('[0-9a-f]{8}-[0-9a-f-]{27}', uuid), 'canonical_fixture_uuid_required')
    need(endpoint['ssh_host'] == '127.0.0.1' and endpoint['isolated_disposable'] is True, 'owned_loopback_endpoint_required')
    need(observed['source_commit'] == bundled['source_commit'] and observed['image_id'] == bundled['image_id'], 'guest_source_image_pin_mismatch')
    need(observed['daemon_id'] == endpoint['guest_daemon_id'], 'guest_daemon_changed_during_transfer')
    hashes = bundled['expected_tool_hashes']
    need(set(hashes) == {'supervisor', 'recovery_inspect', 'clock', 'reader', 'credential_rotation'} and
         all(re.fullmatch('[0-9a-f]{64}', value) for value in hashes.values()), 'external_tool_pins_required')
    root = '/home/rateguard/rgvm-' + uuid[:8] + '/r'
    endpoint.update(guest_workspace='/home/rateguard/rgci-' + uuid[:8] + '/workspace',
                    guest_runtime_root=root, guest_docker_root=observed['docker_root'],
                    source_revision=bundled['source_commit'], image_id=bundled['image_id'],
                    build_relative='build-native', image_manifest_relative='runtime-image-manifest.json',
                    expected_tool_hashes=hashes)
    need(endpoint['guest_docker_root'].startswith('/') and len(endpoint['guest_docker_root']) <= 200 and
         all(part not in ('', '.', '..') for part in endpoint['guest_docker_root'].split('/')[1:]), 'guest_docker_root_path')
    return endpoint


class Operations:
    def __init__(self):
        directory = Path(__file__).resolve().parent
        def load(name):
            spec = importlib.util.spec_from_file_location('vm_ci_' + name, directory / (name + '.py'))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            return module
        self.bundle_module, self.provision_module = load('vm_bundle'), load('provision_vm')

    def prerequisites(self, source):
        need(sys.platform == 'linux', 'linux_ci_host_required')
        for name in ('vm_ci.py', 'vm_bundle.py', 'provision_vm.py', 'vm_reboot.py', 'vm-fixture-lock.json'):
            need(sha(Path(__file__).parent / name) == sha(source / 'tools/runtime' / name), 'orchestrator_source_file_mismatch')
        lock = self.provision_module.load_lock(source / 'tools/runtime/vm-fixture-lock.json')
        need(type(lock.get('host_packages')) is dict and lock['host_packages'], 'host_package_pins_missing')
        for name, version in lock['host_packages'].items():
            need(re.fullmatch('[a-z0-9+.-]+', name) and re.fullmatch('[A-Za-z0-9.+:~_-]+', version), 'host_package_pin_format')
            code, actual = command(['dpkg-query', '-W', '-f=${Version}', name], 10)
            need(code == 0 and actual.strip() == version, 'host_package_pin_not_installed')
        return lock

    def bundle(self, source, build, image_manifest, output):
        return self.bundle_module.create(source, build, image_manifest, output)

    def provision(self, path, cloud_image, download, packages, timeout):
        try:
            result = self.provision_module.provision(path, cloud_image, download, packages, timeout)
            if result.get('status') != 'PROVISIONED':
                error = self.provision_module.Unavailable(result.get('reason', ''))
                error.phase = 'guest_validate'
                error.probe_summary = result.get('probe_summary', {})
                raise error
            return result
        except Blocked:
            # A whole-orchestration alarm must retain its independent label.
            raise
        except Exception as error:
            raise ProvisionFailure(self.provision_module.public_failure(error)) from None

    def transfer(self, provisioned, bundled, bundle_path, packages):
        endpoint = provisioned['endpoint']
        base = '/home/rateguard/rgci-' + endpoint['fixture_uuid'][:8]
        setup = "import pathlib,os; p=pathlib.Path(" + repr(base) + "); assert os.geteuid()!=0 and str(pathlib.Path.home())=='/home/rateguard'; assert pathlib.Path('/etc/machine-id').read_text().strip()==" + repr(endpoint['guest_machine_id']) + "; assert pathlib.Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()==" + repr(endpoint['fixture_uuid']) + "; p.mkdir(mode=0o700); (p/'inputs').mkdir(mode=0o700)"
        code, _ = command(self.provision_module.ssh_command(endpoint, setup), 15)
        need(code == 0, 'guest_transfer_directory_failed')
        for name, record in bundled['artifacts'].items():
            need(name in ('source.tar', 'image.tar', 'image-manifest.json') or
                 name.startswith('bin/') and name.split('/', 1)[1] in self.bundle_module.FILES.values(), 'fixed_bundle_artifact_required')
            path = bundle_path / name
            need(path.stat().st_size == record['bytes'] and sha(path) == record['sha256'], 'bundle_artifact_changed')
            script = RECEIVE.replace('PATH', repr(base + '/inputs/' + name.replace('/', '__'))).replace('HASH', repr(record['sha256'])).replace('SIZE', str(record['bytes']))
            with path.open('rb') as stream:
                code, _ = command(self.provision_module.ssh_command(endpoint, script), 180, stream)
            need(code == 0, 'pinned_ssh_transfer_failed')
        script = INSTALL.replace('BASE', repr(base)).replace('BUNDLE', repr(json.dumps(bundled))).replace('PACKAGES', repr(sorted(packages)))
        code, output = command(self.provision_module.ssh_command(endpoint, script), 240)
        need(code == 0, install_failure(output))
        result = json.loads(output)
        need(result['packages'] == packages, 'guest_package_pin_drift')
        return result

    def reboot(self, source, fixture, output):
        code, stdout = command([sys.executable, str(source / 'tools/runtime/vm_reboot.py'),
                                '--fixture', str(fixture), '--output-dir', str(output)], 750)
        report = json.loads(stdout)
        need((code, report.get('verdict')) in ((0, 'PASS'), (1, 'FAIL'), (2, 'UNKNOWN')), 'reboot_cli_result_mismatch')
        return report

    def cleanup(self, workdir, provisioned):
        if not workdir.exists():
            return
        if provisioned is None:
            fixture = workdir / 'fixture.json'
            if fixture.exists():
                provisioned = json.loads(fixture.read_text())
            else:
                marker = workdir / 'ownership.json'
                need(marker.exists() and marker.stat().st_size <= 16384, 'owned_cleanup_marker_missing')
                value = json.loads(marker.read_text())
                provisioned = dict(schema=1, kind='rateguard-owned-qemu', fixture_uuid=value['fixture_uuid'],
                                   workdir=str(workdir), ownership_sha256=sha(marker),
                                   owned_resources=sorted(str(workdir / name) for name in self.provision_module.NAMES))
                if 'qemu_pid' in value:
                    provisioned.update(endpoint={key: value[key] for key in ('fixture_uuid', 'qemu_pid', 'qemu_start_ticks')},
                                       process_argv_sha256=value['process_argv_sha256'])
        endpoint = provisioned.get('endpoint', {})
        marker_error = None
        if 'ssh_port' in endpoint:
            consumed = workdir / ('.vm-reboot-port-' + str(endpoint['ssh_port']) + '.consumed')
            if consumed.exists():
                try:
                    metadata = consumed.lstat()
                    need(stat.S_ISREG(metadata.st_mode) and metadata.st_uid == os.geteuid() and
                         stat.S_IMODE(metadata.st_mode) == 0o600 and metadata.st_size <= 4096, 'consumed_endpoint_marker_metadata')
                    need(json.loads(consumed.read_text()) == {key: endpoint[key] for key in
                         ('fixture_uuid', 'qmp_inode', 'qemu_pid', 'qemu_start_ticks')}, 'consumed_endpoint_marker_identity')
                    consumed.unlink()
                except Exception as error:
                    marker_error = error
        # Even an unexpected marker must not bypass stopping the independently
        # identity-verified owned QEMU process. Its unknown files stay preserved.
        self.provision_module.cleanup(provisioned)
        if marker_error is not None:
            raise Blocked('consumed_endpoint_marker_cleanup_blocked')


def public_reboot(report):
    allowed = ('verdict', 'scope', 'source_revision', 'image_id', 'recovery_close_sha256',
               'durable_old_epoch_closed', 'admission_history_verdict', 'continuous_quota_bound')
    result = {key: report[key] for key in allowed if key in report and type(report[key]) is str and len(report[key]) <= 256}
    if report.get('phase') in ('preflight','initial_epoch','reset','reconnect','verify_reboot','recovery','assessment','complete'):
        result['phase']=report['phase']
    reasons={'guest_action_failed','guest_preflight_failed','guest_recovery_observation_failed',
             'guest_command_exited_before_fixture_active','guest_command_exited_before_fixture_preflight',
             'guest_command_exited_before_fixture_postboot','guest_command_exited_before_fixture_recovered_observation',
             'guest_command_timeout_fixture_active','isolated_guest_did_not_return_with_verified_new_native_boot'}
    if report.get('reason') in reasons:
        result['reason']=report['reason']
    if 'guest_failure' in report or 'recovery_diagnostic' in report:
        # Revalidate the decoded SSH projection at the public boundary. This
        # source-pinned stdlib-only module supplies no raw stderr or paths.
        spec = importlib.util.spec_from_file_location('vm_ci_failure_contract', Path(__file__).with_name('vm_reboot.py'))
        contract = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(contract)
        if contract.valid_guest_failure(report.get('guest_failure')):
            result['guest_failure'] = json.loads(json.dumps(report['guest_failure']))
        if contract.valid_recovery_diagnostic(report.get('recovery_diagnostic')):
            result['recovery_diagnostic'] = json.loads(json.dumps(report['recovery_diagnostic']))
    result['blockers'] = [value for value in report.get('blockers', []) if type(value) is str and
                          re.fullmatch('[A-Za-z0-9_:.-]{1,200}', value)][:64]
    return result


def checked_work_directories(workdir, output):
    workdir, output = new_directory(workdir), new_directory(output)
    need(workdir != output and workdir not in output.parents and output not in workdir.parents, 'separate_private_and_public_directories')
    need(workdir.name.startswith('rgvm-ci-') and len(str(workdir / 'rgvm-guest/qmp.sock').encode()) < 108, 'short_owned_ci_workdir_required')
    return workdir, output


def orchestrate(source, build, image_manifest, workdir, output, cloud_image=None, download=False,
                deadline_seconds=1200, boot_timeout=300, operations=None, deadline_context=deadline):
    source, build, image_manifest = Path(source).resolve(strict=True), Path(build).resolve(strict=True), Path(image_manifest).resolve(strict=True)
    workdir, output = checked_work_directories(workdir, output)
    need((cloud_image is not None) != download and 60 <= deadline_seconds <= 1800 and 10 <= boot_timeout <= 900,
         'bounded_explicit_vm_inputs_required')
    workdir.mkdir(mode=0o700)
    output.mkdir(mode=0o700)
    operations = operations or Operations()
    provisioned = None
    guest_dir = workdir / 'rgvm-guest'
    report = dict(schema_version=1, verdict='UNKNOWN', scope='controlled_vm_ci', phase='preflight',
                  cleanup=dict(attempted=False, completed=False))
    try:
        with deadline_context(deadline_seconds):
            report['phase'] = 'prerequisites'
            lock = operations.prerequisites(source)
            report['phase'] = 'bundle'
            bundled = operations.bundle(source, build, image_manifest, workdir / 'bundle')
            report['phase'] = 'package_pins'
            packages = lock.get('guest_packages')
            need(type(packages) is dict and ('docker.io' in packages or 'docker-ce' in packages), 'explicit_guest_docker_pin_required')
            need({'git', 'openssl'} <= set(packages), 'explicit_guest_git_openssl_pins_required')
            need(all(packages.get(name) == value for name, value in bundled['required_guest_sdk_packages'].items()), 'guest_sdk_pin_mismatch')
            report.update(source_commit=bundled['source_commit'], image_id=bundled['image_id'], bundle_sha256=bundled['bundle_sha256'],
                          expected_tool_hashes=bundled['expected_tool_hashes'], host_package_pins=lock['host_packages'],
                          guest_package_pins=packages, cloud_image_sha256=lock['image_sha256'])
            report['phase'] = 'provision'
            provisioned = operations.provision(guest_dir, cloud_image, download, packages, boot_timeout)
            need(provisioned.get('status') == 'PROVISIONED', 'guest_not_provisioned')
            report['phase'] = 'transfer'
            observed = operations.transfer(provisioned, bundled, workdir / 'bundle', packages)
            report['phase'] = 'fixture'
            fixture = fixture_config(provisioned, bundled, observed)
            fixture_path = workdir / 'private-fixture.json'
            write_private(fixture_path, fixture)
            report['phase'] = 'reboot'
            reboot = operations.reboot(source, fixture_path, workdir / 'raw-reboot')
            report.update(verdict=reboot['verdict'], reboot=public_reboot(reboot))
            report['phase'] = 'complete'
    except Exception as error:
        report.update(verdict='UNKNOWN', reason=str(error) if type(error) in (Blocked, ProvisionFailure) else type(error).__name__)
        if type(error) is ProvisionFailure:
            report['provision'] = error.summary
    finally:
        report['cleanup']['attempted'] = True
        try:
            operations.cleanup(guest_dir, provisioned)
            report['cleanup']['completed'] = True
        except Exception as error:
            report.update(verdict='UNKNOWN', cleanup=dict(attempted=True, completed=False, reason=type(error).__name__))
        write_private(output / 'controlled-vm-ci-result.json', report)
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source-root', 'build-dir', 'image-manifest', 'work-dir', 'output-dir'):
        parser.add_argument('--' + name, required=True, type=Path)
    image = parser.add_mutually_exclusive_group(required=True)
    image.add_argument('--cloud-image', type=Path)
    image.add_argument('--download', action='store_true')
    parser.add_argument('--deadline-seconds', type=int, default=1200)
    parser.add_argument('--boot-timeout', type=int, default=300)
    args = parser.parse_args(argv)
    try:
        result = orchestrate(args.source_root, args.build_dir, args.image_manifest, args.work_dir, args.output_dir,
                             args.cloud_image, args.download, args.deadline_seconds, args.boot_timeout)
    except Exception as error:
        result = dict(verdict='UNKNOWN', reason=str(error) if type(error) is Blocked else type(error).__name__)
    print(json.dumps(result, sort_keys=True))
    return 0 if result['verdict'] == 'PASS' else 1 if result['verdict'] == 'FAIL' else 2


if __name__ == '__main__':
    raise SystemExit(main())
