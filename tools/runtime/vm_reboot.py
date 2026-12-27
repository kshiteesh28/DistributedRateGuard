#!/usr/bin/env python3
"""Controlled reset of an explicitly provisioned disposable QEMU guest only.

No provisioning, host reboot, SSH reboot command, epoch cleanup, journal decoding, or
production recovery changes. Native recovery-close export, measured boot facts,
and independent Docker lifecycle evidence are all required for acceptance.
"""
from __future__ import annotations
import argparse
import base64
from collections import Counter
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
GAPS = []
TOOL_FILES = {'supervisor': 'rateguard_supervisor', 'recovery_inspect': 'rateguard_recovery_inspect',
              'clock': 'rateguard_clock_linux_smoke', 'reader': 'rateguard_history_inspect',
              'credential_rotation': 'rateguard_credential_rotation_probe'}
ROTATION_WINDOW_NS = 15_000_000_000
ROTATION_OPERATION = '__trust_rotation_probe_invalid__'



GUEST_PHASES = {'facts','old_state','old_inventory','old_supervisor','assembly','supervisor_prepare',
                'initial_active','successor_active','trust_rotation','supervisor_finish',
                'successor_manifest','recovery_history','recovery_inspector','supervisor_cleanup','observation'}
GUEST_ERROR_KINDS = {'FixtureError','FixtureUnavailable','DriverError','RunnerError','FileNotFoundError',
                     'PermissionError','OSError','ValueError','KeyError','TypeError','AssertionError','UnexpectedError'}
GUEST_REASONS = {'unclassified','supervisor_registration_missing','supervisor_exact_cid_unavailable',
    'supervisor_registration_uid_gid','supervisor_source_mismatch','supervisor_reopen_binary_hash_mismatch',
    'supervisor_reopen_socket_identity','supervisor_reopen_mount_identity','supervisor_reopen_external_pins',
    'supervisor_reopen_requires_terminal_no_restart','old_supervisor_terminal_removal_unknown',
    'old_supervisor_registration_identity_mismatch','diagnostic_cleanup_requires_same_root_explicit_recovery',
    'prior_supervisor_not_proven_removed','runtime_root_outside_private_parent','unix_socket_path_bound',
    'supervisor_exited_before_active','active_marker_timeout','native_manifest_phase','native_manifest_binding',
    'supervisor_pipe_timeout','launch_journal_cap','native_close_sidecar_cap','supervisor_remove_unknown_no_retry',
    'credential_probe_command_incomplete','credential_probe_not_qualified','credential_active_configuration_binding',
    'credential_probe_operation_must_be_unknown','credential_probe_clock_binding','credential_probe_mutated_quota_or_peer_file',
    'credential_probe_participant_changed','credential_probe_not_before_smoke_traffic'}


def credential_diagnostic(command):
    """Finite failure-only evidence; never export raw native output or keys."""
    result = native_failure_summary(command)
    raw = command.get('stdout')
    if type(raw) is str and len(raw) <= 4096:
        try:
            proof = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            proof = None
        if type(proof) is dict and proof.get('scope') == 'owned_epoch_trust_rotation':
            if proof.get('reason') == 'probe_input_or_dependency':
                result['input_or_dependency_failed'] = True
            for key in ('positive_before_code','positive_after_code','fatal_certificate_alert'):
                if type(proof.get(key)) is int and 0 <= proof[key] <= 255:
                    result[key] = proof[key]
            for key in ('old_chain_valid','old_key_matches','roots_differ','negative_server_chain',
                        'negative_server_pin_uri','old_certificate_sent','negative_h2'):
                if type(proof.get(key)) is bool:
                    result[key] = proof[key]
    return result


def valid_credential_diagnostic(value):
    if type(value) is not dict:
        return False
    bools = {'timed_out','native_exit_known','stdout_truncated','input_or_dependency_failed',
             'old_chain_valid','old_key_matches','roots_differ','negative_server_chain',
             'negative_server_pin_uri','old_certificate_sent','negative_h2'}
    codes = {'positive_before_code','positive_after_code','fatal_certificate_alert'}
    return bool(value) and all(
        (type(v) is bool if k in bools else
         type(v) is int and (-128 <= v <= 255 if k == 'return_code' else 0 <= v <= 255)
         if k in codes | {'return_code'} else False)
        for k,v in value.items())



def valid_guest_failure(value):
    if type(value) is not dict or not {'action','phase','error_kind','reason','native'} <= set(value) or not set(value) <= {'action','phase','error_kind','reason','native','credential_probe','supervisor'}:
        return False
    if not all(type(value[key]) is str for key in ('action','phase','error_kind','reason')):
        return False
    if (value['action'] not in ('preflight','initial','postboot','recover') or value['phase'] not in GUEST_PHASES or
            value['error_kind'] not in GUEST_ERROR_KINDS or value['reason'] not in GUEST_REASONS):
        return False
    if 'credential_probe' in value and not valid_credential_diagnostic(value['credential_probe']):
        return False
    if 'supervisor' in value and (type(value['supervisor']) is not dict or value['supervisor'].get('failure') is not None or
                                  not valid_recovery_diagnostic(value['supervisor'])):
        return False
    native = value['native']
    if type(native) is not dict or not set(native) <= {'return_code','native_exit_known','timed_out','stdout_truncated'}:
        return False
    return all((type(v) is int and -128 <= v <= 255) if k == 'return_code' else type(v) is bool
               for k,v in native.items())


def native_failure_summary(result):
    if type(result) is not dict:
        return {}
    return {key: result[key] for key in ('return_code','native_exit_known','timed_out','stdout_truncated')
            if key in result and ((type(result[key]) is int and -128 <= result[key] <= 255)
                if key == 'return_code' else type(result[key]) is bool)}


# Exact source-owned supervisor errors and LaunchError ordinal order. These are
# diagnostic observations only and never supply launch/closure acceptance.
SUPERVISOR_ERRORS = {'unobserved','conflicting','launch_unavailable','workload_failed',
    'recovery_blocked_unknown_or_unfenced','drain_blocked_unknown_or_unfenced',
    'runtime_owner_failed','host_anchor_open_failed','host_anchor_create_failed',
    'clock_qualification_failed','process_probe_failed','docker_qualification_failed',
    'launch_journal_failed','runtime_config_mount_missing','runtime_config_replace',
    'runtime_config_sync','runtime_config_directory_sync','runtime_config_temp',
    'runtime_config_bound','trace_incomplete','run_timeout_bound'}
LAUNCH_ERRORS = ('InvalidPlan','InvalidState','Busy','OwnerLost','StorageFailure','StorageUncertain',
    'CorruptJournal','RecoveryRequired','CapacityExceeded','CreateFailed','CreateUncertain','StartFailed',
    'StartUncertain','IdentityUnavailable','ReadinessFailed','ManifestFailed','FenceUnknown','NotFound','AllocationFailure')



READINESS_STAGES = {'Prepare','Ready','EnableAdapters','ForwardedBarrier','GateActivate'}
READINESS_PARTICIPANTS = {'authority','witness'} | {f'{role}{slot:02d}' for role in ('replica','adapter') for slot in range(8)}
# Finite source-owned labels from runtime/diagnostic_code.h. No exception text.
READINESS_CODES = set("none output_setup recorder_stopped admission_measurement_missing confirmed_forwarded_capacity offer_cancelled observation_output_failed output_finish unexpected_workload_failure trace_admission_measurement control_process_not_live control_peer_credentials control_peer_uid control_peer_pid absolute_runtime_root activate_phase activation_binding activation_process_proof adapter adapter_replica_binding admission_service arrival_ns artifact_byte_limit attempt_id authority authority_client authority_engine authority_identity authority_incarnation authority_service boot_uuid boottime_offset_nanoseconds boottime_offset_seconds budget_bytes capacity certificate_aggregate certificate_registry checksum64 clock_binding clock_failed clock_id clock_identity clock_qualification_failed command complete config_artifact_budget config_binding config_json config_keys config_leaf config_leaves config_number config_participant config_role config_route config_routes config_size config_string config_type config_version containers control_bind control_command control_connect control_delegation control_directory control_endpoint control_error control_peer control_process control_read control_receive control_request control_response control_send control_size control_socket control_unauthorized cost_units create_operation_id create_private_directory deadline_duration_ns delegation_binding delegation_directory delegation_epoch delegation_fd delegation_identity delegation_linux delegation_owner delegation_peer delegation_phase destination digest docker_qualification_failed docker_transport_failed domain_id domain_mismatch drain_blocked_unknown_or_unfenced drain_phase duplicate_endpoint duplicate_option epoch_id epoch_path error_code event event_capacity event_plan file_changed file_open_failed file_read_failed finished gate_create generated header healthy history_byte_cap history_close history_create history_directory history_file history_path history_snapshot history_sync history_write host_anchor_clock host_anchor_create_failed host_anchor_deadline_overflow host_anchor_open_failed host_anchor_stat_failed image incarnation incomplete index initial_claim_failed invalid_clock_id invalid_clock_offsets invalid_decimal invalid_file_metadata invalid_file_path invalid_plan_json invalid_role invalid_signed_decimal journal_binding journal_file journal_header_invalid journal_header_read journal_open launch_error launch_identity_failed launch_journal_failed launch_plan_required launch_unavailable leaf_certificate_files linux_required listen_address local_certificate_file local_principal_binding local_uri manifest_digest manifest_file manifest_invalid max_journal_bytes measured monotonic_offset_nanoseconds monotonic_offset_seconds mount_bound namespace_device namespace_inode nonroot_supervisor_required observation_file observer_pidns_device observer_pidns_inode offered_capacity offered_publish opaque_context operation_id option_value ordinal outcome owner participant participant_id plan_key_missing plan_keys plan_roster_bound plan_schema plan_string planned_bytes policy_binding policy_digest policy_digest_binding policy_file policy_load prepare_manifest_phase prepare_phase private_key_file probe_binding process_probe_failed producer producer_attach published_count read_only_mounts readiness_stage ready_phase recovery_blocked_unknown_or_unfenced replica replica_binding replica_incarnation replica_index replica_slot reserved_count role root_certificate_file routes rpc_listen run_phase run_start run_timeout_bound runtime_config_bound runtime_config_directory_sync runtime_config_mount_missing runtime_config_replace runtime_config_sync runtime_config_temp runtime_error runtime_exception runtime_owner_failed sample_adapter schema_version seal_checksum64 sealed self_manifest_binding self_process_binding self_stat_bound self_stat_invalid sequence server_credentials server_credentials_binding slot_bound slot_id source stage start_ns state status stop_phase successor_requires_recovery supervisor_pid supervisor_start_ticks supervisor_uid tenant_id timestamp_ns trace_ambiguous_route trace_attempt trace_context trace_cost_or_capacity trace_empty_partition trace_incomplete trace_line trace_number trace_order trace_route trace_schema trace_slot trace_stopped trusted_context trusted_current_clock_plan_required type unknown_option unsafe_private_directory upstream_address upstream_uri usage wall_clock_untrusted witness witness_client witness_delegation_required witness_genesis witness_journal witness_server witness_start witness_state workload_failed workload_start workload_trace_file".split())
AUTHORITY_DRAIN_REASONS = tuple(["None","EventPublicationFailure","VersionExhausted","EventReservationFailure","RequestFingerprintFailure","ValidateUnresolved","ValidateRejected","PermitMismatch","EligibilityAbortFailure","AllocationAbortFailure","StateImageMismatch","BucketMathIntegrityFailure","StateHashFailure","PayloadHashFailure","FingerprintFailure","PermitFingerprintMismatch","PrecommitAbortFailure","CommitNotApplied","WitnessCommitFailure","ReceiptMismatch","AfterAckEventFailure","AfterAckCancelled","AfterAckClockFailure","AfterAckDeadline","AfterAckGateClosed","ReconcileReceiptMissing","ReconcileReceiptMismatch","ReconcileUnexpectedReceipt","Unclassified","StateUnavailable","AfterAckEligibilityFailure","TimeoutResolutionFailure"])
READINESS_HEALTH = {'clock_healthy','wall_healthy','recorder_stopped','witness_healthy','engine_draining',
                    'workload_failed','connection_attempted','connection_prepared'}


def readiness_diagnostic(value):
    if type(value) is not dict:
        return None
    if 'launch_start_stage' in value:
        stages={'deadline','transport','http','exception'}
        if (set(value)!={'launch_start_stage','participant_role','code','request_possibly_sent'} or
                value['launch_start_stage'] not in stages or
                value['participant_role'] not in ('authority','witness','replica','adapter','unknown') or
                type(value['code']) is not int or type(value['request_possibly_sent']) is not bool):
            return None
        stage,code=value['launch_start_stage'],value['code']
        if not ((stage=='http' and 100<=code<=599) or
                (stage=='transport' and 0<=code<=12) or
                (stage in ('deadline','exception') and code==0)):
            return None
        return dict(value)
    result = {}
    if type(value.get('readiness_stage')) is str and value['readiness_stage'] in READINESS_STAGES:
        result['readiness_stage'] = value['readiness_stage']
    if type(value.get('control_error')) is str and value['control_error'] in READINESS_CODES:
        result['control_error'] = value['control_error']
    if not result:
        return None
    for key in ('error_code','failure_code','failure_detail'):
        if type(value.get(key)) is str and value[key] in READINESS_CODES:
            result[key] = value[key]
    if type(value.get('participant')) is str and value['participant'] in READINESS_PARTICIPANTS:
        result['participant'] = value['participant']
    for key in ('role','native_reason','native_disposition'):
        if type(value.get(key)) is int and 0 <= value[key] <= (3 if key == 'role' else 255):
            result[key] = value[key]
    for key in ('healthy','finished'):
        if type(value.get(key)) is bool:
            result[key] = value[key]
    health = value.get('health_flags')
    if type(health) is dict:
        clean = {key:health[key] for key in READINESS_HEALTH if type(health.get(key)) is bool}
        if clean:
            result['health_flags'] = clean
    authority = value.get('authority_drain')
    if type(authority) is dict:
        clean = {}
        code = authority.get('reason_code')
        if type(code) is int and 0 <= code < len(AUTHORITY_DRAIN_REASONS) and authority.get('reason') == AUTHORITY_DRAIN_REASONS[code]:
            clean.update(reason_code=code,reason=AUTHORITY_DRAIN_REASONS[code])
        if type(authority.get('witness_failure_present')) is bool:
            clean['witness_failure_present'] = authority['witness_failure_present']
        for key in ('witness_error','witness_commitment','witness_stage','before_send_250us','response_250us','after_response_250us'):
            if type(authority.get(key)) is int and 0 <= authority[key] <= 255:
                clean[key] = authority[key]
        if clean:
            result['authority_drain'] = clean
    witness = value.get('witness_drain')
    if type(witness) is dict:
        clean = {key:witness[key] for key in ('stage','error') if type(witness.get(key)) is int and 0 <= witness[key] <= 255}
        if clean:
            result['witness_drain'] = clean
    return result


def valid_readiness_diagnostics(value):
    return (type(value) is list and len(value) <= 8 and
            all(type(item) is dict and item == readiness_diagnostic(item) for item in value))


def recovery_diagnostic(result, failure=None):
    errors, launches = set(), set()
    readiness = []
    raw = result.get('stderr') if type(result) is dict else None
    if type(raw) is str and len(raw) <= 4096:
        for line in raw.splitlines()[:64]:
            if line.startswith('supervisor: '):
                code = line[len('supervisor: '):]
                if code in SUPERVISOR_ERRORS - {'unobserved','conflicting'}:
                    errors.add(code)
                continue
            try:
                value = json.loads(line)
            except (ValueError,TypeError,RecursionError):
                continue
            if (type(value) is dict and set(value) == {'launch_error'} and type(value['launch_error']) is int and
                    0 <= value['launch_error'] < len(LAUNCH_ERRORS)):
                launches.add(LAUNCH_ERRORS[value['launch_error']])
            observed = readiness_diagnostic(value)
            if observed is not None and observed not in readiness and len(readiness) < 8:
                readiness.append(observed)
    def single(values):
        return next(iter(values)) if len(values) == 1 else 'conflicting' if values else 'unobserved'
    return dict(native=native_failure_summary(result), failure=failure if valid_guest_failure(failure) else None,
                supervisor_error=single(errors), launch_error=single(launches), readiness=readiness)


def valid_recovery_diagnostic(value):
    return (type(value) is dict and set(value) == {'native','failure','supervisor_error','launch_error','readiness'} and
        valid_readiness_diagnostics(value['readiness']) and
        type(value['supervisor_error']) is str and value['supervisor_error'] in SUPERVISOR_ERRORS and
        type(value['launch_error']) is str and value['launch_error'] in (*LAUNCH_ERRORS,'unobserved','conflicting') and
        (value['failure'] is None or valid_guest_failure(value['failure'])) and
        type(value['native']) is dict and value['native'] == native_failure_summary(value['native']) and
        all(type(v) is int if k == 'return_code' else type(v) is bool for k,v in value['native'].items()))


def guest_failure(action, progress, error):
    kind = type(error).__name__
    reason = str(error)
    result = dict(action=action, phase=progress.get('phase') if progress.get('phase') in GUEST_PHASES else 'facts',
                error_kind=kind if kind in GUEST_ERROR_KINDS else 'UnexpectedError',
                reason=reason if reason in GUEST_REASONS else 'unclassified',
                native=native_failure_summary(progress.get('native')))
    for key, validator in (('credential_probe',valid_credential_diagnostic), ('supervisor',valid_recovery_diagnostic)):
        proof = getattr(error,key,None)
        if validator(proof):
            result[key] = proof
    return result


def wait_active_with_diagnostic(child, epoch, progress):
    try:
        return child.wait_active(epoch)
    except Exception as error:
        try:
            result = child.finish(timeout=5)
            progress['native'] = native_failure_summary(result)
            error.supervisor = recovery_diagnostic(result)
        except Exception:
            pass  # Diagnostics must not replace the original failure.
        raise


def rotation_trace(rows):
    """Dedicated VM successor window; retain all original smoke rows/ordinals."""
    need(type(rows) is list and len(rows) == 20 and all(type(row['arrival_ns']) is int and
         0 <= row['arrival_ns'] < 90_000_000_000 - ROTATION_WINDOW_NS for row in rows),
         'rotation_smoke_trace_bounds')
    return [{**row, 'arrival_ns': row['arrival_ns'] + ROTATION_WINDOW_NS} for row in rows]


def verify_credential_probe(probe, old_root, new_root, server_uri):
    need(type(probe) is dict and type(probe.get('schema_version')) is int and probe['schema_version'] == 1 and
         probe.get('scope') == 'owned_epoch_trust_rotation' and probe.get('verdict') == 'PASS',
         'credential_probe_not_qualified')
    for field in ('positive_before_code', 'positive_after_code'):
        need(type(probe.get(field)) is int and probe[field] == 3, 'credential_positive_not_authenticated_invalid')
    need(type(probe.get('fatal_certificate_alert')) is int and probe['fatal_certificate_alert'] in (42, 46, 48),
         'credential_rejection_not_certificate_alert')
    for field in ('old_chain_valid', 'old_key_matches', 'roots_differ', 'negative_server_chain',
                  'negative_server_pin_uri', 'old_certificate_sent', 'negative_h2'):
        need(probe.get(field) is True, 'credential_identity_evidence_missing')
    for field in ('old_root_sha256', 'new_root_sha256', 'server_leaf_sha256'):
        need(type(probe.get(field)) is str and re.fullmatch('[0-9a-f]{64}', probe[field]), 'credential_digest_invalid')
    need(probe['old_root_sha256'] == old_root and probe['new_root_sha256'] == new_root and
         old_root != new_root and probe.get('server_uri') == server_uri, 'credential_root_or_peer_binding')
    need(type(probe.get('started_ns')) is int and type(probe.get('finished_ns')) is int and
         0 < probe['started_ns'] <= probe['finished_ns'], 'credential_native_time_order')


def rotation_probe(runtime, faults, engine, build, output, initial, plan, root, child, facts):
    """Run bracketed native controls on the owned ACTIVE successor only."""
    active_path = root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json'
    active = faults.read_manifest(active_path, plan, 'ACTIVE')
    ids = faults.freeze_containers(engine, plan, active)
    adapter = json.loads((output/'configs/adapter00.json').read_text())
    replica = json.loads((output/'configs/replica00.json').read_text())
    policy = json.loads((output/'input/policy.json').read_text())
    old_policy = json.loads((initial/'input/policy.json').read_text())
    need(adapter['upstream_address'] == replica['listen_address'] and adapter['upstream_uri'] == replica['local_uri'] and
         policy['epoch_id'] == plan['epoch_id'] and runtime.digest(policy) == plan['policy_digest'] and
         runtime.canonical_clock(active['clock_identity']) == runtime.canonical_clock(facts['clock_identity']),
         'credential_active_configuration_binding')
    tenant = policy['tenants'][0]
    need(ROTATION_OPERATION not in {operation['operation_id'] for operation in tenant['operations']},
         'credential_probe_operation_must_be_unknown')
    new_pki, old_pki = output/'input/pki', initial/'input/pki'
    config = dict(target=replica['listen_address'], expected_server_uri=replica['local_uri'],
                  expected_server_certificate_file=str(new_pki/'replica00.pem'),
                  tenant_id=tenant['tenant_id'], operation_id=ROTATION_OPERATION,
                  epoch_id=plan['epoch_id'], policy_digest=plan['policy_digest'],
                  root_certificate_file=str(new_pki/'root.pem'), local_certificate_file=str(new_pki/'adapter00.pem'),
                  private_key_file=str(new_pki/'adapter00.key'), old_root_certificate_file=str(old_pki/'root.pem'),
                  old_certificate_file=str(old_pki/'adapter00.pem'), old_private_key_file=str(old_pki/'adapter00.key'))
    config_path = output/'credential-probe-private.json'
    persist(config_path, config)
    journal = root / ('epoch-' + plan['epoch_id']) / 'witness-journal.v1'
    def journal_prefix():
        private_file(journal)
        with journal.open('rb') as stream:
            value = stream.read(65537)
        need(0 < len(value) <= 65536, 'credential_pretraffic_journal_cap')
        return dict(bytes=len(value), sha256=hashlib.sha256(value).hexdigest())
    before = journal_prefix()
    leaf_sha = hashlib.sha256((new_pki/'replica00.pem').read_bytes()).hexdigest()
    started = time.monotonic_ns()
    command = runtime.checker_capture([str(build/TOOL_FILES['credential_rotation']), '--config', str(config_path)], timeout=10)
    finished = time.monotonic_ns()
    if not (type(command.get('return_code')) is int and command['return_code'] == 0 and command.get('timed_out') is False and
            command.get('stdout_truncated') is False and type(command.get('stdout')) is str and len(command['stdout']) <= 4096):
        error = FixtureError('credential_probe_command_incomplete')
        error.credential_probe = credential_diagnostic(command)
        raise error
    proof = json.loads(command['stdout'])
    verify_credential_probe(proof, old_policy['trust_root_sha256'], policy['trust_root_sha256'], replica['local_uri'])
    need(started <= proof['started_ns'] <= proof['finished_ns'] <= finished and finished-started <= 10_000_000_000,
         'credential_probe_clock_binding')
    need(journal_prefix() == before and hashlib.sha256((new_pki/'replica00.pem').read_bytes()).hexdigest() == leaf_sha,
         'credential_probe_mutated_quota_or_peer_file')
    current = faults.read_manifest(active_path, plan, 'ACTIVE')
    need(faults.freeze_containers(engine, plan, current) == ids, 'credential_probe_participant_changed')
    starts = [message for message in child.messages if message.get('status') == 'workload_start']
    need(len(starts) == 1 and starts[0].get('epoch') == plan['epoch_id'] and
         type(starts[0].get('start_ns')) is int and 0 < starts[0]['start_ns'] < 1 << 64 and
         finished < starts[0]['start_ns']+ROTATION_WINDOW_NS,
         'credential_probe_not_before_smoke_traffic')
    return dict(schema_version=1, verdict='PASS', scope='fenced_successor_trust_rotation',
                epoch_id=plan['epoch_id'], authority_incarnation=plan['authority_incarnation'], policy_digest=plan['policy_digest'],
                clock_identity=facts['clock_identity'], replica_container_id=ids['replica00'],
                probe_sha256=facts['tool_hashes']['credential_rotation'], source_revision=facts['source_revision'],
                image_id=facts['image_id'], old_root_sha256=old_policy['trust_root_sha256'],
                new_root_sha256=policy['trust_root_sha256'], server_uri=replica['local_uri'],
                server_pem_sha256=leaf_sha, journal_before=before, journal_after=before,
                workload_start_ns=starts[0]['start_ns'], first_arrival_ns=starts[0]['start_ns']+ROTATION_WINDOW_NS,
                capture_started_ns=started, capture_finished_ns=finished, native=proof)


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
    need(required.issubset(config) and set(config) <= required | {'expected_tool_hashes'}, 'fixture_fields_required')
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
    pins = config.get('expected_tool_hashes')
    if pins is None:
        raise FixtureUnavailable('external_native_tool_hash_pins_missing')
    need(type(pins) is dict and set(pins) == set(TOOL_FILES) and all(re.fullmatch('[0-9a-f]{64}', value) for value in pins.values()),
         'external_native_tool_hash_pins_invalid')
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
            line = pipe.readline(MAX_OUTPUT + 1)
            if not line:
                break
            if len(line) > MAX_OUTPUT or len(data) + len(line) > cap:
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
            if type(value) is dict and value.get('status') == 'fixture_blocked':
                raise FixtureUnavailable(value['reason'])
            if type(value) is dict and value.get('status') == 'fixture_failed':
                need(set(value) == {'status','diagnostic'} and valid_guest_failure(value['diagnostic']), 'guest_failure_projection_invalid')
                error = (FixtureUnavailable if value['diagnostic']['error_kind'] == 'FixtureUnavailable' else FixtureError)('guest_action_failed')
                error.guest_failure = value['diagnostic']
                raise error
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



def storage_backend(info):
    """Validate effective daemon state; never infer it from config files."""
    need(type(info) is dict and info.get('Driver') == 'overlay2', 'guest_docker_storage_driver_mismatch')
    rows = info.get('DriverStatus')
    need(type(rows) is list and len(rows) <= 128 and all(type(row) is list and len(row) == 2 and
         all(type(value) is str and len(value) <= 4096 for value in row) for row in rows),
         'guest_docker_storage_status_missing_or_malformed')
    need(not any(row[0] == 'driver-type' and row[1] == 'io.containerd.snapshotter.v1' for row in rows),
         'guest_docker_containerd_snapshotter_forbidden')
    return dict(driver='overlay2', containerd_snapshotter=False)


def require_storage_proof(facts):
    proof = facts.get('docker_storage')
    need(type(proof) is dict and set(proof) == {'driver', 'containerd_snapshotter'} and
         proof['driver'] == 'overlay2' and proof['containerd_snapshotter'] is False,
         'guest_effective_docker_storage_proof_missing_or_mismatched')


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
    effective_storage = storage_backend(info)
    need(info['ID'] == config['guest_daemon_id'] and info['DockerRootDir'] == config['guest_docker_root'], 'guest_daemon_binding_mismatch')
    build = Path(config['guest_workspace']) / config['build_relative']
    image_manifest = json.loads((Path(config['guest_workspace']) / config['image_manifest_relative']).read_text())
    image = image_manifest['image_id']
    need(image_manifest.get('source_commit') == config['source_revision'], 'image_source_commit_mismatch')
    tool_hashes = {}
    for name, filename in TOOL_FILES.items():
        expected = image_manifest.get('files_sha256', {}).get('tool:' + name)
        if not expected or not (build / filename).is_file():
            raise FixtureUnavailable('image_bound_native_tool_missing:' + name)
        metadata = (build / filename).lstat()
        need(stat.S_ISREG(metadata.st_mode) and 0 < metadata.st_size <= 256 * 1024 * 1024, 'native_tool_file_metadata')
        actual = hashlib.sha256((build / filename).read_bytes()).hexdigest()
        need(actual == expected, 'image_bound_native_tool_hash_mismatch:' + name)
        if name not in config.get('expected_tool_hashes', {}):
            raise FixtureUnavailable('external_native_tool_hash_pin_missing:' + name)
        need(actual == config['expected_tool_hashes'][name], 'external_native_tool_hash_mismatch:' + name)
        tool_hashes[name] = actual
    need(image == config['image_id'], 'guest_packaged_image_mismatch')
    code, image_observed = engine.request('GET', '/images/' + image + '/json')
    need(code == 200 and json.loads(image_observed)['Id'] == image, 'guest_image_identity_mismatch')
    sample = runtime._parse_clock_sample(runtime.checked([build / 'rateguard_clock_linux_smoke', '--child']))
    need(sample is not None, 'guest_native_clock_probe')
    clock = runtime.canonical_clock(dict(zip(runtime.CLOCK_KEYS, sample['identity_fields'])))
    need(clock['boot_uuid'] == boot, 'guest_native_boot_clock_mismatch')
    return dict(machine_id=machine, boot_uuid=boot, qemu_uuid=hardware, daemon_id=info['ID'],
                docker_root=info['DockerRootDir'], docker_storage=effective_storage, clock_identity=clock, source_revision=config['source_revision'],
                image_id=image, tool_hashes=tool_hashes, engine_api=version['ApiVersion']), engine, build


def anchors(root):
    result = {}
    for name in ('runtime-anchor.json', 'host-boot-anchor.json'):
        path = root / name
        value = path.lstat()
        need(stat.S_ISREG(value.st_mode) and value.st_uid == os.geteuid() and stat.S_IMODE(value.st_mode) == 0o600 and value.st_size <= 65536,
             'guest_native_anchor_missing_or_unsafe')
        result[name] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def prepare_persistent_supervisor(runtime,build,manifest,parent,output,command,source):
    # The old exact-CID registration is recovery evidence and must survive reboot.
    # Each fresh output owns one bounded registry; never reuse a preexisting path.
    registry=output/'supervisor-registry'
    runtime.private_dir(registry)
    return runtime.prepare_supervisor(build,manifest,parent,output,command,source,
                                      registry_dir=registry)


def reopen_old_supervisor(runtime, old, config):
    """Remove the exact terminal coordinator; this supplies no epoch fencing."""
    retained = old['supervisor_container']
    cid = retained['container_id']
    need(re.fullmatch('[0-9a-f]{64}', cid) and cid not in old['container_ids'].values(),
         'old_supervisor_must_be_outside_epoch_roster')
    registration = Path(guest_path(retained['registration']))
    manifest = Path(config['guest_workspace']) / config['image_manifest_relative']
    runner = runtime.reopen_supervisor(registration, manifest, config['source_revision'])
    need(runner.cid == cid, 'old_supervisor_registration_identity_mismatch')
    result = runner.cleanup(diagnostic_only=True)
    need(result.get('container_id') == cid and result.get('removed') is True and
         result.get('diagnostic_only') is True and result.get('epoch_fencing') == 'NOT_ATTESTED',
         'old_supervisor_terminal_removal_unknown')
    return result


def guest_main(action, config, progress=None):
    progress = {} if progress is None else progress
    progress['phase'] = 'facts'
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
        progress['phase'] = 'old_state'
        old = json.loads(state_path.read_text())
        current = dict(facts=facts, anchors=anchors(root), runtime_root=str(root))
        verify_reboot(old, current, config)
        progress['phase'] = 'old_inventory'
        old_states = {}
        for cid in old['container_ids'].values():
            code, observed = engine.inspect(cid)
            old_states[cid] = dict(http_status=code)
            if code == 200:
                need(observed['State']['Running'] is False and observed['RestartCount'] == 0 and
                     observed['HostConfig']['RestartPolicy']['Name'] == 'no' and observed['State']['Status'] in ('exited', 'dead'),
                     'old_container_restarted_or_not_terminal')
                old_states[cid].update(running=False, restart_count=0, restart_policy='no', terminal_status=observed['State']['Status'])
        current['old_container_observations'] = old_states
        current['events_before_recovery'] = engine.events(old['domain_id'], '0', event_until())
        if action == 'postboot':
            print(json.dumps(dict(status='fixture_postboot', observation=current)), flush=True)
            return 0
        progress['phase'] = 'old_supervisor'
        current['old_supervisor_cleanup'] = reopen_old_supervisor(runtime, old, config)
        persist(artifacts / 'old-supervisor-cleanup.json', current['old_supervisor_cleanup'])
    progress['phase'] = 'assembly'
    rows = runtime.schedule('smoke', 3, 20)
    if action != 'initial':
        rows = rotation_trace(rows)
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
    command = ['--runtime-root', str(root), '--engine-api', facts['engine_api'],
        '--docker-socket', '/var/run/docker.sock', '--observer-pidns-device', str(ns.st_dev),
        '--observer-pidns-inode', str(ns.st_ino), '--trace', str(trace), '--timeout-seconds', '100']
    command += ['--launch-plan', str(output / 'launch-plan.json')] if action == 'initial' else [
        '--recover', '--successor', str(output / 'launch-plan.json'), '--run-adapters']
    event_since = str(time.time_ns() // 1_000_000_000 - 1)
    progress['phase'] = 'supervisor_prepare'
    runner = prepare_persistent_supervisor(runtime,build,workspace / config['image_manifest_relative'],root.parent,
        output,command,config['source_revision'])
    supervisor_argv = runner.argv
    child = faults.Supervisor(supervisor_argv, runner=runner)
    if action == 'initial':
        progress['phase'] = 'initial_active'
        wait_active_with_diagnostic(child, plan['epoch_id'], progress)
        native = faults.read_manifest(root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json', plan, 'ACTIVE')
        ids = faults.freeze_containers(engine, plan, native)
        snapshot = dict(facts=facts, anchors=anchors(root), runtime_root=str(root), container_ids=ids,
                        epoch_id=plan['epoch_id'], authority_incarnation=plan['authority_incarnation'], domain_id=plan['domain_id'],
                        policy_digest=plan['policy_digest'], participants=native['participants'],
                        supervisor_container=dict(container_id=runner.cid, registration=str(runner.registration),
                            security_context=child.supervisor_observation, process=runner.record.get('process')),
                        manifest_binding=canonical_envelope(root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json', 'manifest'),
                        intent_binding=canonical_envelope(root / ('epoch-' + plan['epoch_id']) / 'intent.json', 'inventory'),
                        planned_roster=[{key: entry[key] for key in ('role', 'slot_id', 'participant_id', 'incarnation', 'create_operation_id')}
                                        for entry in plan['containers']],
                        events_before_reset=engine.events(plan['domain_id'], event_since, event_until()))
        snapshot['trust_root_sha256'] = json.loads((output/'input/policy.json').read_text())['trust_root_sha256']
        persist(state_path, snapshot)
        print(json.dumps(dict(status='fixture_active', snapshot=snapshot)), flush=True)
        # This idle native supervisor is interrupted only by the owned QMP reset.
        result = child.finish(timeout=600)
        persist(output / 'supervisor-result.json', result)
        persist(output / 'supervisor-cleanup.json', runner.cleanup(diagnostic_only=True))
        return 1
    try:
        progress['phase'] = 'successor_active'
        wait_active_with_diagnostic(child, plan['epoch_id'], progress)
        progress['phase'] = 'trust_rotation'
        current['trust_rotation'] = rotation_probe(runtime, faults, engine, build, output,
            artifacts/'initial', plan, root, child, facts)
    except runtime.DriverError as error:
        current['recovery_active_error'] = str(error)
        current['recovery_failure'] = guest_failure('recover', progress, error)
    except Exception as error:
        current['recovery_failure'] = guest_failure('recover', progress, error)
        current['trust_rotation'] = dict(verdict='UNKNOWN', reason='credential_probe_incomplete', error_type=type(error).__name__)
    progress['phase'] = 'supervisor_finish'
    result = child.finish(timeout=180)
    progress['native'] = native_failure_summary(result)
    persist(output / 'supervisor-result.json', result)
    current['recovery_diagnostic'] = recovery_diagnostic(result,current.get('recovery_failure'))
    current['recovery_return_code'] = result['return_code']
    current['recovery_native_exit_known'] = result.get('native_exit_known') is True
    if result.get('native_exit_known') is True and result['return_code'] == 0 and not result['stdout_truncated'] and not result['timed_out']:
        progress['phase'] = 'successor_manifest'
        new_manifest = faults.read_manifest(root / ('epoch-' + plan['epoch_id']) / 'manifest-store/manifest.json', plan, 'CLOSED')
        current.update(successor_epoch_id=plan['epoch_id'], successor_clock=plan['clock_identity'],
                       successor_phase=new_manifest['phase'], successor_authority_incarnation=plan['authority_incarnation'],
                       successor_participants=new_manifest['participants'], successor_policy_digest=plan['policy_digest'],
                       successor_trust_root_sha256=json.loads((output/'input/policy.json').read_text())['trust_root_sha256'])
    progress['phase'] = 'recovery_history'
    current['old_container_http_statuses'] = {cid: engine.inspect(cid)[0] for cid in old['container_ids'].values()}
    current['domain_inventory'] = [row['Id'] for row in engine.domain(old['domain_id'])]
    historical = json.loads((root / ('epoch-' + old['epoch_id']) / 'manifest-store/manifest.json').read_text())
    current['historical_manifest_phase_observed'] = historical['manifest']['phase']
    journal = root / 'launch-journal.v1'
    need(journal.stat().st_size <= 4 * 1024 * 1024, 'launch_journal_cap')
    current['launch_journal_sha256'] = hashlib.sha256(journal.read_bytes()).hexdigest()
    current['events_after_recovery'] = engine.events(old['domain_id'], '0', event_until())
    current['epoch_directories'] = sorted(path.name for path in root.iterdir() if path.name.startswith('epoch-'))
    progress['phase'] = 'recovery_inspector'
    inspector = runtime.checker_capture([str(build / TOOL_FILES['recovery_inspect']), '--runtime-root', str(root),
        '--domain', old['domain_id'], '--epoch', old['epoch_id']], timeout=30)
    persist(output / 'recovery-inspector-result.json', inspector)
    current['recovery_inspector'] = {key: inspector.get(key) for key in ('return_code', 'timed_out', 'stdout_truncated', 'stderr')}
    if inspector.get('return_code') == 0 and not inspector.get('stdout_truncated') and not inspector.get('timed_out'):
        current['recovery_close'] = json.loads(inspector['stdout'])
        sidecar = root / ('epoch-' + old['epoch_id']) / 'recovery-close.v1'
        need(sidecar.stat().st_size <= MAX_OUTPUT, 'native_close_sidecar_cap')
        current['recovery_close_artifact_sha256'] = hashlib.sha256(sidecar.read_bytes()).hexdigest()
    native_closed = (current.get('recovery_native_exit_known') is True and result['return_code'] == 0 and
        not result['stdout_truncated'] and not result['timed_out'] and current.get('successor_phase') == 'CLOSED' and
        all(code == 404 for code in current['old_container_http_statuses'].values()) and
        current['domain_inventory'] == [] and 'recovery_close' in current)
    progress['phase'] = 'supervisor_cleanup'
    current['recovery_supervisor_cleanup'] = runner.cleanup(diagnostic_only=not native_closed)
    persist(output / 'supervisor-cleanup.json', current['recovery_supervisor_cleanup'])
    progress['phase'] = 'observation'
    print(json.dumps(dict(status='fixture_recovered_observation', observation=current)), flush=True)
    return 0


def verify_reboot(before, after, config):
    old, new = before['facts'], after['facts']
    require_storage_proof(old)
    require_storage_proof(new)
    need(old['boot_uuid'] != new['boot_uuid'] and old['clock_identity']['boot_uuid'] != new['clock_identity']['boot_uuid'], 'actual_native_reboot_fact_missing')
    for key in ('machine_id', 'qemu_uuid', 'daemon_id', 'docker_root', 'docker_storage', 'source_revision', 'image_id', 'tool_hashes'):
        need(old[key] == new[key], 'reboot_binding_changed_' + key)
    need(new['machine_id'] == config['guest_machine_id'] and new['qemu_uuid'] == config['fixture_uuid'], 'reconnected_guest_not_fixture')
    need(before['anchors'] == after['anchors'] and before['runtime_root'] == after['runtime_root'] == config['guest_runtime_root'],
         'persistent_runtime_anchor_changed')


def event_until():
    now = time.time_ns()
    return f'{now // 1_000_000_000}.{now % 1_000_000_000:09d}'


def canonical_envelope(path, key):
    need(path.stat().st_size <= MAX_OUTPUT, 'native_envelope_cap')
    value = json.loads(path.read_text())
    need(set(value) == {key, 'sha256'}, 'native_envelope_keys')
    payload = value[key]
    need(hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest() == value['sha256'],
         'native_envelope_digest')
    return dict(sha256=value['sha256'], payload=payload)


def clock_fields(clock):
    keys = ('boot_uuid', 'namespace_device', 'namespace_inode', 'monotonic_offset_seconds',
            'monotonic_offset_nanoseconds', 'boottime_offset_seconds', 'boottime_offset_nanoseconds', 'clock_id')
    return [str(clock[key]) for key in keys]


def event_counts(events, allowed, domain):
    counts = Counter()
    positions = {}
    for index, event in enumerate(events):
        cid, action = event['Actor']['ID'], event['Action']
        need(cid in allowed and event.get('Type') == 'container', 'unexpected_lifecycle_actor')
        attributes = event['Actor'].get('Attributes', {})
        need(attributes.get('io.rateguard.domain') == domain, 'lifecycle_event_domain')
        need(action != 'restart', 'container_restarted')
        need(type(event.get('timeNano')) is int and event['timeNano'] > 0, 'lifecycle_event_native_timestamp')
        counts[cid, action] += 1
        positions[cid, action] = index
    return counts, positions


def validate_pre_events(before):
    ids = set(before['container_ids'].values())
    counts, positions = event_counts(before['events_before_reset'], ids, before['domain_id'])
    for cid in ids:
        need(counts[cid, 'create'] == counts[cid, 'start'] == 1 and
             not any(counts[cid, action] for action in ('die', 'destroy', 'restart')) and
             positions[cid, 'create'] < positions[cid, 'start'], 'incomplete_pre_reset_lifecycle')


def verify_native_close(before, after):
    envelope = after['recovery_close']
    need(set(envelope) == {'recovery_close', 'sha256'}, 'recovery_close_envelope')
    proof = envelope['recovery_close']
    need(set(proof) == {'schema_version', 'kind', 'bindings', 'closed_journal_revision', 'closed_journal_epochs',
         'closed_journal_sha256', 'clock_evidence', 'source_revision', 'executable_sha256', 'removal_evidence',
         'independent_inventory_verification'}, 'recovery_close_payload_keys')
    digest = hashlib.sha256(json.dumps(proof, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    need(digest == envelope['sha256'], 'recovery_close_digest')
    need(after['recovery_close_artifact_sha256'] == hashlib.sha256(json.dumps(envelope, sort_keys=True, separators=(',', ':')).encode()).hexdigest(),
         'recovery_close_inspector_sidecar_mismatch')
    need(proof['schema_version'] == 1 and proof['kind'] == 'derived_recovery_close' and
         proof['removal_evidence'] == 'durable_source_removed_transition_delete204_get404' and
         proof['independent_inventory_verification'] == 'required_not_attested_by_this_record', 'recovery_close_contract')
    need(proof['source_revision'] == before['facts']['source_revision'] and
         proof['executable_sha256'] == before['facts']['tool_hashes']['supervisor'], 'recovery_close_source_or_executable')
    for key in ('closed_journal_revision', 'closed_journal_epochs'):
        need(type(proof[key]) is str and re.fullmatch('[1-9][0-9]*', proof[key]) and int(proof[key]) < 1 << 64, 'recovery_close_journal_number')
    need(proof['closed_journal_epochs'] == '1' and re.fullmatch('[0-9a-f]{64}', proof['closed_journal_sha256']) and int(proof['closed_journal_sha256'], 16) > 0,
         'recovery_close_journal_prefix')
    bound = proof['bindings']
    for key in ('domain_id', 'epoch_id', 'authority_incarnation', 'policy_digest'):
        need(bound[key] == before[key], 'recovery_close_binding_' + key)
    need(bound['old_clock'] == clock_fields(before['facts']['clock_identity']), 'recovery_close_historical_clock')
    need(bound['intent_sha256'] == before['intent_binding']['sha256'], 'recovery_close_intent')
    original = before['manifest_binding']['payload']
    phases = {'PREPARED': 1, 'ACTIVE': 2, 'DRAINING': 3, 'CLOSED': 4}
    need(bound['manifest'] == dict(sha256=before['manifest_binding']['sha256'], phase=phases[original['phase']],
                                   generation=original['generation']) and
         after['historical_manifest_phase_observed'] == original['phase'], 'recovery_close_retained_manifest')
    need(re.fullmatch('[0-9a-f]{32}', bound['close_operation']) and int(bound['close_operation'], 16) > 0,
         'recovery_close_operation')
    for name in ('intent_binding', 'manifest_binding'):
        binding = before[name]
        need(hashlib.sha256(json.dumps(binding['payload'], sort_keys=True, separators=(',', ':')).encode()).hexdigest() == binding['sha256'],
             'host_retained_native_binding_digest')
    expected = {p['participant_id']: p for p in before['planned_roster']}
    actual = {p['participant']: p for p in bound['roster']}
    need(len(actual) == len(bound['roster']) and set(actual) == set(expected), 'recovery_close_roster')
    processes = {p['participant_id']: p for p in before['participants']}
    role = {'authority': 0, 'replica': 1, 'adapter': 2, 'witness': 3}
    for name, planned in expected.items():
        row, prior = actual[name], processes[name]
        need(row['role'] == role[planned['role']] and row['slot'] == planned['slot_id'] and
             row['incarnation'] == planned['incarnation'] and row['create_operation'] == planned['create_operation_id'] and
             row['container_id'] == before['container_ids'][name] and row['disposition'] == 'durable_removed' and
             row['record_phase'] == 8, 'recovery_close_exact_removed_identity')
        need(row['historical_process'] == dict(pid=prior['process']['pid'], start_ticks=prior['process']['pid_start_ticks'],
                                               clock=clock_fields(prior['clock_identity'])), 'recovery_close_historical_process')
    clock = proof['clock_evidence']
    need(clock['kind'] == 'verified_same_host_prior_boot' and
         clock['current_clock'] == clock_fields(after['facts']['clock_identity']) and
         clock['anchor_sha256'] == before['anchors']['host-boot-anchor.json'], 'recovery_close_native_boot_anchor')
    return envelope['sha256']


def verify_trust_rotation(before, after):
    proof = after['trust_rotation']
    facts = after['facts']
    need(type(proof.get('schema_version')) is int and proof['schema_version'] == 1 and
         proof.get('scope') == 'fenced_successor_trust_rotation' and
         proof.get('verdict') == 'PASS', 'native_trust_rotation_unqualified')
    for key, value in dict(epoch_id=after['successor_epoch_id'], authority_incarnation=after['successor_authority_incarnation'],
                           policy_digest=after['successor_policy_digest'], clock_identity=facts['clock_identity'],
                           source_revision=facts['source_revision'], image_id=facts['image_id'],
                           probe_sha256=facts['tool_hashes']['credential_rotation'],
                           old_root_sha256=before['trust_root_sha256'], new_root_sha256=after['successor_trust_root_sha256']).items():
        need(proof.get(key) == value, 'native_trust_rotation_binding_' + key)
    replicas = [row for row in after['successor_participants'] if row['participant_id'] == 'replica00' and
                row['role'] == 'REPLICA' and row['slot_id'] == 0]
    need(len(replicas) == 1 and proof.get('replica_container_id') == replicas[0]['process']['container_id'],
         'native_trust_rotation_actor_binding')
    server_uri = 'spiffe://rateguard.local/replica/0/' + replicas[0]['incarnation']
    need(proof.get('server_uri') == server_uri and type(proof.get('server_pem_sha256')) is str and
         re.fullmatch('[0-9a-f]{64}', proof['server_pem_sha256']), 'native_trust_rotation_peer_binding')
    verify_credential_probe(proof['native'], proof['old_root_sha256'], proof['new_root_sha256'], server_uri)
    journal = proof.get('journal_before')
    need(type(journal) is dict and set(journal) == {'bytes', 'sha256'} and
         type(journal['bytes']) is int and 0 < journal['bytes'] <= 65536 and
         type(journal['sha256']) is str and re.fullmatch('[0-9a-f]{64}', journal['sha256']) and
         proof.get('journal_after') == journal, 'native_trust_rotation_quota_journal_changed')
    for key in ('workload_start_ns', 'first_arrival_ns', 'capture_started_ns', 'capture_finished_ns'):
        need(type(proof.get(key)) is int and 0 < proof[key] < 1 << 64, 'native_trust_rotation_time_type')
    need(proof['first_arrival_ns'] == proof['workload_start_ns'] + ROTATION_WINDOW_NS and
         proof['capture_started_ns'] <= proof['native']['started_ns'] <= proof['native']['finished_ns'] <=
         proof['capture_finished_ns'] < proof['first_arrival_ns'] and
         proof['capture_finished_ns'] - proof['capture_started_ns'] <= 10_000_000_000,
         'native_trust_rotation_not_before_traffic')
    return proof


def assess(before, after, config, reset):
    need(reset.get('acknowledged') is True and reset.get('command') == 'system_reset' and reset.get('fixture_uuid') == config['fixture_uuid'],
         'owned_qmp_reset_fact_missing')
    verify_reboot(before, after, config)
    need(not after.get('cleanup_used', False), 'cleanup_cannot_supply_reboot_evidence')
    gaps = []
    pins = config.get('expected_tool_hashes', {})
    for name in TOOL_FILES:
        if name not in pins:
            gaps.append('external_native_tool_hash_pin_missing:' + name)
        elif before['facts'].get('tool_hashes', {}).get(name) != pins[name]:
            raise FixtureError('external_native_tool_hash_mismatch:' + name)
    for key, gap in (('recovery_close', 'native_recovery_close_export_unavailable'),
                     ('events_after_recovery', 'post_boot_daemon_lifecycle_unavailable'),
                     ('events_before_recovery', 'pre_recovery_daemon_lifecycle_unavailable')):
        if key not in after:
            gaps.append(gap)
    if 'events_before_reset' not in before:
        gaps.append('host_retained_pre_reset_lifecycle_unavailable')
    inspector = after.get('recovery_inspector', {})
    if type(inspector.get('return_code')) is not int or inspector.get('return_code') != 0 or inspector.get('timed_out') is not False or inspector.get('stdout_truncated') is not False:
        gaps.append('native_recovery_inspector_not_successful')
    if after.get('recovery_return_code') != 0 or after.get('successor_phase') != 'CLOSED':
        gaps.append('native_recovery_or_successor_not_closed')
    if type(after.get('trust_rotation')) is not dict or after['trust_rotation'].get('verdict') != 'PASS':
        gaps.append('native_trust_rotation_unavailable')
    for name in TOOL_FILES:
        if not before['facts'].get('tool_hashes', {}).get(name):
            gaps.append('image_bound_native_tool_missing:' + name)
    if gaps:
        result = dict(schema_version=1, verdict='UNKNOWN', scope='controlled_vm_reboot_lifecycle', blockers=gaps,
                    admission_history_verdict='UNKNOWN', continuous_quota_bound='NOT_CLAIMED', cleanup_used=False)
        if valid_recovery_diagnostic(after.get('recovery_diagnostic')):
            result['recovery_diagnostic'] = after['recovery_diagnostic']
        return result
    validate_pre_events(before)
    digest = verify_native_close(before, after)
    rotation = verify_trust_rotation(before, after)
    old_ids = set(before['container_ids'].values())
    states = after['old_container_observations']
    need(set(states) == old_ids and all(row == dict(http_status=200, running=False, restart_count=0, restart_policy='no',
             terminal_status=row.get('terminal_status')) and row.get('terminal_status') in ('exited', 'dead')
         for row in states.values()), 'old_container_terminal_inventory_incomplete_or_restarted')
    statuses = after['old_container_http_statuses']
    need(set(statuses) == old_ids and all(code == 404 for code in statuses.values()) and after['domain_inventory'] == [],
         'independent_old_cid_absence_or_domain_inventory')
    need(after['successor_epoch_id'] != before['epoch_id'] and after['successor_authority_incarnation'] != before['authority_incarnation'] and
         after['successor_clock'] == after['facts']['clock_identity'] and
         after['epoch_directories'] == sorted(['epoch-' + before['epoch_id'], 'epoch-' + after['successor_epoch_id']]), 'successor_not_fresh')
    old_roster = {p['participant_id']: p for p in before['participants']}
    new_roster = {p['participant_id']: p for p in after['successor_participants']}
    need(set(old_roster) == set(new_roster) and len(new_roster) == len(after['successor_participants']), 'successor_roster_changed')
    new_ids = {p['process']['container_id'] for p in new_roster.values()}
    need(len(new_ids) == len(old_ids) and not old_ids.intersection(new_ids), 'successor_container_identity_reused')
    for name, row in new_roster.items():
        need(row['role'] == old_roster[name]['role'] and row['slot_id'] == old_roster[name]['slot_id'] and
             row['incarnation'] != old_roster[name]['incarnation'] and
             clock_fields(row['clock_identity']) == clock_fields(after['facts']['clock_identity']), 'successor_participant_not_fresh')
    prefix = after['events_before_recovery']
    retained = after.get('host_retained_postboot_prefix')
    need(type(retained) is list and prefix[:len(retained)] == retained, 'host_retained_postboot_event_prefix_changed')
    need(after.get('host_retained_old_container_observations') == states, 'host_retained_terminal_inventory_changed')
    event_counts(prefix, old_ids, before['domain_id'])
    events = after['events_after_recovery']
    need(events[:len(prefix)] == prefix, 'post_boot_event_history_prefix_lost')
    counts, positions = event_counts(events, old_ids | new_ids, before['domain_id'])
    for cid in old_ids:
        need(counts[cid, 'destroy'] == 1 and not counts[cid, 'start'] and not counts[cid, 'create'], 'old_container_restarted_or_not_destroyed')
    for cid in new_ids:
        need(all(counts[cid, action] == 1 for action in ('create', 'start', 'die', 'destroy')) and
             positions[cid, 'create'] < positions[cid, 'start'] < positions[cid, 'die'] < positions[cid, 'destroy'] and
             positions[cid, 'create'] > max(positions[old, 'destroy'] for old in old_ids), 'successor_lifecycle_incomplete_or_reordered')
    return dict(schema_version=1, verdict='PASS', scope='controlled_vm_reboot_lifecycle', blockers=[],
                recovery_close_sha256=digest, durable_old_epoch_closed='native_recovery_close_verified',
                closed_journal_prefix={key: after['recovery_close']['recovery_close'][key] for key in
                    ('closed_journal_revision', 'closed_journal_epochs', 'closed_journal_sha256')},
                historical_manifest_phase_observed=after['historical_manifest_phase_observed'],
                termination_evidence=dict(kind='nativebootended', old_boot_uuid=before['facts']['boot_uuid'],
                                          new_boot_uuid=after['facts']['boot_uuid'], container_ids=sorted(old_ids)),
                trust_rotation=rotation,
                admission_history_verdict='UNKNOWN', continuous_quota_bound='NOT_CLAIMED', cleanup_used=False)


def collect(config, output):
    output.mkdir(mode=0o700, parents=True, exist_ok=False)
    qmp, session, report = None, None, dict(schema_version=1, verdict='UNKNOWN', scope='controlled_vm_reboot_observation', blockers=GAPS)
    try:
        report['phase']='preflight'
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
        report['phase']='initial_epoch'
        session = Session(ssh_command(config, 'initial'))
        before = session.message('fixture_active', timeout=180)['snapshot']
        need(before['facts']['machine_id'] != local_machine, 'guest_endpoint_is_this_host')
        validate_pre_events(before)
        persist(output / 'before-reset.json', before)
        report['phase']='reset'
        reset = qmp.reset()
        persist(output / 'owned-qmp-reset.json', reset)
        report['owned_reset'] = reset
        persist(output / 'interrupted-ssh.json', session.finish(timeout=30))
        session = None
        report['phase']='reconnect'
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
        report['phase']='verify_reboot'
        verify_reboot(before, after, config)
        persist(output / 'after-reset.json', after)
        report.update(old_boot_uuid=before['facts']['boot_uuid'], new_boot_uuid=after['facts']['boot_uuid'])
        report['phase']='recovery'
        recovery = Session(ssh_command(config, 'recover'))
        try:
            observation = recovery.message('fixture_recovered_observation', timeout=240)['observation']
        finally:
            result = recovery.finish(timeout=5)
            persist(output / 'recovery-ssh-result.json', result)
        need(result['return_code'] == 0 and not result['output_truncated'], 'guest_recovery_observation_failed')
        observation['host_retained_postboot_prefix'] = after['events_before_recovery']
        observation['host_retained_old_container_observations'] = after['old_container_observations']
        persist(output / 'recovery-observation.json', observation)
        report['phase']='assessment'
        report.update(assess(before, observation, config, reset))
        report['phase']='complete'
        report.update(source_revision=config['source_revision'], image_id=config['image_id'], fixture_uuid=config['fixture_uuid'],
                      old_epoch_id=before['epoch_id'], new_epoch_id=observation.get('successor_epoch_id'))
    except Exception as error:
        report.update(verdict='UNKNOWN' if isinstance(error, (FixtureUnavailable, FileNotFoundError)) else 'FAIL',
                      reason=str(error) if isinstance(error, FixtureError) else type(error).__name__, cleanup_used=False)
        if valid_guest_failure(getattr(error,'guest_failure',None)):
            report['guest_failure'] = error.guest_failure
        if report['verdict'] == 'UNKNOWN':
            report['blockers'] = [report['reason']]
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
        progress = {'phase':'facts'}
        try:
            return guest_main(args.guest_action, json.loads(base64.b64decode(args.fixture_json)), progress)
        except Exception as error:
            print(json.dumps(dict(status='fixture_failed', diagnostic=guest_failure(args.guest_action,progress,error))), flush=True)
            return 2 if isinstance(error,FixtureUnavailable) else 1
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
        if report['verdict'] == 'UNKNOWN':
            report['blockers'] = [report['reason']]
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 2 if report['verdict'] == 'UNKNOWN' else 1


if __name__ == '__main__':
    raise SystemExit(main())
