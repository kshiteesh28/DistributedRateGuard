#!/usr/bin/env python3
"""Aggregate retained synthetic observations; never qualifies a release."""
import argparse
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import stat
import zipfile
import zlib

MAX_ARCHIVE = 64 * 1024 * 1024
MAX_TOTAL = 1024 * 1024 * 1024
MAX_LINE = 16 * 1024
# This offline tool diagnoses the frozen 100k-attempt epochs; it is not the
# million-attempt qualification runner. Larger inputs fail without sampling.
MAX_ROWS = 100_000
MAX_META = 64 * 1024
MAX_ENTRIES = 4096
MAX_OUTPUT = 1024 * 1024
U64 = (1 << 64) - 1
DURATION = 50_000_000
BIN_NS = 100_000_000
HEX40 = re.compile(r'[0-9a-f]{40}')
EPOCH = re.compile(r'epoch-([0-9]{2})-n(1|3|8)')
OUTCOMES = frozenset(('ALLOW', 'LIMITED', 'INVALID', 'UNAUTHENTICATED',
                      'UNAVAILABLE', 'OVERLOADED', 'ERROR', 'TIMEOUT', 'CANCELLED'))
FROZEN_FIELDS = frozenset(('ordinal', 'arrival_ns', 'cost_units', 'replica_index',
                          'deadline_duration_ns', 'tenant_id', 'operation_id', 'measured'))
OBS_REQUIRED = frozenset(('ordinal', 'delivered', 'adapter_receipt_ns', 'terminal_ns',
                         'delivery_delay_ns', 'outcome', 'attempt_id', 'measurement'))
OBS_OPTIONAL = frozenset(('adapter_final_outcome', 'cancellation_ns'))


class Invalid(Exception):
    """Finite public error reason; never attach input contents or paths."""


def require(condition, reason):
    if not condition:
        raise Invalid(reason)


def integer(value, maximum=U64):
    return type(value) is int and 0 <= value <= maximum


def quantiles(values):
    if not values:
        return None
    ordered = sorted(values)
    return {'samples': len(ordered), 'p50_ns': ordered[(len(ordered) * 50 + 99) // 100 - 1],
            'p99_ns': ordered[(len(ordered) * 99 + 99) // 100 - 1],
            'min_ns': ordered[0], 'max_ns': ordered[-1]}


def metadata(archive, info):
    require(info.file_size <= MAX_META, 'metadata_cap')
    value = json.loads(archive.read(info).decode('utf-8'))
    require(type(value) is dict, 'metadata_shape')
    return value


def rows(archive, info):
    with archive.open(info) as stream:
        count = 0
        while True:
            line = stream.readline(MAX_LINE + 1)
            if not line:
                return
            require(len(line) <= MAX_LINE and line.endswith(b'\n'), 'ndjson_line')
            count += 1
            require(count <= MAX_ROWS, 'row_cap')
            value = json.loads(line.decode('utf-8'))
            require(type(value) is dict, 'row_shape')
            yield value


def starts_from_report(report):
    if report.get('stdout_truncated') is not False:
        return None, None
    text = report.get('stdout')
    if type(text) is not str:
        return None, None
    require(len(text.encode('utf-8')) <= MAX_META, 'stdout_cap')
    starts = []
    start_epochs = []
    active = []
    start_index = active_index = None
    for index, line in enumerate(text.splitlines()):
        if not line:
            continue
        try:
            value = json.loads(line)
        except ValueError:
            # A non-JSON native message cannot establish a start timestamp.
            continue
        if type(value) is dict and value.get('status') == 'workload_start':
            require(integer(value.get('start_ns')) and value['start_ns'] > 0, 'start_timestamp')
            starts.append(value['start_ns'])
            require(type(value.get('epoch')) is str and
                    re.fullmatch('[0-9a-f]{32}', value['epoch']) and value['epoch'] != '0' * 32,
                    'start_epoch')
            start_epochs.append(value['epoch'])
            start_index = index
        if type(value) is dict and value.get('status') == 'active':
            require(type(value.get('epoch')) is str and
                    re.fullmatch('[0-9a-f]{32}', value['epoch']) and value['epoch'] != '0' * 32,
                    'active_epoch')
            active.append(value['epoch'])
            active_index = index
    require(len(starts) <= 1, 'duplicate_start')
    require(len(active) <= 1, 'duplicate_active')
    if starts and active:
        require(active_index < start_index, 'start_before_active')
        require(start_epochs[0] == active[0], 'start_epoch_mismatch')
    return (starts[0], active[0]) if starts and active else (None, None)


def first_header(archive, info):
    with archive.open(info) as stream:
        line = stream.readline(MAX_LINE + 1)
    if not line:
        return None
    require(len(line) <= MAX_LINE and line.endswith(b'\n'), 'history_header_line')
    value = json.loads(line.decode('utf-8'))
    require(type(value) is dict and value.get('type') == 'header', 'history_header_shape')
    return value


def analyze_epoch(archive, files, prefix, epoch_index, replicas):
    trace = []
    for row in rows(archive, files[prefix + '/frozen.jsonl']):
        require(set(row) == FROZEN_FIELDS, 'frozen_fields')
        require(integer(row['ordinal'], MAX_ROWS - 1) and row['ordinal'] == len(trace), 'frozen_order')
        require(integer(row['arrival_ns'], 89_999_999_999) and
                (not trace or row['arrival_ns'] >= trace[-1]['arrival_ns']), 'frozen_time')
        require(row['deadline_duration_ns'] == DURATION and type(row['deadline_duration_ns']) is int,
                'frozen_deadline')
        require(integer(row['replica_index'], replicas - 1) and integer(row['cost_units']) and
                row['cost_units'] > 0 and type(row['measured']) is bool, 'frozen_values')
        require(all(type(row[k]) is str and 0 < len(row[k]) <= 256
                    for k in ('tenant_id', 'operation_id')), 'frozen_identity')
        trace.append(row)
    missing = []
    if not trace:
        missing.append('empty_frozen_trace')
    report_info = files.get(prefix + '/supervisor-result.json')
    start, active_epoch = starts_from_report(metadata(archive, report_info)) if report_info else (None, None)
    if start is None:
        missing.append('workload_start_unavailable')
    if start is not None:
        require(start <= U64 - 90_050_000_000, 'start_overflow')
    seen = set()
    seen_attempts = set()
    observations = []
    for slot in range(replicas):
        history_info = files.get(prefix + '/histories/adapter%02d/events.ndjson' % slot)
        header = first_header(archive, history_info) if history_info else None
        if header is None:
            missing.append('history_epoch_binding_unavailable')
        elif active_epoch is not None:
            require(header.get('epoch_id') == active_epoch, 'history_epoch_mismatch')
        info = files.get(prefix + '/histories/adapter%02d/observations.ndjson' % slot)
        if info is None:
            missing.append('adapter_observations_missing')
            continue
        for row in rows(archive, info):
            require(type(row.get('delivered')) is bool and integer(row.get('ordinal'), len(trace) - 1),
                    'observation_inventory')
            ordinal = row['ordinal']
            require(ordinal not in seen, 'duplicate_ordinal')
            require(trace[ordinal]['replica_index'] == slot, 'wrong_adapter_slot')
            seen.add(ordinal)
            if not row['delivered']:
                require(set(row) == {'ordinal', 'delivered'}, 'missed_fields')
                observations.append(row)
                continue
            require(OBS_REQUIRED <= set(row) <= OBS_REQUIRED | OBS_OPTIONAL, 'observation_fields')
            require(all(integer(row.get(k)) for k in
                        ('adapter_receipt_ns', 'terminal_ns', 'delivery_delay_ns')), 'observation_timestamp')
            require(row['terminal_ns'] >= row['adapter_receipt_ns'] and
                    row['delivery_delay_ns'] < DURATION, 'observation_order')
            require(row['outcome'] in OUTCOMES and row['measurement'] in
                    ('first_terminal_admission_v1', 'post_handle_v1'), 'observation_semantics')
            require(type(row['attempt_id']) is str and re.fullmatch('[0-9a-f]{32}', row['attempt_id']) and
                    row['attempt_id'] != '0' * 32, 'attempt_identity')
            require(row['attempt_id'] not in seen_attempts, 'duplicate_attempt_identity')
            seen_attempts.add(row['attempt_id'])
            if 'cancellation_ns' in row:
                require(integer(row['cancellation_ns']), 'cancellation_timestamp')
            if 'adapter_final_outcome' in row:
                require(type(row['adapter_final_outcome']) is str and
                        len(row['adapter_final_outcome']) <= 32, 'final_outcome_shape')
            if start is not None:
                require(row['adapter_receipt_ns'] >= start + trace[ordinal]['arrival_ns'],
                        'receipt_before_scheduled')
                require(row['delivery_delay_ns'] <= row['adapter_receipt_ns'] -
                        (start + trace[ordinal]['arrival_ns']), 'dispatch_after_receipt')
            observations.append(row)
            require(len(observations) <= MAX_ROWS, 'observation_cap')
    if len(seen) != len(trace):
        missing.append('observation_inventory_incomplete')
    delivered = [r for r in observations if r['delivered']]
    exact = [r for r in delivered if r['measurement'] == 'first_terminal_admission_v1']
    if len(exact) != len(delivered):
        missing.append('legacy_terminal_measurement')
    counts = {outcome: sum(r['outcome'] == outcome for r in delivered) for outcome in sorted(OUTCOMES)}
    samples = {'worker_dispatch_delay': [], 'receipt_lateness': [], 'terminal_service': [], 'remaining_budget': []}
    bins = {}
    bin_samples = {}
    outcome_samples = {outcome: {'receipt_lateness': [], 'terminal_service': []}
                       for outcome in sorted(OUTCOMES)}
    by_deadline = 0
    for row in trace:
        index = row['arrival_ns'] // BIN_NS
        bucket = bins.setdefault(index, {'offered_bin_index': index, 'scheduled': 0,
            'observed': 0, 'delivered': 0, 'missed': 0, 'allow': 0, 'limited': 0, 'errors': 0})
        bucket['scheduled'] += 1
    for row in exact:
        if start is None:
            continue
        scheduled = start + trace[row['ordinal']]['arrival_ns']
        receipt, terminal = row['adapter_receipt_ns'], row['terminal_ns']
        deadline = scheduled + DURATION
        samples['worker_dispatch_delay'].append(row['delivery_delay_ns'])
        samples['receipt_lateness'].append(receipt - scheduled)
        samples['terminal_service'].append(terminal - receipt)
        samples['remaining_budget'].append(deadline - receipt)
        index = trace[row['ordinal']]['arrival_ns'] // BIN_NS
        measurements = bin_samples.setdefault(index, {'worker_dispatch_delay': [], 'receipt_lateness': [],
                                                       'terminal_service': []})
        measurements['worker_dispatch_delay'].append(row['delivery_delay_ns'])
        measurements['receipt_lateness'].append(receipt - scheduled)
        measurements['terminal_service'].append(terminal - receipt)
        outcome_samples[row['outcome']]['receipt_lateness'].append(receipt - scheduled)
        outcome_samples[row['outcome']]['terminal_service'].append(terminal - receipt)
        if row['outcome'] in ('ALLOW', 'LIMITED') and terminal <= deadline:
            by_deadline += 1
    for row in observations:
        index = trace[row['ordinal']]['arrival_ns'] // BIN_NS
        bucket = bins[index]
        bucket['observed'] += 1
        if row['delivered']:
            bucket['delivered'] += 1
            bucket['allow' if row['outcome'] == 'ALLOW' else
                   'limited' if row['outcome'] == 'LIMITED' else 'errors'] += 1
        else:
            bucket['missed'] += 1
    for index, bucket in bins.items():
        bucket['missing'] = bucket['scheduled'] - bucket['observed']
        bucket['integer_quantiles'] = {name: quantiles(values) for name, values in
                                       bin_samples.get(index, {}).items()}
    return {'epoch_index': epoch_index, 'replicas': replicas,
            'status': 'UNKNOWN' if missing else 'OBSERVED', 'limitations': sorted(set(missing)),
            'scheduled_attempts': len(trace), 'observed_attempts': len(seen),
            'missing_attempts': len(trace) - len(seen), 'delivered': len(delivered),
            'missed': len(observations) - len(delivered), 'outcomes': counts,
            'observed_exact_terminal_samples': len(exact) if start is not None else 0,
            'observed_quota_terminals_by_original_deadline': by_deadline if start is not None and exact else None,
            'numerator_scope': 'observed_exact_samples_only_not_a_release_gate',
            'worker_dispatch_delay_scope': 'producer_scheduling_plus_worker_queue_not_isolated_generator_delay',
            'latency_scope': 'first_terminal_admission_v1_only',
            'integer_quantiles': {k: quantiles(v) for k, v in samples.items()},
            'quantiles_by_outcome': {outcome: {k: quantiles(v) for k, v in values.items()}
                                    for outcome, values in outcome_samples.items()},
            'bin_width_ns': BIN_NS, 'offered_bins': [bins[k] for k in sorted(bins)]}


def analyze(data, expected_sha256):
    output = {'schema_version': 1, 'diagnostic_only': True,
              'release_acceptance': 'NOT_EVALUATED', 'status': 'UNKNOWN', 'epochs': [],
              'max_attempts_per_epoch': MAX_ROWS,
              'timestamp_association': 'artifact_epoch_prefix_and_active_history_headers_only',
              'clock_and_history_safety_validation': 'NOT_EVALUATED'}
    try:
        require(type(expected_sha256) is str and re.fullmatch('[0-9a-f]{64}', expected_sha256), 'digest_format')
        require(len(data) <= MAX_ARCHIVE, 'archive_cap')
        digest = hashlib.sha256(data).hexdigest()
        require(digest == expected_sha256, 'digest_mismatch')
        output['artifact_sha256'] = digest
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = archive.infolist()
            require(len(entries) <= MAX_ENTRIES, 'entry_cap')
            require(sum(i.file_size for i in entries) <= MAX_TOTAL, 'uncompressed_cap')
            files = {}
            normalized_names = set()
            for info in entries:
                name = info.filename
                require(not name.startswith('/') and '\\' not in name and
                        '..' not in PurePosixPath(name).parts and '\x00' not in name, 'unsafe_zip_path')
                normalized = name[:-1] if name.endswith('/') else name
                require(bool(normalized) and str(PurePosixPath(normalized)) == normalized,
                        'noncanonical_zip_path')
                require(normalized not in normalized_names, 'duplicate_zip_entry')
                normalized_names.add(normalized)
                require(not stat.S_ISLNK(info.external_attr >> 16), 'zip_link')
                file_type = stat.S_IFMT(info.external_attr >> 16)
                require(file_type in (0, stat.S_IFDIR if info.is_dir() else stat.S_IFREG), 'zip_special_file')
                require(not info.flag_bits & 1, 'zip_encrypted')
                require(name not in files, 'duplicate_zip_entry')
                files[name] = info
            sources = [info for name, info in files.items() if name == 'runtime-image.json' or
                       name.endswith('/runtime-image.json')]
            require(len(sources) <= 1, 'duplicate_image_manifest')
            if sources:
                source = metadata(archive, sources[0]).get('source_commit')
                require(type(source) is str and HEX40.fullmatch(source), 'image_source')
                output['observed_image_source_commit'] = source
            build_manifests = [info for name, info in files.items() if name == 'build-manifest.json' or
                               name.endswith('/build-manifest.json')]
            require(len(build_manifests) <= 1, 'duplicate_build_manifest')
            build_source_bound = False
            if build_manifests:
                source = metadata(archive, build_manifests[0]).get('source')
                require(type(source) is dict, 'build_source_shape')
                commit, github_sha = source.get('git_commit'), source.get('github_sha')
                require(type(commit) is str and HEX40.fullmatch(commit), 'build_source_commit')
                if github_sha is not None:
                    require(type(github_sha) is str and HEX40.fullmatch(github_sha) and
                            commit == github_sha, 'build_source_mismatch')
                output['observed_build_source_commit'] = commit
                if sources:
                    require(commit == output['observed_image_source_commit'], 'image_build_source_mismatch')
                    build_source_bound = True
            prefixes = []
            for name in files:
                if name.endswith('/frozen.jsonl'):
                    prefix = name[:-len('/frozen.jsonl')]
                    match = EPOCH.fullmatch(PurePosixPath(prefix).name)
                    if match:
                        prefixes.append((prefix, int(match[1]), int(match[2])))
            require(len(prefixes) <= 12, 'epoch_cap')
            output['epochs'] = [analyze_epoch(archive, files, *epoch) for epoch in sorted(prefixes)]
            output['status'] = ('OBSERVED' if build_source_bound and prefixes and all(
                e['status'] == 'OBSERVED' for e in output['epochs']) else 'UNKNOWN')
            output['limitations'] = ([] if sources else ['image_source_unavailable']) + (
                [] if prefixes else ['frozen_epoch_unavailable']) + (
                [] if build_source_bound else ['image_build_source_binding_unavailable'])
            require(len(json.dumps(output, sort_keys=True).encode('utf-8')) <= MAX_OUTPUT, 'output_cap')
    except Invalid as error:
        output.update(status='ERROR', reason=str(error), epochs=[])
    except (ValueError, UnicodeError, KeyError, TypeError, OverflowError,
            zipfile.BadZipFile, RuntimeError, OSError, zlib.error):
        output.update(status='ERROR', reason='malformed_artifact', epochs=[])
    return output


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--artifact', type=Path, required=True)
    parser.add_argument('--expected-sha256', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    try:
        with args.artifact.open('rb') as stream:
            data = stream.read(MAX_ARCHIVE + 1)
        result = analyze(data, args.expected_sha256)
    except OSError:
        result = {'schema_version': 1, 'diagnostic_only': True, 'release_acceptance': 'NOT_EVALUATED',
                  'status': 'ERROR', 'reason': 'artifact_unreadable', 'epochs': []}
    args.output.write_text(json.dumps(result, sort_keys=True) + '\n')
    print(json.dumps(result, sort_keys=True))
    return 1 if result['status'] == 'ERROR' else 0


if __name__ == '__main__':
    raise SystemExit(main())
