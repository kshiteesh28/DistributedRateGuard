#!/usr/bin/env python3
"""Read one immutable retained artifact; no build, service or acceptance claim."""
import argparse
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import zipfile

SOURCE = 'de95e1f788e1c947e98f7faf3d8d0d505106ec4a'
RUN = 49197353613
ARTIFACT = 16710808066
DIGEST = '54fc01e523e4729e7f202c1a2744946d9b27f11dc1fe2810c7d1f743bfa01bb9'
REPOSITORY = 'kshiteesh28/DistributedRateGuard'
MAX_ZIP = 32 << 20
MAX_TOTAL = 1 << 30
MAX_LINE = 16384


def need(value):
    if not value:
        raise ValueError('counterexample_input_rejected')


def uint(value):
    need(type(value) is int and 0 <= value < 1 << 64)
    return value


def fixed(value, width):
    need(type(value) is str and re.fullmatch('[0-9a-f]{%d}' % width, value))
    return value


def download():
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args):
            return None
    need(os.environ['GH_REPOSITORY'] == REPOSITORY)
    url = 'https://api.github.com/repos/' + REPOSITORY + '/actions/artifacts/' + str(ARTIFACT) + '/zip'
    request = urllib.request.Request(url, headers={'Authorization': 'Bearer ' + os.environ['GH_TOKEN'],
        'Accept': 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28'})
    try:
        response = urllib.request.build_opener(NoRedirect()).open(request, timeout=30)
    except urllib.error.HTTPError as error:
        need(error.code in (301, 302, 303, 307, 308))
        location = error.headers['Location']
        target = urllib.parse.urlparse(location)
        need(target.scheme == 'https' and target.hostname and
             (target.hostname.endswith('.blob.core.windows.net') or
              target.hostname.endswith('.actions.githubusercontent.com')))
        # Do not forward the GitHub token to artifact storage.
        response = urllib.request.urlopen(location, timeout=30)
    data = bytearray()
    with response:
        while True:
            chunk = response.read(65536)
            if not chunk:
                break
            data.extend(chunk)
            need(len(data) <= MAX_ZIP)
    need(hashlib.sha256(data).hexdigest() == DIGEST)
    return data


def select(data, source_root):
    spec = importlib.util.spec_from_file_location('pinned_history_checker', source_root/'tools/runtime_history/check.py')
    checker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(checker)
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        need(len(archive.infolist()) <= 4096)
        names = [entry.filename for entry in archive.infolist()]
        need(len(names) == len(set(names)))
        prefixes = ('build/diagnostic-stress/epoch-00-n1/', 'diagnostic-stress/epoch-00-n1/')
        matches = [prefix for prefix in prefixes if prefix+'acceptance-manifest.json' in names]
        need(len(matches) == 1)
        prefix = matches[0]
        selected = ['acceptance-manifest.json', 'launch-plan.json', 'closed-manifest.json',
                    'frozen.jsonl', 'observations.ndjson', 'witness-journal.v1',
                    'histories/authority/events.ndjson', 'histories/replica00/events.ndjson',
                    'histories/adapter00/events.ndjson']
        need(sum(archive.getinfo(prefix+name).file_size for name in selected) <= MAX_TOTAL)
        def raw(name, cap=128 << 20):
            entry = archive.getinfo(prefix+name)
            need(not entry.is_dir() and 0 <= entry.file_size <= cap)
            return archive.read(entry)
        manifest = json.loads(raw('acceptance-manifest.json'))
        plan = json.loads(raw('launch-plan.json'))
        closed = json.loads(raw('closed-manifest.json'))
        need(closed['manifest']['phase'] == 'CLOSED' and plan['epoch_id'] == manifest['epoch_id'] == closed['manifest']['epoch_id'])
        fixed(manifest['epoch_id'], 32)
        attempts = manifest['attempts']
        need(type(attempts) is list and 0 < len(attempts) <= 100000)
        by_id = {fixed(row['attempt_id'], 32): row for row in attempts}
        need(len(by_id) == len(attempts))
        with tempfile.TemporaryDirectory(prefix='rg-deadline-counterexample-') as temp:
            journal = Path(temp)/'witness-journal.v1'
            journal.write_bytes(raw('witness-journal.v1', 256 << 20))
            genesis, commits = checker.read_journal(journal, manifest)
        bad = next((commit for commit in commits if uint(commit['commit_ns']) >= uint(by_id[commit['attempt_id']]['deadline_ns'])), None)
        result = dict(schema_version=1, diagnostic_only=True, release_acceptance='NOT_EVALUATED',
                      scope='retained_original_deadline_counterexample', source_commit=SOURCE,
                      run_id=RUN, artifact_id=ARTIFACT, artifact_sha256=DIGEST,
                      attempt_count=len(attempts), journal_transition_count=len(commits),
                      violation_found=bad is not None)
        if bad is None:
            return result
        aid = fixed(bad['attempt_id'], 32)
        original = by_id[aid]
        ordinal = next(index for index, row in enumerate(attempts) if row['attempt_id'] == aid)
        frozen = []
        for line in raw('frozen.jsonl').splitlines():
            need(len(line) <= MAX_LINE)
            frozen.append(json.loads(line))
        need(len(frozen) == len(attempts))
        row = frozen[ordinal]
        need(uint(row['ordinal']) == ordinal and row['tenant_id'] == original['tenant_id'] and
             row['operation_id'] == original['operation_id'] and row['replica_index'] == original['replica_index'])
        scheduled_arrival = uint(row['arrival_ns'])
        duration = uint(row['deadline_duration_ns'])
        deadline = uint(original['deadline_ns'])
        need(duration == 50_000_000 and deadline >= scheduled_arrival+duration)
        start = deadline-scheduled_arrival-duration
        # All immutable attempts must share exactly the runtime's scheduled origin.
        need(all(uint(attempt['deadline_ns']) == start+uint(planned['arrival_ns'])+uint(planned['deadline_duration_ns'])
                 for attempt, planned in zip(attempts, frozen)))
        summary_names = [name for name in ('first-cause-diagnostic.json', 'build/first-cause-diagnostic.json') if name in names]
        need(len(summary_names) == 1)
        entry = archive.getinfo(summary_names[0])
        need(0 < entry.file_size <= 4 << 20)
        summary = json.loads(archive.read(entry))
        need(summary['campaign']['source_commit'] == SOURCE)
        supervisors = [report['evidence'] for report in summary['reports'] if report.get('path') ==
                       'build/diagnostic-stress/epoch-00-n1/supervisor-result.json']
        need(len(supervisors) == 1)
        supervisor = supervisors[0]
        need(supervisor['native_exit_known'] is True and supervisor['return_code'] == 0 and
             supervisor['stdout_truncated'] is False and len(supervisor['stdout']) <= 65536)
        starts = []
        for line in supervisor['stdout'].splitlines():
            if line.startswith('{'):
                marker = json.loads(line)
                if marker.get('status') == 'workload_start' and marker.get('epoch') == manifest['epoch_id']:
                    starts.append(uint(marker['start_ns']))
        need(starts == [start])
        events = {}
        for name in selected[-3:]:
            for line in raw(name, 512 << 20).splitlines():
                need(len(line) <= MAX_LINE)
                event = json.loads(line)
                if event.get('type') == 'event' and event.get('attempt_id') == aid:
                    stage = uint(event['stage'])
                    need(1 <= stage <= 6 and stage not in events)
                    events[stage] = uint(event['timestamp_ns'])
        observed = None
        for line in raw('observations.ndjson').splitlines():
            need(len(line) <= MAX_LINE)
            observation = json.loads(line)
            if observation.get('ordinal') == ordinal:
                need(observed is None)
                observed = observation
        need(observed and observed['delivered'] is True and observed['attempt_id'] == aid)
        facts = dict(attempt_id=aid, ordinal=ordinal, epoch_id=manifest['epoch_id'],
                     workload_start_ns=start, scheduled_arrival_ns=scheduled_arrival,
                     scheduled_absolute_ns=start+scheduled_arrival, original_deadline_ns=deadline,
                     original_deadline_duration_ns=duration, journal_genesis_ns=uint(genesis),
                     journal_commit_ns=uint(bad['commit_ns']), journal_version=uint(bad['version']),
                     journal_outcome=uint(bad['outcome']), journal_cost_units=uint(bad['cost_units']),
                     charged_units=uint(bad['cost_units']) if bad['outcome'] == 1 else 0,
                     commit_past_original_deadline_ns=uint(bad['commit_ns'])-deadline,
                     adapter_receipt_ns=uint(observed['adapter_receipt_ns']),
                     terminal_ns=uint(observed['terminal_ns']),
                     delivery_delay_ns=uint(observed['delivery_delay_ns']))
        for stage, label in ((1,'offered_ns'),(2,'authority_event_ns'),(3,'replica_responded_ns'),
                             (4,'adapter_received_ns'),(5,'forwarded_ns'),(6,'completed_ns')):
            facts[label] = events.get(stage)
        result['first_counterexample'] = facts
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source-root', required=True, type=Path)
    args = parser.parse_args()
    try:
        result = select(download(), args.source_root.resolve(strict=True))
    except Exception:
        # No raw paths, payloads, keys, URLs or network diagnostics in output.
        result = dict(schema_version=1, diagnostic_only=True, release_acceptance='NOT_EVALUATED',
                      scope='retained_original_deadline_counterexample', source_commit=SOURCE,
                      run_id=RUN, artifact_id=ARTIFACT, status='INPUT_UNAVAILABLE_OR_REJECTED')
    encoded = json.dumps(result, sort_keys=True)
    need(len(encoded.encode()) <= 32768)
    print(encoded)
    return 0 if 'violation_found' in result else 1


if __name__ == '__main__':
    raise SystemExit(main())
