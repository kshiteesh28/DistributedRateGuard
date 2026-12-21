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

SOURCE = 'febcea91c304781c5066606a21e05dbd3bf6eb4b'
RUN = 49602538735
ARTIFACT = 16910707365
DIGEST = '00378c8ee4184031393fa5e7d15f7f5f815e4dff2adfb5c2f43595bf06b70038'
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
    spec = importlib.util.spec_from_file_location('pinned_history_checker', Path(__file__).resolve().parent/'history_checker_candidate.py')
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
        stages = {}
        for name in selected[-3:]:
            for line in raw(name, 512 << 20).splitlines():
                need(len(line) <= MAX_LINE)
                event = json.loads(line)
                if event.get('type') != 'event':
                    continue
                aid, stage = fixed(event['attempt_id'], 32), uint(event['stage'])
                need(aid in by_id and 1 <= stage <= 6)
                row = stages.setdefault(aid, {})
                need(stage not in row)
                row[stage] = {key: uint(event[key]) for key in
                              ('timestamp_ns', 'outcome', 'cost_units', 'status', 'owner')}
        commits_by_id = {fixed(c['attempt_id'], 32): c for c in commits}
        need(len(commits_by_id) == len(commits))
        observed = {}
        for line in raw('observations.ndjson').splitlines():
            need(len(line) <= MAX_LINE)
            row = json.loads(line)
            if row.get('delivered') is True:
                aid = fixed(row['attempt_id'], 32)
                need(aid in by_id and aid not in observed)
                observed[aid] = {key: row.get(key) for key in
                    ('ordinal', 'adapter_receipt_ns', 'terminal_ns', 'delivery_delay_ns',
                     'delivered', 'outcome')}
        reversals = []
        count = 0
        for ordinal, attempt in enumerate(attempts):
            aid = attempt['attempt_id']
            row = stages.get(aid, {})
            pairs = [[left, right] for left, right in ((2,3),(3,4),(4,5),(5,6))
                     if left in row and right in row and
                     not ((left,right) == (3,4) and row[4]['outcome'] == 5) and
                     not ((left,right) == (2,3) and row[3]['outcome'] == 7) and
                     row[left]['timestamp_ns'] > row[right]['timestamp_ns']]
            if not pairs:
                continue
            count += 1
            if len(reversals) < 5:
                commit = commits_by_id.get(aid)
                reversals.append(dict(ordinal=ordinal, attempt_id=aid,
                    original_deadline_ns=uint(attempt['deadline_ns']),
                    reversed_pairs=pairs, stages=row, observation=observed.get(aid),
                    journal=None if commit is None else
                    {key: commit[key] for key in ('commit_ns','outcome','cost_units','version')}))
        with tempfile.TemporaryDirectory(prefix='rg-retained-history-') as temp:
            root = Path(temp)
            for name in selected:
                path = root/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(raw(name, 512 << 20))
            try:
                report = checker.evaluate_runtime(manifest,
                    {role: root/('histories/'+role+'/events.ndjson')
                     for role in ('authority','replica00','adapter00')},
                    root/'witness-journal.v1', None, root/'launch-plan.json',
                    root/'closed-manifest.json', root/'observations.ndjson')
                checked = {key: report[key] for key in
                    ('verdict','counts','commits','validated_decisions','runtime_safety_acceptance')
                    if key in report}
            except Exception as error:
                checked = dict(verdict='REJECTED', reason=str(error)[:160])
        return dict(schema_version=1, diagnostic_only=True,
                    release_acceptance='NOT_EVALUATED',
                    scope='retained_stage_order_counterexample', source_commit=SOURCE,
                    run_id=RUN, artifact_id=ARTIFACT, artifact_sha256=DIGEST,
                    attempt_count=len(attempts), journal_transition_count=len(commits),
                    stage_reversal_attempts=count, first_counterexamples=reversals,
                    corrected_checker_result=checked,
                    late_journal_commits=sum(uint(c['commit_ns']) >=
                        uint(by_id[c['attempt_id']]['deadline_ns']) for c in commits),
                    violation_found=bool(count))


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
