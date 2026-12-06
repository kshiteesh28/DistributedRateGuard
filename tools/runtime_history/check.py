#!/usr/bin/env python3
"""Offline strict runtime acceptance. Uses integer arithmetic, never runtime math.

The caller supplies a frozen, authoritative manifest, process NDJSON exports and
the durable witness journal. Missing evidence is UNKNOWN, never a safety pass.
"""
import argparse
import hashlib
import json
import re
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

MAX_BYTES = 1 << 30
SCALE = 1_000_000_000


class EvidenceError(ValueError):
    pass


def require(condition, reason):
    if not condition:
        raise EvidenceError(reason)


def number(value, bits=64):
    require(type(value) is int and 0 <= value < 1 << bits, "invalid unsigned integer")
    return value


def policy_number(value):
    if type(value) is str:
        require(re.fullmatch(r'0|[1-9][0-9]{0,19}', value), 'invalid policy decimal')
        value = int(value)
    return number(value)


def fixed(value, size):
    require(isinstance(value, str) and re.fullmatch('[0-9a-f]{%d}' % (2 * size), value), "invalid fixed hex")
    return bytes.fromhex(value)


def u(value, size=8):
    return number(value, size * 8).to_bytes(size, 'big')


def flag(value):
    require(type(value) is bool, "invalid boolean")
    return bytes([value])


def fnv(data):
    h = 14695981039346656037
    for byte in data:
        h = ((h ^ byte) * 1099511628211) & ((1 << 64) - 1)
    return h


def pairs(items):
    out = {}
    for key, value in items:
        require(key not in out, "duplicate JSON key")
        out[key] = value
    return out


def load_json(path):
    require(Path(path).stat().st_size <= MAX_BYTES, "manifest exceeds resource cap")
    return json.loads(Path(path).read_text(), object_pairs_hook=pairs)


def read_history(path, manifest, roster, expected_budget=None, reader_path=None):
    """Recompute frozen RGHIST01 checksums including implicit unused slots."""
    require(Path(path).stat().st_size <= MAX_BYTES, "history exceeds resource cap")
    producers, events, header = {}, [], None
    with open(path) as stream:
        for line in stream:
            require(len(line) <= 16384, "history row exceeds cap")
            row = json.loads(line, object_pairs_hook=pairs)
            kind = row.get('type')
            if kind == 'header':
                require(header is None, "duplicate header")
                header = row
            elif kind == 'producer':
                key = (number(row['owner'], 8), number(row['index'], 32))
                require(key not in producers, "duplicate producer")
                producers[key] = (row, {})
            elif kind == 'event':
                key = (number(row['owner'], 8), number(row['index'], 32))
                require(key in producers, "event before producer")
                seq = number(row['sequence'])
                require(seq and seq not in producers[key][1], "duplicate event sequence")
                producers[key][1][seq] = row
            elif kind == 'selector':
                # This is untrusted runtime corroboration. It cannot create an
                # expected attempt or change its frozen tenant/operation.
                expected = manifest['_attempts'].get(row['attempt_id'])
                require(expected is not None and all(expected[k] == row[k] for k in ('tenant_id', 'operation_id')), "selector mismatch")
            else:
                raise EvidenceError("unknown history row")
    require(header is not None, "missing header")
    require(number(header['schema_version'], 32) == 1 and header['epoch_id'] == manifest['epoch_id'] and header['policy_digest'] == manifest['policy_digest'], "header binding mismatch")
    expected = {(r['owner'], r['index']): r['capacity'] for r in roster}
    require(len(expected) == len(roster) and expected.keys() == producers.keys(), "expected producer inventory mismatch")
    extent = 97 + sum(39 + 51 * number(cap) for cap in expected.values())
    require(97 <= header['budget_bytes'] <= MAX_BYTES and extent < MAX_BYTES and extent <= header['budget_bytes'] and header['planned_bytes'] == extent, "bad extent/budget")
    require(header['budget_bytes'] == (manifest['budget_bytes'] if expected_budget is None else expected_budget), "expected budget mismatch")
    seals = b''
    for key in sorted(producers):
        p, slots = producers[key]
        owner, index = key
        cap = number(p['capacity'])
        count = number(p['reserved_count'])
        require(cap == expected[key] and cap > 0 and count <= cap, "capacity mismatch")
        require(p['sealed'] is True and p['incomplete'] is False and number(p['published_count']) == count, "unsealed/incomplete producer")
        require(len(slots) == count and (not slots or min(slots) == 1 and max(slots) == count), "unpublished/reservation gap")
        hbytes = bytearray(b'RGPS1' + u(owner, 1) + u(index, 4) + u(cap) + u(count) + u(count) + flag(p['sealed']) + flag(p['incomplete']))
        for seq in range(1, count + 1):
            e = slots[seq]
            require(e['status'] == 2 and 1 <= e['stage'] <= 6 and 0 <= e['outcome'] <= 7, "invalid/unpublished event")
            require(owner == (1, 2, 3, 4, 4, 5)[e['stage'] - 1], "stage owner mismatch")
            payload = b'RGEV1' + u(e['stage'], 1) + u(e['outcome'], 1) + fixed(e['attempt_id'], 16) + u(e['timestamp_ns']) + u(e['cost_units'])
            require(fnv(payload) == e['checksum64'], "event checksum mismatch")
            hbytes.extend(u(2, 1) + u(seq) + u(e['checksum64']))
            events.append(e)
        # Unused slots have a frozen 17-byte all-zero seal representation.
        hbytes.extend(bytes(17 * (cap - count)))
        require(fnv(hbytes) == p['seal_checksum64'], "producer checksum mismatch")
        seals += u(owner, 1) + u(index, 4) + u(cap) + u(p['seal_checksum64'])
    checksum = fnv(b'RGRN1' + u(1, 4) + fixed(header['epoch_id'], 16) + fixed(header['policy_digest'], 32) + u(len(producers), 4) + u(extent) + u(header['budget_bytes']) + seals + flag(header['complete']))
    require(header['complete'] is True and checksum == header['checksum64'], "snapshot checksum/incomplete")
    if reader_path is not None:
        # The existing independently implemented C++ binary reader must agree.
        # Re-encoding preserves checksums; it never repairs or recalculates them.
        with tempfile.TemporaryDirectory(prefix='rateguard-reader-') as directory:
            binary_path, plan_path = Path(directory) / 'history.v1', Path(directory) / 'plan.json'
            plan_path.write_text(json.dumps({'schema_version': 1, 'epoch_id': manifest['epoch_id'], 'policy_digest': manifest['policy_digest'], 'budget_bytes': str(header['budget_bytes']), 'producers': [{'producer_owner': r['owner'], 'producer_index': r['index'], 'event_capacity': str(r['capacity'])} for r in roster]}))
            with open(binary_path, 'wb') as output:
                output.write(b'RGHIST01' + u(1, 4) + fixed(header['epoch_id'], 16) + fixed(header['policy_digest'], 32) + u(len(producers), 4) + u(extent) + u(header['budget_bytes']))
                for key in sorted(producers):
                    p, slots = producers[key]
                    output.write(u(key[0], 1) + u(key[1], 4) + u(p['capacity']))
                    for seq in range(1, p['capacity'] + 1):
                        if seq not in slots:
                            output.write(bytes(9) + b'\1' + bytes(41))
                        else:
                            e = slots[seq]
                            output.write(u(e['status'], 1) + u(seq) + u(e['stage'], 1) + u(e['outcome'], 1) + fixed(e['attempt_id'], 16) + u(e['timestamp_ns']) + u(e['cost_units']) + u(e['checksum64']))
                    output.write(flag(p['sealed']) + flag(p['incomplete']) + u(p['reserved_count']) + u(p['published_count']) + u(p['seal_checksum64']))
                output.write(flag(header['complete']) + u(extent) + u(header['checksum64']))
            result = subprocess.run([str(reader_path), str(plan_path), str(binary_path)], capture_output=True, text=True, timeout=120, check=False)
            require(result.returncode == 0 and len(result.stdout) < 16384, 'existing binary reader rejected NDJSON export')
            require(json.loads(result.stdout)['status'] == 'structurally_complete', 'existing binary reader did not validate complete history')
    return events


class Reader:
    def __init__(self, data):
        self.data, self.pos = data, 0

    def raw(self, n):
        require(0 <= n <= len(self.data) - self.pos, "truncated journal")
        result = self.data[self.pos:self.pos + n]
        self.pos += n
        return result

    def integer(self, n=8):
        return int.from_bytes(self.raw(n), 'big')

    def domain(self, domain):
        require(self.raw(len(domain) + 1) == domain.encode() + b'\0', "journal domain mismatch")

    def text(self):
        size = self.integer(4)
        require(1 <= size <= 128, "journal identifier length")
        value = self.raw(size).decode('ascii')
        require(re.fullmatch(r'[A-Za-z0-9_.-]+', value), "journal identifier")
        return value

    def end(self):
        require(self.pos == len(self.data), "journal trailing bytes")


def sha(data):
    return hashlib.sha256(data).digest()


def state_hash(manifest, tenant, version, balance, time):
    name = tenant.encode()
    return sha(b'RGWITNESS-STATE-V1\0' + u(1, 4) + fixed(manifest['epoch_id'], 16) + fixed(manifest['policy_digest'], 32) + u(len(name), 4) + name + u(version) + u(balance) + u(time))


def interval_bound(admissions, rate, capacity):
    """All half-open integer-ns intervals, O(M log M), independent of replay."""
    groups = Counter()
    for time, cost in admissions:
        require(0 <= time < (1 << 64) - 1 and cost > 0, 'interval time/cost')
        groups[time] += cost * SCALE
    prefix, minimum = 0, None
    for time, cost in sorted(groups.items()):
        start = prefix - rate * time
        minimum = start if minimum is None else min(minimum, start)
        prefix += cost
        if prefix - rate * (time + 1) > capacity * SCALE + minimum:
            return False
    return True


def read_journal(path, manifest):
    require(Path(path).stat().st_size <= 2 * MAX_BYTES, "journal exceeds resource cap")
    commits = []
    with open(path, 'rb') as stream:
        header = stream.read(178)
        r = Reader(header)
        r.domain('RGWITNESS-FILE-V1')
        require(r.integer(4) == 156 and r.integer(4) == 1, "journal header version")
        require(r.raw(16).hex() == manifest['domain_id'] and r.raw(16).hex() == manifest['epoch_id'] and r.raw(16).hex() == manifest['authority_incarnation'] and r.raw(32).hex() == manifest['policy_digest'], "journal binding mismatch")
        genesis, root = r.integer(), r.raw(32)
        require(r.raw(32) == sha(b'RGWITNESS-FILEHEADER-V1\0' + header[:-32]), "journal header hash")
        r.end()
        states = [state_hash(manifest, t['tenant_id'], 0, policy_number(t['capacity_units']) * SCALE, genesis) for t in sorted(manifest['policy']['tenants'], key=lambda t: t['tenant_id'])]
        require(root == sha(b'RGWITNESS-GENESIS-V1\0' + u(len(states), 4) + b''.join(states)), "journal genesis root")
        previous, index = bytes(32), 0
        while True:
            prefix = stream.read(25)
            if not prefix:
                break
            r = Reader(prefix)
            r.domain('RGWITNESS-JOURNAL-V1')
            size = r.integer(4)
            require(112 <= size <= 16384 - 25, "journal record size")
            record = prefix + stream.read(size)
            r = Reader(record)
            r.domain('RGWITNESS-JOURNAL-V1')
            require(r.integer(4) == size and r.integer(4) == 1 and r.integer() == index + 1 and r.raw(32) == previous, "journal chain/index")
            payload = r.raw(r.integer(4))
            require(r.raw(32) == sha(b'RGWITNESS-PAYLOAD-V1\0' + payload), "journal payload hash")
            previous = r.raw(32)
            require(previous == sha(record[:-32]), "journal record hash")
            r.end()
            p = Reader(payload)
            require(p.raw(16).hex() == manifest['epoch_id'], "payload epoch")
            c = {'tenant_id': p.text(), 'version': p.integer(), 'fingerprint': p.raw(32)}
            require(p.integer(4) == 1, "non-strict journal")
            c.update(attempt_id=p.raw(16).hex(), operation_id=p.text(), cost_units=p.integer())
            require(p.raw(32).hex() == manifest['policy_digest'], "payload policy")
            c['previous_state_hash'] = p.raw(32)
            for name in ('commit_ns', 'before_balance', 'before_time', 'after_balance', 'after_time'):
                c[name] = p.integer()
            c['outcome'] = p.integer(4)
            has_retry = p.integer(1)
            require(has_retry in (0, 1), "retry flag")
            c['retry_ns'] = p.integer() if has_retry else None
            c['state_hash'] = p.raw(32)
            p.end()
            tenant, operation = c['tenant_id'].encode(), c['operation_id'].encode()
            fingerprint = sha(b'RGWITNESS-REQUEST-V1\0' + u(1, 4) + u(1, 4) + fixed(manifest['epoch_id'], 16) + u(len(tenant), 4) + tenant + u(c['version']) + fixed(c['attempt_id'], 16) + u(len(operation), 4) + operation + u(c['cost_units']) + fixed(manifest['policy_digest'], 32) + c['previous_state_hash'])
            require(fingerprint == c['fingerprint'], "journal request fingerprint")
            commits.append(c)
            index += 1
            require(index <= 1_000_000, "attempt cap")
    return genesis, commits


def evaluate(manifest, history_paths, journal_path, reader_path=None):
    require(manifest['schema_version'] == 1 and manifest.get('mode', 'strict') == 'strict', "unsupported manifest")
    attempts = manifest['attempts']
    require(0 < len(attempts) <= 1_000_000, "attempt count cap")
    manifest['_attempts'] = {a['attempt_id']: a for a in attempts}
    require(len(manifest['_attempts']) == len(attempts), "duplicate expected attempt")
    operation_total = 0
    policy_tenants = manifest['policy']['tenants']
    require(0 < len(policy_tenants) <= 10000, 'tenant resource cap')
    tenant_selectors = {}
    for tenant in policy_tenants:
        name = tenant['tenant_id']
        require(isinstance(name, str) and len(name) <= 128 and re.fullmatch(r'[A-Za-z0-9_.-]+', name) and name not in tenant_selectors, 'invalid/duplicate policy tenant')
        capacity, rate = policy_number(tenant['capacity_units']), policy_number(tenant['rate_units_per_second'])
        require(0 < capacity <= SCALE and 0 < rate <= SCALE and 0 < len(tenant['operations']) <= 64, 'policy resource/numeric bounds')
        operations = {}
        for operation in tenant['operations']:
            opname, cost = operation['operation_id'], policy_number(operation['cost_units'])
            require(isinstance(opname, str) and len(opname) <= 128 and re.fullmatch(r'[A-Za-z0-9_.-]+', opname) and opname not in operations and 0 < cost <= capacity, 'invalid/duplicate policy operation')
            operations[opname] = cost
        operation_total += len(operations)
        require(operation_total <= 100000, 'operation resource cap')
        tenant_selectors[name] = operations
    for attempt in attempts:
        require(any(fixed(attempt['attempt_id'], 16)), 'zero expected attempt id')
        require(number(attempt['deadline_ns']) > 0 and attempt['tenant_id'] in tenant_selectors and attempt['operation_id'] in tenant_selectors[attempt['tenant_id']], 'invalid expected selector/deadline')
    # Trusted generator observations may declare known delivery misses. Silence
    # in runtime exports never creates this classification on its own.
    not_delivered_ids = manifest.get('not_delivered_attempt_ids', [])
    require(type(not_delivered_ids) is list and len(not_delivered_ids) <= len(attempts), 'invalid non-delivery inventory')
    for aid in not_delivered_ids:
        fixed(aid, 16)
        require(aid in manifest['_attempts'], 'unknown non-delivered attempt')
    not_delivered = set(not_delivered_ids)
    require(len(not_delivered) == len(not_delivered_ids), 'duplicate non-delivered attempt')
    inventory = manifest['producers']
    require(len({(p['owner'], p['index']) for p in inventory}) == len(inventory), 'duplicate global producer identity')
    require(set(history_paths) == {p['file'] for p in inventory}, "process history inventory mismatch")
    require(97 <= number(manifest['budget_bytes']) <= MAX_BYTES and sum(Path(path).stat().st_size for path in history_paths.values()) + Path(journal_path).stat().st_size <= manifest['budget_bytes'], 'aggregate serialized artifact budget exceeded')
    file_budgets = manifest.get('file_budgets')
    if file_budgets is not None:
        require(file_budgets.keys() == history_paths.keys() and sum(number(b) for b in file_budgets.values()) + number(manifest['journal_budget_bytes']) <= manifest['budget_bytes'], 'allocated artifact budgets exceed global run budget')
        require(Path(journal_path).stat().st_size <= manifest['journal_budget_bytes'], 'journal budget exceeded')
    events = []
    for name, path in history_paths.items():
        if file_budgets is not None:
            require(Path(path).stat().st_size <= file_budgets[name], 'serialized process budget exceeded')
        events.extend(read_history(path, manifest, [p for p in inventory if p['file'] == name], None if file_budgets is None else file_budgets[name], reader_path))
    stages = defaultdict(dict)
    for event in events:
        aid, stage = event['attempt_id'], event['stage']
        require(aid in manifest['_attempts'], "orphan/unexpected attempt")
        require(stage not in stages[aid], "duplicate stage/double debit")
        stages[aid][stage] = event
        attempt = manifest['_attempts'][aid]
        if 'producer_indices' in attempt:
            require(str(stage) in attempt['producer_indices'] and event['index'] == attempt['producer_indices'][str(stage)], 'exact stage producer mismatch')
        if stage == 3 and 'replica_index' in attempt:
            require(event['index'] == attempt['replica_index'], "wrong replica stage owner")
    tenants = {t['tenant_id']: t for t in manifest['policy']['tenants']}
    require(0 < len(tenants) == len(manifest['policy']['tenants']) <= 10000, "tenant inventory")
    genesis, commits = read_journal(journal_path, manifest)
    state = {name: (0, policy_number(t['capacity_units']) * SCALE, genesis) for name, t in tenants.items()}
    model_hash, actual_hash, committed = hashlib.sha256(), hashlib.sha256(), set()
    tenant_hashes = {name: (hashlib.sha256(), hashlib.sha256()) for name in tenants}
    admitted = defaultdict(list)
    for c in commits:
        aid, tenant = c['attempt_id'], c['tenant_id']
        require(aid in manifest['_attempts'] and aid not in committed, "unknown/duplicate committed attempt")
        committed.add(aid)
        attempt = manifest['_attempts'][aid]
        require((tenant, c['operation_id']) == (attempt['tenant_id'], attempt['operation_id']), "commit selector mismatch")
        policy = tenants[tenant]
        operations = {o['operation_id']: policy_number(o['cost_units']) for o in policy['operations']}
        cost = operations[c['operation_id']]
        version, balance, last = state[tenant]
        now, rate, cap = c['commit_ns'], policy_number(policy['rate_units_per_second']), policy_number(policy['capacity_units']) * SCALE
        require(0 < rate <= SCALE and 0 < cap <= SCALE * SCALE and 0 < cost * SCALE <= cap, "policy bounds")
        require(now >= last and c['version'] == version + 1, "commit version/time regression")
        require(now < attempt['deadline_ns'], 'debit after caller deadline')
        available = min(cap, balance + rate * (now - last))
        outcome = 1 if available >= cost * SCALE else 2
        after = available - cost * SCALE if outcome == 1 else available
        retry = None if outcome == 1 else (cost * SCALE - available + rate - 1) // rate
        expected = (cost, balance, last, after, now, outcome, retry)
        observed = tuple(c[k] for k in ('cost_units', 'before_balance', 'before_time', 'after_balance', 'after_time', 'outcome', 'retry_ns'))
        model_hash.update(repr((tenant, version + 1, aid, expected)).encode())
        actual_hash.update(repr((tenant, version + 1, aid, observed)).encode())
        tenant_hashes[tenant][0].update(repr((version + 1, aid, expected)).encode())
        tenant_hashes[tenant][1].update(repr((version + 1, aid, observed)).encode())
        require(expected == observed, f"first divergence tenant={tenant} version={version + 1} attempt={aid}: expected={expected} observed={observed}")
        require(c['previous_state_hash'] == state_hash(manifest, tenant, version, balance, last) and c['state_hash'] == state_hash(manifest, tenant, version + 1, after, now), "state hash divergence")
        event = stages[aid].get(2)
        require(event is not None and (event['timestamp_ns'], event['cost_units'], event['outcome']) == (now, cost, outcome), "journal/strict event mismatch")
        state[tenant] = version + 1, after, now
        if outcome == 1:
            admitted[tenant].append((now - genesis, cost))
    for tenant, admissions in admitted.items():
        require(interval_bound(admissions, policy_number(tenants[tenant]['rate_units_per_second']), policy_number(tenants[tenant]['capacity_units'])), 'strict interval bound violation')
    counts = Counter(not_delivered=0)
    unknown = 0
    for aid, attempt in manifest['_attempts'].items():
        row = stages[aid]
        require(1 in row, "expected offer missing")
        counts['offered'] += 1
        cost = policy_number(next(o['cost_units'] for o in tenants[attempt['tenant_id']]['operations'] if o['operation_id'] == attempt['operation_id']))
        require(all(e['cost_units'] == cost for e in row.values()), "stage cost mismatch")
        require(row[1]['outcome'] == 0, "offer outcome")
        if aid in not_delivered:
            # All producer seals and the entire journal have already been
            # validated. A known miss must have no admission or backend effect.
            require(set(row) == {1} and aid not in committed, 'non-delivery contradicted by runtime evidence')
            counts['not_delivered'] += 1
            continue
        require(row[1]['timestamp_ns'] < attempt['deadline_ns'], 'offer after caller deadline')
        decision, response, received = row.get(2), row.get(3), row.get(4)
        if manifest.get('healthy_strict', True):
            require(aid in committed and decision and response and received and received['outcome'] in (1, 2), 'healthy strict attempt missing decision: reject-all/service failure')
            if received['outcome'] == 1:
                require(5 in row and 6 in row, 'healthy ALLOW missing backend completion')
        if decision and decision['outcome'] in (1, 2):
            require(aid in committed, "strict decision without journal commit")
        # Offer precedes all effects. Received is the adapter's terminal
        # admission receipt, not its initial request arrival.
        require(all(e['timestamp_ns'] >= row[1]['timestamp_ns'] for e in row.values()), "event before offer")
        for left, right in ((2, 3), (3, 4), (4, 5), (5, 6)):
            if left in row and right in row:
                require(row[left]['timestamp_ns'] <= row[right]['timestamp_ns'], "stage timestamp reversal")
        if response and response['outcome'] in (1, 2):
            require(decision and response['outcome'] == decision['outcome'], "response without matching commit")
        if received and received['outcome'] in (1, 2):
            require(response and received['outcome'] == response['outcome'], "receipt without matching response")
        if 5 in row:
            require(received and received['outcome'] == 1 and row[5]['outcome'] == 1 and row[5]['timestamp_ns'] < number(attempt['deadline_ns']), "uncommitted/late forwarding")
        if 6 in row:
            require(5 in row and row[6]['outcome'] == 1, "completion without forwarding")
        for stage, label in ((2, 'strict_decisions'), (3, 'responded'), (4, 'received'), (5, 'forwarded'), (6, 'completed')):
            counts[label] += int(stage in row)
        if aid in committed and not received:
            counts['committed_unanswered'] += 1
        if not received:
            counts['unknown'] += 1
            unknown += 1
        elif received['outcome'] in (1, 2):
            counts['timely_allow' if received['outcome'] == 1 else 'timely_limited'] += received['timestamp_ns'] < number(attempt['deadline_ns'])
        else:
            counts['terminal_errors'] += 1
    require(commits, "no real commits: reject-all/empty evidence")
    return {'schema_version': 1, 'verdict': 'UNKNOWN' if unknown else 'PASS', 'scope': 'strict_runtime_history', 'epoch_id': manifest['epoch_id'], 'counts': dict(counts), 'commits': len(commits), 'model_hash': model_hash.hexdigest(), 'actual_hash': actual_hash.hexdigest(), 'per_tenant': {name: {'evaluated_versions': state[name][0], 'model_hash': hashes[0].hexdigest(), 'actual_hash': hashes[1].hexdigest()} for name, hashes in tenant_hashes.items()}, 'performance_acceptance': 'NOT_EVALUATED'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', required=True)
    p.add_argument('--history', action='append', required=True, help='manifest-file-name=local-path')
    p.add_argument('--journal', required=True)
    p.add_argument('--reader', required=True, help='qualified rateguard_history_inspect executable')
    args = p.parse_args()
    try:
        paths = dict(arg.split('=', 1) for arg in args.history)
        require(len(paths) == len(args.history), "duplicate history input")
        report = evaluate(load_json(args.manifest), paths, args.journal, args.reader)
    except (EvidenceError, ValueError, KeyError, OSError, TypeError, StopIteration, subprocess.TimeoutExpired) as error:
        report = {'schema_version': 1, 'verdict': 'FAIL', 'reason': str(error), 'performance_acceptance': 'NOT_EVALUATED'}
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
