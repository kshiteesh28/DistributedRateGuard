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


class IncompleteEvidence(EvidenceError):
    """Required observations are unavailable; no safety conclusion is possible."""
    def __init__(self, reason, diagnostic=None):
        super().__init__(reason)
        self.diagnostic = diagnostic


def complete(condition, reason, diagnostic=None):
    if not condition:
        raise IncompleteEvidence(reason, diagnostic)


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


def clock_identity(value):
    """Independent normalization of D4 clock evidence, never a live clock probe."""
    keys = {'boot_uuid', 'namespace_device', 'namespace_inode', 'clock_id',
            'monotonic_offset_seconds', 'monotonic_offset_nanoseconds',
            'boottime_offset_seconds', 'boottime_offset_nanoseconds'}
    complete(type(value) is dict and set(value) == keys, 'clock provenance missing/incomplete')
    complete(type(value['boot_uuid']) is str and
             re.fullmatch('[0-9a-f]{32}', value['boot_uuid']) and
             any(bytes.fromhex(value['boot_uuid'])), 'clock boot provenance unavailable')
    result = {'boot_uuid': value['boot_uuid']}
    for key in keys - {'boot_uuid'}:
        item = value[key]
        complete(type(item) in (int, str), 'clock provenance invalid type')
        encoded = str(item)
        complete(re.fullmatch('-?(0|[1-9][0-9]{0,19})', encoded) and encoded != '-0',
                 'clock provenance invalid encoding')
        number = int(encoded)
        if key.endswith('_seconds'):
            valid = -(1 << 63) <= number < (1 << 63)
        elif key.endswith('_nanoseconds'):
            valid = 0 <= number < SCALE
        elif key == 'clock_id':
            valid = number == 1
        else:
            valid = 0 < number < (1 << 64)
        complete(valid, 'clock provenance invalid range')
        result[key] = number
    return result


def runtime_provenance(manifest, plan_path, closed_path):
    """Join frozen launch and native CLOSED evidence before runtime conclusions.

    Evidence files are trusted recorded observations, not a hostile-host proof.
    Neither virtual-time fixtures nor a caller's Boolean can replace this join.
    """
    require(type(manifest) is dict, 'invalid runtime manifest')
    complete(plan_path is not None and closed_path is not None, 'runtime provenance files required')
    values = []
    for path in (plan_path, closed_path):
        complete(Path(path).is_file(), 'runtime provenance file unavailable')
        require(Path(path).stat().st_size <= 4 * 1024 * 1024, 'runtime provenance file cap')
        values.append(load_json(path))
    plan, envelope = values
    require(type(plan) is dict and type(envelope) is dict, 'invalid runtime provenance objects')
    native = envelope.get('manifest')
    complete(type(native) is dict, 'native closed manifest unavailable')
    require(plan.get('schema_version') == 1 and native.get('phase') == 'CLOSED',
            'runtime provenance schema/phase contradiction')
    for key, size in (('epoch_id', 16), ('policy_digest', 32), ('authority_incarnation', 16)):
        complete(all(key in value for value in (manifest, plan, native)), 'runtime binding missing:' + key)
        require(any(fixed(manifest[key], size)) and manifest[key] == plan[key] == native[key],
                'runtime binding contradiction:' + key)
    common = clock_identity(plan.get('clock_identity'))
    complete(clock_identity(native.get('clock_identity')) == common, 'native clock provenance mismatch')
    frozen, observed = plan.get('containers'), native.get('participants')
    complete(type(frozen) is list and frozen and type(observed) is list and observed,
             'participant provenance inventory unavailable')
    require(len(frozen) <= 1024 and len(observed) <= 1024, 'participant provenance cap')
    def roster(rows, native_rows):
        result = {}
        for row in rows:
            require(type(row) is dict, 'invalid participant provenance')
            complete(all(key in row for key in ('participant_id', 'role', 'slot_id', 'incarnation')),
                     'participant provenance fields missing')
            name, role = row['participant_id'], row['role']
            require(type(name) is str and 0 < len(name) <= 128 and
                    re.fullmatch('[A-Za-z0-9_.-]+', name) and name not in result,
                    'duplicate/invalid participant identity')
            require(type(role) is str and role in
                    (('AUTHORITY', 'WITNESS', 'REPLICA', 'ADAPTER') if native_rows else
                     ('authority', 'witness', 'replica', 'adapter')), 'invalid participant role')
            slot = policy_number(row['slot_id'])
            require(slot <= 7 and any(fixed(row['incarnation'], 16)), 'invalid participant slot/incarnation')
            if native_rows:
                complete(clock_identity(row.get('clock_identity')) == common,
                         'participant clock provenance mismatch:' + name)
            result[name] = (role.lower(), slot, row['incarnation'])
        return result
    expected, actual = roster(frozen, False), roster(observed, True)
    require(expected == actual, 'participant provenance roster contradiction')
    replica_slots = [slot for role, slot, _ in expected.values() if role == 'replica']
    require(len(set(replica_slots)) == len(replica_slots), 'duplicate replica provenance slot')
    roles = Counter(value[0] for value in expected.values())
    require(roles['authority'] == roles['witness'] == 1 and
            1 <= roles['replica'] <= 8 and 1 <= roles['adapter'] <= 8,
            'participant provenance topology contradiction')
    for name, (role, slot, incarnation) in expected.items():
        if role == 'authority':
            require(incarnation == manifest['authority_incarnation'], 'authority provenance contradiction')
        if role not in ('replica', 'adapter'):
            require(slot == 0, 'non-slotted participant contradiction')
    adapter_indices = {}
    for producer in manifest['producers']:
        require(producer['file'] in expected, 'unregistered history participant')
        role, slot, _ = expected[producer['file']]
        owner = producer['owner']
        require((role == 'authority' and owner == 2 and producer['index'] == 0) or
                (role == 'replica' and owner == 3 and producer['index'] == slot) or
                (role == 'adapter' and owner in (1, 4, 5) and
                 type(producer['index']) is int and 0 <= producer['index'] < 8),
                'history participant ownership contradiction')
        if role == 'adapter':
            previous = adapter_indices.setdefault(producer['file'], producer['index'])
            require(previous == producer['index'], 'adapter producer index contradiction')
    return {'clock_identity': common,
            'launch_plan_sha256': hashlib.sha256(Path(plan_path).read_bytes()).hexdigest(),
            'closed_manifest_sha256': hashlib.sha256(Path(closed_path).read_bytes()).hexdigest(),
            'participants': len(expected)}


def producer_diagnostic(roster, key, producer, slots):
    """Finite synthetic identity/footer context, never paths or event payloads.

    This describes supplied export metadata, not an authenticated root cause.
    Completeness/checksum acceptance remains unchanged.
    """
    names = {r.get('file') for r in roster if (r.get('owner'), r.get('index')) == key}
    participant = next(iter(names)) if len(names) == 1 else None
    if not (type(participant) is str and re.fullmatch('[A-Za-z0-9_.-]{1,128}', participant)):
        participant = 'unavailable'
    status_counts = Counter()
    for row in slots.values():
        status = row.get('status')
        label = {1:'reserved', 2:'published', 3:'abandoned'}.get(status, 'invalid') if type(status) is int else 'invalid'
        status_counts[label] += 1
    return dict(scope='supplied_producer_footer', participant=participant,
                producer_owner=key[0], producer_index=key[1],
                owner_role={1:'generator', 2:'authority', 3:'replica', 4:'adapter', 5:'backend'}.get(key[0], 'unknown'),
                capacity=producer['capacity'], reserved_count=producer['reserved_count'],
                published_count=producer['published_count'], sealed=producer['sealed'],
                incomplete=producer['incomplete'], slots_observed=len(slots),
                status_counts=dict(status_counts),
                first_sequence=min(slots) if slots else None,
                last_sequence=max(slots) if slots else None)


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
    complete(header is not None, "missing header")
    require(number(header['schema_version'], 32) == 1 and header['epoch_id'] == manifest['epoch_id'] and header['policy_digest'] == manifest['policy_digest'], "header binding mismatch")
    expected = {(r['owner'], r['index']): r['capacity'] for r in roster}
    require(len(expected) == len(roster), "duplicate expected producer")
    require(not (producers.keys() - expected.keys()), "unexpected producer inventory")
    complete(expected.keys() == producers.keys(), "missing expected producer inventory")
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
        require(type(p['sealed']) is bool and type(p['incomplete']) is bool, "invalid producer completeness flags")
        require(number(p['published_count']) <= count and len(slots) <= count, "producer count contradiction")
        if not (p['sealed'] and not p['incomplete'] and p['published_count'] == count):
            raise IncompleteEvidence("unsealed/incomplete producer", producer_diagnostic(roster, key, p, slots))
        if not (len(slots) == count and (not slots or min(slots) == 1 and max(slots) == count)):
            raise IncompleteEvidence("unpublished/reservation gap", producer_diagnostic(roster, key, p, slots))
        hbytes = bytearray(b'RGPS1' + u(owner, 1) + u(index, 4) + u(cap) + u(count) + u(count) + flag(p['sealed']) + flag(p['incomplete']))
        for seq in range(1, count + 1):
            e = slots[seq]
            require(e['status'] in (1, 2, 3), "invalid event status")
            if e['status'] != 2:
                raise IncompleteEvidence("reserved unpublished event", dict(
                    producer_diagnostic(roster, key, p, slots), failing_sequence=seq))
            require(1 <= e['stage'] <= 6 and 0 <= e['outcome'] <= 7, "invalid event")
            require(e['stage'] == 1 or e['outcome'] != 0, "terminal event missing outcome")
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
    require(type(header['complete']) is bool, "invalid snapshot completeness flag")
    complete(header['complete'], "incomplete snapshot")
    require(checksum == header['checksum64'], "snapshot checksum mismatch")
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
        require(n >= 0, "negative journal extent")
        complete(n <= len(self.data) - self.pos, "truncated journal")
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


def observation_binding(manifest, stages, path):
    """Check independent native observations against recorded owner stages.

    Native receipt/terminal samples are owned by the workload adapter. The
    first_terminal_admission_v1 marker binds terminal exactly to Stage4 and
    reports backend results separately. Legacy post-HandlePrepared samples
    include backend execution and cannot establish exact admission latency.
    These JSON artifacts do not authenticate a hostile host or independently
    recreate the source-owned initial receipt sample.
    """
    complete(Path(path).is_file(), 'native observations unavailable')
    require(Path(path).stat().st_size <= MAX_BYTES, 'observation artifact cap')
    attempts, seen = manifest['attempts'], set()
    missed = set(manifest.get('not_delivered_attempt_ids', []))
    delivered, measurements, final_outcomes = 0, set(), Counter()
    with Path(path).open() as stream:
        for line in iter(lambda: stream.readline(16385), ''):
            require(len(line.encode()) <= 16384 and len(seen) < len(attempts), 'observation row/count cap')
            observation = json.loads(line, object_pairs_hook=pairs)
            require(type(observation) is dict and type(observation.get('ordinal')) is int and
                    0 <= observation['ordinal'] < len(attempts) and observation['ordinal'] not in seen and
                    type(observation.get('delivered')) is bool, 'invalid/duplicate observation inventory')
            ordinal = observation['ordinal']; seen.add(ordinal)
            attempt = attempts[ordinal]; aid = attempt['attempt_id']
            require(observation['delivered'] == (aid not in missed), 'observation delivery contradicts manifest')
            if not observation['delivered']:
                continue
            delivered += 1
            complete(all(key in observation for key in ('attempt_id', 'adapter_receipt_ns',
                     'terminal_ns', 'delivery_delay_ns', 'outcome')), 'native observation fields incomplete')
            require(observation.get('attempt_id') == aid, 'observation attempt identity contradiction')
            receipt = number(observation.get('adapter_receipt_ns'))
            terminal, cancellation = observation.get('terminal_ns'), observation.get('cancellation_ns')
            complete(terminal is not None, 'native terminal observation unavailable')
            terminal = number(terminal)
            require(terminal >= receipt and number(observation.get('delivery_delay_ns')) >= 0,
                    'observation time contradiction')
            if cancellation is not None:
                require(number(cancellation) >= receipt, 'observation cancellation before receipt')
            row = stages.get(aid, {})
            complete(1 in row and 4 in row, 'observation owner-stage evidence incomplete')
            marker = observation.get('measurement', 'post_handle_v1')
            require(marker in ('post_handle_v1', 'first_terminal_admission_v1'), 'unknown observation measurement')
            measurements.add(marker)
            exact = marker == 'first_terminal_admission_v1'
            require(row[1]['timestamp_ns'] <= receipt <= row[4]['timestamp_ns'] <= terminal and
                    (terminal == row[4]['timestamp_ns'] if exact else
                     all(event['timestamp_ns'] <= terminal for event in row.values())),
                    'observation timestamps contradict owner stages')
            outcome = observation.get('outcome')
            mapping = {'ALLOW': 1, 'LIMITED': 2, 'INVALID': 3, 'UNAUTHENTICATED': 4, 'OVERLOADED': 6}
            require(outcome in (*mapping, 'UNAVAILABLE', 'ERROR', 'TIMEOUT', 'CANCELLED'),
                    'invalid observation outcome')
            if outcome in mapping:
                require(row[4]['outcome'] == mapping[outcome], 'observation outcome contradicts receipt')
            else:
                # Backend failure may follow a valid ALLOW; no refund follows.
                require(row[4]['outcome'] in (1, 5, 7), 'observation error contradicts receipt')
            if exact:
                complete('adapter_final_outcome' in observation, 'final adapter outcome unavailable')
                final = observation['adapter_final_outcome']
                allowed = {'ALLOW': {'FORWARDED', 'BACKEND_FAILURE', 'INCOMPLETE_HISTORY'},
                           'LIMITED': {'LIMITED'}, 'INVALID': {'INVALID'},
                           'UNAUTHENTICATED': {'UNAUTHENTICATED'}, 'OVERLOADED': {'OVERLOADED'},
                           'UNAVAILABLE': {'UNAVAILABLE', 'FORBIDDEN', 'INCOMPLETE_HISTORY'},
                           'TIMEOUT': {'DEADLINE_EXCEEDED'}, 'CANCELLED': {'CANCELLED'}, 'ERROR': set()}
                require(type(final) is str and final in allowed[outcome], 'final adapter outcome contradicts admission')
                complete(final != 'INCOMPLETE_HISTORY', 'final adapter reports incomplete history')
                require((outcome == 'CANCELLED' and cancellation == terminal) or
                        (outcome != 'CANCELLED' and cancellation is None), 'exact cancellation sample contradiction')
                final_outcomes[final] += 1
                if final == 'FORWARDED':
                    complete(5 in row and 6 in row, 'forwarded observation missing backend evidence')
                if final == 'BACKEND_FAILURE':
                    complete(5 in row, 'backend failure missing invocation evidence')
                    require(6 not in row, 'backend failure contradicts completed stage')
            elif outcome == 'ALLOW':
                complete(5 in row and 6 in row, 'forwarded observation missing backend evidence')
            if outcome == 'LIMITED':
                require(5 not in row and 6 not in row, 'limited observation has backend effects')
    complete(len(seen) == len(attempts), 'native observation inventory incomplete')
    digest = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(chunk)
    exact = delivered > 0 and measurements == {'first_terminal_admission_v1'}
    return dict(status='CONSISTENT', observations_sha256=digest.hexdigest(),
                delivered=delivered, missed=len(missed),
                measurement='first_terminal_admission_v1' if exact else 'legacy_or_mixed_post_handle_v1',
                final_adapter_outcomes=dict(final_outcomes),
                exact_admission_response_latency='SAMPLED_AT_FIRST_TERMINAL_ADMISSION' if exact else 'NOT_ESTABLISHED',
                limitation='Ordering/outcome consistency does not authenticate host-controlled artifacts or independently reproduce the initial receipt sample.')


def evaluate(manifest, history_paths, journal_path, reader_path=None, observations_path=None):
    """Check supplied integer-time histories; runtime provenance is a separate join.

    The pure fixture/oracle entry point deliberately cannot claim runtime safety.
    The CLI adds the mandatory frozen/native provenance join before promotion.
    """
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
    expected_files = {p['file'] for p in inventory}
    require(not (set(history_paths) - expected_files), "unexpected process history inventory")
    complete(set(history_paths) == expected_files, "missing process history inventory")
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
    evaluated_outcomes = Counter()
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
        evaluated_outcomes["ALLOW" if outcome == 1 else "LIMITED"] += 1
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
                # Stage4 UNAVAILABLE includes the adapter's own transport or
                # deadline failure, not receipt of the replica's Stage3 result.
                # It may precede even a late successful replica response. Known
                # ALLOW/LIMITED receipts still require the full causal chain.
                if (left, right) == (3, 4) and row[4]['outcome'] == 5:
                    continue
                # A replica transport/deadline error is independent of the
                # authority's eventual terminal event. Its shorter RPC wait may
                # expire before an abort or a commit under the original caller
                # deadline. A known ALLOW/LIMITED still depends on that event.
                if (left, right) == (2, 3) and row[3]['outcome'] == 7:
                    continue
                require(row[left]['timestamp_ns'] <= row[right]['timestamp_ns'], "stage timestamp reversal")
        if response and response['outcome'] in (1, 2):
            require(decision and response['outcome'] == decision['outcome'], "response without matching commit")
        if received and received['outcome'] in (1, 2):
            require(response and received['outcome'] == response['outcome'], "receipt without matching response")
        if 5 in row:
            require(received and received['outcome'] == 1 and row[5]['outcome'] == 1 and row[5]['timestamp_ns'] < number(attempt['deadline_ns']), "uncommitted/late forwarding")
        if 6 in row:
            require(5 in row and row[6]['outcome'] == 1, "completion without forwarding")
        # A precommit authority error has a terminal Stage2 event but is not a
        # validated quota decision. Only the reconciled journal contributes to
        # the campaign's ALLOW/LIMITED decision denominator.
        counts['strict_decisions'] += int(aid in committed)
        counts['authority_terminal_events'] += int(decision is not None)
        counts['authority_terminal_errors'] += int(decision is not None and decision['outcome'] not in (1, 2))
        for stage, label in ((3, 'responded'), (4, 'received'), (5, 'forwarded'), (6, 'completed')):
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
    observations = observation_binding(manifest, stages, observations_path) if observations_path is not None else {'status': 'NOT_EVALUATED'}
    return {'schema_version': 1, 'verdict': 'UNKNOWN' if unknown else 'PASS', 'scope': 'strict_supplied_timestamp_history', 'runtime_safety_acceptance': 'NOT_EVALUATED', 'epoch_id': manifest['epoch_id'], 'counts': dict(counts), 'commits': len(commits), 'validated_decisions': len(commits), 'evaluated_outcomes': dict(evaluated_outcomes), 'model_hash': model_hash.hexdigest(), 'actual_hash': actual_hash.hexdigest(), 'per_tenant': {name: {'evaluated_versions': state[name][0], 'model_hash': hashes[0].hexdigest(), 'actual_hash': hashes[1].hexdigest()} for name, hashes in tenant_hashes.items()}, 'observation_binding': observations, 'performance_acceptance': 'NOT_EVALUATED'}


def evaluate_runtime(manifest, history_paths, journal_path, reader_path, launch_plan,
                     closed_manifest, observations_path=None):
    """Independent offline runtime join used identically by CLI and consumers."""
    provenance = runtime_provenance(manifest, launch_plan, closed_manifest)
    report = evaluate(manifest, history_paths, journal_path, reader_path, observations_path)
    report.update(scope='strict_runtime_history', runtime_safety_acceptance=report['verdict'],
                  provenance=provenance)
    return report


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', required=True)
    p.add_argument('--history', action='append', required=True, help='manifest-file-name=local-path')
    p.add_argument('--journal', required=True)
    p.add_argument('--reader', required=True, help='qualified rateguard_history_inspect executable')
    p.add_argument('--launch-plan', help='frozen source-bound launch plan; required for runtime safety')
    p.add_argument('--closed-manifest', help='native CLOSED manifest; required for runtime safety')
    p.add_argument('--observations', help='native workload observations to join to owner stages')
    args = p.parse_args()
    try:
        paths = dict(arg.split('=', 1) for arg in args.history)
        require(len(paths) == len(args.history), "duplicate history input")
        manifest = load_json(args.manifest)
        report = evaluate_runtime(manifest, paths, args.journal, args.reader, args.launch_plan,
                                  args.closed_manifest, args.observations)
    except (IncompleteEvidence, OSError, subprocess.TimeoutExpired) as error:
        report = {'schema_version': 1, 'verdict': 'UNKNOWN', 'reason': str(error),
                  'runtime_safety_acceptance': 'UNKNOWN', 'performance_acceptance': 'NOT_EVALUATED'}
        if isinstance(error, IncompleteEvidence) and error.diagnostic is not None:
            report['diagnostic'] = error.diagnostic
    except (EvidenceError, ValueError, KeyError, TypeError, StopIteration) as error:
        report = {'schema_version': 1, 'verdict': 'FAIL', 'reason': str(error), 'performance_acceptance': 'NOT_EVALUATED'}
    print(json.dumps(report, sort_keys=True))
    return 0 if report['verdict'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())
