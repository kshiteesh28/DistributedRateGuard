"""Read only fixed-schema synthetic TLS observations from CTest output."""
import json
from pathlib import Path

BOOLS = {'diagnostic_only', 'read_first', 'fixed_version_bounds',
         'old_chain_valid', 'old_key_matches', 'roots_differ',
         'negative_server_chain', 'negative_server_pin_uri',
         'old_certificate_sent', 'negative_h2', 'original_acceptance'}
INTS = {'minimum_set_calls', 'completed_handshake_version',
        'positive_before_code', 'positive_after_code',
        'old_handler_calls', 'fatal_certificate_alert'}


def records(path):
    path = Path(path)
    if path.stat().st_size > 1048576:
        raise ValueError('diagnostic_log_cap')
    result = []
    for line in path.read_text().splitlines():
        if not line.startswith('{'):
            continue
        try:
            value = json.loads(line)
        except ValueError:
            continue
        if type(value) is not dict or value.get('diagnostic_only') is not True:
            continue
        if (set(value) != BOOLS | INTS | {'tls_version'} or
                any(type(value[k]) is not bool for k in BOOLS) or
                any(type(value[k]) is not int or not 0 <= value[k] <= 65536 for k in INTS) or
                value['tls_version'] not in ('1.2', '1.3')):
            raise ValueError('diagnostic_schema_rejected')
        proof = (value['positive_before_code'] == 3 and value['positive_after_code'] == 3
                 and value['fatal_certificate_alert'] in (42, 46, 48)
                 and all(value[k] for k in ('old_chain_valid', 'old_key_matches', 'roots_differ',
                     'negative_server_chain', 'negative_server_pin_uri',
                     'old_certificate_sent', 'negative_h2')))
        if value['original_acceptance'] != proof:
            raise ValueError('native_rejection_predicate_mismatch')
        result.append(value)
    if len(result) != 4 or {(r['tls_version'], r['read_first']) for r in result} != {
            ('1.2', False), ('1.2', True), ('1.3', False), ('1.3', True)}:
        raise ValueError('diagnostic_case_inventory')
    return result
