#!/usr/bin/env python3
"""Build one source-verified gRPC prototype on the qualified Linux runner.

This does not qualify a release or replace the production SDK lock.
APT must already have signed Ubuntu source indexes configured.
"""
import argparse
import email.parser
import hashlib
import json
from pathlib import Path
import re
import subprocess

SOURCE_VERSION = '1.51.1-4.1build5'
FILES = ('src/core/tsi/ssl_transport_security.cc',
         'src/core/lib/security/transport/security_handshaker.cc')
MAX_ARCHIVE = 128 << 20


def need(condition, reason):
    if not condition:
        raise ValueError(reason)


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as stream:
        for block in iter(lambda: stream.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def source_manifest(dsc):
    raw = Path(dsc).read_text()
    need(len(raw.encode()) <= 65536, 'dsc_size')
    if raw.startswith('-----BEGIN PGP SIGNED MESSAGE-----'):
        raw = raw.split('\n\n', 1)[1].split('-----BEGIN PGP SIGNATURE-----', 1)[0]
        raw = '\n'.join(line[2:] if line.startswith('- ') else line for line in raw.splitlines())
    fields = email.parser.Parser().parsestr(raw)
    need(all(len(fields.get_all(key, [])) == 1 for key in
             ('Source', 'Version', 'Format', 'Checksums-Sha256')), 'duplicate_source_fields')
    need(fields['Source'] == 'grpc' and fields['Version'] == SOURCE_VERSION,
         'source_package_identity')
    need(fields['Format'] == '3.0 (quilt)', 'source_format')
    entries = []
    for line in fields.get('Checksums-Sha256', '').splitlines():
        if not line.strip():
            continue
        values = line.split()
        need(len(values) == 3, 'source_checksum_fields')
        sha, size, name = values
        need(re.fullmatch('[0-9a-f]{64}', sha) is not None, 'source_checksum')
        need(size.isdecimal() and 0 < int(size) <= MAX_ARCHIVE, 'source_archive_size')
        need(re.fullmatch('[A-Za-z0-9][A-Za-z0-9.+~_-]{0,200}', name) is not None,
             'source_archive_name')
        entries.append(dict(name=name, bytes=int(size), sha256=sha))
    need(0 < len(entries) <= 4 and len({e['name'] for e in entries}) == len(entries),
         'source_archive_inventory')
    need(sum(e['bytes'] for e in entries) <= 256 << 20, 'source_aggregate_cap')
    for entry in entries:
        path = Path(dsc).parent / entry['name']
        need(path.is_file() and not path.is_symlink(), 'source_archive_missing')
        need(path.stat().st_size == entry['bytes'] and digest(path) == entry['sha256'],
             'source_archive_mismatch')
    return entries


def verify_files(source, expected):
    need(set(expected) == set(FILES), 'patched_file_inventory')
    for name in FILES:
        path = source / name
        need(path.is_file() and not path.is_symlink() and digest(path) == expected[name],
             'source_file_mismatch:' + name)


def run(args, cwd=None):
    subprocess.run([str(a) for a in args], cwd=cwd, check=True, timeout=1800)


def build(repository, output, with_fault_tests=False):
    repository = repository.resolve(strict=True)
    output = output.absolute()
    need(not output.exists() and not output.is_symlink(), 'fresh_output_required')
    output.mkdir(mode=0o700, parents=True)
    inputs = json.loads((repository / 'docs/sdk/patches/grpc-1.51.1-bounded-fatal-output.inputs.json').read_text())
    need(inputs['ubuntu_source_version'] == SOURCE_VERSION, 'prototype_source_version')
    patch = repository / 'docs/sdk/patches/grpc-1.51.1-bounded-fatal-output.patch'
    need(digest(patch) == inputs['patch_sha256'], 'local_patch_mismatch')
    downloads = output / 'source-download'
    downloads.mkdir(mode=0o700)
    # APT validates the signed distribution source index and archive hashes.
    run(['apt-get', 'source', '--download-only', 'grpc=' + SOURCE_VERSION], downloads)
    descriptors = list(downloads.glob('*.dsc'))
    need(len(descriptors) == 1, 'source_descriptor_inventory')
    dsc = descriptors[0]
    archives = source_manifest(dsc)
    source = output / 'source'
    run(['dpkg-source', '-x', dsc, source])
    verify_files(source, inputs['expected_quilt_applied_files_sha256'])
    run(['patch', '--dry-run', '--batch', '--fuzz=0', '-p1', '-i', patch], source)
    run(['patch', '--batch', '--fuzz=0', '-p1', '-i', patch], source)
    verify_files(source, inputs['expected_patched_files_sha256'])
    test_overlay = None
    if with_fault_tests:
        fragment = repository / 'tests/sdk/native-fault-tests.cmake'
        cmake_file = source / 'CMakeLists.txt'
        test_overlay = {'original_cmake_sha256': digest(cmake_file),
            'fragment_sha256': digest(fragment),
            'tests_sha256': {name: digest(repository / 'tests/sdk' / name) for name in
                ('fatal_output_tsi_test.cc', 'fatal_output_handshaker_test.cc')}}
        with cmake_file.open('a') as stream:
            stream.write('\ninclude("${RATEGUARD_REPOSITORY}/tests/sdk/native-fault-tests.cmake")\n')
    prefix, binary = output / 'prefix', output / 'build'
    options = [
        '-DCMAKE_BUILD_TYPE=RelWithDebInfo', '-DBUILD_SHARED_LIBS=ON',
        '-DCMAKE_INSTALL_PREFIX=' + str(prefix), '-DgRPC_INSTALL_LIBDIR=lib',
        '-DCMAKE_INSTALL_RPATH=$ORIGIN', '-DgRPC_INSTALL=ON',
        '-DgRPC_BUILD_TESTS=OFF', '-DgRPC_BUILD_CODEGEN=ON',
        '-DgRPC_BUILD_GRPC_CPP_PLUGIN=ON',
        '-DgRPC_ABSL_PROVIDER=package', '-DgRPC_CARES_PROVIDER=package',
        '-DgRPC_PROTOBUF_PROVIDER=package', '-DgRPC_RE2_PROVIDER=package',
        '-DgRPC_SSL_PROVIDER=package', '-DgRPC_ZLIB_PROVIDER=package',
    ]
    for language in ('CSHARP', 'NODE', 'OBJECTIVE_C', 'PHP', 'PYTHON', 'RUBY'):
        options.append('-DgRPC_BUILD_GRPC_' + language + '_PLUGIN=OFF')
    if with_fault_tests:
        options.append('-DRATEGUARD_REPOSITORY=' + str(repository))
    run(['cmake', '-S', source, '-B', binary, '-G', 'Ninja', *options])
    run(['cmake', '--build', binary, '--parallel', '2'])
    run(['cmake', '--install', binary])
    libraries = {}
    for stem in ('grpc', 'grpc++', 'gpr'):
        link = prefix / 'lib' / ('lib' + stem + '.so')
        path = link.resolve(strict=True)
        need(path.is_relative_to(prefix), 'sdk_library_outside_prefix')
        libraries[stem] = dict(path=str(path.relative_to(prefix)), sha256=digest(path))
    report = dict(schema_version=1, status='PROTOTYPE_NOT_QUALIFIED',
        source_version=SOURCE_VERSION, dsc_sha256=digest(dsc), source_archives=archives,
        local_patch_sha256=digest(patch), patched_files=inputs['expected_patched_files_sha256'],
        cmake_options=options, libraries=libraries, test_build_overlay=test_overlay,
        build_only_packages={'libprotoc-dev': subprocess.check_output(
            ['dpkg-query', '-W', '-f=${Version}', 'libprotoc-dev'], text=True).strip()},
        compiler=subprocess.check_output(['c++', '--version'], text=True).splitlines()[0],
        production_sdk_lock_changed=False,
        remaining=['native failure/write/cancellation/deadline fault tests',
                   'two clean SDK and application reproductions',
                   'full sanitizer, image, VM and numerical release qualification'])
    (output / 'prototype-build.json').write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(dict(status=report['status'], libraries=libraries), sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repository', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--with-fault-tests', action='store_true')
    args = parser.parse_args()
    build(args.repository, args.output, args.with_fault_tests)


if __name__ == '__main__':
    main()
