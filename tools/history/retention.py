"""D7 housekeeping for a dedicated local synthetic-history export directory."""
from __future__ import annotations

import argparse
import os
import re
import stat
import time
from pathlib import Path

RETENTION_SECONDS = 7 * 24 * 60 * 60
# Exporters choose the creation second once and keep it when a file is copied.
LOCAL_HISTORY = re.compile(r"rg-history-v1-([0-9]{1,12})-[0-9a-f]{32}\.bin(?:\.partial)?", re.ASCII)


def expire_local_exports(directory: Path, now_seconds: int) -> int:
    """Remove expired managed files. Caller owns and serializes this directory."""
    if now_seconds < 0:
        raise ValueError("negative UTC time")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(directory, flags)
    removed = 0
    try:
        with os.scandir(fd) as entries:
            for entry in entries:
                match = LOCAL_HISTORY.fullmatch(entry.name)
                if match is None or now_seconds - int(match[1]) < RETENTION_SECONDS:
                    continue
                if stat.S_ISREG(entry.stat(follow_symlinks=False).st_mode):
                    os.unlink(entry.name, dir_fd=fd)
                    removed += 1
    finally:
        os.close(fd)
    return removed


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="private local history directory")
    args = parser.parse_args()
    print(expire_local_exports(args.directory, int(time.time())))


# Runtime exports have different names from the original flat binary exporter.
# This separate registry never treats a filename pattern or recursive scan as
# ownership. It is Unix-only, as is the supported Docker Linux runtime.
import contextlib
import fcntl
import json
import uuid

INDEX_CAP = 2 * 1024 * 1024
RUN_CAP = 256
FILE_CAP = 8192
PER_RUN_CAP = 1024
MARKER = '.rg-local-export-root-v1.json'
LIVE = '.rg-local-export-live-v1.lock'
INDEX = 'runtime-exports-v1.json'
LOCK = '.runtime-exports-v1.lock'


class RetentionError(ValueError):
    pass


class RetentionBusy(RetentionError):
    pass


def _need(value, reason):
    if not value:
        raise RetentionError(reason)


def _second(value):
    _need(type(value) is int and 0 <= value < (1 << 63), 'invalid_utc_second')
    return value


def _relative(value):
    _need(type(value) is str and 0 < len(value) <= 2048, 'invalid_export_relative_path')
    parts = value.split('/')
    _need(len(parts) <= 16 and all(part not in ('', '.', '..', MARKER, LIVE) and
          len(part) <= 128 and re.fullmatch(r'[A-Za-z0-9_.-]+', part) for part in parts),
          'invalid_export_relative_path')
    return parts


def _identity(metadata):
    return dict(uid=metadata.st_uid, device=metadata.st_dev, inode=metadata.st_ino)


def _owned(metadata, private=False):
    _need(metadata.st_uid == os.getuid(), 'ownership_mismatch')
    if private:
        _need(metadata.st_mode & 0o077 == 0, 'private_permissions_required')


def _absolute_directory(path, private=True):
    path = Path(path)
    _need(path.is_absolute() and '..' not in path.parts and len(str(path)) <= 4096 and
          len(path.parts) <= 256, 'bounded_absolute_directory_required')
    descriptor = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
        if private:
            _owned(os.fstat(descriptor), private=True)
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _json_bytes(value):
    return (json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)+'\n').encode()


def _read(fd, name, cap=INDEX_CAP):
    child = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        metadata = os.fstat(child)
        _owned(metadata, private=True)
        _need(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1 and metadata.st_size <= cap,
              'bounded_private_regular_record_required')
        with os.fdopen(child, 'rb') as stream:
            child = None
            data = stream.read(cap+1)
        _need(len(data) <= cap, 'registry_record_cap')
        def pairs(items):
            result = {}
            for key, value in items:
                _need(key not in result, 'duplicate_registry_field')
                result[key] = value
            return result
        return json.loads(data, object_pairs_hook=pairs)
    finally:
        if child is not None:
            os.close(child)


def _write(fd, name, value, exclusive=False):
    data = _json_bytes(value)
    _need(len(data) <= INDEX_CAP, 'registry_record_cap')
    temporary = '.retention-'+uuid.uuid4().hex+'.tmp'
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=fd)
    try:
        with os.fdopen(descriptor, 'wb') as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if exclusive:
            os.link(temporary, name, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
        else:
            os.replace(temporary, name, src_dir_fd=fd, dst_dir_fd=fd)
        os.fsync(fd)
    finally:
        try:
            os.unlink(temporary, dir_fd=fd)
        except FileNotFoundError:
            pass  # Successful replace already consumed this exact temporary.


def _guard(fd, name, create=False):
    flags = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    descriptor = os.open(name, flags, 0o600, dir_fd=fd)
    try:
        metadata = os.fstat(descriptor)
        _owned(metadata, private=True)
        _need(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1,
              'private_regular_guard_required')
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise RetentionBusy('retention_guard_busy') from error
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _parent(fd, relative):
    parts = _relative(relative)
    descriptor = os.dup(fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=descriptor)
            try:
                _owned(os.fstat(child))
            except BaseException:
                os.close(child)
                raise
            os.close(descriptor)
            descriptor = child
        return descriptor, parts[-1]
    except BaseException:
        os.close(descriptor)
        raise


def _file_identity(fd, relative):
    parent, name = _parent(fd, relative)
    try:
        metadata = os.stat(name, dir_fd=parent, follow_symlinks=False)
        _owned(metadata)
        _need(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1, 'registered_regular_file_required')
        return _identity(metadata)
    finally:
        os.close(parent)


class RuntimeExportRegistry:
    """Private bounded index; methods serialize each index access.

    Caller supplies a canonical absolute registry directory with an existing
    parent. Only this new directory is created. Published artifacts must never
    be registered. Call cleanup at tool startup and surface its full status.
    """
    def __init__(self, directory):
        self.directory = Path(directory)
        _need(self.directory.is_absolute() and self.directory.name not in ('', '.', '..'),
              'absolute_registry_required')
        parent = _absolute_directory(self.directory.parent, private=False)
        created = False
        try:
            try:
                os.mkdir(self.directory.name, 0o700, dir_fd=parent)
                created = True
            except FileExistsError:
                pass
            self.fd = os.open(self.directory.name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
        finally:
            os.close(parent)
        try:
            _owned(os.fstat(self.fd), private=True)
            if created:
                guard = _guard(self.fd, LOCK, create=True)
                try:
                    marker = dict(schema_version=1, registry_id=uuid.uuid4().hex,
                                  identity=_identity(os.fstat(self.fd)))
                    _write(self.fd, MARKER, marker, exclusive=True)
                    _write(self.fd, INDEX, dict(schema_version=1, registry_id=marker['registry_id'], runs=[]), exclusive=True)
                finally:
                    os.close(guard)
            self.marker = _read(self.fd, MARKER, 4096)
            _need(self.marker.get('schema_version') == 1 and
                  re.fullmatch('[0-9a-f]{32}', self.marker.get('registry_id', '')) and
                  self.marker.get('identity') == _identity(os.fstat(self.fd)), 'registry_identity_mismatch')
        except BaseException:
            os.close(self.fd)
            self.fd = None
            raise

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def __enter__(self):
        return self

    def __exit__(self, *unused):
        self.close()

    @contextlib.contextmanager
    def _locked(self):
        _need(self.fd is not None, 'registry_closed')
        guard = _guard(self.fd, LOCK)
        try:
            current = _absolute_directory(self.directory)
            try:
                _need(_identity(os.fstat(current)) == _identity(os.fstat(self.fd)),
                      'registry_directory_replaced')
            finally:
                os.close(current)
            marker = _read(self.fd, MARKER, 4096)
            _need(marker == self.marker and marker['identity'] == _identity(os.fstat(self.fd)),
                  'registry_identity_mismatch')
            index = _read(self.fd, INDEX)
            self._validate(index)
            yield index
        finally:
            os.close(guard)

    def _validate(self, index):
        _need(type(index) is dict and set(index) == {'schema_version', 'registry_id', 'runs'} and
              index['schema_version'] == 1 and index['registry_id'] == self.marker['registry_id'] and
              type(index['runs']) is list and len(index['runs']) <= RUN_CAP, 'invalid_registry')
        ids, roots, files = set(), set(), 0
        for run in index['runs']:
            _need(type(run) is dict and set(run) == {'run_id', 'root', 'root_identity', 'marker', 'guard_identity',
                  'created_seconds', 'finalized', 'files'} and re.fullmatch('[0-9a-f]{32}', run['run_id']) and
                  run['run_id'] not in ids and type(run['root']) is str and Path(run['root']).is_absolute() and
                  run['root'] not in roots and type(run['finalized']) is bool and
                  type(run['files']) is dict and len(run['files']) <= PER_RUN_CAP, 'invalid_run_record')
            expected_marker = dict(schema_version=1, registry_id=self.marker['registry_id'],
                                   run_id=run['run_id'], root_identity=run['root_identity'],
                                   created_seconds=run['created_seconds'])
            _need(run['marker'] == expected_marker, 'run_marker_binding_mismatch')
            for identity in (run['root_identity'], run['guard_identity']):
                _need(type(identity) is dict and set(identity) == {'uid', 'device', 'inode'} and
                      all(type(v) is int and v >= 0 for v in identity.values()) and
                      identity['uid'] == os.getuid(), 'invalid_registered_identity')
            ids.add(run['run_id']); roots.add(run['root']); _second(run['created_seconds'])
            for path, record in run['files'].items():
                _relative(path)
                _need(type(record) is dict and set(record) == {'created_seconds', 'identity'}, 'invalid_file_record')
                _second(record['created_seconds'])
                _need(record['identity'] is None or type(record['identity']) is dict and
                      set(record['identity']) == {'uid', 'device', 'inode'} and
                      all(type(v) is int and v >= 0 for v in record['identity'].values()) and
                      record['identity']['uid'] == os.getuid(), 'invalid_registered_identity')
                files += 1
        _need(files <= FILE_CAP, 'registry_file_cap')

    def _save(self, index):
        self._validate(index)
        _write(self.fd, INDEX, index)

    def _run_root(self, run):
        fd = _absolute_directory(run['root'])
        try:
            _need(_identity(os.fstat(fd)) == run['root_identity'] and
                  _read(fd, MARKER, 4096) == run['marker'], 'run_root_identity_mismatch')
            return fd
        except BaseException:
            os.close(fd)
            raise

    def begin_run(self, root, created_seconds, planned=()):
        """Adopt a caller-created empty0700 output root, before any writers.

        Hold the returned handle until every producer has stopped. Plan exact
        relative export paths before traffic; bind/register once files exist.
        """
        _second(created_seconds)
        root = Path(root)
        _need(type(planned) in (list, tuple) and len(planned) <= PER_RUN_CAP, 'bounded_planned_paths_required')
        for path in planned:
            _relative(path)
        fd = _absolute_directory(root)
        guard = handle = None
        try:
            _need(not os.listdir(fd), 'new_empty_run_root_required')
            guard = _guard(fd, LIVE, create=True)
            run_id = uuid.uuid4().hex
            marker = dict(schema_version=1, registry_id=self.marker['registry_id'], run_id=run_id,
                          root_identity=_identity(os.fstat(fd)), created_seconds=created_seconds)
            _write(fd, MARKER, marker, exclusive=True)
            record = dict(run_id=run_id, root=str(root), root_identity=_identity(os.fstat(fd)), marker=marker,
                          guard_identity=_identity(os.fstat(guard)), created_seconds=created_seconds,
                          finalized=False, files={})
            with self._locked() as index:
                _need(len(index['runs']) < RUN_CAP, 'registry_run_cap')
                index['runs'].append(record)
                self._save(index)
            handle = RuntimeExportRun(self, run_id, fd, guard)
            fd = guard = None
            handle.plan(planned)
            return handle
        except BaseException:
            if handle is not None:
                handle.close()
            if guard is not None:
                os.close(guard)
            if fd is not None:
                os.close(fd)
            raise

    def cleanup(self, now_seconds):
        """Exact registered files only. Missing/ambiguous evidence is visible.

        Never removes directories, markers, keys, unrelated or unregistered
        files. A crashed unfinalized run is not proof that producers stopped.
        """
        _second(now_seconds)
        result = dict(schema_version=1, status='COMPLETE', removed=0, already_missing=0,
                      active_runs=0, retained=0, errors=[])
        with self._locked() as index:
            kept_runs = []
            for run in index['runs']:
                fd = guard = None
                try:
                    fd = self._run_root(run)
                    try:
                        guard = _guard(fd, LIVE)
                    except RetentionBusy:
                        result['active_runs'] += 1
                        kept_runs.append(run)
                        continue
                    _need(_identity(os.fstat(guard)) == run['guard_identity'], 'run_guard_identity_mismatch')
                    if not run['finalized']:
                        raise RetentionError('unfinalized_run_requires_quiescence')
                    remaining = {}
                    for relative, record in run['files'].items():
                        if now_seconds < record['created_seconds']:
                            result['errors'].append(dict(run_id=run['run_id'], reason='utc_time_regression'))
                            remaining[relative] = record
                            continue
                        if now_seconds-record['created_seconds'] < RETENTION_SECONDS:
                            remaining[relative] = record
                            result['retained'] += 1
                            continue
                        parent = None
                        try:
                            parent, name = _parent(fd, relative)
                            actual = os.stat(name, dir_fd=parent, follow_symlinks=False)
                            _owned(actual)
                            _need(stat.S_ISREG(actual.st_mode) and actual.st_nlink == 1 and
                                  _identity(actual) == record['identity'], 'export_identity_mismatch')
                            os.unlink(name, dir_fd=parent)
                            os.fsync(parent)
                            result['removed'] += 1
                        except FileNotFoundError:
                            result['already_missing'] += 1
                        except (OSError, RetentionError) as error:
                            remaining[relative] = record
                            result['errors'].append(dict(run_id=run['run_id'], reason=
                                str(error) if isinstance(error, RetentionError) else 'export_remove_failed'))
                        finally:
                            if parent is not None:
                                os.close(parent)
                    run['files'] = remaining
                    if remaining:
                        kept_runs.append(run)
                except (OSError, RetentionError, ValueError, KeyError, TypeError):
                    kept_runs.append(run)
                    result['errors'].append(dict(run_id=run['run_id'], reason='run_unavailable_or_unfinalized'))
                finally:
                    if guard is not None:
                        os.close(guard)
                    if fd is not None:
                        os.close(fd)
            index['runs'] = kept_runs
            self._save(index)
        if result['errors']:
            result['status'] = 'INCOMPLETE'
        return result


class RuntimeExportRun:
    """Live owner. finalize only after all export-producing workers stop."""
    def __init__(self, registry, run_id, fd, guard):
        self.registry, self.run_id, self.fd, self.guard = registry, run_id, fd, guard

    def _record(self, index):
        _need(self.fd is not None and self.guard is not None, 'export_run_closed')
        rows = [run for run in index['runs'] if run['run_id'] == self.run_id]
        _need(len(rows) == 1 and not rows[0]['finalized'] and
              _identity(os.fstat(self.fd)) == rows[0]['root_identity'] and
              _read(self.fd, MARKER, 4096) == rows[0]['marker'] and
              _identity(os.fstat(self.guard)) == rows[0]['guard_identity'], 'live_run_identity_mismatch')
        return rows[0]

    def plan(self, relative_paths, created_seconds=None):
        """Persist exact export names before writers. Creation time never resets."""
        _need(type(relative_paths) in (list, tuple) and len(relative_paths) <= PER_RUN_CAP,
              'bounded_planned_paths_required')
        for path in relative_paths:
            _relative(path)
        with self.registry._locked() as index:
            record = self._record(index)
            second = record['created_seconds'] if created_seconds is None else _second(created_seconds)
            for path in relative_paths:
                if path in record['files']:
                    _need(record['files'][path]['created_seconds'] == second, 'creation_time_change_rejected')
                else:
                    record['files'][path] = dict(created_seconds=second, identity=None)
            self.registry._save(index)

    def register(self, relative_paths, created_seconds=None):
        """Bind existing planned files; exact identity replay is idempotent."""
        self.plan(relative_paths, created_seconds)
        with self.registry._locked() as index:
            record = self._record(index)
            for path in relative_paths:
                actual = _file_identity(self.fd, path)
                old = record['files'][path]['identity']
                _need(old is None or old == actual, 'export_identity_change_rejected')
                record['files'][path]['identity'] = actual
            self.registry._save(index)

    def finalize(self):
        """Caller has quiesced all writers. Bind planned files that were produced.

        Missing planned files stay explicitly unbound; if they later appear,
        cleanup refuses to delete them. Failures leave the run unfinalized.
        """
        with self.registry._locked() as index:
            record = self._record(index)
            for path, item in record['files'].items():
                try:
                    actual = _file_identity(self.fd, path)
                except FileNotFoundError:
                    continue
                _need(item['identity'] is None or item['identity'] == actual, 'export_identity_change_rejected')
                item['identity'] = actual
            record['finalized'] = True
            self.registry._save(index)
        self.close()

    def close(self):
        """Release guard only; this does not establish producer quiescence."""
        if self.guard is not None:
            os.close(self.guard)
            self.guard = None
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
