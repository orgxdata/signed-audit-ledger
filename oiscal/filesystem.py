"""POSIX filesystem adapter. Logical broker, not an OS permission boundary."""
import contextlib
import fcntl
import os
import stat
import uuid
from pathlib import Path
from .core import authorization, digest, require, request_body, sha, verify_events


class Filesystem:
    def __init__(self, root, store):
        self.root, self.store = Path(root).absolute(), store
        require(self.root.is_dir() and not self.root.is_symlink(), 'Managed root must be a real directory')
        require(self.root == self.root.resolve(), 'Symlink root ancestry forbidden')
        control = store.path.resolve()
        require(not control.is_relative_to(self.root), 'Evidence and managed root must be disjoint')

    def validate_path(self, name):
        require(type(name) is str and name and not name.startswith('/') and '\\' not in name and '\0' not in name, 'Invalid relative path')
        require(all(p not in ('', '.', '..') for p in name.split('/')), 'Noncanonical path')
        require(any(s['adapter'] == 'filesystem' and name.startswith(s['prefix']) for s in self.store.trust['policy']['scopes']), 'Path outside protected scope')
        return name.split('/')

    @contextlib.contextmanager
    def parent(self, name, create=False):
        parts = self.validate_path(name)
        fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            for part in parts[:-1]:
                if create:
                    try: os.mkdir(part, 0o700, dir_fd=fd); os.fsync(fd)
                    except FileExistsError: pass
                child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                os.close(fd)
                fd = child
            yield fd, parts[-1]
        except OSError as e:
            if isinstance(e, FileNotFoundError): raise
            raise ValueError('Unsafe or inaccessible filesystem path') from e
        finally: os.close(fd)

    def current(self, name):
        try:
            with self.parent(name) as (fd, leaf):
                try: f = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
                except FileNotFoundError: return None
                try:
                    require(stat.S_ISREG(os.fstat(f).st_mode), 'Expected regular file')
                    with os.fdopen(f, 'rb', closefd=False) as stream: return sha(stream.read())
                finally: os.close(f)
        except FileNotFoundError: return None

    @contextlib.contextmanager
    def lock(self):
        lockfile = str(self.store.path) + '.filesystem.lock'
        fd = os.open(lockfile, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally: os.close(fd)

    def propose(self, artifact, data, actor, ttl=300):
        self.validate_path(artifact)
        return request_body(self.store.trust, actor, 'filesystem', artifact, self.current(artifact),
                            None if data is None else sha(data), ttl=ttl)

    def _write(self, artifact, data):
        with self.parent(artifact, create=True) as (fd, leaf):
            if data is None:
                os.unlink(leaf, dir_fd=fd)
                os.fsync(fd)
                return
            temp = '.oiscal-' + uuid.uuid4().hex
            out = os.open(temp, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600, dir_fd=fd)
            try:
                with os.fdopen(out, 'wb') as f:
                    f.write(data)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(temp, leaf, src_dir_fd=fd, dst_dir_fd=fd)
                os.fsync(fd)
            finally:
                try: os.unlink(temp, dir_fd=fd)
                except FileNotFoundError: pass

    def apply(self, request, approvals, data):
        import time
        with self.lock():
            try:
                now = int(time.time())
                req = authorization(request, approvals, self.store.trust, now)
                require(req['adapter'] == 'filesystem', 'Wrong adapter')
                require(req['after'] == (None if data is None else sha(data)), 'Candidate bytes mismatch')
                require(self.current(req['artifact']) == req['before'], 'Baseline changed')
                self.store.reserve(request, approvals, now=now)
            except (ValueError, OSError) as e:
                # Fail closed if denial itself cannot be durably recorded.
                self.store.deny(request, str(e))
                raise ValueError(str(e)) from e
            # Crash or I/O failure leaves durable pending intent. No implicit retry.
            self._write(req['artifact'], data)
            observed = self.current(req['artifact'])
            require(observed == req['after'], 'Post-write mismatch; intent remains pending')
            self.store.settle(req['request_id'], 'change_committed', observed)
            return {'artifact': req['artifact'], 'request_id': req['request_id'], 'state': 'committed'}

    def _inventory(self):
        found, unsafe = {}, []
        prefixes = [s['prefix'] for s in self.store.trust['policy']['scopes'] if s['adapter'] == 'filesystem']
        for directory, dirs, files in os.walk(self.root, followlinks=False):
            for name in list(dirs):
                p = Path(directory)/name
                if p.is_symlink():
                    rel = p.relative_to(self.root).as_posix()
                    if any((rel+'/').startswith(s) or s.startswith(rel+'/') for s in prefixes): unsafe.append(rel)
                    dirs.remove(name)
            for name in files:
                rel = (Path(directory)/name).relative_to(self.root).as_posix()
                if not any(rel.startswith(s) for s in prefixes): continue
                try: found[rel] = self.current(rel)
                except (ValueError, OSError): unsafe.append(rel)
        return found, unsafe

    def scan(self):
        with self.lock():
            result = verify_events(self.store.events(), self.store.trust)
            expected = {k[len('filesystem:'):]: v for k,v in result['latest'].items() if k.startswith('filesystem:')}
            actual, unsafe = self._inventory()
            differences = [{'artifact': p, 'reason': 'unsafe_path'} for p in sorted(unsafe)]
            for name in sorted(set(expected) | set(actual)):
                if name not in expected:
                    differences.append({'artifact': name, 'reason': 'untracked_artifact', 'expected': None, 'observed': actual[name]})
                elif actual.get(name) != expected[name]:
                    differences.append({'artifact': name, 'reason': 'digest_mismatch', 'expected': expected[name], 'observed': actual.get(name)})
            self.store.observe('filesystem', {'type': 'integrity_scan', 'discrepancies': differences, 'pending': result['pending']})
            return {'discrepancies': differences, 'pending': result['pending'], 'checked': len(actual)}

    def reconcile(self):
        with self.lock():
            events = self.store.events()
            result = verify_events(events, self.store.trust)
            pending = {e['body']['event']['request']['body']['request_id']: e['body']['event']['request']['body']
                       for e in events if e['body']['event']['kind'] == 'change_intent'}
            resolved, unresolved = [], []
            for rid in result['pending']:
                req = pending[rid]
                if req['adapter'] != 'filesystem': continue
                try: observed = self.current(req['artifact'])
                except (ValueError, OSError): unresolved.append(rid); continue
                if observed == req['after']: kind = 'change_reconciled'
                elif observed == req['before']: kind = 'change_aborted'
                else: unresolved.append(rid); continue
                self.store.settle(rid, kind, observed)
                resolved.append({'request_id': rid, 'kind': kind})
            self.store.observe('filesystem', {'type': 'reconciliation', 'resolved': resolved, 'unresolved': unresolved})
            return {'resolved': resolved, 'unresolved': unresolved}
