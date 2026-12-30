"""Transactional SQLite writer; every append re-verifies signed history."""
import os
import sqlite3
import tempfile
import time
from contextlib import closing
from pathlib import Path
from .core import canonical, loads, digest, require, sign, verify_events, validate_trust


def read_events(path, trust):
    """Public read-only database access; cannot create a ledger or access signing keys."""
    uri=Path(path).resolve().as_uri()+'?mode=ro'
    db=sqlite3.connect(uri,uri=True)
    try:
        events=Store._read(db)
        verify_events(events,trust)
        return events
    finally:db.close()


class Store:
    def __init__(self, path, trust, recorder_key, recorder_id):
        self.path = Path(path)
        self.trust = validate_trust(trust)
        self.key, self.key_id = recorder_key, recorder_id
        self.path.parent.mkdir(parents=True, exist_ok=True)
        # Never generates keys. Caller provisions recorder separately.
        with closing(self.connect()) as db:
            db.execute('CREATE TABLE IF NOT EXISTS events (seq INTEGER PRIMARY KEY, envelope TEXT NOT NULL)')
        os.chmod(self.path, 0o600)

    def connect(self):
        db = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        db.execute('PRAGMA synchronous=FULL')
        db.execute('PRAGMA journal_mode=DELETE')
        return db

    @staticmethod
    def _read(db):
        rows = db.execute('SELECT seq,envelope FROM events ORDER BY seq').fetchall()
        require([r[0] for r in rows] == list(range(1, len(rows)+1)), 'Database sequence gap')
        return [loads(r[1]) for r in rows]

    def events(self):
        with closing(self.connect()) as db:
            events = self._read(db)
            verify_events(events, self.trust)
            return events

    def _append(self, event, now=None):
        now = int(time.time()) if now is None else now
        db = self.connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            events = self._read(db)
            result = verify_events(events, self.trust)
            body = {'v': 2, 'ledger_id': self.trust['ledger_id'], 'tenant': self.trust['tenant'],
                    'trust': digest(self.trust), 'seq': len(events)+1, 'prev': result['head'], 'time': now, 'event': event}
            env = sign(self.key, 'recorder', self.key_id, body)
            verify_events(events + [env], self.trust)
            db.execute('INSERT INTO events VALUES (?,?)', (body['seq'], canonical(env).decode()))
            db.commit()
            return env
        except Exception:
            db.rollback()
            raise
        finally: db.close()

    def reserve(self, request, approvals, now=None):
        return self._append({'kind': 'change_intent', 'request': request, 'approvals': approvals}, now)

    def settle(self, request_id, kind, observed, now=None):
        require(kind in ('change_committed', 'change_aborted', 'change_reconciled'), 'Invalid settlement kind')
        return self._append({'kind': kind, 'request_id': request_id, 'observed': observed}, now)

    def observe(self, adapter, data, dedup=None, now=None):
        return self._append({'kind': 'observation', 'adapter': adapter, 'data': data, 'dedup': dedup or []}, now)

    def deny(self, request, reason, now=None):
        return self._append({'kind': 'change_denied', 'request_digest': digest(request), 'reason': str(reason)[:300]}, now)

    def export(self, target):
        target = Path(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        events = self.events()
        fd, name = tempfile.mkstemp(dir=target.parent, prefix='.oiscal-export-')
        try:
            with os.fdopen(fd, 'wb') as out:
                for e in events: out.write(canonical(e) + b'\n')
                out.flush()
                os.fsync(out.fileno())
            os.replace(name, target)
            if os.name == 'posix':
                dfd = os.open(target.parent, os.O_RDONLY | os.O_DIRECTORY)
                try: os.fsync(dfd)
                finally: os.close(dfd)
        finally:
            if os.path.exists(name): os.unlink(name)
        return {'count': len(events), 'path': str(target)}
