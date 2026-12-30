"""Stateful independent local witness. Keep its database/key outside recorder custody."""
import os
import sqlite3
from pathlib import Path
from .core import canonical,loads,checkpoint,digest,require

class Witness:
    def __init__(self,path,trust,key,key_id):
        self.path=Path(path);self.trust=trust;self.key=key;self.key_id=key_id
        self.path.parent.mkdir(parents=True,exist_ok=True,mode=0o700)
    def issue(self,events,now=None):
        db=sqlite3.connect(self.path,timeout=30,isolation_level=None)
        try:
            os.chmod(self.path,0o600)
            db.execute('PRAGMA synchronous=FULL');db.execute('BEGIN IMMEDIATE')
            db.execute('CREATE TABLE IF NOT EXISTS witness (id INTEGER PRIMARY KEY CHECK(id=1), checkpoint TEXT NOT NULL)')
            row=db.execute('SELECT checkpoint FROM witness WHERE id=1').fetchone()
            previous=loads(row[0]) if row else None
            cp=checkpoint(events,self.trust,self.key,self.key_id,previous=previous,now=now)
            db.execute('INSERT OR REPLACE INTO witness VALUES(1,?)',(canonical(cp).decode(),))
            db.commit();return cp
        except Exception:db.rollback();raise
        finally:db.close()
