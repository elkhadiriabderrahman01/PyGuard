"""Check SQLite and atomically refresh a private rotating snapshot."""
from contextlib import closing
from datetime import date
from pathlib import Path
import sqlite3
import tempfile

from settings import DATABASE, CONFIG


def check(db):
    if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
        raise RuntimeError('SQLite consistency check failed')
    if db.execute('PRAGMA foreign_key_check').fetchone():
        raise RuntimeError('Broken foreign key')


def maintain(path=DATABASE, today=None, slots=CONFIG['backup_slots']):
    slot = (today or date.today()).toordinal() % slots
    folder = path.parent / 'snapshots'
    target = folder / f'pyguard-{slot:02d}.db'
    with closing(sqlite3.connect(path.resolve().as_uri() + '?mode=rw', uri=True)) as db:
        check(db)
        folder.mkdir(mode=0o700, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=folder) as tmp:
            stage = Path(tmp) / 'snapshot.db'
            with closing(sqlite3.connect(stage)) as dest:
                db.backup(dest)
                check(dest)
            stage.chmod(0o600)
            stage.replace(target)
        db.execute('PRAGMA optimize')
    return target


if __name__ == '__main__':
    print('SQLite verified. Snapshot saved to', maintain())
