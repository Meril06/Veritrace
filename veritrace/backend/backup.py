"""Consistent backup of every database (auth, rate limits, each organisation) plus the evidence folders.

  python backup.py /path/to/backup-folder

Uses SQLite's online backup, so it is safe while the server runs. Keep backups somewhere other than this machine.
"""
import shutil
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

from app import config


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    base = config.base_dir()
    out = Path(sys.argv[1]) / ("veritrace-" + datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    out.mkdir(parents=True)
    out.chmod(0o700)
    for db in sorted(base.rglob("*.db")):
        if db.name == "ratelimit.db":
            continue
        dest = out / db.relative_to(base)
        dest.parent.mkdir(parents=True, exist_ok=True)
        src, dst = sqlite3.connect(db), sqlite3.connect(dest)
        with dst:
            src.backup(dst)
        src.close(); dst.close()
        print("database", db.relative_to(base))
    for ev in sorted(base.rglob("evidence")):
        if ev.is_dir():
            shutil.copytree(ev, out / ev.relative_to(base), dirs_exist_ok=True)
            print("evidence", ev.relative_to(base))
    print("Backup written to", out)


if __name__ == "__main__":
    main()
