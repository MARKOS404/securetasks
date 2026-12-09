"""Create and verify a consistent SQLite backup without replacing existing files."""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import tempfile
import time


def backup_database(source, destination):
    source = Path(source).resolve(strict=True)
    destination = Path(destination).absolute()
    if source == destination.resolve():
        raise ValueError("Source and destination must differ")
    # Exclusive creation also rejects an existing symlink or existing backup.
    with destination.open("xb"):
        pass
    started = time.monotonic()
    try:
        with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True)) as origin:
            with closing(sqlite3.connect(destination)) as target:
                origin.backup(target)
                result = target.execute("PRAGMA integrity_check").fetchone()[0]
                if result != "ok":
                    raise RuntimeError("Backup integrity check failed")
        # Restore into a separate temporary database, then check the restored file.
        with tempfile.TemporaryDirectory() as temporary:
            with closing(sqlite3.connect(destination.as_uri() + "?mode=ro", uri=True)) as snapshot:
                with closing(sqlite3.connect(str(Path(temporary) / "restored.db"))) as restored:
                    snapshot.backup(restored)
                    if restored.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise RuntimeError("Restore integrity check failed")
        return {"integrity_check": "ok", "restore_integrity_check": "ok",
                "sha256": hashlib.sha256(destination.read_bytes()).hexdigest(),
                "bytes": destination.stat().st_size,
                "elapsed_seconds": round(time.monotonic() - started, 3)}
    except Exception:
        # Only the file this invocation created is removed on failure.
        destination.unlink(missing_ok=True)
        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(backup_database(args.source, args.destination), indent=2))
