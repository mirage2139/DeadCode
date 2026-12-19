"""Explicit OSV snapshot refresh; scans remain offline."""
import argparse
import io
import json
import os
from pathlib import Path
import tempfile
import time
from urllib.request import urlopen
from zipfile import ZipFile
from .osv_import import convert

URL = "https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip"
MAX_DOWNLOAD = 128 * 1024 * 1024
MAX_EXPANDED = 512 * 1024 * 1024


def cache_path():
    base = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("XDG_CACHE_HOME")
    return (Path(base) if base else Path.home() / ".cache") / "deadcode-suite" / "advisories.json"


def refresh():
    with urlopen(URL, timeout=60) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError("insecure redirect")
        raw = response.read(MAX_DOWNLOAD + 1)
    if len(raw) > MAX_DOWNLOAD:
        raise ValueError("OSV archive exceeds download limit")
    records = []
    with ZipFile(io.BytesIO(raw)) as archive:
        entries = [item for item in archive.infolist() if item.filename.endswith(".json")]
        if not entries or sum(item.file_size for item in entries) > MAX_EXPANDED:
            raise ValueError("invalid or oversized OSV archive")
        for item in entries:
            if item.file_size > 2 * 1024 * 1024:
                raise ValueError("oversized OSV record")
            records.append(json.loads(archive.read(item)))
    snapshot = convert(records)
    if not snapshot["advisories"]:
        raise ValueError("empty OSV snapshot")
    path = cache_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as handle:
            temporary = Path(handle.name)
            json.dump(snapshot, handle, separators=(",", ":"))
        if temporary.stat().st_size > MAX_DOWNLOAD:
            raise ValueError("snapshot exceeds size limit")
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return path


def refresh_if_needed(root, notify, max_age=86400):
    if (root / "deadcode-advisories.json").exists():
        return
    if not any((root / name).is_file() for name in ("uv.lock", "poetry.lock")):
        return
    try:
        path = cache_path()
        if path.is_file() and time.time() - path.stat().st_mtime < max_age:
            return
        notify("Refreshing local OSV advisory cache (no project data uploaded)...")
        refresh()
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        notify("OSV refresh failed; using previous snapshot if available (" + type(exc).__name__ + ").")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--refresh", action="store_true", required=True)
    parser.parse_args()
    print(refresh())


if __name__ == "__main__":
    main()
