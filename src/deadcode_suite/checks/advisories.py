"""Offline advisory matching against an explicitly supplied local snapshot."""
import json
from ..advisory_cache import cache_path
from packaging.utils import canonicalize_name
from packaging.specifiers import SpecifierSet
from ..fileio import read_text
from ..model import ScanError


def load_advisories(root):
    filename = "deadcode-advisories.json"
    path = root / filename
    if not path.exists() and not path.is_symlink():
        path = cache_path()
        if not path.exists():
            return {}, []
    try:
        if path.is_symlink() or path.stat().st_size > 128 * 1024 * 1024:
            raise ValueError('unsafe snapshot')
        data = json.loads(path.read_text(encoding='utf-8'))
        if not isinstance(data, dict) or data.get("schema_version") != 1 or not isinstance(data.get("advisories"), list):
            raise ValueError("invalid advisory schema")
        index = {}
        for record in data["advisories"]:
            name, identifier, affected = record["package"], record["id"], record["affected"]
            if not all(isinstance(v, str) and v.strip() for v in (name, identifier, affected)):
                raise ValueError("invalid advisory fields")
            if not identifier.startswith(("CVE-", "GHSA-", "PYSEC-", "OSV-")) or not all(c.isascii() and (c.isalnum() or c == "-") for c in identifier):
                raise ValueError("invalid advisory identifier")
            index.setdefault(canonicalize_name(name), []).append((identifier, SpecifierSet(affected)))
        return index, []
    except (OSError, ValueError, UnicodeError, TypeError, KeyError, RecursionError):
        return {}, [ScanError(filename, "invalid or unreadable local advisory snapshot")]


def match_advisories(index, name, version):
    return sorted({identifier for identifier, affected in index.get(name, ()) if affected.contains(version, prereleases=True)})
