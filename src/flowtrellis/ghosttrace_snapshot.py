"""Private, descriptor-anchored file reads for opt-in GhostTrace snapshots."""
from contextlib import contextmanager
import hashlib
import os
from pathlib import Path
import stat

MAX_SOURCE_BYTES = 2 * 1024 * 1024
MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024


class SnapshotError(ValueError):
    """Generic snapshot failure; doesn't quote path or file contents."""


def _directory_flags():
    if (os.open not in os.supports_dir_fd or os.stat not in os.supports_dir_fd
            or os.stat not in os.supports_follow_symlinks or not hasattr(os, "O_NOFOLLOW")
            or not hasattr(os, "O_DIRECTORY") or not hasattr(os, "O_NONBLOCK")):
        raise SnapshotError("source snapshots require no-follow directory-relative opens on this platform")
    return os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW


@contextmanager
def _directory(anchor, components, flags):
    current = None
    try:
        for part in components:
            previous = current
            current = os.open(part, flags, dir_fd=previous if previous is not None else anchor)
            if previous is not None:
                os.close(previous)
        yield anchor if current is None else current
    finally:
        if current is not None:
            os.close(current)


def _stat_key(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def _digest_source(parent, name, budget):
    selected = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if not stat.S_ISREG(selected.st_mode) or selected.st_nlink != 1:
        raise SnapshotError("expected a regular, nonlinked source file")
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=parent), "rb") as stream:
        before = os.fstat(stream.fileno())
        if _stat_key(selected) != _stat_key(before):
            raise SnapshotError("source file changed during snapshot")
        limit = min(MAX_SOURCE_BYTES, budget)
        if before.st_size > limit:
            raise SnapshotError("source snapshot exceeds byte limits")
        raw = stream.read(limit + 1)
        if len(raw) > limit:
            raise SnapshotError("source snapshot exceeds byte limits")
        if _stat_key(before) != _stat_key(os.fstat(stream.fileno())) or len(raw) != before.st_size:
            raise SnapshotError("source file changed during snapshot")
        return hashlib.sha256(raw).hexdigest(), len(raw)


def digest_selected_sources(root: Path, paths: tuple[str, ...]) -> dict[str, str]:
    """Hash validated canonical POSIX .py paths from an explicit caller selection."""
    flags = _directory_flags()
    root = root.absolute()
    if root.anchor != "/" or ".." in root.parts:
        raise SnapshotError("source root must be a local path without parent components")
    digests = {}
    remaining = MAX_SNAPSHOT_BYTES
    try:
        # Start at the anchor so symlinks in the root's ancestors are rejected too.
        with _directory(None, root.parts, flags) as root_fd:
            for path in paths:
                parts = path.split("/")
                if any(p in {"", ".", ".."} or "\\" in p or ":" in p for p in parts):
                    raise SnapshotError("noncanonical source snapshot path")
                with _directory(root_fd, parts[:-1], flags) as parent:
                    digests[path], size = _digest_source(parent, parts[-1], remaining)
                    remaining -= size
    except (OSError, OverflowError) as exc:
        raise SnapshotError("could not read source snapshot without following links") from exc
    return digests
