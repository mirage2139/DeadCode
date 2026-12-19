"""Read-only, bounded project discovery and shared Python AST parsing."""
import ast
import symtable
from functools import cached_property
from dataclasses import dataclass
from fnmatch import fnmatchcase
import os
from pathlib import Path

from .config import Config, DEFAULT_EXCLUDES
from .model import ScanError
from .fileio import read_text

@dataclass(frozen=True)
class Source:
    path: str
    tree: ast.Module
    text: str = ""

    @cached_property
    def lexical_table(self):
        return symtable.symtable(self.text, self.path, "exec")

    @cached_property
    def cfgs(self):
        from .flow import build_cfgs
        return tuple(build_cfgs(self))

    @cached_property
    def nodes(self):
        return tuple(ast.walk(self.tree))



def discover(root: Path, config: Config, cache=None, *,
             scan_dirs: frozenset[tuple[str, ...]] | None = None) -> tuple[list[Source], list[ScanError]]:
    """Parse the whole tree, or only validated repository-relative directory subtrees."""
    if scan_dirs is not None and cache is not None:
        raise ValueError("partial discovery cannot prune a whole-project cache")
    ancestors = ({parts[:end] for parts in scan_dirs for end in range(1, len(parts) + 1)}
                 if scan_dirs is not None else set())
    sources, errors = [], []
    if cache is not None:
        cache.begin()

    def excluded(path: Path) -> bool:
        rel = path.relative_to(root).as_posix()
        return any(fnmatchcase(rel, p) or fnmatchcase(path.name, p) for p in config.exclude)

    def walk_error(exc: OSError) -> None:
        errors.append(ScanError(".", f"directory traversal failed: {exc.strerror}"))

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        current = Path(directory)
        parts = current.relative_to(root).parts
        in_scope = scan_dirs is None or any(parts[:i] in scan_dirs for i in range(len(parts) + 1))
        dirs[:] = sorted(d for d in dirs if (in_scope or (*parts, d) in ancestors)
                         and d not in DEFAULT_EXCLUDES
                         and not (current / d).is_symlink()
                         and not getattr(current / d, "is_junction", lambda: False)()
                         and not (current / d / "pyvenv.cfg").is_file() and not excluded(current / d))
        if not in_scope:
            continue
        for filename in sorted(files):
            path = current / filename
            if path.suffix != ".py" or path.is_symlink() or excluded(path):
                continue
            relative = path.relative_to(root).as_posix()
            try:
                text = read_text(path, python=True)
                sources.append(cache.source(root, relative, text) if cache is not None else Source(relative, ast.parse(text, filename=relative), text))
            except (OSError, ValueError, UnicodeError, SyntaxError, RecursionError, LookupError) as exc:
                errors.append(ScanError(relative, f"cannot parse Python source ({type(exc).__name__})"))
    if cache is not None:
        cache.prune(root, {s.path for s in sources})
    return sources, errors
