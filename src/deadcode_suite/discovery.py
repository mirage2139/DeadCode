"""Read-only, bounded project discovery and shared Python AST parsing."""
import ast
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


def discover(root: Path, config: Config) -> tuple[list[Source], list[ScanError]]:
    sources, errors = [], []

    def excluded(path: Path) -> bool:
        rel = path.relative_to(root).as_posix()
        return any(fnmatchcase(rel, p) or fnmatchcase(path.name, p) for p in config.exclude)

    def walk_error(exc: OSError) -> None:
        errors.append(ScanError(".", f"directory traversal failed: {exc.strerror}"))

    for directory, dirs, files in os.walk(root, followlinks=False, onerror=walk_error):
        current = Path(directory)
        dirs[:] = sorted(d for d in dirs if d not in DEFAULT_EXCLUDES
                         and not (current / d).is_symlink()
                         and not getattr(current / d, "is_junction", lambda: False)()
                         and not (current / d / "pyvenv.cfg").is_file() and not excluded(current / d))
        for filename in sorted(files):
            path = current / filename
            if path.suffix != ".py" or path.is_symlink() or excluded(path):
                continue
            relative = path.relative_to(root).as_posix()
            try:
                text = read_text(path, python=True)
                tree = ast.parse(text, filename=relative)
                sources.append(Source(relative, tree, text))
            except (OSError, ValueError, UnicodeError, SyntaxError, RecursionError, LookupError) as exc:
                errors.append(ScanError(relative, f"cannot parse Python source ({type(exc).__name__})"))
    return sources, errors
