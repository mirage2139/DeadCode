"""Project configuration is data, never executable Python."""
from dataclasses import dataclass
from pathlib import Path
import tomllib

from .fileio import read_text

DEFAULT_EXCLUDES = frozenset({
    ".git", ".venv", "venv", "node_modules", "__pycache__", "build", "dist",
    ".tox", ".nox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
})


@dataclass(frozen=True)
class Config:
    exclude: tuple[str, ...] = ()
    ignore: tuple[str, ...] = ()
    complexity_threshold: int = 10
    entry_points: tuple[str, ...] = ()
    bandit_review: bool = False

    def __post_init__(self):
        for name in ("exclude", "ignore", "entry_points"):
            value = getattr(self, name)
            if not isinstance(value, (tuple, list)) or not all(
                isinstance(item, str) and item for item in value
            ):
                raise ValueError(f"{name} must be a list of non-empty strings")
        if type(self.bandit_review) is not bool:
            raise ValueError("bandit_review must be a boolean")
        if type(self.complexity_threshold) is not int or self.complexity_threshold < 1:
            raise ValueError("complexity_threshold must be a positive integer")

    @classmethod
    def from_root(cls, root: Path) -> "Config":
        path = root / "pyproject.toml"
        if not path.is_file() or path.is_symlink():
            return cls()
        tool = tomllib.loads(read_text(path)).get("tool", {})
        if not isinstance(tool, dict):
            raise ValueError("tool must be a TOML table")
        table = tool.get("deadcode-suite", {})
        if not isinstance(table, dict):
            raise ValueError("tool.deadcode-suite must be a TOML table")
        unknown = set(table) - {"exclude", "ignore", "complexity_threshold", "entry_points", "bandit_review"}
        if unknown:
            raise ValueError(f"unknown configuration keys: {', '.join(sorted(unknown))}")
        return cls(**table)
