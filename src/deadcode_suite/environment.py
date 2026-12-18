"""Inspect on-disk virtual environment metadata without executing its interpreter."""
from dataclasses import dataclass
from email.parser import Parser
import importlib.metadata as metadata
from pathlib import Path
import platform
import re
import sys

from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion

from .fileio import read_text


@dataclass(frozen=True)
class Environment:
    label: str
    python_version: str
    packages: dict[str, str] | None

    def version(self, name):
        if self.packages is None:
            return metadata.version(name)
        try:
            return self.packages[canonicalize_name(name)]
        except KeyError:
            raise metadata.PackageNotFoundError(name) from None

    def marker_environment(self):
        version = Version(self.python_version)
        return {"extra": "", "python_version": f"{version.major}.{version.minor}",
                "python_full_version": self.python_version}


def _local_directory(root: Path, path: Path) -> bool:
    """Reject symlink/junction redirection and paths outside the intended root."""
    try:
        parts = path.relative_to(root).parts
        current = root
        for part in parts:
            if part == "..":
                return False
            current = current / part
            if current.is_symlink() or getattr(current, "is_junction", lambda: False)():
                return False
        return path.is_dir() and path.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def _venv_version(value):
    # Accept both the PEP 440 spelling and tuple-style version_info metadata.
    match = re.fullmatch(r"(\d+\.\d+\.\d+)\.(final|alpha|beta|candidate|rc)\.(\d+)", value)
    if match:
        release, stage, serial = match.groups()
        if stage == "final":
            if serial != "0":
                raise InvalidVersion("invalid final serial")
            value = release
        else:
            value = release + {"alpha": "a", "beta": "b", "candidate": "rc", "rc": "rc"}[stage] + serial
    return Version(value)


def select_environment(root: Path, selection: str = "auto") -> Environment:
    root = root.resolve()
    if selection == "active":
        return Environment("scanner interpreter", platform.python_version(), None)
    if selection == "auto":
        candidates = [root / n for n in (".venv", "venv", "env")
                      if (root / n / "pyvenv.cfg").is_file()]
        if not candidates:
            return Environment("scanner interpreter", platform.python_version(), None)
        if len(candidates) > 1:
            active = [p for p in candidates if p.resolve() == Path(sys.prefix).resolve()]
            if len(active) != 1:
                raise ValueError("multiple project virtual environments; choose --environment explicitly")
            target = active[0]
        else:
            target = candidates[0]
    else:
        candidate = Path(selection)
        target = candidate if candidate.is_absolute() else root / candidate
    if not _local_directory(root, target):
        raise ValueError("environment must be an ordinary directory inside project root")
    config = {}
    for line in read_text(target / "pyvenv.cfg").lstrip("\ufeff").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            config[key.strip().lower()] = value.strip()
    if config.get("include-system-site-packages", "false").lower() == "true":
        raise ValueError("system-site-packages environments cannot be fully inspected offline; use --environment active if appropriate")
    try:
        versions = [_venv_version(config[key]) for key in ("version", "version_info") if key in config]
        if not versions or any(v != versions[0] for v in versions):
            raise InvalidVersion("missing or conflicting version")
        version = versions[0]
        if len(version.release) < 3:
            raise InvalidVersion("full version required")
    except InvalidVersion:
        raise ValueError("pyvenv.cfg does not declare a valid consistent full Python version (version or version_info)") from None
    locations = [
        target / "Lib" / "site-packages",
        target / "lib" / f"python{version.major}.{version.minor}" / "site-packages",
        target / "lib64" / f"python{version.major}.{version.minor}" / "site-packages",
    ]
    sites = {}
    for site in locations:
        if _local_directory(target, site):
            sites[site.resolve()] = site
    if not sites:
        raise ValueError("virtual environment site-packages directory was not found or is unsafe")
    packages = {}
    for site in sites.values():
        for entry in sorted(site.iterdir()):
            if entry.name.endswith((".egg-info", ".egg-link")):
                raise ValueError("legacy egg metadata is not supported in offline environment inspection")
            if not entry.name.endswith(".dist-info"):
                continue
            if not _local_directory(target, entry):
                raise ValueError("unsafe dist-info directory in selected virtual environment")
            data = Parser().parsestr(read_text(entry / "METADATA"), headersonly=True)
            name, installed = data.get("Name"), data.get("Version")
            if not name or not installed:
                raise ValueError("incomplete installed distribution metadata")
            key = canonicalize_name(name)
            try:
                Version(installed)
            except InvalidVersion:
                raise ValueError("invalid version in installed distribution metadata") from None
            if key in packages and packages[key] != installed:
                raise ValueError("conflicting installed versions in selected virtual environment")
            packages[key] = installed
    return Environment(target.relative_to(root).as_posix(), str(version), packages)
