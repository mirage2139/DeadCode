"""Local dependency metadata, interpreter and repository checks."""
import importlib.metadata as metadata
from pathlib import Path
import platform
import tomllib

from packaging.requirements import Requirement, InvalidRequirement
from packaging.specifiers import SpecifierSet, InvalidSpecifier
from packaging.version import InvalidVersion
from packaging.utils import canonicalize_name

from ..fileio import read_text
from ..model import Finding, ScanError


def inspect_project(root: Path, checks: tuple[str, ...]):
    findings, errors = [], []

    def issue(rule, category, path, message, recommendation, severity="low", line=1):
        findings.append(Finding(rule, category, severity, path, line, message, recommendation))

    def load(name):
        path = root / name
        if not path.exists() and not path.is_symlink():
            return None
        try:
            return read_text(path)
        except (OSError, ValueError, UnicodeError) as exc:
            errors.append(ScanError(name, f"cannot read metadata ({type(exc).__name__})"))
            return None

    if "repo" in checks:
        for rule, candidates, label in [
            ("DC401", ("README.md", "README.rst", "README"), "README"),
            ("DC402", ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"), "license file"),
            ("DC403", (".gitignore",), "gitignore"),
        ]:
            if not any((root / p).is_file() and not (root / p).is_symlink() for p in candidates):
                issue(rule, "repo", ".", f"No recognized {label} at repository root.",
                      f"Add a {label} if appropriate for the project.")
        if not any((root / p).exists() for p in ("tests", "test", "pytest.ini")):
            issue("DC404", "repo", ".", "No conventional test directory or pytest.ini.",
                  "Document how tests are organized and run.", "info")

    if not {"dependencies", "env"}.intersection(checks):
        return findings, errors
    project = {}
    raw = load("pyproject.toml")
    if raw is not None:
        try:
            project = tomllib.loads(raw).get("project", {})
            if not isinstance(project, dict):
                raise ValueError()
        except (tomllib.TOMLDecodeError, ValueError):
            errors.append(ScanError("pyproject.toml", "invalid project metadata"))
            project = {}
    if "env" in checks and "requires-python" in project:
        try:
            supported = SpecifierSet(project["requires-python"]).contains(platform.python_version(), prereleases=True)
            if not supported:
                issue("DC501", "env", "pyproject.toml",
                      "Scanner interpreter does not satisfy requires-python.",
                      "Run the scanner in a supported Python environment.", "medium")
        except (InvalidSpecifier, TypeError, AttributeError):
            errors.append(ScanError("pyproject.toml", "invalid requires-python specifier"))

    requirements = []
    deps = project.get("dependencies", [])
    if not isinstance(deps, list) or not all(isinstance(d, str) for d in deps):
        errors.append(ScanError("pyproject.toml", "project.dependencies must be a list of strings"))
    else:
        requirements.extend(("pyproject.toml", 1, d) for d in deps)
    dynamic = project.get("dynamic", [])
    if isinstance(dynamic, list) and "dependencies" in dynamic:
        errors.append(ScanError("pyproject.toml", "dynamic dependency metadata is not evaluated"))
    raw = load("requirements.txt")
    if raw is not None:
        for line, value in enumerate(raw.splitlines(), 1):
            value = value.strip()
            if not value or value.startswith("#"):
                continue
            value = value.split(" #", 1)[0].strip()
            if value.startswith("-") or value.endswith("\\"):
                errors.append(ScanError("requirements.txt", f"unsupported directive or continuation at line {line}"))
                continue
            requirements.append(("requirements.txt", line, value))

    seen = set()
    for path, line, value in requirements:
        try:
            req = Requirement(value)
        except InvalidRequirement:
            errors.append(ScanError(path, f"invalid or unsupported requirement at line {line}"))
            continue
        if req.marker and not req.marker.evaluate({"extra": ""}):
            continue
        key = (path, canonicalize_name(req.name), frozenset(req.extras),
               str(req.specifier), str(req.marker), req.url)
        if key in seen:
            if "dependencies" in checks:
                issue("DC301", "dependencies", path, f"Duplicate dependency declaration: {req.name}.",
                      "Keep one declaration for the same constraint.", line=line)
            continue
        seen.add(key)
        if "dependencies" in checks and not req.specifier and not req.url:
            issue("DC302", "dependencies", path, f"Unconstrained dependency: {req.name}.",
                  "Consider compatible version bounds and reproducible application locks.", "info", line)
        if "env" in checks:
            try:
                version = metadata.version(req.name)
            except metadata.PackageNotFoundError:
                issue("DC502", "env", path, f"Dependency not installed in scanner interpreter: {req.name}.",
                      "Install dependencies in the intended environment.", "medium", line)
                continue
            try:
                if req.specifier and not req.specifier.contains(version, prereleases=True):
                    issue("DC503", "env", path, f"Installed version of {req.name} violates declared constraint.",
                          "Reconcile the active environment with declared dependencies.", "medium", line)
            except InvalidVersion:
                errors.append(ScanError(path, f"invalid installed version for {req.name}"))
    return findings, errors
