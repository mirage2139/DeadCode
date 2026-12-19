"""Offline lock provenance checks; no package installation or network access."""
import tomllib
import re
from urllib.parse import urlsplit
from packaging.utils import canonicalize_name
from packaging.version import Version, InvalidVersion
from ..fileio import read_text
from ..model import Finding, ScanError


def inspect_supply_chain(root):
    findings, errors = [], []
    from .advisories import load_advisories, match_advisories
    advisories, failures = load_advisories(root)
    errors.extend(failures)
    def issue(rule, path, message, recommendation, severity="medium"):
        findings.append(Finding(rule, "security", severity, path, 1, message, recommendation, "medium"))
    for filename in ("uv.lock", "poetry.lock"):
        path = root / filename
        if not path.exists() and not path.is_symlink():
            continue
        try:
            data = tomllib.loads(read_text(path))
            packages = data.get("package")
            if not isinstance(packages, list):
                raise ValueError("missing package array")
            for package in packages:
                if not isinstance(package, dict) or not isinstance(package.get("name"), str):
                    raise ValueError("invalid package record")
                name = canonicalize_name(package["name"])
                source = package.get("source", {})
                if not isinstance(source, dict):
                    raise ValueError("invalid source")
                artifacts = []
                if filename == "uv.lock":
                    if "sdist" in package:
                        artifacts.append(package["sdist"])
                    artifacts.extend(package.get("wheels", []))
                else:
                    artifacts.extend(package.get("files", []))
                for artifact in artifacts:
                    if not isinstance(artifact, dict):
                        raise ValueError("invalid artifact")
                    digest = artifact.get("hash")
                    if not digest:
                        issue("DC704", filename, f"Locked package {name} has an artifact without a recorded hash.", "Regenerate the lock with artifact hashes.")
                    elif not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest):
                        issue("DC705", filename, f"Locked package {name} has a non-SHA256 or malformed artifact hash.", "Use a valid SHA256 artifact digest.")
                    url = artifact.get("url")
                    if isinstance(url, str) and urlsplit(url).scheme == "http":
                        issue("DC706", filename, f"Locked package {name} has an unencrypted artifact URL.", "Use HTTPS artifact sources.")
                urls = [source.get(k) for k in ("registry", "url", "git")]
                for url in urls:
                    if not isinstance(url, str):
                        continue
                    parsed = urlsplit(url)
                    if parsed.scheme == "http":
                        issue("DC700", filename, f"Locked package {name} uses an unencrypted source.", "Use authenticated HTTPS package sources.")
                    if parsed.password is not None:
                        issue("DC701", filename, f"Locked package {name} contains credentials in its source URL.", "Remove embedded credentials and rotate exposed secrets.", "high")
                if source.get("git") or source.get("type") == "git":
                    ref = source.get("resolved_reference") or str(source.get("git", "")).rpartition("#")[2]
                    if not isinstance(ref, str) or len(ref) not in (40, 64) or any(c not in "0123456789abcdefABCDEF" for c in ref):
                        issue("DC702", filename, f"Locked Git package {name} lacks an identifiable immutable commit.", "Pin Git dependencies to immutable commits.")
                version = package.get("version")
                if version is not None:
                    try:
                        parsed_version = Version(version)
                        for advisory in match_advisories(advisories, name, parsed_version):
                            issue("DC703", filename, f"Locked package {name} {parsed_version} matches advisory {advisory}.", "Review the advisory and upgrade to a verified unaffected version.", "medium")
                    except (InvalidVersion, TypeError):
                        errors.append(ScanError(filename, "invalid locked package version"))
        except (OSError, ValueError, UnicodeError, TypeError):
            errors.append(ScanError(filename, "cannot inspect lock metadata"))
    return findings, errors
