"""Validate optional architecture-preview controls on pinned external source distributions."""
import base64
import hashlib
import json
import sys
import tempfile
from importlib.metadata import distribution
from pathlib import Path

from flowtrellis.architecture import architecture_report


POLICY = Path(__file__).with_name("policies") / "external-sample.toml"
PACKAGES = (
    ("packaging", "26.4", "packaging", "components/package-tool/src"),
    ("PyYAML", "6.0.3", "yaml", "libs/yaml-runtime/python"),
    ("click", "8.4.2", "click", "tools/commands"),
)
# Hand-inspected package sources; these are synthetic forbidden dependencies
# used to test observations, not claims the original projects prohibit them.
EXPECTED = {
    "packaging-requirements-use-specifiers": [
        ("packaging.requirements", "packaging.specifiers", "from .specifiers import "),
    ],
    "packaging-specifiers-independent-of-requirements": [],
    "yaml-loader-no-direct-tokens": [],
    "yaml-loader-uses-tokens-indirectly": [
        ("yaml.loader", "yaml.parser", "from .parser import *"),
        ("yaml.parser", "yaml.tokens", "from .tokens import *"),
    ],
    "yaml-tokens-independent-of-loader": [],
    "click-textwrap-uses-platform-console": [
        ("click._textwrap", "click._compat", "from ._compat import "),
        ("click._compat", "click._winconsole", "from ._winconsole import "),
    ],
    "click-textwrap-via-platform-compatibility": [],
    "click-formatter-bypasses-textwrap": [
        ("click.formatting", "click._compat", "from ._compat import "),
    ],
}


def prepare(root, dist_name, version, package, prefix, *, exclude_tests=False):
    dist = distribution(dist_name)
    if dist.version != version:
        raise ValueError(f"{dist_name}=={version} required, found {dist.version}")
    parts = tuple(package.split("."))
    if not all(part.isidentifier() for part in parts):
        raise ValueError("expected a dotted Python package name")
    files = sorted(f for f in (dist.files or ()) if f.parts[:len(parts)] == parts and f.suffix == ".py"
                   and (not exclude_tests or "tests" not in f.parts[len(parts):-1]))
    if not 1 <= len(files) <= 128:
        raise ValueError("expected bounded external Python source inventory")
    for record in files:
        if ".." in record.parts or not record.hash or record.hash.mode != "sha256":
            raise ValueError("expected relative Python paths with SHA-256 digests in wheel RECORD")
        source = Path(dist.locate_file(record))
        if not source.is_file() or source.is_symlink():
            raise ValueError("expected regular Python source files")
        with source.open("rb") as stream:
            raw = stream.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError("external source file exceeds sample limit")
        digest = base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).decode("ascii").rstrip("=")
        if digest != record.hash.value:
            raise ValueError(f"{dist_name}: installed source bytes differ from wheel RECORD")
        target = root / prefix / record
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(raw)
    return len(files)


def run(root):
    counts = {name: {"version": version, "python_files": prepare(root, name, version, package, prefix)}
              for name, version, package, prefix in PACKAGES}
    # If option scoping is silently ignored, the unrelated broken file would
    # fail discovery and the packages' local imports would not be resolved.
    (root / "out_of_scope.py").write_text("!malformed", encoding="utf-8")
    # Treat individual subsystems as layers, including a nested layer whose
    # parent owns the rest of the distribution.
    report = architecture_report(root, policy_file=POLICY, source_roots=tuple(row[3] for row in PACKAGES),
                                 layers=("click", "click._compat", "yaml", "yaml.tokens",
                                         "packaging", "packaging.specifiers"))
    layers = report["layer_graph"]
    dependencies = {(row["source"], row["target"]) for row in layers["dependencies"]}
    layer_checks = {
        "all_modules_assigned": layers["unassigned_modules"] == 0,
        "subsystems": {("click", "click._compat"), ("yaml", "yaml.tokens"),
                       ("packaging", "packaging.specifiers")} <= dependencies,
        "isolated_packages": all(a.split(".")[0] == b.split(".")[0] for a, b in dependencies),
        "no_yaml_token_backedge": ("yaml.tokens", "yaml") not in dependencies,
    }
    checks = []
    actual = {rule["id"]: rule for rule in report["boundary_rules"]}
    for key, expected in EXPECTED.items():
        rule = actual.get(key, {})
        witness = rule.get("witness", [])
        status = "violation" if expected else "no-observed-path"
        pairs = [(edge["source"], edge["target"]) for edge in witness]
        passed = rule.get("status") == status and pairs == [(a, b) for a, b, _ in expected]
        if passed:
            for edge, (_, _, text) in zip(witness, expected, strict=True):
                lines = (root / edge["path"]).read_text(encoding="utf-8").splitlines()
                passed &= (edge["phase"] == "module-scope" and 1 <= edge["line"] <= len(lines)
                           and lines[edge["line"] - 1].lstrip().startswith(text))
        checks.append({"id": key, "status": rule.get("status"), "witness": witness, "match": passed})
    ok = report["complete"] and set(actual) == set(EXPECTED) and all(c["match"] for c in checks)
    return {"packages": counts, "modules": len(report["modules"]), "sites": len(report["edges"]),
            "checks": checks, "layer_checks": layer_checks, "errors": report["errors"],
            "passed": ok and all(layer_checks.values())}


def main():
    try:
        with tempfile.TemporaryDirectory(prefix="flowtrellis-architecture-") as tmp:
            result = run(Path(tmp))
    except (ValueError, ImportError, OSError) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
