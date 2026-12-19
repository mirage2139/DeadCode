"""Reproduce scoped dev12–dev14 claims without mistaking them for release approval."""
import argparse
from dataclasses import dataclass
from importlib.metadata import PackageNotFoundError, version
import json
import os
from pathlib import Path
import re
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[1]
ASTROID_PIN = "4.4.1"
NAMESPACE_PINS = {"matplotlib": "3.10.8", "grimp": "3.21"}
MILESTONES = ("dev12", "dev13", "dev14")


@dataclass(frozen=True)
class Check:
    name: str
    args: tuple[str, ...]
    metrics: tuple[str, ...] = ()


def strict(name, *metrics):
    return Check(name, ("benchmarks/" + name + ".py", "--strict"), metrics)


def tests(name, pattern, directory="tests"):
    return Check(name, ("-m", "unittest", "discover", "-s", directory, "-p", pattern, "-v"))


NATIVE = {
    "dev12": (
        Check("dev12_inventory", ("benchmarks/dev12_inventory.py",), ("tests", "semantic_scenarios")),
        strict("semantic_preview"),
        strict("run_semantic_matrix", "cases"),
        strict("object_preview"),
        strict("object_matrix", "cases"),
        Check("independent-values", ("benchmarks/release_oracles.py",),
              ("calendar_scalar", "calendar_heap", "rank_heap")),
        tests("deadcode-locations", "test_dev12_deadcode_precision.py"),
        tests("scalar-scope-bindings", "test_semantic_scope_bindings.py"),
        tests("inert-scalar-cleanup", "test_semantic_trivial_cleanup.py"),
        tests("object-exception-exits", "test_object_exceptions.py"),
        tests("object-callbacks", "test_object_interprocedural.py"),
        tests("object-descriptors-generators", "test_object_analysis.py"),
        tests("taint-heap-and-frameworks", "test_flow_taint.py"),
        tests("resource-comparison", "test_semantic_resource_compare.py"),
        tests("object-tail-cycles", "test_object_recursion.py"),
        tests("recursive-singleton-slots", "test_object_slot_recursion.py"),
        tests("recursive-heap-controls", "test_recursive_heap_adversarial.py"),
        tests("mutating-cycle-snapshots", "test_object_mutative_cycle.py"),
        tests("recursive-heap-runtime-oracle", "test_recursive_heap_differential.py"),
        tests("rooted-reference-cycles", "test_object_reference_cycle.py"),
        tests("toolz-behavior-fixtures", "test_toolz_behavior_benchmark.py"),
        strict("recursive_external", "summary"),
        strict("calendar_numeric_external", "summary", "module_limits"),
        strict("bisect_behavior", "verdict"),
        tests("external-shape-controls", "test_third_party_shapes.py", "benchmarks"),
    ),
    "dev13": (
        tests("architecture-regressions", "test_architecture*.py"),
        Check("repository-boundaries", ("-m", "flowtrellis", "architecture-preview", "src",
                                        "--policy", "benchmarks/policies/flowtrellis.toml")),
    ),
    "dev14": (
        tests("ghosttrace-regressions", "test_ghosttrace*.py"),
    ),
}
LOCAL = (
    tests("full-local-suite", "test_*.py"),
    Check("offline-self-audit", ("-m", "flowtrellis", "code", "src", "--offline",
                                "--no-animation", "--format", "json", "--fail-on", "high")),
    Check("broken-shop", ("test_broken_project/run_benchmark.py", "--strict")),
    Check("rule-registry", ("benchmarks/rule_registry.py", "--check")),
)
ASTROID = (strict("astroid_parity", "native_correct", "astroid_correct", "cases"),
           strict("astroid_matrix", "groups", "reference_stable"),
           strict("third_party_shapes", "total", "native", "astroid"))

OPEN = {
    "dev12": (
        ("framework-semantics",
         "Complete and independently verify framework-specific exception, closure, decorator, "
         "descriptor, mutation, dynamic import/dispatch and yielded-type behavior."),
        ("interprocedural-fixed-point",
         "Finish unresolved recursive contexts and integrate points-to state with CFG/taint, "
         "including path correlation and conservative unsupported effects."),
        ("external-parity",
         "Evaluate independent real repositories with labeled oracles beyond the sampled "
         "modules and synthetic matrices; compare with Pyright, Mypy, Pylint, Semgrep "
         "and CodeQL when available. Unavailable comparators must be recorded."),
        ("real-project-regressions",
         "Compare matched baseline/candidate resource usage and behavior on pinned real "
         "repositories including fin; verify no regressions. Historical smoke reports "
         "are not current candidate evidence."),
        ("bandit-and-exact-candidate-checks",
         "Verify scoped pinned Bandit coverage and every required check on the exact clean "
         "candidate; hosted CI or equivalent local runs must account for untested platforms."),
    ),
    "dev13": (
        ("upstream-release", "dev12 release prerequisites still apply."),
        ("architecture-scope",
         "Broaden independent project-layout and convention coverage and refine dependency policies; "
         "a detected import path is evidence, not proof of dynamic architecture or dead code."),
        ("exact-candidate-checks", "Run the required checks on the exact dev13 release candidate."),
    ),
    "dev14": (
        ("upstream-release", "dev12 and dev13 release prerequisites still apply."),
        ("trace-provenance-and-backends",
         "Extend alignment beyond caller-selected snapshots and validate independent coverage producers. "
         "Importing JSON and LCOV from coverage.py does not verify a second producer or the provenance of a run."),
        ("exact-candidate-checks", "Run the required checks on the exact dev14 release candidate."),
    ),
}


def pinned_astroid():
    try:
        return version("astroid") == ASTROID_PIN
    except PackageNotFoundError:
        return False



def pinned_namespace():
    try:
        return all(version(package) == expected for package, expected in NAMESPACE_PINS.items())
    except PackageNotFoundError:
        return False


def execute(check):
    # All executable paths/commands are first-party and fixed above. From optional
    # callers only a digest-authenticated CPython text fixture may reach the parser.
    env = {**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"}
    display_args = check.args
    if check.name == "astroid_cpython_sample":
        display_args = (check.args[0], "<pinned-colorsys.py>", "--strict")
    result = {"check": check.name, "command": ["python", *display_args]}
    try:
        proc = subprocess.run([sys.executable, *check.args], cwd=ROOT, env=env,
                              capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {**result, "status": "failed", "error": type(exc).__name__}

    result.update(status="passed" if proc.returncode == 0 else "failed", exit_code=proc.returncode)
    if check.args[:3] == ("-m", "unittest", "discover"):
        run_count = re.search(r"^Ran (\d+) tests? in ", proc.stderr, re.MULTILINE)
        skips = re.findall(r"^.* \.\.\. skipped ", proc.stderr, re.MULTILINE)
        observed = int(run_count.group(1)) if run_count else 0
        result.update(tests_run=max(0, observed - len(skips)), tests_skipped=len(skips))
        if observed <= len(skips) and proc.returncode == 0:
            result.update(status="not-run", reason="No tests ran without skipping.")
    if check.metrics:
        try:
            values = json.loads(proc.stdout)
        except ValueError:
            pass  # Some checked scripts emit an explanatory result rather than JSON.
        else:
            if isinstance(values, dict):
                result["metrics"] = {key: values[key] for key in check.metrics if key in values}
    return result


def checkout():
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_OPTIONAL_LOCKS="0", GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL=os.devnull)

    def git(*args):
        return subprocess.run(
            ["git", "-c", "core.fsmonitor=false", *args], cwd=ROOT, env=env,
            check=True, capture_output=True, timeout=10,
        ).stdout

    try:
        top = Path(os.fsdecode(git("rev-parse", "--show-toplevel").rstrip(b"\r\n"))).resolve()
        revision = git("rev-parse", "--verify", "HEAD^{commit}").strip().decode("ascii")
        if top != ROOT or not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", revision):
            return {"revision": None, "working_tree": "unknown"}
        status = git("status", "--porcelain=v1", "--untracked-files=normal", "--ignore-submodules=none")
        flags = git("ls-files", "-v", "-z").split(b"\0")
        hidden = any(row[:1] == b"S" or row[:1].islower() for row in flags)
        return {"revision": revision, "working_tree": "modified" if status else "unverified" if hidden else "clean"}
    except (OSError, UnicodeError, subprocess.SubprocessError):
        return {"revision": None, "working_tree": "unknown"}


def matches_candidate(state, candidate):
    return state.get("revision") == candidate and state.get("working_tree") == "clean"


def evaluate(selected, *, astroid=False, cpython_source=None, namespace_reference=False):
    results = {}
    for milestone in selected:
        checks = [execute(check) for check in NATIVE[milestone]]
        if milestone == "dev12":
            if astroid and pinned_astroid():
                checks.extend(execute(check) for check in ASTROID)
                if cpython_source is not None:
                    checks.append(execute(Check("astroid_cpython_sample",
                                                ("benchmarks/astroid_cpython_sample.py",
                                                 str(cpython_source.resolve()), "--strict"),
                                                ("native_matches", "astroid_matches"))))
            elif astroid:
                checks.append({"check": "astroid-prerequisite", "status": "not-run",
                               "reason": f"Install astroid=={ASTROID_PIN} in the same interpreter."})
            else:
                checks.append({"check": "astroid-comparisons", "status": "not-requested",
                               "reason": "Add --astroid for the pinned reference and vendored external corpus."})
            if cpython_source is None:
                checks.append({"check": "astroid_cpython_sample", "status": "not-requested",
                               "reason": "Supply the pinned local colorsys.py with --cpython-source."})
        if milestone == "dev13":
            if namespace_reference and pinned_namespace():
                checks.append(execute(Check("namespace-reference",
                                            ("benchmarks/architecture_namespace_sample.py",),
                                            ("passed", "python_files", "accepted_known_difference"))))
            elif namespace_reference:
                checks.append({"check": "namespace-reference", "status": "not-run",
                               "reason": "Install pinned Matplotlib 3.10.8 and Grimp 3.21 locally."})
        status = ("failed" if any(r["status"] == "failed" for r in checks)
                  else "not-run" if any(r["status"] == "not-run" for r in checks) else "passed-scoped")
        results[milestone] = {
            "scoped_checks": status,
            "checks": checks,
            "release": "blocked",
            "release_prerequisites": [
                {"id": key, "status": "unverified", "reason": reason}
                for key, reason in OPEN[milestone]
            ],
        }
    return {"schema": 1, "checkout": checkout(),
            "evidence_scope": "local repository checks only; no release approval or hosted CI verification",
            "milestones": results}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--milestone", choices=(*MILESTONES, "all"), default="all")
    parser.add_argument("--local-ci", action="store_true",
                        help="also run the full suite and core local checks; never starts hosted jobs")
    parser.add_argument("--astroid", action="store_true", help=f"also run local Astroid {ASTROID_PIN} comparisons")
    parser.add_argument("--cpython-source", type=Path, help="include local pinned CPython v3.12.0 Lib/colorsys.py")
    parser.add_argument("--namespace-reference", action="store_true",
                        help="include the pinned local Matplotlib/Grimp dev13 reference")
    parser.add_argument("--candidate", metavar="COMMIT",
                        help="require the exact clean candidate at start and finish")
    parser.add_argument("--require", choices=("preview", "release"), default="preview",
                        help="fail if preview checks fail, or if release prerequisites remain unverified")
    args = parser.parse_args(argv)
    selected = MILESTONES if args.milestone == "all" else (args.milestone,)
    if (args.astroid and "dev12" not in selected) or (args.cpython_source is not None and not args.astroid):
        parser.error("--astroid requires dev12; --cpython-source also needs --astroid")
    if args.namespace_reference and "dev13" not in selected:
        parser.error("--namespace-reference requires dev13")
    if args.candidate is not None:
        if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}", args.candidate):
            parser.error("--candidate expects a full lowercase commit hash")
        before = checkout()
        if not matches_candidate(before, args.candidate):
            print(json.dumps({"schema": 1, "checkout": before, "milestones": {},
                              "candidate": {"expected": args.candidate, "status": "not-verified",
                                            "reason": "exact clean candidate required before checking"}}, indent=2))
            return 2
    result = evaluate(selected, astroid=args.astroid, cpython_source=args.cpython_source,
                      namespace_reference=args.namespace_reference)
    result["require"] = args.require
    if args.local_ci:
        result["local_checks"] = [execute(check) for check in LOCAL]
        result["hosted_workflows_started"] = False
        result["local_interpreter"] = {"platform": sys.platform, "version": sys.version.split()[0]}
    if args.candidate is not None:
        after = checkout()
        match = matches_candidate(after, args.candidate)
        result["checkout"] = after
        result["candidate"] = {"expected": args.candidate, "status": "verified" if match else "not-verified"}
        if not match:
            result["candidate"]["reason"] = "checkout changed or could not be verified after checking"
            print(json.dumps(result, indent=2))
            return 2
    print(json.dumps(result, indent=2))
    statuses = {m["scoped_checks"] for m in result["milestones"].values()}
    statuses.update(row["status"] for row in result.get("local_checks", ()))
    release_blocked = any(m["release"] != "verified" for m in result["milestones"].values())
    if "failed" in statuses or (args.require == "release" and release_blocked):
        return 1
    return 2 if "not-run" in statuses else 0


if __name__ == "__main__":
    raise SystemExit(main())
