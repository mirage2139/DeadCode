"""Optional differential for two wheel-verified Matplotlib namespace portions."""
from dataclasses import asdict
from importlib.metadata import distribution
import json
from pathlib import Path
import subprocess
import sys
import tempfile

from architecture_external_sample import prepare
from architecture_grimp_sample import compare, run_worker
from flowtrellis.architecture import architecture_report
from flowtrellis.architecture_policy import read_boundaries


DIST = "matplotlib"
VERSION = "3.10.8"
POLICY = Path(__file__).with_name("policies") / "namespace-external-sample.toml"
PORTIONS = {
    "mpl_toolkits.axes_grid1": "libs/axes/python",
    "mpl_toolkits.axisartist": "services/plot/src",
}
# Independent direct/indirect/allowed/negative controls chosen from the
# pinned sources, not from either analyzer's graph.
WITNESSES = {
    "divider-public-entry": [],
    "divider-wrong-entry": [
        ("mpl_toolkits.axisartist.axes_divider", "mpl_toolkits.axes_grid1.axes_divider", 1),
    ],
    "axes-grid-does-not-use-axisartist": [],
    "axisartist-divider-crosses-portions": [
        ("mpl_toolkits.axisartist.axes_divider", "mpl_toolkits.axes_grid1.axes_divider", 1),
    ],
    "curvelinear-has-no-direct-mpl-axes": [],
    "curvelinear-only-crosses-via-axislines": [],
    "curvelinear-uses-mpl-axes-indirectly": [
        ("mpl_toolkits.axisartist.grid_helper_curvelinear", "mpl_toolkits.axisartist.axislines", 13),
        ("mpl_toolkits.axisartist.axislines", "mpl_toolkits.axes_grid1.mpl_axes", 48),
    ],
}
# FlowTrellis retains the explicit base in this 'from package import child'
# even when child is an indexed module; Grimp retains only the child here.
EXPLICIT_BASE = ("mpl_toolkits.axisartist.axislines", "mpl_toolkits.axes_grid1", 48)


def run(root):
    dist = distribution(DIST)
    if dist.version != VERSION or not dist.files:
        raise ValueError(f"auditable {DIST}=={VERSION} wheel required")
    if any(f.parts == ("mpl_toolkits", "__init__.py") for f in dist.files):
        raise ValueError("expected Matplotlib to ship an implicit namespace parent")
    files = {name: prepare(root, DIST, VERSION, name, prefix, exclude_tests=True)
             for name, prefix in PORTIONS.items()}
    native = architecture_report(root, policy_file=POLICY, source_roots=tuple(PORTIONS.values()))
    job = {"roots": {name: str(root / prefix) for name, prefix in PORTIONS.items()},
           "rules": [asdict(rule) for rule in read_boundaries(POLICY)]}
    result = compare(native, run_worker(job))
    result["exact_match"] = result.pop("passed")
    actual = {rule["id"]: rule for rule in native["boundary_rules"]}
    controls = []
    for key, expected in WITNESSES.items():
        rule = actual.get(key, {})
        witness = rule.get("witness", [])
        status = "violation" if expected else "no-observed-path"
        controls.append({"id": key, "status": rule.get("status"), "witness": witness,
                         "match": rule.get("status") == status and [
                             (edge["source"], edge["target"], edge["line"]) for edge in witness] == expected})
    matched = (native["complete"] and set(WITNESSES) == set(actual) and all(c["match"] for c in controls)
               and len(result["boundary_paths"]) == len(WITNESSES)
               and all(c["match"] for c in result["boundary_paths"])
               and not result["not_compared_phase_restricted"]
               and not result["modules"]["flowtrellis_only"] and not result["modules"]["grimp_only"]
               and not result["import_pairs"]["grimp_only"] and not result["located_import_sites"]["grimp_only"]
               and result["import_pairs"]["flowtrellis_only"] == [EXPLICIT_BASE[:2]]
               and result["located_import_sites"]["flowtrellis_only"] == [EXPLICIT_BASE])
    return {"distribution": DIST, "distribution_version": VERSION, "namespace": "mpl_toolkits",
            "source_roots": PORTIONS, "python_files": files, "controls": controls,
            "differential": result, "accepted_known_difference": EXPLICIT_BASE, "passed": matched}


def main():
    try:
        with tempfile.TemporaryDirectory(prefix="flowtrellis-namespace-") as tmp:
            result = run(Path(tmp))
    except (ValueError, ImportError, OSError, subprocess.TimeoutExpired) as exc:
        print(str(exc), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
