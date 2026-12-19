"""Score raw SDK findings against independently labeled rule/location pairs."""
import argparse
import json
from pathlib import Path
from deadcode_suite import Analyzer, __version__
from deadcode_suite.profiling import profile_project

ROOT = Path(__file__).resolve().parent

def labels(root, truth):
    if truth["schema_version"] != 1:
        raise ValueError("Unsupported ground truth schema")
    rules = set(truth["scored_rules"])
    positives, negatives = set(), set()
    for case in truth["cases"]:
        path = case["path"]
        marker = "# GT: " + case["anchor"]
        lines = (root / path).read_text(encoding="utf-8").splitlines()
        hits = [n for n, line in enumerate(lines, 1) if line.rstrip().endswith(marker)]
        if len(hits) != 1:
            raise ValueError(f"{path}: expected exactly one anchor {marker}")
        for key, target in (("present", positives), ("absent", negatives)):
            for rule in case[key]:
                item = (rule, path, hits[0])
                if rule not in rules or item in positives or item in negatives:
                    raise ValueError(f"Unknown or duplicate label: {item}")
                target.add(item)
    return rules, positives, negatives

def score(actual, expected, negative):
    tp, fp, fn = actual & expected, actual - expected, expected - actual
    return {
        "tp": len(tp), "fp": len(fp), "fn": len(fn),
        "precision": len(tp) / (len(tp) + len(fp)) if tp or fp else None,
        "recall": len(tp) / (len(tp) + len(fn)) if tp or fn else None,
        "negative_controls_passed": len(negative - actual),
        "negative_controls_total": len(negative),
        "tp_details": sorted(tp), "fp_details": sorted(fp), "fn_details": sorted(fn),
    }

def evaluate(root=ROOT):
    truth = json.loads((root / "ground_truth.json").read_text(encoding="utf-8"))
    rules, expected, negative = labels(root, truth)
    analyzer = Analyzer(root, environment="active")
    report = analyzer.run()
    if report.errors:
        raise RuntimeError(f"Incomplete audit: {report.errors}")
    actual = {(f.rule, f.path, f.line) for f in report.findings if f.rule in rules}
    result = score(actual, expected, negative)
    graph, errors = analyzer.graph()
    if errors:
        raise RuntimeError(f"Incomplete graph: {errors}")
    observed = {(e.caller, e.callee) for e in graph.edges}
    expected_edges = {tuple(e) for e in truth["graph_edges"]}
    profile = profile_project(root, repeat=1, timing_only=True, checks=report.checks, environment="active")
    if not profile["complete"]:
        raise RuntimeError("Incomplete profile")
    result.update({
        "version": __version__, "scored_rules": sorted(rules),
        "raw_audit_findings": len(report.findings),
        "unscored_raw_findings": sum(f.rule not in rules for f in report.findings),
        "graph_expected": len(expected_edges),
        "graph_matched": len(expected_edges & observed),
        "graph_missing": sorted(expected_edges - observed),
        "profile_findings": profile["findings"],
        "profile_checks": profile["checks"],
        "audit_profile_delta": len(report.findings) - profile["findings"],
    })
    return result

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true", help="Exit 1 on scored FP/FN or missing graph edges")
    args = parser.parse_args()
    result = evaluate()
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print("DEADCODE | BROKEN SHOP BENCHMARK |", result["version"])
        print("TP {tp} | FP {fp} | FN {fn}".format(**result))
        for metric in ("precision", "recall"):
            value = result[metric]
            print(f"{metric.title()}: {value:.2%}" if value is not None else f"{metric.title()}: n/a")
        print("Negative controls: {negative_controls_passed}/{negative_controls_total}".format(**result))
        print("Graph edges: {graph_matched}/{graph_expected}".format(**result))
        print("Audit: {raw_audit_findings} | Profile: {profile_findings} | Delta: {audit_profile_delta}".format(**result))
        print("Unscored raw findings:", result["unscored_raw_findings"])
        for key in ("fp_details", "fn_details", "graph_missing"):
            for item in result[key]:
                print(key.upper(), *item)
    return int(args.strict and bool(result["fp"] or result["fn"] or result["graph_missing"]))

if __name__ == "__main__":
    raise SystemExit(main())
