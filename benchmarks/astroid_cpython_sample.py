"""Offline external-source comparison; no source download, import or execution."""
import argparse
import ast
import hashlib
import json
from importlib.metadata import version
from pathlib import Path

import astroid
from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis
from astroid_parity import PIN, normalize

SHA256 = "d9800f8e81d46e63ca6f2e7d6ac5f344d85afb92c3cf6d103b5f977f1ad66ac2"
URL = "https://github.com/python/cpython/blob/v3.12.0/Lib/colorsys.py"
# Documented public conversions take three floats, return a tuple for valid input.
PUBLIC = ("rgb_to_yiq", "yiq_to_rgb", "rgb_to_hls", "hls_to_rgb", "rgb_to_hsv", "hsv_to_rgb")
BASELINE = Path(__file__).with_name("astroid_cpython_sample.json")


def compare(path):
    if version("astroid") != PIN:
        raise ValueError(f"Astroid {PIN} required")
    with path.open("rb") as stream:
        raw = stream.read(16385)
    if len(raw) > 16384 or hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("expected unchanged CPython v3.12.0 Lib/colorsys.py")
    source = raw.decode("utf-8")
    native = ObjectAnalysis([Source("colorsys.py", ast.parse(source), source)]).report()
    indexed = {r["function"].split(":")[-1]:r["return_types"] for r in native["functions"]}
    ref = astroid.parse(source, module_name="colorsys")
    rows = []
    for name in PUBLIC:
        try:
            values = [normalize(v) for v in ref.locals[name][0].infer_call_result(None)]
            labels = sorted(set(values)) if values and None not in values else None
        except astroid.InferenceError:
            labels = None
        rows.append({"function": name, "expected": ["tuple"], "native": indexed.get(name), "astroid": labels})
    return {"source": URL, "sha256": SHA256, "astroid_version": PIN, "rows":rows,
            "native_limited": native["limited"],
            "native_matches":sum(r["native"] == r["expected"] for r in rows),
            "astroid_matches":sum(r["astroid"] == r["expected"] for r in rows)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("--strict", action="store_true", help="compare to the committed measurements, differences included")
    args = parser.parse_args()
    try:
        report = compare(args.source)
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps(report, indent=2))
    if args.strict and report != json.loads(BASELINE.read_text(encoding="utf-8")):
        raise SystemExit(1)
