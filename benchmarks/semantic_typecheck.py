"""Optional type-checker comparison on static fixture probes, never executed."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from importlib.metadata import version, PackageNotFoundError

ROOT = Path(__file__).resolve().parents[1]
PROBES = [
    "select_discount(member)", "receipt_number()", "receipt_text()",
    "optional_receipt(available)", "calculation()", "default_receipt()",
    "conditional_pair(member)", "none_fallback(member)", "named_argument()",
]


def run():
    fixture = ROOT / "test_broken_project/static_cases/semantic_preview.py"
    source = fixture.read_text(encoding="utf-8")
    source += "\n\ndef probe(member, available):\n" + "".join(
        f"    reveal_type({probe})\n" for probe in PROBES)
    result = {"probes": PROBES, "tools": {},
              "scope": "raw type-checker reveals; type granularity and diagnostics differ"}
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp, "sample.py")
        path.write_text(source, encoding="utf-8")
        for tool, flags in [
            ("mypy", ["--check-untyped-defs", "--no-incremental"]),
            ("pyright", ["--outputjson"]),
        ]:
            try:
                tool_version = version(tool)
            except PackageNotFoundError:
                result["tools"][tool] = {"status": "not_installed"}
                continue
            try:
                proc = subprocess.run([sys.executable, "-m", tool, *flags, str(path)],
                                      cwd=tmp, capture_output=True, text=True,
                                      encoding="utf-8", errors="replace", timeout=60)
                if tool == "pyright":
                    diagnostics = json.loads(proc.stdout)["generalDiagnostics"]
                    notes = [d["message"] for d in diagnostics if d["severity"] == "information"]
                    other = sum(d["severity"] != "information" for d in diagnostics)
                else:
                    notes = re.findall(r'Revealed type is "([^"]+)"', proc.stdout)
                    other = sum(": error:" in line for line in proc.stdout.splitlines())
                result["tools"][tool] = {
                    "version": tool_version, "status": "ok" if len(notes) == len(PROBES)
                    and proc.returncode in (0, 1) else "incomplete",
                    "exit": proc.returncode, "reveals": notes, "other_diagnostics": other,
                }
            except (subprocess.TimeoutExpired, ValueError, KeyError) as exc:
                result["tools"][tool] = {"version": tool_version, "status": type(exc).__name__}
    return result


if __name__ == "__main__":
    print(json.dumps(run(), indent=2))
