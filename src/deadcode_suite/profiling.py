"""Read-only project profiling; timing and allocation measurement are separate."""
from pathlib import Path
from statistics import median
from time import perf_counter
import tracemalloc

from .engine import Analyzer
from ._version import __version__


def profile_project(path, repeat=3):
    if not 1 <= repeat <= 20:
        raise ValueError("repeat must be between 1 and 20")
    root = Path(path).resolve()
    timings, stages = [], {}
    report = None
    for _ in range(repeat):
        previous = None
        start = perf_counter()
        stamp = start
        def stage(label):
            nonlocal previous, stamp
            now = perf_counter()
            if previous is not None:
                stages.setdefault(previous, []).append((now - stamp) * 1000)
            previous, stamp = label, now
        report = Analyzer(root, checks=["code", "security", "architecture"]).run(on_stage=stage)
        stage("Finished")
        timings.append((perf_counter() - start) * 1000)
    if tracemalloc.is_tracing():
        raise ValueError("profile requires tracemalloc not already running")
    tracemalloc.start()
    try:
        measured = Analyzer(root, checks=["code", "security", "architecture"]).run()
        _, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    return {"version": __version__, "project": root.name, "repeat": repeat,
            "python_files": report.files_analyzed, "findings": len(report.findings),
            "errors": len(report.errors), "complete": report.complete and measured.complete,
            "median_ms": median(timings), "samples_ms": timings,
            "python_peak_bytes": peak,
            "stage_median_ms": {name: median(values) for name, values in stages.items()}}
