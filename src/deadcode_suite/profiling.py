"""Read-only project profiling; timing and allocation measurement are separate."""
from pathlib import Path
from statistics import median
from time import perf_counter
import tracemalloc

from .engine import Analyzer
from ._version import __version__


def profile_project(path, repeat=3, *, incremental=False, timing_only=False, checks=None, environment="auto"):
    if not 1 <= repeat <= 20:
        raise ValueError("repeat must be between 1 and 20")
    root = Path(path).resolve()
    checks = tuple(checks) if checks is not None else ("code", "security", "architecture")
    timings, stages = [], {}
    report = None
    analyzer = Analyzer(root, checks=checks, environment=environment, incremental=incremental)
    for _ in range(repeat):
        if not incremental:
            analyzer = Analyzer(root, checks=checks, environment=environment)
        previous = None
        start = perf_counter()
        stamp = start
        def stage(label):
            nonlocal previous, stamp
            now = perf_counter()
            if previous is not None:
                stages.setdefault(previous, []).append((now - stamp) * 1000)
            previous, stamp = label, now
        report = analyzer.run(on_stage=stage)
        stage("Finished")
        timings.append((perf_counter() - start) * 1000)
    peak = None
    measured = report
    if not timing_only:
        if tracemalloc.is_tracing():
            raise ValueError("profile requires tracemalloc not already running")
        tracemalloc.start()
        try:
            measured = Analyzer(root, checks=checks, environment=environment).run()
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
    stage_medians = {name: median(values) for name, values in stages.items()}
    duration = median(timings)
    stage_total = sum(stage_medians.values()) or 1
    return {"version": __version__, "project": root.name, "repeat": repeat,
            "checks": list(report.checks), "environment": environment, "python_files": report.files_analyzed, "findings": len(report.findings),
            "errors": len(report.errors), "complete": report.complete and measured.complete,
            "median_ms": median(timings), "samples_ms": timings,
            "cold_ms": timings[0],
            "warm_median_ms": median(timings[1:]) if incremental and repeat > 1 else None,
            "warm_speedup": timings[0] / max(median(timings[1:]), 1e-9) if incremental and repeat > 1 else None,
            "python_peak_bytes": peak,
            "stage_median_ms": stage_medians,
            "stage_percent": {name: elapsed / stage_total * 100 for name, elapsed in stage_medians.items()},
            "ast_nodes": analyzer.last_metrics["ast_nodes"],
            "files_per_second": report.files_analyzed * 1000 / max(duration, 0.000001),
            "cache": analyzer.last_metrics["cache"], "summary_cache": analyzer.last_metrics.get("summary_cache"), "incremental": incremental}
