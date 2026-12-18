"""Public SDK for DeadCode Suite."""
from ._version import __version__
from .config import Config
from .engine import Analyzer, CHECKS
from .model import Finding, Report, ScanError, TraceStep
from .reporting import to_sarif, baseline_data, apply_baseline
from .callgraph import CallGraph, Edge, Function

__all__ = ["__version__", "Analyzer", "CHECKS", "Config", "Finding", "Report", "ScanError", "TraceStep", "CallGraph", "Edge", "Function", "to_sarif", "baseline_data", "apply_baseline"]
