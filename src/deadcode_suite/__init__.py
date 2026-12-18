"""Public SDK for DeadCode Suite."""
from ._version import __version__
from .config import Config
from .engine import Analyzer, CHECKS
from .model import Finding, Report, ScanError

__all__ = ["__version__", "Analyzer", "CHECKS", "Config", "Finding", "Report", "ScanError"]
