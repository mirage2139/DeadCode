"""Severity vocabulary shared by reporting and correlation."""
from typing import Literal

Severity = Literal["info", "low", "medium", "high"]
SEVERITIES = ("info", "low", "medium", "high")
