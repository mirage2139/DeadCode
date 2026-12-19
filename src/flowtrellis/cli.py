"""Product CLI; no configuration changes or automatic skill installation."""
import sys
from pathlib import Path

from deadcode_suite.cli import main as engine_main
from . import __version__


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["skill-path"]:
        # Normal wheel and source installs provide an actual directory for Codex.
        print(Path(__file__).resolve().parent / "skills" / "flowtrellis")
        return 0
    if args in (["--help"], ["-h"]):
        print(f"FlowTrellis {__version__} | local Python repository analysis")
        print("  flowtrellis skill-path    Show the bundled Codex skill directory.")
    return engine_main(args, prog="flowtrellis", product=("FlowTrellis", __version__))
