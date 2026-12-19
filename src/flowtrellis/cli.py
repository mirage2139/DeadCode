"""Product CLI; no configuration changes or automatic skill installation."""
import sys
from pathlib import Path

from deadcode_suite.cli import main as engine_main
from . import __version__


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["verify"]:
        from .verify_cli import main as verify_main
        return verify_main(args[1:])
    if args[:1] == ["architecture-preview"]:
        from .architecture_cli import main as architecture_main
        return architecture_main(args[1:])
    if args[:1] == ["ghosttrace"]:
        from .ghosttrace import main as ghosttrace_main
        return ghosttrace_main(args[1:])
    if args == ["skill-path"]:
        # Normal wheel and source installs provide an actual directory for Codex.
        print(Path(__file__).resolve().parent / "skills" / "flowtrellis")
        return 0
    if args in (["--help"], ["-h"]):
        print(f"FlowTrellis {__version__} | local Python repository analysis")
        print("  flowtrellis verify PATH    Offline agent quality gate; JSON with source locations.")
        print("  flowtrellis architecture-preview PATH   Inspect local imports and layer constraints.")
        print("  flowtrellis ghosttrace --coverage FILE   Read local JSON or LCOV line evidence.")
        print("  flowtrellis skill-path    Show the bundled Codex skill directory.")
    return engine_main(args, prog="flowtrellis", product=("FlowTrellis", __version__))
