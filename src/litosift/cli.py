"""Product CLI; no configuration changes or automatic skill installation."""
import sys
from pathlib import Path

from deadcode_suite.cli import main as engine_main
from . import __version__, engine_version


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args == ["--version"]:
        print(f"LitoSift {__version__} (DeadCode engine {engine_version})")
        return 0
    if args == ["skill-path"]:
        # Normal wheel and source installs provide an actual directory for Codex.
        print(Path(__file__).resolve().parent / "skills" / "litosift")
        return 0
    if args in (["--help"], ["-h"]):
        print(f"LitoSift {__version__} | local Python repository analysis")
        print("  litosift skill-path    Show the bundled Codex skill directory.")
    return engine_main(args, prog="litosift", product=("LitoSift", __version__))
