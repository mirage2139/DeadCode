"""Compact interactive terminal reporter; standard library only."""
from contextlib import contextmanager
import os
import shutil
import sys
import textwrap
import threading

from .model import Finding, Report, SEVERITIES

LOGO = (
    " ____  _____    _    ____   ____ ___  ____  _____",
    "|  _ \\| ____|  / \\  |  _ \\ / ___/ _ \\|  _ \\| ____|",
    "| | | |  _|   / _ \\ | | | | |  | | | | | | |  _|",
    "| |_| | |___ / ___ \\| |_| | |__| |_| | |_| | |___",
    "|____/|_____/_/   \\_\\____/ \\____\\___/|____/|_____|",
)
STYLES = {"high": "1;91", "medium": "1;93", "low": "1;96", "info": "90",
          "accent": "1;36", "muted": "90", "ok": "1;92", "error": "1;91"}


def is_terminal(stream) -> bool:
    return bool(getattr(stream, "isatty", lambda: False)()) and os.getenv("TERM") != "dumb"


@contextmanager
def virtual_terminal(stream):
    """Enable Windows virtual terminal processing and restore console mode."""
    if not is_terminal(stream):
        yield False
        return
    if os.name != "nt":
        yield True
        return
    import ctypes
    from ctypes import wintypes
    import msvcrt

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    get_mode = kernel.GetConsoleMode
    get_mode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    get_mode.restype = wintypes.BOOL
    set_mode = kernel.SetConsoleMode
    set_mode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    set_mode.restype = wintypes.BOOL
    try:
        handle = wintypes.HANDLE(msvcrt.get_osfhandle(stream.fileno()))
        mode = wintypes.DWORD()
        enabled = bool(get_mode(handle, ctypes.byref(mode))
                       and set_mode(handle, mode.value | 0x0004))
    except (OSError, ValueError, AttributeError):
        enabled = False
    try:
        yield enabled
    finally:
        if enabled:
            set_mode(handle, mode.value)


def safe_text(value: str) -> str:
    """Do not allow filenames or findings to control a terminal."""
    return "".join(char if char.isprintable() else ascii(char)[1:-1] for char in str(value))


def format_duration(seconds: float) -> str:
    return f"{seconds * 1000:.1f} ms" if seconds < 1 else f"{seconds:.2f} s"


def context_rows(finding: Finding, sources: dict[str, str], redacted: set[tuple[str, int]]):
    """Render the scanned snapshot, not a second read of potentially changed files."""
    if finding.path not in sources:
        return
    if any(path == finding.path for path, _ in redacted):
        yield finding.line, "[source context withheld: possible credential in file]", True
        return
    lines = sources[finding.path].splitlines()
    if not 1 <= finding.line <= len(lines):
        return
    for number in range(max(1, finding.line - 1), min(len(lines), finding.line + 1) + 1):
        value = lines[number - 1]
        yield number, safe_text(value.expandtabs(4))[:240], number == finding.line


class Spinner:
    """One real progress line; no artificial delays or screen switching."""
    def __init__(self, stream, width: int, enabled: bool):
        self.stream = stream
        self.width = width
        self.enabled = enabled
        self.label = "Starting analysis"
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.thread = None

    def __enter__(self):
        if self.enabled:
            self.thread = threading.Thread(target=self._animate, daemon=True)
            self.thread.start()
        return self

    def update(self, label: str):
        with self.lock:
            self.label = label

    def _animate(self):
        frames = "|/-" + chr(92)
        index = 0
        while not self.stop_event.is_set():
            with self.lock:
                label = self.label
            line = f"  [{frames[index % len(frames)]}] {safe_text(label)}"
            try:
                self.stream.write("\r\x1b[2K" + line[:max(1, self.width - 1)])
                self.stream.flush()
            except (OSError, ValueError):
                return
            index += 1
            self.stop_event.wait(0.09)

    def __exit__(self, *_):
        if self.thread is not None:
            self.stop_event.set()
            self.thread.join()
            self.stream.write("\r\x1b[2K")
            self.stream.flush()


class Terminal:
    def __init__(self, stream=None, *, colors=True, animate=True, width=None):
        self.stream = sys.stdout if stream is None else stream
        self.width = max(20, width if width is not None else shutil.get_terminal_size((80, 24)).columns)
        self.colors = colors
        self.animate = animate

    def style(self, text: str, kind: str) -> str:
        return f"\x1b[{STYLES[kind]}m{text}\x1b[0m" if self.colors else text

    def line(self, text=""):
        encoding = getattr(self.stream, "encoding", None)
        if encoding:
            text = text.encode(encoding, "backslashreplace").decode(encoding)
        print(text, file=self.stream, flush=True)

    def wrapped(self, value: str, *, indent="  ", subsequent=None):
        for line in textwrap.wrap(safe_text(value), width=self.width,
                                  initial_indent=indent, subsequent_indent=subsequent or indent):
            self.line(line)

    def header(self, release: str, target: str, command: str, *, title=None):
        self.line()
        if title:
            self.line(self.style(title, "accent"))
        elif self.width >= max(map(len, LOGO)) + 2:
            for line in LOGO:
                self.line(self.style(line, "accent"))
        else:
            self.line(self.style("DEADCODE", "accent"))
        self.wrapped(f"v{release}  |  {command.upper()}  |  {target}")
        self.line(self.style("-" * min(72, self.width - 1), "muted"))

    def progress(self):
        return Spinner(self.stream, self.width, self.animate)

    def report(self, report: Report, elapsed: float, exit_code: int, *, verbose: bool,
               sources=None, redacted=None, hidden=0, total_summary=None):
        state = "INCOMPLETE" if not report.complete else "COMPLETE"
        self.line(self.style(f"  [{state}]", "ok" if report.complete else "error"))
        self.wrapped(f"Python files: {report.files_analyzed} | Checks: {len(report.checks)} | {format_duration(elapsed)}")
        counts = total_summary if total_summary is not None else report.to_dict()["summary"]
        groups = report.correlated()
        for level in reversed(SEVERITIES):
            items = [group for group in groups if group[0].severity == level]
            if not items:
                continue
            self.line()
            raw = sum(f.severity == level for f in report.findings)
            heading = f"{level.upper()}  ({len(items)})" if raw == len(items) and all(len(g) == 1 for g in items) else f"{level.upper()}  ({len(items)} groups; {raw} raw at this severity)"
            self.line(self.style(heading, level))
            for group in items:
                item = group[0]
                self.wrapped(f"{item.rule}  {item.message}", subsequent="        ")
                for related in group[1:]:
                    self.wrapped(f"+ {related.rule} [{related.severity.upper()}] {related.message} (confidence: {related.confidence})", indent="    ")
                self.wrapped(f"{item.path}:{item.line}  |  confidence: {item.confidence}", indent="    ")
                if sources is not None:
                    for number, line, selected in context_rows(item, sources, redacted or set()):
                        prefix = f"    {'>' if selected else ' '} {number:4} | "
                        available = max(1, self.width - len(prefix) - 1)
                        self.line(self.style(prefix + (line[:available] if line else "(blank)"[:available]), level if selected else "muted"))
                for related in group:
                    if related.taint_kinds:
                        self.wrapped("Sources: " + ", ".join(related.taint_kinds), indent="    ")
                    bindings = tuple(step for step in related.trace if step.label.startswith("alias binding:"))
                    trace = tuple(step for step in related.trace if step not in bindings)
                    if not verbose and len(trace) > 2:
                        first, last = trace[0], trace[-1]
                        self.wrapped(f"-> {first.path}:{first.line} {first.label}", indent="    ")
                        self.wrapped(f"... {len(trace)-2} intermediate steps (-v to expand)", indent="    ")
                        self.wrapped(f"-> {last.path}:{last.line} {last.label}", indent="    ")
                    else:
                        for step in trace:
                            self.wrapped(f"-> {step.path}:{step.line} {step.label}", indent="    ")
                    if verbose and bindings:
                        self.wrapped("Object identity evidence (not execution order):", indent="    ")
                        for step in bindings:
                            self.wrapped(f"= {step.path}:{step.line} {step.label}", indent="    ")
                    if verbose:
                        self.wrapped(f"Fix: {related.recommendation}", indent="    ")
        if report.errors:
            self.line()
            self.line(self.style(f"SCAN ERRORS  ({len(report.errors)})", "error"))
            for error in report.errors:
                self.wrapped(f"{error.path}: {error.message}")
        if not report.findings and report.complete:
            self.line(self.style("  No visible findings." if hidden else "  No findings for the selected checks.", "ok"))
        self.line()
        self.line(self.style("-" * min(72, self.width - 1), "muted"))
        self.line("  " + "  ".join(self.style(f"{level.upper()} {counts[level]}", level)
                                   for level in reversed(SEVERITIES)) if self.width >= 42
                  else "  " + " ".join(f"{level[0].upper()}:{counts[level]}" for level in reversed(SEVERITIES)))
        if len(groups) != len(report.findings):
            self.wrapped(f"{len(groups)} displayed groups | {len(report.findings)} visible raw findings (totals count raw findings).")
        if hidden:
            self.wrapped(f"Showing {len(report.findings)} of {len(report.findings) + hidden} findings; {hidden} hidden. Totals and exit status include all.")
        status = {0: "PASS", 1: "THRESHOLD EXCEEDED", 2: "INCOMPLETE"}[exit_code]
        self.wrapped(f"{len(report.findings) + hidden} findings | {len(report.errors)} errors | exit {exit_code}: {status}")


def flow_lines(graph, verbose=False):
    """One ASCII row per block; full edges preserved as labeled destinations."""
    from collections import defaultdict
    outgoing = defaultdict(list)
    for edge in graph["edges"]:
        outgoing[edge["from"]].append(f"{edge['kind']} -> B{edge['to']}")
    yield safe_text(f"{graph['path']}:{graph['scope']} | {len(graph['blocks'])} blocks | {len(graph['reaching_definitions'])} use-def links")
    blocks = sorted(graph["blocks"], key=lambda b: (b["kind"] == "exit", b["id"]))
    for block in blocks:
        mark = " " if block["reachable"] else "?"
        yield safe_text(f"  {mark} B{block['id']:<4} L{block['line']:<5} {block['kind']:<20} " + " | ".join(outgoing[block["id"]]))
    if verbose:
        for link in graph["reaching_definitions"]:
            yield safe_text(f"    {link['name']}: B{link['definition']} -> use B{link['use']}")
