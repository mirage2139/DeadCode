"""Public SDK: orchestrate independent checks over one parsed source index."""
from pathlib import Path
from collections.abc import Callable

from .checks import architecture, code, project, security, symbols
from .config import Config
from .discovery import Source, discover
from .model import Report
from .callgraph import build_graph, unreachable_findings

CHECKS = ("code", "security", "architecture", "dependencies", "env", "repo")


class Analyzer:
    def __init__(self, path: str | Path = ".", *, checks=None, config: Config | None = None,
                 closed_world: bool = False, entry_points=(), environment: str = "auto"):
        self.root = Path(path).resolve()
        if not self.root.is_dir():
            raise ValueError("scan target must be an existing directory")
        self.checks = tuple(dict.fromkeys(CHECKS if checks is None else checks))
        if not self.checks or set(self.checks) - set(CHECKS):
            raise ValueError(f"checks must be selected from {', '.join(CHECKS)}")
        self.config = config if config is not None else Config.from_root(self.root)
        self.closed_world = closed_world
        self.entry_points = tuple(dict.fromkeys((*self.config.entry_points, *entry_points)))
        self.environment = environment

    def graph(self):
        sources, errors = discover(self.root, self.config)
        graph = build_graph(sources, self.entry_points)
        return graph, tuple(errors) + graph.errors

    def run(self, *, on_stage: Callable[[str], None] | None = None,
            on_source: Callable[[Source], None] | None = None) -> Report:
        def stage(label: str) -> None:
            if on_stage is not None:
                on_stage(label)

        sources, errors = [], []
        if {"code", "security", "architecture"}.intersection(self.checks):
            stage("Discovering and parsing Python files")
            sources, errors = discover(self.root, self.config)
            if on_source is not None:
                for source in sources:
                    on_source(source)
        findings = []
        if "code" in self.checks:
            stage("Analyzing code quality")
            for source in sources:
                findings.extend(code.analyze(source, self.config))
            stage("Indexing names and lexical scopes")
            symbol_findings, symbol_errors = symbols.analyze(sources)
            findings.extend(symbol_findings)
            errors.extend(symbol_errors)
            if self.closed_world:
                stage("Tracing modeled call-graph reachability")
                graph = build_graph(sources, self.entry_points)
                covered = {(f.path, f.line) for f in graph.functions}
                findings = [f for f in findings if f.rule != "DC104" or (f.path, f.line) not in covered]
                findings.extend(unreachable_findings(graph))
                errors.extend(graph.errors)
        if "security" in self.checks:
            stage("Checking security patterns")
            for source in sources:
                findings.extend(security.analyze(source))
        if "architecture" in self.checks:
            stage("Building import graph")
            findings.extend(architecture.analyze(sources))
        if {"dependencies", "env", "repo"}.intersection(self.checks):
            stage("Inspecting repository and environment metadata")
        project_findings, project_errors = project.inspect_project(self.root, self.checks, environment=self.environment)
        findings.extend(project_findings)
        errors.extend(project_errors)
        stage("Preparing report")
        findings = [f for f in findings if f.rule not in self.config.ignore]
        return Report(self.checks, len(sources),
                      tuple(sorted(set(findings), key=lambda f: (f.path, f.line, f.rule, f.message))),
                      tuple(sorted(set(errors), key=lambda e: (e.path, e.message))))
