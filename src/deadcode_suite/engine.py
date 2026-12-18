"""Public SDK: orchestrate independent checks over one parsed source index."""
from pathlib import Path
from collections.abc import Callable

from .checks import architecture, code, project, security, symbols
from .config import Config
from .discovery import Source, discover
from .model import Report, ScanError
from .flow import build_cfgs, reaching_definitions, unreachable_findings as flow_unreachable
from . import taint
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

    def flow(self):
        sources, errors = discover(self.root, self.config)
        result = []
        for source in sources:
            try:
                for graph in build_cfgs(source):
                    data = graph.to_dict()
                    data["reaching_definitions"] = reaching_definitions(graph)
                    result.append(data)
            except (ValueError, RecursionError):
                errors.append(ScanError(source.path, "flow analysis budget exceeded"))
        return result, tuple(errors)

    def taint(self):
        sources, errors = discover(self.root, self.config)
        graphs = self._cfgs(sources, errors)
        findings, issues = taint.analyze(sources, graphs)
        return Report(("security",), len(sources), tuple(f for f in findings if f.rule not in self.config.ignore), tuple(errors + issues))

    @staticmethod
    def _cfgs(sources, errors):
        graphs = []
        for source in sources:
            try:
                graphs.extend(build_cfgs(source))
            except (ValueError, RecursionError):
                errors.append(ScanError(source.path, "CFG construction budget exceeded"))
        return graphs

    def run(self, *, on_stage: Callable[[str], None] | None = None,
            on_source: Callable[[Source], None] | None = None, only_taint: bool = False) -> Report:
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
        graphs = self._cfgs(sources, errors) if {"code", "security"}.intersection(self.checks) else []
        if "code" in self.checks:
            stage("Analyzing code quality")
            for source in sources:
                findings.extend(code.analyze(source, self.config))
            covered = {(f.path, f.line) for f in findings if f.rule == "DC102"}
            for graph in graphs:
                findings.extend(f for f in flow_unreachable(graph) if (f.path, f.line) not in covered)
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
                if not only_taint:
                    findings.extend(security.analyze(source))
            stage("Tracing possible untrusted data flows")
            taint_findings, taint_errors = taint.analyze(sources, graphs)
            findings.extend(taint_findings)
            errors.extend(taint_errors)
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
