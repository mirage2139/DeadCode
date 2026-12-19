"""Public SDK: orchestrate independent checks over one parsed source index."""
from pathlib import Path
from copy import deepcopy
from .cache import ScanCache, SummaryMemo, snapshot
from collections.abc import Callable

from .checks import architecture, code, project, security, symbols
from .config import Config
from .discovery import Source, discover
from .model import Report, ScanError
from .flow import reaching_definitions, unreachable_findings as flow_unreachable
from .heap_explain import DEFAULT_EXPLAIN_EVENTS
from . import taint
from .callgraph import build_graph, unreachable_findings

CHECKS = ("code", "security", "architecture", "dependencies", "env", "repo")


class Analyzer:
    def __init__(self, path: str | Path = ".", *, checks=None, config: Config | None = None,
                 closed_world: bool = False, entry_points=(), environment: str = "auto", incremental: bool = False, cache_dir=None):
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
        self.cache = ScanCache() if incremental else None
        self.summary_memo = SummaryMemo() if incremental else None
        self._graph_cache = None
        self.graph_cache_hit = False
        from .diskcache import TaintCache
        self.disk_cache = TaintCache(cache_dir, self.root) if cache_dir is not None else None
        self.last_metrics = {}

    def graph(self):
        sources, errors = discover(self.root, self.config, self.cache)
        graph = self._graph(sources, errors)
        return graph, tuple(errors) + graph.errors

    def _graph(self, sources, errors):
        self.graph_cache_hit = False
        key = (snapshot(sources), self.entry_points) if self.cache is not None and not errors else None
        if key is not None and self._graph_cache is not None and self._graph_cache[0] == key:
            self.graph_cache_hit = True
            return self._graph_cache[1]
        graph = build_graph(sources, self.entry_points)
        if key is not None and not graph.errors:
            self._graph_cache = (key, graph)
        return graph

    def semantic(self, *, budget=5000, depth=8, include_graph=False, include_objects=False):
        """Experimental return types and optional call-graph evidence."""
        from .semantic import Semantic
        sources, errors = discover(self.root, self.config, self.cache)
        report = Semantic(sources, budget=budget, depth=depth).report()
        if include_objects:
            from .object_analysis import ObjectAnalysis
            from .semantic_graph import correlate_heap
            objects = ObjectAnalysis(sources, budget=budget, depth=depth).report()
            report["heap_evidence"] = correlate_heap(report, objects)
        if include_graph:
            graph = self._graph(sources, errors)
            from .semantic_graph import correlate_calls
            report["graph_evidence"] = correlate_calls(report, graph)
            errors = tuple(errors) + graph.errors
        return report, tuple(errors)

    def objects(self, *, budget=50000, depth=10, include_flow=False, include_explain=False,
                explain_function=None, explain_max_events=DEFAULT_EXPLAIN_EVENTS):
        """Experimental context-sensitive heap analysis with optional observations."""
        from .object_analysis import ObjectAnalysis
        sources, errors = discover(self.root, self.config, self.cache)
        engine = ObjectAnalysis(sources, budget=budget, depth=depth, include_flow=include_flow,
                                include_explain=include_explain, explain_function=explain_function,
                                explain_max_events=explain_max_events)
        return engine.report(), tuple(errors)

    def explain_heap(self, function=None, *, max_events=DEFAULT_EXPLAIN_EVENTS, budget=50000, depth=10, include_flow=False):
        """Return the normal object report and bounded observations without executing source."""
        return self.objects(budget=budget, depth=depth, include_flow=include_flow, include_explain=True,
                            explain_function=function, explain_max_events=max_events)

    def flow(self):
        sources, errors = discover(self.root, self.config, self.cache)
        result = []
        for source in sources:
            try:
                for graph in source.cfgs:
                    data = graph.to_dict()
                    data["reaching_definitions"] = reaching_definitions(graph)
                    result.append(data)
            except (ValueError, RecursionError):
                errors.append(ScanError(source.path, "flow analysis budget exceeded"))
        return result, tuple(errors)

    def taint(self):
        sources, errors = discover(self.root, self.config, self.cache)
        graphs = self._cfgs(sources, errors)
        findings, issues = self._taint(sources, graphs, errors)
        return Report(("security",), len(sources), tuple(f for f in findings if f.rule not in self.config.ignore), tuple(errors + issues))

    def _taint(self, sources, graphs, errors):
        cache = self.disk_cache
        if cache is None or errors:
            if cache is not None:
                cache.hit = False
            return taint.analyze(sources, graphs, memo=self.summary_memo if not errors else None)
        key = cache.key(sources)
        saved = cache.load(key, {s.path for s in sources})
        if saved is not None:
            return saved, []
        findings, issues = taint.analyze(sources, graphs, memo=self.summary_memo)
        if not issues:
            cache.save(key, findings)
        return findings, issues

    def diff(self, base="HEAD"):
        from .reporting import changed_paths, filter_paths
        paths = changed_paths(self.root, base)
        return filter_paths(self.run(), paths)

    @staticmethod
    def _cfgs(sources, errors):
        graphs = []
        for source in sources:
            try:
                graphs.extend(source.cfgs)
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
            sources, errors = discover(self.root, self.config, self.cache)
            if on_source is not None:
                for source in sources:
                    on_source(Source(source.path, deepcopy(source.tree), source.text) if self.cache is not None or self.disk_cache is not None else source)
        self.last_metrics = {"ast_nodes": sum(len(s.nodes) for s in sources), "cache": self.cache.stats() if self.cache is not None else None}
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
                graph = self._graph(sources, errors)
                covered = {(f.path, f.line) for f in graph.functions}
                findings = [f for f in findings if f.rule != "DC104" or (f.path, f.line) not in covered]
                findings.extend(unreachable_findings(graph))
                errors.extend(graph.errors)
        if "security" in self.checks:
            stage("Checking security patterns")
            for source in sources:
                if not only_taint:
                    findings.extend(security.analyze(source, bandit_review=self.config.bandit_review))
            stage("Tracing possible untrusted data flows")
            taint_findings, taint_errors = self._taint(sources, graphs, errors)
            self.last_metrics["summary_cache"] = self.summary_memo.stats() if self.summary_memo is not None else None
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
