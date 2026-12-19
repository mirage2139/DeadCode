"""Bounded opt-in observations of the heap preview, not execution traces."""
from dataclasses import asdict, dataclass


DEFAULT_EXPLAIN_EVENTS = 128
MAX_EXPLAIN_EVENTS = 512


@dataclass(frozen=True, order=True)
class Event:
    root: str
    path: str
    line: int
    column: int
    function: str
    kind: str
    reason: str


class HeapExplanation:
    def __init__(self, function=None, max_events=DEFAULT_EXPLAIN_EVENTS):
        if type(max_events) is not int or not 1 <= max_events <= MAX_EXPLAIN_EVENTS:
            raise ValueError(f"heap explanation limit must be 1..{MAX_EXPLAIN_EVENTS}")
        if function is not None and (not isinstance(function, str) or not function.strip()):
            raise ValueError("heap explanation function must be a nonempty function ID")
        self.function = function
        self.max_events = max_events
        self.root = None
        self.location = None
        self.active = False
        self.matched = function is None
        self.truncated = False
        # Lowest to highest priority: context, uncertainty, explicit limits.
        self._tiers = ({}, {}, {})

    def begin(self, fn):
        self.root = fn.key
        self.active = self.function is None or self.function == fn.key
        self.matched |= self.active
        self.location = (fn, fn.node)

    def mark(self, fn, node):
        if self.active and node is not None:
            self.location = (fn, node)

    def emit(self, kind, reason, fn=None, node=None, *, line=None):
        if not self.active:
            return
        if fn is None or node is None:
            fn, node = self.location
        event = Event(self.root, fn.source.path, node.lineno if line is None else line,
                      node.col_offset, fn.key, kind, reason)
        if any(event in tier for tier in self._tiers):
            return
        priority = 2 if kind == "limit" else 1 if kind == "uncertainty" else 0
        if sum(map(len, self._tiers)) >= self.max_events:
            self.truncated = True
            evict = next((tier for tier in self._tiers[:priority] if tier), None)
            if evict is None:
                return
            evict.pop(next(iter(evict)))
        self._tiers[priority][event] = None

    def to_dict(self):
        return {"schema": 1, "observations_only": True,
                "function": self.function, "function_found": self.matched,
                "max_events": self.max_events, "truncated": self.truncated,
                "events": [asdict(event) for event in sorted(event for tier in self._tiers for event in tier)]}
