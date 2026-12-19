"""Generate bounded benign heap cases; never execute generated source.

The independent oracle mutates real Python containers in a fixed iterative
procedure. The analyzer sees a separate recursive rendering of the same
declarative case. Only the optional shrink runner imports Hypothesis.
"""
import argparse
import ast
from dataclasses import asdict, dataclass
from importlib.metadata import PackageNotFoundError, version
import json
from pathlib import Path

from deadcode_suite.discovery import Source
from deadcode_suite.object_analysis import ObjectAnalysis


HYPOTHESIS = "6.151.9"
MODES = ("finite", "opaque", "divergent")
MAX_REPORT_BYTES = 64 * 1024
MAX_EXAMPLES = 1000


@dataclass(frozen=True)
class Case:
    kind: str
    steps: int
    left: tuple
    right: tuple
    first_value: object
    second_value: object
    first_slot: int
    second_slot: int
    alias: bool
    swap: bool
    return_other: bool


def keys(case):
    return ("left", "right") if case.kind == "dict" else (0, 1)


def allocate(case, values):
    return dict(zip(keys(case), values)) if case.kind == "dict" else list(values)


def finite_oracle(case):
    """Use actual Python container mutation and object identity; no eval or exec."""
    first = allocate(case, case.left)
    second = first if case.alias else allocate(case, case.right)
    a, b = first, second
    key1, key2 = keys(case)
    slots = (key1, key2)
    for _ in range(case.steps):
        a[slots[case.first_slot]] = case.first_value
        b[slots[case.second_slot]] = case.second_value
        if case.swap:
            a, b = b, a
    returned = b if case.return_other else a
    return {
        "identity": "first" if returned is first else "second",
        "first": [first[k] for k in slots],
        "second": [second[k] for k in slots],
        "return_kind": type(returned).__name__,
    }


def setup(case):
    rhs = "first" if case.alias else repr(allocate(case, case.right))
    return [
        f"first = {allocate(case, case.left)!r}  # allocation:first",
        f"second = {rhs}  # allocation:second",
        f"result = mutate(first, second, {case.steps})",
    ]


def emit_fn(name, args, lines):
    return f"def {name}({args}):\n" + "\n".join(f"    {ln}" for ln in lines) + "\n\n"


def finite_source(case, oracle):
    slots = keys(case)
    forwards = "other, current" if case.swap else "current, other"
    terminal = "other" if case.return_other else "current"
    text = emit_fn("mutate", "current, other, remaining", [
        "if remaining == 0:",
        f"    return {terminal}",
        f"current[{slots[case.first_slot]!r}] = {case.first_value!r}",
        f"other[{slots[case.second_slot]!r}] = {case.second_value!r}",
        f"return mutate({forwards}, remaining - 1)",
    ])
    text += emit_fn("probe_return", "", [*setup(case), "return result"])
    conditions = [f"result is {oracle['identity']}", "len(first) == 2", "len(second) == 2"]
    for owner in ("first", "second"):
        for i, key in enumerate(slots):
            value = oracle[owner][i]
            # Per-slot type probes also distinguish bool from int when Python
            # equality doesn't. The witness checks actual values and aliasing.
            op = "is" if value is None or type(value) is bool else "=="
            conditions.append(f"{owner}[{key!r}] {op} {value!r}")
            text += emit_fn(f"probe_{owner}_{i}", "", [*setup(case), f"return {owner}[{key!r}]"])
    witness = [
        *("    " * i + f"if {cond}:" for i, cond in enumerate(conditions)),
        "    " * len(conditions) + "return 'all slots match'",
        "return False",
    ]
    text += emit_fn("probe_witness", "", [*setup(case), *witness])
    return text


def opaque_source(case):
    """Construct an open effect, not a purported safe or pure callback."""
    slot = keys(case)[case.first_slot]
    text = emit_fn("mutate", "state, callback, n", [
        "if n == 0:",
        "    return state",
        "callback(state)",
        "return mutate(state, callback, n - 1)",
    ])
    return text + emit_fn("probe_open", "callback", [
        f"state = {allocate(case, case.left)!r}",
        f"return mutate(state, callback, {max(1, case.steps)})[{slot!r}]",
    ])


def divergent_source(case):
    """Only analyzed. There is intentionally no runtime oracle for this branch."""
    text = emit_fn("cycle", "packet, stop", [
        "if stop is None:",
        "    return packet",
        "return cycle(packet, stop)",
    ])
    return text + emit_fn("probe_loop", "", [f"return cycle({allocate(case, case.left)!r}, True)"])


def analyze(source):
    path = "owned_heap_case.py"
    sources = [Source(path, ast.parse(source, filename=path), source)]
    report = ObjectAnalysis(sources).report()
    return {row["function"].split(":", 1)[1]: row
            for row in report["functions"] if row["function"].split(":", 1)[1].startswith("probe_")}


def check(case, mode):
    if mode == "finite":
        expected = finite_oracle(case)
        source = finite_source(case, expected)
        rows = analyze(source)
        findings = []
        wanted_types = {"probe_return": [expected["return_kind"]], "probe_witness": ["str"]}
        for owner in ("first", "second"):
            for i, value in enumerate(expected[owner]):
                wanted_types[f"probe_{owner}_{i}"] = [type(value).__name__]
        for name, types in wanted_types.items():
            row = rows.get(name, {})
            if row.get("return_types") != types or row.get("limit_reasons"):
                findings.append(f"{name}: expected exact {types} without a limit")
        sites = rows.get("probe_return", {}).get("return_sites", [])
        lines = source.splitlines()
        marker = f"# allocation:{expected['identity']}"
        if len(sites) != 1 or not lines[sites[0]["line"] - 1].endswith(marker):
            findings.append(f"probe_return: expected allocation marker {marker}")
    elif mode in ("opaque", "divergent"):
        source = opaque_source(case) if mode == "opaque" else divergent_source(case)
        expected = {"return_kind": None, "identity": None, "mode": mode}
        rows = analyze(source)
        name = "probe_open" if mode == "opaque" else "probe_loop"
        row = rows.get(name)
        findings = []
        if not row or row.get("return_types") is not None or any(
                row.get(k) for k in ("return_sites", "returned_fields")):
            findings.append(f"{name}: unsupported concrete type or identity evidence")
        if mode == "divergent" and row and not row.get("limit_reasons"):
            findings.append(f"{name}: missing incompleteness reason")
    else:
        raise ValueError(f"unsupported mode: {mode}")
    return {"schema": 1, "case": asdict(case), "mode": mode, "source": source,
            "oracle": expected, "observed": rows, "failures": findings}


def case_strategy():
    from hypothesis import strategies as st

    scalar = st.one_of(st.none(), st.booleans(), st.integers(-2, 2), st.sampled_from(("", "x", "done")))
    pair = st.tuples(scalar, scalar)
    return st.builds(
        Case, kind=st.sampled_from(("list", "dict")), steps=st.integers(0, 3),
        left=pair, right=pair, first_value=scalar, second_value=scalar,
        first_slot=st.integers(0, 1), second_slot=st.integers(0, 1),
        alias=st.booleans(), swap=st.booleans(), return_other=st.booleans(),
    )


def require_pin():
    try:
        actual = version("hypothesis")
    except PackageNotFoundError:
        actual = None
    if actual != HYPOTHESIS:
        raise ValueError(f"optional local shrink runner requires hypothesis=={HYPOTHESIS}; found {actual or 'not installed'}")


def find_failure(mode, examples):
    require_pin()
    from hypothesis import find, settings
    from hypothesis.errors import NoSuchExample

    checked = 0

    def fails(case):
        nonlocal checked
        checked += 1
        return bool(check(case, mode)["failures"])

    profile = settings(max_examples=examples, database=None, derandomize=True, deadline=None)
    try:
        minimized = find(case_strategy(), fails, settings=profile)
    except NoSuchExample:
        return checked, None
    return checked, check(minimized, mode)


def replay(path):
    if not path.is_file():
        raise ValueError("expected a regular saved counterexample file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_REPORT_BYTES + 1)
    if len(raw) > MAX_REPORT_BYTES:
        raise ValueError("saved counterexample is oversized")
    payload = json.loads(raw)
    if not isinstance(payload, dict) or type(payload.get("schema")) is not int or payload["schema"] != 1:
        raise ValueError("unsupported counterexample format")
    data = payload.get("case")
    mode = payload.get("mode")
    if mode not in MODES or not isinstance(data, dict) or set(data) != set(Case.__dataclass_fields__):
        raise ValueError("invalid bounded heap case")
    if data["kind"] not in ("list", "dict") or any(
            type(data[name]) is not bool for name in ("alias", "swap", "return_other")):
        raise ValueError("invalid container/alias parameters")
    for name, maximum in (("steps", 3), ("first_slot", 1), ("second_slot", 1)):
        if type(data[name]) is not int or not 0 <= data[name] <= maximum:
            raise ValueError("invalid bounded integer parameter")
    for name in ("left", "right"):
        if not isinstance(data[name], list) or len(data[name]) != 2:
            raise ValueError("exactly two slots required")
        data[name] = tuple(data[name])
    for value in (*data["left"], *data["right"], data["first_value"], data["second_value"]):
        if not (value is None or type(value) is bool or type(value) is int and -2 <= value <= 2
                or type(value) is str and value in ("", "x", "done")):
            raise ValueError("unknown scalar in bounded heap case")
    # Ignore stored source, oracle and observed report. Recreate from the
    # finite declaration; replay has nothing that executes arbitrary code.
    return check(Case(**data), mode)


def save(path, result):
    with path.open("x", encoding="utf-8") as file:
        json.dump({"hypothesis": HYPOTHESIS, **result}, file, indent=2)
        file.write("\n")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mode", choices=(*MODES, "all"), default="all")
    parser.add_argument("--examples", type=int, default=128, help="Hypothesis budget per mode")
    parser.add_argument("--save", type=Path, help="write the first minimized failing case to a new JSON file")
    parser.add_argument("--replay", type=Path, help="recheck a saved declarative case without Hypothesis")
    args = parser.parse_args(argv)
    if not 1 <= args.examples <= MAX_EXAMPLES:
        parser.error(f"--examples must be between 1 and {MAX_EXAMPLES}")
    if args.replay is not None and args.save is not None:
        parser.error("--save applies only to a new shrink run")
    try:
        if args.replay is not None:
            result = replay(args.replay)
            print(json.dumps(result, indent=2))
            return int(bool(result["failures"]))
        report = {"schema": 1, "hypothesis": HYPOTHESIS, "attempts": {}, "counterexample": None}
        modes = MODES if args.mode == "all" else (args.mode,)
        for mode in modes:
            attempts, example = find_failure(mode, args.examples)
            report["attempts"][mode] = attempts
            if example is not None:
                report["counterexample"] = example
                if args.save is not None:
                    save(args.save, example)
                break
        print(json.dumps(report, indent=2))
        return int(report["counterexample"] is not None)
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")


if __name__ == "__main__":
    raise SystemExit(main())
