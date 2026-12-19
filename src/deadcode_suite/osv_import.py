"""Convert local OSV JSON records into the DeadCode advisory snapshot format."""
import argparse
import json
from pathlib import Path
from packaging.version import Version
from packaging.specifiers import SpecifierSet
from deadcode_suite.fileio import read_text


def convert(records):
    output = []
    for record in records:
        if record.get("withdrawn"):
            continue
        identifier = record["id"]
        for affected in record.get("affected", []):
            package = affected.get("package", {})
            if package.get("ecosystem") != "PyPI":
                continue
            name = package["name"]
            def add(constraint):
                SpecifierSet(constraint)
                output.append({"package": name, "id": identifier, "affected": constraint})
            for version in affected.get("versions", []):
                add("==" + str(Version(version)))
            for interval in affected.get("ranges", []):
                if interval.get("type") != "ECOSYSTEM":
                    continue
                start = None
                for event in interval["events"]:
                    if len(event) != 1:
                        raise ValueError("invalid OSV event")
                    key, value = next(iter(event.items()))
                    if key == "introduced":
                        if start is not None:
                            raise ValueError("overlapping OSV intervals")
                        start = value
                    elif key in {"fixed", "last_affected", "limit"}:
                        if start is None:
                            raise ValueError("OSV interval missing introduction")
                        lower = "" if start == "0" else ">=" + str(Version(start)) + ","
                        add(lower + ("<=" if key == "last_affected" else "<") + str(Version(value)))
                        start = None
                    else:
                        raise ValueError("unsupported OSV event")
                if start is not None:
                    add(">=0" if start == "0" else ">=" + str(Version(start)))
    unique = {(r["package"], r["id"], r["affected"]): r for r in output}
    return {"schema_version": 1, "advisories": [unique[k] for k in sorted(unique)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    records = []
    for path in args.inputs:
        data = json.loads(read_text(path))
        records.extend(data if isinstance(data, list) else [data])
    result = convert(records)
    with args.output.open("x", encoding="utf-8") as handle:
        json.dump(result, handle, indent=2)
        handle.write("\n")


if __name__ == "__main__":
    main()
