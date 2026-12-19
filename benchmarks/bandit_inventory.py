"""Export the installed Bandit reference inventory without scanning target code."""
import argparse
import json
from importlib.metadata import version
from bandit.core.extension_loader import MANAGER


def inventory():
    rows = {}
    for plugin in MANAGER.plugins:
        rule = plugin.plugin._test_id
        rows[rule] = {"id": rule, "name": plugin.name, "kind": "plugin"}
    for node_type, entries in MANAGER.blacklist.items():
        for entry in entries:
            rule = entry["id"]
            row = rows.setdefault(rule, {"id": rule, "name": entry["name"], "kind": "blacklist", "node_types": []})
            if node_type not in row["node_types"]:
                row["node_types"].append(node_type)
    return {"bandit_version": version("bandit"), "rules": [rows[key] for key in sorted(rows)]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--expected-version", default="1.9.4")
    args = parser.parse_args()
    result = inventory()
    if result["bandit_version"] != args.expected_version:
        parser.error("Installed Bandit version does not match reference")
    if not result["rules"]:
        parser.error("Empty reference inventory")
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
