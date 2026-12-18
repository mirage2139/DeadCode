# Broken Shop — intentional static-analysis fixture

Run from the DeadCode repository root:

    python test_broken_project/main.py
    python test_broken_project/main.py --self-test
    deadcode-suite audit test_broken_project --fail-on never
    deadcode-suite taint test_broken_project -v
    deadcode-suite graph test_broken_project

No dependencies, network, real credentials or persistent database required.
The menu uses safe parameterized queries and an in-memory database.
The intentionally unsafe functions in lab.py are NEVER invoked by the menu.
Do not deploy or import this fixture into production.

Expected review candidates: dynamic SQL, weak password hashing, unused import,
unreachable code, swallowed exception, dead function, cross-module taint,
callback and object-field propagation, conditional import cycle.
Safe controls: bound SQL parameters, overwritten data, independent fields.
Exact findings depend on analyzer coverage; missed findings are useful regressions.
