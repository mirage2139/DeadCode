# Contributing

Open an issue describing the behavior and a minimal safe reproduction.
Use Python 3.11+, install with `python -m pip install -e .`, and run
`python -m unittest discover -s tests -v`.

New rules need a stable ID, positive and negative regression tests,
a recommendation, confidence rationale, and documented limitations.
Avoid executing or importing target code and leaking source snippets or secrets.
Keep external tools and network access opt-in. Contributions are licensed
under Apache 2.0; only contribute code you have the right to submit.
