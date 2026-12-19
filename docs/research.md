# Initial landscape and naming

Discovery performed in December 2026 using public project documentation.
This is a qualitative landscape, not a measured market-share or benchmark study.

| Existing project | Established scope | DeadCode's proposed complementary focus |
| --- | --- | --- |
| [deadcode](https://pypi.org/project/deadcode/) | Unused Python code detection and fixes | Distinct distribution and broader toolkit |
| [Vulture](https://pypi.org/project/vulture/) | Unused code detection with confidence | Shared findings with architecture and environment context |
| [Ruff](https://docs.astral.sh/ruff/) | Fast linting and formatting | Cross-category project intelligence, not reimplementing formatting |
| [Bandit](https://bandit.readthedocs.io/) | Python security analysis | Unified findings and project context |
| [pip-audit](https://github.com/pypa/pip-audit) | Known dependency vulnerabilities | Local direct metadata and environment checks today; future advisory adapter |
| [Prospector](https://prospector.landscape.io/en/master/) | Aggregation of existing Python quality tools | Native shared parsing and broader repository/environment scope |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) | Repository and supply-chain security posture | Local development diagnostics plus code context |
| [pyenforce](https://pypi.org/project/pyenforce/) | Unified interface to existing analysis tools | Native analyzer foundation |

The name `deadcode` is already registered on PyPI. The study originally used
`deadcode-suite` as a provisional distribution and executable name. The product
alpha is now **FlowTrellis** (distribution, CLI and public import: `flowtrellis`);
`deadcode-suite` and `deadcode_suite` remain compatibility entry points.
The alpha is distributed from this repository, not published to PyPI. Registry
availability and trademark rights are not guaranteed. The repository is not
affiliated with any of the listed projects.

Unification is not novel by itself. A credible differentiator would be evidence
linked across code, dependency, repository and runtime observations with
calibrated confidence, reproducible reports and a usable API. These are goals,
not completed claims. Benchmark against existing tools on representative
projects before making performance or accuracy claims. License review is
required before reusing or distributing third-party analyzer code.
