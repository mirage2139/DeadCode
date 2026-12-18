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

The name `deadcode` is already registered on PyPI. The GitHub repository
retains DeadCode as its working brand, while `deadcode-suite` is the provisional
distribution and executable; `deadcode_suite` is the import namespace.
A direct availability check for the new distribution could not be verified.
Do not publish under this name until registry availability/reservation and
branding conflicts are confirmed. The repository is not affiliated with any
of the listed projects.

Unification is not novel by itself. A credible differentiator would be evidence
linked across code, dependency, repository and runtime observations with
calibrated confidence, reproducible reports and a usable API. These are goals,
not completed claims. Benchmark against existing tools on representative
projects before making performance or accuracy claims. License review is
required before reusing or distributing third-party analyzer code.
