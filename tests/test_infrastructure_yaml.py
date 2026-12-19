import tempfile
import unittest
from pathlib import Path
from deadcode_suite import Analyzer

class InfrastructureYamlTests(unittest.TestCase):
    def test_structural_checks(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "compose.yaml").write_text("services:\n  app:\n    privileged: true\n    network_mode: host\n    volumes: [/var/run/docker.sock:/sock]\n", encoding="utf-8")
            Path(root, "pod.yaml").write_text("apiVersion: v1\nkind: Pod\nspec:\n  hostPID: true\n  containers:\n  - name: app\n    securityContext:\n      privileged: true\n      runAsUser: 0\n", encoding="utf-8")
            report = Analyzer(root, checks=("security",)).run()
            self.assertTrue(report.complete)
            self.assertEqual({f.rule for f in report.findings}, {"DC720", "DC721", "DC723", "DC724", "DC725", "DC727"})

    def test_unrelated_fields(self):
        with tempfile.TemporaryDirectory() as root:
            Path(root, "pod.yaml").write_text("apiVersion: v1\nkind: ConfigMap\ndata:\n  privileged: true\n", encoding="utf-8")
            self.assertEqual(Analyzer(root, checks=("security",)).run().findings, ())
