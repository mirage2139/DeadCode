import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from deadcode_suite.advisory_cache import refresh_if_needed

class AdvisoryRefreshTests(unittest.TestCase):
    def test_missing_and_fresh_cache(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            path = root / "cache.json"
            (root / "uv.lock").touch()
            with patch("deadcode_suite.advisory_cache.cache_path", return_value=path), patch("deadcode_suite.advisory_cache.refresh") as refresh:
                refresh_if_needed(root, lambda message: None)
                refresh.assert_called_once()
                path.touch()
                refresh_if_needed(root, lambda message: None)
                refresh.assert_called_once()

    def test_project_snapshot_takes_precedence(self):
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            (root / "uv.lock").touch()
            (root / "deadcode-advisories.json").touch()
            with patch("deadcode_suite.advisory_cache.refresh") as refresh:
                refresh_if_needed(root, lambda message: None)
                refresh.assert_not_called()
