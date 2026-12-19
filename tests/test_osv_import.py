import unittest
from deadcode_suite.osv_import import convert
from packaging.specifiers import SpecifierSet

class OSVImportTests(unittest.TestCase):
    def test_intervals(self):
        record = {"id": "OSV-TEST-1", "affected": [{"package": {"ecosystem": "PyPI", "name": "example"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "2.0"}, {"introduced": "3.0"}, {"last_affected": "3.5"}]}]}]}
        result = convert([record])["advisories"]
        self.assertEqual(len(result), 2)
        def matches(version):
            return any(SpecifierSet(r["affected"]).contains(version, prereleases=True) for r in result)
        self.assertTrue(matches("1.5"))
        self.assertFalse(matches("2.0"))
        self.assertTrue(matches("3.5"))
        self.assertFalse(matches("3.6"))
        self.assertEqual(convert([dict(record, withdrawn="2025-01-01")])["advisories"], [])
