import ast
import json
import tempfile
import unittest
from pathlib import Path
from corpus import materialize
from run import metrics, normalize, score, snapshot

class HarnessTests(unittest.TestCase):
    def test_corpus_and_manifest(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            truth = materialize(root / "corpus")
            self.assertEqual(truth, json.loads(Path(__file__).with_name("ground_truth.json").read_text(encoding="utf-8")))
            self.assertEqual(len(truth), 68)
            self.assertEqual(sum(x["positive"] for x in truth), 34)
            for x in truth:
                src = (root/"corpus"/x["path"]).read_text()
                ast.parse(src)
                self.assertNotIn("# SITE", src)
                self.assertLessEqual(x["line"],len(src.splitlines()))
            a = snapshot(root/"corpus",root/"a")
            b = snapshot(root/"corpus",root/"b")
            self.assertEqual(a,b)
    def test_scoring(self):
        truth = [{"path":"test.py","line":2,"category":"unused_import","positive":True},
                 {"path":"test.py","line":3,"category":"unused_import","positive":False}]
        found = {("test.py",2,"unused_import"),("test.py",3,"unused_import"),("test.py",4,"unused_import")}
        result = score("ruff",found,truth)
        self.assertEqual(result["categories"]["unused_import"],metrics(1,1,0,0))
        self.assertEqual(result["off_anchor"],1)
        self.assertIsNone(metrics(0,0,0,0)["precision"])
    def test_deduplicate_and_normalize(self):
        root=Path("/sample")
        self.assertEqual(normalize("deadcode",[(str(root/"a.py"),1,"DC204"),("a.py",1,"DC209"),("a.py",2,"DC401")],root),
                         {("a.py",1,"weak_hash")})

if __name__=="__main__":
    unittest.main()
