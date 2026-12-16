"""Exercise the real CLI and its portable JSON report."""

import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent


class ReviewCLI(unittest.TestCase):
    def run_cli(self, data=None, flags=("--json",)):
        with tempfile.TemporaryDirectory() as directory:
            path = ROOT / "access.example.json"
            if data is not None:
                path = Path(directory) / "snapshot.json"
                path.write_text(data if isinstance(data, str) else json.dumps(data), encoding="utf-8")
            return subprocess.run(
                [sys.executable, "-B", str(ROOT / "review.py"), str(path), *flags],
                text=True, capture_output=True, timeout=5,
            )

    def fixture(self):
        return json.loads((ROOT / "access.example.json").read_text(encoding="utf-8"))

    def test_demo_counts_and_distinct_baseline_states(self):
        result = self.run_cli()
        self.assertEqual(result.returncode, 1, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["counts"], {
            "principals": 4, "principals_without_baseline": 1,
            "outside_baseline": 2, "missing_approved": 1,
        })
        people = {p["principal"]: p for p in report["principals"]}
        self.assertEqual(people["case-bot"]["missing_approved"], ["metrics:read"])
        self.assertEqual(people["former-contractor"]["outside_baseline"], ["incidents:read"])
        self.assertIsNone(people["new-hire"]["outside_baseline"])

    def test_trace_direct_and_role_paths(self):
        amira = json.loads(self.run_cli().stdout)["principals"][0]
        sources = {p["permission"]: p["sources"] for p in amira["effective"]}
        self.assertEqual(sources["billing:export"], [
            {"kind": "direct", "path": []}, {"kind": "role", "path": ["legacy-admin"]},
        ])
        self.assertEqual(sources["metrics:read"], [
            {"kind": "role", "path": ["legacy-admin", "operator", "observer"]},
            {"kind": "role", "path": ["observer"]},
        ])

    def test_success_when_roles_and_baseline_align(self):
        sample = self.fixture()
        sample["principals"] = {"amira": {"roles": ["operator"], "direct": [],
                                          "approved": ["metrics:read", "incidents:ack"]}}
        result = self.run_cli(sample)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["counts"]["outside_baseline"], 0)

    def test_removing_direct_grant_leaves_role_path(self):
        sample = self.fixture()
        sample["principals"]["amira"]["direct"] = []
        report = json.loads(self.run_cli(sample).stdout)
        amira = report["principals"][0]
        self.assertEqual(amira["outside_baseline"], ["billing:export"])
        self.assertEqual(amira["effective"][0]["sources"], [
            {"kind": "role", "path": ["legacy-admin"]},
        ])

    def test_diamond_uses_shortest_stable_provenance(self):
        roles = {
            "root": {"grants": [], "inherits": ["right", "left"]},
            "left": {"grants": [], "inherits": ["leaf"]},
            "right": {"grants": [], "inherits": ["leaf"]},
            "leaf": {"grants": ["data:read"], "inherits": []},
        }
        principal = {"roles": ["root"], "direct": [], "approved": ["data:read"]}
        result = self.run_cli({"roles": roles, "principals": {"user": principal}})
        self.assertEqual(result.returncode, 0, result.stderr)
        sources = json.loads(result.stdout)["principals"][0]["effective"][0]["sources"]
        self.assertEqual(sources, [{"kind": "role", "path": ["root", "left", "leaf"]}])

    def test_cycle_is_rejected_even_if_not_assigned(self):
        sample = self.fixture()
        sample["roles"]["unused"] = {"grants": [], "inherits": ["unused"]}
        result = self.run_cli(sample)
        self.assertEqual(result.returncode, 2)
        self.assertIn("cycle", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_unknown_inherited_and_assigned_roles(self):
        for path in ("inherits", "roles"):
            with self.subTest(path=path):
                sample = self.fixture()
                if path == "inherits":
                    sample["roles"]["observer"][path] = ["nonexistent"]
                else:
                    sample["principals"]["amira"][path] = ["nonexistent"]
                result = self.run_cli(sample)
                self.assertEqual(result.returncode, 2)
                self.assertIn("unknown", result.stderr)

    def test_rejects_duplicates_and_wildcard_permissions(self):
        for source, error in [
            ('{"roles": {}, "roles": {}, "principals": {}}', "duplicate JSON key"),
            ({"roles": {"role": {"grants": ["data:read", "data:read"], "inherits": []}},
              "principals": {}}, "duplicate entry"),
            ({"roles": {"role": {"grants": ["data:*"], "inherits": []}}, "principals": {}},
             "invalid name"),
        ]:
            with self.subTest(error=error):
                result = self.run_cli(source)
                self.assertEqual(result.returncode, 2)
                self.assertIn(error, result.stderr)

    def test_human_report_labels_consequential_distinctions(self):
        result = self.run_cli(flags=())
        self.assertIn("OUTSIDE billing:export [direct; legacy-admin]", result.stdout)
        self.assertIn("MISSING metrics:read", result.stdout)
        self.assertIn("UNCLASSIFIED metrics:read [observer]", result.stdout)


if __name__ == "__main__":
    unittest.main()
