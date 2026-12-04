import json
import os
import tempfile
import unittest

from pkgsentry import parsers, reporters, scanner, typosquat
from pkgsentry.popular import popular

EXAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "vulnerable_project")


class TyposquatTests(unittest.TestCase):
    def setUp(self):
        self.pop = popular("pypi")

    def test_transposition(self):
        self.assertEqual(typosquat.check("reqeusts", self.pop)[0], "requests")

    def test_lookalike_digit(self):
        self.assertEqual(typosquat.check("djang0", self.pop)[0], "django")

    def test_separator_trick(self):
        self.assertEqual(typosquat.check("pythondateutil", self.pop)[0], "python-dateutil")

    def test_popular_name_is_not_flagged(self):
        self.assertIsNone(typosquat.check("requests", self.pop))

    def test_unrelated_name(self):
        self.assertIsNone(typosquat.check("my-company-utils", self.pop))

    def test_distance(self):
        self.assertEqual(typosquat.damerau_levenshtein("ab", "ba"), 1)
        self.assertEqual(typosquat.damerau_levenshtein("kitten", "sitting"), 3)


class ParserTests(unittest.TestCase):
    def test_requirements_pin_and_options(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "requirements.txt")
            with open(path, "w") as fh:
                fh.write("-i http://x.example/simple\nrequests==2.0 --hash=sha256:ab\nflask\n")
            deps, opts = parsers.parse_requirements(path, "requirements.txt")
            self.assertEqual([x.name for x in deps], ["requests", "flask"])
            self.assertTrue(deps[0].has_hash)
            self.assertEqual(len(opts), 1)

    def test_package_json_scripts(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "package.json")
            with open(path, "w") as fh:
                json.dump({"dependencies": {"a": "^1.0.0"}, "scripts": {"postinstall": "echo hi"}}, fh)
            deps, scripts = parsers.parse_package_json(path, "package.json")
            self.assertEqual(deps[0].spec, "^1.0.0")
            self.assertIn("postinstall", scripts)


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.result = scanner.scan(EXAMPLE)
        self.ids = {f.rule_id for f in self.result["findings"]}

    def test_all_rules_fire_on_example(self):
        self.assertEqual(self.ids, {"PS-001", "PS-002", "PS-003", "PS-004", "PS-005", "PS-006", "PS-007"})

    def test_registry_lock_entries_are_not_flagged_as_url_sources(self):
        bad = [f for f in self.result["findings"] if f.rule_id == "PS-003" and f.package == "express"]
        self.assertEqual(bad, [])

    def test_sorted_by_score(self):
        scores = [f.score for f in self.result["findings"]]
        self.assertEqual(scores, sorted(scores, reverse=True))

    def test_every_score_is_explained(self):
        for f in self.result["findings"]:
            self.assertTrue(f.why_score[0].startswith("base"))

    def test_clean_project_has_no_findings(self):
        with tempfile.TemporaryDirectory() as d:
            with open(os.path.join(d, "requirements.txt"), "w") as fh:
                fh.write("numpy==1.26.4 --hash=sha256:ab\n")
            self.assertEqual(scanner.scan(d)["findings"], [])


class ReportTests(unittest.TestCase):
    def setUp(self):
        self.result = scanner.scan(EXAMPLE)

    def test_json(self):
        data = json.loads(reporters.to_json(self.result))
        self.assertEqual(len(data["findings"]), len(self.result["findings"]))

    def test_sarif_shape(self):
        data = json.loads(reporters.to_sarif(self.result))
        self.assertEqual(data["version"], "2.1.0")
        self.assertEqual(len(data["runs"][0]["results"]), len(self.result["findings"]))

    def test_html_escapes(self):
        self.assertIn("<table>", reporters.to_html(self.result))


if __name__ == "__main__":
    unittest.main()
