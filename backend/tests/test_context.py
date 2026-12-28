import gzip
import unittest
from app.services.ingest.context import parse_scores, package_info
from app.api.v1.organisation import Profile
from pydantic import ValidationError


class TestContext(unittest.TestCase):
    def test_zero_is_scored_and_unknown_ids_are_skipped(self):
        content = gzip.compress(b"#model_version:v1,score_date:2026-12-27T00:00:00Z\n"
                                b"cve,epss,percentile\nCVE-2020-1234,0,0\nCVE-2020-4321,1,1\n")
        rows = parse_scores(content, {"CVE-2020-1234"})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["epss"], 0)
        self.assertEqual(str(rows[0]["score_date"]), "2026-12-27")

    def test_invalid_probability(self):
        content = gzip.compress(b"#score_date:2026-12-27\ncve,epss,percentile\nCVE-2020-1234,1.1,0\n")
        with self.assertRaises(ValueError):
            parse_scores(content, {"CVE-2020-1234"})

    def test_package_match(self):
        entry = {"package": {"ecosystem": "PyPI", "name": "Requests"}}
        packages, terms = package_info({"affected": [entry, entry, {}]})
        self.assertEqual(packages, ["PyPI:Requests"])
        self.assertEqual(terms, ["pypi:requests", "requests"])
        self.assertNotIn("request", terms)

    def test_profile_rejects_blank(self):
        with self.assertRaises(ValidationError):
            Profile(technologies=["  "])


class TestRelevance(unittest.TestCase):
    def test_match_uses_whole_literal_phrases(self):
        from app.services.relevance import mentions
        self.assertEqual(mentions(["Example | ABC"], "abcde"), [])
        self.assertEqual(mentions(["Example | ABC"], "ABC."), ["Example (abc)"])
        self.assertEqual(mentions(["C++"], "C++"), ["C++"])
        self.assertEqual(mentions(["foo.bar"], "fooXbar"), [])

    def test_no_exposure_inference(self):
        from app.schemas.cve import CVEBase
        from app.services.relevance import assess_cve
        from types import SimpleNamespace
        item = SimpleNamespace(**CVEBase(cve_id="CVE-2020-1234", description="Example", kev_status=True).model_dump(),
                               exposure="unknown", priority=None)
        assess_cve(item, None, Profile(technologies=[], stack=["Example"]))
        self.assertEqual(item.priority, 60)
        self.assertEqual(item.exposure, "unknown")
