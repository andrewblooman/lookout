import unittest
from app.services.ingest.archive_evidence import parse_report
from app.services.ingest.attack_evidence import external, references


class EvidenceTests(unittest.TestCase):
    def test_archive_report_scope(self):
        data = {
            "objects": [
                {"type": "report", "object_refs": ["a", "b", "c"]},
                {
                    "type": "indicator",
                    "pattern": "[domain-name:value = 'test.invalid']",
                    "id": "a",
                },
                {"type": "attack-pattern", "name": "Example - T1234", "id": "b"},
                {
                    "type": "indicator",
                    "id": "c",
                    "pattern": "[domain-name:value = 'old.invalid']",
                    "revoked": True,
                },
                {
                    "type": "indicator",
                    "id": "d",
                    "pattern": "[domain-name:value = 'unrelated.invalid']",
                },
            ]
        }
        parsed = parse_report(data)
        self.assertEqual(
            parsed["indicators"], [{"type": "domain", "value": "test.invalid"}]
        )
        self.assertEqual(parsed["techniques"], [{"code": "T1234", "name": "Example"}])
        self.assertFalse(parse_report({"objects": []}))

    def test_reference_filtering(self):
        obj = {
            "external_references": [
                {
                    "source_name": "mitre-attack",
                    "external_id": "G1234",
                    "url": "https://attack.mitre.org/groups/G1234/",
                },
                {"source_name": "other", "url": "file:///private"},
            ]
        }
        self.assertEqual(external(obj), "G1234")
        self.assertEqual(len(references(obj)), 1)
