import unittest
from src.osmosis.lineage import OsmosisError, build_bundle, verify_bundle

class OsmosisLineageTests(unittest.TestCase):
    def test_digest_and_commonality(self):
        bundle = build_bundle([
            {"repository":"Azazeleous/CRYPTIC","ref":"osmosis/beta-0.1.0","path":"a.py","content":"class LineageGraph:\n    pass\n"},
            {"repository":"Azazeleous/The-Mint","ref":"osmosis/beta-0.1.0","path":"b.ts","content":"export class LineageGraph {}\n"},
        ], created_at="2026-12-07T00:00:00Z")
        self.assertTrue(verify_bundle(bundle))
        self.assertEqual(bundle["card_count"], 2)
        self.assertTrue(any(edge["relation"] == "symbol" for edge in bundle["edges"]))

    def test_tampering_fails(self):
        bundle = build_bundle([{"path":"README.md","content":"# OSMOSIS"}])
        bundle["cards"][0]["title"] = "altered"
        self.assertFalse(verify_bundle(bundle))

    def test_secret_like_content_fails_closed(self):
        with self.assertRaises(OsmosisError):
            build_bundle([{"path":"config.ts","content":'const api_key = "0123456789abcdef0123456789abcdef";'}])

if __name__ == "__main__":
    unittest.main()
