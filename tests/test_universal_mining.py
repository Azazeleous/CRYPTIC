import unittest

from src.mining.universal import (
    DOMAINS,
    MiningSource,
    UniversalMiningEngine,
    UniversalMiningError,
)


class UniversalMiningTests(unittest.TestCase):
    def setUp(self):
        self.clock_value = 1_800_000_000
        self.engine = UniversalMiningEngine(clock=lambda: self.clock_value)

    def test_all_six_domains_are_registered_as_explicit_capabilities(self):
        self.assertEqual(
            DOMAINS,
            ("knowledge", "repository", "data", "digital_asset", "computational", "infrastructure"),
        )

    def test_read_only_source_produces_observed_records_not_verified_claims(self):
        self.engine.register_source(MiningSource(
            "repo.local",
            "repository",
            lambda query, limit: [
                {"repository_full_name": "machackabook/CRYPTIC", "commit": "abc123"},
            ],
        ))
        batch = self.engine.run("repository", limit=10)
        self.assertEqual(len(batch.records), 1)
        self.assertEqual(batch.records[0].status, "observed")
        self.assertFalse(batch.persisted)
        self.assertEqual(batch.records[0].payload["repository_full_name"], "machackabook/CRYPTIC")

    def test_exact_duplicate_artifacts_are_preserved_as_distinct_observations(self):
        self.engine.register_source(MiningSource(
            "assets.public",
            "digital_asset",
            lambda query, limit: [
                {"canonical_asset_id": "asset:chain:contract"},
                {"canonical_asset_id": "asset:chain:contract"},
            ],
        ))
        batch = self.engine.run("digital_asset")
        self.assertEqual(len(batch.records), 2)
        self.assertEqual(batch.records[0].artifact_id, batch.records[1].artifact_id)
        self.assertNotEqual(batch.records[0].observation_id, batch.records[1].observation_id)
        self.assertEqual(len(batch.correlations), 1)
        self.assertEqual(batch.correlations[0].field, "canonical_asset_id")

    def test_correlations_hash_values_instead_of_disclosing_them(self):
        self.engine.register_source(MiningSource(
            "chain.one",
            "digital_asset",
            lambda query, limit: [{"transaction_hash": "0xabc"}],
        ))
        self.engine.register_source(MiningSource(
            "chain.two",
            "digital_asset",
            lambda query, limit: [{"transaction_hash": "0xABC"}],
        ))
        batch = self.engine.run("digital_asset")
        self.assertEqual(len(batch.correlations), 1)
        self.assertNotIn("0xabc", str(batch.correlations[0].to_dict()))
        self.assertIn("0xabc", str(batch.records[0].payload))
        self.assertEqual(len(batch.correlations[0].value_sha256), 64)

    def test_sensitive_fields_are_rejected_without_copying_values_to_errors(self):
        self.engine.register_source(MiningSource(
            "wallet.scan",
            "digital_asset",
            lambda query, limit: [
                {"wallet_address": "0xpublic", "private_key": "never-store-this"},
                {"wallet_address": "0xread-only"},
            ],
        ))
        batch = self.engine.run("digital_asset")
        self.assertEqual(len(batch.records), 1)
        self.assertEqual(batch.records[0].payload["wallet_address"], "0xread-only")
        self.assertNotIn("never-store-this", str(batch.to_dict()))
        self.assertEqual(batch.errors[0]["code"], "item_rejected")

    def test_source_errors_are_isolated_and_reported(self):
        self.engine.register_source(MiningSource(
            "broken.source",
            "knowledge",
            lambda query, limit: (_ for _ in ()).throw(RuntimeError("private detail")),
        ))
        self.engine.register_source(MiningSource(
            "healthy.source",
            "knowledge",
            lambda query, limit: [{"document_id": "doc-1"}],
        ))
        batch = self.engine.run("knowledge")
        self.assertEqual(len(batch.records), 1)
        self.assertEqual(batch.errors[0]["error_type"], "RuntimeError")
        self.assertNotIn("private detail", str(batch.to_dict()))

    def test_receipt_sink_persists_every_observation(self):
        stored = []
        engine = UniversalMiningEngine(
            receipt_sink=lambda item: stored.append(item),
            clock=lambda: self.clock_value,
        )
        engine.register_source(MiningSource(
            "compute.local",
            "computational",
            lambda query, limit: [{"algorithm": "gradient-check", "result": "pass"}],
        ))
        batch = engine.run("computational")
        self.assertTrue(batch.persisted)
        self.assertEqual(len(stored), 1)
        self.assertEqual(stored[0]["observation_id"], batch.records[0].observation_id)

    def test_invalid_write_capable_sources_are_rejected(self):
        with self.assertRaisesRegex(UniversalMiningError, "source_must_be_read_only"):
            self.engine.register_source(MiningSource(
                "wallet.writer",
                "digital_asset",
                lambda query, limit: [],
                read_only=False,
            ))

    def test_limits_and_domain_mismatches_fail_closed(self):
        self.engine.register_source(MiningSource(
            "infra.local",
            "infrastructure",
            lambda query, limit: [],
        ))
        with self.assertRaisesRegex(UniversalMiningError, "limit_out_of_bounds"):
            self.engine.run("infrastructure", limit=0)
        with self.assertRaisesRegex(UniversalMiningError, "source_domain_mismatch"):
            self.engine.run("knowledge", source_ids=("infra.local",))

    def test_run_all_visits_only_domains_with_registered_sources(self):
        self.engine.register_source(MiningSource(
            "knowledge.local",
            "knowledge",
            lambda query, limit: [{"topic": query.get("topic", "general")}],
        ))
        self.engine.register_source(MiningSource(
            "infra.local",
            "infrastructure",
            lambda query, limit: [{"node": "local"}],
        ))
        batches = self.engine.run_all(
            queries={"knowledge": {"topic": "Riemannian geometry"}},
            limit_per_domain=5,
        )
        self.assertEqual([batch.domain for batch in batches], ["knowledge", "infrastructure"])
        self.assertEqual(batches[0].records[0].payload["topic"], "Riemannian geometry")


if __name__ == "__main__":
    unittest.main()
