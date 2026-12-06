import unittest

from src.mining.multi_engine import (
    MultiEngineMiningCoordinator,
    _select_replica_consensus,
    partition_nonce_range,
)


class MultiEngineMiningTests(unittest.TestCase):
    def test_partition_coverage_is_balanced_and_disjoint(self):
        partitions = partition_nonce_range(10, 37, 4)
        self.assertEqual(
            partitions,
            ((10, 17), (17, 24), (24, 31), (31, 37)),
        )
        self.assertEqual(sum(right - left for left, right in partitions), 27)
        self.assertTrue(
            all(
                partitions[index][1] == partitions[index + 1][0]
                for index in range(len(partitions) - 1)
            )
        )

    def test_two_replica_disagreement_fails_closed(self):
        good = {
            "profile_id": "sha256d-80-v1",
            "status": "no_candidate",
            "verified": True,
            "attempts": 4,
            "metrics": {"nonce_range": [0, 4]},
            "candidate": None,
        }
        faulty = dict(good)
        faulty["status"] = "verified_candidate"

        with self.assertRaisesRegex(
            Exception, "replica_consensus_failed"
        ):
            _select_replica_consensus([good, faulty])

    def test_three_replica_majority_tolerates_one_dissent(self):
        good = {
            "profile_id": "sha256d-80-v1",
            "status": "no_candidate",
            "verified": True,
            "attempts": 4,
            "metrics": {"nonce_range": [0, 4]},
            "candidate": None,
        }
        faulty = dict(good)
        faulty["attempts"] = 3

        selected, votes, mode = _select_replica_consensus(
            [good, faulty, good]
        )
        self.assertEqual(selected, good)
        self.assertEqual(votes, 2)
        self.assertEqual(mode, "majority_2_of_3")

    def test_parallel_replicated_mining_and_parent_verification(self):
        events = []

        def append(event_type, payload):
            events.append((event_type, payload))
            return {
                "record_hash": "a" * 64,
                "sequence": len(events),
            }

        coordinator = MultiEngineMiningCoordinator(
            engine_count=3,
            replicas=2,
            max_processes=3,
            chunk_size=2,
            ledger_append=append,
        )
        receipt = coordinator.mine_sha256d(
            header=bytes(range(80)),
            target=(1 << 256) - 1,
            start_nonce=5,
            max_attempts=12,
        )

        self.assertTrue(receipt["verified"])
        self.assertEqual(receipt["candidate"]["nonce"], 5)
        self.assertEqual(receipt["metrics"]["logical_attempts"], 12)
        self.assertEqual(receipt["metrics"]["physical_attempts"], 24)
        self.assertEqual(
            receipt["metrics"]["sha256d_end_of_block_audit"][
                "input_bits_tested"
            ],
            640,
        )
        self.assertEqual(
            receipt["ledger"]["persistence_status"], "committed"
        )
        self.assertEqual(
            events[0][0], "mining.multi_engine_receipt"
        )
        self.assertTrue(
            all(
                partition["matching_votes"] == 2
                for partition in receipt["partition_evidence"]
            )
        )

    def test_power_provider_and_ceiling_must_be_paired(self):
        with self.assertRaisesRegex(
            Exception, "power_provider_and_ceiling"
        ):
            MultiEngineMiningCoordinator(
                power_sample_provider=lambda: None
            )


if __name__ == "__main__":
    unittest.main()
