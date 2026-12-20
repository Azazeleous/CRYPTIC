import sys
import unittest
from unittest.mock import patch

from src.mining.parquet_receipts import ParquetReceiptError, write_receipt_partition


class ParquetReceiptConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.rows = [{"date": "2026-12-20", "worker": 1, "hashes": 20, "elapsed_ms": 12.5}]

    def test_supported_codec_set_is_accepted_by_preflight(self):
        for codec in ("snappy", "zstd", "gzip", "lz4", "none"):
            with self.subTest(codec=codec):
                with patch.dict(sys.modules, {"pyarrow": None, "pyarrow.parquet": None}):
                    with self.assertRaisesRegex(ParquetReceiptError, "pyarrow_optional_dependency_missing"):
                        write_receipt_partition(self.rows, "/tmp/cryptic-parquet-config-test", compression=codec)

    def test_unknown_codec_is_rejected_before_optional_import(self):
        with self.assertRaisesRegex(ParquetReceiptError, "parquet_compression_unsupported"):
            write_receipt_partition(self.rows, "/tmp/cryptic-parquet-config-test", compression="brotli")

    def test_delta_encoding_requires_dictionary_disabled(self):
        with self.assertRaisesRegex(ParquetReceiptError, "column_encoding_requires_dictionary_disabled"):
            write_receipt_partition(
                self.rows, "/tmp/cryptic-parquet-config-test",
                column_encoding={"hashes": "DELTA_BINARY_PACKED"},
            )

    def test_delta_encoding_profile_is_validated(self):
        with patch.dict(sys.modules, {"pyarrow": None, "pyarrow.parquet": None}):
            with self.assertRaisesRegex(ParquetReceiptError, "pyarrow_optional_dependency_missing"):
                write_receipt_partition(
                    self.rows, "/tmp/cryptic-parquet-config-test",
                    use_dictionary=False,
                    column_encoding={"hashes": "DELTA_BINARY_PACKED"},
                )

    def test_invalid_row_group_size_is_rejected(self):
        with self.assertRaisesRegex(ParquetReceiptError, "row_group_size_must_be_positive_integer"):
            write_receipt_partition(self.rows, "/tmp/cryptic-parquet-config-test", row_group_size=0)


if __name__ == "__main__":
    unittest.main()