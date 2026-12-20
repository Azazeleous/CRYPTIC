import hashlib
import io
import unittest
import zlib

from src.ingestion.io_kompress_pipeline import (
    CHUNK_HEADER,
    CODEC_DEFLATE,
    END_MAGIC,
    FRAME_HEADER,
    MAGIC,
    VERSION,
    IOKompressError,
    receive_frame,
    validate_digest_format,
)


def build_frame(payload: bytes, chunk_bytes: int = 64) -> bytes:
    parts = [FRAME_HEADER.pack(MAGIC, VERSION, CODEC_DEFLATE, chunk_bytes)]
    for offset in range(0, len(payload), chunk_bytes):
        chunk = payload[offset:offset + chunk_bytes]
        compressed = zlib.compress(chunk)
        parts.append(CHUNK_HEADER.pack(len(chunk), len(compressed), hashlib.sha256(chunk).digest()))
        parts.append(compressed)
    parts.append(CHUNK_HEADER.pack(0, 0, b"\x00" * 32))
    parts.append(END_MAGIC + hashlib.sha256(payload).digest())
    return b"".join(parts)


class IOKompressPipelineTests(unittest.TestCase):
    def test_binary_stream_round_trip_and_receipt(self):
        payload = bytes(range(256)) * 17 + b"\x00\xffGAIA\x00"
        sink = io.BytesIO()
        receipt = receive_frame(io.BytesIO(build_frame(payload, 127)), sink)
        self.assertEqual(sink.getvalue(), payload)
        self.assertTrue(receipt["integrity_verified"])
        self.assertEqual(receipt["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(receipt["md5_legacy_identifier"], hashlib.md5(payload).hexdigest())
        self.assertEqual(receipt["chunk_count"], 35)
        self.assertEqual(receipt["digest_format"]["sha256"]["type"], "SHA256")
        self.assertEqual(receipt["digest_format"]["md5"]["type"], "MD5")
        self.assertEqual(receipt["integrity_basis"], "per_chunk_sha256_plus_stream_footer_sha256")

    def test_empty_payload_is_valid(self):
        receipt = receive_frame(io.BytesIO(build_frame(b"", 64)))
        self.assertEqual(receipt["uncompressed_bytes"], 0)
        self.assertEqual(receipt["chunk_count"], 0)
        self.assertEqual(receipt["sha256"], hashlib.sha256(b"").hexdigest())
        self.assertIsNone(receipt["compression_ratio_payload"])

    def test_external_expected_digest_is_checked(self):
        payload = b"abc"
        expected = hashlib.sha256(payload).hexdigest()
        self.assertTrue(receive_frame(io.BytesIO(build_frame(payload)), expected_sha256=expected)["integrity_verified"])
        with self.assertRaisesRegex(IOKompressError, "external_expected_sha256_mismatch"):
            receive_frame(io.BytesIO(build_frame(payload)), expected_sha256="0" * 64)

    def test_bad_chunk_digest_is_rejected(self):
        frame = bytearray(build_frame(b"integrity"))
        frame[FRAME_HEADER.size + 8] ^= 1
        with self.assertRaisesRegex(IOKompressError, "chunk_sha256_mismatch"):
            receive_frame(io.BytesIO(frame))

    def test_bad_stream_footer_digest_is_rejected(self):
        frame = bytearray(build_frame(b"integrity"))
        frame[-1] ^= 1
        with self.assertRaisesRegex(IOKompressError, "stream_sha256_mismatch"):
            receive_frame(io.BytesIO(frame))

    def test_truncation_and_trailing_bytes_are_rejected(self):
        frame = build_frame(b"payload")
        with self.assertRaisesRegex(IOKompressError, "truncated_stream_footer"):
            receive_frame(io.BytesIO(frame[:-10]))
        with self.assertRaisesRegex(IOKompressError, "trailing_frame_bytes"):
            receive_frame(io.BytesIO(frame + b"x"))

    def test_output_budget_is_enforced_before_chunk_decode(self):
        with self.assertRaisesRegex(IOKompressError, "frame_output_limit_exceeded"):
            receive_frame(io.BytesIO(build_frame(b"x" * 100)), max_output_bytes=99)

    def test_chunk_boundaries_are_validated(self):
        with self.assertRaisesRegex(IOKompressError, "frame_chunk_size_out_of_bounds"):
            receive_frame(io.BytesIO(build_frame(b"x", 128)), max_chunk_bytes=64)

    def test_digest_format_is_not_digest_authenticity(self):
        md5 = validate_digest_format("a" * 32)
        sha = validate_digest_format("b" * 64)
        invalid = validate_digest_format("g" * 64)
        self.assertTrue(md5["format_valid"])
        self.assertEqual(md5["security_role"], "legacy_identifier_only")
        self.assertTrue(sha["format_valid"])
        self.assertFalse(invalid["format_valid"])


if __name__ == "__main__":
    unittest.main()