import hashlib, tempfile, unittest
from pathlib import Path
from src.device.usb_sha256d_gateway import GatewayError, ReceiptLedger, bitcoin_header, bitcoin_sha256d, validate_job

class UsbSha256dPrimitiveTests(unittest.TestCase):
    def test_header_uses_little_endian_nonce(self):
        header=bitcoin_header(bytes(range(76)).hex(),0x01020304)
        self.assertEqual(len(header),80)
        self.assertEqual(header[76:],bytes.fromhex("04030201"))
    def test_sha256d_matches_independent_standard_library_calculation(self):
        header=bytes(range(80)); display,pow_value=bitcoin_sha256d(header)
        digest=hashlib.sha256(hashlib.sha256(header).digest()).digest()
        self.assertEqual(display,digest[::-1].hex())
        self.assertEqual(pow_value,int.from_bytes(digest,"little"))
    def test_job_requires_valid_bounded_nonce_window(self):
        job={"schema":"cryptic.usb-sha256d-job.v1","job_id":"job-1","network_id":"bitcoin-mainnet",
             "adapter_id":"vendor-driver-id","header_prefix_hex":bytes(76).hex(),"share_target_hex":"f"*64,
             "network_target_hex":"0"*63+"1","nonce_start":0,"nonce_end_exclusive":32,"expires_at":2_000_000_000}
        self.assertEqual(validate_job(job,now=1_900_000_000)["nonce_end_exclusive"],32)
        with self.assertRaisesRegex(GatewayError,"nonce_range_invalid"):
            validate_job({**job,"nonce_end_exclusive":(1<<32)+1},now=1_900_000_000)
    def test_receipt_ledger_appends_and_verifies_hash_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger=ReceiptLedger(Path(tmp)/"receipts.sqlite3")
            first=ledger.append({"event":"work","value":1}); second=ledger.append({"event":"work","value":2})
            self.assertEqual(first["sequence"],1); self.assertEqual(second["sequence"],2)
            self.assertEqual(second["previous_hash"],first["event_hash"])
            self.assertTrue(ledger.verify())

if __name__=="__main__": unittest.main()
