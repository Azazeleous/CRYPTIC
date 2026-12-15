import hashlib
import unittest
from src.cryptic_policy.ccpp import (
    CCPPError, CCPPGuard, CCPPMiningAdapter, ComputationContext,
    append_receipt, evaluate_computation, evaluate_inverse,
    finalize_computation, open_bytes, seal_bytes, segment_bytes,
)
from src.mining.unified_engine import MiningReceipt

def ctx(**kw):
    d=dict(actor_id="worker",authenticated=True,
        capabilities=("compute.mine","compute.verify","crypto.encrypt"),
        scope="local/test",source_id="fixture",
        source_digest=hashlib.sha256(b"source").hexdigest(),
        classification="INTERNAL",max_input_bytes=100000,max_steps=1000,max_workers=4)
    d.update(kw)
    return ComputationContext(**d)

class CCPPTests(unittest.TestCase):
    def test_admit_and_fail_closed_identity_capability_provenance(self):
        ok=evaluate_computation(ctx(),operation="mine",algorithm_id="hccgn-work-v1",
                                input_size=10,requested_steps=10,workers=1,now=1)
        self.assertEqual(ok.status,"ADMITTED")
        for bad in (ctx(authenticated=None),ctx(capabilities=()),ctx(source_digest="bad"),ctx(scope="")):
            result=evaluate_computation(bad,operation="mine",algorithm_id="hccgn-work-v1",
                input_size=10,requested_steps=10,workers=1,now=1)
            self.assertEqual(result.status,"HELD")
    def test_resource_algorithm_and_classification_escalation_hold(self):
        d=evaluate_computation(ctx(classification="CONFIDENTIAL"),operation="mine",
            algorithm_id="not-registered",input_size=10,requested_steps=1001,workers=1,
            output_classification="PUBLIC",external_destination=True,now=1)
        self.assertEqual(d.status,"HELD")
        self.assertFalse(d.gates["RESOURCE_BOUNDS"])
        self.assertFalse(d.gates["ALGORITHM"])
        self.assertFalse(d.gates["CLASSIFICATION"])
        self.assertFalse(d.gates["EGRESS"])
    def test_inverse_requires_B_P_D_V(self):
        e=dict(bijectivity_proven=True,domain_description="Z17",codomain_description="Z17",
            parameters_preserved=True,parameters_digest="a"*64,dependencies_preserved=True,
            dependency_order_digest="b"*64,round_trip_verified=True,round_trip_cases=17,
            independent_verifier_id="oracle",verification_receipt_id="r-17",source_digest="c"*64)
        self.assertEqual(evaluate_inverse(e,now=1).status,"ADMITTED")
        for key in ("bijectivity_proven","parameters_preserved","dependencies_preserved","round_trip_verified"):
            bad=dict(e); bad[key]=None
            self.assertEqual(evaluate_inverse(bad,now=1).status,"HELD")
    def test_final_verification_unknown_holds(self):
        d=evaluate_computation(ctx(),operation="mine",algorithm_id="hccgn-work-v1",
            input_size=10,requested_steps=1,workers=1,now=1)
        self.assertEqual(finalize_computation(d,independently_verified=None,evidence_id="").status,"HELD")
        self.assertEqual(finalize_computation(d,independently_verified=True,evidence_id="proof").status,"ADMITTED")
    def test_segment_integrity_and_bounds(self):
        data=bytes(range(256))*5
        s=segment_bytes(data,chunk_size=300)
        self.assertEqual(b"".join(x["data"] for x in s["segments"]),data)
        self.assertEqual(s["whole_sha256"],hashlib.sha256(data).hexdigest())
        with self.assertRaises(CCPPError): segment_bytes(b"x",chunk_size=8*1024*1024)
    def test_aead_authenticates_segments_and_metadata(self):
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        except ImportError: self.skipTest("cryptography optional")
        data=b"CRYPTIC/GAIA/NEXUS"*1000; key=b"k"*32
        env=seal_bytes(data,key,key_id="test-key",classification="CONFIDENTIAL",chunk_size=1024)
        self.assertEqual(open_bytes(env,key),data)
        bad=dict(env); bad["classification"]="PUBLIC"
        with self.assertRaises(CCPPError): open_bytes(bad,key)
    def test_receipt_requires_ledger_ack(self):
        d=evaluate_computation(ctx(),operation="mine",algorithm_id="hccgn-work-v1",
            input_size=1,requested_steps=1,workers=1,now=1)
        self.assertEqual(append_receipt(d,lambda *_:{"record_hash":"d"*64}).ledger["status"],"committed")
        with self.assertRaises(CCPPError): append_receipt(d,lambda *_:{"record_hash":"bad"})
    def test_guard_holds_before_callback(self):
        called=[]
        guard=CCPPGuard(lambda **kw:ctx(authenticated=False,source_digest=kw["source_digest"]))
        with self.assertRaises(CCPPError):
            guard.execute("verify",algorithm_id="sha256",input_data=b"x",
                callback=lambda:called.append(True),verify_result=lambda r:True)
        self.assertEqual(called,[])
    def test_mining_adapter_gates_before_call_and_adds_receipt(self):
        class Engine:
            called=False
            def mine(self,profile_id,*a,**kw):
                self.called=True
                return MiningReceipt(
                    schema="CRYPTIC-MINING-RECEIPT/1", profile_id=profile_id,
                    status="verified_candidate", verified=True, attempts=10,
                    elapsed_seconds=0.1, hashes_per_second=100.0, workers=1,
                    candidate=None, verification={"proof_hash":"e"*64}, metrics={},
                )
        engine=Engine()
        adapter=CCPPMiningAdapter(engine=engine,context_provider=lambda **kw:ctx(source_digest=kw["source_digest"]))
        receipt=adapter.mine("hccgn-work-v1",max_attempts=10,workers=1)
        self.assertTrue(engine.called)
        self.assertEqual(receipt.metrics["ccpp"]["status"],"ADMITTED")
    def test_mining_adapter_does_not_run_when_identity_is_untrusted(self):
        class Engine:
            called=False
            def mine(self,*a,**kw): self.called=True
        engine=Engine()
        adapter=CCPPMiningAdapter(engine=engine,context_provider=lambda **kw:ctx(
            authenticated=False,source_digest=kw["source_digest"]))
        with self.assertRaises(CCPPError): adapter.mine("hccgn-work-v1",max_attempts=1,workers=1)
        self.assertFalse(engine.called)

if __name__=="__main__": unittest.main()
