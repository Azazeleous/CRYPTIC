"""Canonical CRYPTIC provider preset: identical executable structure per pool."""
from __future__ import annotations
import argparse, hashlib, json, os, ssl, socket, time
from dataclasses import asdict
from typing import Any
from src.mining.sha256d import scan_nonce_range, verify_candidate
from src.mining.tiered_pow import TieredPowNonceDatabase, execute_bottom_to_top_progression, stage3_tamper_recover_and_build_adl, list_payouts

POOL_PRESET: dict[str, Any] = {
    "pool_id": "foundry",
    "display_name": "Foundry USA Pool",
    "pool_enabled": True,
    "coin": "BTC",
    "algorithm": "sha256d",
    "consensus": "Bitcoin proof-of-work",
    "protocol": "stratum-v1-tls",
    "host": "us-east.stratum.foundrydigital.com",
    "port": 443,
    "tls_endpoint": {
        "host": "us-east.stratum.foundrydigital.com",
        "port": 443,
        "protocol": "stratum-v1-tls"
    },
    "backup": {
        "host": "us-west.stratum.foundrydigital.com",
        "port": 443,
        "protocol": "stratum-v1-tls"
    },
    "payout_scheme": "FPPS",
    "security": {
        "require_authenticated_encryption": True,
        "transport_security": "TLS",
        "minimum_tls": "TLSv1.2",
        "certificate_verification": True,
        "plaintext_stratum_v1": False
    },
    "auth_env": "CRYPTIC_FOUNDRY_WORKER",
    "workflow": {
        "job": "subscribe_authorize_notify",
        "work": "canonical_80_byte_header_target",
        "compute": "sha256d_adaptive_chunks",
        "verify": "independent_sha256d_stage2_stage3_audit",
        "submit": "stratum_v1_tls_adapter",
        "failover": "monotonic_absolute_nonce_checkpoint"
    }
}
MAX_ATTEMPTS=100_000_000
DEFAULT_ATTEMPTS=1_000_000
PRESET_SCHEMA="CRYPTIC-POOL-PRESET/2"

class MiningNetSecComplianceEngine:
    def __init__(self,audit_path=None):
        self.audit_path=audit_path or os.environ.get("CRYPTIC_NETSEC_AUDIT","netsec_pool_audit_log.jsonl")
    def tls_context(self):
        ctx=ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.verify_mode=ssl.CERT_REQUIRED
        ctx.check_hostname=True
        return ctx
    def screen_wallet(self,wallet):
        source=os.environ.get("CRYPTIC_SANCTIONS_DENYLIST")
        if not source: raise RuntimeError("sanctions_denylist_not_configured_fail_closed")
        with open(source,encoding="utf-8") as f:
            denied={line.strip().lower() for line in f if line.strip() and not line.lstrip().startswith("#")}
        if wallet.strip().lower() in denied: raise PermissionError("wallet_blocked_by_local_sanctions_denylist")
        return True
    def audit(self,event):
        fd=os.open(self.audit_path,os.O_WRONLY|os.O_CREAT|os.O_APPEND,0o600)
        try: os.write(fd,(json.dumps(event,sort_keys=True)+"\n").encode()); os.fsync(fd)
        finally: os.close(fd)

class MiningPoolConnector:
    """TLS Stratum V1 subscribe probe with verified-TLS-only endpoint failover."""
    def __init__(self,preset=POOL_PRESET):
        self.preset=preset
        self.security=MiningNetSecComplianceEngine()
    def connect_and_subscribe(self,timeout=8.0):
        if not self.preset["pool_enabled"]:
            raise RuntimeError("pool_disabled_until_secure_endpoint_verified")
        primary=self.preset.get("tls_endpoint")
        if not primary:
            raise RuntimeError("no_verified_tls_endpoint")
        endpoints=[primary]
        backup=self.preset.get("backup")
        if backup and "tls" in str(backup.get("protocol","")).lower():
            endpoints.append(backup)
        errors=[]
        for ep in endpoints:
            host,port=ep["host"],int(ep["port"])
            started=time.time()
            try:
                with socket.create_connection((host,port),timeout=timeout) as raw:
                    with self.security.tls_context().wrap_socket(raw,server_hostname=host) as conn:
                        conn.settimeout(timeout)
                        stream=conn.makefile("r",encoding="utf-8")
                        conn.sendall((json.dumps({"id":1,"method":"mining.subscribe","params":[]})+"\\n").encode())
                        line=stream.readline()
                        if not line: raise ConnectionError("empty_stratum_subscribe_response")
                        response=json.loads(line)
                        if response.get("id")!=1 or response.get("error"):
                            raise RuntimeError("stratum_subscribe_rejected")
                        result={"pool_id":self.preset["pool_id"],"host":host,"port":port,
                            "tls_version":conn.version(),"cipher":conn.cipher(),
                            "certificate_verified":True,"subscribe_response":response,
                            "failover_attempts":len(errors),"elapsed_seconds":time.time()-started,
                            "scope":"TLS transport and Stratum subscribe probe; not share submission"}
                        self.security.audit({"event":"pool_tls_subscribe","result":result})
                        return result
            except Exception as exc:
                errors.append({"host":host,"port":port,"error":type(exc).__name__+":"+str(exc)})
                self.security.audit({"event":"pool_endpoint_failed","pool_id":self.preset["pool_id"],
                    "host":host,"port":port,"error":errors[-1]["error"]})
        raise ConnectionError("all_verified_tls_endpoints_failed: "+json.dumps(errors))

def validate_preset():
    required=("pool_id","coin","algorithm","protocol","host","port","security","workflow")
    if any(k not in POOL_PRESET for k in required): raise ValueError("pool_preset_incomplete")
    if POOL_PRESET["coin"]!="BTC" or POOL_PRESET["algorithm"]!="sha256d": raise ValueError("consensus_profile_mismatch")
    if not 1<=int(POOL_PRESET["port"])<=65535: raise ValueError("pool_port_invalid")
    if POOL_PRESET["security"]["require_authenticated_encryption"] is not True: raise ValueError("authenticated_encryption_required")
    if POOL_PRESET["pool_enabled"] and not POOL_PRESET.get("tls_endpoint"): raise ValueError("enabled_pool_requires_verified_tls_endpoint")

def mine_window(header_hex,target,start_nonce=None,attempts=DEFAULT_ATTEMPTS,workers=1,chunk_size=50_000,job_id="local"):
    validate_preset()
    if not isinstance(header_hex,str) or len(header_hex)!=160: raise ValueError("header_hex_must_encode_80_bytes")
    if isinstance(attempts,bool) or not isinstance(attempts,int) or not 1<=attempts<=MAX_ATTEMPTS: raise ValueError("attempts_out_of_bounds")
    if start_nonce is not None and (isinstance(start_nonce,bool) or not isinstance(start_nonce,int) or not 0<=start_nonce<(1<<32)): raise ValueError("nonce_start_invalid")
    if isinstance(workers,bool) or not isinstance(workers,int) or workers<1: raise ValueError("workers_invalid")
    if isinstance(chunk_size,bool) or not isinstance(chunk_size,int) or chunk_size<1: raise ValueError("chunk_size_invalid")
    header=bytes.fromhex(header_hex)
    db=TieredPowNonceDatabase()
    absolute_start,_=db.allocate(attempts)
    scan_start=(absolute_start % (1<<32)) if start_nonce is None else start_nonce
    first_count=min(attempts,(1<<32)-scan_start)
    ranges=[(scan_start,scan_start+first_count)]
    if first_count<attempts: ranges.append((0,attempts-first_count))
    candidate=None; elapsed=0.0; chunks=0
    for left,right in ranges:
        part=scan_nonce_range(header,target,left,right,
            workers=min(workers,os.cpu_count() or 1),chunk_size=chunk_size,optimized=True,max_candidates=1)
        elapsed+=part.elapsed_seconds; chunks+=part.chunks_completed
        if part.candidates:
            candidate=part.candidates[0]
            break
    verified=candidate is None or verify_candidate(header,candidate,target)
    if not verified: raise RuntimeError("independent_candidate_verification_failed")
    tiers=audit=None
    if candidate is not None:
        offset=(candidate.nonce-scan_start) if candidate.nonce>=scan_start else ((1<<32)-scan_start+candidate.nonce)
        absolute=absolute_start+offset
        tiers=execute_bottom_to_top_progression(header,candidate.nonce,target,job_id=job_id,database=db,absolute_nonce=absolute)
        audit=stage3_tamper_recover_and_build_adl(header,candidate.nonce,bytes.fromhex(candidate.digest_hex))
    hash_rate=(attempts/elapsed) if elapsed>0 else 0.0
    return {"schema":PRESET_SCHEMA,"pool_id":POOL_PRESET["pool_id"],"coin":"BTC","algorithm":"sha256d",
        "pool_enabled":POOL_PRESET["pool_enabled"],"pool_transport":POOL_PRESET["protocol"],
        "attempts":attempts,"elapsed_seconds":elapsed,"hashes_per_second":hash_rate,
        "workers":min(workers,os.cpu_count() or 1),"chunks_completed":chunks,"nonce_range":[scan_start,(scan_start+attempts)%(1<<32)],
        "candidate":asdict(candidate) if candidate is not None else None,"independent_verification":verified,
        "tiered_pow":tiers,"stage3_tamper_audit":audit,
        "receipt":{"header_sha256":hashlib.sha256(header).hexdigest(),"target_hex":hex(target),"candidate_found":candidate is not None}}

def main():
    p=argparse.ArgumentParser(description="CRYPTIC "+POOL_PRESET["display_name"]+" SHA-256d miner")
    p.add_argument("--header-hex"); p.add_argument("--target",type=lambda x:int(x,0))
    p.add_argument("--start",type=int,default=None); p.add_argument("--attempts",type=int,default=DEFAULT_ATTEMPTS)
    p.add_argument("--workers",type=int,default=min(4,os.cpu_count() or 1)); p.add_argument("--chunk-size",type=int,default=50_000)
    p.add_argument("--job-id",default="local"); p.add_argument("--connect",action="store_true")
    p.add_argument("--list-payouts",action="store_true"); p.add_argument("--screen-wallet"); a=p.parse_args()
    if a.list_payouts: print(json.dumps(list_payouts(),sort_keys=True,indent=2)); return 0
    if a.screen_wallet: print(json.dumps({"wallet":a.screen_wallet,"screened":MiningNetSecComplianceEngine().screen_wallet(a.screen_wallet)})); return 0
    if a.connect: print(json.dumps(MiningPoolConnector().connect_and_subscribe(),sort_keys=True,indent=2)); return 0
    if a.header_hex is None or a.target is None: p.error("--header-hex and --target required unless --connect or --list-payouts")
    print(json.dumps(mine_window(a.header_hex,a.target,a.start,a.attempts,a.workers,a.chunk_size,a.job_id),sort_keys=True,indent=2)); return 0

if __name__=="__main__": raise SystemExit(main())
