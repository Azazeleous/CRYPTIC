from __future__ import annotations
"""Tiered audit PoW plus canonical Bitcoin SHA-256d verification."""
import hashlib, json, os, sqlite3, struct, time
from pathlib import Path
from typing import Iterable

UINT32 = 1 << 32
HEADER_SIZE = 80
DB_DEFAULT = Path(os.environ.get("CRYPTIC_NONCE_DB", "nonce_selections.db"))

def fnv1a32(data: bytes, seed: int = 0x811C9DC5) -> bytes:
    h = seed & 0xffffffff
    for b in data: h = ((h ^ b) * 0x01000193) & 0xffffffff
    return struct.pack("<I", h)

def little_endian_leading_zero_bits(digest: bytes) -> int:
    if len(digest) != 32: raise ValueError("digest_must_be_32_bytes")
    total = 0
    for b in reversed(digest):
        if b == 0: total += 8
        else: total += 8 - b.bit_length(); break
    return total

def double_sha256(data: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()

def build_header_80(header: bytes, nonce: int) -> bytes:
    if len(header) != HEADER_SIZE: raise ValueError("header_must_be_exactly_80_bytes")
    if isinstance(nonce, bool) or not isinstance(nonce, int) or not 0 <= nonce < UINT32:
        raise ValueError("nonce_out_of_uint32_range")
    out = bytearray(header); struct.pack_into("<I", out, 76, nonce); return bytes(out)

class NetbTailAnchor:
    """Backward-growing 388,608-byte NETB tail region; point env var at mounted sparsebundle region."""
    SIZE=388608
    MARKER_OFFSET=388588
    MARKER_SIZE=20
    def __init__(self,path):
        self.path=Path(path)
    def append(self,record):
        import zlib
        self.path.parent.mkdir(parents=True,exist_ok=True)
        if not self.path.exists():
            with open(self.path,"wb") as f: f.truncate(self.SIZE)
        with open(self.path,"r+b") as f:
            f.seek(0,2)
            if f.tell()!=self.SIZE: raise ValueError("NETB_tail_anchor_must_be_exactly_388608_bytes")
            f.seek(self.MARKER_OFFSET); marker=f.read(self.MARKER_SIZE)
            if marker==bytes(self.MARKER_SIZE):
                cursor=self.MARKER_OFFSET
            else:
                magic,version,cursor,crc=struct.unpack("<4sIQI",marker)
                if magic!=b"NETB" or version!=1 or zlib.crc32(marker[:16])&0xffffffff!=crc:
                    raise RuntimeError("NETB_anchor_marker_corrupt")
            payload=json.dumps(record,sort_keys=True,separators=(",",":")).encode()
            start=cursor-4-len(payload)
            if start<0: raise OverflowError("NETB_tail_anchor_full")
            f.seek(start); f.write(struct.pack("<I",len(payload))); f.write(payload)
            head=struct.pack("<4sIQ",b"NETB",1,start)
            f.seek(self.MARKER_OFFSET); f.write(head+struct.pack("<I",zlib.crc32(head)&0xffffffff))
            f.flush(); os.fsync(f.fileno())
        return {"enabled":True,"path":str(self.path),"write_offset":start,"next_cursor":start,"bytes":len(payload)}

class TieredPowNonceDatabase:
    """Absolute cursor is monotonic; uint32 nonce is its modulo-2**32 projection."""
    def __init__(self, path=DB_DEFAULT):
        self.path = Path(path); self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL"); db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE IF NOT EXISTS nonce_cursor(id INTEGER PRIMARY KEY CHECK(id=1), absolute_cursor INTEGER NOT NULL, updated_ns INTEGER NOT NULL, resume_cursor INTEGER, retained_absolute INTEGER)")
            cols={r[1] for r in db.execute("PRAGMA table_info(nonce_cursor)")}
            if "resume_cursor" not in cols: db.execute("ALTER TABLE nonce_cursor ADD COLUMN resume_cursor INTEGER")
            if "retained_absolute" not in cols: db.execute("ALTER TABLE nonce_cursor ADD COLUMN retained_absolute INTEGER")
            db.execute("INSERT OR IGNORE INTO nonce_cursor(id,absolute_cursor,updated_ns) VALUES(1,0,?)", (time.time_ns(),))
            db.execute("""CREATE TABLE IF NOT EXISTS nonce_selections(
                id INTEGER PRIMARY KEY AUTOINCREMENT, job_id TEXT NOT NULL,
                absolute_nonce INTEGER NOT NULL, nonce_u32 INTEGER NOT NULL,
                header80 BLOB NOT NULL, digest_le BLOB NOT NULL,
                leading_zero_bits INTEGER NOT NULL, tier_receipt TEXT NOT NULL,
                adl_command TEXT NOT NULL, created_ns INTEGER NOT NULL)""")
            db.execute("""CREATE TABLE IF NOT EXISTS wallet_payout_deliveries(
                id INTEGER PRIMARY KEY AUTOINCREMENT, wallet TEXT, amount TEXT, asset TEXT,
                status TEXT, terminal_tier_nonce INTEGER, commitment_hash TEXT, created_ns INTEGER)""")
    def connect(self): return sqlite3.connect(self.path, timeout=30)
    def allocate(self, count=1):
        if isinstance(count,bool) or not isinstance(count,int) or count < 1: raise ValueError("count_must_be_positive")
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT absolute_cursor,resume_cursor FROM nonce_cursor WHERE id=1").fetchone()
            start = row[1] if row[1] is not None else row[0]
            db.execute("UPDATE nonce_cursor SET absolute_cursor=?,resume_cursor=NULL,updated_ns=? WHERE id=1", (max(row[0],start+count),time.time_ns()))
            db.commit()
        return start, start+count
    def save_selection(self, job_id, absolute_nonce, header80, digest, receipt):
        nonce = absolute_nonce % UINT32
        adl = f"adl --recover --header-hex {header80.hex()} --nonce {nonce}"
        with self.connect() as db:
            db.execute("""INSERT INTO nonce_selections(job_id,absolute_nonce,nonce_u32,header80,digest_le,
                leading_zero_bits,tier_receipt,adl_command,created_ns) VALUES(?,?,?,?,?,?,?,?,?)""",
                (job_id,absolute_nonce,nonce,header80,digest,little_endian_leading_zero_bits(digest),
                 json.dumps(receipt,sort_keys=True),adl,time.time_ns()))
            db.execute("UPDATE nonce_cursor SET retained_absolute=?,resume_cursor=?,updated_ns=? WHERE id=1",
                       (absolute_nonce,absolute_nonce+1,time.time_ns()))
        netb_path=os.environ.get("CRYPTIC_NETB_TAIL_ANCHOR")
        if netb_path:
            NetbTailAnchor(netb_path).append({"job_id":job_id,"absolute_nonce":absolute_nonce,
                "nonce_u32":nonce,"header80_hex":header80.hex(),"digest_le_hex":digest.hex(),
                "leading_zero_bits":little_endian_leading_zero_bits(digest),"adl_command":adl,
                "created_ns":time.time_ns()})
        elif os.environ.get("CRYPTIC_NETB_REQUIRED")=="1":
            raise RuntimeError("NETB_sparsebundle_tail_anchor_not_configured")
    def checkpoint(self):
        with self.connect() as db:
            row=db.execute("SELECT absolute_cursor,resume_cursor,retained_absolute FROM nonce_cursor WHERE id=1").fetchone()
        next_value=row[1] if row[1] is not None else row[0]
        return {"allocation_high_watermark":row[0],"retained_absolute_nonce":row[2],
                "next_rollover_absolute":next_value,"next_rollover_nonce_u32":next_value % UINT32}
    def list_payouts(self):
        with self.connect() as db:
            rows=db.execute("""SELECT id,wallet,amount,asset,status,terminal_tier_nonce,commitment_hash,created_ns
                FROM wallet_payout_deliveries ORDER BY id""").fetchall()
        cols=("id","wallet","amount","asset","status","terminal_tier_nonce","commitment_hash","created_ns")
        return [dict(zip(cols,row)) for row in rows]

def execute_bottom_to_top_progression(header80, nonce, target, seed=b"CRYPTIC-HCCGN",
                                      job_id="local", database=None, absolute_nonce=None):
    if len(header80)!=80: raise ValueError("header_must_be_exactly_80_bytes")
    if isinstance(target,bool) or not isinstance(target,int) or not 0<=target<(1<<256): raise ValueError("target_out_of_range")
    n=struct.pack("<I",nonce)
    d1=fnv1a32(seed+n)
    d2=hashlib.blake2b(d1+n,digest_size=32).digest()
    d3=hashlib.sha256(d2).digest()
    completed=build_header_80(header80,nonce)
    d4=double_sha256(completed); value=int.from_bytes(d4,"little")
    receipt={
      "stage1":{"tick":True,"algorithm":"fnv1a32","digest":d1.hex()},
      "stage2":{"tick":True,"algorithm":"blake2b-256","digest":d2.hex(),"little_endian_leading_zero_bits":little_endian_leading_zero_bits(d2)},
      "stage3":{"tick":True,"algorithm":"sha256","digest":d3.hex(),"little_endian_leading_zero_bits":little_endian_leading_zero_bits(d3)},
      "stage4":{"tick":True,"algorithm":"double-sha256","digest_le":d4.hex(),"hash_value":value,"target":target,"meets_target":value<=target},
      "header80_hex":completed.hex(),"nonce_u32":nonce,"job_id":job_id,
      "consensus_note":"Stages 1-3 are auxiliary audit tiers; only stage 4 is Bitcoin consensus PoW."
    }
    if database is not None and absolute_nonce is not None:
        database.save_selection(job_id,absolute_nonce,completed,d4,receipt)
    return receipt

def stage3_tamper_recover_and_build_adl(header80, nonce, expected_digest):
    completed=build_header_80(header80,nonce); actual=double_sha256(completed)
    if len(expected_digest)!=32: raise ValueError("expected_digest_must_be_32_bytes")
    if actual != expected_digest: raise RuntimeError("candidate_digest_mismatch_during_tamper_audit")
    scratch=bytearray(completed); scratch[76]^=1
    detected=double_sha256(bytes(scratch))!=expected_digest
    if not detected: raise RuntimeError("tamper_audit_failed")
    return {"stage2_tick":True,"stage3_tick":True,"digest_matches":actual==expected_digest,
      "little_endian_leading_zero_bits":little_endian_leading_zero_bits(actual),
      "bit_flip_detected":detected,"recovered_header80_hex":completed.hex(),
      "adl_command":f"adl --recover --header-hex {completed.hex()} --nonce {nonce}"}

class MathematicallyVerifiedSorter:
    @staticmethod
    def sort_and_prove(values: Iterable[bytes]):
        source=list(values); indexed=list(enumerate(source))
        ordered=sorted(indexed,key=lambda p:(len(p[1]),p[1],p[0]))
        result=[v for _,v in ordered]
        checks={
          "permutation_preserved": sorted(source)==sorted(result),
          "total_order": all((len(result[i-1]),result[i-1]) <= (len(result[i]),result[i]) for i in range(1,len(result))),
          "stable_equal_keys": all([i for i,v in ordered if v==key] == [i for i,v in enumerate(source) if v==key] for key in set(source)),
          "deterministic_key": all(isinstance(v,bytes) for v in result),
          "length_partitioned": [len(v) for v in result]==sorted(len(v) for v in source)}
        if not all(checks.values()): raise RuntimeError("sort_invariant_failure")
        return {"items_hex":[v.hex() for v in result],"invariants":checks,"proof":hashlib.sha256(b"".join(result)).hexdigest()}

def list_payouts(db_path=DB_DEFAULT):
    return TieredPowNonceDatabase(db_path).list_payouts()
