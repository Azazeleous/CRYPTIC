#!/usr/bin/env python3
"""Neutronality local-first event mesh. Python 3.10+; loopback-only control plane."""
from __future__ import annotations
import base64, hashlib, hmac, json, os, re, secrets, sqlite3, time, uuid
from datetime import datetime, timezone
from contextlib import contextmanager
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
ROOT=Path(__file__).resolve().parent
DATA=ROOT/"data"; ARCHIVE=ROOT/"archive"; DB=DATA/"mesh.sqlite3"; KEY_FILE=DATA/"mesh.key"; TOKEN_FILE=DATA/"api.token"
MAX_BODY=512*1024; HOST,PORT="127.0.0.1",8787
NODE_HEARTBEAT_TTL=180; NODE_CLOCK_SKEW=120
NODE_ID_PATTERN=re.compile(r"^[a-z0-9][a-z0-9._-]{2,63}$")
ALLOWED_TYPES={"mesh.heartbeat","telemetry.pulse","raven.emit","eyte.observe","torus.tick","ingest.document","adam.gate",
"mining.job.observed","mining.receipt.computed","mining.receipt.replay_claimed","mining.node.acceptance_observed",
"asset.observation.recorded","mint.proposal.recorded","mint.policy.decision_observed","mint.chain.confirmation_observed",
"accessibility.status","repair.source.observed","repair.patch.proposed","repair.patch.validated","crypto.verification.result","mesh.node.enrolled","mesh.node.heartbeat","mesh.node.state_changed","mesh.node.software_revision_changed","mesh.node.revoked"}
SENSITIVE_KEY_PARTS=("private_key","privatekey","privkey","wallet_seed","walletseed","seed","seed_phrase","mnemonic","passphrase","password","secret","api_key","access_token","authorization","rpc_url","cookie")
def validate_payload(value:Any,depth:int=0)->None:
    if depth>32:raise ValueError("payload nesting exceeds 32 levels")
    if isinstance(value,dict):
        for key,item in value.items():
            if not isinstance(key,str):raise ValueError("payload object keys must be strings")
            normalized=key.lower().replace("-","_")
            if any(part in normalized for part in SENSITIVE_KEY_PARTS):raise ValueError("secret-bearing payload field rejected")
            validate_payload(item,depth+1)
    elif isinstance(value,list):
        for item in value:validate_payload(item,depth+1)
    elif isinstance(value,float):
        import math
        if not math.isfinite(value):raise ValueError("non-finite numeric payload value rejected")
    elif value is not None and not isinstance(value,(str,int,bool)):
        raise ValueError("payload must contain JSON values only")
DATA.mkdir(parents=True,exist_ok=True); ARCHIVE.mkdir(parents=True,exist_ok=True)
def private_write(path:Path,value:bytes)->None:
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
    with os.fdopen(fd,"wb") as f:f.write(value)
    try:os.chmod(path,0o600)
    except OSError:pass
def load_key()->bytes:
    supplied=os.environ.get("NEXUS_MESH_KEY_HEX","").strip()
    if supplied:
        try:key=bytes.fromhex(supplied)
        except ValueError as exc:raise RuntimeError("NEXUS_MESH_KEY_HEX must be 64 hex characters") from exc
        if len(key)!=32:raise RuntimeError("NEXUS_MESH_KEY_HEX must decode to exactly 32 bytes")
        return key
    if not KEY_FILE.exists():private_write(KEY_FILE,secrets.token_bytes(32))
    key=KEY_FILE.read_bytes()
    if len(key)!=32:raise RuntimeError("mesh.key invalid; move it aside and restart to create a new local key")
    return key
def load_api_token()->tuple[str,bool]:
    if TOKEN_FILE.exists():return TOKEN_FILE.read_text("utf-8").strip(),False
    token=secrets.token_urlsafe(36);private_write(TOKEN_FILE,token.encode());return token,True
KEY=load_key(); AES=AESGCM(KEY); API_TOKEN,TOKEN_CREATED=load_api_token()
def allowed_browser_origin(origin:str)->str|None:
    configured=os.environ.get("NEXUS_MESH_ALLOWED_ORIGIN","").strip()
    if configured and origin and secrets.compare_digest(origin,configured):
        return configured
    return None
def canonical(value:Any)->bytes:return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")
def encrypt_payload(value:Any,aad:bytes)->tuple[str,str]:
    nonce=secrets.token_bytes(12);return nonce.hex(),AES.encrypt(nonce,canonical(value),aad).hex()
def decrypt_payload(nonce_hex:str,ciphertext_hex:str,aad:bytes)->Any:
    return json.loads(AES.decrypt(bytes.fromhex(nonce_hex),bytes.fromhex(ciphertext_hex),aad).decode("utf-8"))
@contextmanager
def connect():
    db=sqlite3.connect(DB,timeout=10);db.row_factory=sqlite3.Row
    db.execute("""CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT UNIQUE NOT NULL,ts REAL NOT NULL,event_type TEXT NOT NULL,sender TEXT NOT NULL,nonce TEXT NOT NULL,ciphertext TEXT NOT NULL,payload_sha256 TEXT NOT NULL,previous_hash TEXT NOT NULL,record_hash TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS nodes(node_id TEXT PRIMARY KEY,credential_nonce TEXT NOT NULL,credential_ciphertext TEXT NOT NULL,metadata TEXT NOT NULL,state TEXT NOT NULL,created_at REAL NOT NULL,last_seen REAL,sequence INTEGER NOT NULL DEFAULT 0,revoked_at REAL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS node_nonces(node_id TEXT NOT NULL,nonce TEXT NOT NULL,ts REAL NOT NULL,PRIMARY KEY(node_id,nonce))""")
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()
def verify_ledger()->dict[str,Any]:
    previous="";count=0
    with connect() as db:rows=db.execute("SELECT * FROM events ORDER BY seq").fetchall()
    for row in rows:
        rec={k:row[k] for k in ("seq","event_id","ts","event_type","sender","nonce","ciphertext","payload_sha256","previous_hash")}
        if rec["previous_hash"]!=previous:return {"valid":False,"records":count,"error":"previous-hash mismatch"}
        digest=hashlib.sha256(canonical(rec)).hexdigest()
        if digest!=row["record_hash"]:return {"valid":False,"records":count,"error":"record-hash mismatch"}
        previous,count=digest,count+1
    return {"valid":True,"records":count,"head":previous,"error":None}
def node_aad(node_id:str)->bytes:
    return canonical({"schema":"nexus.mesh.node-credential.v1","node_id":node_id})
def validate_node_metadata(metadata:Any)->dict[str,Any]:
    if not isinstance(metadata,dict):raise ValueError("node metadata must be an object")
    allowed={"device_name","platform","architecture","agent_version","repository","software_revision","capabilities","health"}
    if set(metadata)-allowed:raise ValueError("node metadata contains unsupported fields")
    clean={}
    for key,max_len in (("device_name",80),("platform",40),("architecture",32),("agent_version",32),("repository",120),("software_revision",64),("health",24)):
        value=metadata.get(key,"")
        if not isinstance(value,str) or len(value)>max_len:raise ValueError("invalid node metadata field: "+key)
        clean[key]=value
    caps=metadata.get("capabilities",[])
    if not isinstance(caps,list) or len(caps)>32 or any(not isinstance(x,str) or not re.fullmatch(r"[a-z0-9._-]{1,48}",x) for x in caps):
        raise ValueError("invalid node capabilities")
    clean["capabilities"]=sorted(set(caps))
    if clean["health"] not in ("OK","DEGRADED","UNKNOWN"):raise ValueError("invalid node health")
    if clean["software_revision"] not in ("","unknown") and not re.fullmatch(r"[a-fA-F0-9]{7,64}",clean["software_revision"]):raise ValueError("software_revision must be a commit hash or unknown")
    return clean
def enroll_node(node_id:str,metadata:Any)->dict[str,Any]:
    if not isinstance(node_id,str) or not NODE_ID_PATTERN.fullmatch(node_id):raise ValueError("node_id must match [a-z0-9][a-z0-9._-]{2,63}")
    clean=validate_node_metadata(metadata);token=secrets.token_urlsafe(32);nonce=secrets.token_bytes(12)
    ciphertext=AES.encrypt(nonce,token.encode("utf-8"),node_aad(node_id))
    now=time.time()
    with connect() as db:
        try:
            db.execute("INSERT INTO nodes(node_id,credential_nonce,credential_ciphertext,metadata,state,created_at,last_seen,sequence,revoked_at) VALUES(?,?,?,?,?,?,?,?,NULL)",
                (node_id,nonce.hex(),ciphertext.hex(),canonical(clean).decode("utf-8"),"ENROLLED",now,None,0))
        except sqlite3.IntegrityError as exc:raise ValueError("node_id already exists; revoke or choose a new id") from exc
    append_event("mesh.node.enrolled",node_id,{"node_id":node_id,"metadata":clean,"enrolled_at":now})
    return {"node_id":node_id,"credential":token,"credential_format":"NEXUS_NODE_TOKEN_V1","created_at":now,"secret_shown_once":True}
def node_signature(token:str,timestamp:str,nonce:str,payload:dict[str,Any])->str:
    message=timestamp.encode("ascii")+b"\n"+nonce.encode("ascii")+b"\n"+canonical(payload)
    return hmac.new(token.encode("utf-8"),message,hashlib.sha256).hexdigest()
def accept_node_heartbeat(node_id:str,timestamp_text:str,nonce:str,signature:str,payload:Any)->dict[str,Any]:
    if not isinstance(node_id,str) or not NODE_ID_PATTERN.fullmatch(node_id):raise ValueError("invalid node id")
    if not re.fullmatch(r"[0-9]{10}",timestamp_text or ""):raise ValueError("invalid node timestamp")
    if not re.fullmatch(r"[a-f0-9]{32,128}",nonce or ""):raise ValueError("invalid node nonce")
    if not re.fullmatch(r"[a-f0-9]{64}",signature or ""):raise ValueError("invalid node signature")
    timestamp=int(timestamp_text);now=time.time()
    if abs(now-timestamp)>NODE_CLOCK_SKEW:raise ValueError("node timestamp outside allowed clock skew")
    clean=validate_node_metadata(payload)
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT * FROM nodes WHERE node_id=?",(node_id,)).fetchone()
        if row is None or row["revoked_at"] is not None:raise ValueError("node is not enrolled or has been revoked")
        token=AES.decrypt(bytes.fromhex(row["credential_nonce"]),bytes.fromhex(row["credential_ciphertext"]),node_aad(node_id)).decode("utf-8")
        expected=node_signature(token,timestamp_text,nonce,clean)
        if not hmac.compare_digest(expected,signature):raise ValueError("node authentication failed")
        try:db.execute("INSERT INTO node_nonces(node_id,nonce,ts) VALUES(?,?,?)",(node_id,nonce,now))
        except sqlite3.IntegrityError as exc:raise ValueError("node heartbeat replay rejected") from exc
        db.execute("DELETE FROM node_nonces WHERE ts<?",(now-86400,))
        old_state=row["state"]
        old_metadata=json.loads(row["metadata"])
        sequence=int(row["sequence"])+1
        db.execute("UPDATE nodes SET metadata=?,state='ONLINE',last_seen=?,sequence=? WHERE node_id=?",(canonical(clean).decode("utf-8"),now,sequence,node_id))
    append_event("mesh.node.heartbeat",node_id,{"node_id":node_id,"sequence":sequence,"health":clean["health"],"capabilities":clean["capabilities"],"repository":clean["repository"],"software_revision":clean["software_revision"],"observed_at":now})
    if clean["software_revision"] and clean["software_revision"]!="unknown" and clean["software_revision"]!=old_metadata.get("software_revision"):
        append_event("mesh.node.software_revision_changed",node_id,{"node_id":node_id,"repository":clean["repository"],"previous_revision":old_metadata.get("software_revision","unknown"),"current_revision":clean["software_revision"],"sequence":sequence,"observed_at":now})
    if old_state!="ONLINE" or row["last_seen"] is None or now-float(row["last_seen"])>NODE_HEARTBEAT_TTL:
        append_event("mesh.node.state_changed",node_id,{"node_id":node_id,"from":old_state,"to":"ONLINE","sequence":sequence,"changed_at":now})
    return {"accepted":True,"node_id":node_id,"state":"ONLINE","sequence":sequence,"server_time":now}
def revoke_node(node_id:str)->dict[str,Any]:
    now=time.time()
    with connect() as db:
        row=db.execute("SELECT state FROM nodes WHERE node_id=?",(node_id,)).fetchone()
        if row is None:raise ValueError("node not found")
        db.execute("UPDATE nodes SET state='REVOKED',revoked_at=?,credential_nonce='',credential_ciphertext='' WHERE node_id=?",(now,node_id))
    append_event("mesh.node.revoked",node_id,{"node_id":node_id,"revoked_at":now})
    return {"node_id":node_id,"state":"REVOKED","revoked_at":now}
def node_inventory()->dict[str,Any]:
    now=time.time();items=[];transitions=[]
    with connect() as db:
        rows=db.execute("SELECT node_id,metadata,state,created_at,last_seen,sequence,revoked_at FROM nodes ORDER BY node_id").fetchall()
        for row in rows:
            state="REVOKED" if row["revoked_at"] is not None else ("ONLINE" if row["last_seen"] is not None and now-float(row["last_seen"])<=NODE_HEARTBEAT_TTL else ("STALE" if row["last_seen"] is not None else "PENDING"))
            if state!=row["state"]:
                db.execute("UPDATE nodes SET state=? WHERE node_id=?",(state,row["node_id"]))
                transitions.append({"node_id":row["node_id"],"from":row["state"],"to":state,"changed_at":now})
            items.append({"node_id":row["node_id"],"metadata":json.loads(row["metadata"]),"state":state,"created_at":row["created_at"],"last_seen":row["last_seen"],"sequence":row["sequence"]})
    for transition in transitions:
        append_event("mesh.node.state_changed",transition["node_id"],transition)
    counts={"registered":len(items),"online":0,"stale":0,"revoked":0,"pending":0}
    for item in items:
        if item["state"]=="ONLINE":counts["online"]+=1
        elif item["state"]=="STALE":counts["stale"]+=1
        elif item["state"]=="REVOKED":counts["revoked"]+=1
        elif item["state"]=="PENDING":counts["pending"]+=1
    return {"observed_at":now,"counts":counts,"nodes":items}
def node_alert_summary()->dict[str,Any]:
    cutoff=time.time()-86400
    counts={"stateChanges24h":0,"revisionChanges24h":0,"revocations24h":0}
    last_alert=None
    for event in read_events(500):
        if float(event["ts"])<cutoff:continue
        kind=event["event_type"]
        if kind=="mesh.node.state_changed":counts["stateChanges24h"]+=1
        elif kind=="mesh.node.software_revision_changed":counts["revisionChanges24h"]+=1
        elif kind=="mesh.node.revoked":counts["revocations24h"]+=1
        else:continue
        last_alert=max(last_alert,float(event["ts"])) if last_alert is not None else float(event["ts"])
    counts["lastAlertAt"]=datetime.fromtimestamp(last_alert,timezone.utc).isoformat().replace("+00:00","Z") if last_alert is not None else None
    return counts
def status_projection()->dict[str,Any]:
    """Public, non-sensitive status. This node reports local ledger scope only."""
    ledger=verify_ledger()
    inventory=node_inventory()
    alerts=node_alert_summary()
    return {
        "schemaVersion":"1.1",
        "observedAt":datetime.now(timezone.utc).isoformat().replace("+00:00","Z"),
        "mesh":{
            "status":"DEGRADED" if ledger["valid"] else "OFFLINE",
            "nodeId":"cryptic-neutronality-local",
            "environment":"local-ledger-with-enrolled-nodes"
        },
        "nodes":inventory["counts"],
        "alerts":alerts,
        "mining":{
            "profiles":[],
            "activeJobs":0,
            "verifiedReceipts":0,
            "unverifiedReceipts":0,
            "coverage":"UNKNOWN"
        },
        "mint":{"status":"DISABLED","pendingMints":0,"finalizedMints":0},
        "provenance":{
            "appendOnlyLedger":"AVAILABLE" if ledger["valid"] else "UNAVAILABLE",
            "replayVerifier":"UNAVAILABLE",
            "lastReceiptHash":None
        },
        "governance":{"gate":"YELLOW","stage":"OBSERVE"}
    }
def append_event(event_type:str,sender:str,payload:Any)->dict[str,Any]:
    if event_type not in ALLOWED_TYPES:raise ValueError("event type is not allowlisted")
    validate_payload(payload)
    if len(canonical(payload))>MAX_BODY:raise ValueError("payload too large")
    event_id,ts=str(uuid.uuid4()),time.time()
    aad=canonical({"schema":"nexus.mesh.event.v1","event_id":event_id,"event_type":event_type,"sender":sender,"ts":ts})
    nonce,ciphertext=encrypt_payload(payload,aad);payload_hash=hashlib.sha256(canonical(payload)).hexdigest()
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row=db.execute("SELECT record_hash FROM events ORDER BY seq DESC LIMIT 1").fetchone();previous=row["record_hash"] if row else ""
        rec={"seq":db.execute("SELECT COALESCE(MAX(seq),0)+1 FROM events").fetchone()[0],"event_id":event_id,"ts":ts,"event_type":event_type,"sender":sender,"nonce":nonce,"ciphertext":ciphertext,"payload_sha256":payload_hash,"previous_hash":previous}
        record_hash=hashlib.sha256(canonical(rec)).hexdigest()
        db.execute("INSERT INTO events(event_id,ts,event_type,sender,nonce,ciphertext,payload_sha256,previous_hash,record_hash) VALUES(?,?,?,?,?,?,?,?,?)",(event_id,ts,event_type,sender,nonce,ciphertext,payload_hash,previous,record_hash))
    return {"schema":"nexus.mesh.event.v1","event_id":event_id,"ts":ts,"event_type":event_type,"sender":sender,"payload_sha256":payload_hash,"record_hash":record_hash}
def read_events(limit:int=100)->list[dict[str,Any]]:
    limit=max(1,min(int(limit),500))
    with connect() as db:rows=db.execute("SELECT * FROM events ORDER BY seq DESC LIMIT ?",(limit,)).fetchall()
    out=[]
    for row in reversed(rows):
        aad=canonical({"schema":"nexus.mesh.event.v1","event_id":row["event_id"],"event_type":row["event_type"],"sender":row["sender"],"ts":row["ts"]})
        payload=decrypt_payload(row["nonce"],row["ciphertext"],aad)
        out.append({"seq":row["seq"],"event_id":row["event_id"],"ts":row["ts"],"event_type":row["event_type"],"sender":row["sender"],"payload":payload,"payload_sha256":row["payload_sha256"],"record_hash":row["record_hash"]})
    return out
class Handler(BaseHTTPRequestHandler):
    server_version="NeutronalityMesh/1.0"
    def reply(self,status:int,obj:Any,ctype:str="application/json; charset=utf-8")->None:
        raw=obj if isinstance(obj,bytes) else json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(status);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(raw)));self.send_header("Cache-Control","no-store");self.send_header("X-Content-Type-Options","nosniff")
        origin=allowed_browser_origin(self.headers.get("Origin",""))
        if origin:self.send_header("Access-Control-Allow-Origin",origin);self.send_header("Vary","Origin")
        self.end_headers();self.wfile.write(raw)
    def authorized(self)->bool:return secrets.compare_digest(self.headers.get("Authorization",""),"Bearer "+API_TOKEN)
    def body(self)->dict[str,Any]:
        length=int(self.headers.get("Content-Length","0"))
        if length<1 or length>MAX_BODY:raise ValueError("body length outside allowed bounds")
        obj=json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(obj,dict):raise ValueError("JSON body must be an object")
        return obj
    def do_OPTIONS(self)->None:
        if self.path!="/v1/mesh/status":self.reply(404,{"error":"not found"});return
        origin=allowed_browser_origin(self.headers.get("Origin",""))
        if not origin:self.reply(403,{"error":"origin not allowed"});return
        self.send_response(204);self.send_header("Access-Control-Allow-Origin",origin);self.send_header("Vary","Origin");self.send_header("Access-Control-Allow-Methods","GET, OPTIONS");self.send_header("Access-Control-Allow-Headers","Accept");self.send_header("Access-Control-Max-Age","600");self.send_header("Content-Length","0");self.end_headers()
    def do_GET(self)->None:
        if self.path in ("/","/torus.html"):self.reply(200,(ROOT/"torus.html").read_bytes(),"text/html; charset=utf-8");return
        if self.path=="/api/health":self.reply(200,{"ok":True,"service":"NeutronalityMesh","version":"1.0","bind":f"{HOST}:{PORT}","auth":"required-for-data"});return
        if self.path=="/v1/mesh/status":self.reply(200,status_projection());return
        if not self.authorized():self.reply(401,{"error":"bearer token required"});return
        if self.path=="/api/verify":self.reply(200,verify_ledger());return
        if self.path=="/v1/nodes":self.reply(200,node_inventory());return
        if self.path=="/v1/nodes/alerts":
            events=[e for e in read_events(500) if e["event_type"] in ("mesh.node.state_changed","mesh.node.software_revision_changed","mesh.node.revoked")]
            self.reply(200,{"alerts":events[-500:]});return
        if self.path.startswith("/api/events"):self.reply(200,{"events":read_events()});return
        self.reply(404,{"error":"not found"})
    def do_POST(self)->None:
        if self.path=="/v1/nodes/heartbeat":
            try:
                obj=self.body()
                result=accept_node_heartbeat(self.headers.get("X-Node-ID",""),self.headers.get("X-Node-Timestamp",""),self.headers.get("X-Node-Nonce",""),self.headers.get("X-Node-Signature",""),obj)
                self.reply(202,result)
            except (ValueError,UnicodeError,json.JSONDecodeError) as exc:self.reply(401,{"error":str(exc)})
            except Exception as exc:self.reply(500,{"error":type(exc).__name__})
            return
        if not self.authorized():self.reply(401,{"error":"bearer token required"});return
        try:
            obj=self.body()
            if self.path=="/v1/nodes/enroll":
                result=enroll_node(str(obj.get("node_id","")),obj.get("metadata",{}))
                self.reply(201,result);return
            if self.path=="/v1/nodes/revoke":
                self.reply(200,revoke_node(str(obj.get("node_id",""))));return
            if self.path=="/api/events":
                event_type=str(obj.get("event_type",""));sender=str(obj.get("sender","local"))[:96];payload=obj.get("payload",{})
                digest=hashlib.sha256(canonical(payload)).hexdigest()
                wrapped={"eyte":{"raven":{"atpoint_sha256":digest,"payload":payload,"sealed_at":time.time()},"emitted_at":time.time()},"observed_at":time.time()}
                self.reply(201,{"ok":True,"receipt":append_event(event_type,sender,wrapped)});return
            if self.path=="/api/ingest":
                raw=base64.b64decode(str(obj.get("base64","")),validate=True)
                if len(raw)>MAX_BODY:raise ValueError("decoded ingest exceeds limit")
                text=raw.decode("utf-8");receipt=append_event("ingest.document",str(obj.get("sender","local"))[:96],{"utf8":text,"sha256":hashlib.sha256(raw).hexdigest(),"bytes":len(raw)})
                self.reply(201,{"ok":True,"receipt":receipt});return
            if self.path=="/api/snapshot":
                snapshot={"schema":"nexus.mesh.snapshot.v1","created":time.time(),"verification":verify_ledger(),"events":read_events(500)}
                nonce,ciphertext=encrypt_payload(snapshot,b"nexus.mesh.snapshot.v1")
                blob=canonical({"schema":"nexus.mesh.snapshot.enc.v1","nonce":nonce,"ciphertext":ciphertext})
                name=f"snapshot-{int(time.time())}-{hashlib.sha256(blob).hexdigest()[:12]}.nxsnap";(ARCHIVE/name).write_bytes(blob)
                self.reply(201,{"ok":True,"file":name,"sha256":hashlib.sha256(blob).hexdigest()});return
            self.reply(404,{"error":"not found"})
        except (ValueError,UnicodeError,json.JSONDecodeError) as exc:self.reply(400,{"error":str(exc)})
        except Exception as exc:self.reply(500,{"error":type(exc).__name__})
    def log_message(self,fmt:str,*args:Any)->None:print("[NEUTRONALITY]",fmt%args)
def main()->None:
    print(f"Neutronality Mesh listening only on http://{HOST}:{PORT}")
    if TOKEN_CREATED:print("NEW LOCAL API TOKEN created at "+str(TOKEN_FILE)+"; retrieve it securely from this mode-0600 file; it is never printed to logs.")
    print("AES-GCM key: local data/mesh.key; shared enrolled nodes may supply NEXUS_MESH_KEY_HEX.")
    print("No arbitrary remote command execution. Remote access requires an explicitly configured TLS tunnel.")
    ThreadingHTTPServer((HOST,PORT),Handler).serve_forever()
if __name__=="__main__":main()
