# Integration Contracts v1

## 1. Artifact envelope
```json
{"protocol":"CRYPTIC-ARTIFACT/1","artifact_id":"sha256:<exact-bytes>","source":{"repo":"owner/name","ref":"commit-sha","path":"src/file.ext","blob_sha":"..."},"media_type":"text/plain","language":"javascript","license":"UNKNOWN","classification":"PUBLIC|PRIVATE|RESTRICTED","evidence_state":"DISCOVERED","retrieved_at":"RFC3339"}
```

## 2. Oracle coordinates
```json
{"protocol":"KW-ORACLE/1","t":0,"omega":[1.41421356237,1.73205080757],"theta":[0,0],"wrapped":[0,0],"seed_label":"replay-coordinate"}
```
Store sufficient precision and algorithm version. Preserve unwrapped theta. A replay coordinate is not a security primitive.

## 3. Verification receipt
```json
{"protocol":"CRYPTIC-VERIFY/1","candidate_commit":"...","parent_commit":"...","test_suite":"...","verifier":"...","result":"PASS|FAIL|INCONCLUSIVE","evidence_digest":"sha256:...","environment_digest":"sha256:..."}
```

## 4. Promotion packet
Promotion requires source provenance, patch diff, test results, static/security report, benchmark comparison, independent reproduction, risk class, and explicit policy decision. A model's natural-language approval is never sufficient.

## 5. Blue-Line event
Use server-sent events for one-way live review projection; use authenticated WebSocket only when bidirectional interaction is required. Every event includes event_id, sequence, parent hash, timestamp, state, evidence_ref and source commit. Browser UI never executes candidate code.

## 6. Worker isolation
The sandbox receives a pinned checkout, a read-only dataset snapshot and bounded capabilities. Default egress denied. Candidate patch output is data, not trusted code. A supervisor executes tests in a disposable environment and signs receipts outside the candidate process.
