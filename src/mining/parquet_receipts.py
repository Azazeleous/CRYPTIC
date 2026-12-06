"""Optional Parquet projection for canonical CRYPTIC mining receipts.

The append-only JSON/ledger remains authoritative. Parquet files are immutable,
rebuildable analytics projections and are never used in proof verification.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Iterable, Mapping


class ParquetReceiptError(RuntimeError):
    pass


def write_receipt_partition(records: Iterable[Mapping], output_dir: str | os.PathLike,
                            *, partition_key: str = "date") -> dict:
    rows = [dict(row) for row in records]
    if not rows:
        raise ParquetReceiptError("receipt_batch_empty")
    if any(not isinstance(row, dict) for row in rows):
        raise ParquetReceiptError("receipt_rows_must_be_mappings")
    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise ParquetReceiptError("pyarrow_optional_dependency_missing") from exc

    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":"), allow_nan=False, default=str).encode()
    batch_hash = hashlib.sha256(canonical).hexdigest()
    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    # Hash-derived name makes retries idempotent without overwriting an existing part.
    destination = root / f"receipts-{batch_hash[:20]}.parquet"
    if destination.exists():
        existing_hash = hashlib.sha256(destination.read_bytes()).hexdigest()
        return {"path": str(destination), "sha256": existing_hash, "batch_sha256": batch_hash,
                "rows": len(rows), "status": "already_present"}

    table = pa.Table.from_pylist(rows)
    metadata = dict(table.schema.metadata or {})
    metadata.update({
        b"cryptic.schema": b"CRYPTIC-PARQUET-RECEIPTS/1",
        b"cryptic.role": b"derived_analytics_projection",
        b"cryptic.canonical_source": b"append_only_receipt_ledger",
        b"cryptic.batch_sha256": batch_hash.encode(),
    })
    table = table.replace_schema_metadata(metadata)
    temp = root / f".{destination.name}.{os.getpid()}.tmp"
    try:
        pq.write_table(table, temp, compression="zstd", version="2.6")
        # O_EXCL prevents replacing an artifact created by another writer.
        with open(temp, "rb") as handle:
            os.fsync(handle.fileno())
        try:
            os.link(temp, destination)
        except FileExistsError:
            pass
    except Exception as exc:
        raise ParquetReceiptError("parquet_partition_write_failed") from exc
    finally:
        try:
            temp.unlink()
        except FileNotFoundError:
            pass
    digest = hashlib.sha256(destination.read_bytes()).hexdigest()
    return {"path": str(destination), "sha256": digest, "batch_sha256": batch_hash,
            "rows": len(rows), "status": "written"}
