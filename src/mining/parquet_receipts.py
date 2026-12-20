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


PARQUET_CODECS = {"snappy", "zstd", "gzip", "lz4", "none"}
PARQUET_COLUMN_ENCODINGS = {
    "PLAIN",
    "BYTE_STREAM_SPLIT",
    "DELTA_BINARY_PACKED",
    "DELTA_LENGTH_BYTE_ARRAY",
    "DELTA_BYTE_ARRAY",
}


def write_receipt_partition(
    records: Iterable[Mapping],
    output_dir: str | os.PathLike,
    *,
    partition_key: str = "date",
    compression: str = "zstd",
    use_dictionary: bool = True,
    column_encoding: Mapping[str, str] | None = None,
    row_group_size: int | None = None,
) -> dict:
    rows = [dict(row) for row in records]
    if not rows:
        raise ParquetReceiptError("receipt_batch_empty")
    if not isinstance(compression, str) or compression.lower() not in PARQUET_CODECS:
        raise ParquetReceiptError("parquet_compression_unsupported")
    compression = compression.lower()
    if not isinstance(use_dictionary, bool):
        raise ParquetReceiptError("use_dictionary_must_be_boolean")
    if column_encoding is not None:
        if not isinstance(column_encoding, Mapping) or not column_encoding:
            raise ParquetReceiptError("column_encoding_must_be_nonempty_mapping")
        if use_dictionary:
            raise ParquetReceiptError("column_encoding_requires_dictionary_disabled")
        for column, encoding in column_encoding.items():
            if not isinstance(column, str) or not column:
                raise ParquetReceiptError("column_encoding_name_invalid")
            if not isinstance(encoding, str) or encoding.upper() not in PARQUET_COLUMN_ENCODINGS:
                raise ParquetReceiptError("column_encoding_value_unsupported")
        column_encoding = {key: value.upper() for key, value in column_encoding.items()}
    if row_group_size is not None and (
        isinstance(row_group_size, bool) or not isinstance(row_group_size, int) or row_group_size < 1
    ):
        raise ParquetReceiptError("row_group_size_must_be_positive_integer")

    try:
        import pyarrow as pa
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise ParquetReceiptError("pyarrow_optional_dependency_missing") from exc

    canonical = json.dumps(rows, sort_keys=True, separators=(",", ":"), allow_nan=False, default=str).encode()
    batch_hash = hashlib.sha256(canonical).hexdigest()
    writer_profile = {
        "compression": compression,
        "use_dictionary": use_dictionary,
        "column_encoding": dict(sorted((column_encoding or {}).items())),
        "row_group_size": row_group_size,
        "parquet_version": "2.6",
    }
    profile_hash = hashlib.sha256(
        json.dumps(writer_profile, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    ).hexdigest()
    partition_hash = hashlib.sha256(canonical + bytes.fromhex(profile_hash)).hexdigest()

    root = Path(output_dir)
    root.mkdir(parents=True, exist_ok=True)
    destination = root / f"receipts-{partition_hash[:20]}.parquet"
    if destination.exists():
        existing_hash = hashlib.sha256(destination.read_bytes()).hexdigest()
        return {
            "path": str(destination),
            "sha256": existing_hash,
            "batch_sha256": batch_hash,
            "writer_profile_sha256": profile_hash,
            "rows": len(rows),
            "compression": compression,
            "status": "already_present",
        }

    table = pa.Table.from_pylist(rows)
    metadata = dict(table.schema.metadata or {})
    metadata.update({
        b"cryptic.schema": b"CRYPTIC-PARQUET-RECEIPTS/2",
        b"cryptic.role": b"derived_analytics_projection",
        b"cryptic.canonical_source": b"append_only_receipt_ledger",
        b"cryptic.batch_sha256": batch_hash.encode(),
        b"cryptic.writer_profile_sha256": profile_hash.encode(),
        b"cryptic.compression": compression.encode(),
        b"cryptic.encoding_profile": json.dumps(
            writer_profile, sort_keys=True, separators=(",", ":")
        ).encode(),
    })
    table = table.replace_schema_metadata(metadata)
    temp = root / f".{destination.name}.{os.getpid()}.tmp"
    try:
        pq.write_table(
            table,
            temp,
            compression=None if compression == "none" else compression,
            version="2.6",
            use_dictionary=use_dictionary,
            column_encoding=column_encoding,
            row_group_size=row_group_size,
            write_statistics=True,
        )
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
    return {
        "path": str(destination),
        "sha256": digest,
        "batch_sha256": batch_hash,
        "writer_profile_sha256": profile_hash,
        "rows": len(rows),
        "compression": compression,
        "status": "written",
    }