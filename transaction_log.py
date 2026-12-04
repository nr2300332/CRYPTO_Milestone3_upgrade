"""Write and verify the application's hash-chained transaction log."""

import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent
LOG_FILE = ROOT / "transactions.log"
GENESIS_HASH = "0" * 64


class LogIntegrityError(Exception):
    """Raised when a transaction log is missing, malformed, or fails verification."""


def calculate_hash(entry):
    """Hash a transaction entry using a stable JSON representation."""
    data = json.dumps(
        entry,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def verify_log(log_file=LOG_FILE):
    """Return all entries and the latest hash, or raise LogIntegrityError."""
    path = Path(log_file)
    if not path.exists():
        raise LogIntegrityError(f"transaction log not found: {path}")

    entries = []
    expected_previous_hash = GENESIS_HASH
    expected_sequence = 1
    try:
        with path.open("r", encoding="utf-8") as log:
            for line_number, line in enumerate(log, start=1):
                if not line.strip():
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise LogIntegrityError(
                        f"invalid JSON on log line {line_number}"
                    ) from exc
                if not isinstance(entry, dict):
                    raise LogIntegrityError(
                        f"log line {line_number} is not a JSON object"
                    )

                sequence = entry.get("sequence")
                previous_hash = entry.get("previous_hash")
                stored_hash = entry.get("entry_hash")
                if (
                    not isinstance(sequence, int)
                    or isinstance(sequence, bool)
                    or sequence != expected_sequence
                ):
                    raise LogIntegrityError(
                        f"unexpected sequence number on log line {line_number}"
                    )
                if previous_hash != expected_previous_hash:
                    raise LogIntegrityError(
                        f"previous-hash mismatch on log line {line_number}"
                    )
                entry_without_hash = {
                    key: value for key, value in entry.items() if key != "entry_hash"
                }
                try:
                    calculated_hash = calculate_hash(entry_without_hash)
                except (TypeError, ValueError) as exc:
                    raise LogIntegrityError(
                        f"entry on log line {line_number} cannot be hashed"
                    ) from exc
                if not isinstance(stored_hash, str) or stored_hash != calculated_hash:
                    raise LogIntegrityError(
                        f"entry-hash mismatch on log line {line_number}"
                    )

                entries.append(entry)
                expected_previous_hash = stored_hash
                expected_sequence += 1
    except (OSError, UnicodeDecodeError) as exc:
        raise LogIntegrityError(f"transaction log cannot be read: {exc}") from exc

    return entries, expected_previous_hash


def append_transaction(record, log_file=LOG_FILE):
    """Validate the existing chain and append one new transaction record."""
    if not isinstance(record, dict):
        raise TypeError("transaction record must be a JSON object")
    entries, previous_hash = verify_log(log_file)
    entry = {
        key: value for key, value in record.items()
        if key not in {"sequence", "previous_hash", "entry_hash"}
    }
    entry["sequence"] = len(entries) + 1
    entry["previous_hash"] = previous_hash
    entry["entry_hash"] = calculate_hash(entry)

    path = Path(log_file)
    try:
        with path.open("a", encoding="utf-8", newline="\n") as log:
            log.write(json.dumps(
                entry, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ) + "\n")
            log.flush()
            os.fsync(log.fileno())
    except (OSError, TypeError, ValueError) as exc:
        raise LogIntegrityError(f"transaction could not be appended: {exc}") from exc
    return entry


def initialize_log(log_file=LOG_FILE):
    """Hash-chain reviewed legacy JSON records, preserving a one-time backup."""
    path = Path(log_file)
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.touch()
        return 0

    try:
        original_lines = path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError) as exc:
        raise LogIntegrityError(f"existing transaction log cannot be read: {exc}") from exc

    records = []
    for line_number, line in enumerate(original_lines, start=1):
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError as exc:
            raise LogIntegrityError(
                f"invalid JSON on existing log line {line_number}"
            ) from exc
        if not isinstance(record, dict):
            raise LogIntegrityError(
                f"existing log line {line_number} is not a JSON object"
            )
        if {"sequence", "previous_hash", "entry_hash"}.intersection(record):
            raise LogIntegrityError(
                "existing log already contains integrity fields; "
                "verify it instead of reinitializing"
            )
        records.append(record)

    backup_path = path.with_name(path.name + ".pre_integrity.bak")
    if not backup_path.exists():
        try:
            shutil.copy2(path, backup_path)
        except OSError as exc:
            raise LogIntegrityError(f"could not preserve original log: {exc}") from exc

    chained_records = []
    previous_hash = GENESIS_HASH
    for sequence, record in enumerate(records, start=1):
        entry = dict(record)
        entry["sequence"] = sequence
        entry["previous_hash"] = previous_hash
        entry["entry_hash"] = calculate_hash(entry)
        chained_records.append(entry)
        previous_hash = entry["entry_hash"]

    temp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="\n",
            dir=path.parent, delete=False,
        ) as temp_file:
            temp_path = Path(temp_file.name)
            for entry in chained_records:
                temp_file.write(json.dumps(
                    entry, separators=(",", ":"), ensure_ascii=False, allow_nan=False
                ) + "\n")
            temp_file.flush()
            os.fsync(temp_file.fileno())
        os.replace(temp_path, path)
    except (OSError, TypeError, ValueError) as exc:
        raise LogIntegrityError(f"could not initialize integrity chain: {exc}") from exc
    finally:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink()
    return len(chained_records)


if __name__ == "__main__":
    import sys

    if sys.argv[1:] != ["initialize"]:
        print("Usage: python transaction_log.py initialize")
        raise SystemExit(1)
    try:
        count = initialize_log()
    except LogIntegrityError as exc:
        print(f"Integrity baseline was not created: {exc}")
        raise SystemExit(2) from exc
    print(
        f"Initialized {count} transaction(s). Review the original log before "
        "initializing; this cannot prove its earlier history was untampered."
    )
