import sys
from datetime import datetime, timezone
from pathlib import Path

from transaction_log import (
    LOG_FILE,
    LogIntegrityError,
    initialize_log,
    verify_log as verify_transaction_log,
)


IntegrityLogError = LogIntegrityError
ALERT_FILE = Path(__file__).resolve().parent / "security_alerts.log"


def report_tampering(message):
    alert = f"{datetime.now(timezone.utc).isoformat()} - TAMPERING DETECTED: {message}"
    print("\n[ALERT] " + alert)
    with ALERT_FILE.open("a", encoding="utf-8") as alert_file:
        alert_file.write(alert + "\n")


def verify_log(log_file=None):
    if log_file is None:
        log_file = LOG_FILE
    try:
        entries, latest_hash = verify_transaction_log(log_file)
        print(f"[PASS] Transaction log integrity verified: {len(entries)} record(s).")
        print("Latest verified hash:", latest_hash)
        return True
    except LogIntegrityError as exc:
        report_tampering(str(exc))
        return False


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    command = argv[0] if argv else "check"
    try:
        if command == "initialize":
            count = initialize_log(LOG_FILE)
            print(f"Integrity baseline initialized for {count} transaction(s).")
            return 0
        if command == "check":
            return 0 if verify_log(LOG_FILE) else 2
        print("Usage: python log_integrity.py [initialize|check]")
        return 2
    except LogIntegrityError as exc:
        report_tampering(str(exc))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
