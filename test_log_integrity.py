import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization

import LB_Crypto as lb
import Server
import log_integrity
from transaction_log import (
    LogIntegrityError,
    append_transaction,
    initialize_log,
    verify_log,
)


class TransactionLogTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)
        self.root = Path(self.temp_dir.name)
        self.log_path = self.root / "transactions.log"

    def test_initialization_and_appends_create_a_valid_chain(self):
        self.log_path.write_text(
            json.dumps({"received": 1, "payload": "original", "sig": "sig"}) + "\n",
            encoding="utf-8",
        )
        self.assertEqual(initialize_log(self.log_path), 1)
        self.assertTrue(self.log_path.with_name(
            "transactions.log.pre_integrity.bak"
        ).exists())
        first = verify_log(self.log_path)
        self.assertEqual(first[0][0]["sequence"], 1)

        appended = append_transaction(
            {"received": 2, "payload": "next", "sig": "sig"}, self.log_path
        )
        self.assertEqual(appended["sequence"], 2)
        self.assertEqual(appended["previous_hash"], first[1])
        self.assertEqual(len(verify_log(self.log_path)[0]), 2)

    def test_edit_is_detected(self):
        initialize_log(self.log_path)
        append_transaction({"transaction_id": "tx-1", "amount": "10.00"}, self.log_path)
        self.log_path.write_text(
            self.log_path.read_text(encoding="utf-8").replace("10.00", "99.00"),
            encoding="utf-8",
        )
        with self.assertRaisesRegex(LogIntegrityError, "entry-hash mismatch"):
            verify_log(self.log_path)

    def test_middle_deletion_and_reordering_are_detected(self):
        initialize_log(self.log_path)
        append_transaction({"transaction_id": "tx-1"}, self.log_path)
        append_transaction({"transaction_id": "tx-2"}, self.log_path)
        lines = self.log_path.read_text(encoding="utf-8").splitlines()
        self.log_path.write_text(lines[1] + "\n" + lines[0] + "\n", encoding="utf-8")
        with self.assertRaises(LogIntegrityError):
            verify_log(self.log_path)

    def test_missing_log_and_malformed_line_are_errors(self):
        with self.assertRaisesRegex(LogIntegrityError, "not found"):
            verify_log(self.log_path)
        self.log_path.write_text("{bad json\n", encoding="utf-8")
        with self.assertRaisesRegex(LogIntegrityError, "invalid JSON"):
            verify_log(self.log_path)

    def test_checker_writes_an_alert_when_tampering_is_found(self):
        initialize_log(self.log_path)
        append_transaction({"transaction_id": "tx-1"}, self.log_path)
        self.log_path.write_text('{"edited":true}\n', encoding="utf-8")
        alert_path = self.root / "security_alerts.log"
        with patch.object(log_integrity, "LOG_FILE", self.log_path), patch.object(
            log_integrity, "ALERT_FILE", alert_path
        ):
            self.assertFalse(log_integrity.verify_log())
        self.assertIn("TAMPERING DETECTED", alert_path.read_text(encoding="utf-8"))

    def test_server_uses_hash_chain_for_accepted_transactions(self):
        initialize_log(self.log_path)
        with patch.object(Server, "LOG_FILE", self.log_path):
            server = Server.Server()

        private_key = serialization.load_pem_private_key(
            (Server.ROOT / "pki" / "client-01_key.pem").read_bytes(),
            password=None,
        )
        payload = {
            "sender": "client-01",
            "nonce": "nonce-1",
            "transaction_id": "a" * 32,
            "amount": "10.00",
            "currency": "EGP",
            "timestamp": int(time.time()),
        }
        response = server.check_transaction(lb.sign_transaction(private_key, payload))
        self.assertEqual(response["status"], "accepted")
        entries, _ = verify_log(self.log_path)
        self.assertEqual(entries[0]["sequence"], 1)

    def test_server_monitor_reports_external_changes(self):
        initialize_log(self.log_path)
        with patch.object(Server, "LOG_FILE", self.log_path):
            server = Server.Server()
        append_transaction({"transaction_id": "tx-1"}, self.log_path)
        self.log_path.write_text(
            self.log_path.read_text(encoding="utf-8").replace("tx-1", "tx-2"),
            encoding="utf-8",
        )

        with patch.object(
            Server, "INTEGRITY_CHECK_INTERVAL_SECONDS", 0.01
        ), patch.object(Server, "report_tampering"):
            monitor = threading.Thread(target=server.monitor_integrity)
            monitor.start()
            detected = server.integrity_failed.wait(timeout=2)
            monitor.join(timeout=2)

        self.assertTrue(detected)
        self.assertFalse(monitor.is_alive())


if __name__ == "__main__":
    unittest.main()
