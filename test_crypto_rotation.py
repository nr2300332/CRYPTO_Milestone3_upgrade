import json
import re
import sys
import socket
import threading
import unittest
from pathlib import Path

import LB_Crypto as lb

REPO = Path(__file__).resolve().parent
PROTOCOL_FILES = ["LB_Crypto.py", "Client.py", "Server.py"]
DERIVE_CALL = re.compile(r"(?<!def )\bderive_session_key\(")
ROTATION = re.compile(r"rekey|rotat", re.IGNORECASE)


class KeyRotationTests(unittest.TestCase):
    def make_channel_pair(self):
        client_sock, server_sock = socket.socketpair()
        key = lb.derive_session_key(
            b"0123456789abcdef0123456789abcdef",
            b"test-client",
            b"test-server",
            0,
        )
        client = lb.SecureChannel(client_sock, key, b"C2S", b"S2C")
        server = lb.SecureChannel(server_sock, key, b"S2C", b"C2S")
        self.addCleanup(client_sock.close)
        self.addCleanup(server_sock.close)
        return client, server

    def test_transaction_count_limit_starts_rotation(self):
        client, _ = self.make_channel_pair()
        self.assertFalse(client.rotation_due())
        for _ in range(lb.MAX_TRANSACTIONS_PER_KEY):
            client.record_transaction()
        self.assertTrue(client.rotation_due())

    def test_key_age_limit_starts_rotation(self):
        client, _ = self.make_channel_pair()
        client.key_started_at -= lb.MAX_KEY_AGE_SECONDS
        self.assertTrue(client.rotation_due())

    def test_ephemeral_dh_key_update_changes_epoch_and_fingerprint(self):
        client, server = self.make_channel_pair()
        old_fingerprint = client.key_fingerprint

        result = {}

        def respond():
            request = json.loads(server.recv().decode())
            result["epoch"] = lb.respond_to_key_rotation(server, request)

        responder = threading.Thread(target=respond)
        responder.start()
        epoch = lb.initiate_key_rotation(client)
        responder.join(timeout=2)

        self.assertFalse(responder.is_alive())
        self.assertEqual(epoch, 1)
        self.assertEqual(result["epoch"], 1)
        self.assertEqual(client.epoch, 1)
        self.assertEqual(server.epoch, 1)
        self.assertEqual(client.key_fingerprint, server.key_fingerprint)
        self.assertNotEqual(client.key_fingerprint, old_fingerprint)

    def test_rekey_rejects_out_of_sequence_epoch(self):
        client, _ = self.make_channel_pair()
        with self.assertRaises(ValueError):
            client.rekey(b"shared", b"client", b"server", 2)


def main():
    rotation_lines = []
    print("Protocol files")
    for name in PROTOCOL_FILES:
        lines = (REPO / name).read_text(encoding="utf-8").splitlines()
        calls = sum(len(DERIVE_CALL.findall(line)) for line in lines)
        print(f"  {name}: session key derived {calls} time(s)")
        for number, line in enumerate(lines, 1):
            if ROTATION.search(line):
                rotation_lines.append(f"{name}:{number}: {line.strip()}")

    print("\nRotation references")
    if rotation_lines:
        for entry in rotation_lines:
            print(f"  {entry}")
    else:
        print("  none")

    rotates = bool(rotation_lines)
    print("\nResult:", "PASS - the protocol code references key rotation"
          if rotates else "FAIL - the session key is never replaced")
    return 0 if rotates else 1


if __name__ == "__main__":
    sys.exit(main())