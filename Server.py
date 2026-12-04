"""Legacy Bank Milestone 3 server.

- Signed Diffie-Hellman handshake: the server signs its DH value with its RSA key, and the
  client checks the certificate against the CA root first.
- AES-256-GCM encrypted channel (replaces DES-ECB).
- Every transaction must carry an RSA signature from a sender in server_truststore/.

Run (after make_pki.py):  python Server.py
"""

import json
import re
import socket
import sys
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization

import LB_Crypto as lb
from log_integrity import IntegrityLogError, report_tampering
from transaction_log import append_transaction, verify_log

HOST = "127.0.0.1"
PORT = 5000
ROOT = Path(__file__).resolve().parent
PKI_DIR = ROOT / "pki"
TRUSTSTORE_DIR = ROOT / "server_truststore"
LOG_FILE = ROOT / "transactions.log"
INTEGRITY_CHECK_INTERVAL_SECONDS = 1

ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
MAX_CLOCK_SKEW_SECONDS = 300


class Server:
    def __init__(self):
        self.log_path = LOG_FILE
        self.server_key = serialization.load_pem_private_key(
            (PKI_DIR / "server_key.pem").read_bytes(), password=None)
        self.server_cert_pem = (PKI_DIR / "server_cert.pem").read_bytes()
        self.seen = set()  # (sender, nonce) pairs already accepted
        self.seen_transaction_ids = set()
        self.lock = threading.Lock()
        self.integrity_failed = threading.Event()
        verify_log(self.log_path)

    def handle(self, conn, addr):
        with conn:
            try:
                channel = self.handshake(conn)
                print(
                    f"[server] {addr}: signed DH handshake complete, AES-256-GCM channel up "
                    f"epoch={channel.epoch} key-sha256={channel.key_fingerprint}"
                )
                self.serve(channel)
            except InvalidTag:
                print(f"[server] {addr}: AES-GCM authentication failed (tampered frame), closing")
            except IntegrityLogError as exc:
                self.report_integrity_failure(exc)
            except ConnectionError as exc:
                print(f"[server] {addr}: connection ended ({exc})")
            except (ValueError, KeyError, TypeError) as exc:
                print(f"[server] {addr}: protocol error ({exc}), closing")

    def report_integrity_failure(self, error):
        already_failed = self.integrity_failed.is_set()
        self.integrity_failed.set()
        if not already_failed:
            report_tampering(str(error))

    def monitor_integrity(self):
        while not self.integrity_failed.wait(INTEGRITY_CHECK_INTERVAL_SECONDS):
            try:
                with self.lock:
                    verify_log(self.log_path)
            except IntegrityLogError as exc:
                self.report_integrity_failure(exc)
                return

    def handshake(self, conn):
        b = lb.dh_generate_private()
        server_pub = lb.dh_public(b).to_bytes(lb.P_BYTES, "big")
        lb.send_json(conn, {
            "type": "server_hello",
            "cert": self.server_cert_pem.decode(),
            "B": server_pub.hex(),
            "sig": lb.rsa_sign(self.server_key, server_pub).hex(),
        })

        hello = lb.recv_json(conn)
        if hello.get("type") != "client_hello":
            raise ValueError("expected client_hello")
        client_pub = bytes.fromhex(hello["A"])
        if len(client_pub) != lb.P_BYTES:
            raise ValueError("client DH value has the wrong length")
        A = lb.check_dh_peer(int.from_bytes(client_pub, "big"))
        key = lb.derive_session_key(lb.dh_shared_bytes(A, b), client_pub, server_pub)
        return lb.SecureChannel(conn, key, send_label=b"S2C", recv_label=b"C2S")

    def serve(self, channel):
        while True:
            request = json.loads(channel.recv().decode())
            if not isinstance(request, dict):
                raise ValueError("expected a JSON object")
            if request.get("type") == "key_update":
                epoch = lb.respond_to_key_rotation(channel, request)
                print(
                    f"[server] session key rotated: epoch={epoch} "
                    f"key-sha256={channel.key_fingerprint}"
                )
                continue
            channel.send(json.dumps(self.check_transaction(request)).encode())
            channel.record_transaction()

    def check_transaction(self, request):
        if request.get("type") != "transaction":
            return {"status": "rejected", "reason": "unknown message type"}

        payload = {}

        def rejected(reason):
            result = {"status": "rejected", "reason": reason}
            if isinstance(payload, dict):
                for field in ("transaction_id", "amount", "currency"):
                    if field in payload:
                        result[field] = payload[field]
            return result

        payload_text = request.get("payload", "")
        try:
            payload = json.loads(payload_text)
            sender = payload["sender"]
            nonce = payload["nonce"]
            transaction_id = payload["transaction_id"]
            amount = payload["amount"]
            currency = payload["currency"]
            timestamp = int(payload["timestamp"])
            signature = bytes.fromhex(request["sig"])
        except (KeyError, TypeError, ValueError):
            return rejected("malformed transaction")
        if not isinstance(sender, str) or not ID_PATTERN.match(sender):
            return rejected("invalid sender id")
        if not isinstance(nonce, str):
            return rejected("malformed transaction")
        if not isinstance(transaction_id, str) or not re.fullmatch(r"[0-9a-f]{32}", transaction_id):
            return rejected("invalid transaction id")
        if not isinstance(amount, str) or not amount.strip() or not isinstance(currency, str):
            return rejected("invalid transaction amount or currency")

        key_path = TRUSTSTORE_DIR / f"{sender}.pem"
        if not key_path.exists():
            return rejected("sender not in truststore")
        sender_key = serialization.load_pem_public_key(key_path.read_bytes())
        if not lb.rsa_verify(sender_key, signature, payload_text.encode()):
            return rejected("signature does not match the sender's public key")
        if abs(int(time.time()) - timestamp) > MAX_CLOCK_SKEW_SECONDS:
            return rejected("timestamp outside the allowed window")

        with self.lock:
            if (sender, nonce) in self.seen:
                return rejected("replayed transaction")
            if (sender, transaction_id) in self.seen_transaction_ids:
                return rejected("duplicate transaction id")
            append_transaction({
                "received": int(time.time()),
                "payload": payload_text,
                "sig": request["sig"],
            }, self.log_path)
            self.seen.add((sender, nonce))
            self.seen_transaction_ids.add((sender, transaction_id))

        print(f"[server] accepted from {sender}: {payload.get('amount')} {payload.get('currency')} "
              f"from {payload.get('from_account')} to {payload.get('to_account')}")
        return {
            "status": "accepted",
            "transaction_id": transaction_id,
            "amount": amount,
            "currency": currency,
            "sender": sender,
            "nonce": nonce,
        }


def main():
    try:
        server = Server()
    except IntegrityLogError as exc:
        print(
            f"[server] ALERT: transaction log integrity check failed: {exc}",
            file=sys.stderr,
        )
        report_tampering(str(exc))
        raise SystemExit(2) from exc

    threading.Thread(target=server.monitor_integrity, daemon=True).start()
    with socket.create_server((HOST, PORT)) as listener:
        listener.settimeout(INTEGRITY_CHECK_INTERVAL_SECONDS)
        print(f"[server] Milestone 3 server waiting on port {PORT} ...")
        while not server.integrity_failed.is_set():
            try:
                conn, addr = listener.accept()
            except socket.timeout:
                continue
            threading.Thread(target=server.handle, args=(conn, addr), daemon=True).start()


if __name__ == "__main__":
    main()
