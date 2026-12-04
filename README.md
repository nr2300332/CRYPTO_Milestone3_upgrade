# Legacy Bank: Milestone 3

Milestone 2 (DES-ECB, static key, no sender checks) is upgraded to:

- **Signed Diffie-Hellman handshake.** The server signs its DH value with its RSA key. The client verifies the certificate against the pre-trusted CA root before deriving any key.
- **AES-256-GCM** replaces DES-ECB. Each message has a random nonce, and the authentication tag rejects any change.
- **Ephemeral DH per session.** Fresh secrets are generated each session and discarded, which gives perfect forward secrecy.
- **RSA-PSS signature on every transaction**, checked against `server_truststore/` before the server processes it.

`Client.py` and `Server.py` are the Milestone 2 files, upgraded in place. `DES.py` is no longer imported and is left in the repo.

## Files

| File | Purpose |
|------|---------|
| `LB_Crypto.py` | Framing, DH, HKDF, RSA-PSS, certificate checks, AES-GCM channel |
| `make_pki.py` | Creates the CA root, server certificate and client-01 key pair (run once) |
| `Server.py` | Signed handshake, then verifies each transaction |
| `Client.py` | Verifies the server, derives the key, sends signed transactions |
| `MITM_Proxy.py` | Attack lab: `none`, `swap-dh`, `fake-cert`, `flip-bit` modes |
| `ECB_vs_GCM_Demo.py` | Shows repeated ciphertext blocks under ECB and GCM |
| `log_integrity.py` | HMAC chain and integrity verification for `transactions.log` |
| `crypto_audit.py` | Checks for deprecated algorithms and writes cryptographic audit evidence |
| `requirements.txt` | `cryptography>=42` |

## Setup

Run everything from the repo root, the folder that contains `Client.py` and `Server.py`.

```
pip install -r requirements.txt
python make_pki.py
```

## Normal run (two terminals)

```
python Server.py
python Client.py --count 2
```

Expected: the client prints "server certificate chain and DH signature verified", then each transaction outcome includes its ID and amount. Each accepted transaction is appended to `transactions.log`.

## Task 4.1: No Outdated Crypto Evidence

Run the audit from the repository root:

```
python crypto_audit.py
```

The command prints the checks and writes `crypto_audit_certificate.txt`. It scans project
Python files for DES, 3DES, MD5, SHA-1, RC4, Blowfish, and IDEA references; checks that
ECB is absent from application code; verifies the configured certificate algorithms,
key sizes, validity periods, and chain; and records SHA-256 fingerprints of the Python
files. The client also rejects server or CA certificates with RSA keys below 2048 bits
or certificate signatures outside SHA-256/SHA-384/SHA-512. A failing check returns a
non-zero exit status. Use `--output PATH` to write the evidence elsewhere.

`ECB_vs_GCM_Demo.py` intentionally uses AES-ECB for the educational comparison. The
report discloses this demo-only use and verifies ECB does not appear in the banking
application code. The report is automated technical evidence, not an independent audit
or legal NIS2 compliance certification.

## Task 4.2: Key Rotation Proof

Each connection uses a fresh ephemeral-DH session key. During a connection, the client
initiates an authenticated ephemeral-DH key update after every 5 completed transactions,
or when the current key has been active for one hour, whichever comes first. The update
is encrypted under the current key; both endpoints derive the next AES-256-GCM key with
HKDF-SHA-256 and bind it to a new epoch. Client and server print a SHA-256 key fingerprint
for each epoch (never the key itself), so the auditor can verify that the fingerprint
changes. The audit report checks the configured limits and endpoint integration.

To exercise rotation without adding accepted transactions to the log, run the server and
then run:

```
python Client.py --count 5 --forge
```

The client prints each transaction ID and amount, then reports key epoch 1 after the fifth
round; the server prints the matching fingerprint. `--forge` makes the test transactions
get rejected, while still exercising the encrypted channel and its rekey protocol. Run
`python -m unittest test_crypto_rotation` for the focused key-update and rotation-limit
tests.

The client and server show a SHA-256 fingerprint, not the session key itself. The same
fingerprint should appear at both ends within an epoch, and a different fingerprint
should appear after rotation.

## Task 4.3: Integrity Log

Before starting the server for the first time, review the existing transaction history
and create its integrity baseline:

```
python transaction_log.py initialize
python log_integrity.py check
python Server.py
```

Initialization adds sequence numbers, previous hashes, and entry hashes to the existing
JSON transaction records and saves the original as `transactions.log.pre_integrity.bak`.
Review the original log before initializing; this cannot prove its earlier history was
untampered. The server verifies the chain at startup, before each accepted transaction
is written, and every second while running. On a mismatch it immediately records an
alert in `security_alerts.log`, stops accepting new connections, and rejects further
log writes. Run `python log_integrity.py check` at any time; it returns a non-zero status
and records an alert if the log cannot be verified.

This hash chain detects edits, insertions, deletions, and reordering when the attacker
does not also recompute the entire chain. Because hashes are unkeyed and stored beside
the log, a privileged attacker who can rewrite all records can forge a replacement
chain; production systems should anchor the latest hash in separately protected,
append-only storage. This is a technical control demonstration, not a claim of NIS2
compliance.

## Attack tests

Start `Server.py` first. Then run the proxy in one terminal and the client, pointed at port 5100, in another.

| Test | Commands | Expected result |
|------|----------|-----------------|
| Control through proxy | `python MITM_Proxy.py --mode none` then `python Client.py --port 5100` | Accepted |
| MITM on DH | `python MITM_Proxy.py --mode swap-dh` then `python Client.py --port 5100` | Client aborts: DH signature invalid |
| Fake certificate | `python MITM_Proxy.py --mode fake-cert` then `python Client.py --port 5100` | Client aborts: not issued by the trusted CA root |
| Tampered ciphertext | `python MITM_Proxy.py --mode flip-bit` then `python Client.py --port 5100` | Server logs an AES-GCM authentication failure |
| Forged transaction | `python Client.py --forge` | Rejected: signature does not match |
| Replayed transaction | `python Client.py --count 2 --replay` | Second reply rejected: replayed transaction |
| ECB vs GCM | `python ECB_vs_GCM_Demo.py` | ECB: 7 repeated blocks. GCM: 0 |

## Notes

- `pki/` holds private keys in unencrypted form. This is acceptable for coursework only. Do not commit those keys to a shared repository. The included `.gitignore` excludes them.
- Session keys rotate after 5 transactions or one hour, whichever comes first.
- The replay cache is held in memory and resets when the server restarts.
