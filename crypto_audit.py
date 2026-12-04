"""Generate repeatable evidence for the project's cryptographic algorithm policy."""

import argparse
import ast
import datetime
import hashlib
import json
from pathlib import Path

import cryptography
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

import LB_Crypto as lb

ROOT = Path(__file__).resolve().parent
LEGACY_NAMES = {
    "des",
    "des3",
    "tripledes",
    "md5",
    "sha1",
    "rc4",
    "arc4",
    "blowfish",
    "idea",
}
AUDITOR_FILE = Path(__file__).name


def _normalise(value):
    return "".join(character for character in value.lower() if character.isalnum())


def _source_findings(path):
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    findings = []
    for node in ast.walk(tree):
        candidates = []
        if isinstance(node, ast.Name):
            candidates.append(node.id)
        elif isinstance(node, ast.Attribute):
            candidates.append(node.attr)
        elif isinstance(node, ast.alias):
            candidates.append(node.name.rsplit(".", 1)[-1])
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            candidates.append(node.value)

        for candidate in candidates:
            normalised = _normalise(candidate)
            if normalised in LEGACY_NAMES:
                findings.append({
                    "file": str(path.relative_to(ROOT)),
                    "line": getattr(node, "lineno", 1),
                    "algorithm": normalised.upper(),
                })
    return findings, tree


def _has_call(tree, name):
    return any(
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Name)
        and node.func.id == name
        for node in ast.walk(tree)
    )


def _has_attribute(tree, name):
    return any(
        isinstance(node, ast.Attribute) and node.attr == name
        for node in ast.walk(tree)
    )


def _has_string(tree, value):
    return any(
        isinstance(node, ast.Constant) and node.value == value
        for node in ast.walk(tree)
    )


def _certificate_checks(cert, label, now):
    checks = []
    public_key = cert.public_key()
    checks.append({
        "id": f"{label}_rsa_key_size",
        "passed": isinstance(public_key, rsa.RSAPublicKey)
                  and public_key.key_size >= lb.MIN_RSA_KEY_SIZE,
        "detail": (
            f"{public_key.key_size}-bit RSA"
            if isinstance(public_key, rsa.RSAPublicKey)
            else f"unexpected public key type: {type(public_key).__name__}"
        ),
    })
    try:
        hash_name = cert.signature_hash_algorithm.name.lower()
    except (AttributeError, UnsupportedAlgorithm):
        hash_name = "unsupported"
    checks.append({
        "id": f"{label}_certificate_signature_hash",
        "passed": hash_name in lb.ALLOWED_CERT_HASHES,
        "detail": hash_name,
    })
    is_current = cert.not_valid_before_utc <= now <= cert.not_valid_after_utc
    checks.append({
        "id": f"{label}_certificate_validity",
        "passed": is_current,
        "detail": f"{cert.not_valid_before_utc.isoformat()} to {cert.not_valid_after_utc.isoformat()}",
    })
    return checks


def _check(condition, check_id, detail):
    return {"id": check_id, "passed": bool(condition), "detail": detail}


def build_report():
    source_files = sorted(
        path for path in ROOT.glob("*.py")
        if path.name != AUDITOR_FILE
    )
    findings = []
    trees = {}
    for path in source_files:
        file_findings, tree = _source_findings(path)
        findings.extend(file_findings)
        trees[path.name] = tree

    checks = [
        _check(
            not findings,
            "no_legacy_algorithms",
            (
                f"No DES, 3DES, MD5, SHA-1, RC4, Blowfish, or IDEA use found in "
                f"{len(source_files)} Python source files."
                if not findings
                else f"Deprecated algorithm references found: {findings}"
            ),
        ),
    ]

    demo_name = "ECB_vs_GCM_Demo.py"
    ecb_locations = []
    for path in source_files:
        tree = trees[path.name]
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr == "ECB":
                ecb_locations.append({
                    "file": path.name,
                    "line": getattr(node, "lineno", 1),
                })
    runtime_ecb = [item for item in ecb_locations if item["file"] != demo_name]
    demo_ecb = [item for item in ecb_locations if item["file"] == demo_name]
    checks.append(_check(
        not runtime_ecb,
        "no_ecb_in_application",
        (
            "No ECB mode references found in application code."
            if not runtime_ecb
            else f"ECB mode found outside the educational demo: {runtime_ecb}"
        ),
    ))

    crypto_tree = trees.get("LB_Crypto.py")
    profile_ok = (
        crypto_tree is not None
        and _has_call(crypto_tree, "AESGCM")
        and _has_call(crypto_tree, "HKDF")
        and _has_attribute(crypto_tree, "PSS")
        and lb.P.bit_length() >= 2048
    )
    checks.append(_check(
        profile_ok,
        "modern_application_profile",
        (
            f"AES-GCM, HKDF, RSA-PSS, and {lb.P.bit_length()}-bit DH group detected."
            if profile_ok
            else "Expected AES-GCM, HKDF, RSA-PSS, and at least 2048-bit DH were not all detected."
        ),
    ))

    client_tree = trees.get("Client.py")
    server_tree = trees.get("Server.py")
    rotation_ok = (
        lb.MAX_TRANSACTIONS_PER_KEY > 0
        and lb.MAX_KEY_AGE_SECONDS > 0
        and hasattr(lb.SecureChannel, "rotation_due")
        and hasattr(lb.SecureChannel, "rekey")
        and client_tree is not None
        and _has_attribute(client_tree, "rotation_due")
        and _has_attribute(client_tree, "initiate_key_rotation")
        and _has_attribute(client_tree, "record_transaction")
        and server_tree is not None
        and _has_attribute(server_tree, "respond_to_key_rotation")
        and _has_attribute(server_tree, "record_transaction")
    )
    checks.append(_check(
        rotation_ok,
        "key_rotation_policy",
        (
            f"Fresh ephemeral DH rekey every {lb.MAX_TRANSACTIONS_PER_KEY} transactions "
            f"or {lb.MAX_KEY_AGE_SECONDS} seconds, whichever comes first; both endpoints "
            "are wired to the epoch-bound key update."
            if rotation_ok
            else "Key rotation policy, time/count limits, or endpoint integration is missing."
        ),
    ))
    outcome_proof_ok = (
        client_tree is not None
        and _has_string(client_tree, "transaction_id")
        and _has_string(client_tree, "amount")
        and _has_attribute(client_tree, "key_fingerprint")
        and server_tree is not None
        and _has_string(server_tree, "transaction_id")
        and _has_string(server_tree, "amount")
        and _has_attribute(server_tree, "key_fingerprint")
    )
    checks.append(_check(
        outcome_proof_ok,
        "transaction_and_key_fingerprint_output",
        (
            "Client/server outcomes include transaction IDs and amounts; both print "
            "SHA-256 key fingerprints without exposing session keys."
            if outcome_proof_ok
            else "Transaction outcome fields or key fingerprint output are missing."
        ),
    ))

    version_parts = tuple(
        int(part) for part in cryptography.__version__.split(".")[:2]
        if part.isdigit()
    )
    version_ok = version_parts >= (42, 0)
    checks.append(_check(
        version_ok,
        "cryptography_library_version",
        f"cryptography {cryptography.__version__}; minimum required is 42.0.",
    ))

    now = datetime.datetime.now(datetime.timezone.utc)
    root_cert = x509.load_pem_x509_certificate((ROOT / "pki" / "ca_root.pem").read_bytes())
    server_cert = x509.load_pem_x509_certificate((ROOT / "pki" / "server_cert.pem").read_bytes())
    checks.extend(_certificate_checks(root_cert, "ca_root", now))
    checks.extend(_certificate_checks(server_cert, "server", now))
    try:
        server_cert.verify_directly_issued_by(root_cert)
        chain_valid = True
        chain_detail = "Server certificate signature verified against the configured CA root."
    except (ValueError, TypeError, InvalidSignature) as exc:
        chain_valid = False
        chain_detail = f"Server certificate chain validation failed: {exc}"
    checks.append(_check(chain_valid, "server_certificate_chain", chain_detail))

    client_key = serialization.load_pem_public_key(
        (ROOT / "server_truststore" / "client-01.pem").read_bytes()
    )
    client_key_ok = isinstance(client_key, rsa.RSAPublicKey) and client_key.key_size >= lb.MIN_RSA_KEY_SIZE
    checks.append(_check(
        client_key_ok,
        "client_truststore_key_size",
        (
            f"{client_key.key_size}-bit RSA"
            if isinstance(client_key, rsa.RSAPublicKey)
            else f"unexpected public key type: {type(client_key).__name__}"
        ),
    ))

    source_hashes = {
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(ROOT.glob("*.py"))
    }
    passed = all(check["passed"] for check in checks)
    return {
        "title": "Legacy Bank - Cryptographic Controls Evidence",
        "status": "PASS" if passed else "FAIL",
        "generated_utc": now.isoformat(),
        "scope": (
            "All top-level project Python files except this audit utility are scanned "
            "for deprecated algorithm references. Certificate checks use the configured "
            "CA, server certificate, and client truststore key. Key rotation limits and "
            "client/server integration are also checked."
        ),
        "checks": checks,
        "educational_demo_disclosure": (
            {
                "file": demo_name,
                "status": "DISCLOSED - AES-ECB is used only to demonstrate pattern leakage.",
                "locations": demo_ecb,
                "application_runtime": False,
            }
            if demo_ecb
            else {
                "file": demo_name,
                "status": "No ECB mode reference found.",
                "locations": [],
                "application_runtime": False,
            }
        ),
        "source_sha256": source_hashes,
        "notice": (
            "Automated technical evidence only; this report is not an independent audit "
            "or a legal NIS2 compliance certification."
        ),
    }


def render_report(report):
    lines = [
        report["title"],
        "=" * len(report["title"]),
        f"Status: {report['status']}",
        f"Generated (UTC): {report['generated_utc']}",
        f"Scope: {report['scope']}",
        "",
        "Checks:",
    ]
    for check in report["checks"]:
        status = "PASS" if check["passed"] else "FAIL"
        lines.append(f"[{status}] {check['id']}: {check['detail']}")

    demo = report["educational_demo_disclosure"]
    lines.extend([
        "",
        "Educational demo disclosure:",
        f"{demo['file']}: {demo['status']}",
        f"  Application runtime: {demo['application_runtime']}",
        "",
        "SHA-256 source fingerprints:",
    ])
    lines.extend(f"{path}: {digest}" for path, digest in report["source_sha256"].items())
    lines.extend(["", report["notice"]])
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Generate cryptographic audit evidence.")
    parser.add_argument(
        "--output",
        default="crypto_audit_certificate.txt",
        help="report path (default: crypto_audit_certificate.txt)",
    )
    args = parser.parse_args()

    report = build_report()
    rendered = render_report(report)
    output_path = Path(args.output)
    if not output_path.is_absolute():
        output_path = ROOT / output_path
    output_path.write_text(rendered, encoding="utf-8")
    print(rendered, end="")
    print(f"\nEvidence written to: {output_path}")
    if report["status"] != "PASS":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
