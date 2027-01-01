"""Verify or cryptographically sign model checksums and policy bundles (P-19, RGX-S3)."""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.common.signing import (
    load_or_create_signing_key,
    sign_checksum_manifest,
    sign_payload,
    verify_checksum_manifest_signature,
    verify_policy_bundle,
)


def refresh_checksums(models_dir: Path, files: tuple[str, ...]) -> Path:
    lines = []
    for name in sorted(files):
        target = models_dir / name
        if target.exists():
            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            lines.append(f"{digest}  {name}")
    checksum_path = models_dir / "checksums.sha256"
    checksum_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return checksum_path


def main() -> None:
    parser = argparse.ArgumentParser(description="Sign or verify RansomGuardX artifacts.")
    parser.add_argument("--secret", default=None, help="HMAC signing secret")
    parser.add_argument("--key-file", type=Path, default=None, help="Path to persistent hex signing key (.key)")
    parser.add_argument("--models-dir", type=Path, default=PROJECT_ROOT / "models")
    parser.add_argument("--policy", type=Path, default=PROJECT_ROOT / "docs" / "POLICY_CONTRACT.json")
    parser.add_argument("--verify-only", action="store_true")
    args = parser.parse_args()

    if args.secret:
        secret = args.secret
    elif args.key_file is not None:
        secret = load_or_create_signing_key(args.key_file)
    else:
        raise SystemExit("Specify --secret or --key-file")

    checksum_path = args.models_dir / "checksums.sha256"
    sig_path = args.models_dir / "checksums.sig"

    if args.verify_only:
        verify_checksum_manifest_signature(checksum_path, sig_path, secret)
        if args.policy.exists():
            policy_data = json.loads(args.policy.read_text(encoding="utf-8"))
            verify_policy_bundle(policy_data, secret)
        print("OK: model checksum manifest and policy signatures verified")
        return

    signed_manifest = sign_checksum_manifest(checksum_path, secret)
    sig_path.write_text(json.dumps(signed_manifest, indent=2) + "\n", encoding="utf-8")

    if args.policy.exists():
        policy_data = json.loads(args.policy.read_text(encoding="utf-8"))
        signed_policy = sign_payload(policy_data, secret)
        args.policy.write_text(json.dumps(signed_policy, indent=2) + "\n", encoding="utf-8")

    print(f"Signed {sig_path} cleanly")


if __name__ == "__main__":
    main()
