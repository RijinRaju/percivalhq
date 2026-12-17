"""Generate the Ed25519 key pair that signs Percival licence tokens. Run once, on your own machine.

    uv run --with cryptography python scripts/make_license_keys.py

It prints the PUBLIC key to paste into PUBLIC_KEY_B64 in src/percivalhq/licensing.py, and writes the
PRIVATE key to a file outside this repo. Store the private key only in the licence server's secret
settings (for example a Cloudflare Worker secret). Never commit it.
"""

import base64
import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def main() -> int:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else Path.home() / "percival-license-signing.b64")
    if out.exists():
        print(f"{out} already exists; refusing to overwrite it.")
        return 1
    key = Ed25519PrivateKey.generate()
    private_raw = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    public_raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as handle:
        handle.write(b64(private_raw) + "\n")
    print(f"Private key written to {out} (keep it secret, never commit it).")
    print(f"Public key for licensing.py:\nPUBLIC_KEY_B64 = \"{b64(public_raw)}\"")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
