#!/usr/bin/env python3
"""Make or check the golden vectors of the offline wallet without any code of this repository.

    python3 scripts/offline-wallet-golden.py check   # exit 1 if a stored value is another one
    python3 scripts/offline-wallet-golden.py write

From 24 public words this derives the private seeds with Python's hashlib and hmac, and the
public keys and signatures with the `openssl` command (3.5 or later; OPENSSL names another
one). The wallet signs with fresh randomness; here, and in the test that reads the file, the
randomness is the bytes 0, 1, 2 and so on, so that a signature has one value.

Two kinds of value are taken from the file as they are, because only the wallet makes them:
the address and the hash of each request. Never use these words for funds.
"""

import base64
import hashlib
import hmac
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

FIXTURE = (
    Path(__file__).resolve().parent.parent
    / "tosctl/src/node-control/commands/tests/fixtures/owner-orders/golden-wallets.json"
)
OPENSSL = os.environ.get("OPENSSL", "openssl")
RESCUE = "SLH-DSA-SHA2-128s"
# Algorithm of the daily key: size of its public key, context of each role's signatures.
PROFILES = {
    "ML-DSA-44": (1312, "TOS-QSP-MLDSA44-v1", "TOS-QSP-SLH128S-v1"),
    "ML-DSA-65": (1952, "TOS-QSP-MLDSA65-v3", "TOS-QSP-SLH128S-v3"),
    "ML-DSA-87": (2592, "TOS-QSP-MLDSA87-v2", "TOS-QSP-SLH128S-v2"),
}


def openssl(*args):
    return subprocess.run([OPENSSL, *map(str, args)], check=True, capture_output=True).stdout


def master_of(words):
    source = hmac.new(words.encode(), b"", hashlib.sha512).digest()
    check = hashlib.pbkdf2_hmac("sha512", source, b"TOS seed version", 100_000 // 256)
    if check[0] != 0:
        raise SystemExit("the words are no mnemonic of this wallet")
    return hashlib.pbkdf2_hmac("sha512", source, b"TOS default seed", 100_000)[:32]


def seed_of(master, algorithm, identity, size):
    """HKDF-SHA256 with the whole public context in its info."""
    label = algorithm.encode()
    info = bytes([1, len(label)]) + label + bytes.fromhex(identity["namespace"])
    info += identity["global_id"].to_bytes(4, "big", signed=True)
    info += identity["wallet_id"].to_bytes(4, "big") + bytes(4)
    key = hmac.new(b"TOS-WALLET-DUALROOT-KDF-v1", master, hashlib.sha256).digest()
    out, block = b"", b""
    while len(out) < size:
        block = hmac.new(key, block + info + bytes([len(out) // 32 + 1]), hashlib.sha256).digest()
        out += block
    return out[:size]


def key_pair(directory, algorithm, seed, size):
    private = directory / f"{algorithm}.pem"
    openssl(
        "genpkey", "-algorithm", algorithm, "-pkeyopt", f"hexseed:{seed.hex()}", "-out", private
    )
    public = openssl("pkey", "-in", private, "-pubout", "-outform", "DER")
    return private, public[-size:]


def sign(directory, private, context, request_hash, randomness):
    message = directory / "message"
    message.write_bytes(bytes.fromhex(request_hash))
    options = (f"context-string:{context}", f"hextest-entropy:{bytes(range(randomness)).hex()}")
    return openssl(
        "pkeyutl", "-sign", "-rawin", "-inkey", private, "-in", message,
        *(word for option in options for word in ("-pkeyopt", option)),
    )  # fmt: skip


def computed(golden):
    golden = json.loads(json.dumps(golden))
    master = master_of(golden["words"])
    golden["master"] = master.hex()
    for wallet in golden["wallets"]:
        algorithm, identity = wallet["algorithm"], wallet["identity"]
        size, *contexts = PROFILES[algorithm]
        with tempfile.TemporaryDirectory() as scratch:
            directory = Path(scratch)
            daily_seed = seed_of(master, algorithm, identity, 32)
            rescue_seed = seed_of(master, RESCUE, identity, 48)
            daily, daily_public = key_pair(directory, algorithm, daily_seed, size)
            rescue, rescue_public = key_pair(directory, RESCUE, rescue_seed, 32)
            wallet["daily_seed"], wallet["rescue_seed"] = daily_seed.hex(), rescue_seed.hex()
            identity["primary_key"] = daily_public.hex()
            identity["rescue_key"] = rescue_public.hex()
            for role, private, context, randomness in (
                ("daily", daily, contexts[0], 32),
                ("rescue", rescue, contexts[1], 16),
            ):
                signed = wallet[role]
                signature = sign(directory, private, context, signed["request_hash"], randomness)
                signed["signature"] = base64.b64encode(signature).decode()
    return golden


def main():
    if sys.argv[1:] not in (["check"], ["write"]):
        raise SystemExit(__doc__)
    stored = json.loads(FIXTURE.read_text())
    golden = computed(stored)
    if sys.argv[1] == "write":
        FIXTURE.write_text(json.dumps(golden, indent=2) + "\n")
    elif golden != stored:
        raise SystemExit("a stored value differs from the computed one")
    print(f"{len(golden['wallets'])} wallets")


if __name__ == "__main__":
    main()
