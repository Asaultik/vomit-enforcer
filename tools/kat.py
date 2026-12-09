#!/usr/bin/env python3
"""Independent reference implementation of vomit-core's derivations, using the
Python `cryptography` package. Prints the known-answer vectors the Rust tests
pin, so the two implementations check each other.

    pip install "cryptography>=44"
    python3 tools/kat.py           # print the vectors
    python3 tools/kat.py --check   # assert they match the ones the Rust tests pin
"""
import sys
import hmac
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id


def hkdf32(ikm: bytes, info: bytes) -> bytes:
    prk = hmac.new(bytes(32), ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\x01", hashlib.sha256).digest()


def pin_bytes(pin) -> bytes:
    return bytes([len(pin)]) + b"".join(v.to_bytes(2, "big") for v in pin)


def stretch(pin, salt: bytes, blocks: int, passes: int) -> bytes:
    return Argon2id(salt=salt, length=32, iterations=passes, lanes=1, memory_cost=blocks).derive(pin_bytes(pin))


def seal_pin(pin, salt, ctr, seed, blocks, passes) -> bytes:
    k = stretch(pin, salt, blocks, passes)
    nonce = ctr.to_bytes(4, "little") + bytes(8)
    return ChaCha20Poly1305(k).encrypt(nonce, seed, b"vomit-enforcer/v2/pin")


# The same values the Rust tests pin. Changing one side without the other fails CI.
EXPECTED = {
    "argon2id": "3a51519ab8af15a8436ba94ce8f8fccede5ed1e037e814ee8f143a3dddf14203",
    "pin seal": "b9a32aaa267fa64b57ed0b03ca2fdc762758727a9c8252f5277991b95240141d4954587cb96e58f804782e29d4128eed",
}


if __name__ == "__main__":
    got = {
        "argon2id": stretch([100, 64, 116], b"\x01" * 16, 8, 1).hex(),
        "pin seal": seal_pin([5, 5], b"\x02" * 16, 1, b"\x02" * 32, 8, 1).hex(),
    }
    for name, value in got.items():
        print(f"{name}: {value}")
    if "--check" in sys.argv:
        bad = [n for n in got if got[n] != EXPECTED[n]]
        if bad:
            sys.exit(f"MISMATCH: {', '.join(bad)}")
        print("all vectors match")
