#!/usr/bin/env python3
"""Sign, check and test signed known-threats lists for The Nex (sprint F7).

    python -I scripts/sign_hash_list.py --keygen --private-key PATH_OUTSIDE_REPO
    python -I scripts/sign_hash_list.py --sign known_bad.bin --private-key PATH --out list.nexlist
    python -I scripts/sign_hash_list.py --verify list.nexlist --public-key HEX_OR_FILE
    python -I scripts/sign_hash_list.py --self-test

Signed file (what `the-nex --import-list FILE` accepts), see crates/the-nex-core/src/list_signing.rs:
    0    8 bytes   magic b"NEXKBS\\x01\\x00"
    8    64 bytes  Ed25519 signature over DOMAIN + the list's 56-byte header
    72   the list, exactly as scripts/fetch_hash_list.py builds it (known_bad.bin)
The header holds the entry count, the created time and the SHA-256 of the body, and the product
checks the length and that checksum, so signing the header covers the whole list.

The private key is a file holding 64 hex digits (the Ed25519 seed). It must live OUTSIDE this
repository; the script refuses a path inside it. The product's built-in public key is
crates/the-nex-core/list_signing.pub (committed as `none`, so every list is refused until the
publisher makes a key pair with --keygen and puts the printed public key there).

Ed25519: uses the `cryptography` package when it is installed; otherwise the RFC 8032 reference
algorithm below, which --self-test checks against the RFC's own test vectors. The fallback is not
constant-time; sign on your own offline machine. This script makes no network request.
"""

import argparse
import hashlib
import importlib.util
import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SIGNED_MAGIC = b"NEXKBS\x01\x00"
DOMAIN = b"the-nex known-threats list v1\x00"
LIST_HEADER = 56
SIGNED_HEADER = 8 + 64
MAX_SIGNED_BYTES = 64 * 1024 * 1024
PUBLIC_KEY_FILE = ROOT / "crates" / "the-nex-core" / "list_signing.pub"
# TEST ONLY: the throw-away seed the Rust tests use (crates/the-nex-core/src/list_signing.rs).
# The product never accepts its public key; never sign a real list with it.
TEST_ONLY_SEED = bytes([0x42]) * 32


def _load_list_tools():
    """scripts/fetch_hash_list.py by path (python -I does not put the script folder on sys.path)."""
    spec = importlib.util.spec_from_file_location("fetch_hash_list", Path(__file__).with_name("fetch_hash_list.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LIST = _load_list_tools()

# ------------------------------------------------------------------ Ed25519 (RFC 8032)

_P = 2 ** 255 - 19
_Q = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x):
    return pow(x, _P - 2, _P)


_D = -121665 * _inv(121666) % _P
_SQRT_M1 = pow(2, (_P - 1) // 4, _P)


def _add(a, b):
    x1, y1, z1, t1 = a
    x2, y2, z2, t2 = b
    pa = (y1 - x1) * (y2 - x2) % _P
    pb = (y1 + x1) * (y2 + x2) % _P
    pc = 2 * t1 * t2 * _D % _P
    pd = 2 * z1 * z2 % _P
    e, f, g, h = pb - pa, pd - pc, pd + pc, pb + pa
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _mul(s, point):
    result = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            result = _add(result, point)
        point = _add(point, point)
        s >>= 1
    return result


def _equal(a, b):
    return (a[0] * b[2] - b[0] * a[2]) % _P == 0 and (a[1] * b[2] - b[1] * a[2]) % _P == 0


def _recover_x(y, sign):
    if y >= _P:
        return None
    x2 = (y * y - 1) * _inv(_D * y * y + 1)
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_P + 3) // 8, _P)
    if (x * x - x2) % _P != 0:
        x = x * _SQRT_M1 % _P
    if (x * x - x2) % _P != 0:
        return None
    if (x & 1) != sign:
        x = _P - x
    return x


_GY = 4 * _inv(5) % _P
_GX = _recover_x(_GY, 0)
_G = (_GX, _GY, 1, _GX * _GY % _P)


def _compress(point):
    zinv = _inv(point[2])
    x = point[0] * zinv % _P
    y = point[1] * zinv % _P
    return int.to_bytes(y | ((x & 1) << 255), 32, "little")


def _decompress(data):
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _P)


def _h(data):
    return int.from_bytes(hashlib.sha512(data).digest(), "little") % _Q


def _expand(seed):
    digest = hashlib.sha512(seed).digest()
    a = int.from_bytes(digest[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, digest[32:]


def ref_public(seed):
    return _compress(_mul(_expand(seed)[0], _G))


def ref_sign(seed, message):
    a, prefix = _expand(seed)
    public = _compress(_mul(a, _G))
    r = _h(prefix + message)
    big_r = _compress(_mul(r, _G))
    s = (r + _h(big_r + public + message) * a) % _Q
    return big_r + int.to_bytes(s, 32, "little")


def ref_verify(public, message, signature):
    if len(public) != 32 or len(signature) != 64:
        return False
    point_a = _decompress(public)
    point_r = _decompress(signature[:32])
    if point_a is None or point_r is None:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _Q:
        return False
    h = _h(signature[:32] + public + message)
    return _equal(_mul(s, _G), _add(point_r, _mul(h, point_a)))


def _cryptography():
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: PLC0415
        return ed25519
    except ImportError:
        return None


def public_key(seed):
    lib = _cryptography()
    if lib is None:
        return ref_public(seed)
    from cryptography.hazmat.primitives import serialization  # noqa: PLC0415
    return lib.Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def sign_bytes(seed, message):
    lib = _cryptography()
    if lib is None:
        return ref_sign(seed, message)
    return lib.Ed25519PrivateKey.from_private_bytes(seed).sign(message)


# ------------------------------------------------------------------ signed lists


def signed_message(list_bytes):
    return DOMAIN + list_bytes[:LIST_HEADER]


def make_signed(list_bytes, seed):
    """The signed file for a list that passes every check of fetch_hash_list.parse."""
    LIST.parse(list_bytes)
    return SIGNED_MAGIC + sign_bytes(seed, signed_message(list_bytes)) + list_bytes


def check_signed(data, public):
    """(count, created, sha256) of a signed list, or ValueError(reason) - the product's checks."""
    if len(data) > MAX_SIGNED_BYTES:
        raise ValueError("too large to be a threat list")
    if len(data) < SIGNED_HEADER + LIST_HEADER or data[:8] != SIGNED_MAGIC:
        raise ValueError("not a signed threat list file, or it is cut short")
    list_bytes = data[SIGNED_HEADER:]
    parsed = LIST.parse(list_bytes)
    if not ref_verify(public, signed_message(list_bytes), data[8:SIGNED_HEADER]):
        raise ValueError("the signature does not match this key, or the list was changed after signing")
    return parsed


def inside_repo(path):
    try:
        Path(path).resolve().relative_to(ROOT)
        return True
    except ValueError:
        return False


def read_seed(path):
    if inside_repo(path):
        raise ValueError(f"{path} is inside the repository; keep the private key elsewhere")
    text = Path(path).read_text(encoding="ascii").strip()
    if len(text) != 64 or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise ValueError("the private key file must hold exactly 64 hex digits")
    seed = bytes.fromhex(text)
    if seed == TEST_ONLY_SEED:
        raise ValueError("that is the test-only key; it can never sign a real list")
    return seed


def read_public(text_or_path):
    text = text_or_path
    if len(text_or_path) != 64 and Path(text_or_path).is_file():
        text = Path(text_or_path).read_text(encoding="ascii")
    text = text.strip()
    if len(text) != 64 or any(c not in "0123456789abcdefABCDEF" for c in text):
        raise ValueError("a public key is 64 hex digits (the committed placeholder `none` is not a key)")
    return bytes.fromhex(text)


# ------------------------------------------------------------------ self-test

# RFC 8032 section 7.1, tests 1 and 2: (secret, public, message, signature).
RFC_VECTORS = [
    ("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
     "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "",
     "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
    ("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
     "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72",
     "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
]


def self_test():
    for secret, public, message, signature in RFC_VECTORS:
        seed, msg = bytes.fromhex(secret), bytes.fromhex(message)
        assert ref_public(seed).hex() == public, "RFC 8032 public key"
        assert ref_sign(seed, msg).hex() == signature, "RFC 8032 signature"
        assert ref_verify(bytes.fromhex(public), msg, bytes.fromhex(signature))
        assert not ref_verify(bytes.fromhex(public), msg + b"x", bytes.fromhex(signature))
        if _cryptography() is not None:
            assert sign_bytes(seed, msg).hex() == signature, "cryptography package agrees"

    test_public = ref_public(TEST_ONLY_SEED)
    stand_in = hashlib.sha256(b"harmless stand-in file listed.txt").digest()
    good = LIST.build([LIST.prefix(stand_in)], 1_795_000_000)
    signed = make_signed(good, TEST_ONLY_SEED)
    assert check_signed(signed, test_public)[0] == 1

    def refused(data, why):
        try:
            check_signed(data, test_public)
        except ValueError:
            return
        raise AssertionError(f"accepted: {why}")

    flipped = bytearray(signed)
    flipped[-1] ^= 1
    refused(bytes(flipped), "flipped body bit")
    other = LIST.build([LIST.prefix(hashlib.sha256(b"other").digest())], 1_795_000_000)
    refused(signed[:SIGNED_HEADER] + other, "another list under a copied signature")
    refused(SIGNED_MAGIC + ref_sign(bytes([0x17]) * 32, signed_message(good)) + good, "signed by someone else")
    refused(signed[:-1], "cut short by a byte")
    refused(signed[:40], "cut inside the signature")
    refused(good, "plain list, no signature")
    refused(b"", "empty")
    refused(b"\xff" * 300, "random bytes")
    refused(b"\0" * (MAX_SIGNED_BYTES + 1), "too large")

    for bad in ["none", "", "zz" * 32, "ab" * 31]:
        try:
            read_public(bad)
        except ValueError:
            continue
        raise AssertionError(f"accepted public key {bad!r}")
    assert inside_repo(ROOT / "anything.key") and not inside_repo(ROOT.parent / "elsewhere.key")
    assert PUBLIC_KEY_FILE.read_text(encoding="ascii").strip() != test_public.hex(), "test key built in"
    print("self-test passed (RFC 8032 vectors, sign/verify, tampered/truncated/foreign/oversized refused)")


# ------------------------------------------------------------------ main


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--keygen", action="store_true", help="make a new key pair (private key file must not exist)")
    mode.add_argument("--sign", metavar="LIST", help="sign a known_bad.bin list")
    mode.add_argument("--verify", metavar="SIGNED", help="check a signed list against a public key")
    mode.add_argument("--self-test", action="store_true", help="run built-in checks; touches no files")
    parser.add_argument("--private-key", metavar="PATH", help="private key file, outside the repository")
    parser.add_argument("--public-key", metavar="HEX_OR_FILE", help="public key (64 hex digits) or a file holding it")
    parser.add_argument("--out", metavar="PATH", help="where --sign writes the signed list")
    args = parser.parse_args()

    try:
        if args.self_test:
            self_test()
        elif args.keygen:
            if not args.private_key:
                parser.error("--keygen needs --private-key PATH")
            path = Path(args.private_key)
            if inside_repo(path):
                raise ValueError("the private key must live outside the repository")
            seed = os.urandom(32)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w", encoding="ascii") as handle:
                handle.write(seed.hex() + "\n")
            print(f"private key written to {path} (keep it secret, offline, and backed up)")
            print(f"public key: {public_key(seed).hex()}")
            print(f"to build it into the product, put that line in {PUBLIC_KEY_FILE.relative_to(ROOT)}")
        elif args.sign:
            if not (args.private_key and args.out):
                parser.error("--sign needs --private-key and --out")
            seed = read_seed(args.private_key)
            data = make_signed(Path(args.sign).read_bytes(), seed)
            check_signed(data, public_key(seed))
            Path(args.out).write_bytes(data)
            count, created, _ = LIST.parse(data[SIGNED_HEADER:])
            print(f"signed {count} entries (created {LIST.iso(created)}) -> {args.out}")
        else:
            if not args.public_key:
                parser.error("--verify needs --public-key")
            count, created, digest = check_signed(Path(args.verify).read_bytes(), read_public(args.public_key))
            print(f"good signature: {count} entries, created {LIST.iso(created)}, body sha256 {digest}")
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
