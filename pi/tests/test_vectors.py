#!/usr/bin/env python3
"""Check proto.py against fixed vectors. Expected values were computed with the openssl CLI."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "link"))
import proto

# public dummy keys, for tests only
PAIR = bytes(range(0, 32))
LUKS = bytes(range(32, 64))
PN = bytes.fromhex("1122334455667788")
EN = bytes.fromhex("99aabbccddeeff00")
WRAPPED = "4e18ef787996e19e1f3776264c5d9675680f2ffe3cc7ac21af3f1fb0f24f984f"

# body -> expected HMAC
VECTORS = [
    ("PONG:0102030405060708:OK:192.0.2.10:198.51.100.10:12:931:23:41:52:2048:0",
     "6fe7c2ce40d1b528c418754f833d55e0bed8774e834f01cfc5e5a208bad0d638"),
    ("PONG:0102030405060708:BOOT:::::::::",
     "f06dd650fd0d66681e6334d1ca926ef417310b84b107272dfb9e0eb7431d34ac"),
    ("ALERT:a1a2a3a4a5a6a7a8:USB",
     "7fc41e522242a64c4212ec195b372c4ae0296d565f8c94f98fa1e196b43d7114"),
    ("HALT:a1b2c3d4e5f60718:QUAR",
     "ff04f2ce5aaabdce3c9760169e43377cac6d5bc056b9a2f073535bd43ca9824f"),
    ("HELLO:1122334455667788",
     "eea1545deb939a3bd9fa233bcc72e3a7fc1529aab85b57e2780a0794e3587b61"),
    ("UNLOCK:1122334455667788:99aabbccddeeff00:4e18ef787996e19e1f3776264c5d9675680f2ffe3cc7ac21af3f1fb0f24f984f",
     "84ef521d138faa7a58e84972a7cf4c452abe609283bcb213fc63a92925d00612"),
    ("PING:0102030405060708",
     "6c0bfdef14fdeb1816b9fa4dd8e763d9eed5d9eb0865a9716c80fa335693bc30"),
    ("HALT:a1b2c3d4e5f60718:MAINT",
     "0d500aa72afb438fb807b9f4e08d65d7402f42b0965860f2cd3607bcea74b49e"),
    ("HALTED:a1b2c3d4e5f60718",
     "2bfebfc5a8d2dad401a35e93f9d4326601767a199f02ab26a0e1fe63c48c1eaa"),
]

results = []


def check(name, ok):
    results.append(ok)
    print(f"  {'PASS' if ok else 'FAIL'}  {name}")


for body, expected in VECTORS:
    frame = f"{body}*{expected}\n".encode()
    check(f"frame {body.split(':')[0]}", proto.make_frame(PAIR, body) == frame)
    check(f"parse {body.split(':')[0]}", proto.parse_frame(PAIR, frame) == body)

ct = proto.wrap_key(PAIR, PN, EN, LUKS)
check("key wrap", ct.hex() == WRAPPED)
check("key unwrap", proto.unwrap_key(PAIR, PN, EN, ct) == LUKS)

good = proto.make_frame(PAIR, VECTORS[0][0])
check("reject changed body", proto.parse_frame(PAIR, b"X" + good[1:]) is None)
check("reject wrong key", proto.parse_frame(LUKS, good) is None)
cache = proto.NonceCache()
check("reject repeated nonce", not cache.seen("aa") and cache.seen("aa"))

print("RESULT:", "ALL PASS" if all(results) else "FAILURES PRESENT")
sys.exit(0 if all(results) else 1)
