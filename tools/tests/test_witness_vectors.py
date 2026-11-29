"""Independent byte-level v1 witness vectors and strict arithmetic checks.

This module intentionally uses only struct/hashlib and does not import the C++
protocol, policy loader, or authority bucket implementation.
"""
from __future__ import annotations

import hashlib
import struct
import unittest

SCALE = 1_000_000_000
U64_MAX = (1 << 64) - 1
DOMAIN = bytes([1]) * 16
EPOCH = bytes([2]) * 16
AUTHORITY = bytes([3]) * 16
POLICY = bytes([4]) * 32
TENANT = b"tenant-a"
ATTEMPT = bytes([5]) * 16
OPERATION = b"read"


def u8(value: int) -> bytes:
    return struct.pack(">B", value)


def u32(value: int) -> bytes:
    return struct.pack(">I", value)


def u64(value: int) -> bytes:
    return struct.pack(">Q", value)


def text(value: bytes) -> bytes:
    if not (1 <= len(value) <= 128) or any(c < 0x21 or c > 0x7e for c in value):
        raise ValueError("test vector text must be printable ASCII")
    return u32(len(value)) + value


def state_image(epoch: bytes, policy: bytes, tenant: bytes, version: int,
                balance: int, last_refill_ns: int) -> bytes:
    return (b"RGWITNESS-STATE-V1\0" + u32(1) + epoch + policy + text(tenant) +
            u64(version) + u64(balance) + u64(last_refill_ns))


def state_hash(*args: object) -> bytes:
    return hashlib.sha256(state_image(*args)).digest()  # type: ignore[arg-type]


def request_preimage(epoch: bytes, tenant: bytes, version: int, attempt: bytes,
                     operation: bytes, cost: int, policy: bytes, previous: bytes) -> bytes:
    return (b"RGWITNESS-REQUEST-V1\0" + u32(1) + u32(1) + epoch + text(tenant) +
            u64(version) + attempt + text(operation) + u64(cost) + policy + previous)


def commit_payload(*, epoch: bytes, tenant: bytes, version: int, fingerprint: bytes,
                   attempt: bytes, operation: bytes, cost: int, policy: bytes,
                   previous: bytes, commit_ns: int, old_balance: int, old_ns: int,
                   new_balance: int, new_ns: int, outcome: int,
                   retry_ns: int | None, new_hash: bytes) -> bytes:
    result = (epoch + text(tenant) + u64(version) + fingerprint + u32(1) + attempt +
              text(operation) + u64(cost) + policy + previous + u64(commit_ns) +
              u64(old_balance) + u64(old_ns) + u64(new_balance) + u64(new_ns) +
              u32(outcome) + u8(0 if retry_ns is None else 1))
    if retry_ns is not None:
        result += u64(retry_ns)
    return result + new_hash


def encode_record(payload: bytes, index: int, previous: bytes) -> tuple[bytes, bytes, bytes]:
    payload_hash = hashlib.sha256(b"RGWITNESS-PAYLOAD-V1\0" + payload).digest()
    length = 4 + 8 + 32 + 4 + len(payload) + 32 + 32
    prefix = (b"RGWITNESS-JOURNAL-V1\0" + u32(length) + u32(1) + u64(index) +
              previous + u32(len(payload)) + payload + payload_hash)
    record_hash = hashlib.sha256(prefix).digest()
    return prefix + record_hash, payload_hash, record_hash


def encode_header(domain: bytes, epoch: bytes, authority: bytes, policy: bytes,
                  genesis_ns: int, genesis_root: bytes) -> tuple[bytes, bytes]:
    prefix = (b"RGWITNESS-FILE-V1\0" + u32(156) + u32(1) + domain + epoch +
              authority + policy + u64(genesis_ns) + genesis_root)
    header_hash = hashlib.sha256(b"RGWITNESS-FILEHEADER-V1\0" + prefix).digest()
    return prefix + header_hash, header_hash


def allow_vector() -> dict[str, bytes]:
    # Capacity is 2 units. At t=150, the 50 ns refill saturates at capacity;
    # cost 1 unit leaves 1 unit. Genesis is at t=100.
    before = state_image(EPOCH, POLICY, TENANT, 0, 2 * SCALE, 100)
    previous = hashlib.sha256(before).digest()
    request = request_preimage(EPOCH, TENANT, 1, ATTEMPT, OPERATION, 1, POLICY, previous)
    fingerprint = hashlib.sha256(request).digest()
    after = state_image(EPOCH, POLICY, TENANT, 1, SCALE, 150)
    new_hash = hashlib.sha256(after).digest()
    payload = commit_payload(epoch=EPOCH, tenant=TENANT, version=1,
        fingerprint=fingerprint, attempt=ATTEMPT, operation=OPERATION, cost=1,
        policy=POLICY, previous=previous, commit_ns=150, old_balance=2*SCALE,
        old_ns=100, new_balance=SCALE, new_ns=150, outcome=1, retry_ns=None,
        new_hash=new_hash)
    record, payload_hash, record_hash = encode_record(payload, 1, bytes(32))
    genesis_root = hashlib.sha256(b"RGWITNESS-GENESIS-V1\0" + u32(1) + previous).digest()
    header, header_hash = encode_header(DOMAIN, EPOCH, AUTHORITY, POLICY, 100, genesis_root)
    return {"state": before, "state_hash": previous, "request_preimage": request,
            "fingerprint": fingerprint, "payload": payload, "payload_hash": payload_hash,
            "record": record, "record_hash": record_hash, "header": header,
            "header_hash": header_hash}


def limited_vector_retry() -> int:
    # Rate=2 units/s, available=250 subunits, requested=1 unit.
    deficit = SCALE - 250
    return (deficit + 2 - 1) // 2


def refill(balance: int, capacity_units: int, rate_units_per_sec: int,
           elapsed_ns: int) -> int:
    # Python integers deliberately provide an independent unbounded intermediate.
    return min(capacity_units * SCALE, balance + rate_units_per_sec * elapsed_ns)


class WitnessIndependentVectors(unittest.TestCase):
    def test_domain_separator_lengths(self) -> None:
        self.assertEqual(len(b"RGWITNESS-STATE-V1\0"), 19)
        self.assertEqual(len(b"RGWITNESS-REQUEST-V1\0"), 21)
        self.assertEqual(len(b"RGWITNESS-PAYLOAD-V1\0"), 21)
        self.assertEqual(len(b"RGWITNESS-JOURNAL-V1\0"), 21)
        self.assertEqual(len(b"RGWITNESS-FILE-V1\0"), 18)
        self.assertEqual(len(b"RGWITNESS-FILEHEADER-V1\0"), 24)
        self.assertEqual(len(b"RGWITNESS-GENESIS-V1\0"), 21)

    def test_allow_state_request_payload_record_and_header_goldens(self) -> None:
        v = allow_vector()
        self.assertEqual(len(v["state"]), 107)
        self.assertEqual(v["state_hash"].hex(), "b037cf96078291bcce614b83e8535a862172e3953510870a39fc541ac17736dd")
        self.assertEqual(len(v["request_preimage"]), 161)
        self.assertEqual(v["fingerprint"].hex(), "ca9cc0dca9edd648359d6e6ee30127ba719380a5d0ffaa398dab3dcda88e244b")
        self.assertEqual(len(v["payload"]), 245)
        self.assertEqual(v["payload_hash"].hex(), "da477d6ae69ceedc00cc24903fbe5a8a10283bc877b8c35826040d1d05677d47")
        self.assertEqual(len(v["record"]), 382)
        self.assertEqual(v["record_hash"].hex(), "9976985741398da2fe31d6b7403745ffa5ca477609109be12f3bca41e04cbd03")
        self.assertEqual(len(v["header"]), 178)
        self.assertEqual(v["header_hash"].hex(), "e76a963225b41d5e3791b14d67d74f6742890405f617ac4b65f09270875e48bc")
        # Header length and genesis_ns placement are explicit: domain, length,
        # schema, ids, policy, genesis time, genesis root, hash.
        self.assertEqual(v["header"][18:22], u32(156))
        self.assertEqual(v["header"][22:26], u32(1))
        self.assertEqual(v["header"][106:114], u64(100))

    def test_limited_uses_ceiling_retry_and_advances_refill_clock(self) -> None:
        self.assertEqual(limited_vector_retry(), 499_999_875)
        # At insufficient balance the bucket is not debited; the next state uses
        # the commit time, so the following step only refills from that instant.
        self.assertEqual(refill(0, 2, 2, 125), 250)
        self.assertEqual(refill(250, 2, 2, 50), 350)
        self.assertEqual(refill(250, 2, 2, 50), refill(250, 2, 2, 50))

    def test_zero_elapsed_subunit_refill_saturation_and_u64_extreme(self) -> None:
        self.assertEqual(refill(0, 5, 3, 0), 0)
        self.assertEqual(refill(0, 5, 3, 1), 3)
        self.assertEqual(refill(5 * SCALE - 1, 5, 3, 1), 5 * SCALE)
        self.assertEqual(refill(0, 1_000_000_000, 1_000_000_000, U64_MAX),
                         1_000_000_000 * SCALE)

    def test_u64_product_wrap_counterexample_vector(self) -> None:
        elapsed = 18_446_744_074
        exact = 1_000_000_000 * elapsed
        self.assertGreater(exact, U64_MAX)
        wrapped = exact & U64_MAX
        self.assertEqual(wrapped, 290_448_384)
        self.assertLess(wrapped, 1_000_000_000 * SCALE)
        self.assertEqual(refill(0, 1_000_000_000, 1_000_000_000, elapsed),
                         1_000_000_000 * SCALE)

    def test_length_prefixes_are_bytes_and_big_endian(self) -> None:
        self.assertEqual(text(b"tenant-a"), b"\0\0\0\x08tenant-a")
        self.assertEqual(u64(0x0102030405060708), bytes.fromhex("0102030405060708"))


if __name__ == "__main__":
    unittest.main()
