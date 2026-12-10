"""Length-prefix and minimal Payment size. No liboqs and no key material."""

from __future__ import annotations

import unittest

from xrpl_payment_estimate import (
    ED25519_SIGNATURE_BYTES,
    ED25519_XRPL_PUBLIC_KEY_BYTES,
    FIXED_PAYMENT_BYTES,
    OPTIONAL_FIELD_BYTES,
    REQUIRED_FIELD_BYTES,
    encode_vl_length,
    estimate_minimal_payment_bytes,
    ratio_vs_ed25519,
    vl_prefix_len,
    xrpl_ed25519_public_key_bytes,
)


class TestVlPrefix(unittest.TestCase):
    def test_known_boundary_vectors(self) -> None:
        cases = {
            0: b"\x00",
            1: b"\x01",
            192: b"\xc0",
            193: b"\xc1\x00",
            12480: b"\xf0\xff",
            12481: b"\xf1\x00\x00",
            918744: b"\xfe\xd4\x17",
        }
        for length, expected in cases.items():
            with self.subTest(length=length):
                self.assertEqual(encode_vl_length(length), expected)
                self.assertEqual(vl_prefix_len(length), len(expected))

    def test_literature_lengths_use_expected_prefix_width(self) -> None:
        one_byte = (32, 33, 64)
        two_byte = {
            666: bytes((194, 217)),
            897: bytes((195, 192)),
            1312: bytes((197, 95)),
            2420: bytes((201, 179)),
            7856: bytes((222, 239)),
        }
        for length in one_byte:
            self.assertEqual(vl_prefix_len(length), 1)
        for length, expected in two_byte.items():
            self.assertEqual(encode_vl_length(length), expected)

    def test_rejects_negative_and_overflow(self) -> None:
        with self.assertRaises(ValueError):
            encode_vl_length(-1)
        with self.assertRaises(ValueError):
            encode_vl_length(918745)

    def test_prefix_growth_adds_a_byte_at_the_192_boundary(self) -> None:
        at_192 = estimate_minimal_payment_bytes(192, 64)
        at_193 = estimate_minimal_payment_bytes(193, 64)
        self.assertEqual(at_193 - at_192, 2)


class TestMinimalPayment(unittest.TestCase):
    def test_required_fields_sum_to_70(self) -> None:
        self.assertEqual(REQUIRED_FIELD_BYTES["TransactionType"], 3)
        self.assertEqual(REQUIRED_FIELD_BYTES["Sequence"], 5)
        self.assertEqual(REQUIRED_FIELD_BYTES["Fee"], 9)
        self.assertEqual(REQUIRED_FIELD_BYTES["Account"], 22)
        self.assertEqual(REQUIRED_FIELD_BYTES["Destination"], 22)
        self.assertEqual(REQUIRED_FIELD_BYTES["Amount"], 9)
        self.assertEqual(FIXED_PAYMENT_BYTES, 70)
        self.assertEqual(sum(OPTIONAL_FIELD_BYTES.values()), 11)

    def test_ed25519_minimum_is_171_and_wallet_fields_reach_182(self) -> None:
        minimum = estimate_minimal_payment_bytes(
            ED25519_XRPL_PUBLIC_KEY_BYTES,
            ED25519_SIGNATURE_BYTES,
        )
        self.assertEqual(minimum, 171)
        self.assertEqual(minimum + sum(OPTIONAL_FIELD_BYTES.values()), 182)

    def test_literature_sizes_are_estimates_not_measurements(self) -> None:
        # Published sizes used only to lock the formula. Stage 3 fills the CSV
        # from measured lengths, including Falcon's variable signature median.
        cases = (
            (33, 64, 171),  # ed25519 XRPL key and signature
            (897, 666, 1639),  # Falcon-512 typical signature
            (1312, 2420, 3808),  # ML-DSA-44
            (32, 7856, 7963),  # SLH-DSA-SHA2-128s
        )
        for public_key, signature, total in cases:
            with self.subTest(public_key=public_key, signature=signature):
                self.assertEqual(
                    estimate_minimal_payment_bytes(public_key, signature),
                    total,
                )

    def test_ratio_against_ed25519_baseline(self) -> None:
        baseline = estimate_minimal_payment_bytes(33, 64)
        self.assertEqual(ratio_vs_ed25519(baseline, baseline), 1.0)
        larger = estimate_minimal_payment_bytes(1312, 2420)
        self.assertAlmostEqual(ratio_vs_ed25519(larger, baseline), larger / baseline)
        with self.assertRaises(ValueError):
            ratio_vs_ed25519(larger, 0)

    def test_rejects_negative_lengths(self) -> None:
        with self.assertRaises(ValueError):
            estimate_minimal_payment_bytes(-1, 64)

    def test_ed25519_wire_key_is_raw_key_plus_prefix_byte(self) -> None:
        self.assertEqual(xrpl_ed25519_public_key_bytes(32), 33)
        with self.assertRaises(ValueError):
            xrpl_ed25519_public_key_bytes(33)
        with self.assertRaises(ValueError):
            xrpl_ed25519_public_key_bytes(31)


if __name__ == "__main__":
    unittest.main()
