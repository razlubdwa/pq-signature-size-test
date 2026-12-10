"""Benchmark contract: mechanism names, warmup, CSV shape. No liboqs."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

import bench
from xrpl_payment_estimate import estimate_minimal_payment_bytes, ratio_vs_ed25519


def _measurement(**overrides: object) -> bench.Measurement:
    base: dict[str, object] = {
        "algorithm": "ed25519",
        "mechanism": "ed25519",
        "pk_bytes": 32,
        "pk_xrpl_bytes": 33,
        "sig_min_bytes": 64,
        "sig_median_bytes": 64,
        "sig_max_bytes": 64,
        "keygen_median_s": 0.00123456,
        "sign_median_s": 0.0002,
        "verify_median_s": 0.0003,
        "trials": 100,
    }
    base.update(overrides)
    return bench.Measurement(**base)  # type: ignore[arg-type]


class TestConstants(unittest.TestCase):
    def test_warmup_trials_and_message(self) -> None:
        self.assertEqual(bench.WARMUP_ITERATIONS, 3)
        self.assertEqual(bench.TRIAL_COUNT, 100)
        self.assertEqual(bench.BENCH_MESSAGE, bytes(range(32)))

    def test_import_does_not_load_crypto_backends(self) -> None:
        self.assertNotIn("oqs", sys.modules)
        self.assertNotIn("nacl", sys.modules)

    def test_csv_column_names_are_public(self) -> None:
        self.assertEqual(
            bench.CSV_COLUMNS,
            (
                "algorithm",
                "mechanism",
                "pk_bytes",
                "pk_xrpl_bytes",
                "sig_min_bytes",
                "sig_median_bytes",
                "sig_max_bytes",
                "keygen_median_ms",
                "sign_median_ms",
                "verify_median_ms",
                "payment_estimate_bytes",
                "ratio_vs_ed25519",
                "trials",
            ),
        )
        for column in bench.CSV_COLUMNS:
            self.assertIsNone(bench.secret_column_reason(column))


class TestMechanisms(unittest.TestCase):
    def setUp(self) -> None:
        self.enabled = [
            "Falcon-512",
            "ML-DSA-44",
            "SLH_DSA_PURE_SHA2_128S",
        ]

    def test_allow_list_has_no_sphincs_fallback(self) -> None:
        for _algorithm, candidates in bench.PQ_MECHANISM_CANDIDATES:
            for name in candidates:
                self.assertNotIn("SPHINCS", name.upper())

    def test_prefers_falcon_512_when_alias_is_also_enabled(self) -> None:
        resolved = bench.resolve_pq_mechanisms([*self.enabled, "FN-DSA-512", "SPHINCS+-SHA2-128s"])
        self.assertEqual(
            resolved,
            [
                ("Falcon-512", "Falcon-512"),
                ("ML-DSA-44", "ML-DSA-44"),
                ("SLH-DSA-SHA2-128s", "SLH_DSA_PURE_SHA2_128S"),
            ],
        )

    def test_uses_fn_dsa_alias_only_when_falcon_512_is_absent(self) -> None:
        enabled = ["FN-DSA-512", "ML-DSA-44", "SLH_DSA_PURE_SHA2_128S"]
        resolved = bench.resolve_pq_mechanisms(enabled)
        self.assertEqual(resolved[0], ("Falcon-512", "FN-DSA-512"))

    def test_missing_slh_dsa_does_not_substitute_sphincs(self) -> None:
        enabled = ["Falcon-512", "ML-DSA-44", "SPHINCS+-SHA2-128s", "SPHINCS+-SHAKE-128s"]
        with self.assertRaises(bench.MechanismNotEnabledError) as caught:
            bench.resolve_pq_mechanisms(enabled)
        message = str(caught.exception)
        self.assertIn("SLH_DSA_PURE_SHA2_128S", message)
        self.assertIn("SPHINCS+-SHA2-128s", message)
        self.assertIn("not accepted", message)

    def test_near_miss_names_do_not_match(self) -> None:
        enabled = ["Falcon-512-ipd", "ML-DSA-44-ipd", "SLH-DSA-SHA2-128s"]
        with self.assertRaises(bench.MechanismNotEnabledError) as caught:
            bench.resolve_pq_mechanisms(enabled)
        self.assertEqual(len(caught.exception.missing), 3)

    def test_empty_enabled_list_names_every_required_mechanism(self) -> None:
        with self.assertRaises(bench.MechanismNotEnabledError) as caught:
            bench.resolve_pq_mechanisms([])
        message = str(caught.exception)
        self.assertIn("Falcon-512|FN-DSA-512", message)
        self.assertIn("ML-DSA-44", message)
        self.assertIn("SLH_DSA_PURE_SHA2_128S", message)
        self.assertIn("(none)", message)


class TestSamplingAndCsv(unittest.TestCase):
    def test_warmup_iterations_are_discarded(self) -> None:
        calls: list[int] = []

        def measure_once() -> bench.Sample:
            calls.append(1)
            observed = len(calls)
            return bench.Sample(32, 64, observed, observed, observed)

        samples = bench.repeat_measurements(measure_once, 3, 100)
        self.assertEqual(len(calls), 103)
        self.assertEqual(len(samples), 100)
        self.assertEqual(samples[0].keygen_s, 4)
        self.assertEqual(samples[-1].keygen_s, 103)

    def test_even_signature_median_is_an_observed_length(self) -> None:
        self.assertEqual(bench.median_high_int([1, 2, 3, 4]), 3)
        self.assertEqual(bench.median_high_int([10, 1, 3]), 3)
        with self.assertRaises(ValueError):
            bench.median_high_int([])

    def test_build_rows_uses_median_signature_not_min_or_max(self) -> None:
        ed25519 = _measurement()
        falcon = _measurement(
            algorithm="Falcon-512",
            mechanism="Falcon-512",
            pk_bytes=897,
            pk_xrpl_bytes=897,
            sig_min_bytes=660,
            sig_median_bytes=666,
            sig_max_bytes=690,
            keygen_median_s=0.01,
            sign_median_s=0.02,
            verify_median_s=0.005,
        )
        rows = bench.build_rows([ed25519, falcon])
        self.assertEqual(rows[0]["payment_estimate_bytes"], "171")
        self.assertEqual(rows[0]["ratio_vs_ed25519"], "1.0000")
        self.assertEqual(rows[0]["keygen_median_ms"], "1.2346")
        self.assertEqual(rows[0]["pk_bytes"], "32")
        self.assertEqual(rows[0]["pk_xrpl_bytes"], "33")
        self.assertEqual(rows[1]["payment_estimate_bytes"], "1639")
        self.assertEqual(rows[1]["sig_median_bytes"], "666")
        self.assertNotEqual(
            rows[1]["payment_estimate_bytes"],
            str(estimate_minimal_payment_bytes(897, 690)),
        )
        self.assertEqual(
            rows[1]["ratio_vs_ed25519"],
            f"{ratio_vs_ed25519(1639, 171):.4f}",
        )
        self.assertEqual(rows[1]["ratio_vs_ed25519"], "9.5848")

    def test_build_rows_requires_ed25519_first(self) -> None:
        falcon = _measurement(algorithm="Falcon-512", mechanism="Falcon-512")
        with self.assertRaises(ValueError):
            bench.build_rows([falcon])
        with self.assertRaises(ValueError):
            bench.build_rows([])

    def test_rejects_secret_column_and_long_hex(self) -> None:
        with self.assertRaises(ValueError):
            bench.assert_public_row({"seed": "00" * 32})
        row = dict(zip(bench.CSV_COLUMNS, ["ed25519"] * len(bench.CSV_COLUMNS), strict=True))
        row["mechanism"] = "ab" * 32
        with self.assertRaises(ValueError):
            bench.assert_public_row(row)

    def test_write_results_is_public_csv_only(self) -> None:
        rows = bench.build_rows(
            [
                _measurement(),
                _measurement(
                    algorithm="ML-DSA-44",
                    mechanism="ML-DSA-44",
                    pk_bytes=1312,
                    pk_xrpl_bytes=1312,
                    sig_min_bytes=2420,
                    sig_median_bytes=2420,
                    sig_max_bytes=2420,
                ),
            ]
        )
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "results.csv"
            bench.write_results(path, rows)
            text = path.read_text(encoding="utf-8")
        self.assertTrue(text.startswith(",".join(bench.CSV_COLUMNS) + "\n"))
        self.assertEqual(text.count("\n"), 3)
        lowered = text.lower()
        self.assertNotIn("seed", lowered)
        self.assertNotIn("secret", lowered)
        self.assertNotIn("private", lowered)
        summary = bench.format_summary(path, rows)
        self.assertIn("wrote ", summary)
        self.assertIn("ML-DSA-44", summary)

    def test_main_rejects_arguments_without_importing_oqs(self) -> None:
        code = bench.main(["--help"])
        self.assertEqual(code, 2)
        self.assertNotIn("oqs", sys.modules)
        self.assertNotIn("nacl", sys.modules)


if __name__ == "__main__":
    unittest.main()
