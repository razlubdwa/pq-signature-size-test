"""Measure ed25519 and three post-quantum signatures. No network.

Keys and signatures stay in process memory. ``results.csv`` stores lengths
and median timings only. Run this only after PyNaCl and liboqs are already
installed; this module does not download or build them.

    python bench.py
"""

from __future__ import annotations

import csv
import statistics
import sys
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from xrpl_payment_estimate import (
    ED25519_SIGNATURE_BYTES,
    estimate_minimal_payment_bytes,
    ratio_vs_ed25519,
    xrpl_ed25519_public_key_bytes,
)

WARMUP_ITERATIONS = 3
TRIAL_COUNT = 100
# Public stand-in for a 32-byte transaction hash. Not a key.
BENCH_MESSAGE = bytes(range(32))

# Exact liboqs names only. Falcon may surface as FN-DSA-512; SPHINCS+ is never
# accepted in place of SLH_DSA_PURE_SHA2_128S.
PQ_MECHANISM_CANDIDATES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Falcon-512", ("Falcon-512", "FN-DSA-512")),
    ("ML-DSA-44", ("ML-DSA-44",)),
    ("SLH-DSA-SHA2-128s", ("SLH_DSA_PURE_SHA2_128S",)),
)

CSV_COLUMNS: tuple[str, ...] = (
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
)

_INT_COLUMNS = frozenset(
    {
        "pk_bytes",
        "pk_xrpl_bytes",
        "sig_min_bytes",
        "sig_median_bytes",
        "sig_max_bytes",
        "payment_estimate_bytes",
        "trials",
    }
)
_DECIMAL_COLUMNS = frozenset(
    {
        "keygen_median_ms",
        "sign_median_ms",
        "verify_median_ms",
        "ratio_vs_ed25519",
    }
)
_SECRET_COLUMN_MARKERS = ("seed", "secret", "private", "privkey", "mnemonic")

RESULTS_PATH = Path(__file__).resolve().parent / "results.csv"

_USAGE = "Usage: python bench.py\nNo arguments. No network. Writes results.csv next to this file."


class MechanismNotEnabledError(RuntimeError):
    """Raised when a required liboqs mechanism name is absent."""

    def __init__(self, missing: Sequence[str], enabled: Sequence[str]) -> None:
        self.missing = tuple(missing)
        self.enabled = tuple(enabled)
        enabled_text = ", ".join(self.enabled) if self.enabled else "(none)"
        message = (
            "Required liboqs signature mechanisms are not enabled: "
            + ", ".join(self.missing)
            + ". SPHINCS+ names are not accepted as substitutes. "
            + f"Enabled mechanisms: {enabled_text}"
        )
        super().__init__(message)


@dataclass(frozen=True)
class Sample:
    pk_bytes: int
    sig_bytes: int
    keygen_s: float
    sign_s: float
    verify_s: float


@dataclass(frozen=True)
class Measurement:
    algorithm: str
    mechanism: str
    pk_bytes: int
    pk_xrpl_bytes: int
    sig_min_bytes: int
    sig_median_bytes: int
    sig_max_bytes: int
    keygen_median_s: float
    sign_median_s: float
    verify_median_s: float
    trials: int


def resolve_pq_mechanisms(enabled: Iterable[str]) -> list[tuple[str, str]]:
    """Return (algorithm, exact mechanism) in benchmark order.

    Falcon-512 is preferred over FN-DSA-512 when both are enabled. Each name
    must match ``get_enabled_sig_mechanisms()`` exactly.
    """
    enabled_set = set(enabled)
    resolved: list[tuple[str, str]] = []
    missing: list[str] = []
    for algorithm, candidates in PQ_MECHANISM_CANDIDATES:
        match = next((name for name in candidates if name in enabled_set), None)
        if match is None:
            missing.append("|".join(candidates))
        else:
            resolved.append((algorithm, match))
    if missing:
        raise MechanismNotEnabledError(missing, sorted(enabled_set))
    return resolved


def repeat_measurements(
    measure_once: Callable[[], Sample],
    warmup: int,
    trials: int,
) -> list[Sample]:
    """Run and discard ``warmup`` iterations, then return ``trials`` samples."""
    if warmup < 0:
        raise ValueError("warmup must be >= 0")
    if trials <= 0:
        raise ValueError("trials must be > 0")
    for _ in range(warmup):
        measure_once()
    return [measure_once() for _ in range(trials)]


def median_high_int(values: Sequence[int]) -> int:
    """Median that is always one of the observed values.

    100 trials is even, so the ordinary median would average the two middle
    lengths. ``median_high`` keeps an actual signature size for the payment
    estimate.
    """
    if not values:
        raise ValueError("cannot median an empty sample")
    return int(statistics.median_high(values))


def median_seconds(values: Sequence[float]) -> float:
    if not values:
        raise ValueError("cannot median an empty sample")
    return float(statistics.median(values))


def raw_public_key_bytes(library_public_key_bytes: int) -> int:
    """PQ estimate: SigningPubKey content is the raw public key, no extra prefix."""
    if library_public_key_bytes <= 0:
        raise ValueError(f"public key length must be positive, got {library_public_key_bytes}")
    return library_public_key_bytes


def aggregate_measurement(
    algorithm: str,
    mechanism: str,
    samples: Sequence[Sample],
    public_key_xrpl_bytes: Callable[[int], int],
) -> Measurement:
    if not samples:
        raise ValueError("no samples")
    pk_lengths = {sample.pk_bytes for sample in samples}
    if len(pk_lengths) != 1:
        raise RuntimeError(
            f"{algorithm} public-key length changed across trials: {sorted(pk_lengths)}"
        )
    pk_bytes = next(iter(pk_lengths))
    sig_lengths = [sample.sig_bytes for sample in samples]
    if min(sig_lengths) <= 0:
        raise RuntimeError(f"{algorithm} produced an empty signature")
    return Measurement(
        algorithm=algorithm,
        mechanism=mechanism,
        pk_bytes=pk_bytes,
        pk_xrpl_bytes=public_key_xrpl_bytes(pk_bytes),
        sig_min_bytes=min(sig_lengths),
        sig_median_bytes=median_high_int(sig_lengths),
        sig_max_bytes=max(sig_lengths),
        keygen_median_s=median_seconds([sample.keygen_s for sample in samples]),
        sign_median_s=median_seconds([sample.sign_s for sample in samples]),
        verify_median_s=median_seconds([sample.verify_s for sample in samples]),
        trials=len(samples),
    )


def measure_ed25519() -> Measurement:
    """Time PyNaCl Ed25519. Never call ``SigningKey.encode()`` — that returns the seed."""
    from nacl.signing import SigningKey

    def measure_once() -> Sample:
        signing_key = None
        try:
            started = time.perf_counter()
            signing_key = SigningKey.generate()
            public_key = signing_key.verify_key.encode()
            keygen_s = time.perf_counter() - started
            started = time.perf_counter()
            signature = signing_key.sign(BENCH_MESSAGE).signature
            sign_s = time.perf_counter() - started
            verify_key = signing_key.verify_key
            started = time.perf_counter()
            verify_key.verify(BENCH_MESSAGE, signature)
            verify_s = time.perf_counter() - started
            return Sample(len(public_key), len(signature), keygen_s, sign_s, verify_s)
        finally:
            # Drop the seed-holding object before the next trial. Nothing here
            # is written to disk.
            del signing_key

    samples = repeat_measurements(measure_once, WARMUP_ITERATIONS, TRIAL_COUNT)
    measurement = aggregate_measurement(
        "ed25519",
        "ed25519",
        samples,
        xrpl_ed25519_public_key_bytes,
    )
    if (
        measurement.sig_min_bytes != ED25519_SIGNATURE_BYTES
        or measurement.sig_max_bytes != ED25519_SIGNATURE_BYTES
    ):
        raise RuntimeError(
            "Ed25519 signature length was "
            f"{measurement.sig_min_bytes}..{measurement.sig_max_bytes}, "
            f"expected {ED25519_SIGNATURE_BYTES}"
        )
    return measurement


def measure_oqs(algorithm: str, mechanism: str) -> Measurement:
    """Time one liboqs signature mechanism.

    The context manager calls ``Signature.free()``, which cleanses the secret
    key. Do not call ``export_secret_key()``.
    """
    import oqs

    def measure_once() -> Sample:
        with oqs.Signature(mechanism) as signer:
            started = time.perf_counter()
            public_key = signer.generate_keypair()
            keygen_s = time.perf_counter() - started
            started = time.perf_counter()
            signature = signer.sign(BENCH_MESSAGE)
            sign_s = time.perf_counter() - started
            started = time.perf_counter()
            valid = signer.verify(BENCH_MESSAGE, signature, public_key)
            verify_s = time.perf_counter() - started
            if not valid:
                raise RuntimeError(f"verification failed for {mechanism}")
            return Sample(len(public_key), len(signature), keygen_s, sign_s, verify_s)

    samples = repeat_measurements(measure_once, WARMUP_ITERATIONS, TRIAL_COUNT)
    return aggregate_measurement(algorithm, mechanism, samples, raw_public_key_bytes)


def _format_ms(seconds: float) -> str:
    return f"{seconds * 1000:.4f}"


def _format_ratio(value: float) -> str:
    return f"{value:.4f}"


def measurement_to_row(
    measurement: Measurement,
    payment_estimate_bytes: int,
    ratio: float,
) -> dict[str, str]:
    return {
        "algorithm": measurement.algorithm,
        "mechanism": measurement.mechanism,
        "pk_bytes": str(measurement.pk_bytes),
        "pk_xrpl_bytes": str(measurement.pk_xrpl_bytes),
        "sig_min_bytes": str(measurement.sig_min_bytes),
        "sig_median_bytes": str(measurement.sig_median_bytes),
        "sig_max_bytes": str(measurement.sig_max_bytes),
        "keygen_median_ms": _format_ms(measurement.keygen_median_s),
        "sign_median_ms": _format_ms(measurement.sign_median_s),
        "verify_median_ms": _format_ms(measurement.verify_median_s),
        "payment_estimate_bytes": str(payment_estimate_bytes),
        "ratio_vs_ed25519": _format_ratio(ratio),
        "trials": str(measurement.trials),
    }


def build_rows(measurements: Sequence[Measurement]) -> list[dict[str, str]]:
    """Build CSV rows. Payment size uses the median signature length."""
    if not measurements:
        raise ValueError("no measurements")
    if measurements[0].algorithm != "ed25519":
        raise ValueError("the first measurement must be ed25519 so ratios have a baseline")
    baseline = estimate_minimal_payment_bytes(
        measurements[0].pk_xrpl_bytes,
        measurements[0].sig_median_bytes,
    )
    rows: list[dict[str, str]] = []
    for measurement in measurements:
        estimate = estimate_minimal_payment_bytes(
            measurement.pk_xrpl_bytes,
            measurement.sig_median_bytes,
        )
        rows.append(
            measurement_to_row(
                measurement,
                estimate,
                ratio_vs_ed25519(estimate, baseline),
            )
        )
    return rows


def secret_column_reason(column: str) -> str | None:
    lowered = column.lower()
    for marker in _SECRET_COLUMN_MARKERS:
        if marker in lowered:
            return marker
    return None


def assert_public_row(row: Mapping[str, object]) -> None:
    """Reject secret-like columns or high-entropy cell values before any write."""
    keys = tuple(row.keys())
    if keys != CSV_COLUMNS:
        raise ValueError(f"unexpected columns: {keys}")
    for column in CSV_COLUMNS:
        reason = secret_column_reason(column)
        if reason is not None:
            raise ValueError(f"refusing secret-like column name: {column}")
        value = row[column]
        if isinstance(value, (bytes, bytearray, memoryview)):
            raise ValueError(f"refusing raw bytes in column: {column}")
        if not isinstance(value, str):
            raise ValueError(f"column {column} must be text before writing")
        if _looks_like_secret_material(value):
            raise ValueError(f"refusing secret-like value in column: {column}")
        if column in _INT_COLUMNS and not value.isdecimal():
            raise ValueError(f"column {column} must be a non-negative integer")
        if column in _DECIMAL_COLUMNS and not _is_four_decimal(value):
            raise ValueError(f"column {column} must be a 4-decimal number")
        if column in {"algorithm", "mechanism"}:
            if not value or len(value) > 64 or any(character.isspace() for character in value):
                raise ValueError(f"column {column} is not a short mechanism label")


def _looks_like_secret_material(value: str) -> bool:
    stripped = value.strip()
    if len(stripped) >= 64 and all(character in "0123456789abcdefABCDEF" for character in stripped):
        return True
    if len(stripped) >= 80:
        return True
    return False


def _is_four_decimal(value: str) -> bool:
    whole, dot, fraction = value.partition(".")
    return bool(dot) and whole.isdecimal() and len(fraction) == 4 and fraction.isdecimal()


def write_results(path: Path, rows: Sequence[Mapping[str, str]]) -> None:
    if not rows:
        raise ValueError("refusing to write an empty result file")
    materialized = [dict(row) for row in rows]
    for row in materialized:
        assert_public_row(row)
    destination = Path(path)
    with destination.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=list(CSV_COLUMNS),
            lineterminator="\n",
        )
        writer.writeheader()
        writer.writerows(materialized)


def format_summary(path: Path, rows: Sequence[Mapping[str, str]]) -> str:
    lines = [f"wrote {path}", ",".join(CSV_COLUMNS)]
    for row in rows:
        lines.append(",".join(row[column] for column in CSV_COLUMNS))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if argv:
        print(_USAGE, file=sys.stderr)
        return 2
    try:
        import nacl.signing  # noqa: F401
    except ImportError:
        print("PyNaCl is not installed (import nacl failed). See requirements.txt.", file=sys.stderr)
        return 1
    try:
        import oqs
    except ImportError:
        print(
            "liboqs-python is not installed (import oqs failed). "
            "Install the pinned requirements before running. bench.py does not download liboqs.",
            file=sys.stderr,
        )
        return 1
    try:
        resolved = resolve_pq_mechanisms(oqs.get_enabled_sig_mechanisms())
    except MechanismNotEnabledError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    measurements = [
        measure_ed25519(),
        *(measure_oqs(algorithm, mechanism) for algorithm, mechanism in resolved),
    ]
    for measurement in measurements:
        if measurement.trials != TRIAL_COUNT:
            print(
                f"internal error: {measurement.algorithm} recorded {measurement.trials} trials",
                file=sys.stderr,
            )
            return 1
    rows = build_rows(measurements)
    write_results(RESULTS_PATH, rows)
    print(format_summary(RESULTS_PATH, rows))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
