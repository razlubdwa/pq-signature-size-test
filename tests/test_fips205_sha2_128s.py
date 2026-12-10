"""Pytest for NIST ACVP FIPS 205, parameter set SLH-DSA-SHA2-128s, pure mode.

The JSON vectors are not stored in this repository. They are the
``internalProjection.json`` files from NIST ACVP-Server tag v1.1.0.42:

- https://github.com/usnistgov/ACVP-Server/blob/v1.1.0.42/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json
- https://github.com/usnistgov/ACVP-Server/blob/v1.1.0.42/gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json
- https://github.com/usnistgov/ACVP-Server/blob/v1.1.0.42/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json

Set ``FIPS205_ACVP_DIR`` to a directory that contains either that layout
(``SLH-DSA-keyGen-FIPS205/internalProjection.json`` and the sigGen and sigVer
siblings) or the flattened names ``SLH-DSA-keyGen-FIPS205_internalProjection.json``,
``SLH-DSA-sigGen-FIPS205_internalProjection.json``, and
``SLH-DSA-sigVer-FIPS205_internalProjection.json``.

Pre-hash groups use a different liboqs mechanism and are omitted. Failures
report the test-group and test-case ids only, not key or signature bytes.

``OQS_INSTALL_PATH`` must point at a liboqs 0.17.0 install. The module skips
when that variable is unset, so importing it does not start the wrapper's
liboqs 0.16.0 auto-build.
"""

from __future__ import annotations

import ctypes as ct
import json
import os
from pathlib import Path

import pytest

ALG = "SLH_DSA_PURE_SHA2_128S"
PARAM = "SLH-DSA-SHA2-128s"
N = 16
SIG_BYTES = 7856

_ACVP = Path(os.environ.get("FIPS205_ACVP_DIR", Path(__file__).resolve().parent / "acvp"))

_VECTOR_FILES = {
    "keyGen": (
        "SLH-DSA-keyGen-FIPS205/internalProjection.json",
        "SLH-DSA-keyGen-FIPS205_internalProjection.json",
    ),
    "sigGen": (
        "SLH-DSA-sigGen-FIPS205/internalProjection.json",
        "SLH-DSA-sigGen-FIPS205_internalProjection.json",
    ),
    "sigVer": (
        "SLH-DSA-sigVer-FIPS205/internalProjection.json",
        "SLH-DSA-sigVer-FIPS205_internalProjection.json",
    ),
}


def _vector_path(kind: str) -> Path | None:
    for relative in _VECTOR_FILES[kind]:
        candidate = _ACVP / relative
        if candidate.is_file():
            return candidate
    return None


def _missing_reason() -> str | None:
    if not os.environ.get("OQS_INSTALL_PATH"):
        return "Set OQS_INSTALL_PATH to a liboqs 0.17.0 install before the FIPS 205 vectors."
    missing = [kind for kind in _VECTOR_FILES if _vector_path(kind) is None]
    if missing:
        names = ", ".join(missing)
        return (
            "NIST ACVP internalProjection.json files are not in this repo "
            f"({names} missing under {_ACVP}). Download ACVP-Server v1.1.0.42 "
            "and set FIPS205_ACVP_DIR. See the module docstring."
        )
    return None


class _StreamRNG:
    def __init__(self, lib: ct.CDLL) -> None:
        self.lib = lib
        self.buf = b""
        self.pos = 0
        self._cb = ct.CFUNCTYPE(None, ct.POINTER(ct.c_uint8), ct.c_size_t)(self._call)

    def _call(self, out: ct.POINTER, n: int) -> None:
        n = int(n)
        chunk = self.buf[self.pos : self.pos + n]
        if len(chunk) != n:
            raise RuntimeError(f"RNG underrun: need {n}, have {len(self.buf) - self.pos}")
        ct.memmove(out, chunk, n)
        self.pos += n

    def use(self, data: bytes) -> None:
        self.buf = data
        self.pos = 0
        self.lib.OQS_randombytes_custom_algorithm(self._cb)

    def done(self) -> None:
        if self.pos != len(self.buf):
            raise RuntimeError(f"RNG leftover: {len(self.buf) - self.pos} bytes")
        self.lib.OQS_randombytes_switch_algorithm(b"system")


def _hx(value: str | None) -> bytes:
    if not value:
        return b""
    return bytes.fromhex(value)


def _groups_for(doc: dict) -> list[dict]:
    return [group for group in doc["testGroups"] if group.get("parameterSet") == PARAM]


def _rows(kind: str) -> list[dict]:
    path = _vector_path(kind)
    if path is None:
        return []
    doc = json.loads(path.read_text(encoding="utf-8"))
    rows = []
    for group in _groups_for(doc):
        if group.get("preHash") == "preHash":
            continue
        for case in group["tests"]:
            rows.append(
                {
                    "tgId": group.get("tgId"),
                    "interface": group.get("signatureInterface"),
                    "deterministic": bool(group.get("deterministic")),
                    "case": case,
                }
            )
    return rows


def _case_id(row: dict) -> str:
    interface = row["interface"] or "keygen"
    return f"{interface}-tg{row['tgId']}-tc{row['case']['tcId']}"


def _bind_internal(lib: ct.CDLL):
    prm = ct.cast(lib.slh_dsa_sha2_128s, ct.c_void_p).value
    n = ct.c_uint32.from_address(prm + 8).value
    h = ct.c_uint32.from_address(prm + 12).value
    if n != 16 or h != 63:
        raise RuntimeError(f"slh_dsa_sha2_128s fingerprint mismatch: n={n} h={h}")
    sign = lib.slh_sign_internal
    sign.restype = ct.c_size_t
    sign.argtypes = [
        ct.c_void_p,
        ct.c_void_p,
        ct.c_size_t,
        ct.c_void_p,
        ct.c_void_p,
        ct.c_void_p,
    ]
    verify = lib.slh_verify_internal
    verify.restype = ct.c_int
    verify.argtypes = [
        ct.c_void_p,
        ct.c_size_t,
        ct.c_void_p,
        ct.c_size_t,
        ct.c_void_p,
        ct.c_void_p,
    ]
    return prm, sign, verify


_BLOCKED = _missing_reason()

if _BLOCKED:
    pytestmark = pytest.mark.skip(reason=_BLOCKED)

    def test_fips205_sha2_128s_vectors_available() -> None:
        """Collected only so pytest reports why the NIST files were not run."""


else:
    KEYGEN_ROWS = _rows("keyGen")
    SIGGEN_ROWS = _rows("sigGen")
    SIGVER_ROWS = _rows("sigVer")

    @pytest.fixture(scope="module")
    def slh():
        oqs = pytest.importorskip("oqs")
        library = oqs.native()
        prm, sign_internal, verify_internal = _bind_internal(library)
        rng = _StreamRNG(library)
        yield prm, sign_internal, verify_internal, rng, oqs
        library.OQS_randombytes_switch_algorithm(b"system")

    @pytest.mark.parametrize("row", KEYGEN_ROWS, ids=_case_id)
    def test_fips205_keygen(slh, row) -> None:
        _prm, _sign, _verify, rng, oqs = slh
        case = row["case"]
        seed = _hx(case["skSeed"]) + _hx(case["skPrf"]) + _hx(case["pkSeed"])
        with oqs.Signature(ALG) as signer:
            rng.use(seed)
            public_key = signer.generate_keypair()
            secret_key = signer.export_secret_key()
            rng.done()
        if public_key != _hx(case["pk"]) or secret_key != _hx(case["sk"]):
            pytest.fail(f"keyGen mismatch tgId={row['tgId']} tcId={case['tcId']}")

    @pytest.mark.parametrize("row", SIGGEN_ROWS, ids=_case_id)
    def test_fips205_siggen(slh, row) -> None:
        prm, sign_internal, _verify, rng, oqs = slh
        case = row["case"]
        message = _hx(case["message"])
        secret_key = _hx(case["sk"])
        expected = _hx(case["signature"])
        if row["interface"] == "external":
            context = _hx(case.get("context") or "")
            randomness = (
                secret_key[2 * N : 3 * N]
                if row["deterministic"]
                else _hx(case["additionalRandomness"])
            )
            with oqs.Signature(ALG, secret_key) as signer:
                rng.use(randomness)
                signature = signer.sign_with_ctx_str(message, context)
                rng.done()
            if signature != expected:
                pytest.fail(f"sigGen external mismatch tgId={row['tgId']} tcId={case['tcId']}")
            return

        if row["deterministic"]:
            addrnd = None
        else:
            raw = _hx(case["additionalRandomness"])
            addrnd = ct.create_string_buffer(raw, len(raw))
        out = ct.create_string_buffer(SIG_BYTES)
        msg = ct.create_string_buffer(message, len(message)) if message else None
        secret = ct.create_string_buffer(secret_key, len(secret_key))
        produced = sign_internal(out, msg, len(message), secret, addrnd, prm)
        got = out.raw[:produced] if produced else b""
        if got != expected:
            pytest.fail(f"sigGen internal mismatch tgId={row['tgId']} tcId={case['tcId']}")

    @pytest.mark.parametrize("row", SIGVER_ROWS, ids=_case_id)
    def test_fips205_sigver(slh, row) -> None:
        prm, _sign, verify_internal, _rng, oqs = slh
        case = row["case"]
        message = _hx(case["message"])
        signature = _hx(case["signature"])
        public_key = _hx(case["pk"])
        expect = bool(case["testPassed"])
        if row["interface"] == "external":
            context = _hx(case.get("context") or "")
            with oqs.Signature(ALG) as signer:
                valid = signer.verify_with_ctx_str(message, signature, context, public_key)
            if valid != expect:
                pytest.fail(f"sigVer external mismatch tgId={row['tgId']} tcId={case['tcId']}")
            return

        msg = ct.create_string_buffer(message, len(message)) if message else None
        sig = (
            ct.create_string_buffer(signature, len(signature))
            if signature
            else ct.create_string_buffer(1)
        )
        pk = ct.create_string_buffer(public_key, len(public_key))
        result = verify_internal(msg, len(message), sig, len(signature), pk, prm)
        if bool(result) != expect:
            pytest.fail(f"sigVer internal mismatch tgId={row['tgId']} tcId={case['tcId']}")
