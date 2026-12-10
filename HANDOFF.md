# HANDOFF — pq-signature-size-test

Public target repo: `razlubdwa/pq-signature-size-test`  
Project path: `C:\Users\Adi\pq-signature-size-test`

---

## Stage 1 report — Plan and library selection (COMPLETE)

**Date:** 2025-12-09  
**Deliverable:** This document only. No measurement code, no `requirements.txt`, no git commit in this stage.

### Goal (unchanged)

Compare signature **size** and **speed** for XRPL-relevant schemes:

| Algorithm | Role |
|-----------|------|
| ed25519 | Today’s XRPL accounts (baseline) |
| Falcon-512 | Post-quantum candidate (AlphaNet, Dec 2026) |
| ML-DSA-44 | NIST FIPS 204 / former Dilithium2 |
| SLH-DSA-SHA2-128s | NIST FIPS 205 hash-based (replaces SPHINCS+ in liboqs 0.16+) |
| SHRINCS | Document only — **not** benchmarked in this repo |

### Library decision (pinned versions for Stage 2)

| Component | Package | Version | Rationale |
|-----------|---------|---------|-----------|
| ed25519 | `PyNaCl` | `1.6.2` | Mature Ed25519 via libsodium; Windows wheels; current security fixes (libsodium 1.0.20). |
| Falcon-512, ML-DSA-44, SLH-DSA | `liboqs-python` | `0.16.0.2` | Official OQS Python wrapper; aligns with liboqs **0.16.0** (SPHINCS+ removed; use SLH-DSA). liboqs 0.17.0 (Dec 2026) has no matching PyPI wrapper yet. |

**Mechanism names (resolve at runtime, fail if missing):**

- Prefer exact strings from `oqs.get_enabled_sig_mechanisms()`.
- Allowed set: `Falcon-512` (or library alias `FN-DSA-512` if that is what is enabled), `ML-DSA-44`, `SLH_DSA_PURE_SHA2_128S` (SLH-DSA family only — **no** silent fallback to legacy `SPHINCS+-*`).

**Stage 2 pins** (PyPI check 2026-12-09, done): `matplotlib==3.11.2` (requires Python >=3.11), `pytest==9.2.0` (requires Python >=3.10). See Stage 2 report.

**Windows note (for Stage 3 docs):** PyPI `liboqs-python` ships only the wrapper; first `import oqs` may clone and **build** liboqs (needs Git, CMake, MSVC “Desktop development with C++”). Alternative: prebuilt `oqs.dll` on `PATH` / `OQS_INSTALL_PATH` (e.g. community liboqs 0.16.0 Windows x64 build).

### Reference sizes (literature — **not** final CSV values)

Used for sanity checks only until Stage 3 run:

- ed25519 on XRPL wire: **33 B** public key (`0xED` + 32), **64 B** signature
- Falcon-512: **897 B** pk, signature variable (~**666 B** typical)
- ML-DSA-44: **1312 B** pk, **2420 B** signature
- SLH-DSA-SHA2-128s (FIPS 205): **32 B** pk, **7856 B** signature

Sources: [XRPL quantum migration](https://pages.xrpl.foundation/quantum-migration/), [XRPL binary format](https://xrpl.org/docs/references/protocol/binary-format), NIST parameter tables via liboqs.

### SHRINCS — explicit non-measurement

- Not in liboqs; [shrincs-bip](https://github.com/SHRINCS/shrincs-bip) Python reference is **demonstration-only** (timing would reflect CPython, not production crypto).
- PyPI `hashsigs` uses a **different** on-wire key model (32-byte commitment) vs XRPL/BIP **48-byte** public key — not comparable for this benchmark.
- **Stage 5 README** will note “not measured” with published sizes: pk **48 B**; stateful signature **548–4619 B**; stateless **5777 B**. These values do **not** go into `results.csv` or the signature-size chart.

### Measurement design (implementation in Stage 2)

- **Entrypoint:** `python bench.py` — **no network**.
- **Message:** fixed **32-byte** public payload (stand-in for a hashed transaction); no XRPL serialize/hash inside the timed loop.
- **Timing:** `time.perf_counter`; discard **3** warmup iterations; **100** measured; report **median** ms (4 decimal places in CSV) for keygen, sign, verify.
- **Sizes:** `len(public_key)`, `len(signature)`; for variable signatures (Falcon), record min/median/max over 100 signs; use **median** signature size for XRPL size estimate.
- **ed25519 XRPL sizing:** map PyNaCl 32-byte raw key to **33-byte** `SigningPubKey` for transaction estimate.
- **Output:** `results.csv` with columns: algorithm, mechanism name, pk bytes (library + XRPL where applicable), signature min/median/max, median ms (keygen/sign/verify), estimated minimal Payment bytes, ratio vs ed25519, trial count.
- **Plot / full README:** Stage 5 only (`signature_sizes.png`, log Y-axis).

### XRPL minimal Payment size estimate (pure function)

- No `xrpl-py`, no mainnet/testnet/AlphaNet in `bench.py`.
- Model: fixed minimal Payment field bytes + `SigningPubKey` + `TxnSignature` each with 1-byte field ID + XRPL variable-length length prefix per [length prefixing rules](https://xrpl.org/docs/references/protocol/binary-format) (1-byte prefix ≤192 content bytes; 2-byte prefix up to 12480).
- Expect ed25519 total ≈ **~180 B** (lower bound of user’s 200–300 B “typical” range). Label in README as **estimate**, not mainnet measurement.
- **Ratio:** `estimate(algorithm) / estimate(ed25519)`.

### Security rules (all stages)

- Generate keys only in memory, per trial or per run as designed; never write seeds, secret keys, or `.env` to disk.
- `.gitignore` in Stage 2: `.env`, `*.pem`, `*.key`, `*seed*`, `.venv/`, `__pycache__/`, optional `*.dll`, `build/`.
- No `submit`, no faucets, no mainnet in benchmark path. Stage 4 (optional) read-only AlphaNet only.

### Unit tests (Stage 2)

- `tests/` for length-prefix and Payment byte sum **without** liboqs.
- Optional integration test: skip if `import oqs` fails; otherwise one in-memory sign/verify per PQ mechanism.
- Guardrail: generated CSV must not contain high-entropy secret-like columns.

### Roadmap and STOP points

| Stage | Scope | STOP |
|-------|--------|------|
| **1** | Plan + libraries + this HANDOFF | Complete |
| **2** | `bench.py`, `xrpl_payment_estimate.py`, tests, `requirements.txt`, `.gitignore` | **Complete** — benchmark was not run |
| **3** | Windows run + `results.csv` | **Complete** — 2026-12-10, liboqs 0.17.0, 100 trials |
| 4 | Optional `alphanet_readonly.py` | Before README/chart |
| 5 | README results, `signature_sizes.png`, local commit (no push until approved) | **YOU ARE HERE** |

---

## Prompt for Stage 2 (copy below)

```
Etap 2 dla repo C:\Users\Adi\pq-signature-size-test (cel: razlubdwa/pq-signature-size-test).

Zaimplementuj zgodnie z HANDOFF.md — Stage 1:
- requirements.txt: PyNaCl==1.6.2, liboqs-python==0.16.0.2, plus przypięte matplotlib i pytest (sprawdź PyPI).
- .gitignore jak w HANDOFF.
- bench.py: pomiar ed25519 + Falcon-512 + ML-DSA-44 + SLH_DSA_PURE_SHA2_128S (rozwiąż nazwy z get_enabled_sig_mechanisms(); błąd jeśli brak). 3 warmup, 100 prób, mediany czasu, rozmiary, results.csv. Klucze tylko w pamięci.
- xrpl_payment_estimate.py (lub moduł): szacunek minimalnego Payment + krotność vs ed25519.
- tests/: jednostkowe bez liboqs; opcjonalny test oqs skip jeśli brak importu.
- Aktualizuj HANDOFF.md — sekcja Stage 2 report + prompt do etapu 3.
- BEZ wykresu PNG, BEZ README wyników, BEZ commita, BEZ sieci.
STOP po etapie 2.
```

---

## Stage 2 report — Measurement code (COMPLETE)

**Date:** 2026-12-09  
**STOP:** Benchmark was not executed. No `results.csv`, no `signature_sizes.png`, no results README, no git commit. `bench.py` does not open a socket.

### Delivered

| File | Role |
|------|------|
| `requirements.txt` | Pinned PyNaCl, liboqs-python, matplotlib, pytest |
| `.gitignore` | Stage 1 patterns, plus `*.pyc` and `.pytest_cache/` |
| `bench.py` | ed25519 + three PQ mechanisms → `results.csv` |
| `xrpl_payment_estimate.py` | Pure Payment byte estimate and ratio |
| `tests/` | Unit tests with no liboqs; optional oqs test skips if `import oqs` fails |

`matplotlib` is pinned for Stage 5 and is not imported by `bench.py`.

### Pins (PyPI 2026-12-09, latest non-yanked)

| Package | Version | Note |
|---------|---------|------|
| PyNaCl | 1.6.2 | Stage 1 pin |
| liboqs-python | 0.16.0.2 | Stage 1 pin. Signature secret stays inside `oqs.Signature` and is cleansed by `free()` |
| matplotlib | 3.11.2 | requires Python >= 3.11 |
| pytest | 9.2.0 | requires Python >= 3.10 |

This machine has Python 3.11.9. Packages were not installed in this stage (a fresh `liboqs-python` install can clone and build liboqs).

### Mechanism resolution

`oqs.get_enabled_sig_mechanisms()` is read only when `python bench.py` runs. Names must match exactly.

| Algorithm column | Accepted mechanism strings, in preference order |
|------------------|--------------------------------------------------|
| ed25519 | PyNaCl `ed25519` (not an oqs name) |
| Falcon-512 | `Falcon-512`, else `FN-DSA-512` |
| ML-DSA-44 | `ML-DSA-44` |
| SLH-DSA-SHA2-128s | `SLH_DSA_PURE_SHA2_128S` |

If any required name is missing, `bench.py` exits 1 and prints the enabled list. Legacy `SPHINCS+-*` is never substituted. `import bench` does not import `oqs` or `nacl`. Extra CLI arguments exit 2.

### Measurement contract

- Message: fixed public `bytes(range(32))`. No XRPL serialize/hash inside the timer.
- Clock: `time.perf_counter`. Discard 3 warmup iterations, record 100.
- Time CSV fields: `statistics.median`, milliseconds, 4 decimal places.
- Signature median: `statistics.median_high`, so the even trial count still yields an observed byte length. Payment estimate uses that median, not min or max. Min and max are still columns.
- Public-key length must be identical across the 100 trials.
- ed25519: library public key 32 bytes; XRPL `SigningPubKey` length 33 (`0xED` prefix + raw key). Signature must be 64 bytes. `SigningKey.encode()` is never called (it returns the seed).
- PQ: `pk_xrpl_bytes` equals the raw public-key length. No extra prefix — XRPL has no standard PQ wire tag yet.
- `oqs.Signature` is used as a context manager so `free()` cleanses the secret key. `export_secret_key()` is never called.
- Verify failure raises before `results.csv` is written. The file is `results.csv` next to `bench.py` (UTF-8, `\n`).

### CSV columns

`algorithm`, `mechanism`, `pk_bytes`, `pk_xrpl_bytes`, `sig_min_bytes`, `sig_median_bytes`, `sig_max_bytes`, `keygen_median_ms`, `sign_median_ms`, `verify_median_ms`, `payment_estimate_bytes`, `ratio_vs_ed25519`, `trials`

The writer rejects secret-like column names (`seed`, `secret`, `private`, `privkey`, `mnemonic`), raw `bytes`, and long hex cells.

### Minimal Payment estimate (not a mainnet measurement)

Protocol-required single-signer Payment of native XRP. Issued-currency amounts (48 bytes) are not used. Fee and Amount are 8-byte XRP amounts.

| Field | Bytes |
|-------|------:|
| TransactionType | 3 |
| Sequence | 5 |
| Fee | 9 |
| Account | 22 |
| Destination | 22 |
| Amount | 9 |
| **Fixed subtotal** | **70** |
| SigningPubKey | 1 + VL prefix + content |
| TxnSignature | 1 + VL prefix + content |

VL prefix: 1 byte if content ≤ 192, 2 bytes if ≤ 12480, 3 bytes if ≤ 918744 (same rules as `ripple-binary-codec`).

ed25519 content is 33 and 64, so both prefixes are 1 byte: 70 + 35 + 66 = **171**.

Flags (5) and LastLedgerSequence (6) are omitted. Adding both yields **182**, which is the Stage 1 “≈ ~180 B” ballpark. The CSV column is the strict 171-byte minimum. Ratio = `estimate(algorithm) / estimate(ed25519)` from the same run.

Formula checks against Stage 1 literature sizes (not measured, not written to CSV by the tests):

| Scheme | pk / sig content | Estimate | Ratio vs 171 |
|--------|------------------|----------:|-------------:|
| ed25519 | 33 / 64 | 171 | 1.0000 |
| Falcon-512 typical | 897 / 666 | 1639 | 9.5848 |
| ML-DSA-44 | 1312 / 2420 | 3808 | 22.2690 |
| SLH-DSA-SHA2-128s | 32 / 7856 | 7963 | 46.5673 |

Falcon’s real median signature length comes from the 100 measured signs and will replace 666.

### Tests actually run

```
python -m unittest discover -s tests -t . -v
```

27 tests, OK, 1 skipped (`oqs` is not installed). Pytest is pinned but was not required for this run; it collects the same `unittest` cases. `python bench.py` was not run.

### Explicitly not in this stage

PNG chart, results README, `results.csv`, AlphaNet client, git commit, push, package installation.

---

## Prompt for Stage 3 (copy below)

```
Etap 3 dla repo C:\Users\Adi\pq-signature-size-test (cel: razlubdwa/pq-signature-size-test).

Zgodnie z HANDOFF.md Stage 2 — dopisz w HANDOFF.md sekcję Stage 3 report: instrukcję uruchomienia na Windows. Nie uruchamiaj pomiaru.

- Python 3.11+ (matplotlib==3.11.2 wymaga >=3.11). Ta maszyna: 3.11.9.
- venv: python -m venv .venv, aktywacja, pip install -r requirements.txt.
- Pierwszy import oqs może sklonować i zbudować liboqs (Git, CMake, MSVC „Desktop development with C++”) albo załadować gotowe oqs.dll z PATH / OQS_INSTALL_PATH, zgodne z liboqs 0.16.0 (wrapper to 0.16.0.2). Nie buduj i nie pip-uj w tej sesji.
- Komendy dla użytkownika, które ma odpalić sam:
  - python -m unittest discover -s tests -t . -v
  - python bench.py
- Napisz, co wkleić z powrotem: stdout bench.py (results.csv leży obok bench.py) oraz czy test oqs został skipped czy passed. Gdy mechanizmu brakuje, bench.py kończy się kodem 1 i wypisuje listę get_enabled_sig_mechanisms() — to jest oczekiwany błąd, bez fallbacku na SPHINCS+.
- BEZ wykresu PNG, BEZ README wyników, BEZ commita, BEZ sieci, BEZ uruchamiania bench.py.
STOP po instrukcji. Użytkownik sam odpala i wkleja wynik.
```

## Stage 3 report — Windows run instructions (agent STOP)

**Date:** 2026-12-09  
**STOP:** This stage is the runbook only. `bench.py` was not executed. Nothing was installed, built, or downloaded in this session. No `signature_sizes.png`, no results README, no git commit.

Run the steps below yourself from `C:\Users\Adi\pq-signature-size-test`, then paste the output back into the chat.

### Python

`matplotlib==3.11.2` requires Python **>= 3.11**. This machine has **3.11.9**. Check before creating the venv:

```powershell
cd C:\Users\Adi\pq-signature-size-test
python --version
```

Expect `Python 3.11.9` (any 3.11 or newer is enough). If `python` is older, use the 3.11 launcher explicitly, for example `py -3.11`.

### Virtual environment and install

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

If PowerShell refuses `Activate.ps1` (execution policy), skip activation and call the venv interpreter directly:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Then use `.\.venv\Scripts\python.exe` in place of `python` for the two commands below. `.venv/` is gitignored.

`pip install` installs the pinned wrapper `liboqs-python==0.16.0.2`. It does not by itself prove that a matching liboqs shared library is present.

### liboqs on first `import oqs`

The first import (the unittest below, or `bench.py` if the test skips before loading the library) does one of two things:

1. **Build from source.** The wrapper may clone and compile liboqs. That needs **Git**, **CMake**, and **MSVC “Desktop development with C++”**. The build can take a long time and needs network access to clone; this agent session did not start it.
2. **Load a prebuilt DLL.** Put an `oqs.dll` built from **liboqs 0.16.0** on `PATH`, or set `OQS_INSTALL_PATH` to that install. The wrapper pin is `0.16.0.2` and expects that liboqs line. A 0.17 DLL is not the pin for this repo.

`bench.py` itself does not download liboqs. If `import oqs` fails, it exits **1** and prints that the wrapper is not installed.

### Commands to run

From the repo root, with the venv active (or via `.\.venv\Scripts\python.exe`):

```powershell
python -m unittest discover -s tests -t . -v
python bench.py
```

`python bench.py` takes no arguments. Extra arguments exit **2**. The run opens no socket. On success it writes `C:\Users\Adi\pq-signature-size-test\results.csv` (UTF-8, next to `bench.py`) and prints those same rows to stdout.

### What to paste back

Paste all of the following. Do not summarize the numbers.

1. **Unittest.** The full verbose log, or at least the line for `test_one_sign_verify_per_resolved_mechanism` and the final `OK` / `FAILED` count. Say whether that oqs test was **skipped** or **passed** (`ok`). A skip means `import oqs` failed (`ImportError` or `OSError`) and the PQ path was not exercised. If the line is `ERROR` instead, paste the traceback too.
2. **`python bench.py`.** The full stdout. On success it starts with `wrote ...\results.csv`, then the CSV header and one row per algorithm. Also paste stderr and the process exit code.
3. **`results.csv`.** It is the file beside `bench.py`. Stdout already echoes its rows; paste stdout even if you also attach the file.

### Missing mechanism (expected failure)

If Falcon-512 / `FN-DSA-512`, `ML-DSA-44`, or `SLH_DSA_PURE_SHA2_128S` is not in `oqs.get_enabled_sig_mechanisms()`, `bench.py` exits **1** and prints the missing names plus the enabled list. That is the expected error. Legacy `SPHINCS+-*` is never used as a substitute. Paste that stderr as-is; do not rebuild with a different algorithm list unless asked.

Same exit code **1** is also used when PyNaCl or liboqs-python is not importable. The message distinguishes those cases from a missing mechanism.

### Still out of scope

PNG chart, results README, AlphaNet client, git commit, push. Stage 4 waits until a successful `bench.py` stdout (or the expected missing-mechanism exit 1) is pasted.

### Observed run (2026-12-09, user paste)

Unittest from the activated venv: **27 tests, OK (skipped=1)**. The skipped test is the optional oqs test. `FileNotFoundError` is an `OSError`, and `tests/test_oqs_optional.py` turns that into `skipTest`. The other tests do not import liboqs.

`python bench.py` did not write `results.csv` and did not reach mechanism resolution. `import oqs` found no `oqs.dll`, so the wrapper started an auto-install into `C:\Users\Adi\_oqs`:

1. `git clone` of `open-quantum-safe/liboqs` succeeded (detached HEAD `5a1a854b0dc9f2141bdc771c555ee60c37950183`, the 0.16.0 tag selected from wrapper `0.16.0.2`). The clone lived in a temp directory and was removed when the install function raised.
2. The next command is `cmake -S … -B …`. `subprocess.run` raised `FileNotFoundError: [WinError 2]` because `cmake` is not on `PATH`. That exception is not the Stage 3 “missing mechanism” exit 1. `bench.py` only catches `ImportError` around `import oqs`.

Checked on this machine after the paste: `git` is `C:\Program Files\Git\cmd\git.exe`. `cmake` and `cl` are absent from the default PowerShell `PATH`. `C:\Users\Adi\_oqs` does not exist. `results.csv` does not exist.

The toolchain is already installed, just not on `PATH`:

- CMake: `C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\IDE\CommonExtensions\Microsoft\CMake\CMake\bin\cmake.exe`
- MSVC: Build Tools 2022, toolset `14.43.34808` (`vswhere` reports the VC tools component)

### Re-run (user)

From a new PowerShell window, load the VS developer environment, confirm `cmake` resolves, then run the benchmark. The wrapper will clone and compile liboqs into `C:\Users\Adi\_oqs` (network, several minutes). Do not start that build from the agent session.

```powershell
cd C:\Users\Adi\pq-signature-size-test
.\.venv\Scripts\Activate.ps1
& "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\Common7\Tools\Launch-VsDevShell.ps1" -Arch amd64
cmake --version
python bench.py
python -m unittest discover -s tests -t . -v
```

`cmake --version` must print a version before `bench.py`. Paste that line, the full `bench.py` stdout/stderr and exit code, and whether `test_one_sign_verify_per_resolved_mechanism` is now `ok` or still `skipped`.

Alternative to compiling: put a liboqs **0.16.0** `oqs.dll` where the wrapper loads it (`OQS_INSTALL_PATH\bin`, or `PATH`) and run the same two Python commands. A 0.17 DLL is not the pin.

### Observed run 2 (2026-12-09, user paste, VS developer shell)

`cmake` ran. liboqs 0.16.0 installed into `C:\Users\Adi\_oqs` (`Done installing liboqs`). `results.csv` was not written.

`python bench.py` completed ed25519, Falcon-512, and ML-DSA-44, then raised `RuntimeError: verification failed for SLH_DSA_PURE_SHA2_128S` on the first SLH-DSA warmup, before `write_results`. That is not the missing-mechanism exit 1.

Unittest: **27 tests, FAILED (failures=1)**. The oqs test is no longer skipped. The failing subtest is `SLH_DSA_PURE_SHA2_128S`: `signer.verify(...)` is `False`.

Checked on this machine after the paste, same DLL:

| Call | Result |
|------|--------|
| Falcon-512 `sign`/`verify` | True (signature length varies; one sample was 652 bytes and contained a `0x00`) |
| ML-DSA-44 `sign`/`verify` | True (pk 1312, sig 2420) |
| `SLH_DSA_PURE_SHAKE_128S` `sign`/`verify` | True (pk 32, sig 7856) |
| `SLH_DSA_PURE_SHA2_128S` plain API | False (pk 32, sig 7856) |
| same, `sign_with_ctx_str` / `verify_with_ctx_str` with `b"xrpl"` | False |
| same, direct `OQS_SIG_verify` with a raw buffer | `-1` |
| same, on a thread with an 8 MB stack | False |

MSVC 19.43 (`cl` 14.43) does not define `__BYTE_ORDER__`. A one-line probe printed `undefined __BYTE_ORDER__`.

### Cause (liboqs 0.16.0, not `bench.py`)

`src/sig/slh_dsa/slh_dsa_c/plat_local.h` in tag `5a1a854` (0.16.0) uses `#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__` with no `defined()` guard. MSVC replaces the missing macros with 0, the condition is true, and `rev8_be32` / `rev8_be64` compile as no-ops. SHA-2 inside SLH-DSA then does not byte-swap on little-endian x64. SHAKE does not use those helpers, so its self-check still passes. Falcon and ML-DSA use other code and still verify.

This matches upstream [liboqs#2516](https://github.com/open-quantum-safe/liboqs/issues/2516) (open as of 2026-11-07) for this exact commit. A tested fix is to guard both `#if` lines with `defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__)`. After that guard, upstream `test_sig` passed for all six pure SHA2 sets on MSVC, and the public keys matched a Linux build. liboqs **0.17.0** carries the equivalent fix (`SLH_SYS_LITTLE_ENDIAN` for MSVC plus a real `rev8_be32`). The pinned wrapper still auto-builds **0.16.0**.

`bench.py` is doing the right thing: it refuses to write `results.csv` when verification fails, and it does not substitute `SLH_DSA_PURE_SHAKE_128S` or `SPHINCS+`. On this DLL, SHAKE self-verifies, but the same endian bug makes unfixed MSVC SHAKE output disagree with known-answer tests, so it is not a stand-in for SHA2-128s.

No rebuild was started in that session. The DLL in `C:\Users\Adi\_oqs` is still the unfixed 0.16.0 auto-build. Do not use it for the benchmark.

### Path 2 (2026-12-09): liboqs 0.17.0 via `OQS_INSTALL_PATH`

Chosen over a patched 0.16.0 so the public repo has no liboqs patch. Anyone can rebuild tag `0.17.0` (`53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`).

Installed outside the repo at `C:\Users\Adi\_oqs-0.17` (shared Release, MSVC 19.43, `-DOQS_ALGS_ENABLED=STD`). `oqs.dll` is not committed. The unfixed 0.16.0 tree in `C:\Users\Adi\_oqs` was left in place and must not be used.

`liboqs-python==0.16.0.2` loads this DLL when `OQS_INSTALL_PATH=C:\Users\Adi\_oqs-0.17`. It warns that liboqs 0.17.0 differs from the wrapper. Sign/verify then succeeds for ed25519 (PyNaCl), Falcon-512, ML-DSA-44, and `SLH_DSA_PURE_SHA2_128S` (pk 32, sig 7856). Unittest: **27 tests, OK**, including `test_one_sign_verify_per_resolved_mechanism`.

NIST ACVP FIPS 205 vectors for parameter set `SLH-DSA-SHA2-128s`, from ACVP-Server tag `v1.1.0.42` `internalProjection.json`:

| File | Cases run | Result |
|------|----------:|--------|
| keyGen | 10 | match |
| sigGen external pure | 14 | match |
| sigGen internal | 14 | match |
| sigVer external pure | 14 | match, including expected rejects |
| sigVer internal | 14 | match, including expected rejects |

Pre-hash groups in those files were not run. They are a different mode from `SLH_DSA_PURE_SHA2_128S`, and the STD build does not enable them. `bench.py` was not run. `results.csv` is still absent.

The version note and the link to [liboqs#2516](https://github.com/open-quantum-safe/liboqs/issues/2516) are in `README.md`. Next run, from the activated venv:

```powershell
$env:OQS_INSTALL_PATH = "C:\Users\Adi\_oqs-0.17"
python bench.py
```

### Measured run (2026-12-10, user paste)

`OQS_INSTALL_PATH=C:\Users\Adi\_oqs-0.17`. `python bench.py` exited 0 and wrote `results.csv` next to `bench.py`. The wrapper printed the expected warning that liboqs 0.17.0 differs from liboqs-python 0.16.0.2. The file on disk matches the pasted stdout.

100 trials after 3 discarded warmups. Medians are milliseconds. Falcon signature length is the only one that varied. Payment bytes use the median signature length. ed25519 `pk_xrpl_bytes` is 33 (`0xED` plus the 32-byte key). The other three use the raw public-key length.

| Algorithm | pk / XRPL pk | sig min / median / max | keygen ms | sign ms | verify ms | Payment B | ratio |
|-----------|-------------:|-----------------------:|----------:|--------:|----------:|----------:|------:|
| ed25519 | 32 / 33 | 64 / 64 / 64 | 0.0301 | 0.0307 | 0.0905 | 171 | 1.0000 |
| Falcon-512 | 897 / 897 | 651 / 655 / 660 | 6.7736 | 0.2254 | 0.0520 | 1628 | 9.5205 |
| ML-DSA-44 | 1312 / 1312 | 2420 / 2420 / 2420 | 0.0661 | 0.1926 | 0.0716 | 3808 | 22.2690 |
| SLH-DSA-SHA2-128s | 32 / 32 | 7856 / 7856 / 7856 | 76.2418 | 587.1174 | 0.6011 | 7963 | 46.5673 |

Sanity check against the Stage 1 literature column, which was not copied into the CSV by the tests:

- ed25519 signature is 64 bytes and the strict Payment estimate is 171. Ratio baseline is 1.
- ML-DSA-44 and SLH-DSA-SHA2-128s lengths match the FIPS sizes exactly (1312/2420 and 32/7856), so their Payment estimates match the Stage 2 formula checks: 3808 and 7963.
- Falcon-512 public key is 897 bytes. The measured median signature is 655 bytes, not the literature typical 666. Both lengths still use a 2-byte VL prefix, so the estimate is 1628 instead of the 1639 that assumed a 666-byte signature. Ratio 1628/171 = 9.5205.

No chart and no results section in the README in this paste. Stage 4 (optional AlphaNet read-only client) has not started.

## Stage 4 report

_(Not started.)_

## Stage 5 report

_(Not started.)_