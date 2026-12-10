# pq-signature-size-test

Compare signature size and speed for ed25519, Falcon-512, ML-DSA-44, and SLH-DSA-SHA2-128s, and estimate the byte size of a minimal XRPL Payment. SHRINCS is not measured.

![Median signature size over 100 trials. The vertical axis is logarithmic.](signature_sizes.png)

## Windows: liboqs-python 0.16.0.2 with liboqs 0.17.0

The pinned wrapper is `liboqs-python==0.16.0.2`. On Windows, build **liboqs 0.17.0** yourself with MSVC and point the wrapper at that install with `OQS_INSTALL_PATH`. The compiled `oqs.dll` is not part of this repository.

liboqs 0.16.0 misdetects endianness when MSVC builds SLH-DSA SHA-2: `__BYTE_ORDER__` is undefined, so `rev8_be32` / `rev8_be64` compile as no-ops and `SLH_DSA_PURE_SHA2_128S` fails verification. SHAKE self-checks can still pass. That is [liboqs#2516](https://github.com/open-quantum-safe/liboqs/issues/2516). Release 0.17.0 has the fix in the official sources (`SLH_SYS_LITTLE_ENDIAN` for MSVC). There is no local patch of liboqs in this repo.

The wrapper loads 0.17.0 and warns that its version differs from 0.16.0.2. With `OQS_INSTALL_PATH` set to a 0.17.0 install, ed25519 (PyNaCl), Falcon-512, ML-DSA-44, and SLH-DSA-SHA2-128s all sign and verify. Pure SLH-DSA-SHA2-128s also matches the NIST ACVP FIPS 205 vectors from [ACVP-Server v1.1.0.42](https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.42/gen-val/json-files), checked by `tests/test_fips205_sha2_128s.py`: keyGen (10), sigGen external and internal (14 + 14), and sigVer external and internal (14 + 14). Pre-hash groups in those files are a different mode and are not part of this benchmark.

If `OQS_INSTALL_PATH` is unset, the wrapper looks in `%USERPROFILE%\_oqs` and may auto-build liboqs 0.16.0. That build is the one that fails SHA-2 verification.

### Build liboqs 0.17.0

From a Visual Studio 2022 developer shell (MSVC “Desktop development with C++”, CMake, Git):

```powershell
git clone --depth 1 --branch 0.17.0 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs\build -G "Visual Studio 17 2022" -A x64 `
  -DBUILD_SHARED_LIBS=ON `
  -DCMAKE_INSTALL_PREFIX=C:\liboqs-0.17 `
  -DOQS_ALGS_ENABLED=STD
cmake --build liboqs\build --config Release --target oqs
cmake --install liboqs\build --config Release
```

Tag `0.17.0` is commit `53cad902c0e2b9104de2497c0cf2c86d1f6a2b83`. `STD` enables Falcon, ML-DSA, the pure SLH-DSA sets, and ML-KEM.

### Run

Python 3.11 or newer. This machine has 3.11.9.

```powershell
cd pq-signature-size-test
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
$env:OQS_INSTALL_PATH = "C:\liboqs-0.17"
python -m unittest discover -s tests -t . -v
python bench.py
```

`python bench.py` takes no arguments, does not use the network, and writes `results.csv` next to `bench.py`.

### FIPS 205 vectors

`tests/test_fips205_sha2_128s.py` reads the NIST files. They are not committed (the sigGen projection is tens of megabytes). Download [ACVP-Server v1.1.0.42](https://github.com/usnistgov/ACVP-Server/tree/v1.1.0.42/gen-val/json-files):

- [`SLH-DSA-keyGen-FIPS205/internalProjection.json`](https://github.com/usnistgov/ACVP-Server/blob/v1.1.0.42/gen-val/json-files/SLH-DSA-keyGen-FIPS205/internalProjection.json)
- [`SLH-DSA-sigGen-FIPS205/internalProjection.json`](https://github.com/usnistgov/ACVP-Server/blob/v1.1.0.42/gen-val/json-files/SLH-DSA-sigGen-FIPS205/internalProjection.json)
- [`SLH-DSA-sigVer-FIPS205/internalProjection.json`](https://github.com/usnistgov/ACVP-Server/blob/v1.1.0.42/gen-val/json-files/SLH-DSA-sigVer-FIPS205/internalProjection.json)

`FIPS205_ACVP_DIR` is the directory that contains either those relative paths or the flattened names `SLH-DSA-keyGen-FIPS205_internalProjection.json`, `SLH-DSA-sigGen-FIPS205_internalProjection.json`, and `SLH-DSA-sigVer-FIPS205_internalProjection.json`. The test skips when that directory or `OQS_INSTALL_PATH` is missing.

```powershell
$env:OQS_INSTALL_PATH = "C:\liboqs-0.17"
$env:FIPS205_ACVP_DIR = "C:\path\to\acvp"
python -m pytest tests/test_fips205_sha2_128s.py -v
```

## Limitations

- Timings in `results.csv` were measured on a single Windows laptop.
- The payment size is an estimate of a minimal native-XRP Payment, not a byte count from a submitted transaction.
- The FIPS 205 pytest covers pure SLH-DSA-SHA2-128s only: 10 keyGen, 14 external and 14 internal sigGen, 14 external and 14 internal sigVer. Pre-hash groups in the same NIST files are a different mode and are not run.
- liboqs `tests/test_acvp_vectors.py` skips signature ACVP tests on Windows, and this repository does not use that runner. External cases go through liboqs-python. Internal cases call the exported `slh_sign_internal` and `slh_verify_internal` symbols. Deterministic external signing feeds `pk.seed` through `OQS_randombytes`, because the public sign entry always draws 16 bytes.
- A failure reports the NIST group and case id only. Key and signature bytes stay out of the pytest output.
- SHRINCS is not measured.

Prepared with the help of AI.
