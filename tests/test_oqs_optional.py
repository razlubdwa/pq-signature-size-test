"""One in-memory sign/verify per PQ mechanism. Skips when liboqs is absent."""

from __future__ import annotations

import unittest

import bench


class TestOqsOptional(unittest.TestCase):
    def test_one_sign_verify_per_resolved_mechanism(self) -> None:
        try:
            import oqs
        except ImportError as exc:
            self.skipTest(f"oqs is not installed ({exc})")
        except OSError as exc:
            self.skipTest(f"oqs failed to load ({exc})")

        resolved = bench.resolve_pq_mechanisms(oqs.get_enabled_sig_mechanisms())
        message = bytes(range(32))
        for algorithm, mechanism in resolved:
            with self.subTest(algorithm=algorithm, mechanism=mechanism):
                # free() on the way out cleanses the secret key. Do not export it.
                with oqs.Signature(mechanism) as signer:
                    public_key = signer.generate_keypair()
                    signature = signer.sign(message)
                    self.assertTrue(signer.verify(message, signature, public_key))
                    self.assertGreater(len(public_key), 0)
                    self.assertGreater(len(signature), 0)


if __name__ == "__main__":
    unittest.main()
