"""Fully Homomorphic Encryption (FHE) engine using Microsoft SEAL via TenSEAL."""

from __future__ import annotations

import threading
import time
from typing import Any

try:
    import tenseal as ts
    HAS_FHE = True
except ImportError:
    ts = None
    HAS_FHE = False


class FHEEngine:
    """Cached CKKS FHE engine that evaluates linear scoring models on encrypted vectors."""

    def __init__(self) -> None:
        if not HAS_FHE:
            raise ImportError("TenSEAL required. Install with: pip install tenseal numpy")

        init_start = time.perf_counter()
        self.context = ts.context(
            ts.SCHEME_TYPE.CKKS,
            poly_modulus_degree=8192,
            coeff_mod_bit_sizes=[60, 40, 40, 60],
        )
        self.context.global_scale = 2**40
        self.context.generate_galois_keys()
        self.context.generate_relin_keys()
        self.context_init_ms = int((time.perf_counter() - init_start) * 1000)

        # Public context omits the secret key — this is what an untrusted compute node receives.
        self._public_context_size_bytes = len(
            self.context.serialize(save_secret_key=False)
        )

    def get_parameters(self, real_zk_ready: bool) -> dict[str, Any]:
        return {
            "enabled": True,
            "scheme": "CKKS",
            "poly_modulus_degree": 8192,
            "coeff_mod_bit_sizes": [60, 40, 40, 60],
            "security_level": "128-bit (RLWE lattice — post-quantum hard)",
            "library": "Microsoft SEAL (via TenSEAL)",
            "context_cached": True,
            "context_init_ms": self.context_init_ms,
            "public_context_bytes": self._public_context_size_bytes,
            "real_zk_ready": real_zk_ready,
        }

    def encrypt_and_score(
        self,
        features: list[float],
        weights: tuple[float, ...],
        bias: float,
    ) -> tuple[float, int, int, int]:
        """Encrypt feature vector, evaluate weighted dot product + bias homomorphically, decrypt scalar.

        Returns:
            (clamped_risk_score, encryption_time_ms, computation_time_ms, ciphertext_bytes)
        """
        enc_start = time.perf_counter()
        encrypted_vec = ts.ckks_vector(self.context, features)
        encryption_time_ms = max(1, int((time.perf_counter() - enc_start) * 1000))
        ciphertext_bytes = len(encrypted_vec.serialize())

        comp_start = time.perf_counter()
        encrypted_score = encrypted_vec.dot(list(weights)) + bias
        computation_time_ms = max(1, int((time.perf_counter() - comp_start) * 1000))

        decrypted = float(encrypted_score.decrypt()[0])
        clamped = max(0.0, min(100.0, decrypted))
        return clamped, encryption_time_ms, computation_time_ms, ciphertext_bytes


_ENGINE_LOCK = threading.Lock()
_CACHED_ENGINE: FHEEngine | None = None


def get_fhe_engine() -> FHEEngine | None:
    """Return a lazily initialized, process-wide FHEEngine so CKKS keygen runs once."""
    global _CACHED_ENGINE
    if not HAS_FHE:
        return None
    if _CACHED_ENGINE is None:
        with _ENGINE_LOCK:
            if _CACHED_ENGINE is None:
                _CACHED_ENGINE = FHEEngine()
    return _CACHED_ENGINE
