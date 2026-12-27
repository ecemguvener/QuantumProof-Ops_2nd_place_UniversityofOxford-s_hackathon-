"""Post-Quantum Cryptography engine: real NIST FIPS 204 (ML-DSA-65) & FIPS 203 (ML-KEM-768)."""

from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from typing import Any

try:
    from dilithium_py.ml_dsa import ML_DSA_65
    HAS_ML_DSA = True
except ImportError:
    ML_DSA_65 = None
    HAS_ML_DSA = False

try:
    from kyber_py.ml_kem import ML_KEM_768
    HAS_ML_KEM = True
except ImportError:
    ML_KEM_768 = None
    HAS_ML_KEM = False


def _canonical_bytes(payload: dict[str, Any]) -> bytes:
    """Deterministic UTF-8 serialization used as the signed message."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


class PostQuantumEngine:
    """Holds a process-scoped ML-DSA-65 signing keypair and ML-KEM-768 encapsulation keypair."""

    def __init__(self) -> None:
        self.ml_dsa_pk: bytes | None = None
        self.ml_dsa_sk: bytes | None = None
        self.ml_kem_ek: bytes | None = None
        self.ml_kem_dk: bytes | None = None

        if HAS_ML_DSA:
            self.ml_dsa_pk, self.ml_dsa_sk = ML_DSA_65.keygen()
        if HAS_ML_KEM:
            self.ml_kem_ek, self.ml_kem_dk = ML_KEM_768.keygen()

    def status(self) -> dict[str, Any]:
        return {
            "ml_dsa_available": HAS_ML_DSA,
            "ml_kem_available": HAS_ML_KEM,
            "signature_algorithm": "ML-DSA-65 (NIST FIPS 204 / CRYSTALS-Dilithium)" if HAS_ML_DSA else "unavailable",
            "kem_algorithm": "ML-KEM-768 (NIST FIPS 203 / CRYSTALS-Kyber)" if HAS_ML_KEM else "unavailable",
            "public_key_bytes": len(self.ml_dsa_pk) if self.ml_dsa_pk else 0,
        }

    def sign_receipt(self, signed_payload: dict[str, Any]) -> dict[str, Any]:
        """Sign an audit receipt payload with ML-DSA-65."""
        if not HAS_ML_DSA or self.ml_dsa_sk is None or self.ml_dsa_pk is None:
            return {
                "enabled": False,
                "algorithm": "unavailable",
                "signature_b64": None,
                "public_key_b64": None,
                "sign_time_ms": 0,
                "verified_self_check": False,
            }

        msg = _canonical_bytes(signed_payload)
        start = time.perf_counter()
        sig = ML_DSA_65.sign(self.ml_dsa_sk, msg)
        sign_time_ms = max(1, int((time.perf_counter() - start) * 1000))
        verified = bool(ML_DSA_65.verify(self.ml_dsa_pk, msg, sig))

        return {
            "enabled": True,
            "algorithm": "ML-DSA-65 (NIST FIPS 204)",
            "signature_b64": base64.b64encode(sig).decode("ascii"),
            "public_key_b64": base64.b64encode(self.ml_dsa_pk).decode("ascii"),
            "signature_bytes": len(sig),
            "public_key_bytes": len(self.ml_dsa_pk),
            "payload_sha3_256": hashlib.sha3_256(msg).hexdigest(),
            "sign_time_ms": sign_time_ms,
            "verified_self_check": verified,
        }

    def verify_receipt(
        self,
        signed_payload: dict[str, Any],
        signature_b64: str,
        public_key_b64: str | None = None,
    ) -> tuple[bool, str]:
        """Verify an ML-DSA-65 signature over signed_payload."""
        if not HAS_ML_DSA:
            return False, "ML-DSA-65 library (dilithium-py) not installed"

        try:
            sig = base64.b64decode(signature_b64)
            pk = base64.b64decode(public_key_b64) if public_key_b64 else self.ml_dsa_pk
            if not pk:
                return False, "Missing ML-DSA-65 public key"
            msg = _canonical_bytes(signed_payload)
            ok = bool(ML_DSA_65.verify(pk, msg, sig))
            if ok:
                return True, "ML-DSA-65 post-quantum signature valid"
            return False, "ML-DSA-65 signature mismatch (receipt was tampered or wrong key)"
        except Exception as exc:
            return False, f"ML-DSA-65 verification error: {exc}"

    def encapsulate_session_key(self) -> dict[str, Any]:
        """Run a real ML-KEM-768 encapsulate + decapsulate round-trip for HYBRID/POST_QUANTUM modes."""
        if not HAS_ML_KEM or self.ml_kem_ek is None or self.ml_kem_dk is None:
            return {"enabled": False, "algorithm": "unavailable", "kem_time_ms": 0}

        start = time.perf_counter()
        shared_secret, ciphertext = ML_KEM_768.encaps(self.ml_kem_ek)
        decapsulated = ML_KEM_768.decaps(self.ml_kem_dk, ciphertext)
        kem_time_ms = max(1, int((time.perf_counter() - start) * 1000))

        return {
            "enabled": True,
            "algorithm": "ML-KEM-768 (NIST FIPS 203)",
            "ciphertext_bytes": len(ciphertext),
            "shared_secret_bytes": len(shared_secret),
            "shared_secret_match": shared_secret == decapsulated,
            "session_key_fingerprint": hashlib.sha3_256(shared_secret).hexdigest()[:24],
            "kem_time_ms": kem_time_ms,
        }


_PQ_LOCK = threading.Lock()
_PQ_ENGINE: PostQuantumEngine | None = None


def get_pq_engine() -> PostQuantumEngine:
    global _PQ_ENGINE
    if _PQ_ENGINE is None:
        with _PQ_LOCK:
            if _PQ_ENGINE is None:
                _PQ_ENGINE = PostQuantumEngine()
    return _PQ_ENGINE
