"""Zero-Knowledge proof engine (Circom + snarkjs Groth16) with independent verification."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Any

ZK_ROOT = Path(__file__).resolve().parent.parent / "zk"
ZK_ARTIFACTS = ZK_ROOT / "artifacts"
ZK_WASM = ZK_ARTIFACTS / "loan_signal_js" / "loan_signal.wasm"
ZK_ZKEY = ZK_ARTIFACTS / "loan_signal_final.zkey"
ZK_VKEY = ZK_ARTIFACTS / "verification_key.json"
LOCAL_SNARKJS = Path(__file__).resolve().parent.parent / "frontend" / "node_modules" / ".bin" / "snarkjs"

REAL_ZK_CIRCUIT_VERSION = "loan-signal-groth16-v1"
FALLBACK_CIRCUIT_VERSION = "simulated-fallback-v1"
BN254_FIELD_PRIME = 21888242871839275222246405745257275088548364400416034343698204186575808495617


def decode_bn254_signed(raw: str | int) -> int:
    """Convert a BN254 finite-field element string back to a signed Python int."""
    val = int(raw)
    if val > BN254_FIELD_PRIME // 2:
        return val - BN254_FIELD_PRIME
    return val


def stable_sha3(payload: str) -> str:
    return hashlib.sha3_256(payload.encode("utf-8")).hexdigest()


def find_snarkjs() -> str | None:
    """Locate snarkjs binary on PATH or in frontend/node_modules/.bin."""
    global_bin = shutil.which("snarkjs")
    if global_bin:
        return global_bin
    if LOCAL_SNARKJS.exists():
        return str(LOCAL_SNARKJS)
    return None


def real_zk_ready() -> bool:
    return (
        find_snarkjs() is not None
        and ZK_WASM.exists()
        and ZK_ZKEY.exists()
        and ZK_VKEY.exists()
    )


def load_verification_key() -> dict[str, Any] | None:
    if not ZK_VKEY.exists():
        return None
    return json.loads(ZK_VKEY.read_text(encoding="utf-8"))


def compute_weighted_signal(credit_score: int, dti_bp: int) -> int:
    """Exact match to zk/circuits/loan_signal.circom: creditScore * 100 - debtToIncomeBp * 120."""
    return credit_score * 100 - dti_bp * 120


def _run_cmd(args: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(args, check=True, text=True, capture_output=True)


def prove_groth16(credit_score: int, dti_bp: int) -> dict[str, Any]:
    """Generate and verify a real Groth16 proof via snarkjs; returns full verifiable artifacts."""
    snarkjs_bin = find_snarkjs()
    if not snarkjs_bin:
        raise RuntimeError("snarkjs binary not found")

    start = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="qp-zk-") as td:
        temp_dir = Path(td)
        input_path = temp_dir / "input.json"
        witness_path = temp_dir / "witness.wtns"
        proof_path = temp_dir / "proof.json"
        public_path = temp_dir / "public.json"

        input_path.write_text(
            json.dumps({"creditScore": str(credit_score), "debtToIncomeBp": str(dti_bp)}),
            encoding="utf-8",
        )

        _run_cmd([snarkjs_bin, "wtns", "calculate", str(ZK_WASM), str(input_path), str(witness_path)])
        _run_cmd([snarkjs_bin, "groth16", "prove", str(ZK_ZKEY), str(witness_path), str(proof_path), str(public_path)])
        verify = _run_cmd([snarkjs_bin, "groth16", "verify", str(ZK_VKEY), str(public_path), str(proof_path)])

        verified = "OK!" in verify.stdout
        proof_obj = json.loads(proof_path.read_text(encoding="utf-8"))
        public_signals = json.loads(public_path.read_text(encoding="utf-8"))

    proof_time_ms = max(1, int((time.perf_counter() - start) * 1000))
    proof_hash = stable_sha3(
        f"groth16::{json.dumps(proof_obj, sort_keys=True)}::{json.dumps(public_signals)}"
    )

    return {
        "zk_mode": "real-groth16",
        "circuit_version": REAL_ZK_CIRCUIT_VERSION,
        "verified": verified,
        "proof_hash": proof_hash,
        "proof_json": proof_obj,
        "public_signals": public_signals,
        "weighted_signal": decode_bn254_signed(public_signals[0]) if public_signals else compute_weighted_signal(credit_score, dti_bp),
        "proof_time_ms": proof_time_ms,
        "detail": f"public={public_signals}",
    }


def verify_groth16(proof_json: dict[str, Any], public_signals: list[str]) -> tuple[bool, str]:
    """Independently verify a Groth16 proof + public signals against zk/artifacts/verification_key.json."""
    snarkjs_bin = find_snarkjs()
    if not snarkjs_bin or not ZK_VKEY.exists():
        return False, "snarkjs or verification_key.json not available on server"

    try:
        with tempfile.TemporaryDirectory(prefix="qp-zk-verify-") as td:
            temp_dir = Path(td)
            proof_path = temp_dir / "proof.json"
            public_path = temp_dir / "public.json"
            proof_path.write_text(json.dumps(proof_json), encoding="utf-8")
            public_path.write_text(json.dumps(public_signals), encoding="utf-8")

            verify = subprocess.run(
                [snarkjs_bin, "groth16", "verify", str(ZK_VKEY), str(public_path), str(proof_path)],
                text=True,
                capture_output=True,
                check=False,
            )
            if verify.returncode == 0 and "OK!" in verify.stdout:
                return True, "Groth16 pairing check passed (OK!)"
            return False, (verify.stderr or verify.stdout or "Invalid Groth16 proof").strip()
    except Exception as exc:
        return False, f"Verification error: {exc}"
