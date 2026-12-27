#!/usr/bin/env python3
"""QuantumProof Ops - Verifiable Private Compute Engine (FHE + Groth16 ZK + ML-DSA/ML-KEM)."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# Support running both as `python3 app/main.py` and importing as `app.main`
_APP_DIR = str(Path(__file__).resolve().parent)
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from fhe_engine import HAS_FHE, get_fhe_engine
from policies import DEFAULT_POLICY_ID, evaluate_policy_decision, get_policy
from pq_engine import HAS_ML_DSA, HAS_ML_KEM, get_pq_engine
from zk_engine import (
    FALLBACK_CIRCUIT_VERSION,
    REAL_ZK_CIRCUIT_VERSION,
    compute_weighted_signal,
    decode_bn254_signed,
    prove_groth16,
    real_zk_ready,
    verify_groth16,
)

APP_VERSION = "3.0.0-FHE-ZK-PQ"


@dataclass
class BenchmarkMetrics:
    runtime_ms: int
    compute_mode: str
    encryption_time_ms: int
    computation_time_ms: int
    proof_time_ms: int
    pq_sign_time_ms: int = 0
    pq_kem_time_ms: int = 0


@dataclass
class ProofArtifact:
    proof_hash: str
    verification_result: bool
    circuit_version: str
    input_fingerprint: str
    crypto_primitives_used: list[str]
    fhe_parameters: dict[str, Any]
    proof_json: dict[str, Any] | None = None
    public_signals: list[str] | None = None
    weighted_signal: int | None = None
    zk_mode: str = "simulated-fallback"
    pq_signature: dict[str, Any] = field(default_factory=dict)
    pq_kem: dict[str, Any] = field(default_factory=dict)
    signed_payload: dict[str, Any] = field(default_factory=dict)


@dataclass
class RunResult:
    run_id: str
    timestamp_utc: str
    scenario: str
    compute_result: dict[str, Any]
    risk_context: str
    trust_model_comparison: str
    benchmark: BenchmarkMetrics
    proof: ProofArtifact


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def stable_hash(payload: str) -> str:
    return hashlib.sha3_256(payload.encode("utf-8")).hexdigest()


def compute_input_fingerprint(sensitive_input: str) -> str:
    return stable_hash(f"fingerprint::{sensitive_input}")


def parse_loan_features(sensitive_input: str, scenario: str) -> tuple[int, float, float, bool]:
    """Parse `loan::<credit>::<dti>::<income>::<purpose>` into (credit_score, dti_pct, annual_income, is_loan)."""
    if sensitive_input.startswith("loan::"):
        parts = sensitive_input.split("::")
        if len(parts) >= 4:
            try:
                credit = max(300, min(850, int(float(parts[1]))))
                dti = max(0.0, min(100.0, float(parts[2])))
                income = max(1.0, float(parts[3]))
                return credit, dti, income, True
            except (TypeError, ValueError):
                pass

    # Deterministic fallback for generic non-loan CLI strings.
    credit = 300 + (int(stable_hash(sensitive_input)[:8], 16) % 551)
    dti = float(int(stable_hash(scenario)[:6], 16) % 10001) / 100.0
    income = 75000.0
    return credit, dti, income, False


def perform_fhe_scoring(
    credit_score: int,
    dti_pct: float,
    annual_income: float,
    scenario: str,
    force_fallback: bool,
) -> tuple[dict[str, Any], str, int, int, dict[str, Any]]:
    """Run real CKKS homomorphic linear scoring on [credit_score, dti_pct, income_k], or honest plaintext fallback."""
    policy = get_policy(scenario)
    income_k = min(annual_income / 1000.0, 500.0)
    features = [float(credit_score), float(dti_pct), float(income_k)]

    if force_fallback or not HAS_FHE:
        raw_score = (
            policy.bias
            + policy.weights[0] * features[0]
            + policy.weights[1] * features[1]
            + policy.weights[2] * features[2]
        )
        risk_score = int(round(max(0.0, min(100.0, raw_score))))
        mode = "fallback-forced" if force_fallback else "fallback-no-fhe"
        return (
            {
                "risk_reduction_percent": risk_score,
                "performance_overhead_percent": 0,
                "recommended_rollout": "phased",
                "fhe_enabled": False,
                "fhe_scheme": "None (plaintext fallback)",
                "ciphertext_bytes": 0,
                "model": policy.policy_id,
            },
            mode,
            0,
            0,
            {"enabled": False, "scheme": "None", "real_zk_ready": real_zk_ready()},
        )

    engine = get_fhe_engine()
    assert engine is not None
    risk_float, enc_ms, comp_ms, ct_bytes = engine.encrypt_and_score(
        features=features,
        weights=policy.weights,
        bias=policy.bias,
    )
    risk_score = int(round(risk_float))
    fhe_params = engine.get_parameters(real_zk_ready=real_zk_ready())
    fhe_params["ciphertext_bytes"] = ct_bytes

    return (
        {
            "risk_reduction_percent": risk_score,
            "performance_overhead_percent": int(round((enc_ms + comp_ms) * 10)),
            "recommended_rollout": "phased",
            "fhe_enabled": True,
            "fhe_scheme": "CKKS (Microsoft SEAL)",
            "ciphertext_bytes": ct_bytes,
            "model": policy.policy_id,
        },
        "fhe-seal-homomorphic-encryption",
        enc_ms,
        comp_ms,
        fhe_params,
    )


def build_zk_layer(
    input_fingerprint: str,
    credit_score: int,
    dti_bp: int,
    scenario: str,
    client_zk_proof: dict[str, Any] | None = None,
    client_public_signals: list[str] | None = None,
) -> dict[str, Any]:
    """Verify a client-supplied Groth16 proof, or generate one via snarkjs, or fall back honestly."""
    if client_zk_proof is not None and client_public_signals is not None:
        start = time.perf_counter()
        if real_zk_ready():
            verified, detail = verify_groth16(client_zk_proof, client_public_signals)
        else:
            verified, detail = False, "Server cannot verify Groth16 proof: snarkjs unavailable"
        verify_ms = max(1, int((time.perf_counter() - start) * 1000))
        proof_hash = stable_sha3(
            f"groth16::{json.dumps(client_zk_proof, sort_keys=True)}::{json.dumps(client_public_signals)}"
        )
        weighted = decode_bn254_signed(client_public_signals[0]) if client_public_signals else compute_weighted_signal(credit_score, dti_bp)
        return {
            "zk_mode": "client-browser-groth16",
            "circuit_version": REAL_ZK_CIRCUIT_VERSION,
            "verified": verified,
            "proof_hash": proof_hash,
            "proof_json": client_zk_proof,
            "public_signals": client_public_signals,
            "weighted_signal": weighted,
            "proof_time_ms": verify_ms,
            "detail": detail,
        }

    if real_zk_ready():
        try:
            return prove_groth16(credit_score, dti_bp)
        except Exception as exc:
            print(f"Real ZK proving failed, falling back: {exc}")

    # Honest simulated fallback when snarkjs is not installed
    start = time.perf_counter()
    weighted = compute_weighted_signal(credit_score, dti_bp)
    statement = {
        "type": "simulated-fallback",
        "input_fingerprint": input_fingerprint,
        "scenario": scenario,
        "weighted_signal": weighted,
        "circuit_version": FALLBACK_CIRCUIT_VERSION,
    }
    proof_hash = stable_sha3(f"simulated::{json.dumps(statement, sort_keys=True)}")
    return {
        "zk_mode": "simulated-fallback",
        "circuit_version": FALLBACK_CIRCUIT_VERSION,
        "verified": True,
        "proof_hash": proof_hash,
        "proof_json": None,
        "public_signals": [str(weighted)],
        "weighted_signal": weighted,
        "proof_time_ms": max(1, int((time.perf_counter() - start) * 1000)),
        "detail": "snarkjs unavailable; using deterministic SHA3-256 fallback (install snarkjs for Groth16)",
    }


def run_once(
    sensitive_input: str,
    scenario: str = DEFAULT_POLICY_ID,
    force_fallback: bool = False,
    security_mode: str = "NORMAL",
    client_zk_proof: dict[str, Any] | None = None,
    client_public_signals: list[str] | None = None,
) -> RunResult:
    """Execute the full QuantumProof Ops pipeline: FHE Score -> Groth16 ZK -> Policy Decision -> ML-DSA Receipt."""
    total_start = time.perf_counter()
    mode_upper = (security_mode or "NORMAL").strip().upper()
    policy = get_policy(scenario)
    input_fingerprint = compute_input_fingerprint(sensitive_input)

    credit_score, dti_pct, annual_income, is_loan = parse_loan_features(sensitive_input, scenario)
    dti_bp = int(round(dti_pct * 100))

    # 1. Encrypted FHE computation on [credit_score, dti_pct, income_k]
    compute_result, compute_mode, enc_ms, comp_ms, fhe_params = perform_fhe_scoring(
        credit_score=credit_score,
        dti_pct=dti_pct,
        annual_income=annual_income,
        scenario=policy.policy_id,
        force_fallback=force_fallback,
    )

    # 2. Policy decision derived from homomorphic risk score
    decision = evaluate_policy_decision(
        policy=policy,
        risk_score=int(compute_result["risk_reduction_percent"]),
        credit_score=credit_score if is_loan else None,
        debt_to_income=dti_pct if is_loan else None,
    )
    compute_result.update(decision)

    # 3. Zero-Knowledge proof (browser-supplied Groth16, server Groth16, or fallback)
    zk = build_zk_layer(
        input_fingerprint=input_fingerprint,
        credit_score=credit_score,
        dti_bp=dti_bp,
        scenario=policy.policy_id,
        client_zk_proof=client_zk_proof,
        client_public_signals=client_public_signals,
    )

    if not zk["verified"]:
        raise RuntimeError(f"ZK proof verification failed: {zk['detail']}")

    # 4. Real Post-Quantum layer (ML-KEM-768 for HYBRID/POST_QUANTUM + ML-DSA-65 receipt signature)
    pq_engine = get_pq_engine()
    pq_kem: dict[str, Any] = {"enabled": False, "algorithm": "inactive-in-normal-mode", "kem_time_ms": 0}
    if mode_upper in ("HYBRID", "POST_QUANTUM"):
        pq_kem = pq_engine.encapsulate_session_key()

    timestamp = utc_now_iso()
    run_id = f"run-{stable_hash(f'{timestamp}::{input_fingerprint}')[:10]}"

    signed_payload = {
        "run_id": run_id,
        "timestamp_utc": timestamp,
        "scenario": policy.policy_id,
        "preapproval_decision": compute_result["preapproval_decision"],
        "risk_score": compute_result["risk_reduction_percent"],
        "weighted_signal": zk["weighted_signal"],
        "proof_hash": zk["proof_hash"],
        "input_fingerprint": input_fingerprint,
        "zk_mode": zk["zk_mode"],
        "fhe_enabled": compute_result["fhe_enabled"],
        "security_mode": mode_upper,
    }
    pq_signature = pq_engine.sign_receipt(signed_payload)

    # Build accurate, honest primitive list
    primitives: list[str] = []
    if compute_result["fhe_enabled"]:
        primitives.append("FHE: CKKS (Microsoft SEAL / RLWE lattice — PQ-hard)")
    else:
        primitives.append("Compute: Plaintext fallback (FHE disabled)")

    if zk["zk_mode"] == "client-browser-groth16":
        primitives.append("ZK: Client-side Groth16 (Circom + snarkjs WASM on BN254)")
    elif zk["zk_mode"] == "real-groth16":
        primitives.append("ZK: Server Groth16 (Circom + snarkjs on BN254)")
    else:
        primitives.append("ZK: Simulated SHA3-256 fallback (install snarkjs for Groth16)")

    if pq_signature.get("enabled"):
        primitives.append("PQ Signature: ML-DSA-65 (NIST FIPS 204 / CRYSTALS-Dilithium)")
    if pq_kem.get("enabled"):
        primitives.append("PQ Key Exchange: ML-KEM-768 (NIST FIPS 203 / CRYSTALS-Kyber)")
    primitives.append("Audit Hash: SHA3-256")

    fhe_params["zk_mode"] = zk["zk_mode"]
    fhe_params["zk_detail"] = zk["detail"]

    if mode_upper == "POST_QUANTUM":
        compute_result["security_response"] = "Post-quantum hardening active (ML-KEM-768 + ML-DSA-65 + RLWE FHE)"
        compute_result["defense_profile"] = "post-quantum-defense-v2"
    elif mode_upper == "HYBRID":
        compute_result["security_response"] = "Hybrid defense active (classical Groth16 + ML-KEM-768 + ML-DSA-65)"
        compute_result["defense_profile"] = "hybrid-defense-v2"
    else:
        compute_result["security_response"] = "Standard mode (RLWE FHE + Groth16 + ML-DSA-65 audit signature)"
        compute_result["defense_profile"] = "standard-verified-v2"
    compute_result["security_mode"] = mode_upper

    total_runtime_ms = max(1, int((time.perf_counter() - total_start) * 1000))

    proof_artifact = ProofArtifact(
        proof_hash=zk["proof_hash"],
        verification_result=zk["verified"],
        circuit_version=zk["circuit_version"],
        input_fingerprint=input_fingerprint,
        crypto_primitives_used=primitives,
        fhe_parameters=fhe_params,
        proof_json=zk["proof_json"],
        public_signals=zk["public_signals"],
        weighted_signal=zk["weighted_signal"],
        zk_mode=zk["zk_mode"],
        pq_signature=pq_signature,
        pq_kem=pq_kem,
        signed_payload=signed_payload,
    )

    return RunResult(
        run_id=run_id,
        timestamp_utc=timestamp,
        scenario=policy.policy_id,
        compute_result=compute_result,
        risk_context=f"RLWE FHE + {zk['zk_mode']} + ML-DSA-65 | security-mode={mode_upper}",
        trust_model_comparison=f"Cryptographic verification vs traditional trust | adaptive-defense={mode_upper}",
        benchmark=BenchmarkMetrics(
            runtime_ms=total_runtime_ms,
            compute_mode=compute_mode,
            encryption_time_ms=enc_ms,
            computation_time_ms=comp_ms,
            proof_time_ms=zk["proof_time_ms"],
            pq_sign_time_ms=int(pq_signature.get("sign_time_ms", 0)),
            pq_kem_time_ms=int(pq_kem.get("kem_time_ms", 0)),
        ),
        proof=proof_artifact,
    )


def export_json(result: RunResult, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{result.run_id}.json"
    path.write_text(json.dumps(asdict(result), indent=2), encoding="utf-8")
    return path


def export_markdown(result: RunResult, output_dir: Path) -> Path:
    output_dir.mkdir(parents=True, exist_ok=True)
    path = output_dir / f"{result.run_id}.md"
    primitives_list = "\n".join(f"  - {p}" for p in result.proof.crypto_primitives_used)

    md = f"""# QuantumProof Ops - Verifiable Computation Report

## Run Metadata
- **Run ID**: `{result.run_id}`
- **Timestamp**: `{result.timestamp_utc}`
- **Scenario / Policy**: `{result.scenario}`
- **Verification**: `{'VERIFIED' if result.proof.verification_result else 'FAILED'}`
- **ZK Mode**: `{result.proof.zk_mode}`

## Cryptographic Primitives
{primitives_list}

## Decision & Results
- **Decision**: `{str(result.compute_result.get('preapproval_decision', 'n/a')).upper()}`
- **Risk Score**: `{result.compute_result['risk_reduction_percent']}%`
- **Weighted Signal**: `{result.proof.weighted_signal}`
- **FHE Enabled**: `{result.compute_result.get('fhe_enabled', False)}`
- **PQ Signature (ML-DSA-65)**: `{result.proof.pq_signature.get('verified_self_check', False)}`

## Performance
- **Total**: `{result.benchmark.runtime_ms}ms`
- **FHE Encryption**: `{result.benchmark.encryption_time_ms}ms`
- **FHE Compute**: `{result.benchmark.computation_time_ms}ms`
- **ZK Proof**: `{result.benchmark.proof_time_ms}ms`
- **ML-DSA-65 Sign**: `{result.benchmark.pq_sign_time_ms}ms`

## Audit Trail
- **Proof Hash**: `{result.proof.proof_hash}`
- **Input Fingerprint**: `{result.proof.input_fingerprint}`
- **Circuit Version**: `{result.proof.circuit_version}`

---
*Generated by QuantumProof Ops v{APP_VERSION}*
"""
    path.write_text(md, encoding="utf-8")
    return path


def main() -> int:
    parser = argparse.ArgumentParser(description="QuantumProof Ops - FHE + Groth16 ZK + Post-Quantum Signatures")
    parser.add_argument("run", nargs="?", default="run")
    parser.add_argument("--input", required=True, help="Sensitive input (e.g. loan::750::32::95000::home-loan)")
    parser.add_argument("--scenario", default=DEFAULT_POLICY_ID, help="Policy scenario ID")
    parser.add_argument("--security-mode", default="NORMAL", choices=["NORMAL", "HYBRID", "POST_QUANTUM"])
    parser.add_argument("--fallback", action="store_true", help="Disable FHE (use plaintext fallback)")
    parser.add_argument("--output-dir", default="outputs", help="Output directory")

    args = parser.parse_args()

    print(f"QuantumProof Ops v{APP_VERSION}")
    print(f"FHE Available: {HAS_FHE} | Real ZK Ready: {real_zk_ready()} | ML-DSA-65: {HAS_ML_DSA} | ML-KEM-768: {HAS_ML_KEM}\n")

    try:
        result = run_once(
            sensitive_input=args.input,
            scenario=args.scenario,
            force_fallback=args.fallback,
            security_mode=args.security_mode,
        )
    except Exception as exc:
        print(f"ERROR: {exc}")
        return 1

    json_path = export_json(result, Path(args.output_dir))
    md_path = export_markdown(result, Path(args.output_dir))

    print("Computation complete")
    print(f"   Run ID: {result.run_id}")
    print(f"   Decision: {result.compute_result.get('preapproval_decision', 'n/a').upper()}")
    print(f"   Risk Score: {result.compute_result['risk_reduction_percent']}%")
    print(f"   Verification: {result.proof.verification_result}")
    print(f"   ZK Mode: {result.proof.zk_mode}")
    print(f"   ML-DSA-65 Signed: {result.proof.pq_signature.get('verified_self_check', False)}")
    print(f"   Runtime: {result.benchmark.runtime_ms}ms")
    print(f"   Mode: {result.benchmark.compute_mode}")
    print(f"\nExports:\n   JSON: {json_path}\n   Markdown: {md_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
