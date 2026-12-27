#!/usr/bin/env python3
"""Flask API for QuantumProof Ops - verifiable private compute + independent receipt verification."""

from __future__ import annotations

import os
import sys
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path

from flask import Flask, jsonify, request
from flask_cors import CORS

_APP_DIR = str(Path(__file__).resolve().parent)
if _APP_DIR not in sys.path:
    sys.path.insert(0, _APP_DIR)

from main import APP_VERSION, HAS_FHE, run_once
from policies import DEFAULT_POLICY_ID, list_policies
from pq_engine import HAS_ML_DSA, HAS_ML_KEM, get_pq_engine
from zk_engine import load_verification_key, real_zk_ready, verify_groth16

app = Flask(__name__)
CORS(app)


def validate_loan_profile(loan_profile: dict) -> tuple[bool, str | None]:
    try:
        credit_score = int(loan_profile.get("creditScore"))
        debt_to_income = float(loan_profile.get("debtToIncome"))
        annual_income = float(loan_profile.get("annualIncome"))
    except (TypeError, ValueError):
        return False, "loanProfile fields must be numeric"

    if not 300 <= credit_score <= 850:
        return False, "creditScore must be between 300 and 850"
    if not 0 <= debt_to_income <= 100:
        return False, "debtToIncome must be between 0 and 100"
    if annual_income <= 0:
        return False, "annualIncome must be greater than 0"

    return True, None


def simulate_quantum_threat(attack_type: str, current_mode: str) -> dict:
    """Simulate quantum threat escalation and trigger real ML-KEM-768 key encapsulation."""
    attack = (attack_type or "").strip().lower()
    previous_mode = (current_mode or "NORMAL").strip().upper()

    if attack == "grover":
        new_mode = "POST_QUANTUM" if previous_mode == "HYBRID" else "HYBRID"
        threat_level = "elevated"
        detector_summary = "Grover-style quadratic search escalation (mitigated by 256-bit SHA3 & lattice key sizes)"
    elif attack == "shor":
        new_mode = "POST_QUANTUM"
        threat_level = "critical"
        detector_summary = "Shor-style factoring/discrete-log threat (breaks RSA/ECC/BN254; lattice KEM/DSA remain hard)"
    else:
        raise ValueError("attackType must be 'grover' or 'shor'")

    kem_result = get_pq_engine().encapsulate_session_key()

    return {
        "attack_type": attack,
        "detected": True,
        "threat_level": threat_level,
        "previous_mode": previous_mode,
        "new_mode": new_mode,
        "detector_summary": detector_summary,
        "auto_response": f"Security mode switched from {previous_mode} to {new_mode}",
        "post_quantum_stack": [
            "ML-KEM-768 (NIST FIPS 203 / Kyber)",
            "ML-DSA-65 (NIST FIPS 204 / Dilithium)",
            "RLWE CKKS FHE (Microsoft SEAL)",
            "SHA3-256 (audit hashing)",
        ],
        "kem_handshake": kem_result,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }


@app.route("/api/status", methods=["GET"])
def status():
    pq = get_pq_engine().status()
    return jsonify(
        {
            "fhe_available": HAS_FHE,
            "real_zk_ready": real_zk_ready(),
            "ml_dsa_available": HAS_ML_DSA,
            "ml_kem_available": HAS_ML_KEM,
            "pq": pq,
            "version": APP_VERSION,
            "library": "Microsoft SEAL (TenSEAL)" if HAS_FHE else "None",
            "policies_count": len(list_policies()),
            "status": "ready",
        }
    )


@app.route("/api/policies", methods=["GET"])
def policies():
    return jsonify({"success": True, "policies": list_policies()})


@app.route("/api/zk/vkey", methods=["GET"])
def zk_vkey():
    vkey = load_verification_key()
    if not vkey:
        return jsonify({"success": False, "error": "verification_key.json not found"}), 404
    return jsonify({"success": True, "verification_key": vkey})


@app.route("/api/compute", methods=["POST"])
def compute():
    """Run verifiable private computation (FHE + Groth16 ZK + ML-DSA-65 receipt)."""
    try:
        data = request.get_json() or {}
        scenario = data.get("scenario", DEFAULT_POLICY_ID)
        force_fallback = bool(data.get("forceFallback", False))
        security_mode = str(data.get("securityMode", "NORMAL")).upper()
        client_zk_proof = data.get("clientZkProof")
        client_public_signals = data.get("clientPublicSignals")
        loan_profile = data.get("loanProfile")

        if loan_profile:
            ok, error = validate_loan_profile(loan_profile)
            if not ok:
                return jsonify({"success": False, "error": error}), 400

            credit_score = int(loan_profile["creditScore"])
            debt_to_income = float(loan_profile["debtToIncome"])
            annual_income = float(loan_profile["annualIncome"])
            purpose = str(loan_profile.get("purpose", "general")).strip() or "general"
            sensitive_input = f"loan::{credit_score}::{debt_to_income:.2f}::{annual_income:.2f}::{purpose}"
        else:
            sensitive_input = data.get("sensitiveInput", "")
            if not sensitive_input:
                return jsonify({"success": False, "error": "sensitiveInput or loanProfile required"}), 400

        result = run_once(
            sensitive_input=sensitive_input,
            scenario=scenario,
            force_fallback=force_fallback,
            security_mode=security_mode,
            client_zk_proof=client_zk_proof,
            client_public_signals=client_public_signals,
        )
        return jsonify({"success": True, "result": asdict(result)})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 500


@app.route("/api/verify", methods=["POST"])
def verify_receipt():
    """Independently verify a receipt's ML-DSA-65 post-quantum signature and Groth16 ZK proof."""
    try:
        data = request.get_json() or {}
        signed_payload = data.get("signedPayload")
        pq_signature_b64 = data.get("pqSignatureB64")
        pq_public_key_b64 = data.get("pqPublicKeyB64")
        proof_json = data.get("proofJson")
        public_signals = data.get("publicSignals")

        if not signed_payload or not isinstance(signed_payload, dict):
            return jsonify({"success": False, "error": "signedPayload object is required"}), 400

        checks: dict[str, dict] = {}
        overall_valid = True

        # 1. Verify ML-DSA-65 post-quantum signature
        if pq_signature_b64:
            sig_ok, sig_detail = get_pq_engine().verify_receipt(
                signed_payload=signed_payload,
                signature_b64=pq_signature_b64,
                public_key_b64=pq_public_key_b64,
            )
            checks["ml_dsa_65"] = {"valid": sig_ok, "detail": sig_detail}
            overall_valid = overall_valid and sig_ok
        else:
            checks["ml_dsa_65"] = {"valid": False, "detail": "No ML-DSA-65 signature provided"}
            overall_valid = False

        # 2. Verify Groth16 ZK proof if included
        if proof_json is not None and public_signals is not None:
            zk_ok, zk_detail = verify_groth16(proof_json, public_signals)
            checks["groth16_zk"] = {"valid": zk_ok, "detail": zk_detail}
            overall_valid = overall_valid and zk_ok
        else:
            checks["groth16_zk"] = {
                "valid": None,
                "detail": "No Groth16 proof.json included in request (signature-only verification)",
            }

        return jsonify(
            {
                "success": True,
                "overall_valid": overall_valid,
                "checks": checks,
                "verified_at_utc": datetime.now(timezone.utc).isoformat(),
            }
        )
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/quantum/simulate", methods=["POST"])
def quantum_simulate():
    """Simulate quantum threat escalation and run real ML-KEM-768 key encapsulation."""
    try:
        data = request.get_json() or {}
        simulation = simulate_quantum_threat(
            attack_type=data.get("attackType"),
            current_mode=data.get("currentMode", "NORMAL"),
        )
        return jsonify({"success": True, "simulation": simulation})
    except Exception as exc:
        return jsonify({"success": False, "error": str(exc)}), 400


@app.route("/api/health", methods=["GET"])
def health():
    return jsonify(
        {
            "status": "healthy",
            "fhe_enabled": HAS_FHE,
            "real_zk_ready": real_zk_ready(),
            "ml_dsa_available": HAS_ML_DSA,
            "ml_kem_available": HAS_ML_KEM,
        }
    )


if __name__ == "__main__":
    port = int(os.getenv("PORT", "5001"))
    debug = os.getenv("FLASK_DEBUG", "0") == "1"
    print(f"QuantumProof Ops API v{APP_VERSION}")
    print(f"FHE: {HAS_FHE} | Real ZK: {real_zk_ready()} | ML-DSA-65: {HAS_ML_DSA} | ML-KEM-768: {HAS_ML_KEM}")
    print(f"Starting server at http://localhost:{port}")
    app.run(debug=debug, port=port, host="0.0.0.0")
