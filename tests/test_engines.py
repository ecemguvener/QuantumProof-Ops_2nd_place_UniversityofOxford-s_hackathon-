"""Comprehensive unit and API tests for QuantumProof Ops v3.0 engines."""

from __future__ import annotations

import copy
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_DIR = ROOT / "app"
if str(APP_DIR) not in sys.path:
    sys.path.insert(0, str(APP_DIR))

import api as api_module
from main import run_once
from pq_engine import get_pq_engine
from zk_engine import compute_weighted_signal, prove_groth16, real_zk_ready, verify_groth16


def test_fhe_scoring_matches_expected_bands():
    approve = run_once("loan::782::24::120000::home-loan", scenario="private-loan-preapproval", force_fallback=False)
    review = run_once("loan::666::41::72000::auto-loan", scenario="private-loan-preapproval", force_fallback=False)
    decline = run_once("loan::560::63::43000::personal-loan", scenario="private-loan-preapproval", force_fallback=False)

    assert approve.compute_result["fhe_enabled"] is True
    assert approve.compute_result["preapproval_decision"] == "approve"
    assert approve.compute_result["risk_reduction_percent"] <= 45

    assert review.compute_result["preapproval_decision"] == "review"
    assert 45 < review.compute_result["risk_reduction_percent"] <= 70

    assert decline.compute_result["preapproval_decision"] == "decline"
    assert decline.compute_result["risk_reduction_percent"] > 70


def test_force_fallback_actually_disables_fhe():
    res = run_once("loan::782::24::120000::home-loan", scenario="private-loan-preapproval", force_fallback=True)
    assert res.compute_result["fhe_enabled"] is False
    assert res.benchmark.compute_mode == "fallback-forced"
    assert res.compute_result["preapproval_decision"] == "approve"


def test_pq_ml_dsa_65_signature_and_tamper_detection():
    pq = get_pq_engine()
    payload = {"run_id": "run-test", "decision": "decline", "risk_score": 88}
    sig_info = pq.sign_receipt(payload)
    assert sig_info["enabled"] is True
    assert sig_info["verified_self_check"] is True

    ok, _ = pq.verify_receipt(payload, sig_info["signature_b64"], sig_info["public_key_b64"])
    assert ok is True

    tampered = copy.deepcopy(payload)
    tampered["decision"] = "approve"
    bad_ok, _ = pq.verify_receipt(tampered, sig_info["signature_b64"], sig_info["public_key_b64"])
    assert bad_ok is False


def test_pq_ml_kem_768_encapsulation():
    kem = get_pq_engine().encapsulate_session_key()
    assert kem["enabled"] is True
    assert kem["shared_secret_match"] is True
    assert kem["ciphertext_bytes"] == 1088
    assert kem["shared_secret_bytes"] == 32


def test_groth16_prove_and_tamper_detection():
    if not real_zk_ready():
        return
    zk = prove_groth16(credit_score=782, dti_bp=2400)
    assert zk["verified"] is True
    assert zk["weighted_signal"] == compute_weighted_signal(782, 2400)

    ok, _ = verify_groth16(zk["proof_json"], zk["public_signals"])
    assert ok is True

    tampered_public = [str(int(zk["public_signals"][0]) + 1)]
    bad_ok, _ = verify_groth16(zk["proof_json"], tampered_public)
    assert bad_ok is False


def test_api_compute_and_independent_verify_endpoints():
    client = api_module.app.test_client()

    status_res = client.get("/api/status")
    assert status_res.status_code == 200
    assert status_res.get_json()["ml_dsa_available"] is True

    policies_res = client.get("/api/policies")
    assert policies_res.status_code == 200
    assert len(policies_res.get_json()["policies"]) >= 3

    comp_res = client.post(
        "/api/compute",
        json={
            "scenario": "private-loan-preapproval",
            "securityMode": "POST_QUANTUM",
            "loanProfile": {
                "creditScore": 782,
                "debtToIncome": 24,
                "annualIncome": 120000,
                "purpose": "home-loan",
            },
        },
    )
    assert comp_res.status_code == 200
    result = comp_res.get_json()["result"]
    assert result["proof"]["pq_signature"]["verified_self_check"] is True
    assert result["proof"]["pq_kem"]["enabled"] is True

    # Independent verification passes on authentic receipt
    verify_payload = {
        "signedPayload": result["proof"]["signed_payload"],
        "pqSignatureB64": result["proof"]["pq_signature"]["signature_b64"],
        "pqPublicKeyB64": result["proof"]["pq_signature"]["public_key_b64"],
        "proofJson": result["proof"]["proof_json"],
        "publicSignals": result["proof"]["public_signals"],
    }
    v_ok = client.post("/api/verify", json=verify_payload)
    assert v_ok.status_code == 200
    assert v_ok.get_json()["overall_valid"] is True

    # Tampering flips overall_valid to False
    tampered_payload = copy.deepcopy(verify_payload)
    tampered_payload["signedPayload"]["preapproval_decision"] = "decline"
    v_bad = client.post("/api/verify", json=tampered_payload)
    assert v_bad.status_code == 200
    assert v_bad.get_json()["overall_valid"] is False
    assert v_bad.get_json()["checks"]["ml_dsa_65"]["valid"] is False
