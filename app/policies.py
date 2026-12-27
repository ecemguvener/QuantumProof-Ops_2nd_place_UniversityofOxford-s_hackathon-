"""Policy registry for QuantumProof Ops verifiable decision workflows."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any


@dataclass(frozen=True)
class ScoringPolicy:
    policy_id: str
    name: str
    description: str
    # Linear weights applied homomorphically to [credit_score, dti_pct, income_k]
    weights: tuple[float, float, float]
    bias: float
    approve_max_risk: int
    review_max_risk: int
    approve_min_credit: int
    approve_max_dti: float
    review_min_credit: int
    review_max_dti: float

    def to_public_dict(self) -> dict[str, Any]:
        return asdict(self)


POLICIES: dict[str, ScoringPolicy] = {
    "private-loan-preapproval": ScoringPolicy(
        policy_id="private-loan-preapproval",
        name="Private Loan Pre-Approval",
        description="Standard consumer loan pre-approval using encrypted credit, DTI, and income scoring.",
        weights=(-0.13, 0.85, -0.05),
        bias=115.0,
        approve_max_risk=45,
        review_max_risk=70,
        approve_min_credit=720,
        approve_max_dti=35.0,
        review_min_credit=640,
        review_max_dti=45.0,
    ),
    "high-value-mortgage": ScoringPolicy(
        policy_id="high-value-mortgage",
        name="High-Value Mortgage Underwriting",
        description="Stricter underwriting thresholds with higher sensitivity to debt-to-income ratio.",
        weights=(-0.14, 1.05, -0.06),
        bias=118.0,
        approve_max_risk=38,
        review_max_risk=62,
        approve_min_credit=750,
        approve_max_dti=30.0,
        review_min_credit=680,
        review_max_dti=40.0,
    ),
    "sme-credit-line": ScoringPolicy(
        policy_id="sme-credit-line",
        name="SME Working-Capital Line",
        description="Flexible credit line policy placing greater weight on annual cashflow/income.",
        weights=(-0.11, 0.70, -0.09),
        bias=108.0,
        approve_max_risk=50,
        review_max_risk=75,
        approve_min_credit=690,
        approve_max_dti=40.0,
        review_min_credit=610,
        review_max_dti=52.0,
    ),
}

DEFAULT_POLICY_ID = "private-loan-preapproval"


def get_policy(scenario: str | None) -> ScoringPolicy:
    key = (scenario or DEFAULT_POLICY_ID).strip().lower()
    return POLICIES.get(key, POLICIES[DEFAULT_POLICY_ID])


def list_policies() -> list[dict[str, Any]]:
    return [policy.to_public_dict() for policy in POLICIES.values()]


def evaluate_policy_decision(
    policy: ScoringPolicy,
    risk_score: int,
    credit_score: int | None = None,
    debt_to_income: float | None = None,
) -> dict[str, str]:
    """Derive a pre-approval decision from the homomorphic risk score (and optional bounds)."""
    credit_ok_approve = credit_score is None or credit_score >= policy.approve_min_credit
    dti_ok_approve = debt_to_income is None or debt_to_income <= policy.approve_max_dti

    credit_ok_review = credit_score is None or credit_score >= policy.review_min_credit
    dti_ok_review = debt_to_income is None or debt_to_income <= policy.review_max_dti

    if risk_score <= policy.approve_max_risk and credit_ok_approve and dti_ok_approve:
        decision = "approve"
        reason = f"Risk score ({risk_score}%) within {policy.name} auto-approve threshold (<= {policy.approve_max_risk}%)"
    elif risk_score <= policy.review_max_risk and credit_ok_review and dti_ok_review:
        decision = "review"
        reason = f"Risk score ({risk_score}%) in borderline band; manual review recommended"
    else:
        decision = "decline"
        reason = f"Risk score ({risk_score}%) exceeds {policy.name} pre-approval threshold"

    return {
        "preapproval_decision": decision,
        "decision_reason": reason,
        "policy_id": policy.policy_id,
        "privacy_note": "Decision derived from encrypted FHE scoring + cryptographic verification. Raw credentials are never persisted.",
    }
