// QuantumProof Ops API Client

const API_BASE =
  import.meta.env.VITE_API_URL !== undefined
    ? `${import.meta.env.VITE_API_URL}/api`
    : import.meta.env.DEV
      ? '/api'
      : 'https://quantumproof-ops-programmable.onrender.com/api';

export async function checkStatus() {
  const response = await fetch(`${API_BASE}/status`);
  if (!response.ok) throw new Error('Backend not available');
  return await response.json();
}

export async function fetchPolicies() {
  const response = await fetch(`${API_BASE}/policies`);
  if (!response.ok) throw new Error('Could not fetch policies');
  const data = await response.json();
  return data.policies || [];
}

export async function runQuantumProof({
  sensitiveInput,
  scenario,
  forceFallback,
  loanProfile,
  securityMode,
  clientZkProof,
  clientPublicSignals,
}) {
  const response = await fetch(`${API_BASE}/compute`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sensitiveInput,
      scenario,
      forceFallback,
      loanProfile,
      securityMode,
      clientZkProof,
      clientPublicSignals,
    }),
  });

  const data = await response.json();
  if (!response.ok || !data.success) {
    throw new Error(data.error || 'Computation failed');
  }

  const result = data.result;
  return {
    runId: result.run_id,
    timestampUtc: result.timestamp_utc,
    scenario: result.scenario,
    riskContext: result.risk_context,
    trustModelComparison: result.trust_model_comparison,
    computeResult: {
      riskReductionPercent: result.compute_result.risk_reduction_percent,
      performanceOverheadPercent: result.compute_result.performance_overhead_percent,
      recommendedRollout: result.compute_result.recommended_rollout,
      fheEnabled: result.compute_result.fhe_enabled || false,
      fheScheme: result.compute_result.fhe_scheme || 'N/A',
      ciphertextBytes: result.compute_result.ciphertext_bytes || 0,
      preapprovalDecision: result.compute_result.preapproval_decision || null,
      decisionReason: result.compute_result.decision_reason || null,
      privacyNote: result.compute_result.privacy_note || null,
      policyId: result.compute_result.policy_id || result.scenario,
      model: result.compute_result.model || null,
      securityMode: result.compute_result.security_mode || 'NORMAL',
      defenseProfile: result.compute_result.defense_profile || 'standard-verified-v2',
      securityResponse: result.compute_result.security_response || 'Standard monitoring mode',
    },
    benchmark: {
      runtimeMs: result.benchmark.runtime_ms,
      computeMode: result.benchmark.compute_mode,
      encryptionTimeMs: result.benchmark.encryption_time_ms,
      computationTimeMs: result.benchmark.computation_time_ms,
      proofTimeMs: result.benchmark.proof_time_ms,
      pqSignTimeMs: result.benchmark.pq_sign_time_ms || 0,
      pqKemTimeMs: result.benchmark.pq_kem_time_ms || 0,
    },
    proof: {
      proofHash: result.proof.proof_hash,
      verificationResult: result.proof.verification_result,
      circuitVersion: result.proof.circuit_version,
      inputFingerprint: result.proof.input_fingerprint,
      cryptoPrimitivesUsed: result.proof.crypto_primitives_used || [],
      fheParameters: result.proof.fhe_parameters || {},
      proofJson: result.proof.proof_json || null,
      publicSignals: result.proof.public_signals || null,
      weightedSignal: result.proof.weighted_signal ?? null,
      zkMode: result.proof.zk_mode || 'simulated-fallback',
      pqSignature: result.proof.pq_signature || {},
      pqKem: result.proof.pq_kem || {},
      signedPayload: result.proof.signed_payload || {},
    },
  };
}

export async function verifyReceiptApi({
  signedPayload,
  pqSignatureB64,
  pqPublicKeyB64,
  proofJson,
  publicSignals,
}) {
  const response = await fetch(`${API_BASE}/verify`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      signedPayload,
      pqSignatureB64,
      pqPublicKeyB64,
      proofJson,
      publicSignals,
    }),
  });
  const data = await response.json();
  if (!response.ok || !data.success) {
    throw new Error(data.error || 'Verification request failed');
  }
  return data;
}

export async function simulateQuantumAttack({ attackType, currentMode }) {
  const response = await fetch(`${API_BASE}/quantum/simulate`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ attackType, currentMode }),
  });

  const data = await response.json();
  if (!response.ok || !data.success) {
    throw new Error(data.error || 'Quantum simulation failed');
  }

  return data.simulation;
}

export function buildPortableReceipt(report) {
  return {
    signedPayload: report.proof.signedPayload,
    pqSignatureB64: report.proof.pqSignature?.signature_b64 || null,
    pqPublicKeyB64: report.proof.pqSignature?.public_key_b64 || null,
    proofJson: report.proof.proofJson || null,
    publicSignals: report.proof.publicSignals || null,
  };
}

export function toMarkdown(report) {
  const primitivesList = (report.proof.cryptoPrimitivesUsed || [])
    .map((p) => `  - ${p}`)
    .join('\n');

  const decisionBlock = report.computeResult.preapprovalDecision
    ? `\n## Verifiable Decision\n- **Policy**: \`${report.computeResult.policyId}\`\n- **Decision**: \`${report.computeResult.preapprovalDecision.toUpperCase()}\`\n- **Reason**: ${report.computeResult.decisionReason}\n- **Privacy Note**: ${report.computeResult.privacyNote}\n`
    : '';

  return `# QuantumProof Ops - Verifiable Computation Report

## Run Metadata
- **Run ID**: \`${report.runId}\`
- **Timestamp**: \`${report.timestampUtc}\`
- **Scenario**: \`${report.scenario}\`
- **Verification**: \`${report.proof.verificationResult ? 'VERIFIED' : 'FAILED'}\`
- **ZK Mode**: \`${report.proof.zkMode}\`

## Cryptographic Primitives
${primitivesList}
${decisionBlock}
## Results
- **Risk Score**: \`${report.computeResult.riskReductionPercent}%\`
- **Weighted Signal**: \`${report.proof.weightedSignal}\`
- **FHE Enabled**: \`${report.computeResult.fheEnabled}\`
- **FHE Scheme**: \`${report.computeResult.fheScheme}\`
- **PQ Signature**: \`${report.proof.pqSignature?.algorithm || 'N/A'}\` (verified: \`${report.proof.pqSignature?.verified_self_check ?? false}\`)
- **PQ KEM**: \`${report.proof.pqKem?.algorithm || 'inactive'}\`
- **Security Mode**: \`${report.computeResult.securityMode}\`

## Performance
- **Total Runtime**: \`${report.benchmark.runtimeMs}ms\`
- **FHE Encryption**: \`${report.benchmark.encryptionTimeMs}ms\`
- **FHE Compute**: \`${report.benchmark.computationTimeMs}ms\`
- **ZK Proof**: \`${report.benchmark.proofTimeMs}ms\`
- **ML-DSA-65 Sign**: \`${report.benchmark.pqSignTimeMs}ms\`

## Audit Trail
- **Proof Hash**: \`${report.proof.proofHash}\`
- **Input Fingerprint**: \`${report.proof.inputFingerprint}\`
- **Circuit Version**: \`${report.proof.circuitVersion}\`
`;
}

export function downloadFile(filename, content, type) {
  const blob = new Blob([content], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
