import React, { useState, useEffect } from 'react';
import { buildPortableReceipt, verifyReceiptApi } from '../lib/quantumProof';
import { verifyLoanInBrowser } from '../lib/zkClient';

export default function VerifierPanel({ lastReport }) {
  const [receiptText, setReceiptText] = useState('');
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState(null);
  const [verifyError, setVerifyError] = useState('');

  useEffect(() => {
    if (lastReport && !receiptText) {
      setReceiptText(JSON.stringify(buildPortableReceipt(lastReport), null, 2));
    }
  }, [lastReport]);

  function loadLastRun() {
    if (!lastReport) return;
    setVerifyError('');
    setVerifyResult(null);
    setReceiptText(JSON.stringify(buildPortableReceipt(lastReport), null, 2));
  }

  function simulateTamper() {
    setVerifyError('');
    setVerifyResult(null);
    try {
      const parsed = JSON.parse(receiptText);
      if (parsed.signedPayload) {
        const current = parsed.signedPayload.preapproval_decision;
        parsed.signedPayload.preapproval_decision = current === 'approve' ? 'decline' : 'approve';
        parsed.signedPayload.risk_score = Math.max(0, (parsed.signedPayload.risk_score ?? 50) - 15);
      }
      if (Array.isArray(parsed.publicSignals) && parsed.publicSignals.length > 0) {
        parsed.publicSignals[0] = (BigInt(parsed.publicSignals[0]) + 1n).toString();
      }
      setReceiptText(JSON.stringify(parsed, null, 2));
    } catch {
      setVerifyError('Load or paste a valid JSON receipt before simulating tampering.');
    }
  }

  async function handleVerify() {
    setVerifyError('');
    setVerifyResult(null);
    setVerifying(true);

    try {
      const parsed = JSON.parse(receiptText);

      let browserZkValid = null;
      let browserZkDetail = 'No Groth16 proofJson included in receipt';
      if (parsed.proofJson && parsed.publicSignals) {
        try {
          browserZkValid = await verifyLoanInBrowser(parsed.proofJson, parsed.publicSignals);
          browserZkDetail = browserZkValid
            ? 'In-browser snarkjs pairing check passed against /zk/verification_key.json'
            : 'In-browser Groth16 check FAILED (proof or publicSignals tampered)';
        } catch (err) {
          browserZkValid = false;
          browserZkDetail = `Browser ZK error: ${err.message}`;
        }
      }

      const apiRes = await verifyReceiptApi({
        signedPayload: parsed.signedPayload,
        pqSignatureB64: parsed.pqSignatureB64,
        pqPublicKeyB64: parsed.pqPublicKeyB64,
        proofJson: parsed.proofJson,
        publicSignals: parsed.publicSignals,
      });

      const overall = Boolean(apiRes.overall_valid) && (browserZkValid === null || browserZkValid);
      setVerifyResult({
        overallValid: overall,
        browserZk: { valid: browserZkValid, detail: browserZkDetail },
        serverChecks: apiRes.checks,
        verifiedAt: apiRes.verified_at_utc,
      });
    } catch (err) {
      setVerifyError(err.message || 'Verification failed');
    } finally {
      setVerifying(false);
    }
  }

  return (
    <section className="panel verify-panel">
      <p className="section-kicker">Independent Verifier</p>
      <h2>Verify a Cryptographic Receipt</h2>
      <p className="sub">
        A bank, auditor, or third party can paste any QuantumProof Ops receipt here to independently verify both the{' '}
        <strong>Groth16 ZK proof</strong> (directly in the browser via <code>snarkjs</code>) and the{' '}
        <strong>ML-DSA-65 post-quantum signature</strong> (via <code>/api/verify</code>) — without ever seeing the applicant&apos;s raw credentials.
      </p>

      <div className="actions" style={{ marginBottom: '12px' }}>
        <button type="button" onClick={loadLastRun} disabled={!lastReport}>
          Load Last Run Receipt
        </button>
        <button type="button" className="btn-warn" onClick={simulateTamper} disabled={!receiptText}>
          Simulate Tamper (Flip Decision)
        </button>
        <button type="button" onClick={handleVerify} disabled={verifying || !receiptText}>
          {verifying ? 'Verifying...' : 'Verify Receipt'}
        </button>
      </div>

      <label>
        Portable Receipt JSON (<code>signedPayload</code> + <code>pqSignatureB64</code> + <code>proofJson</code>)
        <textarea
          rows={12}
          value={receiptText}
          onChange={(e) => setReceiptText(e.target.value)}
          placeholder="Run a computation in the Demo tab, then click 'Load Last Run Receipt' or paste any exported receipt JSON here."
        />
      </label>

      {verifyError && <p className="error-text">{verifyError}</p>}

      {verifyResult && (
        <div className={`verify-outcome ${verifyResult.overallValid ? 'verify-ok' : 'verify-fail'}`}>
          <h3>
            {verifyResult.overallValid
              ? 'RECEIPT VERIFIED — Authentic & Untampered'
              : 'VERIFICATION FAILED — Tampering or Invalid Proof Detected'}
          </h3>
          <div className="verify-checks-grid">
            <div className="verify-check-card">
              <h4>1. Browser Groth16 ZK Check (Zero Server Trust)</h4>
              <p className={verifyResult.browserZk.valid ? 'good-text' : verifyResult.browserZk.valid === false ? 'bad-text' : ''}>
                {verifyResult.browserZk.valid === true
                  ? 'PASS'
                  : verifyResult.browserZk.valid === false
                    ? 'FAIL'
                    : 'SKIPPED'}
              </p>
              <small>{verifyResult.browserZk.detail}</small>
            </div>
            <div className="verify-check-card">
              <h4>2. ML-DSA-65 Post-Quantum Signature</h4>
              <p className={verifyResult.serverChecks?.ml_dsa_65?.valid ? 'good-text' : 'bad-text'}>
                {verifyResult.serverChecks?.ml_dsa_65?.valid ? 'PASS' : 'FAIL'}
              </p>
              <small>{verifyResult.serverChecks?.ml_dsa_65?.detail}</small>
            </div>
            <div className="verify-check-card">
              <h4>3. Server Groth16 Verification</h4>
              <p className={verifyResult.serverChecks?.groth16_zk?.valid ? 'good-text' : verifyResult.serverChecks?.groth16_zk?.valid === false ? 'bad-text' : ''}>
                {verifyResult.serverChecks?.groth16_zk?.valid === true
                  ? 'PASS'
                  : verifyResult.serverChecks?.groth16_zk?.valid === false
                    ? 'FAIL'
                    : 'SKIPPED'}
              </p>
              <small>{verifyResult.serverChecks?.groth16_zk?.detail}</small>
            </div>
          </div>
        </div>
      )}
    </section>
  );
}
