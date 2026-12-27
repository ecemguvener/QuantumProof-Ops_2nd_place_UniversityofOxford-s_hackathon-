import { useMemo, useState, useEffect } from 'react';
import { Analytics } from '@vercel/analytics/react';
import {
  buildPortableReceipt,
  checkStatus,
  downloadFile,
  fetchPolicies,
  runQuantumProof,
  simulateQuantumAttack,
  toMarkdown,
} from './lib/quantumProof';
import { getBrowserVerificationKey, proveLoanInBrowser } from './lib/zkClient';
import CryptoParams from './components/CryptoParams';
import BeforeAfter from './components/BeforeAfter';
import PerformanceChart from './components/PerformanceChart';
import VerifierPanel from './components/VerifierPanel';

const GITHUB_URL = 'https://github.com/ecemguvener/QuantumProof-Ops_2nd_place_UniversityofOxford-s_hackathon-';
const PAGE_IDS = new Set(['home', 'demo', 'verify', 'about']);

function getPageFromHash(hashValue) {
  const candidate = (hashValue || '').replace('#', '').trim().toLowerCase();
  return PAGE_IDS.has(candidate) ? candidate : 'home';
}

function computeWeightedSignal(creditScore, debtToIncomePct) {
  const dtiBp = Math.round(Number(debtToIncomePct) * 100);
  return Math.round(Number(creditScore) * 100 - dtiBp * 120);
}

const DEMO_PRESETS = {
  fastApprove: {
    label: 'Fast Approve Case',
    creditScore: 782,
    debtToIncome: 24,
    annualIncome: 120000,
    purpose: 'home-loan',
  },
  reviewCase: {
    label: 'Manual Review Case',
    creditScore: 666,
    debtToIncome: 41,
    annualIncome: 72000,
    purpose: 'auto-loan',
  },
  rejectCase: {
    label: 'Reject Case',
    creditScore: 560,
    debtToIncome: 63,
    annualIncome: 43000,
    purpose: 'personal-loan',
  },
};

export default function App() {
  const [activePage, setActivePage] = useState(() => getPageFromHash(window.location.hash));

  const [policies, setPolicies] = useState([]);
  const [scenario, setScenario] = useState('private-loan-preapproval');
  const [creditScore, setCreditScore] = useState(720);
  const [debtToIncome, setDebtToIncome] = useState(32);
  const [annualIncome, setAnnualIncome] = useState(95000);
  const [purpose, setPurpose] = useState('home-loan');

  const [browserZk, setBrowserZk] = useState(true);
  const [fallback, setFallback] = useState(false);
  const [report, setReport] = useState(null);
  const [lastProfile, setLastProfile] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [loadingStage, setLoadingStage] = useState('');
  const [backendStatus, setBackendStatus] = useState(null);
  const [copyToast, setCopyToast] = useState('');

  const [securityMode, setSecurityMode] = useState('NORMAL');
  const [quantumEvent, setQuantumEvent] = useState(null);
  const [quantumLoading, setQuantumLoading] = useState(false);

  useEffect(() => {
    checkStatus()
      .then((status) => setBackendStatus(status))
      .catch(() => setError('Backend not available. Start the API server first!'));

    fetchPolicies()
      .then((items) => setPolicies(items))
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (!window.location.hash) {
      window.history.replaceState(null, '', '#home');
    }

    function onHashChange() {
      setActivePage(getPageFromHash(window.location.hash));
    }

    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const status = useMemo(() => {
    if (error) return 'Error';
    if (loading) return loadingStage || 'Computing...';
    if (!report) return 'Ready';
    return report.proof.verificationResult ? 'Verified ✅' : 'Failed ❌';
  }, [error, loading, loadingStage, report]);

  const bankDecision = useMemo(() => {
    if (!report) return null;
    const dec = report.computeResult.preapprovalDecision;
    if (!dec) return null;
    return {
      status: `${dec.toUpperCase()} ${dec === 'approve' ? '✅' : dec === 'review' ? '⚠️' : '❌'}`,
      reason: report.computeResult.decisionReason || 'Decision returned by backend',
    };
  }, [report]);

  const weightedSignal = useMemo(() => {
    if (report?.proof?.weightedSignal !== null && report?.proof?.weightedSignal !== undefined) {
      return report.proof.weightedSignal;
    }
    if (!lastProfile) return null;
    return computeWeightedSignal(lastProfile.creditScore, lastProfile.debtToIncome);
  }, [report, lastProfile]);

  const stepState = useMemo(() => ({
    mode: Boolean(quantumEvent) || securityMode !== 'NORMAL',
    inputs: true,
    compute: Boolean(report),
    verify: Boolean(report?.proof?.verificationResult),
    export: Boolean(report?.proof?.proofHash),
  }), [quantumEvent, securityMode, report]);

  const cryptoParams = useMemo(() => ({
    securityLevel: report?.proof?.fheParameters?.security_level || '128-bit (RLWE)',
    scheme: report?.proof?.fheParameters?.scheme || 'CKKS',
    polyModulusDegree: report?.proof?.fheParameters?.poly_modulus_degree || 8192,
    zkMode: report?.proof?.zkMode || 'client-browser-groth16',
  }), [report]);

  const plaintextSummary = useMemo(() => {
    if (!lastProfile) return 'credit=*** dti=*** income=***';
    return `credit=${lastProfile.creditScore}, dti=${lastProfile.debtToIncome}%, income=$${lastProfile.annualIncome.toLocaleString()}`;
  }, [lastProfile]);

  const perfData = useMemo(() => {
    if (!report) return [];
    const items = [
      { stage: 'FHE Encrypt', time: report.benchmark.encryptionTimeMs },
      { stage: 'FHE Compute', time: report.benchmark.computationTimeMs },
      { stage: 'Groth16 ZK', time: report.benchmark.proofTimeMs },
      { stage: 'ML-DSA-65 Sign', time: report.benchmark.pqSignTimeMs },
    ];
    if (report.benchmark.pqKemTimeMs > 0) {
      items.push({ stage: 'ML-KEM-768', time: report.benchmark.pqKemTimeMs });
    }
    return items;
  }, [report]);

  function navigateTo(page) {
    setActivePage(page);
    window.history.replaceState(null, '', `#${page}`);
  }

  function applyPreset(key) {
    const preset = DEMO_PRESETS[key];
    if (!preset) return;
    setCreditScore(preset.creditScore);
    setDebtToIncome(preset.debtToIncome);
    setAnnualIncome(preset.annualIncome);
    setPurpose(preset.purpose);
    navigateTo('demo');
  }

  async function handleRun(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    setReport(null);

    const profile = {
      creditScore: Number(creditScore),
      debtToIncome: Number(debtToIncome),
      annualIncome: Number(annualIncome),
      purpose,
    };

    const sensitiveInput = `loan::${profile.creditScore}::${profile.debtToIncome}::${profile.annualIncome}::${profile.purpose}`;

    try {
      let clientZkProof = null;
      let clientPublicSignals = null;
      let browserProveMs = 0;

      if (browserZk) {
        setLoadingStage('Generating Groth16 ZK proof locally in browser...');
        const zkRes = await proveLoanInBrowser(profile.creditScore, profile.debtToIncome);
        if (!zkRes.localVerified) {
          throw new Error('Local browser Groth16 self-verification failed');
        }
        clientZkProof = zkRes.proof;
        clientPublicSignals = zkRes.publicSignals;
        browserProveMs = zkRes.proveTimeMs;
      }

      setLoadingStage('Running FHE scoring + ML-DSA-65 post-quantum signing...');
      const next = await runQuantumProof({
        sensitiveInput,
        scenario,
        forceFallback: fallback,
        loanProfile: profile,
        securityMode,
        clientZkProof,
        clientPublicSignals,
      });

      if (browserProveMs > 0) {
        next.benchmark.proofTimeMs = browserProveMs;
      }

      setLastProfile(profile);
      setReport(next);
      navigateTo('demo');
    } catch (err) {
      setReport(null);
      setError(err.message || 'Run failed');
    } finally {
      setLoading(false);
      setLoadingStage('');
    }
  }

  async function handleQuantumSimulation(attackType) {
    setError('');
    setQuantumLoading(true);

    try {
      const simulation = await simulateQuantumAttack({ attackType, currentMode: securityMode });
      setSecurityMode(simulation.new_mode);
      setQuantumEvent(simulation);

      setReport((prev) => {
        if (!prev) return prev;
        return {
          ...prev,
          computeResult: {
            ...prev.computeResult,
            securityMode: simulation.new_mode,
            securityResponse: simulation.auto_response,
          },
        };
      });
    } catch (err) {
      setError(err.message || 'Quantum simulation failed');
    } finally {
      setQuantumLoading(false);
    }
  }

  function exportJson() {
    if (!report) return;
    downloadFile(`${report.runId}.json`, JSON.stringify(report, null, 2), 'application/json');
  }

  function exportReceiptJson() {
    if (!report) return;
    const receipt = buildPortableReceipt(report);
    downloadFile(`${report.runId}-receipt.json`, JSON.stringify(receipt, null, 2), 'application/json');
  }

  function exportMd() {
    if (!report) return;
    downloadFile(`${report.runId}.md`, toMarkdown(report), 'text/markdown');
  }

  async function copyText(value, label) {
    try {
      await navigator.clipboard.writeText(value);
      setCopyToast(`Copied ${label}`);
      setTimeout(() => setCopyToast(''), 2000);
    } catch {
      setCopyToast(`Clipboard unavailable`);
      setTimeout(() => setCopyToast(''), 2000);
    }
  }

  async function copyRealVkey() {
    try {
      const vkey = await getBrowserVerificationKey();
      await copyText(JSON.stringify(vkey, null, 2), 'verification_key.json');
    } catch {
      setCopyToast('Could not load verification_key.json');
      setTimeout(() => setCopyToast(''), 2000);
    }
  }

  return (
    <div className="page">
      <div className="hero-glow" aria-hidden="true" />
      <main className="card">
        <header className="hero">
          <nav className="top-nav">
            <button className={activePage === 'home' ? 'nav-btn active' : 'nav-btn'} onClick={() => navigateTo('home')}>Home</button>
            <button className={activePage === 'about' ? 'nav-btn active' : 'nav-btn'} onClick={() => navigateTo('about')}>About</button>
            <button className={activePage === 'demo' ? 'nav-btn active' : 'nav-btn'} onClick={() => navigateTo('demo')}>Demo</button>
            <button className={activePage === 'verify' ? 'nav-btn active' : 'nav-btn'} onClick={() => navigateTo('verify')}>Verify</button>
            <a className="nav-link" href={GITHUB_URL} target="_blank" rel="noreferrer">GitHub</a>
          </nav>

          <p className="kicker">QuantumProof Ops · v3.0</p>
          <h1>Verifiable Private Compute for Sensitive Decisions</h1>
          <p className="sub punchline">
            RLWE Fully Homomorphic Encryption, client-side Groth16 zero-knowledge proofs, and NIST ML-DSA-65 / ML-KEM-768 post-quantum audit receipts.
          </p>

          <div className="kpi-chips">
            <span className="kpi-chip">FHE: {backendStatus?.fhe_available ? '✅ SEAL CKKS' : '⚠️ Fallback'}</span>
            <span className="kpi-chip">ZK: ✅ Browser Groth16</span>
            <span className="kpi-chip">PQ Sig: {backendStatus?.ml_dsa_available ? '✅ ML-DSA-65' : '⚠️ Off'}</span>
            <span className="kpi-chip">PQ KEM: {backendStatus?.ml_kem_available ? '✅ ML-KEM-768' : '⚠️ Off'}</span>
            <span className="kpi-chip">Runtime: ~{report ? report.benchmark.runtimeMs : '---'} ms</span>
          </div>
        </header>

        {activePage === 'home' && (
          <section className="home-grid">
            <article className="panel">
              <h2>Why It Matters</h2>
              <p className="sub">Make underwriting and compliance decisions on encrypted data and issue tamper-proof, post-quantum signed receipts that any third party can verify.</p>
              <div className="mini-explainer">
                <p><strong>Encrypted Scoring (FHE):</strong> Microsoft SEAL CKKS evaluates your policy weights directly on encrypted credit, DTI, and income vectors.</p>
                <p><strong>Client-Side ZK + Post-Quantum Audit:</strong> Groth16 proves input bounds locally in the browser, and NIST ML-DSA-65 signs the audit receipt so tampering is mathematically detectable.</p>
              </div>
              <ul>
                <li>Selectable underwriting policies (Loan, Mortgage, SME)</li>
                <li>In-browser Groth16 proving + independent Verifier portal</li>
                <li>Real NIST FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65)</li>
              </ul>
              <div className="actions">
                <button type="button" onClick={() => navigateTo('demo')}>Launch Pipeline</button>
                <button type="button" onClick={() => navigateTo('verify')}>Open Verifier</button>
              </div>
              <p className="hint">Runs end-to-end in ~1-2 seconds. No credentials stored.</p>
            </article>

            <article className="panel">
              <h2>Architecture Pipeline</h2>
              <div className="pipeline-arrow-row" aria-label="Pipeline flow">
                <span className="pipeline-node">Browser ZK</span>
                <span className="pipeline-arrow">→</span>
                <span className="pipeline-node">SEAL FHE</span>
                <span className="pipeline-arrow">→</span>
                <span className="pipeline-node">Policy Score</span>
                <span className="pipeline-arrow">→</span>
                <span className="pipeline-node">ML-DSA-65 Sign</span>
                <span className="pipeline-arrow">→</span>
                <span className="pipeline-node">Verify</span>
              </div>
              <h3 style={{ marginTop: '1rem' }}>Quick Presets</h3>
              <div className="preset-row">
                <button type="button" className="preset-fast" onClick={() => applyPreset('fastApprove')}>Fast Approve Case</button>
                <button type="button" className="preset-manual" onClick={() => applyPreset('reviewCase')}>Manual Review Case</button>
                <button type="button" className="preset-reject" onClick={() => applyPreset('rejectCase')}>Reject Case</button>
              </div>
            </article>
          </section>
        )}

        {activePage === 'about' && (
          <section className="context-panel how-panel">
            <p className="section-kicker">Architecture & Threat Model</p>
            <h2>How QuantumProof Ops Composes Cryptographic Layers</h2>
            <p className="how-summary">
              Instead of claiming one silver-bullet algorithm, QuantumProof Ops layers three distinct cryptographic guarantees — and is transparent about what each protects against.
            </p>

            <div className="threat-note">
              <h3>Honest Cryptographic Threat Model</h3>
              <ul className="threat-list">
                <li><strong>RLWE FHE (Microsoft SEAL CKKS):</strong> Lattice-based — already believed post-quantum hard. Computes the policy risk score directly on encrypted vectors.</li>
                <li><strong>ML-DSA-65 & ML-KEM-768 (NIST FIPS 204 / 203):</strong> Lattice-based signatures and key encapsulation protecting audit receipts and session keys against Shor&apos;s algorithm.</li>
                <li><strong>Groth16 on BN254 (Circom + snarkjs):</strong> Fast in-browser zero-knowledge proofs today; elliptic-curve pairings are classical (not PQ-hard), so the architecture is modular to swap in hash-based STARKs as they mature.</li>
              </ul>
            </div>

            <h3 className="features-title">Execution Path</h3>
            <div className="how-steps">
              <div className="how-step"><strong>1.</strong> Applicant generates a Groth16 ZK proof in-browser proving credit score &amp; DTI bounds.</div>
              <div className="how-step"><strong>2.</strong> Policy features are encrypted with Microsoft SEAL CKKS and scored homomorphically.</div>
              <div className="how-step"><strong>3.</strong> The server verifies the Groth16 proof before releasing any decision signal.</div>
              <div className="how-step"><strong>4.</strong> The audit receipt is signed with NIST ML-DSA-65 (and ML-KEM-768 runs in Hybrid/PQ mode).</div>
              <div className="how-step"><strong>5.</strong> Any bank or auditor verifies the receipt in the Independent Verifier tab without seeing raw inputs.</div>
            </div>

            <p className="closing-line">Don&apos;t trust black-box decisions. Verify them.</p>
          </section>
        )}

        {activePage === 'verify' && (
          <VerifierPanel lastReport={report} />
        )}

        {activePage === 'demo' && (
          <>
            <section className="step-bar">
              <span className={stepState.mode ? 'step-done' : ''}>1 Security Mode</span>
              <span className={stepState.inputs ? 'step-done' : ''}>2 Private Inputs</span>
              <span className={stepState.compute ? 'step-done' : ''}>3 FHE + ZK</span>
              <span className={stepState.verify ? 'step-done' : ''}>4 ML-DSA Sign</span>
              <span className={stepState.export ? 'step-done' : ''}>5 Verify / Export</span>
            </section>

            <section className="quantum-panel">
              <h2>Quantum Threat Posture &amp; ML-KEM-768 Handshake</h2>
              <p className="quantum-sub">Transitions trigger a real NIST FIPS 203 ML-KEM-768 key encapsulation: NORMAL → HYBRID → POST_QUANTUM</p>
              <div className="quantum-row">
                <span className={`mode-chip mode-${securityMode.toLowerCase()}`}>Mode: {securityMode}</span>
                <button type="button" onClick={() => handleQuantumSimulation('grover')} disabled={quantumLoading || !backendStatus}>
                  Simulate Grover Escalation
                </button>
                <button type="button" onClick={() => handleQuantumSimulation('shor')} disabled={quantumLoading || !backendStatus}>
                  Simulate Shor Escalation
                </button>
              </div>

              {quantumEvent && (
                <div className="quantum-result">
                  <p><strong>Threat Analysis:</strong> {quantumEvent.detector_summary}</p>
                  <p><strong>Transition:</strong> {quantumEvent.previous_mode} → {quantumEvent.new_mode}</p>
                  <p><strong>Active PQ Stack:</strong> {quantumEvent.post_quantum_stack.join(', ')}</p>
                  {quantumEvent.kem_handshake?.enabled && (
                    <p>
                      <strong>Real ML-KEM-768 Handshake:</strong> {quantumEvent.kem_handshake.ciphertext_bytes}B ciphertext ·
                      shared secret match: {quantumEvent.kem_handshake.shared_secret_match ? '✅' : '❌'} ·
                      session key fingerprint: <code>{quantumEvent.kem_handshake.session_key_fingerprint}</code> ({quantumEvent.kem_handshake.kem_time_ms}ms)
                    </p>
                  )}
                </div>
              )}
            </section>

            <section className="layout">
              <form className="panel" onSubmit={handleRun}>
                <h2>Applicant Inputs &amp; Policy</h2>

                <label>
                  Underwriting Policy
                  <select value={scenario} onChange={(e) => setScenario(e.target.value)}>
                    {(policies.length > 0 ? policies : [
                      { policy_id: 'private-loan-preapproval', name: 'Private Loan Pre-Approval' },
                      { policy_id: 'high-value-mortgage', name: 'High-Value Mortgage Underwriting' },
                      { policy_id: 'sme-credit-line', name: 'SME Working-Capital Line' },
                    ]).map((p) => (
                      <option key={p.policy_id} value={p.policy_id}>{p.name}</option>
                    ))}
                  </select>
                </label>

                <label>
                  Credit Score (300–850)
                  <input type="number" min="300" max="850" value={creditScore} onChange={(e) => setCreditScore(Number(e.target.value))} required />
                </label>

                <label>
                  Debt-to-Income (%)
                  <input type="number" min="0" max="100" step="0.1" value={debtToIncome} onChange={(e) => setDebtToIncome(Number(e.target.value))} required />
                </label>

                <label>
                  Annual Income (USD)
                  <input type="number" min="1" step="1" value={annualIncome} onChange={(e) => setAnnualIncome(Number(e.target.value))} required />
                </label>

                <label>
                  Loan Purpose
                  <input value={purpose} onChange={(e) => setPurpose(e.target.value)} required placeholder="home-loan" />
                </label>

                <label className="check-row">
                  <input type="checkbox" checked={browserZk} onChange={(e) => setBrowserZk(e.target.checked)} />
                  Prove Groth16 ZK locally in browser (snarkjs WASM)
                </label>

                <label className="check-row">
                  <input type="checkbox" checked={fallback} onChange={(e) => setFallback(e.target.checked)} />
                  Disable FHE (plaintext fallback comparison)
                </label>

                <button type="submit" disabled={loading || !backendStatus}>
                  {loading ? 'Running...' : 'Run Full Verifiable Pipeline'}
                </button>
              </form>

              <aside className="panel result">
                <h2>Results</h2>
                <div className={`status ${error ? 'error' : report ? 'ok' : ''}`}>{status}</div>

                {error && <p className="error-text">{error}</p>}

                {loading && (
                  <div style={{ textAlign: 'center', padding: '2rem' }}>
                    <div className="spinner"></div>
                    <p>{loadingStage || 'Running encrypted compute + proof verification...'}</p>
                  </div>
                )}

                {report && (
                  <>
                    {bankDecision && (
                      <>
                        <h3 className="decision-big">{bankDecision.status}</h3>
                        <p className="sub" style={{ marginTop: 0 }}>{bankDecision.reason}</p>
                      </>
                    )}

                    <h3 style={{ marginTop: '1rem' }}>Cryptographic Verification</h3>
                    <dl>
                      <dt>Risk Score (FHE)</dt><dd>{report.computeResult.riskReductionPercent}% ({report.computeResult.fheEnabled ? `${report.computeResult.ciphertextBytes.toLocaleString()}B ciphertext` : 'plaintext fallback'})</dd>
                      <dt>weightedSignal (ZK)</dt><dd>{weightedSignal ?? 'n/a'}</dd>
                      <dt>ZK Proof Mode</dt><dd>{report.proof.zkMode}</dd>
                      <dt>ML-DSA-65 Sig</dt><dd>{report.proof.pqSignature?.verified_self_check ? `✅ Valid (${report.proof.pqSignature.signature_bytes}B)` : '❌ Unavailable'}</dd>
                      {report.proof.pqKem?.enabled && (
                        <>
                          <dt>ML-KEM-768</dt><dd>✅ {report.proof.pqKem.ciphertext_bytes}B ct ({report.proof.pqKem.kem_time_ms}ms)</dd>
                        </>
                      )}
                    </dl>

                    <h3 style={{ marginTop: '1rem' }}>Performance</h3>
                    <dl>
                      <dt>Run ID</dt><dd>{report.runId}</dd>
                      <dt>Total Runtime</dt><dd>{report.benchmark.runtimeMs} ms</dd>
                      <dt>FHE Encrypt / Compute</dt><dd>{report.benchmark.encryptionTimeMs} ms / {report.benchmark.computationTimeMs} ms</dd>
                      <dt>Groth16 ZK / ML-DSA</dt><dd>{report.benchmark.proofTimeMs} ms / {report.benchmark.pqSignTimeMs} ms</dd>
                    </dl>

                    <h3 style={{ marginTop: '1rem' }}>Verifiable Audit Artifacts</h3>
                    <p className="hash-preview">audit_hash: {report.proof.proofHash}</p>
                    {copyToast && <p className="copy-toast">{copyToast}</p>}
                    <div className="copy-grid">
                      <button
                        type="button"
                        disabled={!report.proof.proofJson}
                        onClick={() => copyText(JSON.stringify(report.proof.proofJson, null, 2), 'real proof.json')}
                      >
                        Copy proof.json
                      </button>
                      <button
                        type="button"
                        disabled={!report.proof.publicSignals}
                        onClick={() => copyText(JSON.stringify(report.proof.publicSignals, null, 2), 'real public.json')}
                      >
                        Copy public.json
                      </button>
                      <button type="button" onClick={copyRealVkey}>
                        Copy verification_key.json
                      </button>
                      <button
                        type="button"
                        onClick={() => copyText(JSON.stringify(buildPortableReceipt(report), null, 2), 'signed receipt JSON')}
                      >
                        Copy Signed Receipt
                      </button>
                    </div>

                    <div className="actions" style={{ marginTop: '12px' }}>
                      <button type="button" onClick={() => navigateTo('verify')}>Open in Independent Verifier →</button>
                      <button type="button" onClick={exportReceiptJson}>Export Receipt</button>
                      <button type="button" onClick={exportJson}>Export Full JSON</button>
                      <button type="button" onClick={exportMd}>Export Markdown</button>
                    </div>
                  </>
                )}
              </aside>
            </section>

            {report && (
              <>
                <BeforeAfter
                  plaintextSummary={plaintextSummary}
                  encryptedFingerprint={report.proof.inputFingerprint}
                  riskScore={report.computeResult.riskReductionPercent}
                />
                <CryptoParams params={cryptoParams} />
                <PerformanceChart data={perfData} />
              </>
            )}
          </>
        )}

        <footer className="footer-tags">
          <div className="track-tags">
            <span className="track-tag">QuantumProof Ops</span>
            <span className="track-tag">RLWE FHE + Groth16 + NIST PQ</span>
            <span className="track-tag">Originated at ETH Oxford</span>
          </div>
        </footer>
      </main>
      <Analytics />
    </div>
  );
}
