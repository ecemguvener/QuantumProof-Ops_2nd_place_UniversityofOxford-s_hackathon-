// Client-side Groth16 ZK Proving & Verification using snarkjs WASM in the browser.
import * as snarkjs from 'snarkjs';

const WASM_URL = '/zk/loan_signal.wasm';
const ZKEY_URL = '/zk/loan_signal_final.zkey';
const VKEY_URL = '/zk/verification_key.json';

let cachedVKey = null;

export async function getBrowserVerificationKey() {
  if (cachedVKey) return cachedVKey;
  const res = await fetch(VKEY_URL);
  if (!res.ok) throw new Error('Could not load /zk/verification_key.json');
  cachedVKey = await res.json();
  return cachedVKey;
}

export async function proveLoanInBrowser(creditScore, debtToIncomePct) {
  const start = performance.now();
  const debtToIncomeBp = Math.round(Number(debtToIncomePct) * 100);
  const input = {
    creditScore: String(Math.round(Number(creditScore))),
    debtToIncomeBp: String(debtToIncomeBp),
  };

  const { proof, publicSignals } = await snarkjs.groth16.fullProve(input, WASM_URL, ZKEY_URL);
  const localVerified = await verifyLoanInBrowser(proof, publicSignals);
  const proveTimeMs = Math.max(1, Math.round(performance.now() - start));

  return {
    proof,
    publicSignals,
    localVerified,
    proveTimeMs,
  };
}

export async function verifyLoanInBrowser(proof, publicSignals) {
  const vkey = await getBrowserVerificationKey();
  return await snarkjs.groth16.verify(vkey, publicSignals, proof);
}
