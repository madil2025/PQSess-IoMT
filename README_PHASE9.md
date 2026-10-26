# Phase 9: protocol checks and alert-sensitivity evaluation

Run from the project root with `conda activate pqc_iomt` and `python -m pip install -r requirements.txt`.

Tests: `python -m pytest tests/ -q`

Full evaluation (240 summary configurations):

```bash
python -m pqc_iomt.phase9 \
  --devices 100 500 \
  --repeats 100 \
  --sessions 20 \
  --interval 5 \
  --workers 8 \
  --attack-rate 0.15 \
  --false-alert-rates 0 0.02 0.10 \
  --sensitivities 0 0.5 0.8 0.95 1.0 \
  --lifetime 120 \
  --max-renewals 8 \
  --max-age 60 \
  --summary-csv results/phase5/summary.csv
```

Output: `results/phase9/summary.csv`, `trials.csv`, `protocol_checks.json`, and `metadata.json`.

**What is real:** `protocol_checks.json` exercises the existing Phase-4 cryptographic operations (ML-KEM/ML-DSA via OpenSSL, HMAC proofs, replay, revocation, expiry, fresh rekey). The exposed-secret case intentionally demonstrates a valid forged MAC from a stolen chain secret.

**What is simulated:** All gateway latency, attack incidence, alert sensitivity, and false alarms in the sweep are inherited from Phase 8's synthetic event model. No IDS was trained or evaluated; no live network adversary or formal security proof is included. The policy simulator and cryptographic tests are separate, not an end-to-end wire protocol.

**Scientific caution:** Because the Phase 8 event generator flags attacks continuously after onset, the alert probabilities are not independent real-world detector measurements. Do not claim real-world attack detection or post-compromise security.
