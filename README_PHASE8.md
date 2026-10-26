# Phase 8: Risk-adaptive session authentication (synthetic policy study)

This extends Phases 1–7. It **does not** execute real attacker impersonation or establish a formal security guarantee. Risk alerts are simulated with configurable sensitivity and false-alarm probability. A fresh full authenticated KEM is *assumed* to restore secrecy after a one-time exposure with uncompromised signing credentials and no persistent endpoint access.

## Run

```bash
conda activate pqc_iomt
python -m pip install -r requirements.txt
python -m pytest tests/ -q
python -m pqc_iomt.phase8 --devices 100 500 --repeats 20 --sessions 20 --interval 5 --workers 8 --attack-rate 0.15 --false-alert-rate 0.02 --alert-sensitivity 0.8 --summary-csv results/phase5/summary.csv
cat results/phase8/summary.csv
```

Output: `results/phase8/trials.csv`, `summary.csv`, `metadata.json`.

The four policies are `always_full`, `session_renewal`, `periodic_matched`, and `risk_adaptive`. `risk_adaptive` follows the matched periodic limits but requests an early full handshake when an alert is present. All four use the same pre-generated event stream per trial. The key security-proxy metric is `compromised_renewal_accepts` (an exposed context that continues to renew); it is **not** the rate of successful cryptographic impersonation. `unnecessary_alert_full` counts extra full handshakes triggered by alerts on benign devices.

### Important caveats

- Risk is represented by simulated alerts, not a trained or validated intrusion detector.
- The risk policy may have more handshakes and greater latency than the periodic baseline; it is not guaranteed to be superior.
- The current model treats full reauthentication as recovery under a *restricted* threat model. This is not a proof of post-compromise security.
- No real gateway, packet loss, crash-recovery, or energy measurements are performed in this phase.
- Revoked requests are dropped without modeled rejection cost.
- The experiment is a policy-level simulator and does not exercise ML-KEM/ML-DSA for each request; cryptographic costs are imported from prior phases.
- The simulated compromised state is a one-time exposure; no ongoing attacker control is modeled.

Next scientific step: replace synthetic alerts with a validated detector or trace-driven security events, implement actual session state on client/gateway, and test rekeying, replay, and crash recovery end-to-end.
