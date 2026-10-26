# Phase 5: Time-aware session-key PQC authentication

This package retains the complete Phase 4 project and adds `pqc_iomt/phase5.py` and six new tests.

## Quick validation

```bash
conda activate pqc_iomt
python -m pip install -r requirements.txt
python -m pytest tests/ -q
python -m pqc_iomt.phase5 --repeats 5 --sessions 20 --interval 5 --lifetimes 15 30 60 120 --warmup 1
cat results/phase5/summary.csv
```

## Full benchmark

```bash
python -m pqc_iomt.phase5 --repeats 100 --sessions 20 --interval 5 --lifetimes 15 30 60 120 --warmup 5
```

Outputs: `results/phase5/trials.csv`, `summary.csv`, `metadata.json`.

**Policies:** `always_full` reauthenticates every request; `session_renewal` renews until expiration; `time_aware` additionally forces a full handshake after eight renewals or 60 seconds of context age. Revoked session state is rejected, not silently re-enrolled. Identical simulated request schedules are used for each policy. The simulated timestamps do not add waiting time.

**Interpretation:** This is an in-process comparison, not a deployed IoMT network evaluation or a formal proof. Full handshakes and renewals incur different implementation overhead. Conventional expiration and reauthentication alone are not a new security guarantee. A renewed key derived from an existing secret does not independently recover from compromise.
