# Phase 12: causal gateway validation

Phase 12 preserves Phases 1–11. It introduces an event-driven gateway where:

- The gateway worker is occupied only for simulated CPU cryptographic processing; network transit does not occupy CPU.
- A device cannot have overlapping session mutations. Pending requests are serialized per device.
- Session state is committed only at successful authentication completion, not request arrival.
- Rejections have no cryptographic processing cost in this simplified model.
- Synthetic traces are identical across policies, suites, and worker configurations.
- Paired percentile bootstrap intervals compare policies on the same traces.
- Optional `--protocol-checks` runs actual SessionManager cryptographic operations separately.

**Important:** This is a causal *simulation*, not end-to-end network integration. The simulated gateway still uses Phase 5 measured-cost inputs rather than executing a KEM for every simulated request. The `protocol_conformance.json` is a separate short real-cryptography test. No formal post-compromise security, real IDS performance, device energy, or live network latency is claimed.

## Run

```bash
conda activate pqc_iomt
python -m pip install -r requirements.txt
python -m pytest tests/ -q
python -m pqc_iomt.phase12 --devices 100 500 --repeats 100 --sessions 20 --interval 5 --workers 4 8 16 --sensitivity 0.8 --false-alert-rate 0.02 --attack-rate 0.15 --lifetime 120 --max-renewals 8 --max-age 60 --summary-csv results/phase5/summary.csv --protocol-checks
```

For a request-level diagnostic run:

```bash
python -m pqc_iomt.phase12 --devices 10 --repeats 1 --sessions 5 --workers 2 --request-log --output results/phase12_debug
```

Outputs: `paired_comparisons.csv`, `trials.csv`, `trace_manifest.json`, `metadata.json`, optional `protocol_conformance.json` and `request_logs/`.
