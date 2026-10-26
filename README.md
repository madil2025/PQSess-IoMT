# PQSess-IoMT

## Session-Key-Based Post-Quantum Authentication With Adaptive Re-authentication for the Internet of Medical Things

PQSess-IoMT is a research framework for managing authentication throughout the session lifecycle in Internet of Medical Things (IoMT) networks.

The framework combines post-quantum authentication, lightweight session-key renewal, session validity checks, credential revocation, and risk-adaptive re-authentication.

PQSess determines when an existing session can be renewed and when fresh authentication is required.

## 1. Cryptographic Configuration

PQSess supports two configurations.

| Component | PQC | Hybrid |
|---|---|---|
| Key establishment | ML-KEM-768 | ML-KEM-768 + X25519 |
| Digital signatures | ML-DSA-65 | ML-DSA-65 + Ed25519 |
| Key derivation | HKDF-SHA-384 | HKDF-SHA-384 |
| Session renewal | HMAC-SHA-384 | HMAC-SHA-384 |
| Key confirmation | AES-256-GCM | AES-256-GCM |

The implementation uses OpenSSL 3.5 and Python cryptographic libraries.

The hybrid configuration is experimental and does not claim compliance with a standardized hybrid authentication protocol.

## 2. Authentication Operations

PQSess supports three main operations.

### Full Authentication

Full authentication establishes fresh shared key material using the selected cryptographic configuration.

The participants authenticate the handshake transcript and perform key confirmation before establishing a valid session.

### Session Renewal

Session renewal updates an existing chain key using HMAC-SHA-384 and HKDF-SHA-384 without repeating public-key operations.

The renewal request includes a session identifier, fresh nonce, and renewal counter.

The server verifies the authentication proof and session validity before accepting the renewal.

### Risk-Adaptive Re-authentication

The authentication policy considers:

- Session age
- Renewal count
- Session expiration
- Credential revocation
- Security alerts

Fresh authentication is required when the configured limits are reached or a security alert is received.

## 3. Installation

The experiments were developed for Ubuntu with Python and OpenSSL 3.5.

Check the OpenSSL version:

```bash
openssl version
```

Check the required algorithms:

```bash
openssl list -kem-algorithms
openssl list -signature-algorithms
```

Create or activate a Python environment and install the dependencies:

```bash
python -m pip install -r requirements.txt
```

All commands below should be executed from the repository root.

## 4. Security and Protocol Tests

Run the complete test suite:

```bash
python -m pytest tests -q
```

The verified development version passed 140 tests.

The tests cover authentication, session renewal, invalid authentication proofs, replay protection, expiration, revocation, and protocol-state handling.

## 5. Cryptographic Benchmarks

Measure full PQC and hybrid authentication:

```bash
python -m pqc_iomt.phase2 \
  --repeats 100 \
  --warmup 3 \
  --output results/phase2_mutual_auth
```

The benchmark records execution time and serialized authentication bytes.

Session-key renewal is evaluated separately from ticket-based session resumption.

The cryptographic measurements are obtained through local software execution. They do not include physical IoMT network latency or device energy consumption.

## 6. Gateway Simulation

The gateway experiments compare four policies:

1. Always-full authentication
2. Session-renewal authentication
3. Periodic-matched authentication
4. Risk-adaptive authentication

The simulation uses measured cryptographic costs to model authentication processing.

It also considers gateway worker availability, device-level request serialization, network delay, and session-state updates.

### Main Experiment

```bash
python -m pqc_iomt.phase12 \
  --devices 100 500 \
  --workers 4 8 16 \
  --repeats 100 \
  --sessions 20 \
  --interval 5 \
  --sensitivity 0.8 \
  --false-alert-rate 0.02 \
  --attack-rate 0.15 \
  --lifetime 120 \
  --max-renewals 8 \
  --max-age 60 \
  --summary-csv results/phase2_mutual_auth/summary.csv \
  --output results/phase12_mutual_auth
```

### Extended Scalability

The extended experiments evaluate 750 and 1,000 devices using 4, 8, and 16 gateway workers.

Each configuration uses 30 paired trials.

The experiments use the same cryptographic cost calibration as the main evaluation.

### Additional Experiments

The repository also includes experiments for:

- Authentication queueing and request timing
- Alert sensitivity and false-alert probability
- Interrupted session renewal and recovery
- Native TLS 1.3 authentication and resumption
- Protocol conformance and formal security analysis

The original session renewal and the reliable-renewal extension are evaluated separately.

## 7. Formal Security Analysis

The `formal/phase14/` directory contains Tamarin models for authentication, renewal, replay protection, revocation, key compromise, and recovery.

The combined model examines two consecutive renewal rounds.

The verified properties apply to the symbolic models and their stated assumptions. They do not constitute a security proof for an unbounded number of renewal rounds or for the complete deployed system.

## 8. Experimental Results

The experiments produce CSV and JSON files containing:

- Cryptographic execution time
- Authentication communication overhead
- Full-authentication and renewal counts
- Mean authentication latency
- Gateway queue waiting time
- Modeled compromised-renewal exposure
- Paired comparisons and confidence intervals

The gateway experiments use synthetic IoMT requests, attack events, and security alerts.

The reported gateway latency is simulated rather than measured on physical IoMT devices.

## 9. Reproducibility

The repository includes:

- `pqc_iomt/`: Authentication implementation and experiments
- `tests/`: Automated tests
- `formal/`: Tamarin models and verification outputs
- `phase17_tls_native.c`: Native TLS 1.3 benchmark
- `run_paper_experiments.sh`: Gateway experiment runner
- `plot_security_cost_final.py`: Security-cost figure generation

The experiment runner uses paths relative to the repository root.

The large experimental sweeps may require substantial execution time.

## 10. Security and Experimental Limitations

PQSess is a research prototype and is not intended for production deployment.

The current evaluation has the following limitations:

- The implementation is not deployed on physical IoMT devices.
- Gateway workloads and security alerts are synthetic.
- Full-authentication costs include software implementation overhead.
- Gateway simulations do not execute cryptographic operations for every simulated request.
- Session renewal does not restore secrecy after compromise of the existing chain key.
- Native TLS and Python-based PQSess measurements are not directly equivalent.
- Device energy consumption and physical wireless performance are not measured.

Fresh authentication can establish independent session key material under the stated trust assumptions. It does not prevent impersonation when the relevant long-term authentication credentials are compromised.

## 11. Research Use

This repository is provided for research, experimentation, and reproducibility.

It should not be used as a production authentication system without additional security analysis, implementation hardening, and deployment testing.
