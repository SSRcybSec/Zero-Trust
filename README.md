# Risk-Adaptive, Cryptographically Enforced Zero Trust Architecture for Cloud Financial Ledgers — Testbed and Data

This repository holds the code and data used in the article:

> *A Risk-Adaptive, Cryptographically Enforced Zero Trust Architecture for Cloud Financial Ledgers with Continuous Integrity Verification and Compliance Traceability.* Submitted to MDPI *Future Internet*, 2026.

No external or public dataset was used. All data were generated for this article.

## What is here

```
zt-ledger-testbed/
├── code/                      Reproducible testbed (Python)
│   ├── ztcrypto.py            CP-ABE KEM (BSW07 / FAME on BN254), key regression, AES-256-GCM + AES-KW, ECDSA P-256
│   ├── merkle.py              RFC 6962 Merkle tree; RFC 9162 inclusion/consistency verification
│   ├── entities.py            ATRE (risk-based PDP), CASA, Ledger, Anchor, Auditor, Client
│   ├── exp_crypto.py          Experiments E1, E1b, E2, E3
│   └── exp_ledger.py          Experiments E4, E5, E6, E7
├── data/
│   ├── raw/
│   │   ├── results_crypto.json   Raw output of exp_crypto.py
│   │   └── results_ledger.json   Raw output of exp_ledger.py
│   ├── csv/                      Tabular views of the raw JSON (one file per experiment)
│   └── AWS_reported_results.csv  Aggregate results of the AWS prototype reported in the article
├── requirements.txt
├── CITATION.cff
└── LICENSE
```

## The data

### Testbed measurements (E1–E7) — reproducible

| File | Experiment | Content |
|---|---|---|
| `E1_cpabe_cost.csv` | E1 | CP-ABE KeyGen/Encrypt/Decrypt time, BSW07 vs FAME, 2–32 attributes (20 runs each) |
| `E1b_framework_policies.csv` | E1b | Costs for the framework's own access structures |
| `E2_envelope_keyregression.csv` | E2 | Record sealing/opening (2000 runs) and key-regression cost |
| `E3_decision_path.csv` | E3 | Risk scoring, token signing/verification, key generation, tree-head signing |
| `E4_merkle_scaling.csv` | E4 | Merkle append throughput and proof size/verification time, 10^3–4×10^6 entries |
| `E5_tamper_injection.csv` | E5 | Tamper-injection trials (200–2000 per scenario) and detections |
| `E6_staleness.csv` | E6 | Exposure windows after a risk increase (10^5 simulated events per configuration) |
| `E7_workload_evidence.csv` | E7 | End-to-end workload of 2000 requests: decisions, evidence completeness, coverage, latency |

Each CSV row is a summary statistic (mean, standard deviation, median, p95 or count) over the number of runs shown above. The JSON files in `data/raw/` hold the full statistics as produced by the scripts.

Measurement environment: 2 vCPU Intel Xeon @ 2.10 GHz, 7 GB RAM, Linux, Python 3.13, `cryptography` 50.0.1, `charm-crypto-framework` 0.62 with PBC and GMP. Timings depend on hardware; counts in E5–E7 follow from the fixed random seeds.

### AWS prototype results — aggregate only

`AWS_reported_results.csv` contains the detection rates (500 simulated attacks per category, 5 categories, 30 days), mean latencies (1000 concurrent users) and SOX control coverage reported in the article. The underlying AWS logs (API Gateway, Envoy, CloudTrail, Splunk, Aurora PostgreSQL) are not public; they are available from the corresponding author upon reasonable request.

## Reproducing the testbed results

### 1. System libraries (Debian/Ubuntu)

```bash
sudo apt-get install -y libgmp-dev libssl-dev flex bison autoconf automake libtool autoconf-archive
git clone https://github.com/blynn/pbc.git
cd pbc && ./setup && ./configure && make && sudo make install && sudo ldconfig && cd ..
```

### 2. Python packages

```bash
pip install -r requirements.txt
```

### 3. Run

```bash
cd code
REPS=20 python3 exp_crypto.py    # E1–E3, about 5 minutes; writes ../data/raw/results_crypto.json
python3 exp_ledger.py            # E4–E7, about 10 minutes, ~1.5 GB RAM; writes ../data/raw/results_ledger.json
```

Running the scripts overwrites the JSON files in `data/raw/`. Keep a copy if you want to compare with the published values.

Charm prints `Policy not satisfied.` whenever a key that does not satisfy a policy is tried. This is expected in the stale-key tests.

## Notes

- E7 uses synthetic request contexts only to exercise every protocol path. It makes no claim about detection accuracy, which was evaluated on the AWS prototype.
- The testbed is a research prototype, not production software.

## Citation

If you use this code or data, please cite the article (see `CITATION.cff`).

## License

MIT — see `LICENSE`.
