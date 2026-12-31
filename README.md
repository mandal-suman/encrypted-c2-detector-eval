# Preliminary Leakage-Aware, Cost-Aware Evaluation of Encrypted C2 Detectors Under Protocol-Valid Evasion

**Project status: PRELIMINARY.** This repository contains the research protocol and reproducible secondary-dataset analysis supporting the UGSRS-2027 poster. It is not a completed detector benchmark.

## Scope

The research proposes a leakage-aware, cost-aware comparison of three lightweight, payload-blind encrypted-C2 detector families under protocol-valid timing and application-padding transformations:

- **B1:** statistical periodicity features;
- **B2:** lightweight frequency-domain / DFT features;
- **B3:** compact supervised models (Logistic Regression and shallow LightGBM).

The intended primary experiment uses controlled TCP/TLS 1.3 HTTPS traffic, verifies C2 task functionality after transformations, and measures detection performance alongside attacker overhead and defender resource use. The declared comparison envelope is 1 vCPU / 512 MB; this is not a claim of physical gateway viability.

## Current status

### Completed: secondary dataset characterization

The current analysis uses the pinned **TQH-C2 v1.2.2, Testbed D** label archive:

- Dataset DOI: <https://doi.org/10.5281/zenodo.22732327>
- Dataset licence: CC BY 4.0.
- Testbed: Merlin HTTP/2 over TLS.
- Strict subset: 9,919 TLS 1.3/TCP flows (1,919 C2; 8,000 benign; prevalence 19.35%).
- Timing analysis: 30-second configured beacon interval; 0%, 30% and 70% jitter; one capture per condition and 15 victim traces nested within each capture.
- Connection-start variability: computed per victim from Zeek `conn.log` timestamps using sample standard deviation (`ddof=1`); summaries report median and IQR across victim traces. Two elevated 0%-jitter traces (victims `.40` and `.48`) are retained and flagged as unexplained by `conn.log` alone.
- Feature diagnostic: 12-fold leave-one-capture-cell-out Logistic Regression ablation using client-to-server bytes, duration, and packet counts. Threshold 0.5 is exploratory only.

The analysis script also calculates percentile-bootstrap intervals for the median CV by resampling the 15 victim-trace CV values within each single capture. **These intervals describe trace-level variation conditional on that capture; they are not independent-capture, campaign-level, or session-level confidence intervals.**

### Not completed: primary controlled evaluation

The following remain proposed work and must not be described as completed results:

- controlled benign/C2 corpus (targets: at least 150 independently identified C2 sessions and 20,000 benign flows);
- clean, timing-jitter, receiver-compatible application-padding, and combined conditions;
- application-level task-success validation after each transformation;
- full B1/B2/B3 detector benchmark with clean-only fitting and frozen clean-validation thresholds;
- paired attacker latency/bandwidth overhead and defender CPU/RAM/processing-latency measurements;
- primary-test session-level bootstrap analysis.

TQH-C2 Testbed D does not contain an independently varied application-padding experiment, per-task completion timestamps, or defender-resource measurements. Its results are secondary-dataset characterization, not results from our own primary capture.

## Repository contents

```text
README.md
DECISION_RULE.md
LICENSE
CITATION.cff
SHA256SUMS.txt
requirements.txt
data/
  MANIFEST.md
analysis/
  reproduce_analysis.py
  README.md
  SEED_POLICY.md
  outputs/                 # generated summaries, figures and validation report
```

The dataset is **not** stored in this repository. Download the exact v1.2.2 Testbed D labels archive from the DOI in `data/MANIFEST.md` and verify its SHA-256 before running the analysis.

## Reproduce the secondary analysis

Python 3.11 or later is recommended. The package pins the versions used for the verified run in `requirements.txt`.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt

python analysis/reproduce_analysis.py \
  --labels-zip /path/to/TQH-C2_labels_D.zip \
  --out-dir analysis/outputs
```

The script validates the pinned archive hash, ZIP integrity, all 12 Testbed D cells, manifest counts, unique and matching UID sets, TLS 1.3/TCP subset counts, capture metadata, the 15-victim timing groups, and the expected exploratory feature-ablation outputs. It exits with a non-zero status if a critical validation fails.

Generated outputs include:

- `cv_by_victim.csv` — per-victim connection-start intervals, sample SD and CV;
- `cv_summary.csv` — median, IQR and trace-level bootstrap interval by jitter condition;
- `capture_summary.csv` — capture count, duration, connection starts and interval counts;
- `ablation_summary.csv` — pooled out-of-fold AP, FPR/TPR at threshold 0.5, prevalence, no-skill AP, fold count, and held-out cell AP min/max ranges;
- `ablation_by_cell.csv` — per-cell flow counts and average precision values;
- `ablation_oof_predictions.csv` — row-indexed out-of-fold scores and predictions at threshold 0.5 (without source UIDs);
- `metrics.json` and `validation_report.md`;
- `figure1_connection_start_cv.{png,svg}`, `figure2_feature_ablation.{png,svg}`, and `combined_two_panel_results.{png,svg}`.

### Reproducibility seeds

The secondary diagnostic uses fixed seeds: Logistic Regression `random_state=42`; trace-bootstrap resampling `20261231` (default, 20,000 resamples; configurable via `--bootstrap-seed` and `--bootstrap-resamples`); and deterministic plot-point jitter `20261231`. See `analysis/SEED_POLICY.md` for details. These seeds make this analysis reproducible; they are not a preregistered seed schedule for the future primary experiment. Primary experiment seeds and run manifests must be fixed and committed before primary test data are examined.

## Research integrity

- Do not call dataset-specific separability proven leakage without a supporting nuisance-only audit.
- Do not call the current secondary analysis a completed B1/B2/B3 benchmark.
- Do not claim validated evasion without successful application-level task completion.
- Do not present trace-bootstrap intervals as campaign-level uncertainty: there is one capture per jitter condition.
- Do not infer gateway viability from the container resource envelope.
- Do not copy the third-party dataset into this repository. Follow its CC BY 4.0 attribution terms when reusing it.

## Citation

Cite the TQH-C2 v1.2.2 dataset as specified in `data/MANIFEST.md`. Cite this repository using `CITATION.cff`.
