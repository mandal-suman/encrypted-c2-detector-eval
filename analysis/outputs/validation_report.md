# Reproduction and validation report

## Provenance
- Dataset: TQH-C2 v1.2.2, Testbed D; DOI https://doi.org/10.5281/zenodo.22732327.
- Dataset archive SHA-256: `10d8e4ef6edd5416ae2d866d93e6165d174049c85a1ffa6861958784cabc2dc2`.
- Dataset licence: CC BY 4.0. The dataset is not included in this repository.
- UID join: label and Zeek connection records matched one-to-one within every cell.

## Dataset validation
- Cells: 12; total Testbed D flows: 11528.
- Label counts: {'benign': 9564, 'malicious_c2': 1964}.
- Strict TLS 1.3/TCP subset: 9,919 flows (1,919 C2; 8,000 benign).
- All 12 cells passed UID uniqueness, UID-set equality and manifest-count checks.

## Connection-start CV
- One capture per jitter condition; 15 victim traces nested within each capture.
- Connection-start intervals derived from Zeek conn.log C2-direction TCP records.
- Sample SD uses ddof=1; per-victim CV is sample SD divided by mean interval.
- IQR and median summarize victim traces within each capture.
- Bootstrap: 20,000 resamples; seed 20261231; resampling unit = victim trace within the same capture.
- The bootstrap interval is conditional on each observed capture; it is not an independent-capture or campaign-level CI.
- Victims .40 and .48 at 0% jitter remain included and flagged; the timing gaps are unexplained by conn.log alone.

| Jitter | Captures | Victim traces | C2 starts | Intervals | Median CV | IQR | Bootstrap 95% interval |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 0% | 1 | 15 | 540 | 525 | 0.0503 | 0.0252–0.0666 | 0.0182–0.0612 |
| 30% | 1 | 15 | 467 | 452 | 0.0886 | 0.0838–0.1147 | 0.0842–0.1150 |
| 70% | 1 | 15 | 398 | 383 | 0.1602 | 0.1400–0.1719 | 0.1390–0.1735 |

## Exploratory feature ablation
- Logistic Regression pipeline: log1p feature transform, StandardScaler, class_weight=balanced, max_iter=1000, random_state=42.
- Validation: 12-fold LeaveOneGroupOut, grouped by capture cell; one cell is held out per fold.
- Reported AP is pooled out-of-fold average precision; FPR/TPR use exploratory threshold 0.5.
- Per-cell AP min/max is a fold range, not a confidence interval.

| Feature set | AP | FPR@0.5 | TPR@0.5 | Held-cell AP range |
|---|---:|---:|---:|---:|
| Client bytes only | 1.000000 | 0.000000 | 1.000000 | 1.000000–1.000000 |
| Duration only | 0.926309 | 0.024000 | 0.983325 | 0.650350–0.999899 |
| Packet counts only | 0.363063 | 0.382375 | 0.910891 | 0.030933–0.690429 |

## Illustrative prevalence reweighting
- Duration-only diagnostic TPR/FPR at threshold 0.5: 0.983325 / 0.024000.
- Reweighted precision at 1:100: 0.290639; at 1:1,000: 0.039359.
- These are prior-reweighted illustrations, not operationally measured precision.

## Scope limitation
These outputs are secondary-dataset characterization and exploratory feature diagnostics only. They do not validate primary application-padding evasion, task completion, B1/B2/B3 detector comparison, or attacker/defender resource costs.
