# Secondary analysis scripts

`reproduce_analysis.py` is the single entry point for reproducing the preliminary TQH-C2 Testbed D analysis. It validates the pinned dataset archive and regenerates the per-victim CV medians, IQRs, trace-level bootstrap intervals, 12-fold feature-ablation metrics, CSV summaries, validation report and figures.

Run from the repository root:

```bash
python analysis/reproduce_analysis.py \
  --labels-zip /path/to/TQH-C2_labels_D.zip \
  --out-dir analysis/outputs
```

The bootstrap resamples the 15 victim-trace CV values within each one capture. The resulting interval is conditional on the capture and must not be described as a campaign-level or session-level CI. The separate primary-experiment protocol specifies 1,000 session-level bootstrap resamples once independent primary sessions exist; that analysis is not yet implemented or run.

The feature-ablation diagnostic uses `LeaveOneGroupOut` with capture cell as the group, `log1p` feature transforms, `StandardScaler`, and balanced Logistic Regression. The 0.5 threshold is descriptive only. This is not the primary B1/B2/B3 benchmark.
