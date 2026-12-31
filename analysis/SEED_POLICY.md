# Seed policy

## Current secondary-dataset reproduction

- Logistic Regression: `random_state=42`.
- Victim-trace bootstrap: seed `20261231` by default; override only by recording the new seed in the run command and output metadata.
- Plot-point horizontal jitter: seed `20261231`.

These seeds reproduce the current secondary-dataset diagnostic. They do not define seeds for the future primary experiment.

## Primary controlled experiment (not yet run)

Before primary data collection or test evaluation, create and commit a machine-readable run manifest containing:

- the complete list of session seeds;
- client/server build identifiers and configuration hashes;
- capture/campaign identifiers and planned condition assignments;
- train/validation/test date boundaries;
- transformation parameters and randomization seeds;
- the frozen detector/model configuration and thresholds.

Do not generate replacement seeds or alter condition assignments after inspecting primary test outcomes. Any rerun must receive a new run ID and retain the original manifest.
