# Dataset manifest — TQH-C2 v1.2.2, Testbed D

## Source record

- **Dataset:** TQH-C2: An Encrypted Command-and-Control Traffic Dataset Across Protocols and Encryption Layers
- **Authors:** Jeon, D. and Park, D.
- **Version:** 1.2.2
- **Year:** 2026
- **Version DOI:** <https://doi.org/10.5281/zenodo.22732327>
- **Licence:** Creative Commons Attribution 4.0 International (CC BY 4.0)
- **Testbed:** D — Merlin / HTTP/2 over TLS
- **Required archive:** `TQH-C2_labels_D.zip`
- **Pinned archive SHA-256:** `10d8e4ef6edd5416ae2d866d93e6165d174049c85a1ffa6861958784cabc2dc2`

The dataset is third-party data. It is intentionally **not copied into this repository**. Download it from the version DOI and verify the SHA-256 before analysis.

## Scope used by this repository

The secondary timing analysis uses the 30-second beacon-interval cells at 0%, 30% and 70% configured jitter. Each condition has one capture containing 15 victim traces. The script selects C2-direction TCP connection starts using the cell manifest topology and UID-matched `malicious_c2` labels.

The feature diagnostic joins `conn.log`, `labeled.jsonl` and `ssl.log` by UID across all 12 Testbed D cells, then selects TCP flows with TLS version `TLSv13`. The audited subset contains 9,919 flows: 1,919 C2 and 8,000 benign.

## Attribution

When using or redistributing dataset-derived material, retain attribution to Jeon and Park, identify TQH-C2 version 1.2.2, link the version DOI, and comply with CC BY 4.0. The MIT licence in this repository applies to repository code only; it does not replace or modify the dataset licence.

Suggested dataset citation:

> Jeon, D., & Park, D. (2026). *TQH-C2: An Encrypted Command-and-Control Traffic Dataset Across Protocols and Encryption Layers* (Version 1.2.2) [Data set]. Zenodo. https://doi.org/10.5281/zenodo.22732327
