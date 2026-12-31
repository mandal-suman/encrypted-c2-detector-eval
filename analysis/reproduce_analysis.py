#!/usr/bin/env python3
"""Reproduce secondary-dataset diagnostics for the UGSRS-2027 poster.

Input: the pinned TQH-C2 v1.2.2 Testbed D labels archive.

The script reproduces:
  * TCP connection-start interval CV per victim for the 30-s cells at
    0%, 30% and 70% configured jitter (sample SD, ddof=1);
  * medians, IQRs and percentile-bootstrap intervals for those medians;
  * a 12-fold leave-one-capture-cell-out Logistic Regression feature-ablation
    diagnostic on the strict TLS 1.3/TCP subset;
  * per-cell AP ranges, illustrative prevalence-reweighted precision, and
    individual plus combined figures.

Important statistical boundary:
  There is one capture per jitter condition and 15 victim traces nested in
  each capture. The bootstrap resamples victim traces within that one capture.
  Its interval is conditional on the observed capture; it is NOT an
  independent-capture, campaign-level, or session-level confidence interval.

This script does not run the proposed primary controlled experiment or the
B1/B2/B3 benchmark.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import platform
import sys
import zipfile
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import sklearn
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, confusion_matrix
from sklearn.model_selection import LeaveOneGroupOut
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

# Exact archive pinned in the TQH-C2 v1.2.2 README changelog.
EXPECTED_SHA256 = "10d8e4ef6edd5416ae2d866d93e6165d174049c85a1ffa6861958784cabc2dc2"
EXPECTED_CELLS = {
    f"D_i{interval}_j{jitter}"
    for interval in (30, 300, 1800, 3600)
    for jitter in (0, 30, 70)
}
EXPECTED_TOTAL_FLOWS = 11_528
EXPECTED_ALL_LABELS = {"malicious_c2": 1_964, "benign": 9_564}
EXPECTED_TLS13_TCP = {"n": 9_919, "c2": 1_919, "benign": 8_000}
CV_JITTERS = (0, 30, 70)
CV_INTERVAL_S = 30
EXPECTED_VICTIMS = 15
EXPECTED_C2_EVENTS = {0: 540, 30: 467, 70: 398}
EXPECTED_INTERVALS = {0: 525, 30: 452, 70: 383}
EXPECTED_CV_MEDIANS = {0: 0.0503101711, 30: 0.0886010656, 70: 0.1602077787}
FLAGGED_ZERO_VICTIMS = {"172.30.0.40", "172.30.0.48"}
BOOTSTRAP_RESAMPLES_DEFAULT = 20_000
BOOTSTRAP_SEED_DEFAULT = 20261231
MODEL_SEED = 42
FEATURE_SETS = {
    "Client bytes only": ["orig_bytes"],
    "Duration only": ["duration"],
    "Packet counts only": ["orig_pkts", "resp_pkts"],
}
EXPECTED_ABLATION = {
    "Client bytes only": {"ap": 1.000000, "fpr": 0.000000},
    "Duration only": {"ap": 0.926309, "fpr": 0.024000},
    "Packet counts only": {"ap": 0.363063, "fpr": 0.382375},
}
DATASET_SOURCE = (
    "Source: Jeon & Park, TQH-C2 v1.2.2, Testbed D [3], CC BY 4.0; "
    "secondary dataset analysis."
)


class ValidationError(RuntimeError):
    """Raised when provenance, structure, or analytical invariants fail."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValidationError(message)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_json(zf: zipfile.ZipFile, member: str) -> dict[str, Any]:
    try:
        value = json.loads(zf.read(member).decode("utf-8"))
    except KeyError as exc:
        raise ValidationError(f"Missing ZIP member: {member}") from exc
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValidationError(f"Invalid JSON in {member}: {exc}") from exc
    require(isinstance(value, dict), f"Expected JSON object: {member}")
    return value


def read_jsonl(zf: zipfile.ZipFile, member: str) -> list[dict[str, Any]]:
    try:
        raw = zf.read(member)
    except KeyError as exc:
        raise ValidationError(f"Missing ZIP member: {member}") from exc
    rows: list[dict[str, Any]] = []
    for line_no, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            row = json.loads(line.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValidationError(f"Invalid JSONL at {member}:{line_no}") from exc
        require(isinstance(row, dict), f"Expected JSON object at {member}:{line_no}")
        rows.append(row)
    return rows


def validate_archive(path: Path) -> tuple[zipfile.ZipFile, str]:
    require(path.exists() and path.is_file(), f"Dataset archive not found: {path}")
    digest = sha256_file(path)
    require(
        digest == EXPECTED_SHA256,
        "Dataset SHA-256 mismatch. This script is pinned to TQH-C2 v1.2.2 "
        f"Testbed D. Expected {EXPECTED_SHA256}; received {digest}. Audit any "
        "different archive and update the pin deliberately before using it.",
    )
    try:
        zf = zipfile.ZipFile(path, "r")
    except zipfile.BadZipFile as exc:
        raise ValidationError(f"Invalid ZIP archive: {path}") from exc
    try:
        corrupt_member = zf.testzip()
    except Exception:
        zf.close()
        raise
    if corrupt_member is not None:
        zf.close()
        raise ValidationError(f"ZIP CRC validation failed: {corrupt_member}")
    return zf, digest


def discover_cells(zf: zipfile.ZipFile) -> list[str]:
    cells = sorted(
        name.split("/")[1]
        for name in zf.namelist()
        if name.startswith("D/") and name.endswith("/manifest.json") and name.count("/") == 2
    )
    require(set(cells) == EXPECTED_CELLS, f"Expected 12 Testbed D cells; found {cells}")
    return cells


def load_and_validate_cells(zf: zipfile.ZipFile) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    cells: dict[str, dict[str, Any]] = {}
    all_labels: Counter[str] = Counter()
    all_uids: set[str] = set()
    cell_summary: list[dict[str, Any]] = []
    total_rows = 0

    for cell_name in discover_cells(zf):
        base = f"D/{cell_name}/"
        manifest = read_json(zf, base + "manifest.json")
        require(manifest.get("profile") == "D", f"{cell_name}: unexpected profile")
        require(str(manifest.get("framework", "")).lower() == "merlin", f"{cell_name}: not Merlin")
        require(manifest.get("encryption_profile") == "h2_tls", f"{cell_name}: not HTTP/2 over TLS")
        expected_interval = int(cell_name.split("_")[1][1:])
        expected_jitter = int(cell_name.split("_")[2][1:])
        require(int(manifest.get("interval_s", -1)) == expected_interval, f"{cell_name}: interval mismatch")
        require(int(manifest.get("jitter_pct", -1)) == expected_jitter, f"{cell_name}: jitter mismatch")

        labels_rows = read_jsonl(zf, base + "labeled.jsonl")
        conn_rows = read_jsonl(zf, base + "conn.log")
        ssl_rows = read_jsonl(zf, base + "ssl.log")

        labels: dict[str, str] = {}
        for row in labels_rows:
            uid, label = row.get("uid"), row.get("label")
            require(isinstance(uid, str) and uid, f"{cell_name}: label record missing UID")
            require(uid not in labels, f"{cell_name}: duplicate label UID {uid}")
            require(label in ("malicious_c2", "benign"), f"{cell_name}: unexpected label {label!r}")
            labels[uid] = label
            all_labels[label] += 1

        conn_by_uid: dict[str, dict[str, Any]] = {}
        for row in conn_rows:
            uid = row.get("uid")
            require(isinstance(uid, str) and uid, f"{cell_name}: conn record missing UID")
            require(uid not in conn_by_uid, f"{cell_name}: duplicate conn UID {uid}")
            conn_by_uid[uid] = row
        require(set(labels) == set(conn_by_uid), f"{cell_name}: labeled.jsonl/conn.log UID sets differ")
        require(not (all_uids & set(labels)), f"{cell_name}: UID reused across cells")
        all_uids.update(labels)

        result = manifest.get("result", {})
        require(int(result.get("flows_total", -1)) == len(conn_rows), f"{cell_name}: manifest total mismatch")
        require(sum(x == "malicious_c2" for x in labels.values()) == int(result.get("flows_malicious_c2", -1)),
                f"{cell_name}: manifest C2 count mismatch")
        require(sum(x == "benign" for x in labels.values()) == int(result.get("flows_benign", -1)),
                f"{cell_name}: manifest benign count mismatch")

        ssl_seen: set[str] = set()
        tls13_uids: set[str] = set()
        for row in ssl_rows:
            uid = row.get("uid")
            if uid:
                require(uid not in ssl_seen, f"{cell_name}: duplicate SSL UID {uid}")
                ssl_seen.add(uid)
                if row.get("version") == "TLSv13":
                    tls13_uids.add(uid)
        require(tls13_uids.issubset(set(labels)), f"{cell_name}: TLS UID has no label")

        cells[cell_name] = {
            "manifest": manifest,
            "labels": labels,
            "conn": conn_rows,
            "tls13_uids": tls13_uids,
        }
        total_rows += len(labels_rows)
        cell_summary.append({
            "cell": cell_name,
            "capture_id": manifest.get("capture_id"),
            "interval_s": expected_interval,
            "jitter_pct": expected_jitter,
            "n_flows": len(labels_rows),
            "n_c2": sum(x == "malicious_c2" for x in labels.values()),
            "n_benign": sum(x == "benign" for x in labels.values()),
        })

    require(total_rows == EXPECTED_TOTAL_FLOWS, f"Expected 11,528 Testbed D flows; found {total_rows}")
    require(dict(all_labels) == EXPECTED_ALL_LABELS,
            f"Unexpected aggregate label counts: {dict(all_labels)}")
    return cells, {"n_cells": len(cells), "n_flows": total_rows,
                   "label_counts": dict(all_labels), "cells": cell_summary}


def build_tls13_tcp_table(cells: dict[str, dict[str, Any]]) -> pd.DataFrame:
    rows: list[dict[str, Any]] = []
    for cell_name, cell in sorted(cells.items()):
        for conn in cell["conn"]:
            uid = conn["uid"]
            if conn.get("proto") != "tcp" or uid not in cell["tls13_uids"]:
                continue
            label = cell["labels"][uid]
            rows.append({
                "uid": uid,
                "cell": cell_name,
                "y": 1 if label == "malicious_c2" else 0,
                "label": label,
                "duration": float(conn.get("duration") or 0.0),
                "orig_bytes": float(conn.get("orig_bytes") or 0.0),
                "resp_bytes": float(conn.get("resp_bytes") or 0.0),
                "orig_pkts": float(conn.get("orig_pkts") or 0.0),
                "resp_pkts": float(conn.get("resp_pkts") or 0.0),
            })
    df = pd.DataFrame(rows)
    require(len(df) == EXPECTED_TLS13_TCP["n"], f"Expected 9,919 TLS 1.3/TCP flows; found {len(df)}")
    label_counts = df.label.value_counts().to_dict()
    require(label_counts.get("malicious_c2", 0) == EXPECTED_TLS13_TCP["c2"], "C2 subset count mismatch")
    require(label_counts.get("benign", 0) == EXPECTED_TLS13_TCP["benign"], "Benign subset count mismatch")
    require(df.uid.is_unique, "TLS 1.3/TCP UID is not unique")
    require(df.cell.nunique() == len(EXPECTED_CELLS), "TLS 1.3/TCP subset must cover 12 capture cells")
    for col in ("duration", "orig_bytes", "resp_bytes", "orig_pkts", "resp_pkts"):
        values = df[col].to_numpy(dtype=float)
        require(np.isfinite(values).all(), f"Non-finite feature values: {col}")
        require((values >= 0).all(), f"Negative feature values: {col}")
    return df.sort_values(["cell", "uid"]).reset_index(drop=True)


def compute_connection_cv(cells: dict[str, dict[str, Any]]) -> tuple[pd.DataFrame, pd.DataFrame]:
    victim_rows: list[dict[str, Any]] = []
    capture_rows: list[dict[str, Any]] = []
    capture_ids: set[str] = set()

    for jitter in CV_JITTERS:
        cell_name = f"D_i{CV_INTERVAL_S}_j{jitter}"
        require(cell_name in cells, f"Missing timing cell: {cell_name}")
        cell = cells[cell_name]
        manifest = cell["manifest"]
        topology = manifest.get("topology", {})
        victims = topology.get("victims", [])
        c2_hosts = set(topology.get("c2", []))
        require(len(victims) == EXPECTED_VICTIMS and len(set(victims)) == EXPECTED_VICTIMS,
                f"{cell_name}: expected 15 distinct victims")
        capture_id = str(manifest.get("capture_id"))
        require(capture_id not in capture_ids, "A capture ID was reused across jitter conditions")
        capture_ids.add(capture_id)

        try:
            start = datetime.fromisoformat(str(manifest["start_utc"]).replace("Z", "+00:00"))
            end = datetime.fromisoformat(str(manifest["end_utc"]).replace("Z", "+00:00"))
            duration_s = (end - start).total_seconds()
        except (KeyError, ValueError, TypeError) as exc:
            raise ValidationError(f"{cell_name}: invalid capture timestamps") from exc
        require(19.0 * 60 <= duration_s <= 19.5 * 60, f"{cell_name}: unexpected capture duration {duration_s}")

        event_times: dict[str, list[float]] = defaultdict(list)
        for row in cell["conn"]:
            if (cell["labels"].get(row.get("uid")) == "malicious_c2"
                    and row.get("proto") == "tcp"
                    and row.get("id.orig_h") in victims
                    and row.get("id.resp_h") in c2_hosts):
                try:
                    ts = float(row["ts"])
                except (KeyError, TypeError, ValueError) as exc:
                    raise ValidationError(f"{cell_name}: invalid timestamp") from exc
                require(math.isfinite(ts), f"{cell_name}: non-finite timestamp")
                event_times[row["id.orig_h"]].append(ts)

        n_events = 0
        n_intervals = 0
        for victim in victims:
            times = np.sort(np.asarray(event_times.get(victim, []), dtype=float))
            intervals = np.diff(times)
            require(len(intervals) >= 2, f"{cell_name}/{victim}: sample CV requires at least 2 intervals")
            mean_interval = float(np.mean(intervals))
            sample_sd = float(np.std(intervals, ddof=1))
            require(mean_interval > 0 and math.isfinite(sample_sd), f"{cell_name}/{victim}: invalid interval stats")
            cv = sample_sd / mean_interval
            n_events += len(times)
            n_intervals += len(intervals)
            victim_rows.append({
                "capture_id": capture_id,
                "cell": cell_name,
                "jitter_pct": jitter,
                "victim": victim,
                "event_count": int(len(times)),
                "interval_count": int(len(intervals)),
                "mean_interval_s": mean_interval,
                "sample_sd_ddof1_s": sample_sd,
                "cv_sample_ddof1": cv,
                "flagged_unexplained_0pct": bool(jitter == 0 and victim in FLAGGED_ZERO_VICTIMS),
            })

        require(n_events == EXPECTED_C2_EVENTS[jitter],
                f"{cell_name}: expected {EXPECTED_C2_EVENTS[jitter]} C2 starts, found {n_events}")
        require(n_intervals == EXPECTED_INTERVALS[jitter],
                f"{cell_name}: expected {EXPECTED_INTERVALS[jitter]} intervals, found {n_intervals}")
        capture_rows.append({
            "capture_id": capture_id,
            "cell": cell_name,
            "interval_s": CV_INTERVAL_S,
            "jitter_pct": jitter,
            "captures_per_condition": 1,
            "capture_duration_s": duration_s,
            "victim_traces_nested_in_capture": len(victims),
            "c2_connection_starts": n_events,
            "interval_samples": n_intervals,
        })

    cvdf = pd.DataFrame(victim_rows)
    capture_df = pd.DataFrame(capture_rows)
    require(set(cvdf.loc[(cvdf.jitter_pct == 0) & cvdf.flagged_unexplained_0pct, "victim"]) == FLAGGED_ZERO_VICTIMS,
            "The two flagged 0%-jitter traces were not retained")
    for jitter, expected in EXPECTED_CV_MEDIANS.items():
        actual = float(cvdf.loc[cvdf.jitter_pct == jitter, "cv_sample_ddof1"].median())
        require(abs(actual - expected) < 5e-5, f"{jitter}% CV median changed: {actual:.10f}")
    return cvdf, capture_df


def bootstrap_median_intervals(cvdf: pd.DataFrame, n_resamples: int, seed: int) -> pd.DataFrame:
    """Percentile bootstrap of the median across victim traces within each capture."""
    rows: list[dict[str, Any]] = []
    for jitter in CV_JITTERS:
        values = cvdf.loc[cvdf.jitter_pct == jitter, "cv_sample_ddof1"].to_numpy(dtype=float)
        require(len(values) == EXPECTED_VICTIMS, f"{jitter}%: unexpected victim-trace count")
        rng = np.random.default_rng(np.random.SeedSequence([seed, jitter]))
        sampled_indices = rng.integers(0, len(values), size=(n_resamples, len(values)))
        bootstrap_medians = np.median(values[sampled_indices], axis=1)
        q1, median, q3 = np.percentile(values, [25, 50, 75])
        ci_low, ci_high = np.percentile(bootstrap_medians, [2.5, 97.5])
        rows.append({
            "jitter_pct": jitter,
            "n_captures": 1,
            "n_victim_traces": len(values),
            "median_cv": float(median),
            "q1_cv": float(q1),
            "q3_cv": float(q3),
            "bootstrap_ci95_low": float(ci_low),
            "bootstrap_ci95_high": float(ci_high),
            "bootstrap_resamples": n_resamples,
            "bootstrap_seed": seed,
            "bootstrap_unit": "victim_trace_within_one_capture",
            "interpretation": "conditional_on_single_capture_not_campaign_uncertainty",
        })
    return pd.DataFrame(rows)


def compute_feature_ablation(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    y = df.y.to_numpy(dtype=int)
    groups = df.cell.to_numpy()
    require(set(np.unique(y)) == {0, 1}, "Both classes must be present")
    require(len(np.unique(groups)) == len(EXPECTED_CELLS), "Expected 12 capture-cell groups")
    prevalence = float(y.mean())
    require(
        abs(prevalence - (EXPECTED_TLS13_TCP["c2"] / EXPECTED_TLS13_TCP["n"])) < 1e-12,
        "Unexpected class prevalence",
    )

    splitter = LeaveOneGroupOut()
    summary_rows: list[dict[str, Any]] = []
    cell_rows: list[dict[str, Any]] = []
    prediction_rows: list[dict[str, Any]] = []

    for feature_name, columns in FEATURE_SETS.items():
        raw = df[columns].to_numpy(dtype=float)
        require(np.isfinite(raw).all() and (raw >= 0).all(), f"Invalid values in {feature_name}")
        X = np.log1p(raw)
        oof = np.full(len(df), np.nan, dtype=float)
        fold_aps: list[float] = []

        for fold, (train_idx, test_idx) in enumerate(splitter.split(X, y, groups), start=1):
            train_cells, test_cells = set(groups[train_idx]), set(groups[test_idx])
            require(len(test_cells) == 1 and train_cells.isdisjoint(test_cells),
                    f"{feature_name}: capture-cell leakage in fold {fold}")
            require(set(np.unique(y[train_idx])) == {0, 1}, f"{feature_name}: training fold lacks a class")
            model = make_pipeline(
                StandardScaler(),
                LogisticRegression(class_weight="balanced", max_iter=1000, random_state=MODEL_SEED),
            )
            model.fit(X[train_idx], y[train_idx])
            scores = model.predict_proba(X[test_idx])[:, 1]
            require(np.isfinite(scores).all() and np.isnan(oof[test_idx]).all(),
                    f"{feature_name}: invalid or duplicate out-of-fold predictions")
            oof[test_idx] = scores
            held_cell = str(next(iter(test_cells)))
            fold_ap = float(average_precision_score(y[test_idx], scores))
            fold_aps.append(fold_ap)
            cell_rows.append({
                "feature_set": feature_name,
                "held_out_cell": held_cell,
                "n_test_flows": int(len(test_idx)),
                "n_c2": int(y[test_idx].sum()),
                "n_benign": int((y[test_idx] == 0).sum()),
                "average_precision": fold_ap,
            })

        require(np.isfinite(oof).all(), f"{feature_name}: missing OOF scores")
        threshold = 0.5  # exploratory diagnostic threshold; not an operating threshold
        predictions = (oof >= threshold).astype(int)
        tn, fp, fn, tp = confusion_matrix(y, predictions, labels=[0, 1]).ravel()
        pooled_ap = float(average_precision_score(y, oof))
        fpr = float(fp / (fp + tn))
        tpr = float(tp / (tp + fn))
        min_cell_ap, max_cell_ap = float(min(fold_aps)), float(max(fold_aps))
        expected = EXPECTED_ABLATION[feature_name]
        require(abs(pooled_ap - expected["ap"]) <= 0.001,
                f"{feature_name}: AP drifted from audited value ({pooled_ap:.6f})")
        require(abs(fpr - expected["fpr"]) <= 0.001,
                f"{feature_name}: FPR drifted from audited value ({fpr:.6f})")

        summary_rows.append({
            "feature_set": feature_name,
            "features": ";".join(columns),
            "n_flows": int(len(df)),
            "n_c2": int(y.sum()),
            "n_benign": int((y == 0).sum()),
            "prevalence": prevalence,
            "no_skill_ap": prevalence,
            "exploratory_threshold": threshold,
            "pooled_oof_ap": pooled_ap,
            "fpr_at_0_5": fpr,
            "tpr_at_0_5": tpr,
            "min_cell_ap": min_cell_ap,
            "max_cell_ap": max_cell_ap,
            "n_capture_cell_folds": len(fold_aps),
        })
        for idx, score in enumerate(oof):
            prediction_rows.append({
                "row_index": int(idx),
                "cell": str(df.iloc[idx].cell),
                "feature_set": feature_name,
                "label": int(y[idx]),
                "oof_score": float(score),
                "threshold": threshold,
                "oof_prediction": int(score >= threshold),
            })

    return pd.DataFrame(summary_rows), pd.DataFrame(cell_rows), pd.DataFrame(prediction_rows)


def calculate_illustrative_precision(ablation: pd.DataFrame) -> dict[str, float]:
    row = ablation.loc[ablation.feature_set == "Duration only"].iloc[0]
    tpr, fpr = float(row.tpr_at_0_5), float(row.fpr_at_0_5)
    results: dict[str, float] = {}
    for benign_per_positive in (100, 1000):
        prevalence = 1.0 / (benign_per_positive + 1.0)
        denominator = prevalence * tpr + (1.0 - prevalence) * fpr
        precision = (prevalence * tpr / denominator) if denominator > 0 else float("nan")
        results[f"precision_at_1_to_{benign_per_positive}"] = float(precision)
    results["duration_diagnostic_tpr_at_0_5"] = tpr
    results["duration_diagnostic_fpr_at_0_5"] = fpr
    return results


def style_axes(ax: plt.Axes) -> None:
    ax.grid(axis="y", alpha=0.22)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)


def make_figures(cvdf: pd.DataFrame, capture_df: pd.DataFrame,
                 ablation: pd.DataFrame, by_cell: pd.DataFrame,
                 prevalence_values: dict[str, float], out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    order = [0, 30, 70]
    groups = [cvdf.loc[cvdf.jitter_pct == j, "cv_sample_ddof1"].to_numpy() for j in order]
    colors = ["#B7DCE5", "#4FAAB8", "#0B5670"]
    medians = [float(np.median(values)) for values in groups]
    iqrs = [(float(np.percentile(v, 25)), float(np.percentile(v, 75))) for v in groups]

    # Figure 1: dedicated layout with a separate caption band; no text overlaps.
    fig, ax = plt.subplots(figsize=(8.5, 6.2))
    bp = ax.boxplot(groups, positions=[1, 2, 3], widths=0.48, patch_artist=True,
                    showfliers=False, whis=(0, 100),
                    medianprops={"color": "#D97732", "linewidth": 2},
                    boxprops={"linewidth": 1.3}, whiskerprops={"linewidth": 1.1},
                    capprops={"linewidth": 1.1})
    for patch, color in zip(bp["boxes"], colors):
        patch.set_facecolor(color)
        patch.set_alpha(0.65)
        patch.set_edgecolor("#143C50")
    rng = np.random.default_rng(20261231)
    for x, values, color in zip([1, 2, 3], groups, colors):
        ax.scatter(x + rng.uniform(-0.065, 0.065, len(values)), values,
                   s=30, color=color, edgecolor="white", linewidth=0.6, zorder=3)
    flagged = cvdf[(cvdf.jitter_pct == 0) & cvdf.flagged_unexplained_0pct]
    label_positions = {"172.30.0.40": (1.22, 0.187), "172.30.0.48": (1.22, 0.111)}
    for row in flagged.itertuples(index=False):
        label = f"Victim .{row.victim.split('.')[-1]}*"
        ax.annotate(label, xy=(1.0, row.cv_sample_ddof1), xytext=label_positions[row.victim],
                    textcoords="data", fontsize=8.2, ha="left", va="center",
                    arrowprops={"arrowstyle": "-", "linewidth": 0.9, "color": "#394B55"})
    ax.set_xticks([1, 2, 3], ["0%", "30%", "70%"])
    ax.set_xlabel("Configured jitter")
    ax.set_ylabel("Per-victim sample CV (ddof=1)")
    ax.set_ylim(0, 0.215)
    ax.set_title("TCP connection-start variability · 30-s configured beacon", weight="bold", pad=12)
    style_axes(ax)
    cap_by_jitter = capture_df.set_index("jitter_pct")
    footer_lines = [
        "Median CV: " + " / ".join(f"{medians[i]:.3f}" for i in range(3)),
        "IQR: " + " | ".join(f"{lo:.3f}–{hi:.3f}" for lo, hi in iqrs),
        "C2 starts: " + " / ".join(str(int(cap_by_jitter.loc[j, "c2_connection_starts"])) for j in order)
        + "   ·   intervals: " + " / ".join(str(int(cap_by_jitter.loc[j, "interval_samples"])) for j in order),
        "1 capture/condition; 15 victim traces nested within each capture (not independent campaigns).",
        "* Victims .40 and .48 retained; 0%-jitter gaps unexplained by conn.log alone.",
        "Bootstrap CI is trace-resampled within capture; it is not campaign-level uncertainty.",
        DATASET_SOURCE,
    ]
    fig.text(0.105, 0.025, "\n".join(footer_lines), fontsize=7.2, va="bottom", ha="left")
    fig.subplots_adjust(left=0.13, right=0.97, top=0.88, bottom=0.39)
    fig.savefig(out_dir / "figure1_connection_start_cv.png", dpi=320, bbox_inches="tight")
    fig.savefig(out_dir / "figure1_connection_start_cv.svg", bbox_inches="tight")
    plt.close(fig)

    # Figure 2: bar plot, metric table and prevalence note with non-overlapping bands.
    names = ["Client bytes only", "Duration only", "Packet counts only"]
    rows = {r.feature_set: r for r in ablation.itertuples(index=False)}
    ranges = {
        n: (float(by_cell.loc[by_cell.feature_set == n, "average_precision"].min()),
            float(by_cell.loc[by_cell.feature_set == n, "average_precision"].max()))
        for n in names
    }
    fig = plt.figure(figsize=(9.0, 7.0))
    gs = fig.add_gridspec(3, 1, height_ratios=[1.42, 0.92, 0.56], hspace=0.34)
    ax = fig.add_subplot(gs[0])
    y = np.arange(3)
    aps = [float(rows[n].pooled_oof_ap) for n in names]
    ax.barh(y, aps, color=colors, height=0.56)
    ax.set_yticks(y, ["Client bytes", "Duration", "Packet counts"])
    ax.invert_yaxis()
    ax.set_xlim(0, 1.27)
    prevalence = float(ablation.prevalence.iloc[0])
    ax.axvline(prevalence, color="#B85C38", linestyle="--", linewidth=1.4,
               label=f"No-skill AP = {prevalence:.3f}")
    ax.set_xlabel("Average Precision (AP)")
    ax.set_title("Exploratory Logistic Regression feature ablation", weight="bold", pad=10)
    ax.grid(axis="x", alpha=0.20)
    ax.set_axisbelow(True)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.legend(loc="lower right", fontsize=7.6, frameon=False)
    for yi, name in zip(y, names):
        row = rows[name]
        ax.text(min(float(row.pooled_oof_ap) + 0.014, 1.03), yi,
                f"AP {row.pooled_oof_ap:.3f} · FPR {row.fpr_at_0_5*100:.2f}%",
                va="center", fontsize=7.6)

    ax_table = fig.add_subplot(gs[1])
    ax_table.axis("off")
    table_rows = [[n, f"{rows[n].pooled_oof_ap:.3f}", f"{rows[n].fpr_at_0_5*100:.2f}%",
                   f"{ranges[n][0]:.3f}–{ranges[n][1]:.3f}"] for n in names]
    table = ax_table.table(cellText=table_rows,
                           colLabels=["Feature set", "Pooled AP", "FPR @ 0.5", "12-cell AP range"],
                           cellLoc="center", colLoc="center", loc="center",
                           colWidths=[0.34, 0.17, 0.17, 0.26])
    table.auto_set_font_size(False)
    table.set_fontsize(8.0)
    table.scale(1, 1.35)

    ax_note = fig.add_subplot(gs[2])
    ax_note.axis("off")
    p100 = prevalence_values["precision_at_1_to_100"]
    p1000 = prevalence_values["precision_at_1_to_1000"]
    ax_note.text(0.01, 0.84,
                 f"N=9,919 (1,919 C2; 8,000 benign) · prevalence={prevalence*100:.2f}% · threshold=0.5 · 12 held-out cells",
                 transform=ax_note.transAxes, fontsize=8.0, ha="left")
    ax_note.text(0.01, 0.52, "Illustrative prevalence sensitivity (duration-only): "
                 f"{p100*100:.1f}% precision at 1:100 · {p1000*100:.1f}% at 1:1,000",
                 transform=ax_note.transAxes, fontsize=8.0, ha="left")
    ax_note.text(0.01, 0.18, DATASET_SOURCE + " Diagnostic only; not final B1/B2/B3 performance.",
                 transform=ax_note.transAxes, fontsize=7.1, ha="left")
    fig.savefig(out_dir / "figure2_feature_ablation.png", dpi=320, bbox_inches="tight")
    fig.savefig(out_dir / "figure2_feature_ablation.svg", bbox_inches="tight")
    plt.close(fig)

    # Combined two-panel figure: separate fixed bands for title, panel headers,
    # plot areas and footer. This is designed to avoid overlapping text.
    fig = plt.figure(figsize=(16.0, 9.0))
    fig.patch.set_facecolor("white")
    fig.text(0.5, 0.972, "PRELIMINARY RESULTS — TQH-C2 v1.2.2, TESTBED D [3]",
             ha="center", va="top", fontsize=15, fontweight="bold", color="#10394B")
    fig.text(0.055, 0.918, "A. TCP connection-start variability", ha="left", va="center",
             fontsize=11.5, fontweight="bold", color="#10394B")
    fig.text(0.535, 0.918, "B. Exploratory feature ablation", ha="left", va="center",
             fontsize=11.5, fontweight="bold", color="#10394B")
    fig.text(0.055, 0.885,
             "30-s beacon · 1 capture/condition · 15 nested victim traces/condition",
             ha="left", va="center", fontsize=8.1)
    fig.text(0.535, 0.885,
             f"N=9,919 · C2=1,919 · benign=8,000 · prevalence={prevalence*100:.2f}% · threshold=0.5",
             ha="left", va="center", fontsize=7.9)

    ax_a = fig.add_axes([0.065, 0.335, 0.405, 0.51])
    bp = ax_a.boxplot(groups, positions=[1, 2, 3], widths=0.46, patch_artist=True,
                      showfliers=False, whis=(0, 100),
                      medianprops={"color": "#D97732", "linewidth": 2},
                      boxprops={"linewidth": 1.2}, whiskerprops={"linewidth": 1.0},
                      capprops={"linewidth": 1.0})
    for patch, color in zip(bp["boxes"], colors):
        patch.set_facecolor(color)
        patch.set_alpha(0.68)
        patch.set_edgecolor("#10394B")
    rng = np.random.default_rng(20261231)
    for x, values, color in zip([1, 2, 3], groups, colors):
        ax_a.scatter(x + rng.uniform(-0.06, 0.06, len(values)), values,
                     s=29, color=color, edgecolor="white", linewidth=0.55, zorder=3)
    for row in flagged.itertuples(index=False):
        suffix = row.victim.split(".")[-1]
        xytext = (1.20, 0.188) if suffix == "40" else (1.20, 0.112)
        ax_a.annotate(f"Victim .{suffix}*", (1.0, row.cv_sample_ddof1), xytext=xytext,
                      textcoords="data", fontsize=8, ha="left", va="center",
                      arrowprops={"arrowstyle": "-", "linewidth": 0.8})
    ax_a.set_xticks([1, 2, 3], ["0%", "30%", "70%"])
    ax_a.set_xlabel("Configured jitter")
    ax_a.set_ylabel("Per-victim sample CV (ddof=1)")
    ax_a.set_ylim(0, 0.215)
    ax_a.grid(axis="y", alpha=0.22)
    ax_a.set_axisbelow(True)
    ax_a.spines["top"].set_visible(False)
    ax_a.spines["right"].set_visible(False)

    ax_b = fig.add_axes([0.545, 0.395, 0.40, 0.44])
    ypos = np.arange(3)
    ax_b.barh(ypos, aps, color=colors, height=0.55)
    ax_b.set_yticks(ypos, ["Client bytes", "Duration", "Packet counts"])
    ax_b.invert_yaxis()
    ax_b.set_xlim(0, 1.45)
    ax_b.axvline(prevalence, color="#B85C38", linestyle="--", linewidth=1.4,
                 label=f"No-skill AP = {prevalence:.3f}")
    ax_b.set_xlabel("Average Precision (AP)")
    ax_b.grid(axis="x", alpha=0.20)
    ax_b.set_axisbelow(True)
    ax_b.spines["top"].set_visible(False)
    ax_b.spines["right"].set_visible(False)
    ax_b.legend(loc="lower right", fontsize=7.2, frameon=False)
    for yi, name in zip(ypos, names):
        row = rows[name]
        ax_b.text(min(float(row.pooled_oof_ap) + 0.018, 1.04), yi,
                  f"AP {row.pooled_oof_ap:.3f} | FPR {row.fpr_at_0_5*100:.2f}%",
                  va="center", fontsize=7.6)

    # Non-overlapping bottom bands: per-cell ranges, timing summary and caveats.
    fig.text(0.055, 0.275,
             "Median CV: " + " / ".join(f"{x:.3f}" for x in medians)
             + "     IQR: " + " | ".join(f"{lo:.3f}–{hi:.3f}" for lo, hi in iqrs),
             ha="left", va="center", fontsize=8.1)
    fig.text(0.055, 0.238,
             "C2 starts: " + " / ".join(str(int(cap_by_jitter.loc[j, "c2_connection_starts"])) for j in order)
             + "     ·     intervals: " + " / ".join(str(int(cap_by_jitter.loc[j, "interval_samples"])) for j in order),
             ha="left", va="center", fontsize=8.1)
    fig.text(0.535, 0.275,
             "12-cell AP ranges: " + " | ".join(
                 f"{label} {ranges[name][0]:.3f}–{ranges[name][1]:.3f}"
                 for label, name in zip(["Bytes", "Duration", "Packets"], names)),
             ha="left", va="center", fontsize=7.4)
    fig.text(0.535, 0.238,
             f"Illustrative reweighted precision (duration-only): {p100*100:.1f}% at 1:100 · {p1000*100:.1f}% at 1:1,000",
             ha="left", va="center", fontsize=7.4)
    fig.text(0.055, 0.182,
             "Boxes show IQR; dots show victims. Victims .40* and .48* retained; gaps unexplained by conn.log alone.",
             ha="left", va="center", fontsize=7.5)
    fig.text(0.055, 0.148,
             "One capture per jitter condition; 15 victim traces are nested within each capture, not independent campaigns.",
             ha="left", va="center", fontsize=7.5)
    fig.text(0.055, 0.104,
             DATASET_SOURCE + " Figure B is an exploratory diagnostic, not final B1/B2/B3 or operational performance.",
             ha="left", va="center", fontsize=7.2)
    fig.savefig(out_dir / "combined_two_panel_results.png", dpi=320, bbox_inches="tight")
    fig.savefig(out_dir / "combined_two_panel_results.svg", bbox_inches="tight")
    plt.close(fig)


def write_validation_report(out_dir: Path, archive_sha: str, cells_report: dict[str, Any],
                            cvdf: pd.DataFrame, capture_df: pd.DataFrame,
                            boot: pd.DataFrame, ablation: pd.DataFrame,
                            prevalence: dict[str, float],
                            bootstrap_resamples: int, bootstrap_seed: int) -> None:
    lines = [
        "# Reproduction and validation report",
        "",
        "## Provenance",
        "- Dataset: TQH-C2 v1.2.2, Testbed D; DOI https://doi.org/10.5281/zenodo.22732327.",
        f"- Dataset archive SHA-256: `{archive_sha}`.",
        "- Dataset licence: CC BY 4.0. The dataset is not included in this repository.",
        "- UID join: label and Zeek connection records matched one-to-one within every cell.",
        "",
        "## Dataset validation",
        f"- Cells: {cells_report['n_cells']}; total Testbed D flows: {cells_report['n_flows']}.",
        f"- Label counts: {cells_report['label_counts']}.",
        "- Strict TLS 1.3/TCP subset: 9,919 flows (1,919 C2; 8,000 benign).",
        "- All 12 cells passed UID uniqueness, UID-set equality and manifest-count checks.",
        "",
        "## Connection-start CV",
        "- One capture per jitter condition; 15 victim traces nested within each capture.",
        "- Connection-start intervals derived from Zeek conn.log C2-direction TCP records.",
        "- Sample SD uses ddof=1; per-victim CV is sample SD divided by mean interval.",
        "- IQR and median summarize victim traces within each capture.",
        f"- Bootstrap: {bootstrap_resamples:,} resamples; seed {bootstrap_seed}; resampling unit = victim trace within the same capture.",
        "- The bootstrap interval is conditional on each observed capture; it is not an independent-capture or campaign-level CI.",
        "- Victims .40 and .48 at 0% jitter remain included and flagged; the timing gaps are unexplained by conn.log alone.",
        "",
        "| Jitter | Captures | Victim traces | C2 starts | Intervals | Median CV | IQR | Bootstrap 95% interval |",
        "|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    bmap = boot.set_index("jitter_pct")
    for jitter in CV_JITTERS:
        values = cvdf.loc[cvdf.jitter_pct == jitter, "cv_sample_ddof1"].to_numpy()
        capture = capture_df.loc[capture_df.jitter_pct == jitter].iloc[0]
        b = bmap.loc[jitter]
        lines.append(
            f"| {jitter}% | 1 | 15 | {int(capture.c2_connection_starts)} | {int(capture.interval_samples)} | "
            f"{np.median(values):.4f} | {np.percentile(values,25):.4f}–{np.percentile(values,75):.4f} | "
            f"{b.bootstrap_ci95_low:.4f}–{b.bootstrap_ci95_high:.4f} |"
        )
    lines += [
        "",
        "## Exploratory feature ablation",
        "- Logistic Regression pipeline: log1p feature transform, StandardScaler, class_weight=balanced, max_iter=1000, random_state=42.",
        "- Validation: 12-fold LeaveOneGroupOut, grouped by capture cell; one cell is held out per fold.",
        "- Reported AP is pooled out-of-fold average precision; FPR/TPR use exploratory threshold 0.5.",
        "- Per-cell AP min/max is a fold range, not a confidence interval.",
        "",
        "| Feature set | AP | FPR@0.5 | TPR@0.5 | Held-cell AP range |",
        "|---|---:|---:|---:|---:|",
    ]
    for row in ablation.itertuples(index=False):
        lines.append(f"| {row.feature_set} | {row.pooled_oof_ap:.6f} | {row.fpr_at_0_5:.6f} | "
                     f"{row.tpr_at_0_5:.6f} | {row.min_cell_ap:.6f}–{row.max_cell_ap:.6f} |")
    lines += [
        "",
        "## Illustrative prevalence reweighting",
        f"- Duration-only diagnostic TPR/FPR at threshold 0.5: {prevalence['duration_diagnostic_tpr_at_0_5']:.6f} / {prevalence['duration_diagnostic_fpr_at_0_5']:.6f}.",
        f"- Reweighted precision at 1:100: {prevalence['precision_at_1_to_100']:.6f}; at 1:1,000: {prevalence['precision_at_1_to_1000']:.6f}.",
        "- These are prior-reweighted illustrations, not operationally measured precision.",
        "",
        "## Scope limitation",
        "These outputs are secondary-dataset characterization and exploratory feature diagnostics only. "
        "They do not validate primary application-padding evasion, task completion, B1/B2/B3 detector comparison, "
        "or attacker/defender resource costs.",
    ]
    (out_dir / "validation_report.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--labels-zip", required=True, type=Path,
                        help="Pinned TQH-C2 v1.2.2 Testbed D label archive")
    parser.add_argument("--out-dir", type=Path, default=Path("analysis/outputs"))
    parser.add_argument("--bootstrap-resamples", type=int, default=BOOTSTRAP_RESAMPLES_DEFAULT)
    parser.add_argument("--bootstrap-seed", type=int, default=BOOTSTRAP_SEED_DEFAULT)
    args = parser.parse_args()
    require(args.bootstrap_resamples >= 1_000, "Use at least 1,000 bootstrap resamples")
    require(args.bootstrap_seed >= 0, "Bootstrap seed must be a non-negative integer")

    zf, archive_sha = validate_archive(args.labels_zip)
    try:
        cells, dataset_report = load_and_validate_cells(zf)
        flows = build_tls13_tcp_table(cells)
        cvdf, capture_df = compute_connection_cv(cells)
    finally:
        zf.close()

    boot = bootstrap_median_intervals(cvdf, args.bootstrap_resamples, args.bootstrap_seed)
    ablation, by_cell, oof = compute_feature_ablation(flows)
    prevalence = calculate_illustrative_precision(ablation)
    args.out_dir.mkdir(parents=True, exist_ok=True)
    make_figures(cvdf, capture_df, ablation, by_cell, prevalence, args.out_dir)

    # Aggregate outputs only: no raw dataset archive is copied into this project.
    cvdf.to_csv(args.out_dir / "cv_by_victim.csv", index=False)
    capture_df.to_csv(args.out_dir / "capture_summary.csv", index=False)
    boot.to_csv(args.out_dir / "cv_summary.csv", index=False)
    ablation.to_csv(args.out_dir / "ablation_summary.csv", index=False)
    by_cell.to_csv(args.out_dir / "ablation_by_cell.csv", index=False)
    # OOF output uses stable row indices and cell labels, not source UIDs.
    oof.to_csv(args.out_dir / "ablation_oof_predictions.csv", index=False)

    metrics = {
        "dataset": "TQH-C2 v1.2.2 Testbed D",
        "doi": "https://doi.org/10.5281/zenodo.22732327",
        "dataset_license": "CC BY 4.0",
        "archive_sha256": archive_sha,
        "dataset_validation": dataset_report,
        "tls13_tcp_subset": {
            "n_flows": int(len(flows)),
            "n_c2": int(flows.y.sum()),
            "n_benign": int((flows.y == 0).sum()),
            "prevalence": float(flows.y.mean()),
            "no_skill_ap": float(flows.y.mean()),
        },
        "cv": {
            str(j): {
                "median": float(boot.loc[boot.jitter_pct == j, "median_cv"].iloc[0]),
                "q1": float(boot.loc[boot.jitter_pct == j, "q1_cv"].iloc[0]),
                "q3": float(boot.loc[boot.jitter_pct == j, "q3_cv"].iloc[0]),
                "bootstrap_ci95": [
                    float(boot.loc[boot.jitter_pct == j, "bootstrap_ci95_low"].iloc[0]),
                    float(boot.loc[boot.jitter_pct == j, "bootstrap_ci95_high"].iloc[0]),
                ],
                "bootstrap_unit": "victim_trace_within_one_capture",
                "captures": 1,
                "victim_traces": 15,
                "c2_connection_starts": int(capture_df.loc[capture_df.jitter_pct == j, "c2_connection_starts"].iloc[0]),
                "interval_samples": int(capture_df.loc[capture_df.jitter_pct == j, "interval_samples"].iloc[0]),
            } for j in CV_JITTERS
        },
        "feature_ablation": ablation.to_dict(orient="records"),
        "illustrative_prevalence_reweighting": prevalence,
        "exploratory_threshold": 0.5,
        "capture_cell_folds": 12,
        "seeds": {
            "logistic_regression_random_state": MODEL_SEED,
            "trace_bootstrap_seed": args.bootstrap_seed,
            "plot_point_jitter_seed": 20261231,
        },
        "runtime": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "numpy": np.__version__,
            "pandas": pd.__version__,
            "scikit_learn": sklearn.__version__,
            "matplotlib": matplotlib.__version__,
        },
    }
    (args.out_dir / "metrics.json").write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    write_validation_report(args.out_dir, archive_sha, dataset_report, cvdf, capture_df,
                            boot, ablation, prevalence,
                            args.bootstrap_resamples, args.bootstrap_seed)

    print("VALIDATION PASSED")
    print(f"Dataset archive SHA-256: {archive_sha}")
    print(f"Testbed D flows: {dataset_report['n_flows']}; cells: {dataset_report['n_cells']}")
    print(f"TLS 1.3/TCP flows: {len(flows)} (C2={int(flows.y.sum())}; benign={int((flows.y == 0).sum())})")
    print("Connection-start CV (median; IQR; trace-bootstrap 95% interval):")
    for row in boot.itertuples(index=False):
        print(f"  {row.jitter_pct:>2}%: {row.median_cv:.6f}; "
              f"{row.q1_cv:.6f}–{row.q3_cv:.6f}; "
              f"{row.bootstrap_ci95_low:.6f}–{row.bootstrap_ci95_high:.6f}")
    print("Feature ablation:")
    print(ablation[["feature_set", "pooled_oof_ap", "fpr_at_0_5", "min_cell_ap", "max_cell_ap"]].to_string(index=False))
    print(f"Outputs: {args.out_dir.resolve()}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ValidationError as exc:
        print(f"VALIDATION FAILED: {exc}", file=sys.stderr)
        raise SystemExit(2)
