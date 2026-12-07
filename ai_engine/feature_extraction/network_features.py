"""Canonical network flow feature schema and validation utilities.

Defines:
1. CIC_FLOW_FEATURES: The 77 deduplicated numeric flow features produced by CICFlowMeter
   (matching CIC-IDS2017, CSE-CIC-IDS2018, and SentinelX's live FlowExtractor).
2. CANONICAL_FLOW_FEATURES: A smaller cross-dataset canonical schema containing only
   features with verified semantic and unit equivalence across flow datasets.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd


# Exact deduplicated CIC-IDS2017 numeric features (77 features after removing duplicate 'Fwd Header Length')
CIC_FLOW_FEATURES: List[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
]


@dataclass(frozen=True)
class CanonicalFeatureSpec:
    """Specification for a single canonical network flow feature."""

    name: str
    unit: str
    description: str
    non_negative: bool = True


CANONICAL_SCHEMA: List[CanonicalFeatureSpec] = [
    CanonicalFeatureSpec("dst_port", "port_number", "Destination transport port (0-65535)", True),
    CanonicalFeatureSpec("flow_duration_us", "microseconds", "Total flow duration in microseconds", True),
    CanonicalFeatureSpec("total_fwd_packets", "count", "Total packets in forward direction", True),
    CanonicalFeatureSpec("total_bwd_packets", "count", "Total packets in backward direction", True),
    CanonicalFeatureSpec("total_fwd_bytes", "bytes", "Total payload/packet bytes in forward direction", True),
    CanonicalFeatureSpec("total_bwd_bytes", "bytes", "Total payload/packet bytes in backward direction", True),
    CanonicalFeatureSpec("flow_bytes_per_sec", "bytes/s", "Total bytes per second across flow", True),
    CanonicalFeatureSpec("flow_packets_per_sec", "packets/s", "Total packets per second across flow", True),
    CanonicalFeatureSpec("fwd_pkt_len_mean", "bytes", "Mean forward packet length", True),
    CanonicalFeatureSpec("bwd_pkt_len_mean", "bytes", "Mean backward packet length", True),
    CanonicalFeatureSpec("fwd_iat_mean_us", "microseconds", "Mean forward inter-arrival time", True),
    CanonicalFeatureSpec("bwd_iat_mean_us", "microseconds", "Mean backward inter-arrival time", True),
    CanonicalFeatureSpec("fwd_packets_per_sec", "packets/s", "Forward packets per second", True),
    CanonicalFeatureSpec("bwd_packets_per_sec", "packets/s", "Backward packets per second", True),
    CanonicalFeatureSpec("syn_flag_count", "count", "Number of packets with TCP SYN flag", True),
    CanonicalFeatureSpec("ack_flag_count", "count", "Number of packets with TCP ACK flag", True),
    CanonicalFeatureSpec("fin_flag_count", "count", "Number of packets with TCP FIN flag", True),
    CanonicalFeatureSpec("rst_flag_count", "count", "Number of packets with TCP RST flag", True),
]

CANONICAL_FEATURE_NAMES: List[str] = [spec.name for spec in CANONICAL_SCHEMA]


def validate_feature_dataframe(
    df: pd.DataFrame,
    expected_columns: List[str],
    allow_missing: bool = False,
) -> Tuple[bool, List[str], Dict[str, int]]:
    """Validate that a DataFrame conforms to expected numeric feature columns.

    Returns (is_valid, missing_columns, issue_counts).
    """
    missing = [col for col in expected_columns if col not in df.columns]
    present = [col for col in expected_columns if col in df.columns]
    numeric_df = df[present].apply(pd.to_numeric, errors="coerce") if present else pd.DataFrame()
    nan_count = int(numeric_df.isna().sum().sum()) if not numeric_df.empty else 0
    inf_count = int(np.isinf(numeric_df.to_numpy(dtype=np.float64, copy=False)).sum()) if not numeric_df.empty else 0
    issues = {
        "missing_columns": len(missing),
        "nan_cells": nan_count,
        "inf_cells": inf_count,
    }
    is_valid = (len(missing) == 0 or allow_missing) and len(present) > 0
    return is_valid, missing, issues
