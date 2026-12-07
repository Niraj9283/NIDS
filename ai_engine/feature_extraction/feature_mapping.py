"""Cross-dataset feature mapping into SentinelX's canonical schema.

Maps equivalent features (with explicit unit conversions) without fabricating
unmeasured features. Missing features remain NaN and are explicitly recorded
in the returned MappingReport.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd

from ai_engine.feature_extraction.network_features import CANONICAL_FEATURE_NAMES


@dataclass
class MappingReport:
    """Documents exactly which canonical features were mapped and which are unavailable."""

    dataset_name: str
    mapped_features: List[str] = field(default_factory=list)
    unavailable_features: List[str] = field(default_factory=list)
    unit_conversions: Dict[str, str] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)


# Direct column name mappings per dataset -> (source_col, scale_factor)
_CIC2017_MAP: Dict[str, Tuple[str, float]] = {
    "dst_port": ("Destination Port", 1.0),
    "flow_duration_us": ("Flow Duration", 1.0),
    "total_fwd_packets": ("Total Fwd Packets", 1.0),
    "total_bwd_packets": ("Total Backward Packets", 1.0),
    "total_fwd_bytes": ("Total Length of Fwd Packets", 1.0),
    "total_bwd_bytes": ("Total Length of Bwd Packets", 1.0),
    "flow_bytes_per_sec": ("Flow Bytes/s", 1.0),
    "flow_packets_per_sec": ("Flow Packets/s", 1.0),
    "fwd_pkt_len_mean": ("Fwd Packet Length Mean", 1.0),
    "bwd_pkt_len_mean": ("Bwd Packet Length Mean", 1.0),
    "fwd_iat_mean_us": ("Fwd IAT Mean", 1.0),
    "bwd_iat_mean_us": ("Bwd IAT Mean", 1.0),
    "fwd_packets_per_sec": ("Fwd Packets/s", 1.0),
    "bwd_packets_per_sec": ("Bwd Packets/s", 1.0),
    "syn_flag_count": ("SYN Flag Count", 1.0),
    "ack_flag_count": ("ACK Flag Count", 1.0),
    "fin_flag_count": ("FIN Flag Count", 1.0),
    "rst_flag_count": ("RST Flag Count", 1.0),
}

_CIC2018_MAP: Dict[str, Tuple[str, float]] = {
    "dst_port": ("Dst Port", 1.0),
    "flow_duration_us": ("Flow Duration", 1.0),
    "total_fwd_packets": ("Tot Fwd Pkts", 1.0),
    "total_bwd_packets": ("Tot Bwd Pkts", 1.0),
    "total_fwd_bytes": ("TotLen Fwd Pkts", 1.0),
    "total_bwd_bytes": ("TotLen Bwd Pkts", 1.0),
    "flow_bytes_per_sec": ("Flow Byts/s", 1.0),
    "flow_packets_per_sec": ("Flow Pkts/s", 1.0),
    "fwd_pkt_len_mean": ("Fwd Pkt Len Mean", 1.0),
    "bwd_pkt_len_mean": ("Bwd Pkt Len Mean", 1.0),
    "fwd_iat_mean_us": ("Fwd IAT Mean", 1.0),
    "bwd_iat_mean_us": ("Bwd IAT Mean", 1.0),
    "fwd_packets_per_sec": ("Fwd Pkts/s", 1.0),
    "bwd_packets_per_sec": ("Bwd Pkts/s", 1.0),
    "syn_flag_count": ("SYN Flag Cnt", 1.0),
    "ack_flag_count": ("ACK Flag Cnt", 1.0),
    "fin_flag_count": ("FIN Flag Cnt", 1.0),
    "rst_flag_count": ("RST Flag Cnt", 1.0),
}

_UNSW_MAP: Dict[str, Tuple[str, float]] = {
    "flow_duration_us": ("dur", 1_000_000.0),  # seconds -> microseconds
    "total_fwd_packets": ("spkts", 1.0),
    "total_bwd_packets": ("dpkts", 1.0),
    "total_fwd_bytes": ("sbytes", 1.0),
    "total_bwd_bytes": ("dbytes", 1.0),
    "flow_packets_per_sec": ("rate", 1.0),
    "fwd_pkt_len_mean": ("smean", 1.0),
    "bwd_pkt_len_mean": ("dmean", 1.0),
    "fwd_iat_mean_us": ("sinpkt", 1_000.0),  # milliseconds -> microseconds
    "bwd_iat_mean_us": ("dinpkt", 1_000.0),  # milliseconds -> microseconds
}

_NSLKDD_MAP: Dict[str, Tuple[str, float]] = {
    "flow_duration_us": ("duration", 1_000_000.0),  # seconds -> microseconds
    "total_fwd_bytes": ("src_bytes", 1.0),
    "total_bwd_bytes": ("dst_bytes", 1.0),
}

DATASET_CANONICAL_MAPS: Dict[str, Dict[str, Tuple[str, float]]] = {
    "CIC-IDS2017": _CIC2017_MAP,
    "CSE-CIC-IDS2018": _CIC2018_MAP,
    "UNSW-NB15": _UNSW_MAP,
    "NSL-KDD": _NSLKDD_MAP,
}


def map_to_canonical(df: pd.DataFrame, dataset_name: str) -> Tuple[pd.DataFrame, MappingReport]:
    """Map a dataset DataFrame into the canonical flow schema.

    Unmapped or missing features are set to NaN (never fabricated) and recorded in MappingReport.
    """
    col_map = DATASET_CANONICAL_MAPS.get(dataset_name)
    if col_map is None:
        raise ValueError(f"Unsupported dataset for canonical mapping: {dataset_name}")

    # Normalize lookup ignoring leading/trailing whitespace
    normalized_lookup = {str(c).strip(): c for c in df.columns}
    out = pd.DataFrame(index=df.index)
    report = MappingReport(dataset_name=dataset_name)

    for canon_col in CANONICAL_FEATURE_NAMES:
        if canon_col in col_map:
            src_col, scale = col_map[canon_col]
            actual_col = normalized_lookup.get(src_col)
            if actual_col is not None:
                series = pd.to_numeric(df[actual_col], errors="coerce").astype(np.float64)
                if scale != 1.0:
                    series = series * scale
                    report.unit_conversions[canon_col] = f"{src_col} * {scale:g}"
                out[canon_col] = series
                report.mapped_features.append(canon_col)
                continue
        out[canon_col] = np.nan
        report.unavailable_features.append(canon_col)

    if report.unavailable_features:
        report.notes.append(
            f"{dataset_name} lacks {len(report.unavailable_features)} canonical features; "
            "kept as NaN without fabrication."
        )
    return out, report
