"""Data cleaning, encoding normalization, infinity/NaN auditing, and deduplication."""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Tuple

import numpy as np
import pandas as pd


@dataclass
class CleaningStats:
    """Audit statistics recorded during raw chunk cleaning."""

    raw_rows: int = 0
    clean_rows: int = 0
    duplicate_rows_removed: int = 0
    inf_values_replaced: int = 0
    nan_values_found: int = 0
    dropped_all_nan_rows: int = 0


def normalize_column_names(columns: List[str]) -> List[str]:
    """Strip whitespace from column names while preserving order."""
    return [str(col).strip() for col in columns]


def deduplicate_columns(df: pd.DataFrame) -> Tuple[pd.DataFrame, List[str]]:
    """Drop duplicate column names (keeping first occurrence).

    CIC-IDS2017 CSVs contain 'Fwd Header Length' twice with identical values.
    """
    stripped = normalize_column_names(list(df.columns))
    df = df.copy()
    df.columns = stripped
    seen = set()
    keep_mask = []
    dropped: List[str] = []
    for col in df.columns:
        if col in seen:
            keep_mask.append(False)
            dropped.append(col)
        else:
            seen.add(col)
            keep_mask.append(True)
    if dropped:
        df = df.loc[:, keep_mask]
    return df, dropped


def normalize_label_text(value: object) -> str:
    """Normalize malformed encoding characters in dataset labels (e.g., CIC-IDS2017 Web Attack dashes)."""
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return "UNKNOWN"
    text = str(value).strip()
    # Replace replacement char or Windows-1252 en-dash/non-breaking space artifacts
    text = text.replace("\ufffd", "-").replace("\x96", "-").replace("\u2013", "-").replace("\xa0", " ")
    # Normalize spaced dashes (e.g. "Web Attack  -  Brute Force" or "Web Attack -- Brute Force")
    text = re.sub(r"\s+-\s*", " - ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text


def clean_numeric_chunk(
    df: pd.DataFrame,
    feature_columns: List[str],
    label_column: str,
    drop_duplicates: bool = True,
) -> Tuple[pd.DataFrame, CleaningStats]:
    """Clean a raw chunk without fitting any statistical parameters (no data leakage).

    - Deduplicates duplicate columns
    - Coerces feature columns to float64
    - Replaces +/-inf with NaN (counted in CleaningStats)
    - Normalizes label strings
    - Removes exact duplicate rows if drop_duplicates=True
    """
    stats = CleaningStats(raw_rows=len(df))
    df, _ = deduplicate_columns(df)

    present_features = [c for c in feature_columns if c in df.columns]
    if label_column in df.columns:
        df[label_column] = df[label_column].map(normalize_label_text)

    # Convert numeric features safely
    for col in present_features:
        if not pd.api.types.is_numeric_dtype(df[col]):
            df[col] = pd.to_numeric(df[col], errors="coerce")

    num_block = df[present_features].to_numpy(dtype=np.float64, copy=True)
    inf_mask = np.isinf(num_block)
    stats.inf_values_replaced = int(inf_mask.sum())
    if stats.inf_values_replaced > 0:
        num_block[inf_mask] = np.nan
        df[present_features] = num_block

    stats.nan_values_found = int(np.isnan(num_block).sum())

    # Drop rows where ALL features are NaN
    all_nan_mask = df[present_features].isna().all(axis=1)
    if all_nan_mask.any():
        stats.dropped_all_nan_rows = int(all_nan_mask.sum())
        df = df.loc[~all_nan_mask].copy()

    if drop_duplicates:
        before = len(df)
        df = df.drop_duplicates().reset_index(drop=True)
        stats.duplicate_rows_removed = before - len(df)

    stats.clean_rows = len(df)
    return df, stats
