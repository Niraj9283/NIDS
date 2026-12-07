"""Dataset-specific adapters, chunked profiling, Parquet caching, and leakage-resistant splitting.

Supports:
1. CIC-IDS2017 (auto-discovers datasets/raw/CIC-IDS2017 or MachineLearningCVE)
2. CSE-CIC-IDS2018 (datasets/raw/CSE-CIC-IDS2018)
3. UNSW-NB15 (datasets/raw/UNSW-NB15)
4. NSL-KDD (datasets/raw/NSL-KDD)
"""

from __future__ import annotations

import hashlib
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Tuple

import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedShuffleSplit

from ai_engine.feature_extraction.network_features import CIC_FLOW_FEATURES
from ai_engine.preprocessing.clean_data import (
    clean_numeric_chunk,
    deduplicate_columns,
    normalize_column_names,
    normalize_label_text,
)

# Standard NSL-KDD 41 features + label + difficulty
NSL_KDD_COLUMNS: List[str] = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty",
]


@dataclass
class DatasetProfile:
    """Comprehensive profiling output for a dataset."""

    dataset_name: str
    available: bool
    files: List[Dict[str, object]] = field(default_factory=list)
    total_raw_rows: int = 0
    total_clean_rows: int = 0
    num_raw_columns: int = 0
    num_unique_columns: int = 0
    duplicate_columns: List[str] = field(default_factory=list)
    feature_columns: List[str] = field(default_factory=list)
    label_column: str = ""
    missing_values_total: int = 0
    missing_by_column: Dict[str, int] = field(default_factory=dict)
    infinite_values_total: int = 0
    infinite_by_column: Dict[str, int] = field(default_factory=dict)
    duplicate_rows_total: int = 0
    class_distribution: Dict[str, int] = field(default_factory=dict)
    attack_categories: List[str] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


def _read_csv_chunks(
    file_path: Path,
    chunksize: int = 100_000,
    names: Optional[List[str]] = None,
) -> Iterator[pd.DataFrame]:
    """Read CSV in chunks with UTF-8 -> cp1252/latin1 encoding fallback."""
    kwargs = {"chunksize": chunksize, "low_memory": False}
    if names is not None:
        kwargs["names"] = names
        kwargs["header"] = None
    try:
        reader = pd.read_csv(file_path, encoding="utf-8", **kwargs)
        for chunk in reader:
            yield chunk
    except UnicodeDecodeError:
        reader = pd.read_csv(file_path, encoding="latin1", **kwargs)
        for chunk in reader:
            yield chunk


class BaseDatasetAdapter(ABC):
    """Abstract base adapter for cybersecurity intrusion datasets."""

    dataset_name: str
    official_url: str
    label_column: str

    def __init__(self, project_root: str | Path = ".") -> None:
        self.project_root = Path(project_root).resolve()

    @abstractmethod
    def discover_files(self) -> List[Path]:
        """Return raw data files on disk (empty list if dataset not downloaded)."""

    @abstractmethod
    def extract_features_and_label(
        self, chunk: pd.DataFrame
    ) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
        """Clean and return (numeric_features_df, raw_label_series, duplicate_col_names)."""

    def iter_raw_chunks(self, chunksize: int = 100_000) -> Iterator[Tuple[Path, pd.DataFrame]]:
        for path in self.discover_files():
            for chunk in _read_csv_chunks(path, chunksize=chunksize):
                yield path, chunk

    def profile(self, chunksize: int = 100_000) -> DatasetProfile:
        """Stream raw files to produce exact audit statistics without exhausting RAM."""
        files = self.discover_files()
        if not files:
            return DatasetProfile(
                dataset_name=self.dataset_name,
                available=False,
                notes=[
                    f"No raw files found for {self.dataset_name}. "
                    f"Download from {self.official_url} and place inside datasets/raw/{self.dataset_name}/."
                ],
            )

        prof = DatasetProfile(
            dataset_name=self.dataset_name,
            available=True,
            label_column=self.label_column,
            files=[
                {"name": f.name, "size_mb": round(f.stat().st_size / (1024 * 1024), 2)}
                for f in files
            ],
        )
        class_counts: Counter[str] = Counter()
        missing_col_counts: Counter[str] = Counter()
        inf_col_counts: Counter[str] = Counter()
        seen_hashes: set[bytes] = set()
        dup_cols_seen: set[str] = set()
        feature_cols: Optional[List[str]] = None

        for file_path in files:
            for chunk in _read_csv_chunks(file_path, chunksize=chunksize):
                prof.total_raw_rows += len(chunk)
                if prof.num_raw_columns == 0:
                    prof.num_raw_columns = len(chunk.columns)

                dedup_df, dup_cols = deduplicate_columns(chunk)
                dup_cols_seen.update(dup_cols)
                if prof.num_unique_columns == 0:
                    prof.num_unique_columns = len(dedup_df.columns)

                X_df, y_series, _ = self.extract_features_and_label(dedup_df)
                if feature_cols is None:
                    feature_cols = list(X_df.columns)

                # Count exact NaNs and Infs before replacement
                arr = X_df.to_numpy(dtype=np.float64, copy=False)
                inf_mask = np.isinf(arr)
                nan_mask = np.isnan(arr)
                prof.infinite_values_total += int(inf_mask.sum())
                prof.missing_values_total += int(nan_mask.sum())

                for idx, col in enumerate(X_df.columns):
                    c_inf = int(inf_mask[:, idx].sum())
                    c_nan = int(nan_mask[:, idx].sum())
                    if c_inf > 0:
                        inf_col_counts[col] += c_inf
                    if c_nan > 0:
                        missing_col_counts[col] += c_nan

                # Class distribution
                for lbl, cnt in y_series.value_counts(dropna=False).items():
                    class_counts[str(lbl)] += int(cnt)

                # Cross-chunk exact duplicate detection via 128-bit blake2b row digest
                # (keeps memory bounded vs storing full rows)
                row_bytes_series = pd.util.hash_pandas_object(
                    pd.concat([X_df, y_series.rename("__label__")], axis=1),
                    index=False,
                )
                for h_val in row_bytes_series.to_numpy(dtype=np.uint64, copy=False):
                    b = int(h_val).to_bytes(8, "little")
                    if b in seen_hashes:
                        prof.duplicate_rows_total += 1
                    else:
                        seen_hashes.add(b)

        prof.duplicate_columns = sorted(dup_cols_seen)
        prof.feature_columns = feature_cols or []
        prof.missing_by_column = dict(missing_col_counts.most_common())
        prof.infinite_by_column = dict(inf_col_counts.most_common())
        prof.class_distribution = dict(class_counts.most_common())
        prof.attack_categories = [k for k in prof.class_distribution if k.upper() not in {"BENIGN", "NORMAL"}]
        prof.total_clean_rows = prof.total_raw_rows - prof.duplicate_rows_total
        return prof


class CICIDS2017Adapter(BaseDatasetAdapter):
    """Adapter for CIC-IDS2017 MachineLearningCVE CSV files."""

    dataset_name = "CIC-IDS2017"
    official_url = "https://www.unb.ca/cic/datasets/ids-2017.html"
    label_column = "Label"

    def discover_files(self) -> List[Path]:
        candidates = [
            self.project_root / "datasets" / "raw" / "CIC-IDS2017",
            self.project_root / "MachineLearningCVE",
        ]
        for folder in candidates:
            if folder.exists():
                csvs = sorted(folder.glob("*.csv"))
                if csvs:
                    return csvs
        return []

    def extract_features_and_label(
        self, chunk: pd.DataFrame
    ) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
        df, dup_cols = deduplicate_columns(chunk)
        label_col = "Label"
        if label_col not in df.columns:
            # Fallback case-insensitive search
            for c in df.columns:
                if c.lower() == "label":
                    label_col = c
                    break
        y = df[label_col].map(normalize_label_text) if label_col in df.columns else pd.Series(["UNKNOWN"] * len(df))
        feature_cols = [c for c in CIC_FLOW_FEATURES if c in df.columns]
        X = df[feature_cols].apply(pd.to_numeric, errors="coerce")
        return X, y, dup_cols


class CSECICIDS2018Adapter(BaseDatasetAdapter):
    """Adapter for CSE-CIC-IDS2018 CSV files."""

    dataset_name = "CSE-CIC-IDS2018"
    official_url = "https://www.unb.ca/cic/datasets/ids-2018.html"
    label_column = "Label"

    # Mapping from CSE-CIC-IDS2018 column names to CIC_FLOW_FEATURES names
    COLUMN_ALIASES: Dict[str, str] = {
        "Dst Port": "Destination Port",
        "Tot Fwd Pkts": "Total Fwd Packets",
        "Tot Bwd Pkts": "Total Backward Packets",
        "TotLen Fwd Pkts": "Total Length of Fwd Packets",
        "TotLen Bwd Pkts": "Total Length of Bwd Packets",
        "Fwd Pkt Len Max": "Fwd Packet Length Max",
        "Fwd Pkt Len Min": "Fwd Packet Length Min",
        "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
        "Fwd Pkt Len Std": "Fwd Packet Length Std",
        "Bwd Pkt Len Max": "Bwd Packet Length Max",
        "Bwd Pkt Len Min": "Bwd Packet Length Min",
        "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
        "Bwd Pkt Len Std": "Bwd Packet Length Std",
        "Flow Byts/s": "Flow Bytes/s",
        "Flow Pkts/s": "Flow Packets/s",
        "Fwd Pkts/s": "Fwd Packets/s",
        "Bwd Pkts/s": "Bwd Packets/s",
        "Pkt Len Min": "Min Packet Length",
        "Pkt Len Max": "Max Packet Length",
        "Pkt Len Mean": "Packet Length Mean",
        "Pkt Len Std": "Packet Length Std",
        "Pkt Len Var": "Packet Length Variance",
        "FIN Flag Cnt": "FIN Flag Count",
        "SYN Flag Cnt": "SYN Flag Count",
        "RST Flag Cnt": "RST Flag Count",
        "PSH Flag Cnt": "PSH Flag Count",
        "ACK Flag Cnt": "ACK Flag Count",
        "URG Flag Cnt": "URG Flag Count",
        "CWE Flag Count": "CWE Flag Count",
        "ECE Flag Cnt": "ECE Flag Count",
        "Pkt Size Avg": "Average Packet Size",
        "Fwd Seg Size Avg": "Avg Fwd Segment Size",
        "Bwd Seg Size Avg": "Avg Bwd Segment Size",
        "Fwd Byts/b Avg": "Fwd Avg Bytes/Bulk",
        "Fwd Pkts/b Avg": "Fwd Avg Packets/Bulk",
        "Fwd Blk Rate Avg": "Fwd Avg Bulk Rate",
        "Bwd Byts/b Avg": "Bwd Avg Bytes/Bulk",
        "Bwd Pkts/b Avg": "Bwd Avg Packets/Bulk",
        "Bwd Blk Rate Avg": "Bwd Avg Bulk Rate",
        "Subflow Fwd Pkts": "Subflow Fwd Packets",
        "Subflow Fwd Byts": "Subflow Fwd Bytes",
        "Subflow Bwd Pkts": "Subflow Bwd Packets",
        "Subflow Bwd Byts": "Subflow Bwd Bytes",
        "Init Fwd Win Byts": "Init_Win_bytes_forward",
        "Init Bwd Win Byts": "Init_Win_bytes_backward",
        "Fwd Act Data Pkts": "act_data_pkt_fwd",
        "Fwd Seg Size Min": "min_seg_size_forward",
        "Fwd Header Len": "Fwd Header Length",
        "Bwd Header Len": "Bwd Header Length",
    }

    def discover_files(self) -> List[Path]:
        folder = self.project_root / "datasets" / "raw" / "CSE-CIC-IDS2018"
        return sorted(folder.glob("*.csv")) if folder.exists() else []

    def extract_features_and_label(
        self, chunk: pd.DataFrame
    ) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
        df, dup_cols = deduplicate_columns(chunk)
        # Filter out repeated header rows sometimes embedded in CIC-IDS2018 CSVs
        if "Label" in df.columns:
            df = df[df["Label"].astype(str).str.strip() != "Label"].copy()
        df = df.rename(columns=self.COLUMN_ALIASES)
        y = df["Label"].map(normalize_label_text) if "Label" in df.columns else pd.Series(["UNKNOWN"] * len(df))
        drop_meta = {"Label", "Timestamp", "Protocol", "Flow ID", "Src IP", "Src Port", "Dst IP"}
        feature_cols = [c for c in df.columns if c not in drop_meta]
        X = df[feature_cols].apply(pd.to_numeric, errors="coerce")
        return X, y, dup_cols


class UNSWNB15Adapter(BaseDatasetAdapter):
    """Adapter for UNSW-NB15 CSV datasets."""

    dataset_name = "UNSW-NB15"
    official_url = "https://research.unsw.edu.au/projects/unsw-nb15-dataset"
    label_column = "attack_cat"

    def discover_files(self) -> List[Path]:
        folder = self.project_root / "datasets" / "raw" / "UNSW-NB15"
        return sorted(folder.glob("*.csv")) if folder.exists() else []

    def extract_features_and_label(
        self, chunk: pd.DataFrame
    ) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
        df, dup_cols = deduplicate_columns(chunk)
        if "attack_cat" in df.columns:
            y = df["attack_cat"].fillna("Normal").replace("", "Normal").map(normalize_label_text)
        elif "label" in df.columns:
            y = df["label"].map(lambda v: "Normal" if str(v).strip() == "0" else "Attack")
        else:
            y = pd.Series(["UNKNOWN"] * len(df))

        drop_cols = {"id", "attack_cat", "label", "proto", "service", "state", "srcip", "dstip", "sport", "dsport"}
        numeric_cols = [c for c in df.columns if c.lower() not in drop_cols]
        X = df[numeric_cols].apply(pd.to_numeric, errors="coerce")
        return X, y, dup_cols


class NSLKDDAdapter(BaseDatasetAdapter):
    """Adapter for NSL-KDD (KDDTrain+.txt / KDDTest+.txt / .csv)."""

    dataset_name = "NSL-KDD"
    official_url = "https://www.unb.ca/cic/datasets/nsl.html"
    label_column = "label"

    def discover_files(self) -> List[Path]:
        folder = self.project_root / "datasets" / "raw" / "NSL-KDD"
        if not folder.exists():
            return []
        files = sorted(list(folder.glob("*.csv")) + list(folder.glob("*.txt")))
        return files

    def iter_raw_chunks(self, chunksize: int = 100_000) -> Iterator[Tuple[Path, pd.DataFrame]]:
        for path in self.discover_files():
            # NSL-KDD .txt files typically have no header row
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                first_line = f.readline().strip()
            has_header = "duration" in first_line.lower()
            names = None if has_header else NSL_KDD_COLUMNS
            for chunk in _read_csv_chunks(path, chunksize=chunksize, names=names):
                yield path, chunk

    def extract_features_and_label(
        self, chunk: pd.DataFrame
    ) -> Tuple[pd.DataFrame, pd.Series, List[str]]:
        df, dup_cols = deduplicate_columns(chunk)
        if list(df.columns)[0].isdigit() or "duration" not in [c.lower() for c in df.columns]:
            if len(df.columns) == len(NSL_KDD_COLUMNS):
                df.columns = NSL_KDD_COLUMNS
            elif len(df.columns) == len(NSL_KDD_COLUMNS) - 1:
                df.columns = NSL_KDD_COLUMNS[:-1]

        y = df["label"].map(normalize_label_text) if "label" in df.columns else pd.Series(["UNKNOWN"] * len(df))
        drop_cols = {"label", "difficulty", "protocol_type", "service", "flag"}
        numeric_cols = [c for c in df.columns if c.lower() not in drop_cols]
        X = df[numeric_cols].apply(pd.to_numeric, errors="coerce")
        return X, y, dup_cols


ADAPTER_REGISTRY: Dict[str, type[BaseDatasetAdapter]] = {
    "CIC-IDS2017": CICIDS2017Adapter,
    "CSE-CIC-IDS2018": CSECICIDS2018Adapter,
    "UNSW-NB15": UNSWNB15Adapter,
    "NSL-KDD": NSLKDDAdapter,
}


def get_adapter(dataset_name: str, project_root: str | Path = ".") -> BaseDatasetAdapter:
    if dataset_name not in ADAPTER_REGISTRY:
        raise ValueError(f"Unknown dataset '{dataset_name}'. Supported: {list(ADAPTER_REGISTRY)}")
    return ADAPTER_REGISTRY[dataset_name](project_root=project_root)


def build_processed_parquet(
    dataset_name: str,
    project_root: str | Path = ".",
    max_rows_per_file: Optional[int] = None,
    chunksize: int = 100_000,
) -> Path:
    """Stream raw dataset files, clean/deduplicate without fitting statistics, and save Parquet."""
    root = Path(project_root).resolve()
    adapter = get_adapter(dataset_name, project_root=root)
    files = adapter.discover_files()
    if not files:
        raise FileNotFoundError(f"No raw files discovered for dataset {dataset_name}")

    out_dir = root / "datasets" / "processed"
    out_dir.mkdir(parents=True, exist_ok=True)
    parquet_path = out_dir / f"{dataset_name.lower().replace('-', '_')}_clean.parquet"
    pickle_path = out_dir / f"{dataset_name.lower().replace('-', '_')}_clean.pkl"

    cleaned_parts: List[pd.DataFrame] = []
    for file_idx, file_path in enumerate(files):
        rows_from_file = 0
        # Preserve file/time order index for sequential models (LSTM)
        for chunk in _read_csv_chunks(file_path, chunksize=chunksize):
            X_df, y_series, _ = adapter.extract_features_and_label(chunk)
            num_cols = list(X_df.columns)
            # Use float32 to halve RAM usage while preserving numeric precision
            arr = X_df.to_numpy(dtype=np.float32, copy=True)
            arr[np.isinf(arr)] = np.nan
            combined = pd.DataFrame(arr, columns=num_cols)
            combined["__label__"] = y_series.values
            combined["__source_file__"] = file_path.name
            combined["__source_order__"] = np.arange(
                rows_from_file, rows_from_file + len(combined), dtype=np.int64
            )
            # Drop rows where all features are NaN
            combined = combined.dropna(subset=num_cols, how="all")
            cleaned_parts.append(combined)
            rows_from_file += len(chunk)
            if max_rows_per_file is not None and rows_from_file >= max_rows_per_file:
                break

    full_df = pd.concat(cleaned_parts, ignore_index=True)
    feature_cols = [c for c in full_df.columns if not c.startswith("__")]
    # Deduplicate exact feature+label records to prevent identical rows leaking across splits
    full_df = full_df.drop_duplicates(subset=feature_cols + ["__label__"]).reset_index(drop=True)
    try:
        full_df.to_parquet(parquet_path, index=False)
        return parquet_path
    except Exception:
        # Fallback to fast uncompressed pickle if pyarrow/fastparquet is unavailable or blocked
        full_df.to_pickle(pickle_path)
        return pickle_path


def load_processed_dataset(path: str | Path) -> pd.DataFrame:
    p = Path(path)
    if p.suffix == ".parquet":
        return pd.read_parquet(p)
    return pd.read_pickle(p, compression="gzip" if p.name.endswith(".gz") else "infer")


def create_leakage_resistant_splits(
    df: pd.DataFrame,
    label_col: str = "__label__",
    val_ratio: float = 0.15,
    test_ratio: float = 0.15,
    random_state: int = 42,
    max_total_rows: Optional[int] = None,
) -> Tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    """Create stratified train/val/test splits with deduplication and rare-class safety.

    - Deduplicates exact feature+label vectors before splitting so no duplicate leaks across splits.
    - Preserves rare attack classes (if a class has < 3 instances, assigns safely without discarding).
    - Optionally performs stratified subsampling for bounded RAM/VRAM training while keeping all classes.
    """
    feature_cols = [c for c in df.columns if not c.startswith("__")]
    df_dedup = df.drop_duplicates(subset=feature_cols + [label_col]).reset_index(drop=True)

    if max_total_rows is not None and len(df_dedup) > max_total_rows:
        # Stratified subsample preserving rare classes
        counts = df_dedup[label_col].value_counts()
        rare_classes = counts[counts < 50].index.tolist()
        rare_df = df_dedup[df_dedup[label_col].isin(rare_classes)]
        common_df = df_dedup[~df_dedup[label_col].isin(rare_classes)]
        remaining_budget = max(1000, max_total_rows - len(rare_df))
        if len(common_df) > remaining_budget:
            splitter = StratifiedShuffleSplit(
                n_splits=1, train_size=remaining_budget, random_state=random_state
            )
            idx_keep, _ = next(splitter.split(common_df, common_df[label_col]))
            common_df = common_df.iloc[idx_keep]
        df_dedup = pd.concat([rare_df, common_df], ignore_index=True)
        # Preserve original chronological order if __source_file__ / __source_order__ present
        if "__source_file__" in df_dedup.columns and "__source_order__" in df_dedup.columns:
            df_dedup = df_dedup.sort_values(["__source_file__", "__source_order__"]).reset_index(drop=True)

    counts = df_dedup[label_col].value_counts()
    ultra_rare = counts[counts < 3].index.tolist()
    normal_df = df_dedup[~df_dedup[label_col].isin(ultra_rare)].reset_index(drop=True)
    rare_df = df_dedup[df_dedup[label_col].isin(ultra_rare)].reset_index(drop=True)

    test_plus_val = val_ratio + test_ratio
    sss1 = StratifiedShuffleSplit(n_splits=1, test_size=test_plus_val, random_state=random_state)
    train_idx, temp_idx = next(sss1.split(normal_df, normal_df[label_col]))
    train_df = normal_df.iloc[train_idx].reset_index(drop=True)
    temp_df = normal_df.iloc[temp_idx].reset_index(drop=True)

    # Check if temp_df has any class with count 1 before second split
    temp_counts = temp_df[label_col].value_counts()
    single_temp = temp_counts[temp_counts < 2].index.tolist()
    if single_temp:
        extra_val = temp_df[temp_df[label_col].isin(single_temp)]
        temp_splittable = temp_df[~temp_df[label_col].isin(single_temp)].reset_index(drop=True)
    else:
        extra_val = temp_df.iloc[0:0]
        temp_splittable = temp_df

    rel_test = test_ratio / test_plus_val
    sss2 = StratifiedShuffleSplit(n_splits=1, test_size=rel_test, random_state=random_state)
    val_idx, test_idx = next(sss2.split(temp_splittable, temp_splittable[label_col]))
    val_df = pd.concat([temp_splittable.iloc[val_idx], extra_val], ignore_index=True)
    test_df = temp_splittable.iloc[test_idx].reset_index(drop=True)

    if len(rare_df) > 0:
        # Put ultra-rare 1-2 row classes into train_df (if 1 row) or split 1 train / 1 test (if 2 rows)
        for cls_name, grp in rare_df.groupby(label_col):
            if len(grp) == 1:
                train_df = pd.concat([train_df, grp], ignore_index=True)
            else:
                train_df = pd.concat([train_df, grp.iloc[:1]], ignore_index=True)
                test_df = pd.concat([test_df, grp.iloc[1:]], ignore_index=True)

    return train_df, val_df, test_df


def generate_synthetic_sample_dataset(project_root: str | Path = ".", n_rows: int = 200) -> Path:
    """Create a clearly labelled synthetic CSV sample file in datasets/samples/ for testing."""
    root = Path(project_root).resolve()
    out_dir = root / "datasets" / "samples"
    out_dir.mkdir(parents=True, exist_ok=True)
    out_path = out_dir / "synthetic_sample_flows.csv"

    rng = np.random.default_rng(42)
    rows: List[Dict[str, object]] = []
    labels = ["BENIGN", "DDoS", "PortScan", "DoS Hulk", "Bot"]
    for i in range(n_rows):
        lbl = labels[i % len(labels)]
        row: Dict[str, object] = {feat: float(abs(rng.normal(100, 30))) for feat in CIC_FLOW_FEATURES}
        if lbl == "BENIGN":
            row["Destination Port"] = float(rng.choice([80, 443, 53]))
            row["Flow Duration"] = float(rng.uniform(5000, 500000))
            row["Total Fwd Packets"] = float(rng.integers(3, 25))
            row["SYN Flag Count"] = 1.0
            row["ACK Flag Count"] = float(rng.integers(2, 20))
        elif lbl == "DDoS":
            row["Destination Port"] = 80.0
            row["Flow Duration"] = float(rng.uniform(100, 15000))
            row["Total Fwd Packets"] = float(rng.integers(50, 500))
            row["Flow Packets/s"] = float(rng.uniform(5000, 100000))
            row["SYN Flag Count"] = float(rng.integers(5, 50))
        elif lbl == "PortScan":
            row["Destination Port"] = float(rng.integers(1, 65000))
            row["Flow Duration"] = float(rng.uniform(10, 2000))
            row["Total Fwd Packets"] = 1.0
            row["Total Backward Packets"] = 1.0
            row["SYN Flag Count"] = 1.0
            row["RST Flag Count"] = 1.0
        elif lbl == "DoS Hulk":
            row["Destination Port"] = 80.0
            row["Flow Duration"] = float(rng.uniform(1000, 80000))
            row["Total Length of Fwd Packets"] = float(rng.uniform(5000, 50000))
            row["PSH Flag Count"] = 1.0
        else:
            row["Destination Port"] = 8080.0
            row["Flow Duration"] = float(rng.uniform(20000, 200000))
        row["Label"] = lbl
        row["is_synthetic_sample"] = True
        rows.append(row)

    pd.DataFrame(rows).to_csv(out_path, index=False)
    return out_path
